package postgres

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	pail "github.com/ohseeeye/pail-go"
)

// GC runs an online mark-and-sweep garbage-collection pass over the PostgreSQL
// metadata database and object-store blob/upload keys. It acquires a
// PostgreSQL advisory lock so concurrent Cloud Run replicas serialize GC sweeps
// and never race with blob publication.
//
// Reachability follows standard OCI roots and edges:
//   - Roots: all tagged manifests (tag) plus recently created manifests within
//     opts.GracePeriod.
//   - Edges: child manifests of indexes (manifest_manifest) and OCI 1.1
//     referrers attached to any reachable manifest (manifests.subject).
//   - Blobs: each reachable manifest's own backing blob plus all Config and
//     Layer blobs recorded in manifest_blob.
func (r *Registry) GC(ctx context.Context, opts storage.GCOptions) (storage.GCStats, error) {
	start := time.Now()
	stats := storage.GCStats{
		RunAt:  start.UTC(),
		DryRun: opts.DryRun,
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}

	var cutoff int64
	var cutoffTime time.Time
	if opts.GracePeriod > 0 {
		cutoffTime = start.Add(-opts.GracePeriod)
		cutoff = cutoffTime.UnixNano()
	} else {
		cutoff = math.MaxInt64
	}

	conn, err := r.pool.Acquire(ctx)
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	defer conn.Release()

	// Hold an exclusive session-level advisory lock across both the DB sweep
	// and object-store unlinking so concurrent addBlob transactions wait until
	// dead objects are removed before observing blob existence.
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryLockGC); err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", advisoryLockGC)
	}()

	type deadBlob struct {
		digest oci.Digest
		size   int64
	}
	var (
		staleChunkKeys []string
		deadBlobs      []deadBlob
		activeUploads  = make(map[string]bool)
	)

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()

	// 1. Reap abandoned upload sessions older than the grace window.
	upRows, err := tx.Query(ctx, "SELECT session, size, chunks FROM upload WHERE last_upload_at < $1", cutoff)
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	var staleSessions []string
	for upRows.Next() {
		var sess string
		var sz int64
		var rawChunks []byte
		if err := upRows.Scan(&sess, &sz, &rawChunks); err != nil {
			upRows.Close()
			stats.Duration = time.Since(start)
			return stats, err
		}
		staleSessions = append(staleSessions, sess)
		stats.UploadsDeleted++
		stats.BytesFreed += sz
		var chunks []uploadChunk
		if json.Unmarshal(rawChunks, &chunks) == nil {
			for _, c := range chunks {
				if c.Key != "" {
					staleChunkKeys = append(staleChunkKeys, c.Key)
				}
			}
		}
	}
	if err := upRows.Err(); err != nil {
		upRows.Close()
		stats.Duration = time.Since(start)
		return stats, err
	}
	upRows.Close()

	if len(staleSessions) > 0 {
		if _, err := tx.Exec(ctx, "DELETE FROM upload WHERE session = ANY($1::text[])", staleSessions); err != nil {
			stats.Duration = time.Since(start)
			return stats, err
		}
	}
	// Record remaining active upload sessions so crash-debris cleanup skips them.
	actRows, err := tx.Query(ctx, "SELECT session FROM upload")
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	for actRows.Next() {
		var sess string
		if err := actRows.Scan(&sess); err != nil {
			actRows.Close()
			stats.Duration = time.Since(start)
			return stats, err
		}
		activeUploads[sess] = true
	}
	if err := actRows.Err(); err != nil {
		actRows.Close()
		stats.Duration = time.Since(start)
		return stats, err
	}
	actRows.Close()

	// 2. Mark reachable manifests via recursive OCI DAG walk and delete unreachable ones.
	type deadManifest struct {
		repoID int64
		digest string
	}
	var deadManifests []deadManifest
	const unreachableManifestSQL = `
WITH RECURSIVE
roots(repository_id, digest) AS (
	SELECT repository_id, digest FROM tag
	UNION
	SELECT repository_id, digest FROM manifests WHERE created_at >= $1
),
edges(repository_id, src, dst) AS (
	SELECT repository_id, manifest, child_digest FROM manifest_manifest
	UNION ALL
	SELECT repository_id, subject, digest FROM manifests WHERE subject != ''
),
reachable(repository_id, digest) AS (
	SELECT repository_id, digest FROM roots
	UNION
	SELECT e.repository_id, e.dst
	FROM edges e
	JOIN reachable r ON r.repository_id = e.repository_id AND r.digest = e.src
)
SELECT m.repository_id, m.digest
FROM manifests m
LEFT JOIN reachable r ON r.repository_id = m.repository_id AND r.digest = m.digest
WHERE r.digest IS NULL`
	dmRows, err := tx.Query(ctx, unreachableManifestSQL, cutoff)
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	for dmRows.Next() {
		var dm deadManifest
		if err := dmRows.Scan(&dm.repoID, &dm.digest); err != nil {
			dmRows.Close()
			stats.Duration = time.Since(start)
			return stats, err
		}
		deadManifests = append(deadManifests, dm)
	}
	if err := dmRows.Err(); err != nil {
		dmRows.Close()
		stats.Duration = time.Since(start)
		return stats, err
	}
	dmRows.Close()

	for _, dm := range deadManifests {
		if _, err := tx.Exec(ctx, "DELETE FROM manifests WHERE repository_id = $1 AND digest = $2", dm.repoID, dm.digest); err != nil {
			stats.Duration = time.Since(start)
			return stats, err
		}
	}
	stats.ManifestsDeleted = len(deadManifests)

	// 3. Remove repository_blob memberships no longer referenced by any manifest or manifest_blob.
	const pruneRepoBlobSQL = `
DELETE FROM repository_blob
WHERE created_at < $1
  AND NOT EXISTS (
    SELECT 1 FROM manifests m
    WHERE m.repository_id = repository_blob.repository_id AND m.digest = repository_blob.digest
  )
  AND NOT EXISTS (
    SELECT 1 FROM manifest_blob mb
    WHERE mb.repository_id = repository_blob.repository_id AND mb.blob_digest = repository_blob.digest
  )`
	if _, err := tx.Exec(ctx, pruneRepoBlobSQL, cutoff); err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}

	// 4. Identify and delete globally unreferenced blobs.
	const deadBlobsSQL = `
SELECT digest, size FROM blobs
WHERE created_at < $1
  AND NOT EXISTS (SELECT 1 FROM repository_blob rb WHERE rb.digest = blobs.digest)`
	dbRows, err := tx.Query(ctx, deadBlobsSQL, cutoff)
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	var deadBlobDigests []string
	for dbRows.Next() {
		var d string
		var sz int64
		if err := dbRows.Scan(&d, &sz); err != nil {
			dbRows.Close()
			stats.Duration = time.Since(start)
			return stats, err
		}
		deadBlobs = append(deadBlobs, deadBlob{digest: oci.Digest(d), size: sz})
		deadBlobDigests = append(deadBlobDigests, d)
		stats.BytesFreed += sz
	}
	if err := dbRows.Err(); err != nil {
		dbRows.Close()
		stats.Duration = time.Since(start)
		return stats, err
	}
	dbRows.Close()

	if len(deadBlobDigests) > 0 {
		if _, err := tx.Exec(ctx, "DELETE FROM blobs WHERE digest = ANY($1::text[])", deadBlobDigests); err != nil {
			stats.Duration = time.Since(start)
			return stats, err
		}
	}
	stats.BlobsDeleted = len(deadBlobs)

	// 5. Prune empty repositories (and their stale system-only labels) older than the grace window.
	type emptyRepo struct {
		id   int64
		name string
	}
	var emptyRepos []emptyRepo
	const emptyReposSQL = `
SELECT id, name FROM repository
WHERE created_at < $1
  AND NOT EXISTS (SELECT 1 FROM repository_blob WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM manifests WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM tag WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM upload WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM repo_labels WHERE repo = repository.name AND label_key = 'origin' AND label_value = 'hosted')`
	erRows, err := tx.Query(ctx, emptyReposSQL, cutoff)
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}
	for erRows.Next() {
		var er emptyRepo
		if err := erRows.Scan(&er.id, &er.name); err != nil {
			erRows.Close()
			stats.Duration = time.Since(start)
			return stats, err
		}
		emptyRepos = append(emptyRepos, er)
	}
	if err := erRows.Err(); err != nil {
		erRows.Close()
		stats.Duration = time.Since(start)
		return stats, err
	}
	erRows.Close()

	for _, er := range emptyRepos {
		if _, err := tx.Exec(ctx, "DELETE FROM repository WHERE id = $1", er.id); err != nil {
			stats.Duration = time.Since(start)
			return stats, err
		}
		const deleteSystemOnlyLabelsSQL = `
DELETE FROM repo_labels
WHERE repo = $1
  AND NOT EXISTS (
    SELECT 1 FROM repo_labels rl2
    WHERE rl2.repo = repo_labels.repo
      AND rl2.label_key NOT IN ($2, $3, $4)
  )`
		if _, err := tx.Exec(ctx, deleteSystemOnlyLabelsSQL, er.name, storage.LabelOrigin, storage.LabelUpstream, storage.LabelUpstreamID); err != nil {
			stats.Duration = time.Since(start)
			return stats, err
		}
	}
	stats.ReposDeleted = len(emptyRepos)

	if opts.DryRun {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		stats.Duration = time.Since(start)
		return stats, nil
	}

	if err := tx.Commit(ctx); err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}

	// Unlink dead blob objects and expired upload chunk objects while still
	// holding the exclusive advisoryLockGC.
	var deleteKeys []string
	for _, db := range deadBlobs {
		if key, err := r.blobKey(db.digest); err == nil {
			deleteKeys = append(deleteKeys, key)
		}
	}
	deleteKeys = append(deleteKeys, staleChunkKeys...)

	// Clean up orphaned crash-debris chunk objects in <prefix>uploads/ older
	// than cutoff whose session is no longer active.
	uploadsPrefix := r.prefix + "uploads/"
	for entry, listErr := range r.bucket.List(ctx, &pail.ListOptions{Prefix: uploadsPrefix}) {
		if listErr != nil {
			break
		}
		if entry.IsPrefix {
			continue
		}
		rest, ok := strings.CutPrefix(entry.Key, uploadsPrefix)
		if !ok {
			continue
		}
		sess, _, hasSlash := strings.Cut(rest, "/")
		if !hasSlash || activeUploads[sess] {
			continue
		}
		if opts.GracePeriod == 0 || (!entry.LastModified.IsZero() && entry.LastModified.Before(cutoffTime)) {
			deleteKeys = append(deleteKeys, entry.Key)
		}
	}

	if len(deleteKeys) > 0 {
		_, _ = r.bucket.DeleteMany(context.WithoutCancel(ctx), deleteKeys, &pail.DeleteOptions{
			FallbackSingleDelete: true,
			Concurrency:          r.concurrency,
		})
	}

	stats.Duration = time.Since(start)
	return stats, nil
}
