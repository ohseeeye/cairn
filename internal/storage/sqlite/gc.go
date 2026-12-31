package sqlite

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"zombiezen.com/go/sqlite"
)

// GC runs an online mark-and-sweep garbage-collection pass over the SQLite
// metadata database and on-disk blob/upload directories.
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
	if opts.GracePeriod > 0 {
		cutoff = start.Add(-opts.GracePeriod).UnixNano()
	} else {
		cutoff = math.MaxInt64
	}

	// Exclude concurrent writeBlob -> addBlob publications while sweeping so a
	// newly pushed blob sharing a digest with a dead blob can never race disk unlink.
	r.gcMu.Lock()
	defer r.gcMu.Unlock()

	type deadBlob struct {
		digest oci.Digest
		size   int64
	}
	var (
		staleSessions []string
		deadBlobs     []deadBlob
		activeUploads = make(map[string]bool)
	)

	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		if opts.DryRun {
			if err := execute(conn, "SAVEPOINT gc_dry"); err != nil {
				return err
			}
			defer func() {
				_ = execute(conn, "ROLLBACK TO gc_dry")
				_ = execute(conn, "RELEASE gc_dry")
			}()
		}

		// 1. Reap abandoned upload sessions older than the grace window.
		if err := rows(conn, "SELECT session, size FROM upload WHERE last_upload_at < ?", func(s *sqlite.Stmt) error {
			staleSessions = append(staleSessions, s.ColumnText(0))
			stats.UploadsDeleted++
			stats.BytesFreed += s.ColumnInt64(1)
			return nil
		}, cutoff); err != nil {
			return err
		}
		if len(staleSessions) > 0 {
			if err := execute(conn, "DELETE FROM upload WHERE last_upload_at < ?", cutoff); err != nil {
				return err
			}
		}
		// Record remaining active upload sessions so crash-debris cleanup skips them.
		if err := rows(conn, "SELECT session FROM upload", func(s *sqlite.Stmt) error {
			activeUploads[s.ColumnText(0)] = true
			return nil
		}); err != nil {
			return err
		}

		// 2. Mark reachable manifests via recursive OCI DAG walk and delete unreachable ones.
		type deadManifest struct {
			repoID int64
			digest string
		}
		var deadManifests []deadManifest
		const unreachableManifestSQL = `
WITH RECURSIVE reachable(repository_id, digest) AS (
	SELECT repository_id, digest FROM tag
	UNION
	SELECT repository_id, digest FROM manifests WHERE created_at >= ?
	UNION
	SELECT mm.repository_id, mm.child_digest
	FROM manifest_manifest mm
	JOIN reachable r ON r.repository_id = mm.repository_id AND r.digest = mm.manifest
	UNION
	SELECT m.repository_id, m.digest
	FROM manifests m
	JOIN reachable r ON r.repository_id = m.repository_id AND r.digest = m.subject
	WHERE m.subject != ''
)
SELECT m.repository_id, m.digest
FROM manifests m
LEFT JOIN reachable r ON r.repository_id = m.repository_id AND r.digest = m.digest
WHERE r.digest IS NULL`
		if err := rows(conn, unreachableManifestSQL, func(s *sqlite.Stmt) error {
			deadManifests = append(deadManifests, deadManifest{
				repoID: s.ColumnInt64(0),
				digest: s.ColumnText(1),
			})
			return nil
		}, cutoff); err != nil {
			return err
		}
		for _, dm := range deadManifests {
			if err := execute(conn, "DELETE FROM manifests WHERE repository_id=? AND digest=?", dm.repoID, dm.digest); err != nil {
				return err
			}
		}
		stats.ManifestsDeleted = len(deadManifests)

		// 3. Remove repository_blob memberships no longer referenced by any manifest or manifest_blob.
		const pruneRepoBlobSQL = `
DELETE FROM repository_blob
WHERE created_at < ?
  AND NOT EXISTS (
    SELECT 1 FROM manifests m
    WHERE m.repository_id = repository_blob.repository_id AND m.digest = repository_blob.digest
  )
  AND NOT EXISTS (
    SELECT 1 FROM manifest_blob mb
    WHERE mb.repository_id = repository_blob.repository_id AND mb.blob_digest = repository_blob.digest
  )`
		if err := execute(conn, pruneRepoBlobSQL, cutoff); err != nil {
			return err
		}

		// 4. Identify and delete globally unreferenced blobs.
		const deadBlobsSQL = `
SELECT digest, size FROM blobs
WHERE created_at < ?
  AND NOT EXISTS (SELECT 1 FROM repository_blob rb WHERE rb.digest = blobs.digest)`
		if err := rows(conn, deadBlobsSQL, func(s *sqlite.Stmt) error {
			d := oci.Digest(s.ColumnText(0))
			sz := s.ColumnInt64(1)
			deadBlobs = append(deadBlobs, deadBlob{digest: d, size: sz})
			stats.BytesFreed += sz
			return nil
		}, cutoff); err != nil {
			return err
		}
		for _, db := range deadBlobs {
			if err := execute(conn, "DELETE FROM blobs WHERE digest=?", db.digest.String()); err != nil {
				return err
			}
		}
		stats.BlobsDeleted = len(deadBlobs)

		// 5. Prune empty repositories (and their stale labels) older than the grace window.
		type emptyRepo struct {
			id   int64
			name string
		}
		var emptyRepos []emptyRepo
		const emptyReposSQL = `
SELECT id, name FROM repository
WHERE created_at < ?
  AND NOT EXISTS (SELECT 1 FROM repository_blob WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM manifests WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM tag WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM upload WHERE repository_id = repository.id)
  AND NOT EXISTS (SELECT 1 FROM repo_labels WHERE repo = repository.name AND label_key = 'origin' AND label_value = 'hosted')`
		if err := rows(conn, emptyReposSQL, func(s *sqlite.Stmt) error {
			emptyRepos = append(emptyRepos, emptyRepo{
				id:   s.ColumnInt64(0),
				name: s.ColumnText(1),
			})
			return nil
		}, cutoff); err != nil {
			return err
		}
		for _, er := range emptyRepos {
			if err := execute(conn, "DELETE FROM repository WHERE id=?", er.id); err != nil {
				return err
			}
			// Preserve admin-configured user labels (such as visibility=public or
			// project=...) on pruned empty repos; delete labels only when every
			// remaining label on the repo is an automatic system label.
			const deleteSystemOnlyLabelsSQL = `
DELETE FROM repo_labels
WHERE repo = ?
  AND NOT EXISTS (
    SELECT 1 FROM repo_labels rl2
    WHERE rl2.repo = repo_labels.repo
      AND rl2.label_key NOT IN (?, ?, ?)
  )`
			if err := execute(conn, deleteSystemOnlyLabelsSQL, er.name, storage.LabelOrigin, storage.LabelUpstream, storage.LabelUpstreamID); err != nil {
				return err
			}
		}
		stats.ReposDeleted = len(emptyRepos)
		return nil
	})
	if err != nil {
		stats.Duration = time.Since(start)
		return stats, err
	}

	if !opts.DryRun {
		// Unlink dead blob files while still holding r.gcMu.Lock().
		for _, db := range deadBlobs {
			if p, err := blobPath(r.dir, db.digest); err == nil {
				_ = os.Remove(p)
			}
		}
		// Unlink expired upload session files.
		uploadsDir := filepath.Join(r.dir, "uploads")
		for _, sess := range staleSessions {
			_ = os.Remove(filepath.Join(uploadsDir, sess))
		}
		// Clean up orphaned crash-debris temp files (blob-*) in uploads/ older than cutoff.
		if entries, err := os.ReadDir(uploadsDir); err == nil {
			for _, ent := range entries {
				name := ent.Name()
				if activeUploads[name] || !strings.HasPrefix(name, "blob-") {
					continue
				}
				if info, err := ent.Info(); err == nil && info.ModTime().UnixNano() < cutoff {
					_ = os.Remove(filepath.Join(uploadsDir, name))
				}
			}
		}
	}

	stats.Duration = time.Since(start)
	return stats, nil
}
