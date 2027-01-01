package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
	pail "github.com/ohseeeye/pail-go"
)

// DeleteBlob removes repository membership. Content objects in the bucket are
// retained for other repositories and reclaimed by GC. Referenced blobs are
// protected unless sparse manifests are enabled. Manifest backing blobs are
// always protected.
func (r *Registry) DeleteBlob(ctx context.Context, repo string, digest oci.Digest) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		if _, err := resolveBlob(ctx, tx, id, digest); err != nil {
			return err
		}
		var refs, own int64
		if err := tx.QueryRow(ctx,
			`SELECT
				(SELECT count(*) FROM manifest_blob WHERE repository_id = $1 AND blob_digest = $2),
				(SELECT count(*) FROM manifests WHERE repository_id = $1 AND digest = $2)`,
			id, digest.String()).Scan(&refs, &own); err != nil {
			return err
		}
		if (refs+own) > 0 && !r.allowSparseManifests {
			return fmt.Errorf("%w: blob is referenced by a manifest", oci.ErrDenied)
		}
		if own > 0 {
			return fmt.Errorf("%w: blob stores a manifest", oci.ErrDenied)
		}
		_, err = tx.Exec(ctx, "DELETE FROM repository_blob WHERE repository_id = $1 AND digest = $2", id, digest.String())
		return err
	})
}

// DeleteManifest removes a manifest and its tags, preserving tag history.
// A manifest referenced by an index is protected unless sparse manifests are enabled.
func (r *Registry) DeleteManifest(ctx context.Context, repo string, digest oci.Digest) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, _, err := resolveManifest(ctx, tx, id, digest, "")
		if err != nil {
			return err
		}
		var childRefs int64
		if err := tx.QueryRow(ctx,
			"SELECT count(*) FROM manifest_manifest WHERE repository_id = $1 AND child_digest = $2",
			id, digest.String()).Scan(&childRefs); err != nil {
			return err
		}
		if childRefs > 0 && !r.allowSparseManifests {
			return fmt.Errorf("%w: manifest is referenced by an index", oci.ErrDenied)
		}
		if err := tx.QueryRow(ctx,
			"SELECT artifact_type FROM manifests WHERE repository_id = $1 AND digest = $2",
			id, digest.String()).Scan(&desc.ArtifactType); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT name FROM tag WHERE repository_id = $1 AND digest = $2 ORDER BY name", id, digest.String())
		if err != nil {
			return err
		}
		var tags []string
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				rows.Close()
				return err
			}
			tags = append(tags, t)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, tag := range tags {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('cairn_tag:' || $1), hashtext($2))", repo, tag); err != nil {
				return err
			}
			if err := recordTagEvent(ctx, tx, id, tag, desc, oci.TagHistoryEventDeleted); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "DELETE FROM manifests WHERE repository_id = $1 AND digest = $2", id, digest.String())
		return err
	})
}

// DeleteTag removes a tag assignment and records a deletion event atomically.
func (r *Registry) DeleteTag(ctx context.Context, repo, tag string) error {
	if !ociref.IsValidTag(tag) {
		return oci.ErrNameInvalid
	}
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('cairn_tag:' || $1), hashtext($2))", repo, tag); err != nil {
			return err
		}
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, _, err := resolveManifest(ctx, tx, id, "", tag)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx,
			"SELECT artifact_type FROM manifests WHERE repository_id = $1 AND digest = $2",
			id, desc.Digest.String()).Scan(&desc.ArtifactType); err != nil {
			return err
		}
		if err := recordTagEvent(ctx, tx, id, tag, desc, oci.TagHistoryEventDeleted); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM tag WHERE repository_id = $1 AND name = $2", id, tag)
		return err
	})
}

// PruneEmptyRepository removes repo from the repository table when it has no
// remaining blobs, manifests, tags, or active upload sessions.
func (r *Registry) PruneEmptyRepository(ctx context.Context, repo string) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		var n int64
		if err := tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM repository_blob WHERE repository_id = $1) +
			(SELECT count(*) FROM manifests WHERE repository_id = $1) +
			(SELECT count(*) FROM tag WHERE repository_id = $1) +
			(SELECT count(*) FROM upload WHERE repository_id = $1)`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		_, err = tx.Exec(ctx, "DELETE FROM repository WHERE id = $1", id)
		return err
	})
}

// DeleteRepository atomically removes repo and all of its tags, manifests,
// repository-blob links, tag history, and upload records. Content-addressed
// blobs remain in the bucket until reclaimed by GC; any staged upload chunk
// objects belonging to repo are cleaned up best-effort.
func (r *Registry) DeleteRepository(ctx context.Context, repo string) error {
	var chunkKeys []string
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT chunks FROM upload WHERE repository_id = $1", id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				return err
			}
			var chunks []uploadChunk
			if json.Unmarshal(raw, &chunks) == nil {
				for _, c := range chunks {
					if c.Key != "" {
						chunkKeys = append(chunkKeys, c.Key)
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		// Delete manifests first because manifests references repository_blob
		// without ON DELETE CASCADE; deleting manifests cascades tag,
		// manifest_blob, manifest_manifest, and manifest_annotations.
		if _, err := tx.Exec(ctx, "DELETE FROM manifests WHERE repository_id = $1", id); err != nil {
			return err
		}
		// Deleting repository cascades repository_blob, tag_history, and upload.
		_, err = tx.Exec(ctx, "DELETE FROM repository WHERE id = $1", id)
		return err
	})
	if err != nil {
		return err
	}
	if len(chunkKeys) > 0 {
		_, _ = r.bucket.DeleteMany(context.WithoutCancel(ctx), chunkKeys, &pail.DeleteOptions{
			FallbackSingleDelete: true,
			Concurrency:          r.concurrency,
		})
	}
	return nil
}

// CreateRepository pre-creates an empty repository record and stamps it with
// origin=hosted so garbage collection preserves it until explicitly deleted or
// populated. Returns [storage.ErrRepoExists] if repo already exists.
func (r *Registry) CreateRepository(ctx context.Context, repo string) error {
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return oci.ErrNameInvalid
	}
	now := time.Now().UnixNano()
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "INSERT INTO repository(name, created_at) VALUES ($1, $2) ON CONFLICT(name) DO NOTHING", repo, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return storage.ErrRepoExists
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO repo_labels (repo, label_key, label_value, updated_at)
			 VALUES ($1, $2, $3, $4)
			 ON CONFLICT(repo, label_key) DO UPDATE SET label_value = EXCLUDED.label_value, updated_at = EXCLUDED.updated_at`,
			repo, storage.LabelOrigin, storage.OriginHosted, now)
		return err
	})
}
