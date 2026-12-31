package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
	"zombiezen.com/go/sqlite"
)

// DeleteBlob removes repository membership. Content files are retained for
// readers and other repositories. Referenced blobs are protected unless sparse
// manifests are enabled. Manifest backing blobs are always protected.
func (r *Registry) DeleteBlob(ctx context.Context, repo string, digest oci.Digest) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if err != nil {
			return err
		}
		if _, err := resolveBlob(conn, id, digest); err != nil {
			return err
		}
		n, err := integer(conn, `SELECT (SELECT count(*) FROM manifest_blob WHERE repository_id=? AND blob_digest=?) + (SELECT count(*) FROM manifests WHERE repository_id=? AND digest=?)`, id, digest.String(), id, digest.String())
		if err != nil {
			return err
		}
		if n > 0 && !r.allowSparseManifests {
			return fmt.Errorf("%w: blob is referenced by a manifest", oci.ErrDenied)
		}
		// A manifest's own backing blob cannot be removed independently.
		own, err := integer(conn, "SELECT count(*) FROM manifests WHERE repository_id=? AND digest=?", id, digest.String())
		if err != nil {
			return err
		}
		if own > 0 {
			return fmt.Errorf("%w: blob stores a manifest", oci.ErrDenied)
		}
		return execute(conn, "DELETE FROM repository_blob WHERE repository_id=? AND digest=?", id, digest.String())
	})
}

// DeleteManifest removes a manifest and its tags, preserving tag history.
// A manifest referenced by an index is protected unless sparse manifests are enabled.
func (r *Registry) DeleteManifest(ctx context.Context, repo string, digest oci.Digest) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if err != nil {
			return err
		}
		desc, err := resolveManifest(conn, id, digest, "")
		if err != nil {
			return err
		}
		n, err := integer(conn, "SELECT count(*) FROM manifest_manifest WHERE repository_id=? AND child_digest=?", id, digest.String())
		if err != nil {
			return err
		}
		if n > 0 && !r.allowSparseManifests {
			return fmt.Errorf("%w: manifest is referenced by an index", oci.ErrDenied)
		}
		if err := rows(conn, "SELECT artifact_type FROM manifests WHERE repository_id=? AND digest=?", func(s *sqlite.Stmt) error { desc.ArtifactType = s.ColumnText(0); return nil }, id, digest.String()); err != nil {
			return err
		}
		var tags []string
		if err := rows(conn, "SELECT name FROM tag WHERE repository_id=? AND digest=? ORDER BY name", func(s *sqlite.Stmt) error { tags = append(tags, s.ColumnText(0)); return nil }, id, digest.String()); err != nil {
			return err
		}
		for _, tag := range tags {
			if err := recordTagEvent(conn, id, tag, desc, oci.TagHistoryEventDeleted); err != nil {
				return err
			}
		}
		return execute(conn, "DELETE FROM manifests WHERE repository_id=? AND digest=?", id, digest.String())
	})
}

// DeleteTag removes a tag assignment and records a deletion event atomically.
func (r *Registry) DeleteTag(ctx context.Context, repo, tag string) error {
	if !ociref.IsValidTag(tag) {
		return oci.ErrNameInvalid
	}
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if err != nil {
			return err
		}
		desc, err := resolveManifest(conn, id, "", tag)
		if err != nil {
			return err
		}
		if err := rows(conn, "SELECT artifact_type FROM manifests WHERE repository_id=? AND digest=?", func(s *sqlite.Stmt) error { desc.ArtifactType = s.ColumnText(0); return nil }, id, desc.Digest.String()); err != nil {
			return err
		}
		if err := recordTagEvent(conn, id, tag, desc, oci.TagHistoryEventDeleted); err != nil {
			return err
		}
		return execute(conn, "DELETE FROM tag WHERE repository_id=? AND name=?", id, tag)
	})
}

// PruneEmptyRepository removes repo from the repository table when it has no
// remaining blobs, manifests, tags, or active upload sessions.
func (r *Registry) PruneEmptyRepository(ctx context.Context, repo string) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		n, err := integer(conn, `SELECT
			(SELECT count(*) FROM repository_blob WHERE repository_id=?) +
			(SELECT count(*) FROM manifests WHERE repository_id=?) +
			(SELECT count(*) FROM tag WHERE repository_id=?) +
			(SELECT count(*) FROM upload WHERE repository_id=?)`, id, id, id, id)
		if err != nil || n > 0 {
			return err
		}
		return execute(conn, "DELETE FROM repository WHERE id=?", id)
	})
}

// DeleteRepository atomically removes repo and all of its tags, manifests,
// repository-blob links, tag history, and upload records. Content-addressed
// blob files in blobs/ are left intact so other repositories sharing the same
// digest are unaffected; unreferenced blobs are reclaimed by GC.
func (r *Registry) DeleteRepository(ctx context.Context, repo string) error {
	var uploadSessions []string
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if err != nil {
			return err
		}
		if err := rows(conn, "SELECT session FROM upload WHERE repository_id=?", func(s *sqlite.Stmt) error {
			uploadSessions = append(uploadSessions, s.ColumnText(0))
			return nil
		}, id); err != nil {
			return err
		}
		// Delete manifests first because manifests references repository_blob
		// without ON DELETE CASCADE; deleting manifests cascades tag,
		// manifest_blob, manifest_manifest, and manifest_annotations.
		if err := execute(conn, "DELETE FROM manifests WHERE repository_id=?", id); err != nil {
			return err
		}
		// Deleting repository cascades repository_blob, tag_history, and upload.
		return execute(conn, "DELETE FROM repository WHERE id=?", id)
	})
	if err != nil {
		return err
	}
	for _, sess := range uploadSessions {
		_ = os.Remove(filepath.Join(r.dir, "uploads", sess))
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
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		existing, err := integer(conn, "SELECT id FROM repository WHERE name=?", repo)
		if err != nil {
			return err
		}
		if existing != 0 {
			return storage.ErrRepoExists
		}
		if err := execute(conn, "INSERT INTO repository(name,created_at) VALUES (?,?)", repo, now); err != nil {
			return err
		}
		return execute(conn, `INSERT INTO repo_labels (repo, label_key, label_value, updated_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(repo, label_key) DO UPDATE SET label_value = excluded.label_value, updated_at = excluded.updated_at`,
			repo, storage.LabelOrigin, storage.OriginHosted, now)
	})
}
