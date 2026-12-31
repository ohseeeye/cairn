package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
	"zombiezen.com/go/sqlite"
)

func recordTagEvent(conn *sqlite.Conn, repo int64, tag string, desc oci.Descriptor, event string) error {
	last, err := integer(conn, `SELECT coalesce(max(created_at),0) FROM tag_history WHERE repository_id=? AND tag=?`, repo, tag)
	if err != nil {
		return err
	}
	now := time.Now().UnixNano()
	if now <= last {
		now = last + 1
	}
	return execute(conn, `INSERT INTO tag_history(repository_id,tag,digest,media_type,artifact_type,size,event_type,created_at) VALUES (?,?,?,?,?,?,?,?)`, repo, tag, desc.Digest.String(), desc.MediaType, desc.ArtifactType, desc.Size, event, now)
}

// TagHistory returns descriptor snapshots newest first, including deleted tags
// and manifests. Missing history yields an empty iterator.
func (r *Registry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	if !ociref.IsValidTag(tag) {
		return oci.ErrorSeq[oci.Descriptor](oci.ErrNameInvalid)
	}
	var p oci.TagHistoryParameters
	if params != nil {
		p = *params
	}
	limit := -1
	if p.Limit != nil {
		if *p.Limit < 0 {
			return oci.ErrorSeq[oci.Descriptor](fmt.Errorf("tag history limit must not be negative"))
		}
		limit = *p.Limit
	}
	if p.Digest != "" {
		if err := p.Digest.Validate(); err != nil {
			return oci.ErrorSeq[oci.Descriptor](oci.ErrDigestInvalid)
		}
	}
	var result []oci.Descriptor
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		query := `SELECT digest,media_type,size,artifact_type,event_type,created_at FROM tag_history WHERE repository_id=? AND tag=?`
		args := []any{id, tag}
		if !p.Before.IsZero() {
			query += " AND created_at<?"
			args = append(args, p.Before.UnixNano())
		}
		if !p.Since.IsZero() {
			query += " AND created_at>?"
			args = append(args, p.Since.UnixNano())
		}
		if p.Digest != "" {
			query += " AND digest=?"
			args = append(args, p.Digest.String())
		}
		query += " ORDER BY created_at DESC LIMIT ?"
		args = append(args, limit)
		return rows(conn, query, func(s *sqlite.Stmt) error {
			result = append(result, oci.Descriptor{
				Digest: oci.Digest(s.ColumnText(0)), MediaType: s.ColumnText(1), Size: s.ColumnInt64(2), ArtifactType: s.ColumnText(3),
				Annotations: map[string]string{
					oci.TagHistoryEventAnnotation:     s.ColumnText(4),
					oci.TagHistoryTimestampAnnotation: time.Unix(0, s.ColumnInt64(5)).UTC().Format(time.RFC3339Nano),
				},
			})
			return nil
		}, args...)
	})
	return snapshot(ctx, result, err)
}

func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("?,", n-1) + "?"
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func matchRepoQuery(summary storage.RepositorySummary, queryLower string) bool {
	if strings.Contains(strings.ToLower(summary.Name), queryLower) {
		return true
	}
	if title := summary.Annotations["org.opencontainers.image.title"]; title != "" && strings.Contains(strings.ToLower(title), queryLower) {
		return true
	}
	if desc := summary.Annotations["org.opencontainers.image.description"]; desc != "" && strings.Contains(strings.ToLower(desc), queryLower) {
		return true
	}
	return false
}

// Catalog returns matching repositories in lexical order with summary metadata
// derived from currently tagged manifests.
func (r *Registry) Catalog(ctx context.Context, params *storage.CatalogParameters) iter.Seq2[storage.RepositorySummary, error] {
	var p storage.CatalogParameters
	if params != nil {
		p = *params
	}
	if p.Limit < 0 {
		return oci.ErrorSeq[storage.RepositorySummary](fmt.Errorf("catalog limit must not be negative"))
	}

	type repoRow struct {
		id        int64
		name      string
		createdAt int64
	}

	queryLower := strings.ToLower(p.Query)
	var result []storage.RepositorySummary

	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		var sb strings.Builder
		args := []any{p.StartAfter}
		sb.WriteString("SELECT id, name, created_at FROM repository WHERE name > ?")

		if p.Prefix != "" {
			sb.WriteString(" AND name >= ?")
			args = append(args, p.Prefix)
			if upper, ok := prefixUpperBound(p.Prefix); ok {
				sb.WriteString(" AND name < ?")
				args = append(args, upper)
			}
		}
		if len(p.ArtifactTypes) > 0 {
			sb.WriteString(" AND EXISTS (SELECT 1 FROM tag t JOIN manifests m ON m.repository_id=t.repository_id AND m.digest=t.digest WHERE t.repository_id=repository.id AND m.artifact_type IN (")
			sb.WriteString(placeholders(len(p.ArtifactTypes)))
			sb.WriteString("))")
			for _, at := range p.ArtifactTypes {
				args = append(args, at)
			}
		}
		if len(p.Annotations) > 0 {
			sb.WriteString(" AND EXISTS (SELECT 1 FROM tag t WHERE t.repository_id=repository.id")
			for _, k := range sortedMapKeys(p.Annotations) {
				v := p.Annotations[k]
				if v == "" {
					sb.WriteString(" AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id=t.repository_id AND ma.manifest=t.digest AND ma.annotation_key=?)")
					args = append(args, k)
				} else {
					sb.WriteString(" AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id=t.repository_id AND ma.manifest=t.digest AND ma.annotation_key=? AND ma.annotation_value=?)")
					args = append(args, k, v)
				}
			}
			sb.WriteString(")")
		}
		sb.WriteString(" ORDER BY name ASC")
		if p.Limit > 0 && queryLower == "" {
			sb.WriteString(" LIMIT ?")
			args = append(args, p.Limit)
		}

		var candidates []repoRow
		if err := rows(conn, sb.String(), func(s *sqlite.Stmt) error {
			name := s.ColumnText(1)
			if storage.IsInternalRepo(name) || storage.IsStagingRepo(name) {
				return nil
			}
			if p.Prefix != "" && !strings.HasPrefix(name, p.Prefix) {
				return nil
			}
			candidates = append(candidates, repoRow{id: s.ColumnInt64(0), name: name, createdAt: s.ColumnInt64(2)})
			return nil
		}, args...); err != nil {
			return err
		}

		for _, cand := range candidates {
			summary := storage.RepositorySummary{Name: cand.name}

			var tagCount int64
			var latestNano int64
			if err := rows(conn, `SELECT count(*), coalesce(max(created_at), 0) FROM tag WHERE repository_id=?`, func(s *sqlite.Stmt) error {
				tagCount = s.ColumnInt64(0)
				latestNano = s.ColumnInt64(1)
				return nil
			}, cand.id); err != nil {
				return err
			}
			summary.TagCount = int(tagCount)
			if latestNano > 0 {
				summary.UpdatedAt = time.Unix(0, latestNano).UTC()
			} else if cand.createdAt > 0 {
				summary.UpdatedAt = time.Unix(0, cand.createdAt).UTC()
			}

			if tagCount > 0 {
				if err := rows(conn, `SELECT DISTINCT m.artifact_type FROM tag t JOIN manifests m ON m.repository_id=t.repository_id AND m.digest=t.digest WHERE t.repository_id=? AND m.artifact_type<>'' ORDER BY m.artifact_type ASC`, func(s *sqlite.Stmt) error {
					summary.ArtifactTypes = append(summary.ArtifactTypes, s.ColumnText(0))
					return nil
				}, cand.id); err != nil {
					return err
				}

				var latestDigest string
				if err := rows(conn, `SELECT digest FROM tag WHERE repository_id=? ORDER BY created_at DESC, name DESC LIMIT 1`, func(s *sqlite.Stmt) error {
					latestDigest = s.ColumnText(0)
					return nil
				}, cand.id); err != nil {
					return err
				}
				if latestDigest != "" {
					if err := rows(conn, `SELECT annotation_key, annotation_value FROM manifest_annotations WHERE repository_id=? AND manifest=?`, func(s *sqlite.Stmt) error {
						if summary.Annotations == nil {
							summary.Annotations = make(map[string]string)
						}
						summary.Annotations[s.ColumnText(0)] = s.ColumnText(1)
						return nil
					}, cand.id, latestDigest); err != nil {
						return err
					}
				}
			}

			if queryLower != "" && !matchRepoQuery(summary, queryLower) {
				continue
			}
			result = append(result, summary)
			if p.Limit > 0 && len(result) >= p.Limit {
				break
			}
		}
		return nil
	})
	return snapshot(ctx, result, err)
}

// Manifests returns matching manifests in repo ordered newest first
// (created_at descending, digest ascending). Unknown repositories yield an
// empty iterator.
func (r *Registry) Manifests(ctx context.Context, repo string, params *storage.ManifestSearchParameters) iter.Seq2[oci.Descriptor, error] {
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return oci.ErrorSeq[oci.Descriptor](oci.ErrNameInvalid)
	}
	var p storage.ManifestSearchParameters
	if params != nil {
		p = *params
	}
	limit := -1
	if p.Limit != nil {
		if *p.Limit < 0 {
			return oci.ErrorSeq[oci.Descriptor](fmt.Errorf("manifest search limit must not be negative"))
		}
		limit = *p.Limit
	}
	if p.Cursor != nil {
		if err := p.Cursor.Digest.Validate(); err != nil {
			return oci.ErrorSeq[oci.Descriptor](fmt.Errorf("invalid cursor digest: %w", oci.ErrDigestInvalid))
		}
	}
	if limit == 0 {
		return snapshot(ctx, []oci.Descriptor{}, nil)
	}

	type manifestRow struct {
		desc      oci.Descriptor
		createdAt int64
	}

	var result []oci.Descriptor
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		id, err := repository(conn, repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}

		var sb strings.Builder
		args := []any{id}
		sb.WriteString(`SELECT m.digest, m.media_type, b.size, m.artifact_type, m.created_at FROM manifests m JOIN blobs b USING(digest) WHERE m.repository_id=?`)

		if p.Tagged != nil {
			if *p.Tagged {
				sb.WriteString(` AND EXISTS (SELECT 1 FROM tag t WHERE t.repository_id=m.repository_id AND t.digest=m.digest)`)
			} else {
				sb.WriteString(` AND NOT EXISTS (SELECT 1 FROM tag t WHERE t.repository_id=m.repository_id AND t.digest=m.digest)`)
			}
		}
		if p.TagPrefix != "" {
			sb.WriteString(` AND EXISTS (SELECT 1 FROM tag t WHERE t.repository_id=m.repository_id AND t.digest=m.digest AND substr(t.name, 1, ?)=?)`)
			args = append(args, len([]rune(p.TagPrefix)), p.TagPrefix)
		}
		if len(p.ArtifactTypes) > 0 {
			sb.WriteString(` AND m.artifact_type IN (`)
			sb.WriteString(placeholders(len(p.ArtifactTypes)))
			sb.WriteString(`)`)
			for _, at := range p.ArtifactTypes {
				args = append(args, at)
			}
		}
		if len(p.MediaTypes) > 0 {
			sb.WriteString(` AND m.media_type IN (`)
			sb.WriteString(placeholders(len(p.MediaTypes)))
			sb.WriteString(`)`)
			for _, mt := range p.MediaTypes {
				args = append(args, mt)
			}
		}
		if len(p.Annotations) > 0 {
			for _, k := range sortedMapKeys(p.Annotations) {
				v := p.Annotations[k]
				if v == "" {
					sb.WriteString(` AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id=m.repository_id AND ma.manifest=m.digest AND ma.annotation_key=?)`)
					args = append(args, k)
				} else {
					sb.WriteString(` AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id=m.repository_id AND ma.manifest=m.digest AND ma.annotation_key=? AND ma.annotation_value=?)`)
					args = append(args, k, v)
				}
			}
		}
		if !p.Since.IsZero() {
			sb.WriteString(` AND m.created_at>?`)
			args = append(args, p.Since.UnixNano())
		}
		if !p.Before.IsZero() {
			sb.WriteString(` AND m.created_at<?`)
			args = append(args, p.Before.UnixNano())
		}
		if p.Cursor != nil {
			tsNano := p.Cursor.Timestamp.UnixNano()
			sb.WriteString(` AND (m.created_at<? OR (m.created_at=? AND m.digest>?))`)
			args = append(args, tsNano, tsNano, p.Cursor.Digest.String())
		}
		sb.WriteString(` ORDER BY m.created_at DESC, m.digest ASC LIMIT ?`)
		args = append(args, limit)

		var matched []manifestRow
		if err := rows(conn, sb.String(), func(s *sqlite.Stmt) error {
			matched = append(matched, manifestRow{
				desc: oci.Descriptor{
					Digest:       oci.Digest(s.ColumnText(0)),
					MediaType:    s.ColumnText(1),
					Size:         s.ColumnInt64(2),
					ArtifactType: s.ColumnText(3),
				},
				createdAt: s.ColumnInt64(4),
			})
			return nil
		}, args...); err != nil {
			return err
		}

		result = make([]oci.Descriptor, len(matched))
		for i, row := range matched {
			desc := row.desc
			ann := make(map[string]string, 2)
			if err := rows(conn, `SELECT annotation_key, annotation_value FROM manifest_annotations WHERE repository_id=? AND manifest=?`, func(s *sqlite.Stmt) error {
				ann[s.ColumnText(0)] = s.ColumnText(1)
				return nil
			}, id, desc.Digest.String()); err != nil {
				return err
			}
			var tags []string
			if err := rows(conn, `SELECT name FROM tag WHERE repository_id=? AND digest=? ORDER BY name ASC`, func(s *sqlite.Stmt) error {
				tags = append(tags, s.ColumnText(0))
				return nil
			}, id, desc.Digest.String()); err != nil {
				return err
			}
			ann[storage.ManifestTimestampAnnotation] = time.Unix(0, row.createdAt).UTC().Format(time.RFC3339Nano)
			if len(tags) > 0 {
				encoded, err := json.Marshal(tags)
				if err != nil {
					return fmt.Errorf("encoding manifest tags: %w", err)
				}
				ann[storage.ManifestTagsAnnotation] = string(encoded)
			}
			desc.Annotations = ann
			result[i] = desc
		}
		return nil
	})
	return snapshot(ctx, result, err)
}
