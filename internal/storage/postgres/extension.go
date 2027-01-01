package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func recordTagEvent(ctx context.Context, tx pgx.Tx, repoID int64, tag string, desc oci.Descriptor, event string) error {
	var last int64
	if err := tx.QueryRow(ctx,
		`SELECT COALESCE(MAX(created_at), 0) FROM tag_history WHERE repository_id = $1 AND tag = $2`,
		repoID, tag).Scan(&last); err != nil {
		return err
	}
	now := time.Now().UnixNano()
	if now <= last {
		now = last + 1
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO tag_history(repository_id, tag, digest, media_type, artifact_type, size, event_type, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		repoID, tag, desc.Digest.String(), desc.MediaType, desc.ArtifactType, desc.Size, event, now)
	return err
}

type queryBuilder struct {
	sb   strings.Builder
	args []any
}

func (q *queryBuilder) write(s string) {
	q.sb.WriteString(s)
}

func (q *queryBuilder) arg(v any) string {
	q.args = append(q.args, v)
	return "$" + strconv.Itoa(len(q.args))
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
	var limit *int
	if p.Limit != nil {
		if *p.Limit < 0 {
			return oci.ErrorSeq[oci.Descriptor](fmt.Errorf("tag history limit must not be negative"))
		}
		l := *p.Limit
		limit = &l
	}
	if p.Digest != "" {
		if err := p.Digest.Validate(); err != nil {
			return oci.ErrorSeq[oci.Descriptor](oci.ErrDigestInvalid)
		}
	}
	var result []oci.Descriptor
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		var qb queryBuilder
		qb.write(`SELECT digest, media_type, size, artifact_type, event_type, created_at FROM tag_history WHERE repository_id = `)
		qb.write(qb.arg(id))
		qb.write(` AND tag = `)
		qb.write(qb.arg(tag))
		if !p.Before.IsZero() {
			qb.write(` AND created_at < `)
			qb.write(qb.arg(p.Before.UnixNano()))
		}
		if !p.Since.IsZero() {
			qb.write(` AND created_at > `)
			qb.write(qb.arg(p.Since.UnixNano()))
		}
		if p.Digest != "" {
			qb.write(` AND digest = `)
			qb.write(qb.arg(p.Digest.String()))
		}
		qb.write(` ORDER BY created_at DESC LIMIT `)
		qb.write(qb.arg(limit))

		rows, err := tx.Query(ctx, qb.sb.String(), qb.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d, mt, at, ev string
			var sz, createdAt int64
			if err := rows.Scan(&d, &mt, &sz, &at, &ev, &createdAt); err != nil {
				return err
			}
			result = append(result, oci.Descriptor{
				Digest:       oci.Digest(d),
				MediaType:    mt,
				Size:         sz,
				ArtifactType: at,
				Annotations: map[string]string{
					oci.TagHistoryEventAnnotation:     ev,
					oci.TagHistoryTimestampAnnotation: time.Unix(0, createdAt).UTC().Format(time.RFC3339Nano),
				},
			})
		}
		return rows.Err()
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

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

var queryAnnotationKeys = []string{
	"org.opencontainers.image.title",
	"org.opencontainers.image.description",
	"org.ohseeeye.npm.package",
	"org.ohseeeye.go.module",
	"org.ohseeeye.cargo.crate",
	"org.ohseeeye.nuget.id",
	"org.ohseeeye.composer.package",
	"org.ohseeeye.maven.group_id",
	"org.ohseeeye.maven.artifact_id",
	"org.ohseeeye.rubygems.gem",
	"org.ohseeeye.generic.package",
	"org.ohseeeye.apt.package",
	"org.ohseeeye.git.repo",
}

func matchRepoQuery(summary storage.RepositorySummary, queryLower string) bool {
	if strings.Contains(strings.ToLower(summary.Name), queryLower) {
		return true
	}
	for _, k := range queryAnnotationKeys {
		if v := summary.Annotations[k]; v != "" && strings.Contains(strings.ToLower(v), queryLower) {
			return true
		}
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

	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		var qb queryBuilder
		qb.write(`SELECT id, name, created_at FROM repository WHERE name > `)
		qb.write(qb.arg(p.StartAfter))

		if p.Prefix != "" {
			qb.write(` AND name >= `)
			qb.write(qb.arg(p.Prefix))
			if upper, ok := prefixUpperBound(p.Prefix); ok {
				qb.write(` AND name < `)
				qb.write(qb.arg(upper))
			}
		}
		if len(p.ArtifactTypes) > 0 {
			qb.write(` AND EXISTS (SELECT 1 FROM tag t JOIN manifests m ON m.repository_id = t.repository_id AND m.digest = t.digest WHERE t.repository_id = repository.id AND m.artifact_type = ANY(`)
			qb.write(qb.arg(p.ArtifactTypes))
			qb.write(`::text[]))`)
		}
		if len(p.Annotations) > 0 {
			qb.write(` AND EXISTS (SELECT 1 FROM tag t WHERE t.repository_id = repository.id`)
			for _, k := range sortedMapKeys(p.Annotations) {
				v := p.Annotations[k]
				if v == "" {
					qb.write(` AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id = t.repository_id AND ma.manifest = t.digest AND ma.annotation_key = `)
					qb.write(qb.arg(k))
					qb.write(`)`)
				} else {
					qb.write(` AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id = t.repository_id AND ma.manifest = t.digest AND ma.annotation_key = `)
					qb.write(qb.arg(k))
					qb.write(` AND ma.annotation_value = `)
					qb.write(qb.arg(v))
					qb.write(`)`)
				}
			}
			qb.write(`)`)
		}
		qb.write(` ORDER BY name ASC`)
		if p.Limit > 0 && queryLower == "" {
			qb.write(` LIMIT `)
			qb.write(qb.arg(p.Limit))
		}

		rows, err := tx.Query(ctx, qb.sb.String(), qb.args...)
		if err != nil {
			return err
		}
		var candidates []repoRow
		for rows.Next() {
			var rr repoRow
			if err := rows.Scan(&rr.id, &rr.name, &rr.createdAt); err != nil {
				rows.Close()
				return err
			}
			if storage.IsInternalRepo(rr.name) || storage.IsStagingRepo(rr.name) {
				continue
			}
			if p.Prefix != "" && !strings.HasPrefix(rr.name, p.Prefix) {
				continue
			}
			candidates = append(candidates, rr)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		const catalogBatchSize = 500
		type repoMeta struct {
			tagCount      int
			updatedAt     time.Time
			artifactTypes []string
			annotations   map[string]string
		}
		metaByID := make(map[int64]*repoMeta, len(candidates))
		for start := 0; start < len(candidates); start += catalogBatchSize {
			end := min(start+catalogBatchSize, len(candidates))
			chunk := candidates[start:end]
			ids := make([]int64, len(chunk))
			for i, c := range chunk {
				ids[i] = c.id
			}

			// Batched query 1: tag count, max(created_at), and distinct artifact types.
			r1, err := tx.Query(ctx,
				`SELECT t.repository_id, count(*), COALESCE(MAX(t.created_at), 0),
				        COALESCE(array_agg(DISTINCT m.artifact_type ORDER BY m.artifact_type) FILTER (WHERE m.artifact_type <> ''), '{}')
				 FROM tag t
				 LEFT JOIN manifests m ON m.repository_id = t.repository_id AND m.digest = t.digest
				 WHERE t.repository_id = ANY($1::bigint[])
				 GROUP BY t.repository_id`, ids)
			if err != nil {
				return err
			}
			for r1.Next() {
				var rid, tagCount, latestNano int64
				var types []string
				if err := r1.Scan(&rid, &tagCount, &latestNano, &types); err != nil {
					r1.Close()
					return err
				}
				rm := &repoMeta{
					tagCount: int(tagCount),
				}
				if latestNano > 0 {
					rm.updatedAt = time.Unix(0, latestNano).UTC()
				}
				if len(types) > 0 {
					slices.Sort(types)
					rm.artifactTypes = types
				}
				metaByID[rid] = rm
			}
			if err := r1.Err(); err != nil {
				r1.Close()
				return err
			}
			r1.Close()

			// Batched query 2: annotations of each repository's newest tag.
			r2, err := tx.Query(ctx,
				`WITH latest AS (
					SELECT repository_id, digest,
					       ROW_NUMBER() OVER (PARTITION BY repository_id ORDER BY created_at DESC, name DESC) AS rn
					FROM tag
					WHERE repository_id = ANY($1::bigint[])
				)
				SELECT l.repository_id, ma.annotation_key, ma.annotation_value
				FROM latest l
				JOIN manifest_annotations ma
				  ON ma.repository_id = l.repository_id AND ma.manifest = l.digest
				WHERE l.rn = 1`, ids)
			if err != nil {
				return err
			}
			for r2.Next() {
				var rid int64
				var k, v string
				if err := r2.Scan(&rid, &k, &v); err != nil {
					r2.Close()
					return err
				}
				rm := metaByID[rid]
				if rm == nil {
					rm = &repoMeta{}
					metaByID[rid] = rm
				}
				if rm.annotations == nil {
					rm.annotations = make(map[string]string)
				}
				rm.annotations[k] = v
			}
			if err := r2.Err(); err != nil {
				r2.Close()
				return err
			}
			r2.Close()
		}

		for _, cand := range candidates {
			summary := storage.RepositorySummary{Name: cand.name}
			if rm := metaByID[cand.id]; rm != nil {
				summary.TagCount = rm.tagCount
				summary.UpdatedAt = rm.updatedAt
				summary.ArtifactTypes = rm.artifactTypes
				summary.Annotations = rm.annotations
			}
			if summary.UpdatedAt.IsZero() && cand.createdAt > 0 {
				summary.UpdatedAt = time.Unix(0, cand.createdAt).UTC()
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
	var limit *int
	if p.Limit != nil {
		if *p.Limit < 0 {
			return oci.ErrorSeq[oci.Descriptor](fmt.Errorf("manifest search limit must not be negative"))
		}
		l := *p.Limit
		limit = &l
	}
	if p.Cursor != nil {
		if err := p.Cursor.Digest.Validate(); err != nil {
			return oci.ErrorSeq[oci.Descriptor](fmt.Errorf("invalid cursor digest: %w", oci.ErrDigestInvalid))
		}
	}
	if limit != nil && *limit == 0 {
		return snapshot(ctx, []oci.Descriptor{}, nil)
	}

	type manifestRow struct {
		desc      oci.Descriptor
		createdAt int64
	}

	var result []oci.Descriptor
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}

		var qb queryBuilder
		qb.write(`SELECT m.digest, m.media_type, b.size, m.artifact_type, m.created_at FROM manifests m JOIN blobs b USING(digest) WHERE m.repository_id = `)
		qb.write(qb.arg(id))

		if p.Tagged != nil {
			if *p.Tagged {
				qb.write(` AND EXISTS (SELECT 1 FROM tag t WHERE t.repository_id = m.repository_id AND t.digest = m.digest)`)
			} else {
				qb.write(` AND NOT EXISTS (SELECT 1 FROM tag t WHERE t.repository_id = m.repository_id AND t.digest = m.digest)`)
			}
		}
		if p.TagPrefix != "" {
			qb.write(` AND EXISTS (SELECT 1 FROM tag t WHERE t.repository_id = m.repository_id AND t.digest = m.digest AND starts_with(t.name, `)
			qb.write(qb.arg(p.TagPrefix))
			qb.write(`))`)
		}
		if len(p.ArtifactTypes) > 0 {
			qb.write(` AND m.artifact_type = ANY(`)
			qb.write(qb.arg(p.ArtifactTypes))
			qb.write(`::text[])`)
		}
		if len(p.MediaTypes) > 0 {
			qb.write(` AND m.media_type = ANY(`)
			qb.write(qb.arg(p.MediaTypes))
			qb.write(`::text[])`)
		}
		if len(p.Annotations) > 0 {
			for _, k := range sortedMapKeys(p.Annotations) {
				v := p.Annotations[k]
				if v == "" {
					qb.write(` AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id = m.repository_id AND ma.manifest = m.digest AND ma.annotation_key = `)
					qb.write(qb.arg(k))
					qb.write(`)`)
				} else {
					qb.write(` AND EXISTS (SELECT 1 FROM manifest_annotations ma WHERE ma.repository_id = m.repository_id AND ma.manifest = m.digest AND ma.annotation_key = `)
					qb.write(qb.arg(k))
					qb.write(` AND ma.annotation_value = `)
					qb.write(qb.arg(v))
					qb.write(`)`)
				}
			}
		}
		if !p.Since.IsZero() {
			qb.write(` AND m.created_at > `)
			qb.write(qb.arg(p.Since.UnixNano()))
		}
		if !p.Before.IsZero() {
			qb.write(` AND m.created_at < `)
			qb.write(qb.arg(p.Before.UnixNano()))
		}
		if p.Cursor != nil {
			tsNano := p.Cursor.Timestamp.UnixNano()
			tsArg := qb.arg(tsNano)
			qb.write(` AND (m.created_at < `)
			qb.write(tsArg)
			qb.write(` OR (m.created_at = `)
			qb.write(tsArg)
			qb.write(` AND m.digest > `)
			qb.write(qb.arg(p.Cursor.Digest.String()))
			qb.write(`))`)
		}
		qb.write(` ORDER BY m.created_at DESC, m.digest ASC LIMIT `)
		qb.write(qb.arg(limit))

		rows, err := tx.Query(ctx, qb.sb.String(), qb.args...)
		if err != nil {
			return err
		}
		var matched []manifestRow
		for rows.Next() {
			var d, mt, at string
			var sz, createdAt int64
			if err := rows.Scan(&d, &mt, &sz, &at, &createdAt); err != nil {
				rows.Close()
				return err
			}
			matched = append(matched, manifestRow{
				desc: oci.Descriptor{
					Digest:       oci.Digest(d),
					MediaType:    mt,
					Size:         sz,
					ArtifactType: at,
				},
				createdAt: createdAt,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		if len(matched) == 0 {
			return nil
		}

		digests := make([]string, len(matched))
		annByDigest := make(map[string]map[string]string, len(matched))
		tagsByDigest := make(map[string][]string, len(matched))
		for i, row := range matched {
			d := row.desc.Digest.String()
			digests[i] = d
			annByDigest[d] = make(map[string]string, 2)
		}

		annRows, err := tx.Query(ctx,
			`SELECT manifest, annotation_key, annotation_value
			 FROM manifest_annotations
			 WHERE repository_id = $1 AND manifest = ANY($2::text[])`,
			id, digests)
		if err != nil {
			return err
		}
		for annRows.Next() {
			var m, k, v string
			if err := annRows.Scan(&m, &k, &v); err != nil {
				annRows.Close()
				return err
			}
			if ann := annByDigest[m]; ann != nil {
				ann[k] = v
			}
		}
		if err := annRows.Err(); err != nil {
			annRows.Close()
			return err
		}
		annRows.Close()

		tagRows, err := tx.Query(ctx,
			`SELECT digest, name
			 FROM tag
			 WHERE repository_id = $1 AND digest = ANY($2::text[])
			 ORDER BY name ASC`,
			id, digests)
		if err != nil {
			return err
		}
		for tagRows.Next() {
			var d, name string
			if err := tagRows.Scan(&d, &name); err != nil {
				tagRows.Close()
				return err
			}
			tagsByDigest[d] = append(tagsByDigest[d], name)
		}
		if err := tagRows.Err(); err != nil {
			tagRows.Close()
			return err
		}
		tagRows.Close()

		result = make([]oci.Descriptor, len(matched))
		for i, row := range matched {
			desc := row.desc
			d := desc.Digest.String()
			ann := annByDigest[d]
			ann[storage.ManifestTimestampAnnotation] = time.Unix(0, row.createdAt).UTC().Format(time.RFC3339Nano)
			if tags := tagsByDigest[d]; len(tags) > 0 {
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
