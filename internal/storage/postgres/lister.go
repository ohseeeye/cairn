package postgres

import (
	"context"
	"iter"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/oci"
)

func snapshot[T any](ctx context.Context, values []T, err error) iter.Seq2[T, error] {
	if err != nil {
		return oci.ErrorSeq[T](err)
	}
	return func(yield func(T, error) bool) {
		for _, value := range values {
			if err := ctx.Err(); err != nil {
				var zero T
				yield(zero, err)
				return
			}
			if !yield(value, nil) {
				return
			}
		}
	}
}

// Repositories returns repository names in lexical order after startAfter.
func (r *Registry) Repositories(ctx context.Context, startAfter string) iter.Seq2[string, error] {
	var result []string
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT name FROM repository WHERE name > $1 ORDER BY name ASC", startAfter)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			result = append(result, name)
		}
		return rows.Err()
	})
	return snapshot(ctx, result, err)
}

// Tags returns tags in lexical order with optional pagination.
func (r *Registry) Tags(ctx context.Context, repo string, params *oci.TagsParameters) iter.Seq2[string, error] {
	var result []string
	start := ""
	var limit *int
	if params != nil {
		start = params.StartAfter
		if params.Limit > 0 {
			l := params.Limit
			limit = &l
		}
	}
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT name FROM tag WHERE repository_id = $1 AND name > $2 ORDER BY name ASC LIMIT $3", id, start, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			result = append(result, name)
		}
		return rows.Err()
	})
	return snapshot(ctx, result, err)
}

// Referrers returns manifests whose subject is digest, ordered by digest.
func (r *Registry) Referrers(ctx context.Context, repo string, digest oci.Digest, params *oci.ReferrersParameters) iter.Seq2[oci.Descriptor, error] {
	if err := digest.Validate(); err != nil {
		return oci.ErrorSeq[oci.Descriptor](oci.ErrDigestInvalid)
	}
	var result []oci.Descriptor
	artifactType := ""
	if params != nil {
		artifactType = params.ArtifactType
	}
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx,
			`SELECT m.digest, m.media_type, b.size, m.artifact_type
			 FROM manifests m
			 JOIN blobs b USING(digest)
			 WHERE m.repository_id = $1 AND m.subject = $2 AND ($3 = '' OR m.artifact_type = $3)
			 ORDER BY m.digest ASC`,
			id, digest.String(), artifactType)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d, mt, at string
			var sz int64
			if err := rows.Scan(&d, &mt, &sz, &at); err != nil {
				rows.Close()
				return err
			}
			result = append(result, oci.Descriptor{
				Digest:       oci.Digest(d),
				MediaType:    mt,
				Size:         sz,
				ArtifactType: at,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		if len(result) == 0 {
			return nil
		}
		digests := make([]string, len(result))
		idxByDigest := make(map[string]int, len(result))
		for i, desc := range result {
			digests[i] = desc.Digest.String()
			idxByDigest[digests[i]] = i
		}
		annRows, err := tx.Query(ctx,
			`SELECT manifest, annotation_key, annotation_value
			 FROM manifest_annotations
			 WHERE repository_id = $1 AND manifest = ANY($2::text[])`,
			id, digests)
		if err != nil {
			return err
		}
		defer annRows.Close()
		for annRows.Next() {
			var m, k, v string
			if err := annRows.Scan(&m, &k, &v); err != nil {
				return err
			}
			if idx, ok := idxByDigest[m]; ok {
				if result[idx].Annotations == nil {
					result[idx].Annotations = make(map[string]string)
				}
				result[idx].Annotations[k] = v
			}
		}
		return annRows.Err()
	})
	return snapshot(ctx, result, err)
}
