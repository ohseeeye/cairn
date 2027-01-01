package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// GetLabels returns all persisted labels for repo.
func (r *Registry) GetLabels(ctx context.Context, repo string) (map[string]string, error) {
	out := make(map[string]string)
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT label_key, label_value FROM repo_labels WHERE repo = $1", repo)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			out[k] = v
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// AllLabels returns all repository labels across the registry.
func (r *Registry) AllLabels(ctx context.Context) (map[string]map[string]string, error) {
	out := make(map[string]map[string]string)
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT repo, label_key, label_value FROM repo_labels")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var repo, k, v string
			if err := rows.Scan(&repo, &k, &v); err != nil {
				return err
			}
			kv := out[repo]
			if kv == nil {
				kv = make(map[string]string)
				out[repo] = kv
			}
			kv[k] = v
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetLabels upserts labels for repo atomically in a single transaction.
func (r *Registry) SetLabels(ctx context.Context, repo string, labels map[string]string) error {
	if len(labels) == 0 {
		return nil
	}
	now := time.Now().UnixNano()
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		for k, v := range labels {
			if _, err := tx.Exec(ctx,
				`INSERT INTO repo_labels (repo, label_key, label_value, updated_at)
				 VALUES ($1, $2, $3, $4)
				 ON CONFLICT(repo, label_key) DO UPDATE SET label_value = EXCLUDED.label_value, updated_at = EXCLUDED.updated_at`,
				repo, k, v, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteLabel removes a single label key from repo.
func (r *Registry) DeleteLabel(ctx context.Context, repo, key string) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM repo_labels WHERE repo = $1 AND label_key = $2", repo, key)
		return err
	})
}

// DeleteRepoLabels removes all labels associated with repo.
func (r *Registry) DeleteRepoLabels(ctx context.Context, repo string) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM repo_labels WHERE repo = $1", repo)
		return err
	})
}
