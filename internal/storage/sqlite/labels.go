package sqlite

import (
	"context"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// GetLabels returns all persisted labels for repo.
func (r *Registry) GetLabels(ctx context.Context, repo string) (map[string]string, error) {
	out := make(map[string]string)
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"SELECT label_key, label_value FROM repo_labels WHERE repo = ?",
			&sqlitex.ExecOptions{
				Args: []any{repo},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					out[stmt.ColumnText(0)] = stmt.ColumnText(1)
					return nil
				},
			})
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
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"SELECT repo, label_key, label_value FROM repo_labels",
			&sqlitex.ExecOptions{
				ResultFunc: func(stmt *sqlite.Stmt) error {
					repo := stmt.ColumnText(0)
					kv := out[repo]
					if kv == nil {
						kv = make(map[string]string)
						out[repo] = kv
					}
					kv[stmt.ColumnText(1)] = stmt.ColumnText(2)
					return nil
				},
			})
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
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		for k, v := range labels {
			if err := sqlitex.ExecuteTransient(conn,
				`INSERT INTO repo_labels (repo, label_key, label_value, updated_at)
				 VALUES (?, ?, ?, ?)
				 ON CONFLICT(repo, label_key) DO UPDATE SET label_value = excluded.label_value, updated_at = excluded.updated_at`,
				&sqlitex.ExecOptions{Args: []any{repo, k, v, now}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteLabel removes a single label key from repo.
func (r *Registry) DeleteLabel(ctx context.Context, repo, key string) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"DELETE FROM repo_labels WHERE repo = ? AND label_key = ?",
			&sqlitex.ExecOptions{Args: []any{repo, key}})
	})
}

// DeleteRepoLabels removes all labels associated with repo.
func (r *Registry) DeleteRepoLabels(ctx context.Context, repo string) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"DELETE FROM repo_labels WHERE repo = ?",
			&sqlitex.ExecOptions{Args: []any{repo}})
	})
}
