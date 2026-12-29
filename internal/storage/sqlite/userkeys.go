package sqlite

import (
	"context"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// ListUserKeys returns persisted SSH/GPG keys for username (or all keys when
// username is empty), ordered newest-first.
func (r *Registry) ListUserKeys(ctx context.Context, username string) ([]storage.UserKey, error) {
	var out []storage.UserKey
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		query := "SELECT id, username, kind, name, fingerprint, public_key, created_at FROM user_keys"
		var args []any
		if username != "" {
			query += " WHERE username = ?"
			args = append(args, username)
		}
		query += " ORDER BY created_at DESC, id ASC"
		return sqlitex.ExecuteTransient(conn, query, &sqlitex.ExecOptions{
			Args: args,
			ResultFunc: func(stmt *sqlite.Stmt) error {
				out = append(out, storage.UserKey{
					ID:          stmt.ColumnText(0),
					Username:    stmt.ColumnText(1),
					Kind:        stmt.ColumnText(2),
					Name:        stmt.ColumnText(3),
					Fingerprint: stmt.ColumnText(4),
					PublicKey:   stmt.ColumnText(5),
					CreatedAt:   time.Unix(0, stmt.ColumnInt64(6)).UTC(),
				})
				return nil
			},
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AddUserKey inserts a new user key, returning [storage.ErrDuplicateUserKey] on
// a (kind, fingerprint) uniqueness violation.
func (r *Registry) AddUserKey(ctx context.Context, key storage.UserKey) (storage.UserKey, error) {
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO user_keys (id, username, kind, name, fingerprint, public_key, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					key.ID,
					key.Username,
					key.Kind,
					key.Name,
					key.Fingerprint,
					key.PublicKey,
					key.CreatedAt.UnixNano(),
				},
			})
	})
	if err != nil {
		if sqlite.ErrCode(err) == sqlite.ResultConstraintUnique || strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return storage.UserKey{}, storage.ErrDuplicateUserKey
		}
		return storage.UserKey{}, err
	}
	return key, nil
}

// DeleteUserKey deletes key id owned by username (or any owner when username is "").
func (r *Registry) DeleteUserKey(ctx context.Context, username, id string) error {
	var deleted int
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var err error
		if username != "" {
			err = sqlitex.ExecuteTransient(conn,
				"DELETE FROM user_keys WHERE id = ? AND username = ?",
				&sqlitex.ExecOptions{Args: []any{id, username}})
		} else {
			err = sqlitex.ExecuteTransient(conn,
				"DELETE FROM user_keys WHERE id = ?",
				&sqlitex.ExecOptions{Args: []any{id}})
		}
		if err != nil {
			return err
		}
		deleted = conn.Changes()
		return nil
	})
	if err != nil {
		return err
	}
	if deleted == 0 {
		return storage.ErrUserKeyNotFound
	}
	return nil
}
