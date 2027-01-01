package sqlite

import (
	"context"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

const migrateV1ToV2SQL = `
CREATE TABLE user_keys_v2 (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ssh', 'gpg')),
    name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(namespace, kind, fingerprint)
);
INSERT INTO user_keys_v2 (id, namespace, user_id, username, kind, name, fingerprint, public_key, created_at)
SELECT id, '', username, username, kind, name, fingerprint, public_key, created_at FROM user_keys;
DROP TABLE user_keys;
ALTER TABLE user_keys_v2 RENAME TO user_keys;
CREATE INDEX user_keys_ns_user ON user_keys(namespace, user_id, created_at DESC);
CREATE INDEX user_keys_username ON user_keys(namespace, username, created_at DESC);
PRAGMA user_version = 2;
`

func migrateV1ToV2(conn *sqlite.Conn) error {
	return sqlitex.ExecuteScript(conn, migrateV1ToV2SQL, nil)
}

// ListUserKeys returns persisted SSH/GPG keys for owner within the namespace
// attached to ctx (or all keys in that namespace when owner is empty), ordered
// newest-first.
func (r *Registry) ListUserKeys(ctx context.Context, owner string) ([]storage.UserKey, error) {
	ns := storage.NamespaceFromContext(ctx)
	var out []storage.UserKey
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		query := "SELECT id, namespace, user_id, username, kind, name, fingerprint, public_key, created_at FROM user_keys WHERE namespace = ?"
		args := []any{ns}
		if owner != "" {
			query += " AND (user_id = ? OR (user_id = '' AND username = ?))"
			args = append(args, owner, owner)
		}
		query += " ORDER BY created_at DESC, id ASC"
		return sqlitex.ExecuteTransient(conn, query, &sqlitex.ExecOptions{
			Args: args,
			ResultFunc: func(stmt *sqlite.Stmt) error {
				out = append(out, storage.UserKey{
					ID:          stmt.ColumnText(0),
					Namespace:   stmt.ColumnText(1),
					UserID:      stmt.ColumnText(2),
					Username:    stmt.ColumnText(3),
					Kind:        stmt.ColumnText(4),
					Name:        stmt.ColumnText(5),
					Fingerprint: stmt.ColumnText(6),
					PublicKey:   stmt.ColumnText(7),
					CreatedAt:   time.Unix(0, stmt.ColumnInt64(8)).UTC(),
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

// AddUserKey inserts a new user key scoped to (namespace, user_id), returning
// [storage.ErrDuplicateUserKey] on a (namespace, kind, fingerprint) violation.
func (r *Registry) AddUserKey(ctx context.Context, key storage.UserKey) (storage.UserKey, error) {
	if key.Namespace == "" {
		key.Namespace = storage.NamespaceFromContext(ctx)
	}
	if key.UserID == "" {
		key.UserID = key.Username
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO user_keys (id, namespace, user_id, username, kind, name, fingerprint, public_key, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					key.ID,
					key.Namespace,
					key.UserID,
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

// DeleteUserKey deletes key id owned by owner within ctx's namespace (or any
// owner within that namespace when owner is "").
func (r *Registry) DeleteUserKey(ctx context.Context, owner, id string) error {
	ns := storage.NamespaceFromContext(ctx)
	var deleted int
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var err error
		if owner != "" {
			err = sqlitex.ExecuteTransient(conn,
				"DELETE FROM user_keys WHERE namespace = ? AND id = ? AND (user_id = ? OR (user_id = '' AND username = ?))",
				&sqlitex.ExecOptions{Args: []any{ns, id, owner, owner}})
		} else {
			err = sqlitex.ExecuteTransient(conn,
				"DELETE FROM user_keys WHERE namespace = ? AND id = ?",
				&sqlitex.ExecOptions{Args: []any{ns, id}})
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
