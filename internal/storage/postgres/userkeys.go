package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/cairn/internal/storage"
)

// ListUserKeys returns persisted SSH/GPG keys for owner within the namespace
// attached to ctx (or all keys in that namespace when owner is empty), ordered
// newest-first.
func (r *Registry) ListUserKeys(ctx context.Context, owner string) ([]storage.UserKey, error) {
	ns := storage.NamespaceFromContext(ctx)
	var out []storage.UserKey
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		var qb queryBuilder
		qb.write("SELECT id, namespace, user_id, username, kind, name, fingerprint, public_key, created_at FROM user_keys WHERE namespace = ")
		qb.write(qb.arg(ns))
		if owner != "" {
			o := qb.arg(owner)
			qb.write(" AND (user_id = " + o + " OR (user_id = '' AND username = " + o + "))")
		}
		qb.write(" ORDER BY created_at DESC, id ASC")
		rows, err := tx.Query(ctx, qb.sb.String(), qb.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k storage.UserKey
			var createdAt int64
			if err := rows.Scan(&k.ID, &k.Namespace, &k.UserID, &k.Username, &k.Kind, &k.Name, &k.Fingerprint, &k.PublicKey, &createdAt); err != nil {
				return err
			}
			k.CreatedAt = time.Unix(0, createdAt).UTC()
			out = append(out, k)
		}
		return rows.Err()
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
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO user_keys (id, namespace, user_id, username, kind, name, fingerprint, public_key, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			key.ID, key.Namespace, key.UserID, key.Username, key.Kind,
			key.Name, key.Fingerprint, key.PublicKey, key.CreatedAt.UnixNano())
		return err
	})
	if err != nil {
		if isUniqueViolation(err) {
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
	var deleted int64
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		if owner != "" {
			tag, err := tx.Exec(ctx,
				"DELETE FROM user_keys WHERE namespace = $1 AND id = $2 AND (user_id = $3 OR (user_id = '' AND username = $3))",
				ns, id, owner)
			if err != nil {
				return err
			}
			deleted = tag.RowsAffected()
			return nil
		}
		tag, err := tx.Exec(ctx, "DELETE FROM user_keys WHERE namespace = $1 AND id = $2", ns, id)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected()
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
