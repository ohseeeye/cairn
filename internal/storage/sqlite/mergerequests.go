package sqlite

import (
	"context"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

func scanMergeRequest(stmt *sqlite.Stmt) storage.MergeRequest {
	mr := storage.MergeRequest{
		Repo:         stmt.ColumnText(0),
		Number:       stmt.ColumnInt(1),
		Title:        stmt.ColumnText(2),
		Description:  stmt.ColumnText(3),
		Author:       stmt.ColumnText(4),
		SourceBranch: stmt.ColumnText(5),
		TargetBranch: stmt.ColumnText(6),
		State:        stmt.ColumnText(7),
		BaseSHA:      stmt.ColumnText(8),
		HeadSHA:      stmt.ColumnText(9),
		MergeSHA:     stmt.ColumnText(10),
		MergeMethod:  stmt.ColumnText(11),
		MergedBy:     stmt.ColumnText(12),
		CreatedAt:    time.Unix(0, stmt.ColumnInt64(13)).UTC(),
		UpdatedAt:    time.Unix(0, stmt.ColumnInt64(14)).UTC(),
	}
	if stmt.ColumnType(15) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(15)).UTC()
		mr.MergedAt = &t
	}
	if stmt.ColumnType(16) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(16)).UTC()
		mr.ClosedAt = &t
	}
	return mr
}

const mrSelectCols = `repo, number, title, description, author, source_branch, target_branch, state, base_sha, head_sha, merge_sha, merge_method, merged_by, created_at, updated_at, merged_at, closed_at`

// ListMergeRequests returns merge requests for repo filtered by optional state,
// ordered newest number first.
func (r *Registry) ListMergeRequests(ctx context.Context, repo, state string) ([]storage.MergeRequest, error) {
	var out []storage.MergeRequest
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		query := "SELECT " + mrSelectCols + " FROM merge_requests WHERE 1=1"
		var args []any
		if repo != "" {
			query += " AND repo = ?"
			args = append(args, repo)
		}
		if state != "" {
			query += " AND state = ?"
			args = append(args, state)
		}
		query += " ORDER BY number DESC, repo ASC"
		return sqlitex.ExecuteTransient(conn, query, &sqlitex.ExecOptions{
			Args: args,
			ResultFunc: func(stmt *sqlite.Stmt) error {
				out = append(out, scanMergeRequest(stmt))
				return nil
			},
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetMergeRequest returns a single merge request by (repo, number).
func (r *Registry) GetMergeRequest(ctx context.Context, repo string, number int) (*storage.MergeRequest, error) {
	var found *storage.MergeRequest
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"SELECT "+mrSelectCols+" FROM merge_requests WHERE repo = ? AND number = ?",
			&sqlitex.ExecOptions{
				Args: []any{repo, number},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					mr := scanMergeRequest(stmt)
					found = &mr
					return nil
				},
			})
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, storage.ErrMergeRequestNotFound
	}
	return found, nil
}

// CreateMergeRequest allocates the next sequential per-repo MR number and inserts mr.
func (r *Registry) CreateMergeRequest(ctx context.Context, mr storage.MergeRequest) (storage.MergeRequest, error) {
	now := time.Now().UTC()
	if mr.CreatedAt.IsZero() {
		mr.CreatedAt = now
	}
	if mr.UpdatedAt.IsZero() {
		mr.UpdatedAt = now
	}
	if mr.State == "" {
		mr.State = storage.MRStateOpen
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var maxNum int
		if err := sqlitex.ExecuteTransient(conn,
			"SELECT COALESCE(MAX(number), 0) FROM merge_requests WHERE repo = ?",
			&sqlitex.ExecOptions{
				Args: []any{mr.Repo},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					maxNum = stmt.ColumnInt(0)
					return nil
				},
			}); err != nil {
			return err
		}
		mr.Number = maxNum + 1
		var mergedAt, closedAt any
		if mr.MergedAt != nil {
			mergedAt = mr.MergedAt.UnixNano()
		}
		if mr.ClosedAt != nil {
			closedAt = mr.ClosedAt.UnixNano()
		}
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO merge_requests (`+mrSelectCols+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					mr.Repo, mr.Number, mr.Title, mr.Description, mr.Author,
					mr.SourceBranch, mr.TargetBranch, mr.State, mr.BaseSHA, mr.HeadSHA,
					mr.MergeSHA, mr.MergeMethod, mr.MergedBy,
					mr.CreatedAt.UnixNano(), mr.UpdatedAt.UnixNano(), mergedAt, closedAt,
				},
			})
	})
	if err != nil {
		return storage.MergeRequest{}, err
	}
	return mr, nil
}

// UpdateMergeRequest persists updated fields for an existing merge request.
func (r *Registry) UpdateMergeRequest(ctx context.Context, mr storage.MergeRequest) error {
	if mr.UpdatedAt.IsZero() {
		mr.UpdatedAt = time.Now().UTC()
	}
	var mergedAt, closedAt any
	if mr.MergedAt != nil {
		mergedAt = mr.MergedAt.UnixNano()
	}
	if mr.ClosedAt != nil {
		closedAt = mr.ClosedAt.UnixNano()
	}
	var updated int
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		if err := sqlitex.ExecuteTransient(conn,
			`UPDATE merge_requests
			 SET title = ?, description = ?, state = ?, base_sha = ?, head_sha = ?,
			     merge_sha = ?, merge_method = ?, merged_by = ?, updated_at = ?,
			     merged_at = ?, closed_at = ?
			 WHERE repo = ? AND number = ?`,
			&sqlitex.ExecOptions{
				Args: []any{
					mr.Title, mr.Description, mr.State, mr.BaseSHA, mr.HeadSHA,
					mr.MergeSHA, mr.MergeMethod, mr.MergedBy, mr.UpdatedAt.UnixNano(),
					mergedAt, closedAt, mr.Repo, mr.Number,
				},
			}); err != nil {
			return err
		}
		updated = conn.Changes()
		return nil
	})
	if err != nil {
		return err
	}
	if updated == 0 {
		return storage.ErrMergeRequestNotFound
	}
	return nil
}

// ListMRComments returns all comments on (repo, number) ordered oldest-first.
func (r *Registry) ListMRComments(ctx context.Context, repo string, number int) ([]storage.MRComment, error) {
	var out []storage.MRComment
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			`SELECT id, repo, mr_number, author, body, file_path, line, side, created_at
			 FROM mr_comments
			 WHERE repo = ? AND mr_number = ?
			 ORDER BY created_at ASC, id ASC`,
			&sqlitex.ExecOptions{
				Args: []any{repo, number},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					out = append(out, storage.MRComment{
						ID:        stmt.ColumnText(0),
						Repo:      stmt.ColumnText(1),
						MRNumber:  stmt.ColumnInt(2),
						Author:    stmt.ColumnText(3),
						Body:      stmt.ColumnText(4),
						FilePath:  stmt.ColumnText(5),
						Line:      stmt.ColumnInt(6),
						Side:      stmt.ColumnText(7),
						CreatedAt: time.Unix(0, stmt.ColumnInt64(8)).UTC(),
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

// AddMRComment inserts a comment on an existing merge request.
func (r *Registry) AddMRComment(ctx context.Context, comment storage.MRComment) (storage.MRComment, error) {
	if comment.CreatedAt.IsZero() {
		comment.CreatedAt = time.Now().UTC()
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var exists int
		if err := sqlitex.ExecuteTransient(conn,
			"SELECT 1 FROM merge_requests WHERE repo = ? AND number = ?",
			&sqlitex.ExecOptions{
				Args: []any{comment.Repo, comment.MRNumber},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					exists = 1
					return nil
				},
			}); err != nil {
			return err
		}
		if exists == 0 {
			return storage.ErrMergeRequestNotFound
		}
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO mr_comments (id, repo, mr_number, author, body, file_path, line, side, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					comment.ID, comment.Repo, comment.MRNumber,
					comment.Author, comment.Body,
					comment.FilePath, comment.Line, comment.Side,
					comment.CreatedAt.UnixNano(),
				},
			})
	})
	if err != nil {
		return storage.MRComment{}, err
	}
	return comment, nil
}

// DeleteRepoMergeRequests deletes all merge requests (and cascaded comments) for repo.
func (r *Registry) DeleteRepoMergeRequests(ctx context.Context, repo string) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"DELETE FROM merge_requests WHERE repo = ?",
			&sqlitex.ExecOptions{Args: []any{repo}})
	})
}
