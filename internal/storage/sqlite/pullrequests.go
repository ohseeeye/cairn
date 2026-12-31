package sqlite

import (
	"context"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

func scanPullRequest(stmt *sqlite.Stmt) storage.PullRequest {
	pr := storage.PullRequest{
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
		pr.MergedAt = &t
	}
	if stmt.ColumnType(16) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(16)).UTC()
		pr.ClosedAt = &t
	}
	return pr
}

const prSelectCols = `repo, number, title, description, author, source_branch, target_branch, state, base_sha, head_sha, merge_sha, merge_method, merged_by, created_at, updated_at, merged_at, closed_at`

// ListPullRequests returns pull requests for repo filtered by optional state,
// ordered newest number first.
func (r *Registry) ListPullRequests(ctx context.Context, repo, state string) ([]storage.PullRequest, error) {
	var out []storage.PullRequest
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		query := "SELECT " + prSelectCols + " FROM pull_requests WHERE 1=1"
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
				out = append(out, scanPullRequest(stmt))
				return nil
			},
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetPullRequest returns a single pull request by (repo, number).
func (r *Registry) GetPullRequest(ctx context.Context, repo string, number int) (*storage.PullRequest, error) {
	var found *storage.PullRequest
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"SELECT "+prSelectCols+" FROM pull_requests WHERE repo = ? AND number = ?",
			&sqlitex.ExecOptions{
				Args: []any{repo, number},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					pr := scanPullRequest(stmt)
					found = &pr
					return nil
				},
			})
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, storage.ErrPullRequestNotFound
	}
	return found, nil
}

// CreatePullRequest allocates the next sequential per-repo PR number and inserts pr.
func (r *Registry) CreatePullRequest(ctx context.Context, pr storage.PullRequest) (storage.PullRequest, error) {
	now := time.Now().UTC()
	if pr.CreatedAt.IsZero() {
		pr.CreatedAt = now
	}
	if pr.UpdatedAt.IsZero() {
		pr.UpdatedAt = now
	}
	if pr.State == "" {
		pr.State = storage.PRStateOpen
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var maxNum int
		if err := sqlitex.ExecuteTransient(conn,
			"SELECT COALESCE(MAX(number), 0) FROM pull_requests WHERE repo = ?",
			&sqlitex.ExecOptions{
				Args: []any{pr.Repo},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					maxNum = stmt.ColumnInt(0)
					return nil
				},
			}); err != nil {
			return err
		}
		pr.Number = maxNum + 1
		var mergedAt, closedAt any
		if pr.MergedAt != nil {
			mergedAt = pr.MergedAt.UnixNano()
		}
		if pr.ClosedAt != nil {
			closedAt = pr.ClosedAt.UnixNano()
		}
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO pull_requests (`+prSelectCols+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					pr.Repo, pr.Number, pr.Title, pr.Description, pr.Author,
					pr.SourceBranch, pr.TargetBranch, pr.State, pr.BaseSHA, pr.HeadSHA,
					pr.MergeSHA, pr.MergeMethod, pr.MergedBy,
					pr.CreatedAt.UnixNano(), pr.UpdatedAt.UnixNano(), mergedAt, closedAt,
				},
			})
	})
	if err != nil {
		return storage.PullRequest{}, err
	}
	return pr, nil
}

// UpdatePullRequest persists updated fields for an existing pull request.
func (r *Registry) UpdatePullRequest(ctx context.Context, pr storage.PullRequest) error {
	if pr.UpdatedAt.IsZero() {
		pr.UpdatedAt = time.Now().UTC()
	}
	var mergedAt, closedAt any
	if pr.MergedAt != nil {
		mergedAt = pr.MergedAt.UnixNano()
	}
	if pr.ClosedAt != nil {
		closedAt = pr.ClosedAt.UnixNano()
	}
	var updated int
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		if err := sqlitex.ExecuteTransient(conn,
			`UPDATE pull_requests
			 SET title = ?, description = ?, state = ?, base_sha = ?, head_sha = ?,
			     merge_sha = ?, merge_method = ?, merged_by = ?, updated_at = ?,
			     merged_at = ?, closed_at = ?
			 WHERE repo = ? AND number = ?`,
			&sqlitex.ExecOptions{
				Args: []any{
					pr.Title, pr.Description, pr.State, pr.BaseSHA, pr.HeadSHA,
					pr.MergeSHA, pr.MergeMethod, pr.MergedBy, pr.UpdatedAt.UnixNano(),
					mergedAt, closedAt, pr.Repo, pr.Number,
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
		return storage.ErrPullRequestNotFound
	}
	return nil
}

// ListPRComments returns all comments on (repo, number) ordered oldest-first.
func (r *Registry) ListPRComments(ctx context.Context, repo string, number int) ([]storage.PRComment, error) {
	var out []storage.PRComment
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			`SELECT id, repo, pr_number, author, body, file_path, line, side, created_at
			 FROM pr_comments
			 WHERE repo = ? AND pr_number = ?
			 ORDER BY created_at ASC, id ASC`,
			&sqlitex.ExecOptions{
				Args: []any{repo, number},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					out = append(out, storage.PRComment{
						ID:        stmt.ColumnText(0),
						Repo:      stmt.ColumnText(1),
						PRNumber:  stmt.ColumnInt(2),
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

// AddPRComment inserts a comment on an existing pull request.
func (r *Registry) AddPRComment(ctx context.Context, comment storage.PRComment) (storage.PRComment, error) {
	if comment.CreatedAt.IsZero() {
		comment.CreatedAt = time.Now().UTC()
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var exists int
		if err := sqlitex.ExecuteTransient(conn,
			"SELECT 1 FROM pull_requests WHERE repo = ? AND number = ?",
			&sqlitex.ExecOptions{
				Args: []any{comment.Repo, comment.PRNumber},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					exists = 1
					return nil
				},
			}); err != nil {
			return err
		}
		if exists == 0 {
			return storage.ErrPullRequestNotFound
		}
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO pr_comments (id, repo, pr_number, author, body, file_path, line, side, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					comment.ID, comment.Repo, comment.PRNumber,
					comment.Author, comment.Body,
					comment.FilePath, comment.Line, comment.Side,
					comment.CreatedAt.UnixNano(),
				},
			})
	})
	if err != nil {
		return storage.PRComment{}, err
	}
	return comment, nil
}

// DeleteRepoPullRequests deletes all pull requests (and cascaded comments) for repo.
func (r *Registry) DeleteRepoPullRequests(ctx context.Context, repo string) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"DELETE FROM pull_requests WHERE repo = ?",
			&sqlitex.ExecOptions{Args: []any{repo}})
	})
}
