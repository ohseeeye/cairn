package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/cairn/internal/storage"
)

const prSelectCols = `repo, number, title, description, author, source_branch, target_branch, state, base_sha, head_sha, merge_sha, merge_method, merged_by, created_at, updated_at, merged_at, closed_at`

func scanPullRequest(row pgx.Row) (storage.PullRequest, error) {
	var pr storage.PullRequest
	var createdAt, updatedAt int64
	var mergedAt, closedAt *int64
	err := row.Scan(
		&pr.Repo, &pr.Number, &pr.Title, &pr.Description, &pr.Author,
		&pr.SourceBranch, &pr.TargetBranch, &pr.State, &pr.BaseSHA, &pr.HeadSHA,
		&pr.MergeSHA, &pr.MergeMethod, &pr.MergedBy,
		&createdAt, &updatedAt, &mergedAt, &closedAt,
	)
	if err != nil {
		return storage.PullRequest{}, err
	}
	pr.CreatedAt = time.Unix(0, createdAt).UTC()
	pr.UpdatedAt = time.Unix(0, updatedAt).UTC()
	if mergedAt != nil {
		t := time.Unix(0, *mergedAt).UTC()
		pr.MergedAt = &t
	}
	if closedAt != nil {
		t := time.Unix(0, *closedAt).UTC()
		pr.ClosedAt = &t
	}
	return pr, nil
}

// ListPullRequests returns pull requests for repo filtered by optional state,
// ordered newest number first.
func (r *Registry) ListPullRequests(ctx context.Context, repo, state string) ([]storage.PullRequest, error) {
	var out []storage.PullRequest
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		var qb queryBuilder
		qb.write("SELECT " + prSelectCols + " FROM pull_requests WHERE 1=1")
		if repo != "" {
			qb.write(" AND repo = ")
			qb.write(qb.arg(repo))
		}
		if state != "" {
			qb.write(" AND state = ")
			qb.write(qb.arg(state))
		}
		qb.write(" ORDER BY number DESC, repo ASC")
		rows, err := tx.Query(ctx, qb.sb.String(), qb.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			pr, err := scanPullRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, pr)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetPullRequest returns a single pull request by (repo, number).
func (r *Registry) GetPullRequest(ctx context.Context, repo string, number int) (*storage.PullRequest, error) {
	var found *storage.PullRequest
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		pr, err := scanPullRequest(tx.QueryRow(ctx,
			"SELECT "+prSelectCols+" FROM pull_requests WHERE repo = $1 AND number = $2",
			repo, number))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = &pr
		return nil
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
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('cairn_pr'), hashtext($1))", pr.Repo); err != nil {
			return err
		}
		var maxNum int
		if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(number), 0) FROM pull_requests WHERE repo = $1", pr.Repo).Scan(&maxNum); err != nil {
			return err
		}
		pr.Number = maxNum + 1
		var mergedAt, closedAt *int64
		if pr.MergedAt != nil {
			v := pr.MergedAt.UnixNano()
			mergedAt = &v
		}
		if pr.ClosedAt != nil {
			v := pr.ClosedAt.UnixNano()
			closedAt = &v
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO pull_requests (`+prSelectCols+`)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
			pr.Repo, pr.Number, pr.Title, pr.Description, pr.Author,
			pr.SourceBranch, pr.TargetBranch, pr.State, pr.BaseSHA, pr.HeadSHA,
			pr.MergeSHA, pr.MergeMethod, pr.MergedBy,
			pr.CreatedAt.UnixNano(), pr.UpdatedAt.UnixNano(), mergedAt, closedAt)
		return err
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
	var mergedAt, closedAt *int64
	if pr.MergedAt != nil {
		v := pr.MergedAt.UnixNano()
		mergedAt = &v
	}
	if pr.ClosedAt != nil {
		v := pr.ClosedAt.UnixNano()
		closedAt = &v
	}
	var updated int64
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE pull_requests
			 SET title = $1, description = $2, state = $3, base_sha = $4, head_sha = $5,
			     merge_sha = $6, merge_method = $7, merged_by = $8, updated_at = $9,
			     merged_at = $10, closed_at = $11
			 WHERE repo = $12 AND number = $13`,
			pr.Title, pr.Description, pr.State, pr.BaseSHA, pr.HeadSHA,
			pr.MergeSHA, pr.MergeMethod, pr.MergedBy, pr.UpdatedAt.UnixNano(),
			mergedAt, closedAt, pr.Repo, pr.Number)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected()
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
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id, repo, pr_number, author, body, file_path, line, side, created_at
			 FROM pr_comments
			 WHERE repo = $1 AND pr_number = $2
			 ORDER BY created_at ASC, id ASC`, repo, number)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c storage.PRComment
			var createdAt int64
			if err := rows.Scan(&c.ID, &c.Repo, &c.PRNumber, &c.Author, &c.Body, &c.FilePath, &c.Line, &c.Side, &createdAt); err != nil {
				return err
			}
			c.CreatedAt = time.Unix(0, createdAt).UTC()
			out = append(out, c)
		}
		return rows.Err()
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
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		var exists int
		err := tx.QueryRow(ctx, "SELECT 1 FROM pull_requests WHERE repo = $1 AND number = $2", comment.Repo, comment.PRNumber).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return storage.ErrPullRequestNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO pr_comments (id, repo, pr_number, author, body, file_path, line, side, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			comment.ID, comment.Repo, comment.PRNumber,
			comment.Author, comment.Body,
			comment.FilePath, comment.Line, comment.Side,
			comment.CreatedAt.UnixNano())
		return err
	})
	if err != nil {
		return storage.PRComment{}, err
	}
	return comment, nil
}

// DeleteRepoPullRequests deletes all pull requests (and cascaded comments) for repo.
func (r *Registry) DeleteRepoPullRequests(ctx context.Context, repo string) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM pull_requests WHERE repo = $1", repo)
		return err
	})
}
