package sqlite

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

const ciRunSelectCols = `id, repo, number, event, ref, ref_name, target_branch, pr_number, commit_sha, trigger_user, status, release_tag, error_msg, created_at, started_at, finished_at`

func scanCIRun(stmt *sqlite.Stmt) storage.CIRun {
	run := storage.CIRun{
		ID:           stmt.ColumnText(0),
		Repo:         stmt.ColumnText(1),
		Number:       stmt.ColumnInt(2),
		Event:        stmt.ColumnText(3),
		Ref:          stmt.ColumnText(4),
		RefName:      stmt.ColumnText(5),
		TargetBranch: stmt.ColumnText(6),
		PRNumber:     stmt.ColumnInt(7),
		CommitSHA:    stmt.ColumnText(8),
		TriggerUser:  stmt.ColumnText(9),
		Status:       stmt.ColumnText(10),
		ReleaseTag:   stmt.ColumnText(11),
		Error:        stmt.ColumnText(12),
		CreatedAt:    time.Unix(0, stmt.ColumnInt64(13)).UTC(),
	}
	if stmt.ColumnType(14) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(14)).UTC()
		run.StartedAt = &t
	}
	if stmt.ColumnType(15) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(15)).UTC()
		run.FinishedAt = &t
	}
	return run
}

func scanCIJob(stmt *sqlite.Stmt) storage.CIJob {
	job := storage.CIJob{
		RunID:     stmt.ColumnText(0),
		Repo:      stmt.ColumnText(1),
		RunNumber: stmt.ColumnInt(2),
		Name:      stmt.ColumnText(3),
		Status:    stmt.ColumnText(4),
		ExitCode:  stmt.ColumnInt(5),
		Logs:      stmt.ColumnText(6),
	}
	if raw := stmt.ColumnText(7); raw != "" {
		_ = json.Unmarshal([]byte(raw), &job.Artifacts)
	}
	if stmt.ColumnType(8) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(8)).UTC()
		job.StartedAt = &t
	}
	if stmt.ColumnType(9) != sqlite.TypeNull {
		t := time.Unix(0, stmt.ColumnInt64(9)).UTC()
		job.FinishedAt = &t
	}
	return job
}

// ListCIRuns returns recent CI runs for repo ordered newest-first.
func (r *Registry) ListCIRuns(ctx context.Context, repo string, limit int) ([]storage.CIRun, error) {
	var out []storage.CIRun
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		query := "SELECT " + ciRunSelectCols + " FROM ci_runs"
		var args []any
		if repo != "" {
			query += " WHERE repo = ?"
			args = append(args, repo)
		}
		query += " ORDER BY number DESC, repo ASC"
		if limit > 0 {
			query += " LIMIT ?"
			args = append(args, limit)
		}
		return sqlitex.ExecuteTransient(conn, query, &sqlitex.ExecOptions{
			Args: args,
			ResultFunc: func(stmt *sqlite.Stmt) error {
				out = append(out, scanCIRun(stmt))
				return nil
			},
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetCIRun fetches a single CI run and its jobs.
func (r *Registry) GetCIRun(ctx context.Context, repo string, number int) (*storage.CIRun, []storage.CIJob, error) {
	var found *storage.CIRun
	var jobs []storage.CIJob
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		if err := sqlitex.ExecuteTransient(conn,
			"SELECT "+ciRunSelectCols+" FROM ci_runs WHERE repo = ? AND number = ?",
			&sqlitex.ExecOptions{
				Args: []any{repo, number},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					run := scanCIRun(stmt)
					found = &run
					return nil
				},
			}); err != nil {
			return err
		}
		if found == nil {
			return nil
		}
		return sqlitex.ExecuteTransient(conn,
			`SELECT run_id, repo, run_number, name, status, exit_code, logs, artifacts_json, started_at, finished_at
			 FROM ci_jobs
			 WHERE repo = ? AND run_number = ?
			 ORDER BY rowid ASC`,
			&sqlitex.ExecOptions{
				Args: []any{repo, number},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					jobs = append(jobs, scanCIJob(stmt))
					return nil
				},
			})
	})
	if err != nil {
		return nil, nil, err
	}
	if found == nil {
		return nil, nil, storage.ErrCIRunNotFound
	}
	return found, jobs, nil
}

// LatestCIRunForCommit returns the highest-numbered CI run for (repo, sha), or
// (nil, nil) if no run exists for that commit.
func (r *Registry) LatestCIRunForCommit(ctx context.Context, repo, sha string) (*storage.CIRun, error) {
	var found *storage.CIRun
	err := r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"SELECT "+ciRunSelectCols+" FROM ci_runs WHERE repo = ? AND commit_sha = ? ORDER BY number DESC LIMIT 1",
			&sqlitex.ExecOptions{
				Args: []any{repo, sha},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					run := scanCIRun(stmt)
					found = &run
					return nil
				},
			})
	})
	if err != nil {
		return nil, err
	}
	return found, nil
}

// CreateCIRun allocates the next sequential per-repo run number and persists
// the run and its initial jobs atomically.
func (r *Registry) CreateCIRun(ctx context.Context, run storage.CIRun, jobs []storage.CIJob) (storage.CIRun, error) {
	if run.CreatedAt.IsZero() {
		run.CreatedAt = time.Now().UTC()
	}
	if run.Status == "" {
		run.Status = storage.CIStatusQueued
	}
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		var maxNum int
		if err := sqlitex.ExecuteTransient(conn,
			"SELECT COALESCE(MAX(number), 0) FROM ci_runs WHERE repo = ?",
			&sqlitex.ExecOptions{
				Args: []any{run.Repo},
				ResultFunc: func(stmt *sqlite.Stmt) error {
					maxNum = stmt.ColumnInt(0)
					return nil
				},
			}); err != nil {
			return err
		}
		run.Number = maxNum + 1
		var startedAt, finishedAt any
		if run.StartedAt != nil {
			startedAt = run.StartedAt.UnixNano()
		}
		if run.FinishedAt != nil {
			finishedAt = run.FinishedAt.UnixNano()
		}
		if err := sqlitex.ExecuteTransient(conn,
			`INSERT INTO ci_runs (`+ciRunSelectCols+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					run.ID, run.Repo, run.Number, run.Event, run.Ref, run.RefName,
					run.TargetBranch, run.PRNumber, run.CommitSHA, run.TriggerUser,
					run.Status, run.ReleaseTag, run.Error, run.CreatedAt.UnixNano(),
					startedAt, finishedAt,
				},
			}); err != nil {
			return err
		}
		for _, j := range jobs {
			if j.Status == "" {
				j.Status = storage.CIStatusQueued
			}
			artJSON := ""
			if len(j.Artifacts) > 0 {
				if b, err := json.Marshal(j.Artifacts); err == nil {
					artJSON = string(b)
				}
			}
			var jStart, jFinish any
			if j.StartedAt != nil {
				jStart = j.StartedAt.UnixNano()
			}
			if j.FinishedAt != nil {
				jFinish = j.FinishedAt.UnixNano()
			}
			if err := sqlitex.ExecuteTransient(conn,
				`INSERT INTO ci_jobs (run_id, repo, run_number, name, status, exit_code, logs, artifacts_json, started_at, finished_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				&sqlitex.ExecOptions{
					Args: []any{
						run.ID, run.Repo, run.Number, j.Name, j.Status, j.ExitCode,
						j.Logs, artJSON, jStart, jFinish,
					},
				}); err != nil {
				return err
			}
		}
		// Keep SQLite CI history bounded per repo by pruning oldest finished runs.
		const maxSQLiteCIRunsPerRepo = 200
		if err := sqlitex.ExecuteTransient(conn,
			`DELETE FROM ci_runs
			 WHERE repo = ?
			   AND status NOT IN (?, ?)
			   AND number NOT IN (
			     SELECT number FROM ci_runs WHERE repo = ? ORDER BY number DESC LIMIT ?
			   )`,
			&sqlitex.ExecOptions{
				Args: []any{run.Repo, storage.CIStatusQueued, storage.CIStatusRunning, run.Repo, maxSQLiteCIRunsPerRepo},
			}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return storage.CIRun{}, err
	}
	return run, nil
}

// UpdateCIRun updates status, timestamps, release tag, and error on an existing run.
func (r *Registry) UpdateCIRun(ctx context.Context, run storage.CIRun) error {
	var startedAt, finishedAt any
	if run.StartedAt != nil {
		startedAt = run.StartedAt.UnixNano()
	}
	if run.FinishedAt != nil {
		finishedAt = run.FinishedAt.UnixNano()
	}
	var updated int
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		if err := sqlitex.ExecuteTransient(conn,
			`UPDATE ci_runs
			 SET status = ?, release_tag = ?, error_msg = ?, started_at = ?, finished_at = ?
			 WHERE repo = ? AND number = ?`,
			&sqlitex.ExecOptions{
				Args: []any{
					run.Status, run.ReleaseTag, run.Error, startedAt, finishedAt,
					run.Repo, run.Number,
				},
			}); err != nil {
			return err
		}
		updated = conn.Changes()
		// Keep SQLite CI history bounded per repo by pruning oldest finished runs.
		const maxSQLiteCIRunsPerRepo = 200
		if err := sqlitex.ExecuteTransient(conn,
			`DELETE FROM ci_runs
			 WHERE repo = ?
			   AND status NOT IN (?, ?)
			   AND number NOT IN (
			     SELECT number FROM ci_runs WHERE repo = ? ORDER BY number DESC LIMIT ?
			   )`,
			&sqlitex.ExecOptions{
				Args: []any{run.Repo, storage.CIStatusQueued, storage.CIStatusRunning, run.Repo, maxSQLiteCIRunsPerRepo},
			}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if updated == 0 {
		return storage.ErrCIRunNotFound
	}
	return nil
}

// UpdateCIJob upserts a single job's status, exit code, logs, artifacts, and timestamps.
func (r *Registry) UpdateCIJob(ctx context.Context, job storage.CIJob) error {
	artJSON := ""
	if len(job.Artifacts) > 0 {
		if b, err := json.Marshal(job.Artifacts); err == nil {
			artJSON = string(b)
		}
	}
	var startedAt, finishedAt any
	if job.StartedAt != nil {
		startedAt = job.StartedAt.UnixNano()
	}
	if job.FinishedAt != nil {
		finishedAt = job.FinishedAt.UnixNano()
	}
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			`INSERT INTO ci_jobs (run_id, repo, run_number, name, status, exit_code, logs, artifacts_json, started_at, finished_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(repo, run_number, name) DO UPDATE SET
			   status = excluded.status,
			   exit_code = excluded.exit_code,
			   logs = excluded.logs,
			   artifacts_json = excluded.artifacts_json,
			   started_at = excluded.started_at,
			   finished_at = excluded.finished_at`,
			&sqlitex.ExecOptions{
				Args: []any{
					job.RunID, job.Repo, job.RunNumber, job.Name, job.Status,
					job.ExitCode, job.Logs, artJSON, startedAt, finishedAt,
				},
			})
	})
}

// FailIncompleteCIRuns marks any queued or running CI runs (and their
// queued/running jobs) as failed, typically called on server startup to
// reconcile runs orphaned by a crash or restart.
func (r *Registry) FailIncompleteCIRuns(ctx context.Context, reason string) (int, error) {
	if reason == "" {
		reason = "interrupted by server restart"
	}
	now := time.Now().UTC().UnixNano()
	var count int
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		if err := sqlitex.ExecuteTransient(conn,
			`UPDATE ci_jobs
			 SET status = ?,
			     exit_code = CASE WHEN exit_code = 0 THEN 1 ELSE exit_code END,
			     logs = CASE WHEN logs = '' THEN ? ELSE logs || char(10) || ? END,
			     finished_at = ?
			 WHERE status IN (?, ?)
			   AND EXISTS (
			     SELECT 1 FROM ci_runs r
			     WHERE r.repo = ci_jobs.repo AND r.number = ci_jobs.run_number AND r.status IN (?, ?)
			   )`,
			&sqlitex.ExecOptions{
				Args: []any{
					storage.CIStatusFailed,
					"ERROR: " + reason + "\n",
					"ERROR: " + reason + "\n",
					now,
					storage.CIStatusQueued, storage.CIStatusRunning,
					storage.CIStatusQueued, storage.CIStatusRunning,
				},
			}); err != nil {
			return err
		}
		if err := sqlitex.ExecuteTransient(conn,
			`UPDATE ci_runs
			 SET status = ?,
			     error_msg = CASE WHEN error_msg = '' THEN ? ELSE error_msg END,
			     finished_at = ?
			 WHERE status IN (?, ?)`,
			&sqlitex.ExecOptions{
				Args: []any{
					storage.CIStatusFailed, reason, now,
					storage.CIStatusQueued, storage.CIStatusRunning,
				},
			}); err != nil {
			return err
		}
		count = conn.Changes()
		return nil
	})
	return count, err
}

// DeleteRepoCIRuns removes all CI runs (and cascaded jobs) for repo.
func (r *Registry) DeleteRepoCIRuns(ctx context.Context, repo string) error {
	return r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(conn,
			"DELETE FROM ci_runs WHERE repo = ?",
			&sqlitex.ExecOptions{Args: []any{repo}})
	})
}
