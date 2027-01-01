package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/cairn/internal/storage"
)

const (
	ciRunSelectCols    = `id, repo, number, event, ref, ref_name, target_branch, pr_number, commit_sha, trigger_user, status, release_tag, error_msg, created_at, started_at, finished_at`
	maxCIRunsPerRepoPG = 200
)

func scanCIRun(row pgx.Row) (storage.CIRun, error) {
	var run storage.CIRun
	var createdAt int64
	var startedAt, finishedAt *int64
	err := row.Scan(
		&run.ID, &run.Repo, &run.Number, &run.Event, &run.Ref, &run.RefName,
		&run.TargetBranch, &run.PRNumber, &run.CommitSHA, &run.TriggerUser,
		&run.Status, &run.ReleaseTag, &run.Error,
		&createdAt, &startedAt, &finishedAt,
	)
	if err != nil {
		return storage.CIRun{}, err
	}
	run.CreatedAt = time.Unix(0, createdAt).UTC()
	if startedAt != nil {
		t := time.Unix(0, *startedAt).UTC()
		run.StartedAt = &t
	}
	if finishedAt != nil {
		t := time.Unix(0, *finishedAt).UTC()
		run.FinishedAt = &t
	}
	return run, nil
}

func scanCIJob(row pgx.Row) (storage.CIJob, error) {
	var job storage.CIJob
	var artRaw string
	var startedAt, finishedAt *int64
	err := row.Scan(
		&job.RunID, &job.Repo, &job.RunNumber, &job.Name, &job.Status,
		&job.ExitCode, &job.Logs, &artRaw, &startedAt, &finishedAt,
	)
	if err != nil {
		return storage.CIJob{}, err
	}
	if artRaw != "" {
		_ = json.Unmarshal([]byte(artRaw), &job.Artifacts)
	}
	if startedAt != nil {
		t := time.Unix(0, *startedAt).UTC()
		job.StartedAt = &t
	}
	if finishedAt != nil {
		t := time.Unix(0, *finishedAt).UTC()
		job.FinishedAt = &t
	}
	return job, nil
}

// ListCIRuns returns recent CI runs for repo ordered newest-first.
func (r *Registry) ListCIRuns(ctx context.Context, repo string, limit int) ([]storage.CIRun, error) {
	var out []storage.CIRun
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		var qb queryBuilder
		qb.write("SELECT " + ciRunSelectCols + " FROM ci_runs")
		if repo != "" {
			qb.write(" WHERE repo = ")
			qb.write(qb.arg(repo))
		}
		qb.write(" ORDER BY number DESC, repo ASC")
		if limit > 0 {
			qb.write(" LIMIT ")
			qb.write(qb.arg(limit))
		}
		rows, err := tx.Query(ctx, qb.sb.String(), qb.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			run, err := scanCIRun(rows)
			if err != nil {
				return err
			}
			out = append(out, run)
		}
		return rows.Err()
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
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		run, err := scanCIRun(tx.QueryRow(ctx,
			"SELECT "+ciRunSelectCols+" FROM ci_runs WHERE repo = $1 AND number = $2",
			repo, number))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = &run

		rows, err := tx.Query(ctx,
			`SELECT run_id, repo, run_number, name, status, exit_code, logs, artifacts_json, started_at, finished_at
			 FROM ci_jobs
			 WHERE repo = $1 AND run_number = $2
			 ORDER BY seq ASC`, repo, number)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			job, err := scanCIJob(rows)
			if err != nil {
				return err
			}
			jobs = append(jobs, job)
		}
		return rows.Err()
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
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		run, err := scanCIRun(tx.QueryRow(ctx,
			"SELECT "+ciRunSelectCols+" FROM ci_runs WHERE repo = $1 AND commit_sha = $2 ORDER BY number DESC LIMIT 1",
			repo, sha))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = &run
		return nil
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
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('cairn_ci'), hashtext($1))", run.Repo); err != nil {
			return err
		}
		var maxNum int
		if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(number), 0) FROM ci_runs WHERE repo = $1", run.Repo).Scan(&maxNum); err != nil {
			return err
		}
		run.Number = maxNum + 1
		var startedAt, finishedAt *int64
		if run.StartedAt != nil {
			v := run.StartedAt.UnixNano()
			startedAt = &v
		}
		if run.FinishedAt != nil {
			v := run.FinishedAt.UnixNano()
			finishedAt = &v
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO ci_runs (`+ciRunSelectCols+`)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			run.ID, run.Repo, run.Number, run.Event, run.Ref, run.RefName,
			run.TargetBranch, run.PRNumber, run.CommitSHA, run.TriggerUser,
			run.Status, run.ReleaseTag, run.Error, run.CreatedAt.UnixNano(),
			startedAt, finishedAt); err != nil {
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
			var jStart, jFinish *int64
			if j.StartedAt != nil {
				v := j.StartedAt.UnixNano()
				jStart = &v
			}
			if j.FinishedAt != nil {
				v := j.FinishedAt.UnixNano()
				jFinish = &v
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO ci_jobs (run_id, repo, run_number, name, status, exit_code, logs, artifacts_json, started_at, finished_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				run.ID, run.Repo, run.Number, j.Name, j.Status, j.ExitCode,
				j.Logs, artJSON, jStart, jFinish); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx,
			`DELETE FROM ci_runs
			 WHERE repo = $1
			   AND status NOT IN ($2, $3)
			   AND number NOT IN (
			     SELECT number FROM ci_runs WHERE repo = $1 ORDER BY number DESC LIMIT $4
			   )`,
			run.Repo, storage.CIStatusQueued, storage.CIStatusRunning, maxCIRunsPerRepoPG)
		return err
	})
	if err != nil {
		return storage.CIRun{}, err
	}
	return run, nil
}

// UpdateCIRun updates status, timestamps, release tag, and error on an existing run.
func (r *Registry) UpdateCIRun(ctx context.Context, run storage.CIRun) error {
	var startedAt, finishedAt *int64
	if run.StartedAt != nil {
		v := run.StartedAt.UnixNano()
		startedAt = &v
	}
	if run.FinishedAt != nil {
		v := run.FinishedAt.UnixNano()
		finishedAt = &v
	}
	var updated int64
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE ci_runs
			 SET status = $1, release_tag = $2, error_msg = $3, started_at = $4, finished_at = $5
			 WHERE repo = $6 AND number = $7`,
			run.Status, run.ReleaseTag, run.Error, startedAt, finishedAt,
			run.Repo, run.Number)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected()
		_, err = tx.Exec(ctx,
			`DELETE FROM ci_runs
			 WHERE repo = $1
			   AND status NOT IN ($2, $3)
			   AND number NOT IN (
			     SELECT number FROM ci_runs WHERE repo = $1 ORDER BY number DESC LIMIT $4
			   )`,
			run.Repo, storage.CIStatusQueued, storage.CIStatusRunning, maxCIRunsPerRepoPG)
		return err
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
	var startedAt, finishedAt *int64
	if job.StartedAt != nil {
		v := job.StartedAt.UnixNano()
		startedAt = &v
	}
	if job.FinishedAt != nil {
		v := job.FinishedAt.UnixNano()
		finishedAt = &v
	}
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO ci_jobs (run_id, repo, run_number, name, status, exit_code, logs, artifacts_json, started_at, finished_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			 ON CONFLICT(repo, run_number, name) DO UPDATE SET
			   status = EXCLUDED.status,
			   exit_code = EXCLUDED.exit_code,
			   logs = EXCLUDED.logs,
			   artifacts_json = EXCLUDED.artifacts_json,
			   started_at = EXCLUDED.started_at,
			   finished_at = EXCLUDED.finished_at`,
			job.RunID, job.Repo, job.RunNumber, job.Name, job.Status,
			job.ExitCode, job.Logs, artJSON, startedAt, finishedAt)
		return err
	})
}

// FailIncompleteCIRuns marks any queued or running CI runs (and their
// queued/running jobs) as failed.
func (r *Registry) FailIncompleteCIRuns(ctx context.Context, reason string) (int, error) {
	if reason == "" {
		reason = "interrupted by server restart"
	}
	now := time.Now().UTC().UnixNano()
	var count int64
	err := r.withTx(ctx, true, func(tx pgx.Tx) error {
		errLine := "ERROR: " + reason + "\n"
		if _, err := tx.Exec(ctx,
			`UPDATE ci_jobs
			 SET status = $1,
			     exit_code = CASE WHEN exit_code = 0 THEN 1 ELSE exit_code END,
			     logs = CASE WHEN logs = '' THEN $2 ELSE logs || E'\n' || $2 END,
			     finished_at = $3
			 WHERE status IN ($4, $5)
			   AND EXISTS (
			     SELECT 1 FROM ci_runs r
			     WHERE r.repo = ci_jobs.repo AND r.number = ci_jobs.run_number AND r.status IN ($4, $5)
			   )`,
			storage.CIStatusFailed, errLine, now,
			storage.CIStatusQueued, storage.CIStatusRunning); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			`UPDATE ci_runs
			 SET status = $1,
			     error_msg = CASE WHEN error_msg = '' THEN $2 ELSE error_msg END,
			     finished_at = $3
			 WHERE status IN ($4, $5)`,
			storage.CIStatusFailed, reason, now,
			storage.CIStatusQueued, storage.CIStatusRunning)
		if err != nil {
			return err
		}
		count = tag.RowsAffected()
		return nil
	})
	return int(count), err
}

// DeleteRepoCIRuns removes all CI runs (and cascaded jobs) for repo.
func (r *Registry) DeleteRepoCIRuns(ctx context.Context, repo string) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM ci_runs WHERE repo = $1", repo)
		return err
	})
}
