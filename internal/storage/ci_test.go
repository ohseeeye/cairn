package storage_test

import (
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci/ocimem"
)

func runCIStoreContract(t *testing.T, store storage.CIStore) {
	t.Helper()
	ctx := t.Context()
	repo := "acme/app/git"

	now := time.Now().UTC().Truncate(time.Second)
	run1, err := store.CreateCIRun(ctx, storage.CIRun{
		ID:          "run-1",
		Repo:        repo,
		Event:       storage.CIEventPush,
		Ref:         "refs/heads/main",
		RefName:     "main",
		CommitSHA:   "1111111111111111111111111111111111111111",
		TriggerUser: "alice",
		Status:      storage.CIStatusQueued,
		CreatedAt:   now,
	}, []storage.CIJob{
		{RunID: "run-1", Repo: repo, Name: "test", Status: storage.CIStatusQueued},
		{RunID: "run-1", Repo: repo, Name: "release", Status: storage.CIStatusQueued},
	})
	if err != nil {
		t.Fatalf("CreateCIRun #1: %v", err)
	}
	if run1.Number != 1 {
		t.Fatalf("run1.Number = %d; want 1", run1.Number)
	}

	run2, err := store.CreateCIRun(ctx, storage.CIRun{
		ID:        "run-2",
		Repo:      repo,
		Event:     storage.CIEventPR,
		Ref:       "refs/heads/feat",
		RefName:   "feat",
		PRNumber:  7,
		CommitSHA: "2222222222222222222222222222222222222222",
		Status:    storage.CIStatusRunning,
		CreatedAt: now.Add(time.Second),
	}, []storage.CIJob{
		{RunID: "run-2", Repo: repo, Name: "test", Status: storage.CIStatusRunning},
	})
	if err != nil {
		t.Fatalf("CreateCIRun #2: %v", err)
	}
	if run2.Number != 2 {
		t.Fatalf("run2.Number = %d; want 2", run2.Number)
	}

	// Update job with logs and published artifacts.
	fin := now.Add(5 * time.Second)
	if err := store.UpdateCIJob(ctx, storage.CIJob{
		RunID:      "run-1",
		Repo:       repo,
		RunNumber:  1,
		Name:       "release",
		Status:     storage.CIStatusPassed,
		ExitCode:   0,
		Logs:       "published ok\n",
		Artifacts:  []storage.PublishedArtifact{{Type: "generic", Name: "acme/app/bin", Version: "v0.1.0", URL: "/pkg/generic/acme/app/v0.1.0/bin"}},
		StartedAt:  &now,
		FinishedAt: &fin,
	}); err != nil {
		t.Fatalf("UpdateCIJob: %v", err)
	}

	run1.Status = storage.CIStatusPassed
	run1.ReleaseTag = "v0.1.0"
	run1.FinishedAt = &fin
	if err := store.UpdateCIRun(ctx, run1); err != nil {
		t.Fatalf("UpdateCIRun: %v", err)
	}

	got, jobs, err := store.GetCIRun(ctx, repo, 1)
	if err != nil {
		t.Fatalf("GetCIRun(1): %v", err)
	}
	if got.Status != storage.CIStatusPassed || got.ReleaseTag != "v0.1.0" {
		t.Fatalf("GetCIRun(1) = %+v; want passed v0.1.0", got)
	}
	if len(jobs) != 2 {
		t.Fatalf("len(jobs) = %d; want 2", len(jobs))
	}
	var foundArt bool
	for _, j := range jobs {
		if j.Name == "release" && len(j.Artifacts) == 1 && j.Artifacts[0].Version == "v0.1.0" && j.Logs == "published ok\n" {
			foundArt = true
		}
	}
	if !foundArt {
		t.Fatalf("expected release job with artifact and logs, got %+v", jobs)
	}

	latest, err := store.LatestCIRunForCommit(ctx, repo, run1.CommitSHA)
	if err != nil || latest == nil || latest.Number != 1 {
		t.Fatalf("LatestCIRunForCommit = (%+v, %v); want run #1", latest, err)
	}

	runs, err := store.ListCIRuns(ctx, repo, 10)
	if err != nil {
		t.Fatalf("ListCIRuns: %v", err)
	}
	if len(runs) != 2 || runs[0].Number != 2 || runs[1].Number != 1 {
		t.Fatalf("ListCIRuns order = %+v; want [2, 1]", runs)
	}

	// Reconcile incomplete runs (run #2 is still running, run #1 already passed).
	failedCount, err := store.FailIncompleteCIRuns(ctx, "server restarted")
	if err != nil {
		t.Fatalf("FailIncompleteCIRuns: %v", err)
	}
	if failedCount != 1 {
		t.Fatalf("FailIncompleteCIRuns count = %d; want 1", failedCount)
	}
	got2, jobs2, err := store.GetCIRun(ctx, repo, 2)
	if err != nil {
		t.Fatalf("GetCIRun(2): %v", err)
	}
	if got2.Status != storage.CIStatusFailed || got2.Error != "server restarted" || got2.FinishedAt == nil {
		t.Fatalf("reconciled run #2 = %+v; want failed with reason", got2)
	}
	if len(jobs2) != 1 || jobs2[0].Status != storage.CIStatusFailed || jobs2[0].FinishedAt == nil {
		t.Fatalf("reconciled run #2 jobs = %+v; want failed job", jobs2)
	}
	// Completed run #1 must remain passed.
	got1, _, err := store.GetCIRun(ctx, repo, 1)
	if err != nil || got1.Status != storage.CIStatusPassed {
		t.Fatalf("completed run #1 changed unexpectedly: %+v, %v", got1, err)
	}

	if err := store.DeleteRepoCIRuns(ctx, repo); err != nil {
		t.Fatalf("DeleteRepoCIRuns: %v", err)
	}
	runs, err = store.ListCIRuns(ctx, repo, 10)
	if err != nil || len(runs) != 0 {
		t.Fatalf("ListCIRuns after delete = (%d, %v); want 0", len(runs), err)
	}
}

func TestOCICIStore(t *testing.T) {
	reg := ocimem.New()
	runCIStoreContract(t, storage.NewOCICIStore(reg))
}

func TestSQLiteCIStore(t *testing.T) {
	r, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	runCIStoreContract(t, r)
}
