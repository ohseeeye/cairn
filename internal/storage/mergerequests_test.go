package storage_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci/ocimem"
)

func testMergeRequestStoreContract(t *testing.T, mrs storage.MergeRequestStore) {
	t.Helper()
	ctx := t.Context()

	mr1, err := mrs.CreateMergeRequest(ctx, storage.MergeRequest{
		Repo:         "acme/app/git",
		Title:        "First MR",
		Description:  "Adds feature A",
		Author:       "alice",
		SourceBranch: "feat/a",
		TargetBranch: "main",
		BaseSHA:      "1111111111111111111111111111111111111111",
		HeadSHA:      "2222222222222222222222222222222222222222",
	})
	if err != nil || mr1.Number != 1 || mr1.State != storage.MRStateOpen {
		t.Fatalf("CreateMergeRequest(#1) = (%+v, %v)", mr1, err)
	}
	mr2, err := mrs.CreateMergeRequest(ctx, storage.MergeRequest{
		Repo:         "acme/app/git",
		Title:        "Second MR",
		Author:       "bob",
		SourceBranch: "feat/b",
		TargetBranch: "main",
		BaseSHA:      "1111111111111111111111111111111111111111",
		HeadSHA:      "3333333333333333333333333333333333333333",
	})
	if err != nil || mr2.Number != 2 {
		t.Fatalf("CreateMergeRequest(#2) = (%+v, %v)", mr2, err)
	}
	otherRepoMR, err := mrs.CreateMergeRequest(ctx, storage.MergeRequest{
		Repo:         "acme/other/git",
		Title:        "Other repo #1",
		Author:       "alice",
		SourceBranch: "feat/x",
		TargetBranch: "main",
		BaseSHA:      "1111111111111111111111111111111111111111",
		HeadSHA:      "4444444444444444444444444444444444444444",
	})
	if err != nil || otherRepoMR.Number != 1 {
		t.Fatalf("other repo CreateMergeRequest = (%+v, %v); want independent #1", otherRepoMR, err)
	}

	// Update #1 to merged.
	now := time.Now().UTC()
	mr1.State = storage.MRStateMerged
	mr1.MergeSHA = "5555555555555555555555555555555555555555"
	mr1.MergeMethod = "merge"
	mr1.MergedBy = "alice"
	mr1.MergedAt = &now
	if err := mrs.UpdateMergeRequest(ctx, mr1); err != nil {
		t.Fatalf("UpdateMergeRequest: %v", err)
	}

	openList, err := mrs.ListMergeRequests(ctx, "acme/app/git", storage.MRStateOpen)
	if err != nil || len(openList) != 1 || openList[0].Number != 2 {
		t.Fatalf("ListMergeRequests(open) = (%+v, %v); want [#2]", openList, err)
	}
	mergedList, err := mrs.ListMergeRequests(ctx, "acme/app/git", storage.MRStateMerged)
	if err != nil || len(mergedList) != 1 || mergedList[0].Number != 1 || mergedList[0].MergedAt == nil {
		t.Fatalf("ListMergeRequests(merged) = (%+v, %v); want [#1]", mergedList, err)
	}

	// Comments.
	if _, err := mrs.AddMRComment(ctx, storage.MRComment{
		ID: "c1", Repo: "acme/app/git", MRNumber: 1, Author: "bob", Body: "LGTM!",
	}); err != nil {
		t.Fatalf("AddMRComment: %v", err)
	}
	if _, err := mrs.AddMRComment(ctx, storage.MRComment{
		ID: "cbad", Repo: "acme/app/git", MRNumber: 99, Author: "bob", Body: "missing",
	}); !errors.Is(err, storage.ErrMergeRequestNotFound) {
		t.Fatalf("AddMRComment(missing MR) = %v; want ErrMergeRequestNotFound", err)
	}
	comments, err := mrs.ListMRComments(ctx, "acme/app/git", 1)
	if err != nil || len(comments) != 1 || comments[0].Body != "LGTM!" {
		t.Fatalf("ListMRComments = (%+v, %v)", comments, err)
	}

	// DeleteRepoMergeRequests clears repo MRs & comments without affecting other repos.
	if err := mrs.DeleteRepoMergeRequests(ctx, "acme/app/git"); err != nil {
		t.Fatalf("DeleteRepoMergeRequests: %v", err)
	}
	if _, err := mrs.GetMergeRequest(ctx, "acme/app/git", 1); !errors.Is(err, storage.ErrMergeRequestNotFound) {
		t.Fatalf("GetMergeRequest after delete = %v; want ErrMergeRequestNotFound", err)
	}
	if got, err := mrs.GetMergeRequest(ctx, "acme/other/git", 1); err != nil || got.Title != "Other repo #1" {
		t.Fatalf("other repo MR affected by delete: %+v, %v", got, err)
	}
}

func TestMergeRequestStoreSQLiteAndOCI(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		reg, err := sqlite.New(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reg.Close() }()
		testMergeRequestStoreContract(t, reg)
	})
	t.Run("oci_manifest", func(t *testing.T) {
		mem := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
		testMergeRequestStoreContract(t, storage.NewOCIMergeRequestStore(mem))
	})
}
