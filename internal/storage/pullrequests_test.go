package storage_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci/ocimem"
)

func testPullRequestStoreContract(t *testing.T, prs storage.PullRequestStore) {
	t.Helper()
	ctx := t.Context()

	pr1, err := prs.CreatePullRequest(ctx, storage.PullRequest{
		Repo:         "acme/app/git",
		Title:        "First PR",
		Description:  "Adds feature A",
		Author:       "alice",
		SourceBranch: "feat/a",
		TargetBranch: "main",
		BaseSHA:      "1111111111111111111111111111111111111111",
		HeadSHA:      "2222222222222222222222222222222222222222",
	})
	if err != nil || pr1.Number != 1 || pr1.State != storage.PRStateOpen {
		t.Fatalf("CreatePullRequest(#1) = (%+v, %v)", pr1, err)
	}
	pr2, err := prs.CreatePullRequest(ctx, storage.PullRequest{
		Repo:         "acme/app/git",
		Title:        "Second PR",
		Author:       "bob",
		SourceBranch: "feat/b",
		TargetBranch: "main",
		BaseSHA:      "1111111111111111111111111111111111111111",
		HeadSHA:      "3333333333333333333333333333333333333333",
	})
	if err != nil || pr2.Number != 2 {
		t.Fatalf("CreatePullRequest(#2) = (%+v, %v)", pr2, err)
	}
	otherRepoPR, err := prs.CreatePullRequest(ctx, storage.PullRequest{
		Repo:         "acme/other/git",
		Title:        "Other repo #1",
		Author:       "alice",
		SourceBranch: "feat/x",
		TargetBranch: "main",
		BaseSHA:      "1111111111111111111111111111111111111111",
		HeadSHA:      "4444444444444444444444444444444444444444",
	})
	if err != nil || otherRepoPR.Number != 1 {
		t.Fatalf("other repo CreatePullRequest = (%+v, %v); want independent #1", otherRepoPR, err)
	}

	// Update #1 to merged.
	now := time.Now().UTC()
	pr1.State = storage.PRStateMerged
	pr1.MergeSHA = "5555555555555555555555555555555555555555"
	pr1.MergeMethod = "merge"
	pr1.MergedBy = "alice"
	pr1.MergedAt = &now
	if err := prs.UpdatePullRequest(ctx, pr1); err != nil {
		t.Fatalf("UpdatePullRequest: %v", err)
	}

	openList, err := prs.ListPullRequests(ctx, "acme/app/git", storage.PRStateOpen)
	if err != nil || len(openList) != 1 || openList[0].Number != 2 {
		t.Fatalf("ListPullRequests(open) = (%+v, %v); want [#2]", openList, err)
	}
	mergedList, err := prs.ListPullRequests(ctx, "acme/app/git", storage.PRStateMerged)
	if err != nil || len(mergedList) != 1 || mergedList[0].Number != 1 || mergedList[0].MergedAt == nil {
		t.Fatalf("ListPullRequests(merged) = (%+v, %v); want [#1]", mergedList, err)
	}

	// Comments.
	if _, err := prs.AddPRComment(ctx, storage.PRComment{
		ID: "c1", Repo: "acme/app/git", PRNumber: 1, Author: "bob", Body: "LGTM!",
	}); err != nil {
		t.Fatalf("AddPRComment: %v", err)
	}
	if _, err := prs.AddPRComment(ctx, storage.PRComment{
		ID: "cbad", Repo: "acme/app/git", PRNumber: 99, Author: "bob", Body: "missing",
	}); !errors.Is(err, storage.ErrPullRequestNotFound) {
		t.Fatalf("AddPRComment(missing PR) = %v; want ErrPullRequestNotFound", err)
	}
	comments, err := prs.ListPRComments(ctx, "acme/app/git", 1)
	if err != nil || len(comments) != 1 || comments[0].Body != "LGTM!" {
		t.Fatalf("ListPRComments = (%+v, %v)", comments, err)
	}

	// DeleteRepoPullRequests clears repo PRs & comments without affecting other repos.
	if err := prs.DeleteRepoPullRequests(ctx, "acme/app/git"); err != nil {
		t.Fatalf("DeleteRepoPullRequests: %v", err)
	}
	if _, err := prs.GetPullRequest(ctx, "acme/app/git", 1); !errors.Is(err, storage.ErrPullRequestNotFound) {
		t.Fatalf("GetPullRequest after delete = %v; want ErrPullRequestNotFound", err)
	}
	if got, err := prs.GetPullRequest(ctx, "acme/other/git", 1); err != nil || got.Title != "Other repo #1" {
		t.Fatalf("other repo PR affected by delete: %+v, %v", got, err)
	}
}

func TestPullRequestStoreSQLiteAndOCI(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		reg, err := sqlite.New(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reg.Close() }()
		testPullRequestStoreContract(t, reg)
	})
	t.Run("oci_manifest", func(t *testing.T) {
		mem := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
		testPullRequestStoreContract(t, storage.NewOCIPullRequestStore(mem))
	})
}
