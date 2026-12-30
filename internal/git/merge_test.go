package git_test

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
)

func TestStoreMergeBranchesFFMergeSquashAndConflict(t *testing.T) {
	if _, err := execLookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	srv := httptest.NewServer(gitHTTP)
	defer srv.Close()

	remoteURL := srv.URL + "/git/acme/merge.git"
	work := t.TempDir()
	mustGit := func(dir string, args ...string) string {
		t.Helper()
		out, err := runGitWithEnv(t, dir, nil, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return out
	}

	mustGit(work, "init", "-b", "main")
	mustGit(work, "remote", "add", "origin", remoteURL)
	_ = os.WriteFile(filepath.Join(work, "shared.txt"), []byte("base\n"), 0o644)
	_ = os.WriteFile(filepath.Join(work, "keep.txt"), []byte("keep\n"), 0o644)
	mustGit(work, "add", ".")
	mustGit(work, "commit", "-m", "Base commit")
	mustGit(work, "push", "-u", "origin", "main")

	// 1. Fast-forward branch.
	mustGit(work, "checkout", "-b", "feat/ff")
	_ = os.WriteFile(filepath.Join(work, "ff.txt"), []byte("fast-forward\n"), 0o644)
	mustGit(work, "add", ".")
	mustGit(work, "commit", "-m", "Add ff.txt")
	ffSHA := mustGit(work, "rev-parse", "HEAD")
	mustGit(work, "push", "origin", "feat/ff")

	store := gitpkg.NewStore(reg)
	chk, err := store.CheckMergeability(t.Context(), "acme/merge/git", "feat/ff", "main")
	if err != nil || !chk.Mergeable || !chk.CanFastForward {
		t.Fatalf("CheckMergeability(ff) = (%+v, %v); want mergeable+ff", chk, err)
	}
	res, err := store.MergeBranches(t.Context(), "acme/merge/git", gitpkg.MergeOptions{
		SourceBranch:       "feat/ff",
		TargetBranch:       "main",
		Method:             gitpkg.MergeMethodFF,
		DeleteSourceBranch: true,
	})
	if err != nil || res.MergeSHA != ffSHA || !res.DeletedSourceBranch {
		t.Fatalf("MergeBranches(ff) = (%+v, %v); want sha=%s deleted=true", res, err, ffSHA)
	}

	// 2. Diverged branches with non-overlapping edits -> 2-parent merge commit.
	mustGit(work, "checkout", "main")
	mustGit(work, "pull", "origin", "main")
	mustGit(work, "checkout", "-b", "feat/threeway")
	_ = os.MkdirAll(filepath.Join(work, "pkg/sub"), 0o755)
	_ = os.WriteFile(filepath.Join(work, "pkg/sub/feature.go"), []byte("package sub\n"), 0o644)
	mustGit(work, "add", ".")
	mustGit(work, "commit", "-m", "Add pkg/sub/feature.go")
	mustGit(work, "push", "origin", "feat/threeway")

	mustGit(work, "checkout", "main")
	_ = os.WriteFile(filepath.Join(work, "main-only.txt"), []byte("from main\n"), 0o644)
	mustGit(work, "add", ".")
	mustGit(work, "commit", "-m", "Advance main")
	mustGit(work, "push", "origin", "main")

	// FF must be rejected on diverged branches.
	if _, err := store.MergeBranches(t.Context(), "acme/merge/git", gitpkg.MergeOptions{
		SourceBranch: "feat/threeway",
		TargetBranch: "main",
		Method:       gitpkg.MergeMethodFF,
	}); !errors.Is(err, gitpkg.ErrNotFastForward) {
		t.Fatalf("MergeBranches(ff on diverged) = %v; want ErrNotFastForward", err)
	}

	res, err = store.MergeBranches(t.Context(), "acme/merge/git", gitpkg.MergeOptions{
		SourceBranch:  "feat/threeway",
		TargetBranch:  "main",
		Method:        gitpkg.MergeMethodMerge,
		AuthorName:    "Alice",
		AuthorEmail:   "alice@cairn.local",
		CommitMessage: "Merge feat/threeway into main",
	})
	if err != nil {
		t.Fatalf("MergeBranches(merge): %v", err)
	}

	clone1 := filepath.Join(t.TempDir(), "clone-merge")
	mustGit(t.TempDir(), "clone", remoteURL, clone1)
	mustGit(clone1, "fsck", "--full")
	parentsLine := mustGit(clone1, "rev-list", "--parents", "-n", "1", "HEAD")
	if len(strings.Fields(parentsLine)) != 3 { // commit + 2 parents
		t.Fatalf("expected 2-parent merge commit, got %q", parentsLine)
	}
	if _, err := os.Stat(filepath.Join(clone1, "pkg/sub/feature.go")); err != nil {
		t.Fatalf("merged clone missing pkg/sub/feature.go: %v", err)
	}
	if _, err := os.Stat(filepath.Join(clone1, "main-only.txt")); err != nil {
		t.Fatalf("merged clone missing main-only.txt: %v", err)
	}

	// 3. Squash merge of multiple commits into a single-parent commit.
	mustGit(work, "checkout", "main")
	mustGit(work, "pull", "origin", "main")
	mustGit(work, "checkout", "-b", "feat/squash")
	_ = os.WriteFile(filepath.Join(work, "sq1.txt"), []byte("1\n"), 0o644)
	mustGit(work, "add", ".")
	mustGit(work, "commit", "-m", "Squash part 1")
	_ = os.WriteFile(filepath.Join(work, "sq2.txt"), []byte("2\n"), 0o644)
	mustGit(work, "add", ".")
	mustGit(work, "commit", "-m", "Squash part 2")
	mustGit(work, "push", "origin", "feat/squash")

	res, err = store.MergeBranches(t.Context(), "acme/merge/git", gitpkg.MergeOptions{
		SourceBranch:       "feat/squash",
		TargetBranch:       "main",
		Method:             gitpkg.MergeMethodSquash,
		AuthorName:         "Alice",
		CommitMessage:      "Squashed feature (#2)",
		DeleteSourceBranch: true,
	})
	if err != nil {
		t.Fatalf("MergeBranches(squash): %v", err)
	}
	clone2 := filepath.Join(t.TempDir(), "clone-squash")
	mustGit(t.TempDir(), "clone", remoteURL, clone2)
	mustGit(clone2, "fsck", "--full")
	parentsLine = mustGit(clone2, "rev-list", "--parents", "-n", "1", "HEAD")
	if len(strings.Fields(parentsLine)) != 2 { // commit + 1 parent
		t.Fatalf("expected 1-parent squash commit, got %q", parentsLine)
	}
	if _, err := os.Stat(filepath.Join(clone2, "sq2.txt")); err != nil {
		t.Fatalf("squash clone missing sq2.txt: %v", err)
	}

	// 4. Conflicting same-file modification is detected and rejected cleanly.
	mustGit(work, "checkout", "main")
	mustGit(work, "pull", "origin", "main")
	mustGit(work, "checkout", "-b", "feat/conflict")
	_ = os.WriteFile(filepath.Join(work, "shared.txt"), []byte("from feature\n"), 0o644)
	mustGit(work, "commit", "-am", "Edit shared.txt on feature")
	mustGit(work, "push", "origin", "feat/conflict")

	mustGit(work, "checkout", "main")
	_ = os.WriteFile(filepath.Join(work, "shared.txt"), []byte("from main\n"), 0o644)
	mustGit(work, "commit", "-am", "Edit shared.txt on main")
	mustGit(work, "push", "origin", "main")

	chk, err = store.CheckMergeability(t.Context(), "acme/merge/git", "feat/conflict", "main")
	if err != nil || chk.Mergeable || len(chk.Conflicts) != 1 || chk.Conflicts[0] != "shared.txt" {
		t.Fatalf("CheckMergeability(conflict) = (%+v, %v); want conflict on shared.txt", chk, err)
	}
	var conflictErr *gitpkg.MergeConflictError
	if _, err := store.MergeBranches(t.Context(), "acme/merge/git", gitpkg.MergeOptions{
		SourceBranch: "feat/conflict",
		TargetBranch: "main",
		Method:       gitpkg.MergeMethodMerge,
	}); !errors.As(err, &conflictErr) || len(conflictErr.Paths) != 1 || conflictErr.Paths[0] != "shared.txt" {
		t.Fatalf("MergeBranches(conflict) = %v; want MergeConflictError(shared.txt)", err)
	}
}

func execLookPath(name string) (string, error) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}
