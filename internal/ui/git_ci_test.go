package ui_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/ohseeeye/cairn/internal/ci"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
)

type noopCIExecutor struct{}

func (noopCIExecutor) RunPipeline(ctx context.Context, req *ci.PipelineRequest, cb ci.PipelineCallbacks) error {
	now := time.Now().UTC()
	for _, name := range req.Plan.AllJobs {
		_ = cb.UpdateJob(ctx, storage.CIJob{
			RunID: req.Run.ID, Repo: req.Run.Repo, RunNumber: req.Run.Number,
			Name: name, Status: storage.CIStatusPassed, Logs: "passed " + name + "\n",
			StartedAt: &now, FinishedAt: &now,
		})
	}
	return nil
}

func seedTestGitCommit(t *testing.T, store *gitpkg.Store, ociRepo, displayName, branchRef string, parent plumbing.Hash, msg string, files map[string]string) plumbing.Hash {
	t.Helper()
	ctx := t.Context()
	mem := memory.NewStorage()
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	var entries []object.TreeEntry
	var hashes []plumbing.Hash
	for _, name := range names {
		obj := mem.NewEncodedObject()
		obj.SetType(plumbing.BlobObject)
		w, _ := obj.Writer()
		_, _ = io.WriteString(w, files[name])
		_ = w.Close()
		h, err := mem.SetEncodedObject(obj)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
		entries = append(entries, object.TreeEntry{Name: name, Mode: filemode.Regular, Hash: h})
	}
	tree := &object.Tree{Entries: entries}
	treeObj := mem.NewEncodedObject()
	_ = tree.Encode(treeObj)
	treeHash, _ := mem.SetEncodedObject(treeObj)
	hashes = append(hashes, treeHash)

	now := time.Now().UTC()
	commit := &object.Commit{
		Author:    object.Signature{Name: "Alice", Email: "alice@example.com", When: now},
		Committer: object.Signature{Name: "Alice", Email: "alice@example.com", When: now},
		Message:   msg,
		TreeHash:  treeHash,
	}
	if !parent.IsZero() {
		commit.ParentHashes = []plumbing.Hash{parent}
	}
	commitObj := mem.NewEncodedObject()
	_ = commit.Encode(commitObj)
	commitHash, _ := mem.SetEncodedObject(commitObj)
	hashes = append(hashes, commitHash)

	var packBuf bytes.Buffer
	enc := packfile.NewEncoder(&packBuf, mem, false)
	if _, err := enc.Encode(hashes, 10); err != nil {
		t.Fatal(err)
	}
	st, _, _ := store.LoadState(ctx, ociRepo)
	var existing []gitpkg.PackEntry
	if st != nil {
		existing = st.Packs
	}
	existingStore := store.OpenObjectStore(ctx, ociRepo, existing)
	defer existingStore.Close()
	pe, err := store.IngestPack(ctx, ociRepo, bytes.NewReader(packBuf.Bytes()), existingStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateState(ctx, ociRepo, displayName, func(s *gitpkg.RepoState) error {
		s.Packs = append(s.Packs, *pe)
		s.Refs[branchRef] = commitHash.String()
		if s.Head == "" {
			s.Head = "refs/heads/main"
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return commitHash
}

func TestGitCIPagesBadgesAndMRPreview(t *testing.T) {
	backend, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	gStore := gitpkg.NewStore(backend)
	ociRepo := "acme/web/git"
	compose := "x-cairn:\n  versioning: auto\nservices:\n  test:\n    image: alpine\n    command: echo ok\n"

	mainCommit := seedTestGitCommit(t, gStore, ociRepo, "acme/web", "refs/heads/main", plumbing.ZeroHash, "init", map[string]string{
		"cairn.compose.yaml": compose,
	})
	featCommit := seedTestGitCommit(t, gStore, ociRepo, "acme/web", "refs/heads/feat", mainCommit, "MINOR: add cool feature", map[string]string{
		"cairn.compose.yaml": compose,
		"feat.txt":           "hello",
	})

	mgr := ci.NewManager(ci.ManagerOptions{
		Store:    backend,
		GitStore: gStore,
		Executor: noopCIExecutor{},
	})
	defer mgr.Close()

	// Seed an open MR from feat -> main.
	mr, err := backend.CreateMergeRequest(t.Context(), storage.MergeRequest{
		Repo: ociRepo, Title: "Cool feature", Author: "alice",
		SourceBranch: "feat", TargetBranch: "main",
		State: storage.MRStateOpen, BaseSHA: mainCommit.String(), HeadSHA: featCommit.String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	h, err := ui.New(ui.Options{
		Registry:      backend,
		Catalog:       backend,
		Manifests:     backend,
		MergeRequests: backend,
		CIStore:       backend,
		CIManager:     mgr,
		AllowManage:   true,
		GitEnabled:    true,
		Status: ui.StatusInfo{
			Storage:       "sqlite",
			CIEnabled:     true,
			CIRuntime:     "docker",
			CIConcurrency: 2,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Trigger a manual CI run via POST /git/acme/web/-/ci/run.
	form := url.Values{"ref": {"main"}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://cairn.local/git/acme/web/-/ci/run", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "/git/acme/web/-/ci/1") {
		t.Fatalf("POST /-/ci/run = (%d, loc=%q); want 303 to /-/ci/1", rec.Code, rec.Header().Get("Location"))
	}
	mgr.Wait()

	// 2. Verify CI list & detail pages render passed run and job logs.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/git/acme/web/-/ci", "#1"},
		{"/git/acme/web/-/ci/1", "passed test"},
		{"/git/acme/web", "CI: passed"},
		{"/git/acme/web/-/commit/" + mainCommit.String(), "CI #1: passed"},
		{"/git/acme/web/-/mrs/1", "Will release v0.1.0 on merge"},
		{"/status", "Compose CI Runner"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local"+tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d; want 200", tc.path, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("GET %s body missing %q", tc.path, tc.want)
		}
	}
	_ = mr
}
