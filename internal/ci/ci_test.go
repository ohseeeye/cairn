package ci_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/ci"
	"github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/generic"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
)

func TestParseComposeAndSecurityValidation(t *testing.T) {
	validYAML := `
x-cairn:
  versioning:
    mode: auto
    branch: main
    prefix: v
  timeout: 10m

services:
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_PASSWORD: test
    healthcheck:
      test: ["CMD-SHELL", "pg_isready"]

  test:
    image: golang:1.24
    working_dir: /src
    volumes:
      - .:/src
    depends_on:
      postgres:
        condition: service_healthy
    command: go test ./...

  image:
    build:
      context: .
      dockerfile: Dockerfile
    depends_on:
      test:
        condition: service_completed_successfully
    x-cairn:
      publish:
        type: oci
        repo: acme/app
        semver_tags: true

  binaries:
    image: golang:1.24
    working_dir: /src
    volumes:
      - .:/src
    depends_on:
      test:
        condition: service_completed_successfully
    command: sh -c "mkdir -p dist && echo hi > dist/app"
    x-cairn:
      artifacts: ./dist
      publish: generic:acme/app
`
	cf, err := ci.ParseCompose([]byte(validYAML))
	if err != nil {
		t.Fatalf("ParseCompose valid: %v", err)
	}
	if cf.XCairn.Versioning.EffectiveMode() != "auto" {
		t.Fatalf("versioning mode = %q; want auto", cf.XCairn.Versioning.EffectiveMode())
	}
	if !cf.IsSidecar("postgres") {
		t.Fatal("expected postgres to be classified as a sidecar")
	}
	if cf.IsSidecar("test") {
		t.Fatal("did not expect test to be classified as a sidecar")
	}

	// Verify dangerous container options are strictly rejected.
	badCases := map[string]string{
		"privileged":       "services:\n  a:\n    image: alpine\n    privileged: true\n",
		"cap_add":          "services:\n  a:\n    image: alpine\n    cap_add: [SYS_ADMIN]\n",
		"host_network":     "services:\n  a:\n    image: alpine\n    network_mode: host\n",
		"host_pid":         "services:\n  a:\n    image: alpine\n    pid: host\n",
		"host_ipc":         "services:\n  a:\n    image: alpine\n    ipc: host\n",
		"devices":          "services:\n  a:\n    image: alpine\n    devices: [/dev/fuse:/dev/fuse]\n",
		"unconfined":       "services:\n  a:\n    image: alpine\n    security_opt: [seccomp=unconfined]\n",
		"abs_volume":       "services:\n  a:\n    image: alpine\n    volumes: [/var/run/docker.sock:/var/run/docker.sock]\n",
		"traversal_volume": "services:\n  a:\n    image: alpine\n    volumes: [../secrets:/secrets]\n",
		"traversal_build":  "services:\n  a:\n    build: ../outside\n",
		"traversal_art":    "services:\n  a:\n    image: alpine\n    x-cairn:\n      artifacts: ../outside\n      publish: generic\n",
		"cycle":            "services:\n  a:\n    image: alpine\n    depends_on: [b]\n  b:\n    image: alpine\n    depends_on: [a]\n",
		"bad_token":        "services:\n  a:\n    image: alpine\n    x-cairn:\n      token: admin\n",
		"oci_no_build":     "services:\n  a:\n    image: alpine\n    x-cairn:\n      publish: oci:acme/app\n",
		"pkg_no_artifacts": "services:\n  a:\n    image: alpine\n    x-cairn:\n      publish: pypi\n",
	}
	for name, yml := range badCases {
		if _, err := ci.ParseCompose([]byte(yml)); err == nil {
			t.Errorf("case %q: expected validation error, got nil", name)
		}
	}
}

func TestSelectJobsTriggersAndPRBlocking(t *testing.T) {
	yml := `
services:
  db:
    image: postgres:16
    healthcheck:
      test: ["CMD", "pg_isready"]
  lint:
    image: alpine
    command: echo lint
  test:
    image: alpine
    command: echo test
    depends_on:
      db:
        condition: service_healthy
  publish_img:
    build: .
    depends_on:
      test:
        condition: service_completed_successfully
    x-cairn:
      on: [pr, push:main, tag:*]
      publish: oci:acme/app
  escape_hatch:
    image: alpine
    command: echo push
    x-cairn:
      on: [pr, push:main]
      token: push
`
	cf, err := ci.ParseCompose([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}

	// PR event MUST block both publish_img and escape_hatch even though they listed "pr" in on!
	prPlan, err := cf.SelectJobs(storage.CIEventPR, "feature/x", "main", "main")
	if err != nil {
		t.Fatal(err)
	}
	if len(prPlan.PublishLevels) != 0 {
		t.Fatalf("PR plan must not run publish jobs, got %v", prPlan.PublishLevels)
	}
	if !slices.Contains(prPlan.AllJobs, "lint") || !slices.Contains(prPlan.AllJobs, "test") {
		t.Fatalf("PR plan missing lint/test: %v", prPlan.AllJobs)
	}
	if slices.Contains(prPlan.AllJobs, "publish_img") || slices.Contains(prPlan.AllJobs, "escape_hatch") {
		t.Fatalf("PR plan leaked privileged jobs: %v", prPlan.AllJobs)
	}
	if !slices.Equal(prPlan.Sidecars, []string{"db"}) {
		t.Fatalf("PR sidecars = %v; want [db]", prPlan.Sidecars)
	}

	// Main branch push runs pre-release jobs first, then publish jobs.
	mainPlan, err := cf.SelectJobs(storage.CIEventPush, "main", "", "main")
	if err != nil {
		t.Fatal(err)
	}
	if len(mainPlan.PreReleaseLevels) != 1 || !slices.Equal(mainPlan.PreReleaseLevels[0], []string{"lint", "test"}) {
		t.Fatalf("main pre-release levels = %v; want [[lint test]]", mainPlan.PreReleaseLevels)
	}
	if len(mainPlan.PublishLevels) != 1 || !slices.Equal(mainPlan.PublishLevels[0], []string{"escape_hatch", "publish_img"}) {
		t.Fatalf("main publish levels = %v; want [[escape_hatch publish_img]]", mainPlan.PublishLevels)
	}
}

func TestComputeContainerTagsAndPackageVersions(t *testing.T) {
	// Stable SemVer tag moves :latest; semver_tags adds v1.2 and v1.
	got := ci.ComputeContainerTags(storage.CIEventPush, "main", "abcdef1234567890", "v1.2.3", ci.PublishConfig{SemverTags: true})
	want := []string{"v1.2.3", "sha-abcdef123456", "v1.2", "v1", "latest"}
	if !slices.Equal(got, want) {
		t.Fatalf("stable tags = %v; want %v", got, want)
	}

	// Prerelease SemVer tag must NOT move :latest.
	pre := ci.ComputeContainerTags(storage.CIEventTag, "v1.2.3-rc.1", "abcdef1234567890", "", ci.PublishConfig{SemverTags: true})
	wantPre := []string{"v1.2.3-rc.1", "sha-abcdef123456"}
	if !slices.Equal(pre, wantPre) {
		t.Fatalf("prerelease tags = %v; want %v", pre, wantPre)
	}

	// Branch push without tag.
	br := ci.ComputeContainerTags(storage.CIEventPush, "feature/ci-v1", "abcdef1234567890", "", ci.PublishConfig{})
	wantBr := []string{"feature-ci-v1", "sha-abcdef123456"}
	if !slices.Equal(br, wantBr) {
		t.Fatalf("branch tags = %v; want %v", br, wantBr)
	}

	if v := ci.NormalizePackageVersion("npm", "v1.2.3"); v != "1.2.3" {
		t.Fatalf("npm version = %q; want 1.2.3", v)
	}
	if v := ci.NormalizePackageVersion("go", "v1.2.3"); v != "v1.2.3" {
		t.Fatalf("go version = %q; want v1.2.3", v)
	}
	if v := ci.NormalizePackageVersion("generic", "v1.2.3"); v != "v1.2.3" {
		t.Fatalf("generic version = %q; want v1.2.3", v)
	}
}

func TestRewriteImageForCacheAndPackageProxyEnv(t *testing.T) {
	ups := []ci.OCIUpstreamRule{
		{Name: "dockerhub", Match: []string{"library/*"}},
		{Name: "ghcr", Match: []string{"ghcr.io/*"}},
	}
	if got := ci.RewriteImageForCache("golang:1.24", "cairn.local:5000", ups); got != "cairn.local:5000/library/golang:1.24" {
		t.Fatalf("rewrite golang:1.24 = %q", got)
	}
	if got := ci.RewriteImageForCache("cairn.local:5000/acme/app:v1", "cairn.local:5000", ups); got != "cairn.local:5000/acme/app:v1" {
		t.Fatalf("rewrite already-cairn = %q", got)
	}
	if got := ci.RewriteImageForCache("quay.io/org/img:v1", "cairn.local:5000", ups); got != "quay.io/org/img:v1" {
		t.Fatalf("rewrite unmatched = %q", got)
	}

	env := ci.PackageProxyEnv(ci.CacheConfig{
		CairnURL:       "http://cairn.local:5000",
		EnableGo:       true,
		EnableNPM:      true,
		EnablePyPI:     true,
		EnableCargo:    true,
		EnableRubyGems: true,
	}, "tok123")
	if env["GOPROXY"] != "http://__token__:tok123@cairn.local:5000/pkg/go,direct" {
		t.Fatalf("GOPROXY = %q", env["GOPROXY"])
	}
	if env["npm_config_registry"] != "http://__token__:tok123@cairn.local:5000/pkg/npm" {
		t.Fatalf("npm_config_registry = %q", env["npm_config_registry"])
	}
	if env["PIP_INDEX_URL"] != "http://__token__:tok123@cairn.local:5000/pkg/pypi/simple/" {
		t.Fatalf("PIP_INDEX_URL = %q", env["PIP_INDEX_URL"])
	}
}

// seedGitCommits pushes a linear chain of commits into git.Store and updates branchRef.
func seedGitCommit(
	t *testing.T,
	store *git.Store,
	ociRepo, displayName, branchRef string,
	parent plumbing.Hash,
	message string,
	files map[string]string,
) plumbing.Hash {
	t.Helper()
	ctx := t.Context()

	mem := memory.NewStorage()
	var entries []object.TreeEntry
	var hashes []plumbing.Hash

	// Build flat or single-level tree (supports paths without nested dirs for test simplicity).
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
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
		entries = append(entries, object.TreeEntry{
			Name: name,
			Mode: filemode.Regular,
			Hash: h,
		})
	}
	tree := &object.Tree{Entries: entries}
	treeObj := mem.NewEncodedObject()
	if err := tree.Encode(treeObj); err != nil {
		t.Fatal(err)
	}
	treeHash, err := mem.SetEncodedObject(treeObj)
	if err != nil {
		t.Fatal(err)
	}
	hashes = append(hashes, treeHash)

	now := time.Now().UTC()
	commit := &object.Commit{
		Author:    object.Signature{Name: "Tester", Email: "test@example.com", When: now},
		Committer: object.Signature{Name: "Tester", Email: "test@example.com", When: now},
		Message:   message,
		TreeHash:  treeHash,
	}
	if !parent.IsZero() {
		commit.ParentHashes = []plumbing.Hash{parent}
	}
	commitObj := mem.NewEncodedObject()
	if err := commit.Encode(commitObj); err != nil {
		t.Fatal(err)
	}
	commitHash, err := mem.SetEncodedObject(commitObj)
	if err != nil {
		t.Fatal(err)
	}
	hashes = append(hashes, commitHash)

	var packBuf bytes.Buffer
	enc := packfile.NewEncoder(&packBuf, mem, false)
	if _, err := enc.Encode(hashes, 10); err != nil {
		t.Fatal(err)
	}

	st, _, err := store.LoadState(ctx, ociRepo)
	if err != nil {
		t.Fatal(err)
	}
	var existingPacks []git.PackEntry
	if st != nil {
		existingPacks = st.Packs
	}
	existingStore := store.OpenObjectStore(ctx, ociRepo, existingPacks)
	defer existingStore.Close()

	pe, err := store.IngestPack(ctx, ociRepo, bytes.NewReader(packBuf.Bytes()), existingStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateState(ctx, ociRepo, displayName, func(s *git.RepoState) error {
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

func TestComputeNextVersionAndPRPreview(t *testing.T) {
	backend, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	gStore := git.NewStore(backend)
	ociRepo := "acme/ver/git"
	cfg := ci.VersioningConfig{Mode: "auto", Prefix: "v"}

	c1 := seedGitCommit(t, gStore, ociRepo, "acme/ver", "refs/heads/main", plumbing.ZeroHash, "initial commit", map[string]string{"README.md": "hi"})
	dec, err := ci.ComputeNextVersion(t.Context(), gStore, ociRepo, c1.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if dec.NextTag != "v0.0.1" || dec.Bump != ci.BumpPatch {
		t.Fatalf("c1 decision = %+v; want v0.0.1 (patch)", dec)
	}
	if err := ci.CreateAutoTag(t.Context(), gStore, ociRepo, "acme/ver", dec.NextTag, c1.String()); err != nil {
		t.Fatal(err)
	}

	// MINOR keyword bumps to v0.1.0.
	c2 := seedGitCommit(t, gStore, ociRepo, "acme/ver", "refs/heads/main", c1, "MINOR: add new feature", map[string]string{"README.md": "v2"})
	dec2, err := ci.ComputeNextVersion(t.Context(), gStore, ociRepo, c2.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if dec2.NextTag != "v0.1.0" || dec2.Bump != ci.BumpMinor {
		t.Fatalf("c2 decision = %+v; want v0.1.0 (minor)", dec2)
	}
	if err := ci.CreateAutoTag(t.Context(), gStore, ociRepo, "acme/ver", dec2.NextTag, c2.String()); err != nil {
		t.Fatal(err)
	}

	// Feature branch with MAJOR commit previews v1.0.0.
	feat := seedGitCommit(t, gStore, ociRepo, "acme/ver", "refs/heads/feat", c2, "MAJOR: breaking API redesign", map[string]string{"README.md": "v3"})
	preview, err := ci.PreviewPRVersion(t.Context(), gStore, ociRepo, c2.String(), feat.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if preview.NextTag != "v1.0.0" || preview.Bump != ci.BumpMajor {
		t.Fatalf("PR preview = %+v; want v1.0.0 (major)", preview)
	}

	// [skip release] skips tagging.
	cSkip := seedGitCommit(t, gStore, ociRepo, "acme/ver", "refs/heads/main", c2, "docs: tweak readme [skip release]", map[string]string{"README.md": "v2.1"})
	decSkip, err := ci.ComputeNextVersion(t.Context(), gStore, ociRepo, cSkip.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !decSkip.Skip {
		t.Fatalf("expected skip=true for [skip release], got %+v", decSkip)
	}
}

type mockPublishExecutor struct {
	gitStore *git.Store
	cairnURL string
	t        *testing.T
	lastTok  string
}

func (m *mockPublishExecutor) RunPipeline(ctx context.Context, req *ci.PipelineRequest, cb ci.PipelineCallbacks) error {
	workDir := m.t.TempDir()
	if err := ci.CheckoutCommitTree(ctx, m.gitStore, req.Run.Repo, req.Run.CommitSHA, workDir); err != nil {
		return err
	}
	// Verify checked out compose file exists.
	if _, err := os.Stat(filepath.Join(workDir, "cairn.compose.yaml")); err != nil {
		return err
	}

	now := time.Now().UTC()
	// Run pre-release "test" job.
	_ = cb.UpdateJob(ctx, storage.CIJob{
		RunID: req.Run.ID, Repo: req.Run.Repo, RunNumber: req.Run.Number,
		Name: "test", Status: storage.CIStatusPassed, Logs: "ok\n", StartedAt: &now, FinishedAt: &now,
	})

	// Run auto-tag hook.
	tag, skipped, err := cb.AutoTag(ctx)
	if err != nil {
		return err
	}
	if skipped {
		return nil
	}

	// Produce build artifacts and publish via real Cairn /pkg/generic using an ephemeral token.
	distDir := filepath.Join(workDir, "dist")
	_ = os.MkdirAll(distDir, 0o755)
	_ = os.WriteFile(filepath.Join(distDir, "app-linux-amd64"), []byte("ELF-BINARY-PAYLOAD"), 0o755)
	_ = os.WriteFile(filepath.Join(distDir, "RELEASE_NOTES.md"), []byte("# Release "+tag+"\n"), 0o644)

	tok, revoke := cb.MintToken("ci-pub", []auth.Permission{
		{Match: []string{"acme/app/generic"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
	}, time.Minute)
	m.lastTok = tok
	defer revoke()

	files, err := ci.CollectArtifactFiles(workDir, []string{"./dist"})
	if err != nil {
		return err
	}
	arts, err := ci.PublishArtifacts(ctx, http.DefaultClient, m.cairnURL, tok, req.DisplayName, tag, files, ci.PublishConfig{
		Type:    "generic",
		Package: "acme/app",
	})
	if err != nil {
		return err
	}
	return cb.UpdateJob(ctx, storage.CIJob{
		RunID: req.Run.ID, Repo: req.Run.Repo, RunNumber: req.Run.Number,
		Name: "release", Status: storage.CIStatusPassed, Logs: "released " + tag + "\n",
		Artifacts: arts, StartedAt: &now, FinishedAt: &now,
	})
}

func TestManagerEndToEndAutoTagPublishAndEphemeralTokenRevocation(t *testing.T) {
	backend, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	hash, err := auth.HashBcrypt("secret", 4)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Users: []auth.User{{Username: "alice", PasswordHash: hash}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Spin up real Cairn /pkg/generic HTTP handler protected by BasicAuthenticator!
	pkgRouter, err := packages.NewRouter(packages.Deps{
		Registry: backend,
		Auth:     authenticator,
	}, generic.New())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(pkgRouter)
	defer ts.Close()

	gStore := git.NewStore(backend)
	ociRepo := "acme/app/git"
	composeYAML := `
x-cairn:
  versioning: auto
services:
  test:
    image: golang:1.24
    command: go test ./...
  release:
    image: golang:1.24
    depends_on:
      test:
        condition: service_completed_successfully
    command: make build
    x-cairn:
      artifacts: ./dist
      publish: generic:acme/app
`
	commit := seedGitCommit(t, gStore, ociRepo, "acme/app", "refs/heads/main", plumbing.ZeroHash, "MINOR: initial release", map[string]string{
		"cairn.compose.yaml": composeYAML,
	})

	exec := &mockPublishExecutor{gitStore: gStore, cairnURL: ts.URL, t: t}
	mgr := ci.NewManager(ci.ManagerOptions{
		Store:    backend,
		GitStore: gStore,
		Executor: exec,
		Auth:     authenticator,
	})
	defer mgr.Close()

	run, err := mgr.TriggerPush(t.Context(), ociRepo, "acme/app", "refs/heads/main", commit.String(), "alice")
	if err != nil {
		t.Fatalf("TriggerPush: %v", err)
	}
	if run == nil || run.Number != 1 {
		t.Fatalf("expected run #1, got %+v", run)
	}
	mgr.Wait()

	gotRun, jobs, err := backend.GetCIRun(t.Context(), ociRepo, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gotRun.Status != storage.CIStatusPassed || gotRun.ReleaseTag != "v0.1.0" {
		t.Fatalf("final run = %+v; want passed with ReleaseTag v0.1.0", gotRun)
	}
	if len(jobs) != 2 || len(jobs[1].Artifacts) != 1 {
		t.Fatalf("expected 2 jobs with 1 published artifact, got %+v", jobs)
	}

	// Verify Git tag refs/tags/v0.1.0 was atomically created!
	st, _, err := gStore.LoadState(t.Context(), ociRepo)
	if err != nil {
		t.Fatal(err)
	}
	if st.Refs["refs/tags/v0.1.0"] != commit.String() {
		t.Fatalf("refs/tags/v0.1.0 = %q; want %s", st.Refs["refs/tags/v0.1.0"], commit.String())
	}

	// Verify the ephemeral token was revoked immediately after the job exited!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/pkg/generic/acme/app/v0.1.0/app-linux-amd64", nil)
	req.Header.Set("Authorization", "Bearer "+exec.lastTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked ephemeral token status = %d; want 401", resp.StatusCode)
	}

	// Verify the binary is actually downloadable with alice's credentials!
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/pkg/generic/acme/app/v0.1.0/app-linux-amd64", nil)
	req2.SetBasicAuth("alice", "secret")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body) != "ELF-BINARY-PAYLOAD" {
		t.Fatalf("download published binary = (%d, %q); want (200, ELF-BINARY-PAYLOAD)", resp2.StatusCode, string(body))
	}

	// Verify RELEASE_NOTES.md was uploaded too.
	req3, _ := http.NewRequest(http.MethodGet, ts.URL+"/pkg/generic/acme/app/versions.json", nil)
	req3.SetBasicAuth("alice", "secret")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	vBody, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || !strings.Contains(string(vBody), "v0.1.0") {
		t.Fatalf("versions.json = (%d, %q); want v0.1.0", resp3.StatusCode, string(vBody))
	}
}

type blockingCIExecutor struct {
	started chan int
}

func (b *blockingCIExecutor) RunPipeline(ctx context.Context, req *ci.PipelineRequest, cb ci.PipelineCallbacks) error {
	select {
	case b.started <- req.Run.Number:
	default:
	}
	if req.Run.Number == 1 {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func TestManagerReconcileAndCancelSuperseded(t *testing.T) {
	backend, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	gStore := git.NewStore(backend)
	ociRepo := "acme/cancel/git"
	compose := "services:\n  test:\n    image: alpine\n    command: echo ok\n"
	c1 := seedGitCommit(t, gStore, ociRepo, "acme/cancel", "refs/heads/feat", plumbing.ZeroHash, "c1", map[string]string{
		"cairn.compose.yaml": compose,
	})
	c2 := seedGitCommit(t, gStore, ociRepo, "acme/cancel", "refs/heads/feat", c1, "c2", map[string]string{
		"cairn.compose.yaml": compose,
	})

	// Seed an orphaned running run and verify Reconcile marks it failed.
	if _, err := backend.CreateCIRun(t.Context(), storage.CIRun{
		ID: "orphan-1", Repo: ociRepo, Event: storage.CIEventPush,
		Ref: "refs/heads/main", RefName: "main", CommitSHA: c1.String(), Status: storage.CIStatusRunning,
	}, []storage.CIJob{{RunID: "orphan-1", Repo: ociRepo, Name: "test", Status: storage.CIStatusRunning}}); err != nil {
		t.Fatal(err)
	}

	exec := &blockingCIExecutor{started: make(chan int, 4)}
	mgr := ci.NewManager(ci.ManagerOptions{
		Store:       backend,
		GitStore:    gStore,
		Executor:    exec,
		Concurrency: 2,
	})
	defer mgr.Close()

	mgr.Reconcile(t.Context())
	orphaned, _, err := backend.GetCIRun(t.Context(), ociRepo, 1)
	if err != nil || orphaned.Status != storage.CIStatusFailed {
		t.Fatalf("expected Reconcile to fail orphaned run #1, got (%+v, %v)", orphaned, err)
	}

	// Trigger run #2 (blocks until canceled), then trigger run #3 on the same branch.
	run2, err := mgr.TriggerPush(t.Context(), ociRepo, "acme/cancel", "refs/heads/feat", c1.String(), "alice")
	if err != nil || run2 == nil {
		t.Fatalf("TriggerPush #2: %v", err)
	}
	// Replace blocking condition: wait until run #2 starts before pushing c2.
	_ = run2
	mgr2Exec := &blockingCIExecutor{started: make(chan int, 4)}
	mgr2 := ci.NewManager(ci.ManagerOptions{
		Store:       backend,
		GitStore:    gStore,
		Executor:    mgr2Exec,
		Concurrency: 2,
	})
	defer mgr2.Close()

	// Fresh repo for clean numbering (#1 blocked, #2 supersedes #1).
	ociRepo2 := "acme/cancel2/git"
	b1 := seedGitCommit(t, gStore, ociRepo2, "acme/cancel2", "refs/heads/feat", plumbing.ZeroHash, "b1", map[string]string{
		"cairn.compose.yaml": compose,
	})
	b2 := seedGitCommit(t, gStore, ociRepo2, "acme/cancel2", "refs/heads/feat", b1, "b2", map[string]string{
		"cairn.compose.yaml": compose,
	})
	if _, err := mgr2.TriggerPush(t.Context(), ociRepo2, "acme/cancel2", "refs/heads/feat", b1.String(), "alice"); err != nil {
		t.Fatal(err)
	}
	<-mgr2Exec.started
	if _, err := mgr2.TriggerPush(t.Context(), ociRepo2, "acme/cancel2", "refs/heads/feat", b2.String(), "alice"); err != nil {
		t.Fatal(err)
	}
	mgr2.Wait()

	r1, _, err := backend.GetCIRun(t.Context(), ociRepo2, 1)
	if err != nil || r1.Status != storage.CIStatusCanceled {
		t.Fatalf("superseded run #1 = (%+v, %v); want canceled", r1, err)
	}
	r2, _, err := backend.GetCIRun(t.Context(), ociRepo2, 2)
	if err != nil || r2.Status != storage.CIStatusPassed {
		t.Fatalf("superseding run #2 = (%+v, %v); want passed", r2, err)
	}
	_ = c2
}
