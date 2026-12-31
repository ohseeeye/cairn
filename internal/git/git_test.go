package git_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func TestRepoForGit(t *testing.T) {
	valid := []struct {
		raw      string
		wantName string
		wantOCI  string
	}{
		{"acme/app", "acme/app", "acme/app/git"},
		{"acme/app.git", "acme/app", "acme/app/git"},
		{"/org/team/repo.git/", "org/team/repo", "org/team/repo/git"},
		{"Acme/My_Repo.git", "Acme/My_Repo", "acme/my_repo/git"},
	}
	for _, tc := range valid {
		name, ociRepo, err := gitpkg.RepoForGit(tc.raw)
		if err != nil {
			t.Errorf("RepoForGit(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if name != tc.wantName || ociRepo != tc.wantOCI {
			t.Errorf("RepoForGit(%q) = (%q, %q); want (%q, %q)", tc.raw, name, ociRepo, tc.wantName, tc.wantOCI)
		}
	}

	// Valid Git name with mixed separators falls back to deterministic hash suffix.
	name, ociRepo, err := gitpkg.RepoForGit("acme/foo._bar.git")
	if err != nil {
		t.Fatalf("RepoForGit mixed separators: %v", err)
	}
	if name != "acme/foo._bar" || !strings.HasSuffix(ociRepo, "/git") || !strings.Contains(ociRepo, "-h") {
		t.Fatalf("unexpected fallback mapping: name=%q ociRepo=%q", name, ociRepo)
	}

	for _, bad := range []string{"", ".git", "../evil", "acme//app", "-bad/app", "acme/.hidden", "acme/has space"} {
		if _, _, err := gitpkg.RepoForGit(bad); err == nil {
			t.Errorf("RepoForGit(%q) succeeded; want error", bad)
		}
	}
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := runGitErr(t, dir, args...)
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return out
}

func runGitErr(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	emptyHome := t.TempDir()
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + emptyHome,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Cairn Test",
		"GIT_AUTHOR_EMAIL=test@cairn.local",
		"GIT_COMMITTER_NAME=Cairn Test",
		"GIT_COMMITTER_EMAIL=test@cairn.local",
	}
	for _, k := range []string{"GIT_TRACE_PACKET", "GIT_TRACE", "GIT_CURL_VERBOSE"} {
		if v := os.Getenv(k); v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGitSmartHTTPFullLifecycle(t *testing.T) {
	requireGit(t)

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:            reg,
		CompactionThreshold: 3, // trigger compaction deterministically after 3 pushes
	})
	defer gitHandler.Store().Close()
	uiHandler, err := ui.New(ui.Options{
		Registry: reg,
		Catalog:  reg,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gitpkg.IsSmartHTTPPath(r.URL.Path) {
			gitHandler.ServeHTTP(w, r)
			return
		}
		uiHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	repoURL := srv.URL + "/git/acme/demo.git"

	// 1. Cloning an empty repository works cleanly in both v2 and v1.
	emptyV2 := filepath.Join(t.TempDir(), "empty-v2")
	runGit(t, t.TempDir(), "-c", "protocol.version=2", "clone", repoURL, emptyV2)
	emptyV1 := filepath.Join(t.TempDir(), "empty-v1")
	runGit(t, t.TempDir(), "-c", "protocol.version=1", "clone", repoURL, emptyV1)

	// 2. Create initial repo with a large compressible file so subsequent edits
	// produce a thin pack (REF_DELTA against pack 1) when pushed.
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "init", "-b", "main")
	runGit(t, work, "remote", "add", "origin", repoURL)

	baseText := strings.Repeat("The quick brown fox jumps over the lazy dog.\n", 200)
	writeFile(t, filepath.Join(work, "README.md"), "# Demo Repo\n")
	writeFile(t, filepath.Join(work, "src/big.txt"), baseText)
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Initial commit")
	runGit(t, work, "push", "-u", "origin", "main")

	// 3. Push 2nd commit modifying big.txt (sends a thin pack with REF_DELTA).
	writeFile(t, filepath.Join(work, "src/big.txt"), baseText+"Line added in commit 2\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Second commit modifying big file")
	runGit(t, work, "push", "origin", "main")

	// 4. Push 3rd commit + annotated tag + lightweight tag (hits compaction threshold = 3).
	writeFile(t, filepath.Join(work, "src/big.txt"), baseText+"Line added in commit 2\nLine added in commit 3\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Third commit with release tags")
	runGit(t, work, "tag", "-a", "v1.0.0", "-m", "Release v1.0.0")
	runGit(t, work, "tag", "v1.0.0-lw")
	runGit(t, work, "push", "origin", "main", "--tags")

	// Verify auto-compaction collapsed the 3 packs down to 1 self-contained pack.
	gitHandler.Store().WaitCompaction()
	st, _, err := gitHandler.Store().LoadState(t.Context(), "acme/demo/git")
	if err != nil || st == nil {
		t.Fatalf("LoadState: st=%v err=%v", st, err)
	}
	if len(st.Packs) != 1 {
		t.Fatalf("expected auto-compaction to collapse packs to 1, got %d", len(st.Packs))
	}

	// 5. Full clone using Protocol v2 AND Protocol v1.
	for _, ver := range []string{"2", "1"} {
		cloneDir := filepath.Join(t.TempDir(), "clone-v"+ver)
		runGit(t, t.TempDir(), "-c", "protocol.version="+ver, "clone", repoURL, cloneDir)
		count := runGit(t, cloneDir, "rev-list", "--count", "HEAD")
		if count != "3" {
			t.Errorf("protocol v%s clone commit count = %s; want 3", ver, count)
		}
		gotBig, err := os.ReadFile(filepath.Join(cloneDir, "src/big.txt"))
		if err != nil || !strings.Contains(string(gotBig), "Line added in commit 3") {
			t.Errorf("protocol v%s clone big.txt mismatch: err=%v", ver, err)
		}
		tagOut := runGit(t, cloneDir, "tag", "-l")
		if !strings.Contains(tagOut, "v1.0.0") || !strings.Contains(tagOut, "v1.0.0-lw") {
			t.Errorf("protocol v%s clone missing tags: %q", ver, tagOut)
		}
	}

	// 6. Shallow clone (--depth 1) + unshallow fetch (Protocol v2 and v1).
	for _, ver := range []string{"2", "1"} {
		shallowDir := filepath.Join(t.TempDir(), "shallow-v"+ver)
		runGit(t, t.TempDir(), "-c", "protocol.version="+ver, "clone", "--depth", "1", repoURL, shallowDir)
		if c := runGit(t, shallowDir, "rev-list", "--count", "HEAD"); c != "1" {
			t.Errorf("protocol v%s shallow clone commit count = %s; want 1", ver, c)
		}
		runGit(t, shallowDir, "-c", "protocol.version="+ver, "fetch", "--unshallow")
		if c := runGit(t, shallowDir, "rev-list", "--count", "HEAD"); c != "3" {
			t.Errorf("protocol v%s after --unshallow count = %s; want 3", ver, c)
		}
	}

	// 7. Incremental fetch on existing clone after pushing commit 4 + feature branch.
	incDir := filepath.Join(t.TempDir(), "inc")
	runGit(t, t.TempDir(), "-c", "protocol.version=2", "clone", repoURL, incDir)

	writeFile(t, filepath.Join(work, "extra.txt"), "commit 4\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Fourth commit")
	runGit(t, work, "checkout", "-b", "feature/ui")
	writeFile(t, filepath.Join(work, "feature.txt"), "feature branch\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Feature commit")
	runGit(t, work, "push", "--atomic", "origin", "main", "feature/ui")

	runGit(t, incDir, "-c", "protocol.version=2", "pull", "origin", "main")
	if c := runGit(t, incDir, "rev-list", "--count", "HEAD"); c != "4" {
		t.Errorf("incremental v2 pull commit count = %s; want 4", c)
	}
	runGit(t, incDir, "-c", "protocol.version=1", "fetch", "origin", "feature/ui")
	runGit(t, incDir, "checkout", "FETCH_HEAD")
	if _, err := os.Stat(filepath.Join(incDir, "feature.txt")); err != nil {
		t.Errorf("incremental v1 fetch missing feature.txt: %v", err)
	}

	// 8. Atomic push failure when one ref is stale rolls back ALL refs, and --force-with-lease works.
	staleClone := filepath.Join(t.TempDir(), "stale")
	runGit(t, t.TempDir(), "clone", repoURL, staleClone)
	writeFile(t, filepath.Join(work, "advance.txt"), "advance main\n")
	runGit(t, work, "checkout", "main")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Advance main")
	runGit(t, work, "push", "origin", "main")

	// staleClone has an outdated main; pushing main + new-branch with --atomic MUST fail both.
	writeFile(t, filepath.Join(staleClone, "conflict.txt"), "stale edit\n")
	runGit(t, staleClone, "add", ".")
	runGit(t, staleClone, "commit", "-m", "Conflicting commit")
	runGit(t, staleClone, "branch", "should-not-exist")
	if _, err := runGitErr(t, staleClone, "push", "--atomic", "origin", "main", "should-not-exist"); err == nil {
		t.Fatal("expected atomic push with stale main to fail")
	}
	st, _, err = gitHandler.Store().LoadState(t.Context(), "acme/demo/git")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := st.Refs["refs/heads/should-not-exist"]; exists {
		t.Errorf("atomic push failure leaked refs/heads/should-not-exist")
	}

	// 9. Delete remote branch.
	runGit(t, work, "push", "origin", "--delete", "feature/ui")
	st, _, err = gitHandler.Store().LoadState(t.Context(), "acme/demo/git")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := st.Refs["refs/heads/feature/ui"]; exists {
		t.Errorf("expected refs/heads/feature/ui to be deleted")
	}

	// 10. Multi-node check: a brand-new HTTPHandler (fresh Node 2 with empty
	// index cache) backed by the same OCI registry serves the full repo cleanly.
	node2 := httptest.NewServer(gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg}))
	defer node2.Close()
	node2Clone := filepath.Join(t.TempDir(), "node2")
	runGit(t, t.TempDir(), "clone", node2.URL+"/git/acme/demo.git", node2Clone)
	if c := runGit(t, node2Clone, "rev-list", "--count", "HEAD"); c != "5" {
		t.Errorf("node2 clone commit count = %s; want 5", c)
	}

	// 11. Verify Forge UI displays the Git repository in catalog and detail page.
	resp, err := http.Get(srv.URL + "/?type=git")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?type=git = %d; want 200", resp.StatusCode)
	}

	detailResp, err := http.Get(srv.URL + "/git/acme/demo")
	if err != nil {
		t.Fatal(err)
	}
	defer detailResp.Body.Close()
	if detailResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /git/acme/demo = %d; want 200", detailResp.StatusCode)
	}
}

func TestGitSmartHTTPScopedAuth(t *testing.T) {
	requireGit(t)

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	aliceHash, err := auth.HashBcrypt("alice-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	readerHash, err := auth.HashBcrypt("reader-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	ciToken, ciTokenHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}

	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{Username: "alice", PasswordHash: aliceHash},
			{
				Username:     "reader",
				PasswordHash: readerHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme/**"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
		},
		Tokens: []auth.Token{
			{
				Name:      "ci-git",
				TokenHash: ciTokenHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme/app/git"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry: reg,
		Auth:     authenticator,
	})
	srv := httptest.NewServer(gitHandler)
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	authURL := func(user, pass, repo string) string {
		cp := *u
		cp.User = url.UserPassword(user, pass)
		cp.Path = "/git/" + repo + ".git"
		return cp.String()
	}

	// Unauthenticated clone fails.
	if _, err := runGitErr(t, t.TempDir(), "clone", srv.URL+"/git/acme/app.git", filepath.Join(t.TempDir(), "unauth")); err == nil {
		t.Fatal("expected unauthenticated clone to fail")
	}

	// Push as ci-token (__token__:<token>) to acme/app succeeds.
	work := filepath.Join(t.TempDir(), "work")
	_ = os.MkdirAll(work, 0o755)
	runGit(t, work, "init", "-b", "main")
	writeFile(t, filepath.Join(work, "hello.txt"), "hi\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "initial")
	runGit(t, work, "push", authURL("__token__", ciToken, "acme/app"), "main")

	// ci-token cannot push to other/repo.
	if _, err := runGitErr(t, work, "push", authURL("__token__", ciToken, "other/repo"), "main"); err == nil {
		t.Fatal("expected scoped token push to other/repo to fail")
	}

	// reader can clone acme/app, but cannot push.
	readerClone := filepath.Join(t.TempDir(), "reader")
	runGit(t, t.TempDir(), "clone", authURL("reader", "reader-pass", "acme/app"), readerClone)
	writeFile(t, filepath.Join(readerClone, "nope.txt"), "blocked\n")
	runGit(t, readerClone, "add", ".")
	runGit(t, readerClone, "commit", "-m", "blocked push")
	if _, err := runGitErr(t, readerClone, "push", "origin", "main"); err == nil {
		t.Fatal("expected pull-only reader push to fail")
	}
}

func TestGitConcurrentPushesToDifferentBranches(t *testing.T) {
	requireGit(t)

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	srv := httptest.NewServer(gitHandler)
	defer srv.Close()
	repoURL := srv.URL + "/git/acme/concurrent.git"

	// Seed main branch first.
	seed := filepath.Join(t.TempDir(), "seed")
	_ = os.MkdirAll(seed, 0o755)
	runGit(t, seed, "init", "-b", "main")
	writeFile(t, filepath.Join(seed, "base.txt"), "base\n")
	runGit(t, seed, "add", ".")
	runGit(t, seed, "commit", "-m", "base")
	runGit(t, seed, "push", repoURL, "main")

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			dir := filepath.Join(t.TempDir(), fmt.Sprintf("w%d", id))
			if out, err := runGitErr(t, t.TempDir(), "clone", repoURL, dir); err != nil {
				errs <- fmt.Errorf("worker %d clone: %w (%s)", id, err, out)
				return
			}
			branch := fmt.Sprintf("branch-%d", id)
			if out, err := runGitErr(t, dir, "checkout", "-b", branch); err != nil {
				errs <- fmt.Errorf("worker %d checkout: %w (%s)", id, err, out)
				return
			}
			writeFile(t, filepath.Join(dir, fmt.Sprintf("file-%d.txt", id)), fmt.Sprintf("worker %d\n", id))
			if out, err := runGitErr(t, dir, "add", "."); err != nil {
				errs <- fmt.Errorf("worker %d add: %w (%s)", id, err, out)
				return
			}
			if out, err := runGitErr(t, dir, "commit", "-m", fmt.Sprintf("commit %d", id)); err != nil {
				errs <- fmt.Errorf("worker %d commit: %w (%s)", id, err, out)
				return
			}
			if out, err := runGitErr(t, dir, "push", "origin", branch); err != nil {
				errs <- fmt.Errorf("worker %d push: %w (%s)", id, err, out)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	st, _, err := gitHandler.Store().LoadState(t.Context(), "acme/concurrent/git")
	if err != nil {
		t.Fatal(err)
	}
	for i := range workers {
		ref := fmt.Sprintf("refs/heads/branch-%d", i)
		if st.Refs[ref] == "" {
			t.Errorf("concurrent push lost ref %s", ref)
		}
	}
}

func randomHex(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestGitLSMTieredCompactionAndBundleURI(t *testing.T) {
	requireGit(t)

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:            reg,
		CompactionThreshold: 2, // compact every 2 L0 pushes
	})
	defer gitHandler.Store().Close()

	var bundleHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/bundle/") {
			bundleHits.Add(1)
		}
		gitHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	repoURL := srv.URL + "/git/acme/lsm.git"
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "init", "-b", "main")
	runGit(t, work, "remote", "add", "origin", repoURL)

	// Push 1 (seed ~32 KiB incompressible file so L2 pack is substantial).
	writeFile(t, filepath.Join(work, "seed.dat"), randomHex(t, 16*1024))
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Commit 1: seed data")
	runGit(t, work, "push", "-u", "origin", "main")

	st, _, err := gitHandler.Store().LoadState(t.Context(), "acme/lsm/git")
	if err != nil || len(st.Packs) != 1 || st.Packs[0].Level != 0 || st.Bundle != nil {
		t.Fatalf("after push 1: expected 1 L0 pack and no bundle, got packs=%+v bundle=%+v err=%v", st.Packs, st.Bundle, err)
	}

	// Push 2 triggers initial promotion straight to L2 + Git v2 bundle.
	writeFile(t, filepath.Join(work, "note.txt"), "commit 2\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Commit 2: promote to L2")
	runGit(t, work, "push", "origin", "main")
	gitHandler.Store().WaitCompaction()

	st, _, err = gitHandler.Store().LoadState(t.Context(), "acme/lsm/git")
	if err != nil || len(st.Packs) != 1 || st.Packs[0].Level != 2 || st.Bundle == nil {
		t.Fatalf("after push 2: expected 1 L2 pack + bundle, got packs=%+v bundle=%+v err=%v", st.Packs, st.Bundle, err)
	}
	origL2Digest := st.Packs[0].PackDigest
	origBundle := *st.Bundle

	// Pushes 3 and 4 are tiny (<25% of L2) -> L0 compacts into L1 WITHOUT rewriting L2!
	for _, n := range []int{3, 4} {
		writeFile(t, filepath.Join(work, "note.txt"), fmt.Sprintf("commit %d\n", n))
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", fmt.Sprintf("Commit %d", n))
		runGit(t, work, "push", "origin", "main")
	}
	gitHandler.Store().WaitCompaction()

	st, _, err = gitHandler.Store().LoadState(t.Context(), "acme/lsm/git")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Packs) != 2 || st.Packs[0].Level != 2 || st.Packs[0].PackDigest != origL2Digest || st.Packs[1].Level != 1 {
		t.Fatalf("expected [L2(unchanged), L1] after tiny pushes, got %+v", st.Packs)
	}
	if st.Bundle == nil || st.Bundle.Digest != origBundle.Digest {
		t.Fatalf("expected bundle to remain unchanged during L1 compaction, got %+v", st.Bundle)
	}

	// Clone with real Git Protocol v2 bundle-uri enabled: client must fetch the
	// L2 bundle first and then incrementally fetch commits 3 and 4 from L1!
	bundleClone := filepath.Join(t.TempDir(), "bundle-clone")
	cloneOut := runGit(t, t.TempDir(), "-c", "protocol.version=2", "-c", "transfer.bundleURI=true", "clone", repoURL, bundleClone)
	if bundleHits.Load() < 1 {
		t.Fatalf("expected git clone to download bundle-uri at least once, got %d hits\n%s", bundleHits.Load(), cloneOut)
	}
	if c := runGit(t, bundleClone, "rev-list", "--count", "HEAD"); c != "4" {
		t.Fatalf("bundle-uri clone commit count = %s; want 4", c)
	}
	gotNote, err := os.ReadFile(filepath.Join(bundleClone, "note.txt"))
	if err != nil || string(gotNote) != "commit 4\n" {
		t.Fatalf("bundle-uri clone note.txt = %q (err=%v); want commit 4", string(gotNote), err)
	}

	// Pushes 5 and 6 add >25% new data -> promotes L0+L1+L2 into a fresh L2 + fresh bundle!
	writeFile(t, filepath.Join(work, "big5.dat"), randomHex(t, 12*1024))
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Commit 5: large data")
	runGit(t, work, "push", "origin", "main")

	writeFile(t, filepath.Join(work, "big6.dat"), randomHex(t, 12*1024))
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "Commit 6: trigger L2 promotion")
	runGit(t, work, "push", "origin", "main")
	gitHandler.Store().WaitCompaction()

	st, _, err = gitHandler.Store().LoadState(t.Context(), "acme/lsm/git")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Packs) != 1 || st.Packs[0].Level != 2 || st.Packs[0].PackDigest == origL2Digest {
		t.Fatalf("expected promotion to 1 fresh L2 pack, got %+v (orig=%s)", st.Packs, origL2Digest)
	}
	if st.Bundle == nil || st.Bundle.Digest == origBundle.Digest || st.Bundle.CreationToken <= origBundle.CreationToken {
		t.Fatalf("expected refreshed bundle with higher creationToken, got %+v (orig=%+v)", st.Bundle, origBundle)
	}

	// Verify fresh bundle-uri clone gets all 6 commits cleanly.
	bundleHits.Store(0)
	bundleClone2 := filepath.Join(t.TempDir(), "bundle-clone-2")
	runGit(t, t.TempDir(), "-c", "protocol.version=2", "-c", "transfer.bundleURI=true", "clone", repoURL, bundleClone2)
	if bundleHits.Load() < 1 {
		t.Fatalf("expected refreshed bundle-uri download, got 0 hits")
	}
	if c := runGit(t, bundleClone2, "rev-list", "--count", "HEAD"); c != "6" {
		t.Fatalf("refreshed bundle-uri clone commit count = %s; want 6", c)
	}
}

type mockRedirectRegistry struct {
	oci.Registry
	target string
}

var _ ociserver.Redirecter = (*mockRedirectRegistry)(nil)

func (m *mockRedirectRegistry) Redirect(_ *http.Request, _ oci.Descriptor, _ string) (bool, string, error) {
	return true, m.target, nil
}

func TestGitBundleURIS3Redirect(t *testing.T) {
	requireGit(t)

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	const presigned = "https://s3.example.com/cairn/blobs/bundle?X-Amz-Signature=deadbeef"
	wrapped := &mockRedirectRegistry{Registry: reg, target: presigned}
	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:            wrapped,
		CompactionThreshold: 1, // promote immediately on push 1
	})
	defer gitHandler.Store().Close()
	srv := httptest.NewServer(gitHandler)
	defer srv.Close()

	work := filepath.Join(t.TempDir(), "work")
	_ = os.MkdirAll(work, 0o755)
	runGit(t, work, "init", "-b", "main")
	writeFile(t, filepath.Join(work, "hello.txt"), "hello\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "initial")
	runGit(t, work, "push", srv.URL+"/git/acme/redir.git", "main")
	gitHandler.Store().WaitCompaction()

	st, _, err := gitHandler.Store().LoadState(t.Context(), "acme/redir/git")
	if err != nil || st == nil || st.Bundle == nil {
		t.Fatalf("expected bundle after push, got st=%+v err=%v", st, err)
	}

	// Active bundle digest redirects 307 to S3 presigned URL.
	rec := httptest.NewRecorder()
	gitHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/git/acme/redir.git/bundle/"+st.Bundle.Digest.String(), nil))
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != presigned {
		t.Fatalf("GET active bundle = %d loc=%q; want 307 %q", rec.Code, rec.Header().Get("Location"), presigned)
	}

	// Non-active digest (for example the raw pack digest) must return 404.
	rec = httptest.NewRecorder()
	gitHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/git/acme/redir.git/bundle/"+st.Packs[0].PackDigest.String(), nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET non-bundle digest = %d; want 404", rec.Code)
	}
}

func TestStoreRepoAndRefManagement(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	store := gitpkg.NewStore(reg)
	ctx := t.Context()

	_, ociRepo, err := gitpkg.RepoForGit("acme/manage")
	if err != nil {
		t.Fatal(err)
	}

	// Nonexistent repo guards.
	if _, err := store.SetDefaultBranch(ctx, ociRepo, "main"); !errors.Is(err, gitpkg.ErrRepoNotFound) {
		t.Fatalf("SetDefaultBranch(missing) = %v; want ErrRepoNotFound", err)
	}
	if _, err := store.DeleteRef(ctx, ociRepo, "refs/heads/main"); !errors.Is(err, gitpkg.ErrRepoNotFound) {
		t.Fatalf("DeleteRef(missing) = %v; want ErrRepoNotFound", err)
	}
	if err := store.DeleteRepo(ctx, ociRepo); !errors.Is(err, gitpkg.ErrRepoNotFound) {
		t.Fatalf("DeleteRepo(missing) = %v; want ErrRepoNotFound", err)
	}

	// CreateRepo with custom default branch and duplicate rejection.
	if _, err := store.CreateRepo(ctx, ociRepo, "acme/manage", "bad..branch"); !errors.Is(err, gitpkg.ErrInvalidRefName) {
		t.Fatalf("CreateRepo(invalid branch) = %v; want ErrInvalidRefName", err)
	}
	st, err := store.CreateRepo(ctx, ociRepo, "acme/manage", "develop")
	if err != nil {
		t.Fatalf("CreateRepo: %v", err)
	}
	if st.Head != "refs/heads/develop" || st.Name != "acme/manage" {
		t.Fatalf("unexpected initial state: %+v", st)
	}
	if _, err := store.CreateRepo(ctx, ociRepo, "acme/manage", "main"); !errors.Is(err, gitpkg.ErrRepoExists) {
		t.Fatalf("duplicate CreateRepo = %v; want ErrRepoExists", err)
	}

	// Seed two branches and a tag in _refs state.
	fakeOID1 := strings.Repeat("a", 40)
	fakeOID2 := strings.Repeat("b", 40)
	_, err = store.UpdateState(ctx, ociRepo, "acme/manage", func(s *gitpkg.RepoState) error {
		s.Refs["refs/heads/develop"] = fakeOID1
		s.Refs["refs/heads/main"] = fakeOID2
		s.Refs["refs/tags/v0.1.0"] = fakeOID2
		return nil
	})
	if err != nil {
		t.Fatalf("seed refs: %v", err)
	}

	// SetDefaultBranch validation and switch.
	if _, err := store.SetDefaultBranch(ctx, ociRepo, "nonexistent"); !errors.Is(err, gitpkg.ErrRefNotFound) {
		t.Fatalf("SetDefaultBranch(nonexistent) = %v; want ErrRefNotFound", err)
	}
	st, err = store.SetDefaultBranch(ctx, ociRepo, "main")
	if err != nil {
		t.Fatalf("SetDefaultBranch(main): %v", err)
	}
	if st.Head != "refs/heads/main" {
		t.Fatalf("Head = %q; want refs/heads/main", st.Head)
	}

	// DeleteRef refuses default branch, deletes other branch and tag.
	if _, err := store.DeleteRef(ctx, ociRepo, "refs/heads/main"); !errors.Is(err, gitpkg.ErrDeleteDefaultBranch) {
		t.Fatalf("DeleteRef(default) = %v; want ErrDeleteDefaultBranch", err)
	}
	if _, err := store.DeleteRef(ctx, ociRepo, "refs/heads/develop"); err != nil {
		t.Fatalf("DeleteRef(develop): %v", err)
	}
	st, err = store.DeleteRef(ctx, ociRepo, "refs/tags/v0.1.0")
	if err != nil {
		t.Fatalf("DeleteRef(v0.1.0): %v", err)
	}
	if len(st.Refs) != 1 || st.Refs["refs/heads/main"] != fakeOID2 {
		t.Fatalf("unexpected refs after delete: %+v", st.Refs)
	}

	// DeleteRepo removes _refs tag.
	if err := store.DeleteRepo(ctx, ociRepo); err != nil {
		t.Fatalf("DeleteRepo: %v", err)
	}
	loaded, _, err := store.LoadState(ctx, ociRepo)
	if err != nil || loaded != nil {
		t.Fatalf("LoadState after DeleteRepo = (%+v, %v); want (nil, nil)", loaded, err)
	}
}

type compactRaceHookRegistry struct {
	oci.Registry
	onPushBlob func()
	once       sync.Once
}

func (r *compactRaceHookRegistry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	if r.onPushBlob != nil {
		r.once.Do(r.onPushBlob)
	}
	return r.Registry.PushBlobChunked(ctx, repo, chunkSize)
}

func TestConcurrentInitialStateUpdatesAndCompactionRefRace(t *testing.T) {
	requireGit(t)
	ctx := t.Context()

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()
	store := gitpkg.NewStore(reg)

	// 1. Concurrent initial CreateRepo calls: exactly 1 succeeds, others get ErrRepoExists.
	const createWorkers = 12
	var createdCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range createWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := store.CreateRepo(ctx, "acme/race-create/git", "acme/race-create", "main")
			if err == nil {
				createdCount.Add(1)
			} else if !errors.Is(err, gitpkg.ErrRepoExists) {
				t.Errorf("unexpected CreateRepo error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if createdCount.Load() != 1 {
		t.Fatalf("CreateRepo succeeded %d times; want 1", createdCount.Load())
	}

	// 2. Concurrent initial UpdateState on an unborn repo: all 12 refs survive without lost updates.
	const refWorkers = 12
	start2 := make(chan struct{})
	errs := make(chan error, refWorkers)
	for i := range refWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start2
			ref := fmt.Sprintf("refs/heads/b-%02d", idx)
			oid := fmt.Sprintf("%040x", idx+1)
			_, err := store.UpdateState(ctx, "acme/race-refs/git", "acme/race-refs", func(s *gitpkg.RepoState) error {
				s.Refs[ref] = oid
				return nil
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	close(start2)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent initial UpdateState: %v", err)
	}
	st, _, err := store.LoadState(ctx, "acme/race-refs/git")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Refs) != refWorkers {
		t.Fatalf("lost initial refs: got %d, want %d (%v)", len(st.Refs), refWorkers, st.Refs)
	}

	// 3. Compaction ref-change race: push branch-a + branch-b (2 packs), delete branch-b so
	// branch-b's commit is unreachable in snapshot, then while Compact is writing the L2 pack,
	// revive refs/heads/revived pointing to branch-b's commit (still in oldPacks).
	// Compact must abort the swap rather than dropping the pack containing branch-b's commit.
	h := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	srv := httptest.NewServer(h)
	defer srv.Close()

	work := t.TempDir()
	runGit(t, work, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("alpha\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "commit a")
	remoteURL := srv.URL + "/git/acme/compact-race.git"
	runGit(t, work, "remote", "add", "origin", remoteURL)
	runGit(t, work, "push", "origin", "main")

	runGit(t, work, "checkout", "-b", "feature")
	if err := os.WriteFile(filepath.Join(work, "b.txt"), []byte("beta-only-in-old-pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "commit b")
	featureOID := strings.TrimSpace(runGit(t, work, "rev-parse", "HEAD"))
	runGit(t, work, "push", "origin", "feature")

	// Delete feature ref (its objects remain in oldPacks[1]).
	ociRepo := "acme/compact-race/git"
	if _, err := store.DeleteRef(ctx, ociRepo, "refs/heads/feature"); err != nil {
		t.Fatalf("DeleteRef(feature): %v", err)
	}

	// Hook Compact's pack upload so refs/heads/revived is created pointing to featureOID mid-compaction.
	hooked := &compactRaceHookRegistry{
		Registry: reg,
		onPushBlob: func() {
			_, _ = store.UpdateState(ctx, ociRepo, "acme/compact-race", func(s *gitpkg.RepoState) error {
				s.Refs["refs/heads/revived"] = featureOID
				return nil
			})
		},
	}
	hookedStore := gitpkg.NewStore(hooked)
	compacted, err := hookedStore.Compact(ctx, ociRepo)
	if err != nil {
		t.Fatalf("Compact returned error: %v", err)
	}
	if compacted {
		t.Fatal("expected Compact to abort stale swap when concurrent ref referenced pruned objects")
	}

	// Verify cloning the revived branch still succeeds with zero missing objects!
	cloneDir := filepath.Join(t.TempDir(), "clone")
	runGit(t, filepath.Dir(cloneDir), "clone", "-b", "revived", remoteURL, cloneDir)
	gotContent, err := os.ReadFile(filepath.Join(cloneDir, "b.txt"))
	if err != nil || string(gotContent) != "beta-only-in-old-pack\n" {
		t.Fatalf("cloned revived branch b.txt = (%q, %v); want beta-only-in-old-pack", string(gotContent), err)
	}
}

func makePktLine(s string) []byte {
	return []byte(fmt.Sprintf("%04x%s", len(s)+4, s))
}

func TestProtocolValidationSSHShutdownAndBundleRouting(t *testing.T) {
	ctx := t.Context()
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	store := gitpkg.NewStore(reg)
	svc := gitpkg.NewService(store)
	ociRepo := "acme/validate/git"
	mainOID := strings.Repeat("a", 40)
	zeroOID := strings.Repeat("0", 40)
	if _, err := store.UpdateState(ctx, ociRepo, "acme/validate", func(s *gitpkg.RepoState) error {
		s.Head = "refs/heads/main"
		s.Refs["refs/heads/main"] = mainOID
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Malformed OIDs in ReceivePack must be rejected before IngestPack without touching _refs.
	for _, badCmd := range []string{
		"INVALID " + zeroOID + " refs/heads/main\x00report-status\n",
		zeroOID + " " + strings.Repeat("a", 39) + "Z refs/heads/other\x00report-status\n",
	} {
		var reqBuf, respBuf bytes.Buffer
		reqBuf.Write(makePktLine(badCmd))
		reqBuf.WriteString("0000")
		if err := svc.ReceivePack(ctx, ociRepo, "acme/validate", auth.Principal{FullAccess: true}, &reqBuf, &respBuf); err == nil {
			t.Errorf("ReceivePack accepted malformed OID command %q", badCmd)
		}
	}

	// 2. Deleting default branch (refs/heads/main) and pushing invalid ref (refs/heads/.hidden) must be rejected.
	for _, tc := range []struct {
		name string
		cmd  string
		want string
	}{
		{
			name: "delete default branch",
			cmd:  mainOID + " " + zeroOID + " refs/heads/main\x00report-status\n",
			want: "ng refs/heads/main cannot delete default branch",
		},
		{
			name: "dot-prefixed ref component",
			cmd:  zeroOID + " " + zeroOID + " refs/heads/.hidden\x00report-status\n",
			want: "ng refs/heads/.hidden invalid ref name",
		},
		{
			name: "non-heads-or-tags ref",
			cmd:  zeroOID + " " + zeroOID + " refs/notes/commits\x00report-status\n",
			want: "ng refs/notes/commits invalid ref name",
		},
	} {
		var reqBuf, respBuf bytes.Buffer
		reqBuf.Write(makePktLine(tc.cmd))
		reqBuf.WriteString("0000")
		if err := svc.ReceivePack(ctx, ociRepo, "acme/validate", auth.Principal{FullAccess: true}, &reqBuf, &respBuf); err != nil {
			t.Fatalf("%s: ReceivePack unexpected error: %v", tc.name, err)
		}
		if !strings.Contains(respBuf.String(), tc.want) {
			t.Errorf("%s: response = %q; want substring %q", tc.name, respBuf.String(), tc.want)
		}
	}
	st, _, err := store.LoadState(ctx, ociRepo)
	if err != nil {
		t.Fatal(err)
	}
	if st.Refs["refs/heads/main"] != mainOID || len(st.Refs) != 1 {
		t.Fatalf("_refs corrupted after rejected pushes: %+v", st.Refs)
	}

	// 3. Malformed want/have OIDs in UploadPack (v1 & v2) must be rejected.
	{
		var reqBuf, respBuf bytes.Buffer
		reqBuf.Write(makePktLine("command=fetch\n"))
		reqBuf.WriteString("0001")
		reqBuf.Write(makePktLine("want NOT-A-VALID-OID\n"))
		reqBuf.Write(makePktLine("done\n"))
		reqBuf.WriteString("0000")
		if err := svc.UploadPack(ctx, ociRepo, 2, true, &reqBuf, &respBuf); err == nil {
			t.Error("UploadPack v2 accepted invalid want OID")
		}
	}

	// 4. Idle open SSH connection must NOT deadlock SSHServer.Serve during ctx cancellation.
	hostKey, err := gitpkg.LoadOrCreateHostKey(filepath.Join(t.TempDir(), "host_ed25519"))
	if err != nil {
		t.Fatalf("LoadOrCreateHostKey: %v", err)
	}
	sshSrv, err := gitpkg.NewSSHServer(gitpkg.SSHOptions{
		Service: svc,
		HostKey: hostKey,
	})
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(ctx)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- sshSrv.Serve(srvCtx, ln, 150*time.Millisecond)
	}()

	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "git",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(hostKey)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		srvCancel()
		t.Fatalf("ssh.Dial: %v", err)
	}
	defer client.Close()

	// Cancel server context while client remains completely idle.
	startShutdown := time.Now()
	srvCancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("SSHServer.Serve returned error: %v", err)
		}
		if elapsed := time.Since(startShutdown); elapsed > 2*time.Second {
			t.Fatalf("SSHServer.Serve shutdown took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSHServer.Serve deadlocked on idle SSH connection during shutdown")
	}

	// 5. Smart HTTP /bundle/ routing must not hijack UI browser paths containing /bundle/.
	for _, uiPath := range []string{
		"/git/acme/bundle/-/blob/main/internal/bundle/loader.go",
		"/git/acme/app/-/tree/main/bundle/foo",
		"/git/acme/bundle/info/other",
	} {
		if gitpkg.IsSmartHTTPPath(uiPath) {
			t.Errorf("IsSmartHTTPPath(%q) = true; want false", uiPath)
		}
	}
	const validBundlePath = "/git/acme/bundle.git/bundle/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !gitpkg.IsSmartHTTPPath(validBundlePath) {
		t.Errorf("IsSmartHTTPPath(%q) = false; want true", validBundlePath)
	}
	httpHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	rec := httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/git/acme/bundle/-/blob/main/internal/bundle/loader.go", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("HTTPHandler on UI /-/ path = %d; want 404", rec.Code)
	}
}

func TestUploadPackGzipBombRejected(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	// Construct a tiny gzip payload expanding to >9 MiB of repeated protocol v2 `have` pkt-lines.
	var gzBuf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = gw.Write([]byte("0011command=fetch\n0001"))
	haveLine := []byte("0032have 0123456789abcdef0123456789abcdef01234567\n") // 50 bytes each
	for range 190_000 {                                                       // ~9.5 MiB uncompressed
		_, _ = gw.Write(haveLine)
	}
	_, _ = gw.Write([]byte("0000"))
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	httpHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	req := httptest.NewRequest(http.MethodPost, "/git/acme/bomb.git/git-upload-pack", bytes.NewReader(gzBuf.Bytes()))
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Git-Protocol", "version=2")
	rec := httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Fatalf("gzipped upload-pack bomb = %d; want 413 or 400", rec.Code)
	}
}

func storeMemoryObject(t *testing.T, mem *memory.Storage, objType plumbing.ObjectType, payload []byte) plumbing.Hash {
	t.Helper()
	o := mem.NewEncodedObject()
	o.SetType(objType)
	o.SetSize(int64(len(payload)))
	w, err := o.Writer()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	h, err := mem.SetEncodedObject(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func encodeMemoryPack(t *testing.T, mem *memory.Storage, hashes []plumbing.Hash) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := packfile.NewEncoder(&buf, mem, false)
	if _, err := enc.Encode(hashes, 0); err != nil {
		t.Fatalf("packfile.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestIterativeRevwalk10kChain(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	store := gitpkg.NewStore(reg)
	defer store.Close()
	svc := &gitpkg.Service{Store: store}
	ctx := t.Context()

	_, ociRepo, err := gitpkg.RepoForGit("acme/deep")
	if err != nil {
		t.Fatal(err)
	}

	const chainDepth = 10_000
	mem := memory.NewStorage()
	hashes := make([]plumbing.Hash, 0, chainDepth+2)

	blobHash := storeMemoryObject(t, mem, plumbing.BlobObject, []byte("hello deep chain\n"))
	hashes = append(hashes, blobHash)

	tree := &object.Tree{
		Entries: []object.TreeEntry{
			{Name: "README.md", Mode: filemode.Regular, Hash: blobHash},
		},
	}
	treeObj := mem.NewEncodedObject()
	if err := tree.Encode(treeObj); err != nil {
		t.Fatal(err)
	}
	treeHash, err := mem.SetEncodedObject(treeObj)
	if err != nil {
		t.Fatal(err)
	}
	hashes = append(hashes, treeHash)

	baseTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	var parentHash plumbing.Hash
	var penultimateHash plumbing.Hash
	for i := range chainDepth {
		sig := object.Signature{
			Name:  "Deep Tester",
			Email: "deep@example.com",
			When:  baseTime.Add(time.Duration(i) * time.Minute),
		}
		commit := &object.Commit{
			Author:    sig,
			Committer: sig,
			Message:   fmt.Sprintf("commit %d\n", i+1),
			TreeHash:  treeHash,
		}
		if i > 0 {
			commit.ParentHashes = []plumbing.Hash{parentHash}
		}
		co := mem.NewEncodedObject()
		if err := commit.Encode(co); err != nil {
			t.Fatal(err)
		}
		ch, err := mem.SetEncodedObject(co)
		if err != nil {
			t.Fatal(err)
		}
		if i == chainDepth-2 {
			penultimateHash = ch
		}
		parentHash = ch
		hashes = append(hashes, ch)
	}
	tipHash := parentHash
	packBytes := encodeMemoryPack(t, mem, hashes)

	// Push 10,000-commit chain via ReceivePack (exercises iterative verifyConnectivity).
	zeroOID := strings.Repeat("0", 40)
	var reqBuf, respBuf bytes.Buffer
	reqBuf.Write(makePktLine(fmt.Sprintf("%s %s refs/heads/main\x00report-status\n", zeroOID, tipHash.String())))
	reqBuf.WriteString("0000")
	reqBuf.Write(packBytes)
	if err := svc.ReceivePack(ctx, ociRepo, "acme/deep", auth.Principal{FullAccess: true}, &reqBuf, &respBuf); err != nil {
		t.Fatalf("ReceivePack 10k chain: %v", err)
	}
	if !strings.Contains(respBuf.String(), "ok refs/heads/main") {
		t.Fatalf("ReceivePack rejected 10k chain: %q", respBuf.String())
	}

	// Full UploadPack v2 fetch of all 10,000 commits exercises iterative walkCommit.
	{
		var fetchReq, fetchResp bytes.Buffer
		fetchReq.Write(makePktLine("command=fetch\n"))
		fetchReq.WriteString("0001")
		fetchReq.Write(makePktLine("want " + tipHash.String() + "\n"))
		fetchReq.Write(makePktLine("done\n"))
		fetchReq.WriteString("0000")
		if err := svc.UploadPack(ctx, ociRepo, 2, true, &fetchReq, &fetchResp); err != nil {
			t.Fatalf("UploadPack full 10k chain: %v", err)
		}
		if !bytes.Contains(fetchResp.Bytes(), []byte("PACK")) {
			t.Fatal("UploadPack full 10k response missing PACK payload")
		}
	}

	// Incremental UploadPack v2 fetch with `have` at commit 9999 must return a tiny
	// delta pack containing only the tip commit (not all 10,000 historical commits).
	{
		var incReq, incResp bytes.Buffer
		incReq.Write(makePktLine("command=fetch\n"))
		incReq.WriteString("0001")
		incReq.Write(makePktLine("want " + tipHash.String() + "\n"))
		incReq.Write(makePktLine("have " + penultimateHash.String() + "\n"))
		incReq.Write(makePktLine("done\n"))
		incReq.WriteString("0000")
		if err := svc.UploadPack(ctx, ociRepo, 2, true, &incReq, &incResp); err != nil {
			t.Fatalf("UploadPack incremental 10k chain: %v", err)
		}
		if !bytes.Contains(incResp.Bytes(), []byte("PACK")) {
			t.Fatal("UploadPack incremental response missing PACK payload")
		}
		if incResp.Len() > 8192 {
			t.Fatalf("incremental fetch response = %d bytes; want small delta (<8 KiB)", incResp.Len())
		}
	}
}

func TestFSObjectLargeBlobStreamingConcurrent(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	store := gitpkg.NewStore(reg)
	defer store.Close()
	svc := &gitpkg.Service{Store: store}
	ctx := t.Context()

	_, ociRepo, err := gitpkg.RepoForGit("acme/large")
	if err != nil {
		t.Fatal(err)
	}

	// Build two >5 MiB blobs (exceeding the 4 MiB FSObject streaming threshold).
	const blobSize = 5 << 20
	blobA := make([]byte, blobSize)
	blobB := make([]byte, blobSize)
	for i := range blobSize {
		blobA[i] = byte((i*31 + 7) & 0xff)
		blobB[i] = byte((i*17 + 13) & 0xff)
	}

	mem := memory.NewStorage()
	hA := storeMemoryObject(t, mem, plumbing.BlobObject, blobA)
	hB := storeMemoryObject(t, mem, plumbing.BlobObject, blobB)

	tree := &object.Tree{
		Entries: []object.TreeEntry{
			{Name: "a.bin", Mode: filemode.Regular, Hash: hA},
			{Name: "b.bin", Mode: filemode.Regular, Hash: hB},
		},
	}
	treeObj := mem.NewEncodedObject()
	if err := tree.Encode(treeObj); err != nil {
		t.Fatal(err)
	}
	treeHash, err := mem.SetEncodedObject(treeObj)
	if err != nil {
		t.Fatal(err)
	}
	sig := object.Signature{Name: "Tester", Email: "t@example.com", When: time.Now().UTC()}
	commit := &object.Commit{Author: sig, Committer: sig, Message: "large blobs\n", TreeHash: treeHash}
	co := mem.NewEncodedObject()
	if err := commit.Encode(co); err != nil {
		t.Fatal(err)
	}
	commitHash, err := mem.SetEncodedObject(co)
	if err != nil {
		t.Fatal(err)
	}
	packBytes := encodeMemoryPack(t, mem, []plumbing.Hash{hA, hB, treeHash, commitHash})

	var reqBuf, respBuf bytes.Buffer
	reqBuf.Write(makePktLine(fmt.Sprintf("%s %s refs/heads/main\x00report-status\n", strings.Repeat("0", 40), commitHash.String())))
	reqBuf.WriteString("0000")
	reqBuf.Write(packBytes)
	if err := svc.ReceivePack(ctx, ociRepo, "acme/large", auth.Principal{FullAccess: true}, &reqBuf, &respBuf); err != nil {
		t.Fatalf("ReceivePack large blobs: %v", err)
	}
	if !strings.Contains(respBuf.String(), "ok refs/heads/main") {
		t.Fatalf("ReceivePack large blobs rejected: %q", respBuf.String())
	}

	st, _, err := store.LoadState(ctx, ociRepo)
	if err != nil || st == nil {
		t.Fatalf("LoadState: st=%v err=%v", st, err)
	}

	// Verify EncodedObject returns a lazy streaming *packfile.FSObject for >4 MiB blobs.
	objStore := store.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer objStore.Close()
	obj, err := objStore.EncodedObject(plumbing.BlobObject, hA)
	if err != nil {
		t.Fatalf("EncodedObject(hA): %v", err)
	}
	if _, ok := obj.(*packfile.FSObject); !ok {
		t.Fatalf("expected *packfile.FSObject for 5 MiB blob, got %T", obj)
	}

	// Concurrently stream both 5 MiB blobs and run concurrent UploadPack fetches under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 12)
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			targetHash := hA
			wantBytes := blobA
			if id%2 == 1 {
				targetHash = hB
				wantBytes = blobB
			}
			o, err := objStore.EncodedObject(plumbing.BlobObject, targetHash)
			if err != nil {
				errCh <- fmt.Errorf("goroutine %d EncodedObject: %w", id, err)
				return
			}
			rc, err := o.Reader()
			if err != nil {
				errCh <- fmt.Errorf("goroutine %d Reader: %w", id, err)
				return
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				errCh <- fmt.Errorf("goroutine %d ReadAll: %w", id, err)
				return
			}
			if !bytes.Equal(got, wantBytes) {
				errCh <- fmt.Errorf("goroutine %d blob content mismatch (len=%d)", id, len(got))
			}
		}(g)
	}
	for g := range 3 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var fetchReq, fetchResp bytes.Buffer
			fetchReq.Write(makePktLine("command=fetch\n"))
			fetchReq.WriteString("0001")
			fetchReq.Write(makePktLine("want " + commitHash.String() + "\n"))
			fetchReq.Write(makePktLine("done\n"))
			fetchReq.WriteString("0000")
			if err := svc.UploadPack(ctx, ociRepo, 2, true, &fetchReq, &fetchResp); err != nil {
				errCh <- fmt.Errorf("upload-pack %d: %w", id, err)
				return
			}
			if !bytes.Contains(fetchResp.Bytes(), []byte("PACK")) {
				errCh <- fmt.Errorf("upload-pack %d missing PACK", id)
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

type deleteTrackingRegistry struct {
	oci.Registry
	mu      sync.Mutex
	deleted []oci.Digest
}

func (d *deleteTrackingRegistry) DeleteBlob(ctx context.Context, repo string, digest oci.Digest) error {
	err := d.Registry.DeleteBlob(ctx, repo, digest)
	if err == nil {
		d.mu.Lock()
		d.deleted = append(d.deleted, digest)
		d.mu.Unlock()
	}
	return err
}

func TestRejectedPushDeletesOrphanPackBlobs(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	spy := &deleteTrackingRegistry{Registry: reg}
	store := gitpkg.NewStore(spy)
	defer store.Close()
	svc := &gitpkg.Service{Store: store}
	ctx := t.Context()

	_, ociRepo, err := gitpkg.RepoForGit("acme/orphan")
	if err != nil {
		t.Fatal(err)
	}

	makeCommitPack := func(msg string) (plumbing.Hash, []byte) {
		mem := memory.NewStorage()
		bh := storeMemoryObject(t, mem, plumbing.BlobObject, []byte(msg))
		tree := &object.Tree{Entries: []object.TreeEntry{{Name: "f.txt", Mode: filemode.Regular, Hash: bh}}}
		to := mem.NewEncodedObject()
		if err := tree.Encode(to); err != nil {
			t.Fatal(err)
		}
		th, err := mem.SetEncodedObject(to)
		if err != nil {
			t.Fatal(err)
		}
		sig := object.Signature{Name: "Tester", Email: "t@example.com", When: time.Now().UTC()}
		c := &object.Commit{Author: sig, Committer: sig, Message: msg, TreeHash: th}
		co := mem.NewEncodedObject()
		if err := c.Encode(co); err != nil {
			t.Fatal(err)
		}
		ch, err := mem.SetEncodedObject(co)
		if err != nil {
			t.Fatal(err)
		}
		return ch, encodeMemoryPack(t, mem, []plumbing.Hash{bh, th, ch})
	}

	// Seed initial commit on main.
	c1, p1 := makeCommitPack("commit 1\n")
	var req1, resp1 bytes.Buffer
	req1.Write(makePktLine(fmt.Sprintf("%s %s refs/heads/main\x00report-status\n", strings.Repeat("0", 40), c1.String())))
	req1.WriteString("0000")
	req1.Write(p1)
	if err := svc.ReceivePack(ctx, ociRepo, "acme/orphan", auth.Principal{FullAccess: true}, &req1, &resp1); err != nil {
		t.Fatalf("seed ReceivePack: %v", err)
	}

	// Push a second pack with a stale old-OID so ReceivePack rejects it.
	c2, p2 := makeCommitPack("rejected commit 2\n")
	staleOld := strings.Repeat("a", 40)
	var req2, resp2 bytes.Buffer
	req2.Write(makePktLine(fmt.Sprintf("%s %s refs/heads/main\x00report-status\n", staleOld, c2.String())))
	req2.WriteString("0000")
	req2.Write(p2)
	if err := svc.ReceivePack(ctx, ociRepo, "acme/orphan", auth.Principal{FullAccess: true}, &req2, &resp2); err != nil {
		t.Fatalf("rejected ReceivePack returned transport error: %v", err)
	}
	if !strings.Contains(resp2.String(), "ng refs/heads/main") {
		t.Fatalf("expected ng status for stale ref push, got %q", resp2.String())
	}

	// Both the rejected .pack and .idx blobs must have been deleted.
	spy.mu.Lock()
	deleted := append([]oci.Digest(nil), spy.deleted...)
	spy.mu.Unlock()
	if len(deleted) != 2 {
		t.Fatalf("expected 2 deleted orphan blobs (.pack + .idx), got %d: %v", len(deleted), deleted)
	}
	for _, d := range deleted {
		if rc, err := reg.GetBlob(ctx, ociRepo, d); err == nil {
			_ = rc.Close()
			t.Errorf("orphan blob %s still exists after rejected push", d)
		}
	}
}

func TestStoreCloseDrainsAsyncCompaction(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}

	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:            reg,
		CompactionThreshold: 1,
	})
	store := gitHandler.Store()
	svc := &gitpkg.Service{Store: store}
	ctx := t.Context()

	_, ociRepo, err := gitpkg.RepoForGit("acme/drain")
	if err != nil {
		t.Fatal(err)
	}

	mem := memory.NewStorage()
	bh := storeMemoryObject(t, mem, plumbing.BlobObject, []byte("drain compaction test\n"))
	tree := &object.Tree{Entries: []object.TreeEntry{{Name: "a.txt", Mode: filemode.Regular, Hash: bh}}}
	to := mem.NewEncodedObject()
	if err := tree.Encode(to); err != nil {
		t.Fatal(err)
	}
	th, err := mem.SetEncodedObject(to)
	if err != nil {
		t.Fatal(err)
	}
	sig := object.Signature{Name: "Tester", Email: "t@example.com", When: time.Now().UTC()}
	c := &object.Commit{Author: sig, Committer: sig, Message: "drain\n", TreeHash: th}
	co := mem.NewEncodedObject()
	if err := c.Encode(co); err != nil {
		t.Fatal(err)
	}
	ch, err := mem.SetEncodedObject(co)
	if err != nil {
		t.Fatal(err)
	}
	packBytes := encodeMemoryPack(t, mem, []plumbing.Hash{bh, th, ch})

	var reqBuf, respBuf bytes.Buffer
	reqBuf.Write(makePktLine(fmt.Sprintf("%s %s refs/heads/main\x00report-status\n", strings.Repeat("0", 40), ch.String())))
	reqBuf.WriteString("0000")
	reqBuf.Write(packBytes)
	if err := svc.ReceivePack(ctx, ociRepo, "acme/drain", auth.Principal{FullAccess: true}, &reqBuf, &respBuf); err != nil {
		t.Fatalf("ReceivePack: %v", err)
	}

	// Immediately drain via Store.Close() BEFORE closing SQLite.
	store.Close()

	st, _, err := store.LoadState(ctx, ociRepo)
	if err != nil || st == nil {
		t.Fatalf("LoadState after Store.Close: st=%v err=%v", st, err)
	}
	if len(st.Packs) != 1 || st.Packs[0].Level != 2 || st.Bundle == nil {
		t.Fatalf("expected async compaction to finish during Store.Close(), got packs=%+v bundle=%+v", st.Packs, st.Bundle)
	}
	if err := reg.Close(); err != nil {
		t.Fatalf("reg.Close: %v", err)
	}
}
