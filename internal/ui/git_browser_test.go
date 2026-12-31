package ui_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"golang.org/x/crypto/bcrypt"
)

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Alice Dev",
		"GIT_AUTHOR_EMAIL=alice@cairn.local",
		"GIT_COMMITTER_NAME=Alice Dev",
		"GIT_COMMITTER_EMAIL=alice@cairn.local",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeTestFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGitCodeBrowserFullSuite(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	uiHandler, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gitpkg.IsSmartHTTPPath(r.URL.Path) {
			gitHTTP.ServeHTTP(w, r)
			return
		}
		uiHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	// Seed a real multi-commit Git repo with Markdown, Go source, SVG, binary,
	// a slash-containing branch (feature/ui), and an annotated tag (v1.0.0).
	work := filepath.Join(t.TempDir(), "work")
	_ = os.MkdirAll(work, 0o755)
	runGitCmd(t, work, "init", "-b", "main")
	runGitCmd(t, work, "remote", "add", "origin", srv.URL+"/git/acme/code.git")

	readme := `# Acme Code

See the [guide](docs/guide.md) and logo: ![logo](assets/logo.svg).

<script>alert("xss")</script>

` + "```go\npackage main\nfunc main() {}\n```\n\n```mermaid\nflowchart LR\n  A --> B\n```\n"

	writeTestFile(t, filepath.Join(work, "README.md"), []byte(readme))
	writeTestFile(t, filepath.Join(work, "docs/guide.md"), []byte("# Guide\n\nWelcome!\n"))
	writeTestFile(t, filepath.Join(work, "assets/logo.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>`))
	writeTestFile(t, filepath.Join(work, "cmd/main.go"), []byte("package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"v1\")\n}\n"))
	writeTestFile(t, filepath.Join(work, "bin/data.bin"), []byte{0x00, 0x01, 0x02, 0xff})
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Initial import")

	// Commit 2 modifies cmd/main.go so we have a real diff.
	writeTestFile(t, filepath.Join(work, "cmd/main.go"), []byte("package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"v2\")\n}\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Upgrade greeting to v2")
	commit2SHA := runGitCmd(t, work, "rev-parse", "HEAD")
	runGitCmd(t, work, "tag", "-a", "v1.0.0", "-m", "Release 1.0.0")
	runGitCmd(t, work, "push", "-u", "origin", "main", "--tags")

	// Slash-containing branch feature/ui.
	runGitCmd(t, work, "checkout", "-b", "feature/ui")
	writeTestFile(t, filepath.Join(work, "cmd/feature.go"), []byte("package main\n\nconst featureEnabled = true\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Add feature flag")
	runGitCmd(t, work, "push", "origin", "feature/ui")

	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+path, nil))
		return rec
	}

	// 1. Catalog links directly to /git/acme/code.
	rec := get("/?type=git")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="/git/acme/code"`) {
		t.Fatalf("GET /?type=git = %d; expected /git/acme/code link", rec.Code)
	}

	// 2. Repo home renders tree, latest commit, rewritten README links, Mermaid, and strips <script>.
	rec = get("/git/acme/code")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /git/acme/code = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Upgrade greeting to v2",
		"/git/acme/code/-/tree/main/cmd",
		"/git/acme/code/-/blob/main/README.md",
		`href="/git/acme/code/-/blob/main/docs/guide.md"`,
		`src="/git/acme/code/-/raw/main/assets/logo.svg"`,
		`class="mermaid"`,
		"mermaid.esm.min.mjs",
		"git clone https://cairn.example.com/git/acme/code.git",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /git/acme/code missing %q", want)
		}
	}
	if strings.Contains(body, `<script>alert("xss")</script>`) {
		t.Errorf("GET /git/acme/code failed to sanitize raw <script> tag in Markdown")
	}

	// 3. Slash-containing branch + subdirectory resolves cleanly.
	rec = get("/git/acme/code/-/tree/feature/ui/cmd")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "feature.go") {
		t.Fatalf("GET /git/acme/code/-/tree/feature/ui/cmd = %d; missing feature.go", rec.Code)
	}

	// 4. Syntax-highlighted Go file view with line numbers.
	rec = get("/git/acme/code/-/blob/main/cmd/main.go")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET blob main.go = %d", rec.Code)
	}
	blobBody := rec.Body.String()
	if !strings.Contains(blobBody, `class="chroma"`) || !strings.Contains(blobBody, `id="L1"`) || !strings.Contains(blobBody, "Go") {
		t.Errorf("GET blob main.go missing chroma highlighting / line numbers")
	}

	// 5. Markdown blob view + ?plain=1 source toggle.
	rec = get("/git/acme/code/-/blob/main/docs/guide.md")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<h1") || !strings.Contains(rec.Body.String(), "?plain=1") {
		t.Errorf("GET blob guide.md rendered mode failed: %d", rec.Code)
	}
	rec = get("/git/acme/code/-/blob/main/docs/guide.md?plain=1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Rendered") {
		t.Errorf("GET blob guide.md?plain=1 source mode failed: %d", rec.Code)
	}

	// 6. Image blob preview and binary download card.
	rec = get("/git/acme/code/-/blob/main/assets/logo.svg")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<img src="/git/acme/code/-/raw/main/assets/logo.svg"`) {
		t.Errorf("GET image blob failed: %d", rec.Code)
	}
	rec = get("/git/acme/code/-/blob/main/bin/data.bin")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Binary file") {
		t.Errorf("GET binary blob failed: %d", rec.Code)
	}

	// 7. Raw endpoint serves bytes with strict sandbox CSP + nosniff.
	rec = get("/git/acme/code/-/raw/main/assets/logo.svg")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET raw logo.svg = %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("raw endpoint missing security headers: CSP=%q X-CTO=%q", rec.Header().Get("Content-Security-Policy"), rec.Header().Get("X-Content-Type-Options"))
	}

	// 8. Commit log & commit detail unified diff.
	rec = get("/git/acme/code/-/commits/main")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Upgrade greeting to v2") || !strings.Contains(rec.Body.String(), "Initial import") {
		t.Errorf("GET commits/main failed: %d", rec.Code)
	}
	rec = get("/git/acme/code/-/commit/" + commit2SHA)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET commit detail = %d", rec.Code)
	}
	diffBody := rec.Body.String()
	if !strings.Contains(diffBody, "cmd/main.go") || !strings.Contains(diffBody, "diff-add") || !strings.Contains(diffBody, "diff-del") {
		t.Errorf("GET commit detail missing unified diff markers")
	}

	// 9. Branches & tags page.
	rec = get("/git/acme/code/-/refs")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "feature/ui") || !strings.Contains(rec.Body.String(), "v1.0.0") {
		t.Errorf("GET refs failed: %d", rec.Code)
	}

	// 10. .tar.gz and .zip archives contain real repository files.
	rec = get("/git/acme/code/-/archive/main.tar.gz")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET archive main.tar.gz = %d", rec.Code)
	}
	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	tr := tar.NewReader(gz)
	foundTarMain := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if hdr.Name == "code-main/cmd/main.go" {
			foundTarMain = true
		}
	}
	_ = gz.Close()
	if !foundTarMain {
		t.Errorf("tar.gz archive missing code-main/cmd/main.go")
	}

	rec = get("/git/acme/code/-/archive/v1.0.0.zip")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET archive v1.0.0.zip = %d", rec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	foundZipReadme := false
	for _, f := range zr.File {
		if f.Name == "code-v1.0.0/README.md" {
			foundZipReadme = true
		}
	}
	if !foundZipReadme {
		t.Errorf("zip archive missing code-v1.0.0/README.md")
	}

	// 11. Scoped auth blocks unauthorized users from browsing / raw / archive.
	passHash, _ := auth.HashBcrypt("secret", bcrypt.MinCost)
	restrictedAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{
				Username:     "outsider",
				PasswordHash: passHash,
				Permissions:  []auth.Permission{{Match: []string{"other/**"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	authUI, err := ui.New(ui.Options{Registry: reg, Catalog: reg, Auth: restrictedAuth})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/git/acme/code",
		"/git/acme/code/-/raw/main/README.md",
		"/git/acme/code/-/archive/main.tar.gz",
	} {
		req := httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+p, nil)
		req.SetBasicAuth("outsider", "secret")
		rec = httptest.NewRecorder()
		authUI.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("outsider GET %s = %d; want 403", p, rec.Code)
		}
	}
}

func TestGitForgeBasicsCompareManageAndGoGet(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	labels, err := storage.NewCachedLabelStore(reg, 0)
	if err != nil {
		t.Fatal(err)
	}

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	uiHandler, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Labels:      labels,
		AllowManage: true,
		GitEnabled:  true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gitpkg.IsSmartHTTPPath(r.URL.Path) {
			gitHTTP.ServeHTTP(w, r)
			return
		}
		uiHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+path, nil))
		return rec
	}
	postForm := func(path string, vals url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com"+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Catalog shows "+ New Repo" button and GET /git/-/new renders form.
	rec := get("/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="/new"`) {
		t.Fatalf("catalog missing + New Repo button: %d", rec.Code)
	}
	rec = get("/git/-/new")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Create Git Repository") {
		t.Fatalf("GET /git/-/new failed: %d", rec.Code)
	}

	// 2. POST /git/-/new creates an empty Git repo with custom default branch and public visibility.
	rec = postForm("/git/-/new", url.Values{
		"name":           {"acme/forge"},
		"default_branch": {"develop"},
		"visibility":     {"public"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/git/acme/forge") {
		t.Fatalf("POST /git/-/new = %d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	// Duplicate creation returns 409.
	rec = postForm("/git/-/new", url.Values{"name": {"acme/forge"}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /git/-/new = %d; want 409", rec.Code)
	}

	// Empty repo page shows custom default branch + Public badge.
	rec = get("/git/acme/forge")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "git push -u origin develop") || !strings.Contains(body, "Public") {
		t.Fatalf("empty repo page missing custom branch or Public badge: %d", rec.Code)
	}

	// 3. Push real commits on develop + a diverged feature/diff branch + a tag.
	work := filepath.Join(t.TempDir(), "work")
	_ = os.MkdirAll(work, 0o755)
	runGitCmd(t, work, "init", "-b", "develop")
	runGitCmd(t, work, "remote", "add", "origin", srv.URL+"/git/acme/forge.git")
	writeTestFile(t, filepath.Join(work, "go.mod"), []byte("module cairn.example.com/git/acme/forge\n\ngo 1.24\n"))
	writeTestFile(t, filepath.Join(work, "main.go"), []byte("package main\n\nfunc main() {}\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Base commit")

	// Branch feature/diff off Base commit.
	runGitCmd(t, work, "checkout", "-b", "feature/diff")
	writeTestFile(t, filepath.Join(work, "pkg/hello/hello.go"), []byte("package hello\n\nconst Greeting = \"hi\"\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Add hello package")

	// Advance develop independently to verify three-dot merge-base diff excludes develop-only changes.
	runGitCmd(t, work, "checkout", "develop")
	writeTestFile(t, filepath.Join(work, "DEVELOP_ONLY.txt"), []byte("only on develop\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Develop-only doc")
	runGitCmd(t, work, "tag", "v0.1.0")
	runGitCmd(t, work, "push", "-u", "origin", "develop", "feature/diff", "--tags")

	// 4. Compare view: query redirect + three-dot merge-base diff.
	rec = get("/git/acme/forge/-/compare?base=develop&head=feature/diff")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/git/acme/forge/-/compare/develop...feature/diff" {
		t.Fatalf("compare query redirect = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = get("/git/acme/forge/-/compare/develop...feature/diff")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET compare = %d", rec.Code)
	}
	cmpBody := rec.Body.String()
	if !strings.Contains(cmpBody, "Add hello package") || !strings.Contains(cmpBody, "pkg/hello/hello.go") || !strings.Contains(cmpBody, "merge-base") {
		t.Errorf("compare page missing commit, file diff, or merge-base badge")
	}
	if strings.Contains(cmpBody, "DEVELOP_ONLY.txt") {
		t.Errorf("three-dot compare should use merge-base and not show develop-only file deletions")
	}

	// 5. Go vanity import discovery (?go-get=1) at repo root and nested subpackage.
	for _, goPath := range []string{
		"/git/acme/forge?go-get=1",
		"/git/acme/forge/pkg/hello?go-get=1",
	} {
		rec = get(goPath)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", goPath, rec.Code)
		}
		metaBody := rec.Body.String()
		wantImport := `<meta name="go-import" content="cairn.example.com/git/acme/forge git https://cairn.example.com/git/acme/forge.git">`
		if !strings.Contains(metaBody, wantImport) {
			t.Errorf("GET %s missing go-import meta:\ngot:  %s\nwant: %s", goPath, metaBody, wantImport)
		}
		if !strings.Contains(metaBody, `name="go-source"`) {
			t.Errorf("GET %s missing go-source meta", goPath)
		}
	}

	// Private ?go-get=1 must return 401 + WWW-Authenticate (not a 303 redirect to /_login).
	passHash, _ := auth.HashBcrypt("secret", bcrypt.MinCost)
	privateAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{
				Username:     "dev",
				PasswordHash: passHash,
				Permissions:  []auth.Permission{{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	authUI, err := ui.New(ui.Options{Registry: reg, Catalog: reg, Auth: privateAuth, ExternalURL: "https://cairn.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	authUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/git/acme/forge/pkg/hello?go-get=1", nil))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated private ?go-get=1 = %d WWW-Auth=%q; want 401 with challenge", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	reqAuth := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/git/acme/forge/pkg/hello?go-get=1", nil)
	reqAuth.SetBasicAuth("dev", "secret")
	rec = httptest.NewRecorder()
	authUI.ServeHTTP(rec, reqAuth)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="go-import"`) {
		t.Fatalf("authenticated private ?go-get=1 = %d", rec.Code)
	}

	// 6. Set default branch + delete branch & tag via POST management routes.
	rec = postForm("/git/acme/forge/-/default-branch", url.Values{"branch": {"feature/diff"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST default-branch = %d", rec.Code)
	}
	st, _, err := gitpkg.NewStore(reg).LoadState(t.Context(), "acme/forge/git")
	if err != nil || st == nil || st.Head != "refs/heads/feature/diff" {
		t.Fatalf("Head after default-branch = %+v, %v", st, err)
	}

	// Deleting the now-default branch redirects with error; deleting old branch & tag succeeds.
	rec = postForm("/git/acme/forge/-/delete-ref", url.Values{"ref": {"refs/heads/feature/diff"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("delete default branch should redirect with err: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = postForm("/git/acme/forge/-/delete-ref", url.Values{"ref": {"refs/heads/develop"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("delete non-default branch failed: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = postForm("/git/acme/forge/-/delete-ref", url.Values{"ref": {"refs/tags/v0.1.0"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("delete tag failed: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 7. Settings page & Delete repository (mismatch rejected, exact match deletes repo + labels).
	rec = get("/git/acme/forge/-/settings")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Danger Zone") {
		t.Fatalf("GET settings = %d", rec.Code)
	}
	rec = postForm("/git/acme/forge/-/delete", url.Values{"confirm": {"wrong/name"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("delete repo with wrong confirm = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = postForm("/git/acme/forge/-/delete", url.Values{"confirm": {"acme/forge"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "type=git") {
		t.Fatalf("delete repo = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec = get("/git/acme/forge"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted repo = %d; want 404", rec.Code)
	}
	if len(labels.LookupLabels("acme/forge/git")) != 0 {
		t.Errorf("labels not cleaned up after deleting repo: %+v", labels.LookupLabels("acme/forge/git"))
	}
}

func TestGitPullRequestsEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	uiHandler, err := ui.New(ui.Options{
		Registry:     reg,
		Catalog:      reg,
		PullRequests: reg,
		AllowManage:  true,
		ExternalURL:  "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gitpkg.IsSmartHTTPPath(r.URL.Path) {
			gitHTTP.ServeHTTP(w, r)
			return
		}
		uiHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	work := filepath.Join(t.TempDir(), "work")
	_ = os.MkdirAll(work, 0o755)
	runGitCmd(t, work, "init", "-b", "main")
	runGitCmd(t, work, "remote", "add", "origin", srv.URL+"/git/acme/prtest.git")
	writeTestFile(t, filepath.Join(work, "shared.txt"), []byte("base\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Initial commit")
	runGitCmd(t, work, "push", "-u", "origin", "main")

	// Branch 1: clean feature branch.
	runGitCmd(t, work, "checkout", "-b", "feature/pr-ui")
	writeTestFile(t, filepath.Join(work, "pr_feature.go"), []byte("package main\n\nconst PR = true\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Implement PR feature")
	pushOut := runGitCmd(t, work, "push", "origin", "feature/pr-ui")
	if !strings.Contains(pushOut, "/git/acme/prtest/-/prs/new?source=feature%2Fpr-ui") {
		t.Fatalf("git push output missing PR creation URL hint; got:\n%s", pushOut)
	}

	// Branch 2: conflicting branch.
	runGitCmd(t, work, "checkout", "main")
	runGitCmd(t, work, "checkout", "-b", "feature/conflict")
	writeTestFile(t, filepath.Join(work, "shared.txt"), []byte("feature change\n"))
	runGitCmd(t, work, "commit", "-am", "Conflicting edit")
	runGitCmd(t, work, "push", "origin", "feature/conflict")

	// Advance main on shared.txt so feature/conflict conflicts while feature/pr-ui stays clean.
	runGitCmd(t, work, "checkout", "main")
	writeTestFile(t, filepath.Join(work, "shared.txt"), []byte("main change\n"))
	runGitCmd(t, work, "commit", "-am", "Main edit on shared.txt")
	runGitCmd(t, work, "push", "origin", "main")

	get := func(p string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+p, nil))
		return rec
	}
	postForm := func(p string, vals url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com"+p, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Compare page displays Create Pull Request CTA.
	rec := get("/git/acme/prtest/-/compare/main...feature/pr-ui")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Create Pull Request") {
		t.Fatalf("compare page missing Create Pull Request CTA (status=%d)", rec.Code)
	}

	// 2. Open PR #1 via POST /-/prs/new.
	rec = postForm("/git/acme/prtest/-/prs/new", url.Values{
		"source_branch": {"feature/pr-ui"},
		"target_branch": {"main"},
		"title":         {"Add PR feature"},
		"description":   {"Adds `pr_feature.go` cleanly."},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/git/acme/prtest/-/prs/1") {
		t.Fatalf("POST /-/prs/new = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 2b. Edit PR #1 title and description.
	rec = postForm("/git/acme/prtest/-/prs/1/edit", url.Values{
		"title":       {"Add PR feature (refined)"},
		"description": {"Refined description with **bold** text."},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("POST /-/prs/1/edit = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 3. PR list and PR #1 detail show updated title, Ready to merge, commits, and diff.
	rec = get("/git/acme/prtest/-/prs")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Add PR feature (refined)") {
		t.Fatalf("GET /-/prs failed: %d", rec.Code)
	}
	rec = get("/git/acme/prtest/-/prs/1")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Ready to merge") || !strings.Contains(body, "pr_feature.go") || !strings.Contains(body, "Implement PR feature") || !strings.Contains(body, "<strong>bold</strong>") {
		t.Fatalf("GET /-/prs/1 missing ready status, diff, edit, or commit (status=%d)", rec.Code)
	}

	// 4. Add a discussion comment.
	rec = postForm("/git/acme/prtest/-/prs/1/comment", url.Values{"body": {"Looks **great** to me!"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST comment = %d", rec.Code)
	}
	rec = get("/git/acme/prtest/-/prs/1")
	if !strings.Contains(rec.Body.String(), "<strong>great</strong>") {
		t.Fatalf("PR #1 missing rendered markdown comment")
	}

	// 5. Merge PR #1 (merge commit + delete source branch) with matching head_sha.
	headSHA1 := extractHiddenInput(t, body, "head_sha")
	if len(headSHA1) != 40 {
		t.Fatalf("PR #1 merge form missing 40-char hidden head_sha; got %q", headSHA1)
	}
	rec = postForm("/git/acme/prtest/-/prs/1/merge", url.Values{
		"method":        {"merge"},
		"delete_source": {"1"},
		"head_sha":      {headSHA1},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("POST merge = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = get("/git/acme/prtest/-/prs/1")
	mergedBody := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(mergedBody, "Merged") || !strings.Contains(mergedBody, "pr_feature.go") {
		t.Fatalf("merged PR #1 missing Merged banner or preserved diff")
	}

	// Real git clone confirms merged file is on main and source branch was deleted.
	verifyClone := filepath.Join(t.TempDir(), "verify")
	runGitCmd(t, t.TempDir(), "clone", srv.URL+"/git/acme/prtest.git", verifyClone)
	if _, err := os.Stat(filepath.Join(verifyClone, "pr_feature.go")); err != nil {
		t.Fatalf("cloned main missing merged pr_feature.go: %v", err)
	}
	refsOut := runGitCmd(t, verifyClone, "ls-remote", "--heads", "origin")
	if strings.Contains(refsOut, "feature/pr-ui") {
		t.Fatalf("expected feature/pr-ui to be deleted after merge; got:\n%s", refsOut)
	}

	// 6. Conflicting PR #2 displays conflict banner, then Close -> Reopen works.
	rec = postForm("/git/acme/prtest/-/prs/new", url.Values{
		"source_branch": {"feature/conflict"},
		"target_branch": {"main"},
		"title":         {"Conflicting change"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/git/acme/prtest/-/prs/2") {
		t.Fatalf("POST /-/prs/new #2 = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = get("/git/acme/prtest/-/prs/2")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Merge conflict") || !strings.Contains(rec.Body.String(), "shared.txt") {
		t.Fatalf("PR #2 missing Merge conflict banner for shared.txt")
	}
	rec = postForm("/git/acme/prtest/-/prs/2/close", url.Values{})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST close = %d", rec.Code)
	}
	if rec = get("/git/acme/prtest/-/prs/2"); !strings.Contains(rec.Body.String(), "This pull request is closed") {
		t.Fatalf("PR #2 not shown as closed")
	}
	rec = postForm("/git/acme/prtest/-/prs/2/reopen", url.Values{})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST reopen = %d", rec.Code)
	}
	if rec = get("/git/acme/prtest/-/prs/2"); !strings.Contains(rec.Body.String(), "Merge conflict") {
		t.Fatalf("PR #2 not reopened properly")
	}
}

func extractHiddenInput(t *testing.T, htmlBody, name string) string {
	t.Helper()
	needle := `name="` + name + `" value="`
	idx := strings.Index(htmlBody, needle)
	if idx < 0 {
		return ""
	}
	rest := htmlBody[idx+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func TestGitPullRequestTOCTOUAndSignedPushPolicy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	uiHandler, err := ui.New(ui.Options{
		Registry:     reg,
		Catalog:      reg,
		PullRequests: reg,
		AllowManage:  true,
		GitEnabled:   true,
		ExternalURL:  "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gitHTTP)
	defer srv.Close()

	work := t.TempDir()
	runGitCmd(t, work, "init", "-b", "main")
	writeTestFile(t, filepath.Join(work, "base.txt"), []byte("base\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "base")
	runGitCmd(t, work, "remote", "add", "origin", srv.URL+"/git/acme/toctou.git")
	runGitCmd(t, work, "push", "-u", "origin", "main")

	runGitCmd(t, work, "checkout", "-b", "feature/toctou")
	writeTestFile(t, filepath.Join(work, "reviewed.txt"), []byte("reviewed\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Reviewed commit")
	headSHA1 := runGitCmd(t, work, "rev-parse", "HEAD")
	runGitCmd(t, work, "push", "origin", "feature/toctou")

	postForm := func(h http.Handler, path string, vals url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com"+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Open PR #1 at headSHA1.
	rec := postForm(uiHandler, "/git/acme/toctou/-/prs/new", url.Values{
		"source_branch": {"feature/toctou"},
		"target_branch": {"main"},
		"title":         {"TOCTOU test PR"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create PR = %d", rec.Code)
	}

	// Attacker pushes unreviewed commit headSHA2 to source branch before reviewer clicks Merge.
	writeTestFile(t, filepath.Join(work, "backdoor.txt"), []byte("unreviewed\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "Unreviewed commit")
	headSHA2 := runGitCmd(t, work, "rev-parse", "HEAD")
	runGitCmd(t, work, "push", "origin", "feature/toctou")
	if headSHA1 == headSHA2 {
		t.Fatal("expected distinct head SHAs")
	}

	// Submitting stale form with head_sha=headSHA1 MUST be rejected without merging headSHA2.
	rec = postForm(uiHandler, "/git/acme/toctou/-/prs/1/merge", url.Values{
		"method":   {"merge"},
		"head_sha": {headSHA1},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("stale head_sha merge = %d loc=%q; want 303 with err=", rec.Code, rec.Header().Get("Location"))
	}
	// Verify PR is still open and main does NOT contain backdoor.txt.
	pr, err := reg.GetPullRequest(t.Context(), "acme/toctou/git", 1)
	if err != nil {
		t.Fatal(err)
	}
	if pr.State != storage.PRStateOpen {
		t.Fatalf("PR state = %q; want open after stale head_sha rejection", pr.State)
	}
	if pr.HeadSHA != headSHA2 {
		t.Fatalf("PR HeadSHA = %q; want refreshed %q", pr.HeadSHA, headSHA2)
	}

	// With RequireSignedPushes=true, non-fast-forward merge methods (merge / squash) are rejected.
	signedUI, err := ui.New(ui.Options{
		Registry:     reg,
		Catalog:      reg,
		PullRequests: reg,
		AllowManage:  true,
		GitEnabled:   true,
		ExternalURL:  "https://cairn.example.com",
		Status:       ui.StatusInfo{RequireSignedPushes: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = postForm(signedUI, "/git/acme/toctou/-/prs/1/merge", url.Values{
		"method":   {"merge"},
		"head_sha": {headSHA2},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("merge commit under require_signed_pushes = %d loc=%q; want 303 with err=", rec.Code, rec.Header().Get("Location"))
	}
	pr, _ = reg.GetPullRequest(t.Context(), "acme/toctou/git", 1)
	if pr.State != storage.PRStateOpen {
		t.Fatalf("PR merged despite require_signed_pushes blocking merge commit")
	}
}
