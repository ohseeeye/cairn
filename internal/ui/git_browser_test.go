package ui_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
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
