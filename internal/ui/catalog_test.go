package ui_test

import (
	"archive/zip"
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
)

func TestUIHostedCachedOriginAndLabelsEditor(t *testing.T) {
	reg := seedTestRegistry(t)
	labels, err := storage.NewCachedLabelStore(reg, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate cached OCI image and cached npm package (version tag without _index).
	pushOCIImage(t, reg, "library/debian", "bookworm-slim", "Official Debian image")
	if err := labels.SetLabels(t.Context(), "library/debian", map[string]string{
		storage.LabelOrigin:   storage.OriginCached,
		storage.LabelUpstream: "dockerhub",
	}); err != nil {
		t.Fatal(err)
	}
	pushOCIImage(t, reg, "is-odd/npm", "3.0.1", "")
	if err := labels.SetLabels(t.Context(), "is-odd/npm", map[string]string{
		storage.LabelOrigin:   storage.OriginCached,
		storage.LabelUpstream: "npmjs",
	}); err != nil {
		t.Fatal(err)
	}

	proxyAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{Username: "alice@example.com"},
				{
					Username: "bob@example.com",
					Permissions: []auth.Permission{
						{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
					},
				},
			},
		},
		AnonymousPermissions: []auth.Permission{
			{Labels: map[string]string{"visibility": "public"}, Actions: []auth.Action{auth.ActionPull}},
		},
		LabelLookup: labels.LookupLabels,
	})
	if err != nil {
		t.Fatal(err)
	}

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Labels:      labels,
		Auth:        proxyAuth,
		AllowManage: true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	asAlice := func(req *http.Request) *http.Request {
		req.RemoteAddr = "127.0.0.1:4242"
		req.Header.Set("Tailscale-User-Login", "alice@example.com")
		return req
	}

	// Default catalog shows both hosted and cached with Hosted / Cached / All pills.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, asAlice(httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "library/debian") || !strings.Contains(body, "cached &middot; dockerhub") || !strings.Contains(body, "acme/app") {
		t.Errorf("GET / missing hosted or cached repos")
	}

	// ?origin=hosted hides cached repos; ?origin=cached isolates them.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, asAlice(httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?origin=hosted", nil)))
	if body := rec.Body.String(); strings.Contains(body, "library/debian") || !strings.Contains(body, "acme/app") {
		t.Errorf("?origin=hosted failed to filter cached repos")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, asAlice(httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?origin=cached", nil)))
	if body := rec.Body.String(); !strings.Contains(body, "library/debian") || strings.Contains(body, "acme/app") {
		t.Errorf("?origin=cached failed to isolate cached repos")
	}

	// Cached npm package detail page renders cleanly without hosted _index.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, asAlice(httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/is-odd/npm", nil)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "3.0.1") || !strings.Contains(rec.Body.String(), "cached &middot; npmjs") {
		t.Fatalf("cached npm package detail = %d; want 200 with 3.0.1", rec.Code)
	}

	// Non-admin (bob) cannot mutate repo labels.
	bobPost := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/acme/app/labels", strings.NewReader("op=toggle-public"))
	bobPost.RemoteAddr = "127.0.0.1:4242"
	bobPost.Header.Set("Tailscale-User-Login", "bob@example.com")
	bobPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bobPost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bob label edit = %d; want 403", rec.Code)
	}

	// Admin (alice) toggles acme/app public and sets project=cairn.
	for _, form := range []string{"op=toggle-public&next=/_oci/acme/app/tags/list", "op=set&key=project&value=cairn&next=/_oci/acme/app/tags/list"} {
		req := asAlice(httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/acme/app/labels", strings.NewReader(form)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("alice label POST (%s) = %d; want 303", form, rec.Code)
		}
	}

	// Anonymous user now sees acme/app (visibility=public) and NOT public/app (still unlabeled).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acme/app") || strings.Contains(rec.Body.String(), "public/app") {
		t.Fatalf("anonymous label-based catalog mismatch: status=%d", rec.Code)
	}

	// Filter by ?label=project:cairn isolates acme/app.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, asAlice(httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?label=project:cairn", nil)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acme/app") || strings.Contains(rec.Body.String(), "library/debian") {
		t.Fatalf("?label=project:cairn filter mismatch: status=%d", rec.Code)
	}
}

func TestCatalogDefaultNameOrderingAndUpdatedSort(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	t.Cleanup(func() { _ = reg.Close() })

	// Push out of alphabetical order with distinct timestamps.
	pushOCIImage(t, reg, "zeta/service", "v1", "Zeta")
	time.Sleep(2 * time.Millisecond)
	pushOCIImage(t, reg, "alpha/service", "v1", "Alpha")
	time.Sleep(2 * time.Millisecond)
	pushOCIImage(t, reg, "middle/service", "v1", "Middle")

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	assertOrder := func(t *testing.T, body string, names ...string) {
		t.Helper()
		prev := -1
		for _, name := range names {
			needle := `>` + name + `</a>`
			idx := strings.Index(body, needle)
			if idx < 0 {
				t.Fatalf("catalog body missing %q", needle)
			}
			if idx <= prev {
				t.Fatalf("expected %q after previous item in catalog order (prev=%d, got=%d)", name, prev, idx)
			}
			prev = idx
		}
	}

	// Default catalog orders alphabetically by name.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", rec.Code)
	}
	assertOrder(t, rec.Body.String(), "alpha/service", "middle/service", "zeta/service")

	// ?sort=updated orders most recently updated first and preserves sort in tab URLs.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?sort=updated", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?sort=updated = %d; want 200", rec.Code)
	}
	updatedBody := rec.Body.String()
	assertOrder(t, updatedBody, "middle/service", "alpha/service", "zeta/service")
	if !strings.Contains(updatedBody, "sort=updated") {
		t.Errorf("expected filter links to preserve sort=updated")
	}

	// Fallback path without CatalogSearch also orders alphabetically by name.
	fallbackUI, err := ui.New(ui.Options{
		Registry:    reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New(fallback): %v", err)
	}
	rec = httptest.NewRecorder()
	fallbackUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback GET / = %d; want 200", rec.Code)
	}
	assertOrder(t, rec.Body.String(), "alpha/service", "middle/service", "zeta/service")
}

func TestGitZipArchiveStreamingAndDisposition(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{Registry: reg})
	uiHandler, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gitHTTP)
	defer srv.Close()

	work := t.TempDir()
	runGitCmd(t, work, "init", "-b", "main")
	writeTestFile(t, filepath.Join(work, "hello.txt"), []byte("zip-stream-ok\n"))
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "initial")
	// Create a tag containing quotes to verify Content-Disposition escaping.
	runGitCmd(t, work, "tag", `v1"quoted`)
	runGitCmd(t, work, "remote", "add", "origin", srv.URL+"/git/acme/zipdemo.git")
	runGitCmd(t, work, "push", "origin", "main", "--tags")

	rec := httptest.NewRecorder()
	uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/git/acme/zipdemo/-/archive/v1%22quoted.zip", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET archive zip = %d body=%q; want 200", rec.Code, rec.Body.String())
	}
	disp := rec.Header().Get("Content-Disposition")
	mediaType, params, err := mime.ParseMediaType(disp)
	if err != nil || mediaType != "attachment" || params["filename"] != `zipdemo-v1"quoted.zip` {
		t.Fatalf("Content-Disposition = %q (parsed type=%q params=%v err=%v)", disp, mediaType, params, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("invalid streamed zip: %v", err)
	}
	found := false
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/hello.txt") {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			if string(b) == "zip-stream-ok\n" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("streamed zip missing hello.txt content")
	}
}
