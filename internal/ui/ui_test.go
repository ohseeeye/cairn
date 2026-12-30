package ui_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/packages/gomod"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
	"golang.org/x/crypto/bcrypt"
)

func seedTestRegistry(t *testing.T) *sqlite.Registry {
	t.Helper()
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	t.Cleanup(func() { _ = reg.Close() })

	// 1. Seed two OCI container images: acme/app:v1 and public/app:latest.
	pushOCIImage(t, reg, "acme/app", "v1", "Private container application")
	pushOCIImage(t, reg, "public/app", "latest", "Public demo image")

	// Mount real package handlers against reg to publish real packages.
	pkgRouter, err := packages.NewRouter(packages.Deps{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		ExternalURL: "https://cairn.example.com",
	}, gomod.New(), npm.New(), pypi.New(), cargo.New(), nuget.New())
	if err != nil {
		t.Fatalf("packages.NewRouter: %v", err)
	}

	// 2. Go module: example.com/acme/lib@v1.2.3
	goZip := makeZip(t, map[string]string{
		"example.com/acme/lib@v1.2.3/go.mod": "module example.com/acme/lib\n\ngo 1.24\n",
		"example.com/acme/lib@v1.2.3/lib.go": "package lib\n",
	})
	mustPkgRequest(t, pkgRouter, http.MethodPut, "/pkg/go/upload", "application/zip", goZip, http.StatusCreated)

	// 3. npm package: @acme/sdk@1.0.0
	tgz := []byte("fake-npm-tgz-bytes")
	npmPayload := map[string]any{
		"name":        "@acme/sdk",
		"description": "Acme JavaScript SDK",
		"readme":      "# Acme SDK\n\nInstall and enjoy.",
		"dist-tags":   map[string]string{"latest": "1.0.0"},
		"versions": map[string]any{
			"1.0.0": map[string]any{
				"name":        "@acme/sdk",
				"version":     "1.0.0",
				"description": "Acme JavaScript SDK",
			},
		},
		"_attachments": map[string]any{
			"@acme/sdk-1.0.0.tgz": map[string]any{
				"content_type": "application/octet-stream",
				"data":         base64.StdEncoding.EncodeToString(tgz),
				"length":       len(tgz),
			},
		},
	}
	npmBody, _ := json.Marshal(npmPayload)
	mustPkgRequest(t, pkgRouter, http.MethodPut, "/pkg/npm/@acme%2fsdk", "application/json", npmBody, http.StatusCreated)

	// 4. PyPI package: acme-py 0.3.0
	whlBytes := []byte("fake-wheel-bytes")
	whlSum := sha256.Sum256(whlBytes)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	for k, v := range map[string]string{
		":action":         "file_upload",
		"name":            "acme-py",
		"version":         "0.3.0",
		"summary":         "Acme Python SDK",
		"filetype":        "bdist_wheel",
		"pyversion":       "py3",
		"requires_python": ">=3.10",
		"sha256_digest":   hex.EncodeToString(whlSum[:]),
	} {
		_ = mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("content", "acme_py-0.3.0-py3-none-any.whl")
	_, _ = fw.Write(whlBytes)
	_ = mw.Close()
	mustPkgRequest(t, pkgRouter, http.MethodPost, "/pkg/pypi/", mw.FormDataContentType(), mpBuf.Bytes(), http.StatusOK)

	// 5. Cargo crate: acme-rs 0.1.0 (yanked) + 0.2.0
	publishCargo := func(vers string) {
		metaJSON, _ := json.Marshal(map[string]any{
			"name":        "acme-rs",
			"vers":        vers,
			"deps":        []any{},
			"features":    map[string][]string{},
			"description": "Acme Rust crate",
		})
		crateBytes := []byte("fake-crate-" + vers)
		var body bytes.Buffer
		_ = binary.Write(&body, binary.LittleEndian, uint32(len(metaJSON)))
		body.Write(metaJSON)
		_ = binary.Write(&body, binary.LittleEndian, uint32(len(crateBytes)))
		body.Write(crateBytes)
		mustPkgRequest(t, pkgRouter, http.MethodPut, "/pkg/cargo/api/v1/crates/new", "application/octet-stream", body.Bytes(), http.StatusOK)
	}
	publishCargo("0.1.0")
	publishCargo("0.2.0")
	mustPkgRequest(t, pkgRouter, http.MethodDelete, "/pkg/cargo/api/v1/crates/acme-rs/0.1.0/yank", "", nil, http.StatusOK)

	// 6. NuGet package: Acme.Sdk 1.0.0 (unlisted) + 1.1.0
	publishNuGet := func(vers string) {
		nuspec := `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>Acme.Sdk</id>
    <version>` + vers + `</version>
    <authors>Acme Corp</authors>
    <description>Acme .NET SDK</description>
  </metadata>
</package>`
		nupkg := makeZip(t, map[string]string{
			"Acme.Sdk.nuspec":  nuspec,
			"lib/net8.0/A.dll": "dll-bytes",
		})
		mustPkgRequest(t, pkgRouter, http.MethodPut, "/pkg/nuget/api/v2/package", "application/octet-stream", nupkg, http.StatusCreated)
	}
	publishNuGet("1.0.0")
	publishNuGet("1.1.0")
	mustPkgRequest(t, pkgRouter, http.MethodDelete, "/pkg/nuget/api/v2/package/Acme.Sdk/1.0.0", "", nil, http.StatusNoContent)

	return reg
}

func pushOCIImage(t *testing.T, reg oci.Registry, repo, tag, desc string) {
	t.Helper()
	ctx := t.Context()
	cfgBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := reg.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("PushBlob(%s): %v", repo, err)
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config:        &cfgDesc,
		Annotations: map[string]string{
			"org.opencontainers.image.description": desc,
			"org.opencontainers.image.version":     tag,
		},
	}
	raw, _ := json.Marshal(m)
	if _, err := reg.PushManifest(ctx, repo, raw, "application/vnd.oci.image.manifest.v1+json", &oci.PushManifestParameters{Tags: []string{tag}}); err != nil {
		t.Fatalf("PushManifest(%s:%s): %v", repo, tag, err)
	}
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip.Create(%s): %v", name, err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatalf("zip write(%s): %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip.Close: %v", err)
	}
	return buf.Bytes()
}

func mustPkgRequest(t *testing.T, h http.Handler, method, path, contentType string, body []byte, wantStatus int) {
	t.Helper()
	req := httptest.NewRequest(method, "https://cairn.example.com"+path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != wantStatus {
		t.Fatalf("%s %s = %d; want %d (body=%s)", method, path, rec.Code, wantStatus, rec.Body.String())
	}
}

func TestForgeUICatalogAndPackageDetails(t *testing.T) {
	reg := seedTestRegistry(t)
	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		AllowManage: true,
		ExternalURL: "https://cairn.example.com",
		LogoSVG:     []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`),
		Status: ui.StatusInfo{
			Storage:     "sqlite",
			AuthMode:    "none",
			AllowManage: true,
			OCIUpstreams: []ui.UpstreamStatus{
				{Name: "dockerhub", Target: "registry-1.docker.io", Match: []string{"library/**"}},
			},
			Ecosystems: []ui.EcosystemStatus{
				{Name: "go", DisplayName: "Go", MountPath: "/pkg/go", Enabled: true, Upstreams: []ui.UpstreamStatus{
					{Name: "golang", Target: "https://proxy.golang.org", Exclude: []string{"example.com/private/**"}, IndexTTL: "5m"},
				}},
				{Name: "npm", DisplayName: "npm", MountPath: "/pkg/npm", Enabled: true},
				{Name: "pypi", DisplayName: "PyPI", MountPath: "/pkg/pypi", Enabled: true},
				{Name: "cargo", DisplayName: "Cargo", MountPath: "/pkg/cargo", Enabled: true},
				{Name: "nuget", DisplayName: "NuGet", MountPath: "/pkg/nuget", Enabled: true},
			},
		},
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	// Unified catalog displays all 7 items (2 OCI + 5 package ecosystems).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"acme/app", "public/app",
		"example.com/acme/lib", "/packages/go/example.com/acme/lib/go",
		"@acme/sdk", "/packages/npm/acme/sdk/npm",
		"acme-py", "/packages/pypi/acme-py/pypi",
		"acme-rs", "/packages/cargo/acme-rs/cargo",
		"Acme.Sdk", "/packages/nuget/acme.sdk/nuget",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET / missing %q", want)
		}
	}

	// Ecosystem filter tab (?type=npm) isolates npm packages.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?type=npm", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?type=npm = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "@acme/sdk") || strings.Contains(rec.Body.String(), "Acme.Sdk") {
		t.Errorf("GET /?type=npm did not filter properly")
	}

	// Search query (?q=acme-rs) finds Cargo crate.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?q=acme-rs", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?q=acme-rs = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "acme-rs") || strings.Contains(rec.Body.String(), "acme-py") {
		t.Errorf("GET /?q=acme-rs did not filter properly")
	}

	// Package detail pages for all 5 ecosystems.
	detailChecks := []struct {
		path  string
		wants []string
	}{
		{
			path: "/packages/go/example.com/acme/lib/go",
			wants: []string{
				"example.com/acme/lib",
				"v1.2.3",
				"GOPROXY=https://cairn.example.com/pkg/go go get example.com/acme/lib@v1.2.3",
				"/_oci/example.com/acme/lib/go/tags/list",
			},
		},
		{
			path: "/packages/npm/acme/sdk/npm",
			wants: []string{
				"@acme/sdk",
				"Acme JavaScript SDK",
				"Install and enjoy.",
				"latest: 1.0.0",
				"npm install @acme/sdk",
				"/_oci/acme/sdk/npm/tags/list",
			},
		},
		{
			path: "/packages/pypi/acme-py/pypi",
			wants: []string{
				"acme-py",
				"Acme Python SDK",
				"acme_py-0.3.0-py3-none-any.whl",
				"bdist_wheel",
				"&gt;=3.10",
				"pip install --index-url https://cairn.example.com/pkg/pypi/simple/ acme-py",
				"/_oci/acme-py/pypi/tags/list",
			},
		},
		{
			path: "/packages/cargo/acme-rs/cargo",
			wants: []string{
				"acme-rs",
				"Acme Rust crate",
				"0.2.0",
				"0.1.0",
				"yanked",
				"sparse&#43;https://cairn.example.com/pkg/cargo/index/",
				"/_oci/acme-rs/cargo/tags/list",
			},
		},
		{
			path: "/packages/nuget/acme.sdk/nuget",
			wants: []string{
				"Acme.Sdk",
				"Acme .NET SDK",
				"1.1.0",
				"1.0.0",
				"unlisted",
				"dotnet nuget add source https://cairn.example.com/pkg/nuget/v3/index.json --name cairn",
				"/_oci/acme.sdk/nuget/tags/list",
			},
		},
	}
	for _, tc := range detailChecks {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d; want 200 (body=%s)", tc.path, rec.Code, rec.Body.String())
		}
		got := rec.Body.String()
		for _, want := range tc.wants {
			if !strings.Contains(got, want) {
				t.Errorf("GET %s missing %q", tc.path, want)
			}
		}
	}

	// Missing package returns 404.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/does-not-exist/npm", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET missing package = %d; want 404", rec.Code)
	}

	// Status page renders storage, auth mode, ecosystems, upstreams, and probes.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d; want 200", rec.Code)
	}
	statusBody := rec.Body.String()
	for _, want := range []string{"sqlite", "registry-1.docker.io", "https://proxy.golang.org", "/healthz", "/readyz"} {
		if !strings.Contains(statusBody, want) {
			t.Errorf("GET /status missing %q", want)
		}
	}

	// Favicon / logo SVG.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/favicon.svg", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/svg+xml" {
		t.Errorf("GET /favicon.svg = %d (%q); want 200 image/svg+xml", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Native OCI Explorer routes live under /_oci/...
	for _, p := range []string{"/_oci", "/_oci/acme/app/tags/list"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d; want 200", p, rec.Code)
		}
	}
	// Legacy unprefixed root OCI paths return 404.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/acme/app/tags/list", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /acme/app/tags/list = %d; want 404", rec.Code)
	}

	// Fallback catalog without CatalogSearch (e.g. memory / S3 backend).
	fallbackUI, err := ui.New(ui.Options{
		Registry:    reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New(fallback): %v", err)
	}
	rec = httptest.NewRecorder()
	fallbackUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?q=acme", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "@acme/sdk") || !strings.Contains(rec.Body.String(), "acme/app") {
		t.Errorf("fallback catalog failed: status=%d", rec.Code)
	}
}

func TestForgeUIAuthSessionsAndScoping(t *testing.T) {
	reg := seedTestRegistry(t)
	aliceHash, err := auth.HashBcrypt("alice-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	bobHash, err := auth.HashBcrypt("bob-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	ciToken, ciTokenHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}

	// Strict authenticator (no anonymous pull).
	strictAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{Username: "alice", PasswordHash: aliceHash},
			{
				Username:     "bob",
				PasswordHash: bobHash,
				Permissions: []auth.Permission{
					{Match: []string{"public/**", "acme/sdk/npm"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
		},
		Tokens: []auth.Token{
			{
				Name:      "ci-cargo",
				TokenHash: ciTokenHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme-rs/cargo"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Auth:        strictAuth,
		SessionTTL:  time.Hour,
		ExternalURL: "https://cairn.example.com",
		LogoSVG:     []byte(`<svg/>`),
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	// Unauthenticated GET / redirects to /_login.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_login?next=%2F" {
		t.Fatalf("unauth GET / = %d loc=%q; want 303 /_login?next=%%2F", rec.Code, rec.Header().Get("Location"))
	}

	// Logo stays accessible without auth.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/favicon.svg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth GET /favicon.svg = %d; want 200", rec.Code)
	}

	// Bad credentials return 401 with proper HTML & no-store headers.
	badForm := url.Values{"username": {"bob"}, "password": {"wrong"}, "next": {"/"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(badForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d; want 401", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("bad login headers: Content-Type=%q Cache-Control=%q", rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"))
	}

	// Cross-origin POST /_login is rejected by CSRF protection.
	evilReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(badForm))
	evilReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	evilReq.Header.Set("Origin", "https://evil.example")
	evilReq.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, evilReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login = %d; want 403", rec.Code)
	}

	// Sign in as scoped user bob.
	bobForm := url.Values{"username": {"bob"}, "password": {"bob-pass"}, "next": {"/"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(bobForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("bob login = %d loc=%q; want 303 /", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "cairn_session" {
		t.Fatalf("expected cairn_session cookie, got %+v", cookies)
	}
	bobCookie := cookies[0]

	// Bob sees public/app and @acme/sdk, but NOT acme/app or acme-rs.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob GET / = %d; want 200", rec.Code)
	}
	bobCatalog := rec.Body.String()
	if !strings.Contains(bobCatalog, "public/app") || !strings.Contains(bobCatalog, "@acme/sdk") {
		t.Errorf("bob catalog missing permitted repos")
	}
	if strings.Contains(bobCatalog, "acme/app") || strings.Contains(bobCatalog, "acme-rs") {
		t.Errorf("bob catalog leaked restricted repos")
	}

	// Bob is forbidden from restricted package detail page and ociui tag list.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/cargo/acme-rs/cargo", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("bob GET restricted package = %d; want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/acme/app/tags/list", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "v1") || (rec.Code == http.StatusOK && !strings.Contains(strings.ToLower(rec.Body.String()), "denied")) {
		t.Errorf("bob GET restricted ociui repo leaked tag or missed denial: status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/public/app/tags/list", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "latest") {
		t.Errorf("bob GET permitted ociui repo = %d (missing latest tag)", rec.Code)
	}

	// Sign out clears session cookie.
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_logout", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /_logout = %d; want 303", rec.Code)
	}
	logoutCookies := rec.Result().Cookies()
	if len(logoutCookies) == 0 || logoutCookies[0].MaxAge >= 0 {
		t.Errorf("expected expired cookie on logout, got %+v", logoutCookies)
	}

	// Sign in with API token (blank username + token in password field).
	tokForm := url.Values{"username": {""}, "password": {ciToken}, "next": {"/"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(tokForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("token login = %d; want 303", rec.Code)
	}
	tokCookie := rec.Result().Cookies()[0]

	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	req.AddCookie(tokCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token GET / = %d; want 200", rec.Code)
	}
	tokBody := rec.Body.String()
	if !strings.Contains(tokBody, "token:ci-cargo") || !strings.Contains(tokBody, "acme-rs") || strings.Contains(tokBody, "public/app") {
		t.Errorf("token session scoping mismatch")
	}

	// Anonymous pull allows browsing public/** while redirecting private package views to /_login.
	anonAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{{Username: "alice", PasswordHash: aliceHash}},
		AnonymousPermissions: []auth.Permission{
			{Match: []string{"public/**"}, Actions: []auth.Action{auth.ActionPull}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	anonUI, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Auth:        anonAuth,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	anonUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("anon GET / = %d; want 200", rec.Code)
	}
	anonBody := rec.Body.String()
	if !strings.Contains(anonBody, "public/app") || strings.Contains(anonBody, "acme/app") || !strings.Contains(anonBody, "Sign in") {
		t.Errorf("anon GET / content mismatch")
	}

	rec = httptest.NewRecorder()
	anonUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/acme/sdk/npm", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_login?next=") {
		t.Errorf("anon GET private package = %d loc=%q; want 303 /_login", rec.Code, rec.Header().Get("Location"))
	}
}

func TestForgeUIProxyAuth(t *testing.T) {
	reg := seedTestRegistry(t)
	proxyAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{Username: "alice@example.com"},
				{
					Username: "bob@example.com",
					Permissions: []auth.Permission{
						{Match: []string{"public/**"}, Actions: []auth.Action{auth.ActionPull}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Auth:        proxyAuth,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted peer spoofing header redirects to /_login.
	spoofReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	spoofReq.RemoteAddr = "203.0.113.5:1234"
	spoofReq.Header.Set("Tailscale-User-Login", "alice@example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, spoofReq)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_login?next=%2F" {
		t.Fatalf("spoofed GET / = %d loc=%q; want 303 /_login?next=%%2F", rec.Code, rec.Header().Get("Location"))
	}

	// Proxy-only /_login explains reverse-proxy auth instead of showing a password form.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "reverse proxy") || strings.Contains(rec.Body.String(), `name="password"`) {
		t.Fatalf("proxy-only /_login unexpected response: status=%d", rec.Code)
	}

	// Trusted scoped proxy user bob@example.com signs in automatically without a Sign out button.
	bobReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	bobReq.RemoteAddr = "127.0.0.1:4242"
	bobReq.Header.Set("Tailscale-User-Login", "bob@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bobReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob proxy GET / = %d; want 200", rec.Code)
	}
	bobBody := rec.Body.String()
	if !strings.Contains(bobBody, "bob@example.com") || strings.Contains(bobBody, "Sign out") {
		t.Errorf("bob proxy header UI mismatch (want user pill without Sign out)")
	}
	if !strings.Contains(bobBody, "public/app") || strings.Contains(bobBody, "acme/app") || strings.Contains(bobBody, "@acme/sdk") {
		t.Errorf("bob proxy catalog scoping mismatch")
	}

	// Bob gets 403 on restricted package detail.
	bobPkgReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/acme/sdk/npm", nil)
	bobPkgReq.RemoteAddr = "127.0.0.1:4242"
	bobPkgReq.Header.Set("Tailscale-User-Login", "bob@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bobPkgReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("bob proxy restricted package = %d; want 403", rec.Code)
	}

	// Trusted full-access proxy user alice@example.com sees everything.
	aliceReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	aliceReq.RemoteAddr = "127.0.0.1:4242"
	aliceReq.Header.Set("Tailscale-User-Login", "alice@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, aliceReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice proxy GET / = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "alice@example.com") || !strings.Contains(rec.Body.String(), "acme/app") || !strings.Contains(rec.Body.String(), "public/app") {
		t.Errorf("alice proxy catalog missing expected repos")
	}
}

func TestPackageArchiveBrowserAndGoModuleInfo(t *testing.T) {
	reg := seedTestRegistry(t)
	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		AllowManage: true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Go module overview page now shows go.mod info, root files, and Browse Files link.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/go/example.com/acme/lib/go", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Go detail = %d; want 200", rec.Code)
	}
	goBody := rec.Body.String()
	for _, want := range []string{"go 1.24", "go.mod", "lib.go", "/packages/go/example.com/acme/lib/go/-/files/v1.2.3"} {
		if !strings.Contains(goBody, want) {
			t.Errorf("Go detail missing %q", want)
		}
	}

	// Browse Go module archive root directory.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/go/example.com/acme/lib/go/-/files/v1.2.3", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Go files root = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "lib.go") || !strings.Contains(rec.Body.String(), "go.mod") {
		t.Errorf("Go files root missing lib.go / go.mod")
	}

	// View syntax-highlighted Go file inside archive.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/go/example.com/acme/lib/go/-/files/v1.2.3/lib.go", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Go file lib.go = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "package") || !strings.Contains(rec.Body.String(), "chroma") {
		t.Errorf("Go file view missing highlighted source")
	}

	// Raw file has sandboxed CSP.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/go/example.com/acme/lib/go/-/raw/v1.2.3/lib.go", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "package lib\n" {
		t.Fatalf("GET Go raw lib.go = %d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "sandbox") {
		t.Errorf("raw file missing sandbox CSP: %q", got)
	}

	// NuGet .nupkg zip browsing works too.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/nuget/acme.sdk/nuget/-/files/1.1.0/Acme.Sdk.nuspec", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Acme.Sdk") {
		t.Fatalf("GET NuGet nuspec = %d; want 200 with Acme.Sdk", rec.Code)
	}
}

func TestNativeOCIInspectorLayersAndManage(t *testing.T) {
	reg := seedTestRegistry(t)
	ctx := t.Context()

	// Push an OCI image with a real tar.gz layer so we can test layer browsing.
	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	fileContent := []byte("hello from container layer\n")
	_ = tw.WriteHeader(&tar.Header{Name: "etc/greeting.txt", Mode: 0644, Size: int64(len(fileContent))})
	_, _ = tw.Write(fileContent)
	_ = tw.Close()
	_ = gz.Close()

	layerBytes := layerBuf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(layerSum[:])),
		Size:      int64(len(layerBytes)),
	}
	if _, err := reg.PushBlob(ctx, "demo/layered", layerDesc, bytes.NewReader(layerBytes)); err != nil {
		t.Fatal(err)
	}
	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/sh"],"WorkingDir":"/app"}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := reg.PushBlob(ctx, "demo/layered", cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		t.Fatal(err)
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{layerDesc},
	}
	mRaw, _ := json.Marshal(m)
	if _, err := reg.PushManifest(ctx, "demo/layered", mRaw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{"v1"}}); err != nil {
		t.Fatal(err)
	}

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		AllowManage: true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Native OCI Explorer uses Cairn layout and lists repositories.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "demo/layered") || !strings.Contains(rec.Body.String(), "OCI Explorer") {
		t.Fatalf("GET /_oci = %d; missing demo/layered", rec.Code)
	}

	// Native manifest page shows image config summary and Browse Files button for tar layer.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered:v1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_oci/demo/layered:v1 = %d; want 200", rec.Code)
	}
	mBody := rec.Body.String()
	for _, want := range []string{"linux/amd64", "/bin/sh", "/app", "Browse Files", string(layerDesc.Digest)} {
		if !strings.Contains(mBody, want) {
			t.Errorf("manifest view missing %q", want)
		}
	}

	// Browse tar layer directory and file inside Cairn layout.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered/-/layer/"+string(layerDesc.Digest)+"/etc", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "greeting.txt") {
		t.Fatalf("GET layer dir /etc = %d; missing greeting.txt", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered/-/layer/"+string(layerDesc.Digest)+"/etc/greeting.txt", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello from container layer") {
		t.Fatalf("GET layer file = %d; missing content", rec.Code)
	}

	// Retag v1 -> latest via clean Manage POST.
	retagForm := url.Values{"source": {"v1"}, "target": {"latest"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/demo/layered/retag", strings.NewReader(retagForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_oci/demo/layered:latest") {
		t.Fatalf("retag = %d loc=%q; want 303 /_oci/demo/layered:latest", rec.Code, rec.Header().Get("Location"))
	}

	// Delete tag latest via clean Manage POST.
	delForm := url.Values{"tag": {"latest"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/demo/layered/delete-tag", strings.NewReader(delForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_oci/demo/layered/tags/list") {
		t.Fatalf("delete-tag = %d loc=%q; want 303 /_oci/demo/layered/tags/list", rec.Code, rec.Header().Get("Location"))
	}
	// Verify latest is gone while v1 remains.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered:latest", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted tag still returned %d; want 404", rec.Code)
	}
}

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

func TestOCIContainerSuffixClassificationAndNamespacedRoutes(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	// Push ordinary OCI container images whose repository names happen to end in /go and /git
	// or start with git/. On SQLite (indexed catalog), they must be classified as OCI, not Go/Git.
	pushOCIImage(t, reg, "myorg/go", "latest", "Container image named myorg/go")
	pushOCIImage(t, reg, "myorg/git", "v1", "Container image named myorg/git")
	pushOCIImage(t, reg, "git/runner", "v1", "Container image under git/ namespace")

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	// Catalog under ?type=oci must list all three container images with /_oci/... detail links.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?type=oci", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?type=oci = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"/_oci/myorg/go/tags/list",
		"/_oci/myorg/git/tags/list",
		"/_oci/git/runner/tags/list",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /?type=oci missing %q", want)
		}
	}

	// ?type=go and ?type=git must NOT misclassify myorg/go or myorg/git.
	for _, q := range []string{"/?type=go", "/?type=git"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+q, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d; want 200", q, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "myorg/go") || strings.Contains(rec.Body.String(), "myorg/git") {
			t.Errorf("GET %s misclassified OCI container image as non-OCI", q)
		}
	}

	// Namespaced /_oci/<repo>/tags/list renders 200 OK while unprefixed root paths return 404.
	for _, p := range []string{"/_oci/myorg/go/tags/list", "/_oci/myorg/git/tags/list", "/_oci/git/runner/tags/list", "/_oci/git/runner:v1"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d; want 200", p, rec.Code)
		}
	}
	for _, legacy := range []string{"/myorg/go/tags/list", "/git/runner/tags/list", "/myorg/go:latest"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+legacy, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET legacy root path %s = %d; want 404", legacy, rec.Code)
		}
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func buildBombTarLayer(t *testing.T, compress string) []byte {
	t.Helper()
	// Create a tar stream containing a single 1 GiB zero-filled entry.
	// Using a 64 MiB zero chunk loop directly into gzip/zstd compresses to <1.2 MiB quickly.
	var buf bytes.Buffer
	var tw *tar.Writer
	var closeComp func() error
	switch compress {
	case "gz":
		gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if err != nil {
			t.Fatal(err)
		}
		tw = tar.NewWriter(gw)
		closeComp = gw.Close
	case "zst":
		zw, err := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedFastest))
		if err != nil {
			t.Fatal(err)
		}
		tw = tar.NewWriter(zw)
		closeComp = zw.Close
	default:
		t.Fatalf("unknown compression %q", compress)
	}
	const bombSize = 1 << 30 // 1 GiB
	if err := tw.WriteHeader(&tar.Header{
		Name:     "huge-zeros.bin",
		Mode:     0o644,
		Size:     bombSize,
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(tw, io.LimitReader(zeroReader{}, bombSize)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closeComp(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOCILayerDecompressionBombGuard(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	ctx := t.Context()

	h, err := ui.New(ui.Options{
		Registry:  reg,
		Catalog:   reg,
		Manifests: reg,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, comp := range []string{"gz", "zst"} {
		t.Run(comp, func(t *testing.T) {
			layerBytes := buildBombTarLayer(t, comp)
			sum := sha256.Sum256(layerBytes)
			dig := oci.Digest("sha256:" + hex.EncodeToString(sum[:]))
			mt := "application/vnd.oci.image.layer.v1.tar+gzip"
			if comp == "zst" {
				mt = "application/vnd.oci.image.layer.v1.tar+zstd"
			}
			desc := oci.Descriptor{MediaType: mt, Digest: dig, Size: int64(len(layerBytes))}
			if _, err := reg.PushBlob(ctx, "demo/bomb", desc, bytes.NewReader(layerBytes)); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/bomb/-/layer/"+string(dig), nil))
			elapsed := time.Since(start)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("bomb layer (%s) = %d body=%q; want 413", comp, rec.Code, rec.Body.String())
			}
			if elapsed > 2*time.Second {
				t.Fatalf("bomb layer (%s) took too long: %v", comp, elapsed)
			}
		})
	}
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

func TestUISecurityHeadersRedirectsStatusAndManageGuards(t *testing.T) {
	reg := seedTestRegistry(t)
	ctx := t.Context()

	// Seed an npm tarball containing index.html to test /-/raw/ MIME hardening.
	var tgzBuf bytes.Buffer
	gw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gw)
	htmlBytes := []byte("<html><script>alert(1)</script></html>")
	_ = tw.WriteHeader(&tar.Header{Name: "package/index.html", Mode: 0o644, Size: int64(len(htmlBytes))})
	_, _ = tw.Write(htmlBytes)
	_ = tw.Close()
	_ = gw.Close()
	npmRouter, err := packages.NewRouter(packages.Deps{Registry: reg, Catalog: reg, Manifests: reg}, npm.New())
	if err != nil {
		t.Fatal(err)
	}
	pubBody, _ := json.Marshal(map[string]any{
		"name": "xsspkg",
		"versions": map[string]any{
			"1.0.0": map[string]any{"name": "xsspkg", "version": "1.0.0"},
		},
		"_attachments": map[string]any{
			"xsspkg-1.0.0.tgz": map[string]any{"data": base64.StdEncoding.EncodeToString(tgzBuf.Bytes())},
		},
	})
	pubRec := httptest.NewRecorder()
	npmRouter.ServeHTTP(pubRec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/npm/xsspkg", bytes.NewReader(pubBody)))
	if pubRec.Code != http.StatusCreated && pubRec.Code != http.StatusOK {
		t.Fatalf("publish xsspkg = %d %s", pubRec.Code, pubRec.Body.String())
	}

	// Mark a cached repo in labels.
	labels, err := storage.NewCachedLabelStore(reg, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(ctx, "acme/app", storage.LabelOrigin, storage.OriginCached); err != nil {
		t.Fatal(err)
	}

	adminHash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	readerHash, _ := bcrypt.GenerateFromPassword([]byte("readpass"), bcrypt.MinCost)
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Users: []auth.User{
			{Username: "admin", PasswordHash: string(adminHash)},
			{
				Username:     "reader",
				PasswordHash: string(readerHash),
				Permissions:  []auth.Permission{{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
		AnonymousPermissions: []auth.Permission{
			{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	secretFile := filepath.Join(t.TempDir(), "ui_session.key")
	secret, err := ui.LoadOrCreateSessionSecret(secretFile)
	if err != nil {
		t.Fatalf("LoadOrCreateSessionSecret: %v", err)
	}
	secret2, err := ui.LoadOrCreateSessionSecret(secretFile)
	if err != nil || !bytes.Equal(secret, secret2) {
		t.Fatalf("persisted session secret mismatch: err=%v", err)
	}

	h, err := ui.New(ui.Options{
		Registry:      reg,
		Catalog:       reg,
		Manifests:     reg,
		Labels:        labels,
		Auth:          authenticator,
		AllowManage:   true,
		GitEnabled:    false,
		SessionSecret: secret,
		Status: ui.StatusInfo{
			OCIUpstreams: []ui.UpstreamStatus{
				{Name: "dockerhub", Target: "https://internal-secret-upstream.corp", Exclude: []string{"internal/**"}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. HTML pages emit security headers and hide + New Git Repo when GitEnabled=false.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://cairn.internal/", nil)
	req.RemoteAddr = "203.0.113.99:4444" // untrusted peer
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Referrer-Policy") != "same-origin" ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), "evil.example") {
		t.Fatalf("untrusted X-Forwarded-Host poisoned rendered BaseURL")
	}
	if strings.Contains(rec.Body.String(), "/git/-/new") {
		t.Fatalf("expected + New Git Repo to be hidden when GitEnabled=false")
	}

	// POST /git/-/new returns 404 when GitEnabled=false.
	newGitReq := httptest.NewRequest(http.MethodPost, "http://cairn.internal/git/-/new", strings.NewReader("name=acme/new"))
	newGitReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	newGitReq.SetBasicAuth("admin", "adminpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newGitReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST /git/-/new when GitEnabled=false = %d; want 404", rec.Code)
	}

	// 2. safeNextURL rejects open redirect payloads via /_login submit.
	for _, badNext := range []string{`/\evil.example`, "/\t/evil.example", "//evil.example", "https://evil.example", "/_login?next=/"} {
		form := url.Values{"username": {"admin"}, "password": {"adminpass"}, "next": {badNext}}.Encode()
		loginReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(form))
		loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, loginReq)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
			t.Fatalf("login next=%q redirected to %d %q; want 303 /", badNext, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 3. /packages/npm/.../-/raw/.../index.html is forced to text/plain; charset=utf-8.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/xsspkg/npm/-/raw/1.0.0/index.html", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET raw index.html = %d; want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("raw index.html Content-Type = %q; want text/plain; charset=utf-8", ct)
	}

	// 4. POST /_manage/<pkg>/delete-tag with tag=_index returns 400; mutating cached repo returns 403.
	delIndexReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/xsspkg/npm/delete-tag", strings.NewReader("tag=_index"))
	delIndexReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	delIndexReq.SetBasicAuth("admin", "adminpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delIndexReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("delete-tag _index = %d; want 400", rec.Code)
	}

	cachedMutReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/acme/app/delete-tag", strings.NewReader("tag=v1"))
	cachedMutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cachedMutReq.SetBasicAuth("admin", "adminpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, cachedMutReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delete-tag on cached repo = %d; want 403", rec.Code)
	}

	// 5. Anonymous GET /status redirects to /_login; non-FullAccess reader gets redacted upstream targets.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/status", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_login") {
		t.Fatalf("anon GET /status = %d loc=%q; want 303 /_login", rec.Code, rec.Header().Get("Location"))
	}
	readerStatusReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/status", nil)
	readerStatusReq.SetBasicAuth("reader", "readpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, readerStatusReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET /status = %d; want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "internal-secret-upstream.corp") || strings.Contains(rec.Body.String(), "internal/**") {
		t.Fatalf("non-FullAccess /status leaked upstream target or exclude pattern")
	}
}
