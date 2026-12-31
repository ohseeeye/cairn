package ui_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/packages/gomod"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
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
