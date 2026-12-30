package nuget_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"golang.org/x/crypto/bcrypt"
)

func newTestRouter(t *testing.T, opts *nuget.Options, basicAuth *auth.BasicAuthenticator, externalURL string) (*packages.Router, *sqlite.Registry) {
	t.Helper()
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })

	router, err := packages.NewRouter(packages.Deps{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Auth:        basicAuth,
		ExternalURL: externalURL,
	}, nuget.NewWithOptions(opts))
	if err != nil {
		t.Fatal(err)
	}
	return router, reg
}

func buildNupkg(t *testing.T, id, version, description string) ([]byte, string) {
	t.Helper()
	nuspec := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>%s</id>
    <version>%s</version>
    <authors>Acme Corp</authors>
    <description>%s</description>
    <tags>acme sdk</tags>
    <dependencies>
      <group targetFramework="net8.0">
        <dependency id="Newtonsoft.Json" version="13.0.3" />
      </group>
    </dependencies>
  </metadata>
</package>`, id, version, description)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(id + ".nuspec")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(nuspec)); err != nil {
		t.Fatal(err)
	}
	dll, err := zw.Create("lib/net8.0/" + id + ".dll")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dll.Write([]byte("fake-assembly-" + id + "-" + version)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), nuspec
}

func makeMultipartPushRequest(t *testing.T, targetURL string, nupkg []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("package", "package.nupkg")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(nupkg); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, targetURL, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func TestRepoMappingAndValidation(t *testing.T) {
	lower, repo, err := nuget.RepoForPackage("Acme.Sdk_Core")
	if err != nil || lower != "acme.sdk_core" || repo != "acme.sdk_core/nuget" {
		t.Fatalf("RepoForPackage = (%q, %q, %v)", lower, repo, err)
	}
	back, ok := nuget.PackageFromRepo(repo)
	if !ok || back != "acme.sdk_core" {
		t.Fatalf("PackageFromRepo = (%q, %t)", back, ok)
	}
	// OCI-incompatible separator sequences fall back to sanitized + deterministic hash suffix.
	lowerMixed, repoMixed, err := nuget.RepoForPackage("Acme._Legacy")
	if err != nil || lowerMixed != "acme._legacy" || !strings.HasPrefix(repoMixed, "acme-legacy-h") || !strings.HasSuffix(repoMixed, "/nuget") {
		t.Fatalf("RepoForPackage(Acme._Legacy) = (%q, %q, %v)", lowerMixed, repoMixed, err)
	}
	_, repoAlt, err := nuget.RepoForPackage("Acme.-Legacy")
	if err != nil || repoAlt == repoMixed {
		t.Fatalf("expected distinct fallback repos for Acme._Legacy (%q) vs Acme.-Legacy (%q)", repoMixed, repoAlt)
	}
	for _, bad := range []string{"", "..bad", "bad..id", "bad/id", "bad id", ".leading"} {
		if _, err := nuget.ValidatePackageID(bad); err == nil {
			t.Errorf("ValidatePackageID(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestHostedPushFlatContainerRegistrationSearchAndUnlist(t *testing.T) {
	router, reg := newTestRouter(t, nil, nil, "https://cairn.example.com")

	// 1. Service index advertises v3 resources using external_url.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/index.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("service index = %d (%s)", rec.Code, rec.Body.String())
	}
	var svcDoc struct {
		Version   string              `json:"version"`
		Resources []map[string]string `json:"resources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &svcDoc); err != nil {
		t.Fatal(err)
	}
	if svcDoc.Version != "3.0.0" || len(svcDoc.Resources) < 4 {
		t.Fatalf("unexpected service index: %+v", svcDoc)
	}
	if !strings.Contains(rec.Body.String(), "https://cairn.example.com/pkg/nuget/v3-flatcontainer/") ||
		!strings.Contains(rec.Body.String(), "https://cairn.example.com/pkg/nuget/api/v2/package") {
		t.Fatalf("service index missing external_url resources:\n%s", rec.Body.String())
	}

	// 2. Push v1.0.0 via multipart/form-data (exact dotnet nuget push format).
	nupkgV1, nuspecV1 := buildNupkg(t, "Acme.Sdk", "1.0.0", "Acme .NET SDK")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, makeMultipartPushRequest(t, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", nupkgV1))
	if rec.Code != http.StatusCreated {
		t.Fatalf("multipart push v1 = %d (%s); want 201", rec.Code, rec.Body.String())
	}

	// 3. Push v1.1.0-beta.1 via raw binary body (octet-stream push).
	nupkgBeta, _ := buildNupkg(t, "Acme.Sdk", "1.1.0-beta.1", "Acme .NET SDK Beta")
	rawReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", bytes.NewReader(nupkgBeta))
	rawReq.Header.Set("Content-Type", "application/octet-stream")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, rawReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("raw push beta = %d (%s); want 201", rec.Code, rec.Body.String())
	}

	// 4. Duplicate version push fails with 409 Conflict.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, makeMultipartPushRequest(t, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", nupkgV1))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate push = %d; want 409", rec.Code)
	}

	// 5. Invalid ZIP payload is rejected with 400 Bad Request.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, makeMultipartPushRequest(t, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", []byte("not-a-zip")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid zip push = %d; want 400", rec.Code)
	}

	// 6. Verify OCI manifest stores both .nupkg and .nuspec layers and SQLite catalog discovers it.
	mr, err := reg.GetTag(t.Context(), "acme.sdk/nuget", "1.0.0")
	if err != nil {
		t.Fatalf("GetTag(acme.sdk/nuget:1.0.0): %v", err)
	}
	rawManifest, err := io.ReadAll(mr)
	_ = mr.Close()
	if err != nil {
		t.Fatal(err)
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.ArtifactType != nuget.ArtifactType || len(m.Layers) != 2 || m.Layers[0].MediaType != nuget.MediaTypeNupkg || m.Layers[1].MediaType != nuget.MediaTypeNuspec {
		t.Fatalf("unexpected OCI manifest: %+v", m)
	}

	var foundRepos []string
	for summary, err := range reg.Catalog(t.Context(), &storage.CatalogParameters{ArtifactTypes: []string{nuget.ArtifactType}}) {
		if err != nil {
			t.Fatal(err)
		}
		foundRepos = append(foundRepos, summary.Name)
	}
	if len(foundRepos) != 1 || foundRepos[0] != "acme.sdk/nuget" {
		t.Fatalf("catalog discovery = %v; want [acme.sdk/nuget]", foundRepos)
	}

	// 7. Flat container version list, .nupkg download, and .nuspec download.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3-flatcontainer/acme.sdk/index.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"1.0.0"`) || !strings.Contains(rec.Body.String(), `"1.1.0-beta.1"`) {
		t.Fatalf("flat versions = %d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3-flatcontainer/acme.sdk/1.0.0/acme.sdk.1.0.0.nupkg", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), nupkgV1) || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("download nupkg = %d len=%d cc=%q", rec.Code, rec.Body.Len(), rec.Header().Get("Cache-Control"))
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3-flatcontainer/acme.sdk/1.0.0/acme.sdk.nuspec", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != nuspecV1 {
		t.Fatalf("download nuspec = %d body=%q", rec.Code, rec.Body.String())
	}

	// 8. Registration index and leaf include dependency groups and external_url packageContent.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/registration/acme.sdk/index.json", nil))
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "https://cairn.example.com/pkg/nuget/v3-flatcontainer/acme.sdk/1.0.0/acme.sdk.1.0.0.nupkg") ||
		!strings.Contains(rec.Body.String(), "Newtonsoft.Json") {
		t.Fatalf("registration index = %d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/registration/acme.sdk/1.0.0.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"listed":true`) {
		t.Fatalf("registration leaf = %d body=%s", rec.Code, rec.Body.String())
	}

	// 9. Search respects prerelease=false vs prerelease=true.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/query?q=acme&prerelease=false", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"1.0.0"`) || strings.Contains(rec.Body.String(), `"1.1.0-beta.1"`) {
		t.Fatalf("search stable = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/query?q=acme&prerelease=true", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"1.1.0-beta.1"`) {
		t.Fatalf("search prerelease = %d body=%s", rec.Code, rec.Body.String())
	}

	// 10. DELETE unlists v1.0.0; registration leaf shows listed=false and stable search excludes it.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:5000/pkg/nuget/api/v2/package/Acme.Sdk/1.0.0", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("unlist = %d; want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/registration/acme.sdk/1.0.0.json", nil))
	if !strings.Contains(rec.Body.String(), `"listed":false`) {
		t.Fatalf("expected listed:false after unlist, got %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3/query?q=acme&prerelease=false", nil))
	if !strings.Contains(rec.Body.String(), `"totalHits":0`) {
		t.Fatalf("expected 0 stable hits after unlist, got %s", rec.Body.String())
	}
}

func TestNuGetAuthEnforcement(t *testing.T) {
	hash, err := auth.HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	basic, err := auth.NewBasicAuthenticator("cairn", []auth.User{{Username: "alice", PasswordHash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	router, _ := newTestRouter(t, nil, basic, "")

	nupkg, _ := buildNupkg(t, "Private.Pkg", "1.0.0", "Private")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, makeMultipartPushRequest(t, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", nupkg))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated push = %d; want 401", rec.Code)
	}

	req := makeMultipartPushRequest(t, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", nupkg)
	req.SetBasicAuth("alice", "secret")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("authenticated push = %d (%s); want 201", rec.Code, rec.Body.String())
	}
}

func TestNuGetUpstreamPullThroughCaching(t *testing.T) {
	newtonNupkg, newtonNuspec := buildNupkg(t, "Newtonsoft.Json", "13.0.3", "Popular JSON framework")
	var nupkgHits, privateHits atomic.Int32
	var srvURL string

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/index.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "3.0.0",
				"resources": []map[string]string{
					{"@id": srvURL + "/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
					{"@id": srvURL + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.6.0"},
				},
			})
		case "/v3-flatcontainer/newtonsoft.json/index.json":
			_ = json.NewEncoder(w).Encode(map[string]any{"versions": []string{"13.0.3"}})
		case "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg":
			nupkgHits.Add(1)
			_, _ = w.Write(newtonNupkg)
		case "/v3/registration/newtonsoft.json/index.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@id":   srvURL + "/v3/registration/newtonsoft.json/index.json",
				"count": 1,
				"items": []map[string]any{
					{
						"@id": srvURL + "/v3/registration/newtonsoft.json/index.json#page",
						"items": []map[string]any{
							{
								"packageContent": srvURL + "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
							},
						},
					},
				},
			})
		case "/v3-flatcontainer/mycorp.secret/index.json":
			privateHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()
	srvURL = upstreamSrv.URL

	router, _ := newTestRouter(t, &nuget.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "nugetorg",
				URL:             upstreamSrv.URL + "/v3/index.json",
				Match:           []string{"**"},
				Exclude:         []string{"MyCorp.*"}, // PascalCase exclude matches lowercased "mycorp.secret"
				IndexTTL:        time.Minute,
				FallbackOnError: true,
				Client:          upstreamSrv.Client(),
				Cache:           ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "")

	// 1. Excluded PascalCase prefix never hits upstream.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3-flatcontainer/mycorp.secret/index.json", nil))
	if rec.Code != http.StatusNotFound || privateHits.Load() != 0 {
		t.Fatalf("excluded package = %d privateHits=%d; want 404 and 0", rec.Code, privateHits.Load())
	}

	// 2. Upstream version listing and registration rewrite URLs back through Cairn.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3-flatcontainer/newtonsoft.json/index.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"13.0.3"`) {
		t.Fatalf("upstream versions = %d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3/registration/newtonsoft.json/index.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "http://cairn.local/pkg/nuget/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg") {
		t.Fatalf("upstream registration rewrite = %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Downloading .nupkg twice AND downloading extracted .nuspec hits upstream .nupkg only ONCE.
	for i := range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), newtonNupkg) {
			t.Fatalf("download nupkg #%d = %d", i+1, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != newtonNuspec {
		t.Fatalf("download cached nuspec = %d body=%q", rec.Code, rec.Body.String())
	}
	if nupkgHits.Load() != 1 {
		t.Fatalf("nupkgHits = %d; want 1", nupkgHits.Load())
	}
}

func TestNuGetRegistrationPagesAndHostedIsolation(t *testing.T) {
	var upstreamHits atomic.Int32
	var srvURL string
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/v3/index.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "3.0.0",
				"resources": []map[string]any{
					{"@id": srvURL + "/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
					{"@id": srvURL + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.6.0"},
				},
			})
		case "/v3/registration/newtonsoft.json/page/1.0.0/2.0.0.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@id":   srvURL + "/v3/registration/newtonsoft.json/page/1.0.0/2.0.0.json",
				"count": 0,
				"items": []any{},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()
	srvURL = upstreamSrv.URL

	router, _ := newTestRouter(t, &nuget.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "nugetorg",
				URL:             upstreamSrv.URL + "/v3/index.json",
				Match:           []string{"**"},
				IndexTTL:        time.Minute,
				FallbackOnError: true,
				Client:          upstreamSrv.Client(),
				Cache:           ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "")

	// 1. Encoded traversal in registration path returns 400 with 0 upstream hits.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3/registration/newtonsoft.json/..%2Fsecret.json", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal registration path = %d; want 400", rec.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("traversal leaked to upstream (%d hits)", upstreamHits.Load())
	}

	// 2. Valid paged registration URL succeeds.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3/registration/newtonsoft.json/page/1.0.0/2.0.0.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("paged registration = %d body=%s; want 200", rec.Code, rec.Body.String())
	}

	// 3. Hosted package never falls through to upstream on missing version.
	hostedNupkg, _ := buildNupkg(t, "Acme.Private", "1.0.0", "private")
	putRec := httptest.NewRecorder()
	router.ServeHTTP(putRec, httptest.NewRequest(http.MethodPut, "http://cairn.local/pkg/nuget/api/v2/package", bytes.NewReader(hostedNupkg)))
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT hosted nupkg = %d %s", putRec.Code, putRec.Body.String())
	}
	before := upstreamHits.Load()
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/nuget/v3-flatcontainer/acme.private/9.9.9/acme.private.9.9.9.nupkg", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing hosted nupkg version = %d; want 404", rec.Code)
	}
	if upstreamHits.Load() != before {
		t.Fatalf("hosted NuGet version miss leaked to upstream (%d extra hits)", upstreamHits.Load()-before)
	}
}
