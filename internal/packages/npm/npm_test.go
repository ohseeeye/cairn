package npm

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"golang.org/x/crypto/bcrypt"
)

func buildPublishJSON(t *testing.T, pkgName, version, description, readme, distTag string, tgzBytes []byte) []byte {
	t.Helper()
	short := pkgName
	if _, u, ok := strings.Cut(pkgName, "/"); ok {
		short = u
	}
	tarName := short + "-" + version + ".tgz"
	payload := map[string]any{
		"_id":         pkgName,
		"name":        pkgName,
		"description": description,
		"readme":      readme,
		"dist-tags":   map[string]string{distTag: version},
		"versions": map[string]any{
			version: map[string]any{
				"name":        pkgName,
				"version":     version,
				"description": description,
				"main":        "index.js",
			},
		},
		"_attachments": map[string]any{
			tarName: map[string]any{
				"content_type": "application/octet-stream",
				"data":         base64.StdEncoding.EncodeToString(tgzBytes),
				"length":       len(tgzBytes),
			},
		},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNPMHostedEndToEnd(t *testing.T) {
	store, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	router, err := packages.NewRouter(packages.Deps{
		Registry:  store,
		Catalog:   store,
		Manifests: store,
	}, New())
	if err != nil {
		t.Fatal(err)
	}

	// Publish scoped @acme/sdk@1.0.0 using encoded slash (@acme%2Fsdk).
	tgzV1 := []byte("fake-tgz-bytes-v1")
	pubV1 := buildPublishJSON(t, "@acme/sdk", "1.0.0", "Acme TypeScript SDK", "# Acme SDK\n", "latest", tgzV1)
	req := httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/@acme%2Fsdk", bytes.NewReader(pubV1))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish v1 status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Duplicate version returns 409 Conflict.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/@acme%2Fsdk", bytes.NewReader(pubV1)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate publish status=%d; want 409", rec.Code)
	}

	// Publish second version @acme/sdk@2.0.0-beta.1 under dist-tag "next".
	tgzV2 := []byte("fake-tgz-bytes-v2-beta")
	pubV2 := buildPublishJSON(t, "@acme/sdk", "2.0.0-beta.1", "Acme TypeScript SDK", "# Acme SDK v2\n", "next", tgzV2)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/@acme%2Fsdk", bytes.NewReader(pubV2)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish v2 status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Publish unscoped package too.
	tgzLodash := []byte("lodash-tarball")
	pubLodash := buildPublishJSON(t, "lodash", "4.17.21", "Modular utility belt", "# lodash", "latest", tgzLodash)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/lodash", bytes.NewReader(pubLodash)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish lodash status=%d body=%q", rec.Code, rec.Body.String())
	}

	// GET full packument verifies both versions, dynamic tarball URL, shasum, integrity, and readme.
	req = httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/@acme%2Fsdk", nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "pkg.acme.dev")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET packument status=%d body=%q", rec.Code, rec.Body.String())
	}
	var pack struct {
		Name     string                    `json:"name"`
		Readme   string                    `json:"readme"`
		DistTags map[string]string         `json:"dist-tags"`
		Versions map[string]map[string]any `json:"versions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pack); err != nil {
		t.Fatal(err)
	}
	if pack.Name != "@acme/sdk" || pack.DistTags["latest"] != "1.0.0" || pack.DistTags["next"] != "2.0.0-beta.1" {
		t.Fatalf("unexpected packument: %+v", pack)
	}
	if !strings.Contains(pack.Readme, "Acme SDK") {
		t.Fatalf("expected readme in full packument, got %q", pack.Readme)
	}

	v1Dist := pack.Versions["1.0.0"]["dist"].(map[string]any)
	wantTarballURL := "https://pkg.acme.dev/pkg/npm/@acme/sdk/-/sdk-1.0.0.tgz"
	if v1Dist["tarball"] != wantTarballURL {
		t.Fatalf("tarball URL = %q; want %q", v1Dist["tarball"], wantTarballURL)
	}
	s1 := sha1.Sum(tgzV1)
	s512 := sha512.Sum512(tgzV1)
	if v1Dist["shasum"] != hex.EncodeToString(s1[:]) {
		t.Fatalf("shasum mismatch: got %v", v1Dist["shasum"])
	}
	if v1Dist["integrity"] != "sha512-"+base64.StdEncoding.EncodeToString(s512[:]) {
		t.Fatalf("integrity mismatch: got %v", v1Dist["integrity"])
	}

	// Abbreviated packument (application/vnd.npm.install-v1+json) omits readme.
	req = httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/@acme%2Fsdk", nil)
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.npm.install-v1+json" {
		t.Fatalf("abbreviated packument: status=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), `"readme"`) {
		t.Fatalf("abbreviated packument should omit readme: %s", rec.Body.String())
	}

	// GET tarball bytes.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/@acme/sdk/-/sdk-1.0.0.tgz", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), tgzV1) {
		t.Fatalf("GET tarball status=%d body=%q", rec.Code, rec.Body.String())
	}

	// dist-tags GET / PUT / DELETE.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/-/package/@acme%2Fsdk/dist-tags/canary", strings.NewReader(`"2.0.0-beta.1"`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT dist-tag status=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/-/package/@acme%2Fsdk/dist-tags", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"canary":"2.0.0-beta.1"`) {
		t.Fatalf("GET dist-tags = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://cairn.example/pkg/npm/-/package/@acme%2Fsdk/dist-tags/latest", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE latest status=%d; want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://cairn.example/pkg/npm/-/package/@acme%2Fsdk/dist-tags/canary", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE canary status=%d", rec.Code)
	}

	// Search via SQLite CatalogSearch!
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/-/v1/search?text=typescript", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("search status=%d body=%q", rec.Code, rec.Body.String())
	}
	var searchResp struct {
		Objects []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"objects"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &searchResp); err != nil {
		t.Fatal(err)
	}
	if searchResp.Total != 1 || len(searchResp.Objects) != 1 || searchResp.Objects[0].Package.Name != "@acme/sdk" {
		t.Fatalf("unexpected search response: %+v", searchResp)
	}

	// Verify OCI repo names use the /npm suffix cleanly.
	repos, err := oci.All(store.Catalog(t.Context(), &storage.CatalogParameters{ArtifactTypes: []string{ArtifactType}}))
	if err != nil || len(repos) != 2 || repos[0].Name != "acme/sdk/npm" || repos[1].Name != "lodash/npm" {
		t.Fatalf("OCI catalog repos = %+v, err=%v", repos, err)
	}
}

func TestNPMAuth(t *testing.T) {
	store, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("cairn", []auth.User{{Username: "alice", PasswordHash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{Registry: store, Auth: authenticator}, New())
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/lodash", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"error":"unauthorized"`) {
		t.Fatalf("unauthenticated GET: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestNPMPullThroughCaching(t *testing.T) {
	localStore, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer localStore.Close()

	cacheStore, err := sqlite.New(t.TempDir(), &sqlite.Options{AllowSparseManifests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cacheStore.Close()

	upstreamTgz := []byte("upstream-chalk-5.0.0-tarball")
	var (
		packCalls   atomic.Int32
		tgzCalls    atomic.Int32
		privateHits atomic.Int32
		upstreamURL string
	)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/chalk":
			packCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "chalk",
				"dist-tags": map[string]string{"latest": "5.0.0"},
				"versions": map[string]any{
					"5.0.0": map[string]any{
						"name":    "chalk",
						"version": "5.0.0",
						"dist": map[string]any{
							"tarball": upstreamURL + "/chalk/-/chalk-5.0.0.tgz",
						},
					},
				},
			})
		case "/chalk/-/chalk-5.0.0.tgz":
			tgzCalls.Add(1)
			time.Sleep(15 * time.Millisecond)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(upstreamTgz)
		default:
			if strings.Contains(r.URL.EscapedPath(), "private") {
				privateHits.Add(1)
			}
			http.NotFound(w, r)
		}
	}))
	upstreamURL = upstreamSrv.URL

	upstreams, err := packages.OpenUpstreams(ModuleName, []config.PackageUpstream{
		{
			Name:            "npmjs",
			URL:             upstreamSrv.URL,
			Match:           []string{"**"},
			Exclude:         []string{"@private/**"},
			IndexTTL:        "5m",
			FallbackOnError: true,
		},
	}, func(string) (oci.Registry, error) {
		return cacheStore, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	router, err := packages.NewRouter(packages.Deps{
		Registry:  localStore,
		Catalog:   localStore,
		Manifests: localStore,
	}, NewWithOptions(&Options{Upstreams: upstreams}))
	if err != nil {
		t.Fatal(err)
	}

	// Excluded @private/pkg must never hit upstream.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/@private%2Fsecret", nil))
	if rec.Code != http.StatusNotFound || privateHits.Load() != 0 {
		t.Fatalf("excluded @private/secret leaked: status=%d hits=%d", rec.Code, privateHits.Load())
	}

	// GET upstream packument rewrites dist.tarball to Cairn's URL and caches per TTL.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/chalk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("upstream packument: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"tarball":"http://cairn.example/pkg/npm/chalk/-/chalk-5.0.0.tgz"`) {
		t.Fatalf("packument did not rewrite tarball URL: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/chalk", nil))
	if rec.Code != http.StatusOK || packCalls.Load() != 1 {
		t.Fatalf("expected TTL hit on second packument GET (packCalls=%d)", packCalls.Load())
	}

	// Concurrent tarball downloads deduplicate via singleflight.
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			router.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/chalk/-/chalk-5.0.0.tgz", nil))
			if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), upstreamTgz) {
				t.Errorf("concurrent tarball: status=%d len=%d", r.Code, r.Body.Len())
			}
		}()
	}
	wg.Wait()
	if tgzCalls.Load() != 1 {
		t.Fatalf("concurrent tarball calls hit upstream %d times; want 1", tgzCalls.Load())
	}

	// Shut down upstream: cached tarball and cached packument continue serving offline.
	upstreamSrv.Close()
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/chalk/-/chalk-5.0.0.tgz", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), upstreamTgz) {
		t.Fatalf("offline tarball GET failed: status=%d", rec.Code)
	}
}

func TestNPMRepoMappingFallback(t *testing.T) {
	// Normal packages stay verbatim.
	if repo, err := RepoForPackage("lodash"); err != nil || repo != "lodash/npm" {
		t.Fatalf("RepoForPackage(lodash) = (%q, %v)", repo, err)
	}
	if repo, err := RepoForPackage("@acme/sdk"); err != nil || repo != "acme/sdk/npm" {
		t.Fatalf("RepoForPackage(@acme/sdk) = (%q, %v)", repo, err)
	}
	// Legacy npm packages with OCI-incompatible mixed separators (like lodash._baseclone)
	// fall back to sanitized + deterministic hash suffix without colliding.
	r1, err := RepoForPackage("lodash._baseclone")
	if err != nil || !strings.HasPrefix(r1, "lodash-baseclone-h") || !strings.HasSuffix(r1, "/npm") {
		t.Fatalf("RepoForPackage(lodash._baseclone) = (%q, %v)", r1, err)
	}
	r2, err := RepoForPackage("lodash.-baseclone")
	if err != nil || r1 == r2 {
		t.Fatalf("expected distinct fallback repos: %q vs %q (err=%v)", r1, r2, err)
	}
	// Scoped packages preserve their scope prefix for scoped auth globs.
	rs, err := RepoForPackage("@acme/foo._bar")
	if err != nil || !strings.HasPrefix(rs, "acme/foo-bar-h") || !strings.HasSuffix(rs, "/npm") {
		t.Fatalf("RepoForPackage(@acme/foo._bar) = (%q, %v)", rs, err)
	}
}

func TestNPMDependencyConfusionAndChecksums(t *testing.T) {
	var upstreamHits atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/badsum":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "badsum",
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "badsum",
						"version": "1.0.0",
						"dist": map[string]any{
							"tarball": "http://" + r.Host + "/badsum/-/badsum-1.0.0.tgz",
							"shasum":  "0000000000000000000000000000000000000000",
						},
					},
				},
			})
		case "/badsum/-/badsum-1.0.0.tgz":
			_, _ = w.Write([]byte("tampered-tarball-bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	localStore, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = localStore.Close() })
	cacheStore, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cacheStore.Close() })
	upstreams, err := packages.OpenUpstreams("npm", []config.PackageUpstream{
		{Name: "npmjs", URL: upstreamSrv.URL, Match: []string{"**"}},
	}, func(string) (oci.Registry, error) {
		return cacheStore, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{
		Registry: localStore,
	}, NewWithOptions(&Options{Upstreams: upstreams}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Hosted publish with mismatched dist.shasum is rejected with 400.
	badPayload, _ := json.Marshal(map[string]any{
		"name": "acme-pkg",
		"versions": map[string]any{
			"1.0.0": map[string]any{
				"name":    "acme-pkg",
				"version": "1.0.0",
				"dist": map[string]any{
					"shasum": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
				},
			},
		},
		"_attachments": map[string]any{
			"acme-pkg-1.0.0.tgz": map[string]any{
				"data": base64.StdEncoding.EncodeToString([]byte("real-tgz-bytes")),
			},
		},
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/acme-pkg", bytes.NewReader(badPayload)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched shasum publish = %d; want 400", rec.Code)
	}

	// 2. Publish valid acme-pkg@1.0.0, then request acme-pkg-9.9.9.tgz -> 404 with 0 upstream hits.
	goodPayload, _ := json.Marshal(map[string]any{
		"name": "acme-pkg",
		"versions": map[string]any{
			"1.0.0": map[string]any{
				"name":    "acme-pkg",
				"version": "1.0.0",
			},
		},
		"_attachments": map[string]any{
			"acme-pkg-1.0.0.tgz": map[string]any{
				"data": base64.StdEncoding.EncodeToString([]byte("real-tgz-bytes")),
			},
		},
	})
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://cairn.example/pkg/npm/acme-pkg", bytes.NewReader(goodPayload)))
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("valid publish = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/acme-pkg/-/acme-pkg-9.9.9.tgz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing hosted tarball = %d; want 404", rec.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("hosted package version miss leaked to upstream (%d hits)", upstreamHits.Load())
	}

	// 3. Upstream tarball with mismatched dist.shasum fails with 502.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/badsum", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET badsum packument = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.example/pkg/npm/badsum/-/badsum-1.0.0.tgz", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered upstream tarball = %d; want 502", rec.Code)
	}
}
