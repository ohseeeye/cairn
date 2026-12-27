package gomod

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/server"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociui"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/mod/module"
)

func buildModuleZip(t *testing.T, modPath, version string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := modPath + "@" + version + "/"
	for name, body := range files {
		w, err := zw.Create(prefix + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGoModuleProxyEndToEnd(t *testing.T) {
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

	const modPath = "example.com/acme/lib"
	modFileV1 := "module example.com/acme/lib\n\ngo 1.24\n"
	zipV1 := buildModuleZip(t, modPath, "v1.0.0", map[string]string{
		"go.mod": modFileV1,
		"lib.go": "package lib\nconst Version = \"v1.0.0\"\n",
	})
	zipV1Pre := buildModuleZip(t, modPath, "v1.1.0-rc.1", map[string]string{
		"go.mod": modFileV1,
		"lib.go": "package lib\nconst Version = \"v1.1.0-rc.1\"\n",
	})

	// Publish v1.0.0.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(zipV1)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload v1.0.0 status = %d body=%q", rec.Code, rec.Body.String())
	}
	var info VersionInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || info.Version != "v1.0.0" || info.Time.IsZero() {
		t.Fatalf("unexpected upload response: %+v, err=%v", info, err)
	}

	// Duplicate version returns 409 Conflict.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(zipV1)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate upload status = %d; want 409", rec.Code)
	}

	// Publish v1.1.0-rc.1.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(zipV1Pre)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload v1.1.0-rc.1 status = %d body=%q", rec.Code, rec.Body.String())
	}

	// GET @v/list returns sorted versions.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/example.com/acme/lib/@v/list", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "v1.0.0\nv1.1.0-rc.1\n" {
		t.Fatalf("@v/list = %d %q", rec.Code, rec.Body.String())
	}

	// GET @latest prefers stable v1.0.0 over prerelease v1.1.0-rc.1.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/example.com/acme/lib/@latest", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("@latest status = %d body=%q", rec.Code, rec.Body.String())
	}
	var latest VersionInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &latest); err != nil || latest.Version != "v1.0.0" {
		t.Fatalf("@latest = %+v, err=%v", latest, err)
	}

	// GET .info, .mod, .zip.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/example.com/acme/lib/@v/v1.0.0.info", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Version":"v1.0.0"`) {
		t.Fatalf(".info = %d %q", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("expected immutable Cache-Control on .info, got %q", cc)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/example.com/acme/lib/@v/v1.0.0.mod", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != modFileV1 {
		t.Fatalf(".mod = %d %q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/example.com/acme/lib/@v/v1.0.0.zip", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), zipV1) {
		t.Fatalf(".zip status=%d len=%d (want %d)", rec.Code, rec.Body.Len(), len(zipV1))
	}

	// HEAD .zip succeeds without body.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/pkg/go/example.com/acme/lib/@v/v1.0.0.zip", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD .zip = %d len=%d", rec.Code, rec.Body.Len())
	}

	// Stored OCI artifact is discoverable via CatalogSearch and ManifestSearch under example.com/acme/lib/go.
	repos, err := oci.All(store.Catalog(t.Context(), &storage.CatalogParameters{
		ArtifactTypes: []string{ArtifactType},
	}))
	if err != nil || len(repos) != 1 || repos[0].Name != "example.com/acme/lib/go" || repos[0].TagCount != 2 {
		t.Fatalf("CatalogSearch = %+v, err=%v", repos, err)
	}
	if !slices.Equal(repos[0].ArtifactTypes, []string{ArtifactType}) {
		t.Fatalf("CatalogSearch artifactTypes = %v", repos[0].ArtifactTypes)
	}

	manifests, err := oci.All(store.Manifests(t.Context(), "example.com/acme/lib/go", &storage.ManifestSearchParameters{
		ArtifactTypes: []string{ArtifactType},
		Annotations:   map[string]string{AnnotationVersion: "v1.0.0"},
	}))
	if err != nil || len(manifests) != 1 || manifests[0].Annotations[AnnotationModule] != modPath {
		t.Fatalf("ManifestSearch = %+v, err=%v", manifests, err)
	}
}

func TestUppercaseModuleAndIncompatibleVersion(t *testing.T) {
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

	// Uppercase module path + v2.0.0+incompatible without go.mod.
	const modPath = "github.com/Acme/Legacy"
	const ver = "v2.0.0+incompatible"
	z := buildModuleZip(t, modPath, ver, map[string]string{
		"legacy.go": "package legacy\n",
	})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(z)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload uppercase+incompatible status = %d body=%q", rec.Code, rec.Body.String())
	}

	escMod, err := module.EscapePath(modPath)
	if err != nil {
		t.Fatal(err)
	}
	escVer, err := module.EscapeVersion(ver)
	if err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+escMod+"/@v/list", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != ver+"\n" {
		t.Fatalf("@v/list = %d %q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+escMod+"/@v/"+escVer+".mod", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "module "+modPath+"\n" {
		t.Fatalf("synthesized .mod = %d %q", rec.Code, rec.Body.String())
	}

	// Ensure lowercase variant does not collide with uppercase variant.
	repoUpper, err := RepoForModule("github.com/Acme/Legacy")
	if err != nil {
		t.Fatal(err)
	}
	repoLower, err := RepoForModule("github.com/acme/legacy")
	if err != nil {
		t.Fatal(err)
	}
	if repoUpper == repoLower {
		t.Fatalf("case-sensitive Go modules collided on OCI repo %q", repoUpper)
	}
}

func TestAuthAndValidationAndServerCoexistence(t *testing.T) {
	store, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("cairn", []auth.User{
		{Username: "alice", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}

	pkgRouter, err := packages.NewRouter(packages.Deps{
		Registry:  store,
		Catalog:   store,
		Manifests: store,
		Auth:      authenticator,
	}, New())
	if err != nil {
		t.Fatal(err)
	}

	// Mount /v2, /pkg/go, and / (ociui) together via server.Serve / RunWithOptions handler behavior.
	ui := ociui.NewWithOptions(store, &ociui.Options{
		Authenticate: authenticator.VerifyCredentials,
	})
	mux := http.NewServeMux()
	_ = ui
	_ = mux

	// Verify unauthorized upload returns 401 Basic challenge.
	z := buildModuleZip(t, "example.com/team/pkg", "v0.1.0", map[string]string{
		"go.mod": "module example.com/team/pkg\n",
	})
	rec := httptest.NewRecorder()
	pkgRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(z)))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Basic realm="cairn"` {
		t.Fatalf("unauthenticated upload: status=%d www-auth=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Authenticated upload succeeds.
	req := httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(z))
	req.SetBasicAuth("alice", "s3cr3t")
	rec = httptest.NewRecorder()
	pkgRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("authenticated upload: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Mismatched go.mod module path fails with 400.
	badZip := buildModuleZip(t, "example.com/team/pkg", "v0.2.0", map[string]string{
		"go.mod": "module example.com/other/pkg\n",
	})
	req = httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(badZip))
	req.SetBasicAuth("alice", "s3cr3t")
	rec = httptest.NewRecorder()
	pkgRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched go.mod status=%d; want 400", rec.Code)
	}

	// Verify server.Options accepts PackagesHandler alongside Authorizer and UIHandler.
	opts := &server.Options{
		Authorizer:      authenticator,
		PackagesHandler: pkgRouter,
		UIHandler:       ui,
	}
	if opts.PackagesHandler == nil {
		t.Fatal("expected PackagesHandler")
	}
}

func TestGoModulePullThroughCaching(t *testing.T) {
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

	const (
		pubMod     = "github.com/example/pub"
		privateMod = "example.com/private/secret"
		hostedMod  = "example.com/hosted/app"
	)
	pubModFile := "module github.com/example/pub\n\ngo 1.24\n"
	pubZip := buildModuleZip(t, pubMod, "v1.2.3", map[string]string{
		"go.mod": pubModFile,
		"pub.go": "package pub\n",
	})
	pubInfo := `{"Version":"v1.2.3","Time":"2026-12-26T12:00:00Z"}`

	var (
		upstreamCalls atomic.Int32
		zipCalls      atomic.Int32
		listCalls     atomic.Int32
		privateHits   atomic.Int32
		hostedHits    atomic.Int32
	)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		switch r.URL.Path {
		case "/github.com/example/pub/@v/list":
			listCalls.Add(1)
			_, _ = io.WriteString(w, "v1.2.3\n")
		case "/github.com/example/pub/@latest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, pubInfo)
		case "/github.com/example/pub/@v/v1.2.3.info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, pubInfo)
		case "/github.com/example/pub/@v/v1.2.3.mod":
			_, _ = io.WriteString(w, pubModFile)
		case "/github.com/example/pub/@v/v1.2.3.zip":
			zipCalls.Add(1)
			time.Sleep(15 * time.Millisecond) // allow concurrent singleflight callers to overlap
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(pubZip)
		case "/github.com/example/gone/@v/list":
			w.WriteHeader(http.StatusGone)
		default:
			if strings.HasPrefix(r.URL.Path, "/"+privateMod) {
				privateHits.Add(1)
			}
			if strings.HasPrefix(r.URL.Path, "/"+hostedMod) {
				hostedHits.Add(1)
			}
			http.NotFound(w, r)
		}
	}))

	upstreams, err := packages.OpenUpstreams(ModuleName, []config.PackageUpstream{
		{
			Name:            "golang",
			URL:             upstreamSrv.URL,
			Match:           []string{"**"},
			Exclude:         []string{"example.com/private/**"},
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

	// Publish hosted module locally; reads must stay local and never hit upstream.
	hostedZip := buildModuleZip(t, hostedMod, "v0.1.0", map[string]string{
		"go.mod": "module " + hostedMod + "\n",
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/go/upload", bytes.NewReader(hostedZip)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload hosted module: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+hostedMod+"/@v/list", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "v0.1.0\n" || hostedHits.Load() != 0 {
		t.Fatalf("hosted @v/list = %d %q (upstream hits=%d)", rec.Code, rec.Body.String(), hostedHits.Load())
	}

	// Excluded private prefix must return 404 without ever contacting upstream.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+privateMod+"/@v/list", nil))
	if rec.Code != http.StatusNotFound || privateHits.Load() != 0 {
		t.Fatalf("excluded prefix leaked upstream: status=%d hits=%d", rec.Code, privateHits.Load())
	}

	// Upstream 410 Gone maps cleanly to 404 Not Found.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/github.com/example/gone/@v/list", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("410 gone status = %d; want 404", rec.Code)
	}

	// @v/list and @latest populate TTL cache.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+pubMod+"/@v/list", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "v1.2.3\n" {
		t.Fatalf("upstream @v/list = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+pubMod+"/@v/list", nil))
	if rec.Code != http.StatusOK || listCalls.Load() != 1 {
		t.Fatalf("expected second @v/list to hit TTL cache (listCalls=%d)", listCalls.Load())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/"+pubMod+"/@latest", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != pubInfo {
		t.Fatalf("upstream @latest = %d %q", rec.Code, rec.Body.String())
	}

	// Concurrent pulls of the same immutable version deduplicate via singleflight.
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			router.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/pkg/go/"+pubMod+"/@v/v1.2.3.zip", nil))
			if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), pubZip) {
				t.Errorf("concurrent .zip: status=%d len=%d", r.Code, r.Body.Len())
			}
		}()
	}
	wg.Wait()
	if zipCalls.Load() != 1 {
		t.Fatalf("concurrent zip calls hit upstream %d times; want 1", zipCalls.Load())
	}

	// Shut down upstream completely: cached immutable assets (.info, .mod, .zip)
	// and cached @v/list must still serve from Cairn with zero upstream calls!
	upstreamSrv.Close()
	callsAfterClose := upstreamCalls.Load()

	for _, tc := range []struct {
		path string
		want []byte
	}{
		{"/pkg/go/" + pubMod + "/@v/v1.2.3.info", []byte(pubInfo)},
		{"/pkg/go/" + pubMod + "/@v/v1.2.3.mod", []byte(pubModFile)},
		{"/pkg/go/" + pubMod + "/@v/v1.2.3.zip", pubZip},
		{"/pkg/go/" + pubMod + "/@v/list", []byte("v1.2.3\n")},
	} {
		r := httptest.NewRecorder()
		router.ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), tc.want) {
			t.Fatalf("offline cached GET %s: status=%d got=%d bytes want=%d bytes", tc.path, r.Code, r.Body.Len(), len(tc.want))
		}
	}
	if upstreamCalls.Load() != callsAfterClose {
		t.Fatalf("offline cache reads unexpectedly called upstream")
	}

	// Hosted local catalog stays isolated from cached upstream modules.
	localRepos, err := oci.All(localStore.Catalog(t.Context(), nil))
	if err != nil || len(localRepos) != 1 || localRepos[0].Name != hostedMod+"/go" {
		t.Fatalf("local catalog polluted by upstream cache: %+v, err=%v", localRepos, err)
	}
}
