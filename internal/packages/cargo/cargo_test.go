package cargo_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"golang.org/x/crypto/bcrypt"
)

func newTestRouter(t *testing.T, opts *cargo.Options, basicAuth *auth.BasicAuthenticator, externalURL string) (*packages.Router, *sqlite.Registry) {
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
	}, cargo.NewWithOptions(opts))
	if err != nil {
		t.Fatal(err)
	}
	return router, reg
}

func buildPublishBody(t *testing.T, meta map[string]any, crateBytes []byte) []byte {
	t.Helper()
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(metaJSON)))
	buf.Write(metaJSON)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(crateBytes)))
	buf.Write(crateBytes)
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestSparseIndexPathsAndRepoMapping(t *testing.T) {
	tests := []struct {
		name     string
		wantPath string
		wantRepo string
	}{
		{"a", "1/a", "a/cargo"},
		{"ab", "2/ab", "ab/cargo"},
		{"abc", "3/a/abc", "abc/cargo"},
		{"serde_json", "se/rd/serde_json", "serde-json/cargo"},
		{"My-Crate", "my/-c/my-crate", "my-crate/cargo"},
	}
	for _, tt := range tests {
		gotPath, err := cargo.SparseIndexPath(tt.name)
		if err != nil || gotPath != tt.wantPath {
			t.Fatalf("SparseIndexPath(%q) = (%q, %v); want %q", tt.name, gotPath, err, tt.wantPath)
		}
		gotRepo, err := cargo.RepoForCrate(tt.name)
		if err != nil || gotRepo != tt.wantRepo {
			t.Fatalf("RepoForCrate(%q) = (%q, %v); want %q", tt.name, gotRepo, err, tt.wantRepo)
		}
	}
	for _, bad := range []string{"", "1bad", "-bad", "bad/name", "bad.name"} {
		if err := cargo.ValidateCrateName(bad); err == nil {
			t.Errorf("ValidateCrateName(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestHostedPublishIndexDownloadYankSearch(t *testing.T) {
	router, reg := newTestRouter(t, nil, nil, "https://cairn.example.com")

	// 1. config.json reflects external_url and auth-required=false.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/index/config.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("config.json = %d (%s)", rec.Code, rec.Body.String())
	}
	var cfgDoc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgDoc); err != nil {
		t.Fatal(err)
	}
	if cfgDoc["dl"] != "https://cairn.example.com/pkg/cargo/api/v1/crates/{crate}/{version}/download" ||
		cfgDoc["api"] != "https://cairn.example.com/pkg/cargo" ||
		cfgDoc["auth-required"] != false {
		t.Fatalf("unexpected config.json: %+v", cfgDoc)
	}

	// 2. Publish acme_sdk 0.1.0 with a renamed dependency using exact cargo publish binary framing.
	crateV1 := []byte("fake-crate-tar-gz-0.1.0")
	explicitName := "json_alias"
	pubV1 := buildPublishBody(t, map[string]any{
		"name":        "acme_sdk",
		"vers":        "0.1.0",
		"description": "Acme Rust SDK",
		"features":    map[string][]string{"default": {"std"}, "std": {}},
		"deps": []map[string]any{
			{
				"name":                  "serde_json",
				"version_req":           "^1.0",
				"features":              []string{"raw_value"},
				"optional":              false,
				"default_features":      true,
				"target":                nil,
				"kind":                  "normal",
				"registry":              nil,
				"explicit_name_in_toml": explicitName,
			},
		},
	}, crateV1)

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/new", bytes.NewReader(pubV1)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"warnings"`) {
		t.Fatalf("publish v1 = %d (%s); want 200 warnings JSON", rec.Code, rec.Body.String())
	}

	// 3. Duplicate version publish fails with 409 Conflict.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/new", bytes.NewReader(pubV1)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate publish = %d; want 409", rec.Code)
	}

	// 4. Conflicting hyphen/underscore spelling ("acme-sdk" vs "acme_sdk") fails with 409 Conflict.
	pubConflict := buildPublishBody(t, map[string]any{
		"name": "acme-sdk",
		"vers": "0.2.0",
	}, []byte("other"))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/new", bytes.NewReader(pubConflict)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("spelling collision = %d; want 409", rec.Code)
	}

	// 5. Trailing garbage after .crate payload on a fresh version is rejected with 400.
	pubV11 := buildPublishBody(t, map[string]any{"name": "acme_sdk", "vers": "0.1.1"}, []byte("fresh-crate"))
	badBody := append(append([]byte(nil), pubV11...), 'X')
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/new", bytes.NewReader(badBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing garbage = %d; want 400", rec.Code)
	}

	// 6. Verify OCI manifest stored under acme-sdk/cargo:0.1.0 and discoverable via SQLite Catalog.
	mr, err := reg.GetTag(t.Context(), "acme-sdk/cargo", "0.1.0")
	if err != nil {
		t.Fatalf("GetTag(acme-sdk/cargo:0.1.0): %v", err)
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
	if m.ArtifactType != cargo.ArtifactType || len(m.Layers) != 1 || m.Layers[0].MediaType != cargo.MediaTypeCrate {
		t.Fatalf("unexpected OCI manifest: %+v", m)
	}

	var discovered []string
	for summary, err := range reg.Catalog(t.Context(), &storage.CatalogParameters{ArtifactTypes: []string{cargo.ArtifactType}}) {
		if err != nil {
			t.Fatal(err)
		}
		discovered = append(discovered, summary.Name)
	}
	if len(discovered) != 1 || discovered[0] != "acme-sdk/cargo" {
		t.Fatalf("catalog discovery = %v; want [acme-sdk/cargo]", discovered)
	}

	// 7. Fetch sparse index file and verify dependency translation + ETag / 304 support.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/index/ac/me/acme_sdk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("sparse index = %d (%s)", rec.Code, rec.Body.String())
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag on sparse index response")
	}
	var entry cargo.IndexEntry
	if err := json.Unmarshal(bytes.TrimSpace(rec.Body.Bytes()), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Name != "acme_sdk" || entry.Vers != "0.1.0" || entry.Cksum != sha256Hex(crateV1) || entry.Yanked {
		t.Fatalf("unexpected index entry: %+v", entry)
	}
	if len(entry.Deps) != 1 || entry.Deps[0].Name != "json_alias" || entry.Deps[0].Package == nil || *entry.Deps[0].Package != "serde_json" || entry.Deps[0].Req != "^1.0" {
		t.Fatalf("unexpected translated dep: %+v", entry.Deps)
	}

	// Conditional GET returns 304 Not Modified.
	condReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/index/ac/me/acme_sdk", nil)
	condReq.Header.Set("If-None-Match", etag)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, condReq)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match = %d; want 304", rec.Code)
	}

	// 8. Download .crate bytes (GET + HEAD).
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/acme_sdk/0.1.0/download", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), crateV1) || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("download = %d body=%q cc=%q", rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
	}

	// 9. Yank and unyank update sparse index yanked field.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/acme_sdk/0.1.0/yank", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("yank = %d (%s)", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/index/ac/me/acme_sdk", nil))
	if !strings.Contains(rec.Body.String(), `"yanked":true`) {
		t.Fatalf("expected yanked:true after yank, got %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/acme_sdk/0.1.0/unyank", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unyank = %d (%s)", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/index/ac/me/acme_sdk", nil))
	if !strings.Contains(rec.Body.String(), `"yanked":false`) {
		t.Fatalf("expected yanked:false after unyank, got %s", rec.Body.String())
	}

	// 10. Search finds acme_sdk.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates?q=acme", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("search = %d (%s)", rec.Code, rec.Body.String())
	}
	var searchResp struct {
		Crates []struct {
			Name       string `json:"name"`
			MaxVersion string `json:"max_version"`
		} `json:"crates"`
		Meta struct {
			Total int `json:"total"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &searchResp); err != nil {
		t.Fatal(err)
	}
	if searchResp.Meta.Total != 1 || len(searchResp.Crates) != 1 || searchResp.Crates[0].Name != "acme_sdk" {
		t.Fatalf("unexpected search response: %+v", searchResp)
	}
}

func TestCargoAuthEnforcement(t *testing.T) {
	hash, err := auth.HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	basic, err := auth.NewBasicAuthenticator("cairn", []auth.User{{Username: "alice", PasswordHash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	router, _ := newTestRouter(t, nil, basic, "")

	// config.json stays readable without auth and advertises auth-required: true.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/cargo/index/config.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auth-required":true`) {
		t.Fatalf("config.json with auth = %d body=%s", rec.Code, rec.Body.String())
	}

	// Publish without credentials fails with 401.
	pub := buildPublishBody(t, map[string]any{"name": "priv", "vers": "0.1.0"}, []byte("crate"))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/new", bytes.NewReader(pub)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated publish = %d; want 401", rec.Code)
	}

	// Publish with Basic auth succeeds.
	req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/cargo/api/v1/crates/new", bytes.NewReader(pub))
	req.SetBasicAuth("alice", "secret")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated publish = %d (%s); want 200", rec.Code, rec.Body.String())
	}
}

func TestCargoUpstreamPullThroughAndChecksumVerification(t *testing.T) {
	serdeBytes := []byte("upstream serde 1.0.210 crate bytes")
	serdeCksum := sha256Hex(serdeBytes)

	var indexHits, dlHits, privateHits atomic.Int32
	var dlSrvURL string

	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dlHits.Add(1)
		switch r.URL.Path {
		case "/crates/serde/1.0.210/download":
			_, _ = w.Write(serdeBytes)
		case "/crates/badcrate/0.1.0/download":
			_, _ = w.Write([]byte("tampered bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer dlSrv.Close()
	dlSrvURL = dlSrv.URL

	indexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"dl": dlSrvURL + "/crates/{crate}/{version}/download",
			})
		case "/se/rd/serde":
			indexHits.Add(1)
			line, _ := json.Marshal(cargo.IndexEntry{
				Name:     "serde",
				Vers:     "1.0.210",
				Deps:     []cargo.IndexDep{},
				Cksum:    serdeCksum,
				Features: map[string][]string{},
			})
			_, _ = w.Write(append(line, '\n'))
		case "/ba/dc/badcrate":
			line, _ := json.Marshal(cargo.IndexEntry{
				Name:     "badcrate",
				Vers:     "0.1.0",
				Deps:     []cargo.IndexDep{},
				Cksum:    strings.Repeat("f", 64),
				Features: map[string][]string{},
			})
			_, _ = w.Write(append(line, '\n'))
		case "/my/co/mycorp-secret":
			privateHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer indexSrv.Close()

	router, _ := newTestRouter(t, &cargo.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "cratesio",
				URL:             indexSrv.URL,
				Match:           []string{"**"},
				Exclude:         []string{"mycorp-*"},
				IndexTTL:        time.Minute,
				FallbackOnError: true,
				Client:          indexSrv.Client(),
				Cache:           ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "")

	// 1. Excluded private prefix never hits upstream.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/index/my/co/mycorp-secret", nil))
	if rec.Code != http.StatusNotFound || privateHits.Load() != 0 {
		t.Fatalf("excluded crate = %d privateHits=%d; want 404 and 0", rec.Code, privateHits.Load())
	}

	// 2. Upstream sparse index fetch works and records checksum.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/index/se/rd/serde", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), serdeCksum) {
		t.Fatalf("upstream index = %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Downloading serde twice hits upstream download server only once.
	for i := range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/api/v1/crates/serde/1.0.210/download", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), serdeBytes) {
			t.Fatalf("download #%d = %d body=%q", i+1, rec.Code, rec.Body.String())
		}
	}
	if dlHits.Load() != 1 {
		t.Fatalf("dlHits = %d; want 1", dlHits.Load())
	}

	// 4. Tampered upstream crate fails checksum verification with 502.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/index/ba/dc/badcrate", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("badcrate index = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/api/v1/crates/badcrate/0.1.0/download", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered crate = %d; want 502", rec.Code)
	}
}

func TestCargoConfigJSONProxyAuth(t *testing.T) {
	proxyAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{Username: "alice@example.com"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	router, _ := newTestRouter(t, nil, proxyAuth, "https://cairn.internal")

	// Trusted proxy user gets auth-required: false so `cargo build` pulls without a token.
	req := httptest.NewRequest(http.MethodGet, "https://cairn.internal/pkg/cargo/index/config.json", nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.Header.Set("Tailscale-User-Login", "alice@example.com")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxy config.json = %d; want 200", rec.Code)
	}
	var cfg map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["auth-required"] != false {
		t.Fatalf("proxy auth-required = %v; want false", cfg["auth-required"])
	}

	// Unauthenticated / untrusted caller still sees auth-required: true.
	unauthReq := httptest.NewRequest(http.MethodGet, "https://cairn.internal/pkg/cargo/index/config.json", nil)
	unauthReq.RemoteAddr = "203.0.113.10:4242"
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, unauthReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth config.json = %d; want 200", rec.Code)
	}
	cfg = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["auth-required"] != true {
		t.Fatalf("unauth auth-required = %v; want true", cfg["auth-required"])
	}
}

func TestCargoHostedIsolation(t *testing.T) {
	var upstreamHits atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		http.NotFound(w, r)
	}))
	defer upstreamSrv.Close()

	router, _ := newTestRouter(t, &cargo.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "cratesio",
				URL:             upstreamSrv.URL,
				Match:           []string{"**"},
				IndexTTL:        time.Minute,
				FallbackOnError: true,
				Client:          upstreamSrv.Client(),
				Cache:           ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "http://cairn.local")

	// Publish hosted crate "acme-lib" 1.0.0.
	body := buildPublishBody(t, map[string]any{
		"name":     "acme-lib",
		"vers":     "1.0.0",
		"deps":     []any{},
		"features": map[string]any{},
	}, []byte("crate-payload"))
	putRec := httptest.NewRecorder()
	router.ServeHTTP(putRec, httptest.NewRequest(http.MethodPut, "http://cairn.local/pkg/cargo/api/v1/crates/new", bytes.NewReader(body)))
	if putRec.Code != http.StatusOK {
		t.Fatalf("publish acme-lib = %d %s", putRec.Code, putRec.Body.String())
	}

	// Missing version download -> 404 with 0 upstream hits.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/api/v1/crates/acme-lib/9.9.9/download", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing version download = %d; want 404", rec.Code)
	}
	// Hyphen/underscore variant lookup -> 404 with 0 upstream hits.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/cargo/index/ac/me/acme_lib", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("hyphen/underscore variant = %d; want 404", rec.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("hosted crate leaked to upstream (%d hits)", upstreamHits.Load())
	}
}
