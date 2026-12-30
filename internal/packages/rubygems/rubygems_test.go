package rubygems_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/rubygems"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

func makeTestGem(t *testing.T, metadataYAML string, files map[string]string) []byte {
	t.Helper()
	// 1. Compress metadata.gz
	var metaGz bytes.Buffer
	gw := gzip.NewWriter(&metaGz)
	if _, err := gw.Write([]byte(metadataYAML)); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Build data.tar.gz
	var dataTgz bytes.Buffer
	dgw := gzip.NewWriter(&dataTgz)
	dtw := tar.NewWriter(dgw)
	for name, content := range files {
		if err := dtw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := dtw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := dtw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dgw.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. Wrap into outer uncompressed .gem tar
	var gemBuf bytes.Buffer
	tw := tar.NewWriter(&gemBuf)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"metadata.gz", metaGz.Bytes()},
		{"data.tar.gz", dataTgz.Bytes()},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name: entry.name,
			Mode: 0o644,
			Size: int64(len(entry.data)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return gemBuf.Bytes()
}

func sampleGemspecYAML(name, version, platform string) string {
	return `--- !ruby/object:Gem::Specification
name: ` + name + `
version: !ruby/object:Gem::Version
  version: ` + version + `
platform: ` + platform + `
authors:
- Jane Doe
summary: Sample Ruby library
description: A detailed sample Ruby library for testing.
homepage: https://example.com/` + name + `
licenses:
- MIT
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '3.1'
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
dependencies:
- !ruby/object:Gem::Dependency
  name: rack
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - ">="
      - !ruby/object:Gem::Version
        version: '3.0'
    - - "<"
      - !ruby/object:Gem::Version
        version: '4.0'
  type: :runtime
- !ruby/object:Gem::Dependency
  name: rspec
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - "~>"
      - !ruby/object:Gem::Version
        version: '3.12'
  type: :development
`
}

func newTestRouter(t *testing.T, opts *rubygems.Options, authz *auth.BasicAuthenticator) (*packages.Router, oci.Registry, *storage.CachedLabelStore) {
	t.Helper()
	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)
	r, err := packages.NewRouter(packages.Deps{
		Registry:    hosted,
		Labels:      labels,
		Auth:        authz,
		ExternalURL: "https://cairn.example.com",
	}, rubygems.NewWithOptions(opts))
	if err != nil {
		t.Fatal(err)
	}
	return r, raw, labels
}

func TestParseGemFilename(t *testing.T) {
	cases := []struct {
		file, name, ver, plat string
		ok                    bool
	}{
		{"rack-3.1.8.gem", "rack", "3.1.8", "ruby", true},
		{"my-gem-2-1.0.0.gem", "my-gem-2", "1.0.0", "ruby", true},
		{"foo-1.0.0.pre.1.gem", "foo", "1.0.0.pre.1", "ruby", true},
		{"nokogiri-1.16.0-x86_64-linux.gem", "nokogiri", "1.16.0", "x86_64-linux", true},
		{"sqlite3-2.0.0-arm64-darwin-23.gem", "sqlite3", "2.0.0", "arm64-darwin-23", true},
		{"google-protobuf-4.29.0-x86_64-linux-gnu.gem", "google-protobuf", "4.29.0", "x86_64-linux-gnu", true},
		{"json-2.7.0-java.gem", "json", "2.7.0", "java", true},
		{"invalid.txt", "", "", "", false},
		{"noversion.gem", "", "", "", false},
	}
	for _, tc := range cases {
		n, v, p, ok := rubygems.ParseGemFilename(tc.file)
		if ok != tc.ok || n != tc.name || v != tc.ver || p != tc.plat {
			t.Errorf("ParseGemFilename(%q) = (%q,%q,%q,%v); want (%q,%q,%q,%v)", tc.file, n, v, p, ok, tc.name, tc.ver, tc.plat, tc.ok)
		}
	}
}

func TestRubyGemsHostedLifecycle(t *testing.T) {
	router, _, _ := newTestRouter(t, nil, nil)

	// Root probe
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pkg/rubygems/ = %d; want 200", rec.Code)
	}

	gemBytes := makeTestGem(t, sampleGemspecYAML("acme-hello", "1.2.3", "ruby"), map[string]string{
		"lib/acme_hello.rb": "module AcmeHello; end\n",
		"README.md":         "# AcmeHello\n",
	})
	wantSHA := sha256.Sum256(gemBytes)
	wantSHAHex := hex.EncodeToString(wantSHA[:])

	// POST /api/v1/gems (gem push)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(gemBytes)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acme-hello (1.2.3)") {
		t.Fatalf("POST gem = %d %q", rec.Code, rec.Body.String())
	}

	// Duplicate push -> 409 Conflict
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(gemBytes)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST gem = %d; want 409", rec.Code)
	}

	// GET /names
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/names", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acme-hello\n") {
		t.Fatalf("GET /names = %d %q", rec.Code, rec.Body.String())
	}

	// GET /info/acme-hello (Compact Index)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/info/acme-hello", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /info/acme-hello = %d", rec.Code)
	}
	infoBody := rec.Body.String()
	infoETag := rec.Header().Get("ETag")
	for _, want := range []string{
		"---\n",
		"1.2.3 rack:>= 3.0&< 4.0|",
		"checksum:" + wantSHAHex,
		"ruby:>= 3.1",
	} {
		if !strings.Contains(infoBody, want) {
			t.Errorf("info body missing %q:\n%s", want, infoBody)
		}
	}
	if strings.Contains(infoBody, "rspec") {
		t.Errorf("development dependency rspec leaked into compact index:\n%s", infoBody)
	}

	// Conditional ETag -> 304 Not Modified
	req := httptest.NewRequest(http.MethodGet, "/pkg/rubygems/info/acme-hello", nil)
	req.Header.Set("If-None-Match", infoETag)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("conditional GET /info = %d; want 304", rec.Code)
	}

	// Range request -> 206 Partial Content
	req = httptest.NewRequest(http.MethodGet, "/pkg/rubygems/info/acme-hello", nil)
	req.Header.Set("Range", "bytes=4-")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || rec.Body.String() != infoBody[4:] {
		t.Fatalf("Range GET /info = %d %q", rec.Code, rec.Body.String())
	}

	// GET /versions -> MD5 matches infoBody
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/versions", nil))
	infoMD5 := md5.Sum([]byte(infoBody))
	wantVerLine := "acme-hello 1.2.3 " + hex.EncodeToString(infoMD5[:])
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), wantVerLine) {
		t.Fatalf("GET /versions = %d missing %q:\n%s", rec.Code, wantVerLine, rec.Body.String())
	}

	// GET /gems/acme-hello-1.2.3.gem & HEAD
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/gems/acme-hello-1.2.3.gem", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), gemBytes) {
		t.Fatalf("GET gem = %d len=%d", rec.Code, rec.Body.Len())
	}

	// GET /api/v1/gems/acme-hello.json
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/api/v1/gems/acme-hello.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET gem json = %d", rec.Code)
	}
	var gemJSON map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &gemJSON); err != nil || gemJSON["version"] != "1.2.3" {
		t.Fatalf("unexpected gem json: %v %s", err, rec.Body.String())
	}

	// GET /specs.4.8.gz -> valid gzipped Marshal 4.8 containing acme-hello + Gem::Version
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/specs.4.8.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET specs.4.8.gz = %d", rec.Code)
	}
	gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gunzip specs.4.8.gz: %v", err)
	}
	marshalRaw, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || len(marshalRaw) < 2 || marshalRaw[0] != 0x04 || marshalRaw[1] != 0x08 || !bytes.Contains(marshalRaw, []byte("acme-hello")) || !bytes.Contains(marshalRaw, []byte("Gem::Version")) {
		t.Fatalf("unexpected Marshal 4.8 payload: %x", marshalRaw)
	}

	// DELETE /api/v1/gems/yank
	form := url.Values{"gem_name": {"acme-hello"}, "version": {"1.2.3"}}
	req = httptest.NewRequest(http.MethodDelete, "/pkg/rubygems/api/v1/gems/yank", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE yank = %d %q", rec.Code, rec.Body.String())
	}

	// Yanked gem should no longer be downloadable or listed in /info.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/gems/acme-hello-1.2.3.gem", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET yanked gem = %d; want 404", rec.Code)
	}
}

func TestRubyGemsScopedAuth(t *testing.T) {
	readerToken, readerHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	writerToken, writerHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Tokens: []auth.Token{
			{
				Name:      "reader",
				TokenHash: readerHash,
				Permissions: []auth.Permission{
					{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
			{
				Name:      "acme-ci",
				TokenHash: writerHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme-*/rubygems"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush, auth.ActionDelete}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	router, _, _ := newTestRouter(t, nil, authenticator)

	acmeGem := makeTestGem(t, sampleGemspecYAML("acme-sdk", "0.1.0", "ruby"), map[string]string{"lib/sdk.rb": "# ok\n"})
	otherGem := makeTestGem(t, sampleGemspecYAML("other-sdk", "0.1.0", "ruby"), map[string]string{"lib/sdk.rb": "# ok\n"})

	// Unauthenticated push -> 401
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(acmeGem)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth push = %d; want 401", rec.Code)
	}

	// Pull-only token push (raw Authorization header like `gem push`) -> 403
	req := httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(acmeGem))
	req.Header.Set("Authorization", readerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader push = %d; want 403", rec.Code)
	}

	// Writer token push to acme-sdk (raw Authorization header) -> 200
	req = httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(acmeGem))
	req.Header.Set("Authorization", writerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("writer push acme-sdk = %d; want 200 (%s)", rec.Code, rec.Body.String())
	}

	// Writer token push to other-sdk -> 403
	req = httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(otherGem))
	req.Header.Set("Authorization", writerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("writer push other-sdk = %d; want 403", rec.Code)
	}

	// Reader token download -> 200
	req = httptest.NewRequest(http.MethodGet, "/pkg/rubygems/gems/acme-sdk-0.1.0.gem", nil)
	req.Header.Set("Authorization", "Bearer "+readerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET gem = %d; want 200", rec.Code)
	}
}

func TestRubyGemsUpstreamPullThroughAndExclude(t *testing.T) {
	rackGem := makeTestGem(t, sampleGemspecYAML("rack", "3.1.8", "ruby"), map[string]string{
		"lib/rack.rb": "module Rack; end\n",
	})
	rackInfo := "---\n3.1.8 |checksum:abc123\n"
	upstreamVersions := "created_at: 2026-12-29T00:00:00Z\n---\nrack 3.1.8 deadbeef\n"

	var infoHits, gemHits, verHits, otherHits atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			verHits.Add(1)
			_, _ = io.WriteString(w, upstreamVersions)
		case "/info/rack":
			infoHits.Add(1)
			_, _ = io.WriteString(w, rackInfo)
		case "/gems/rack-3.1.8.gem":
			gemHits.Add(1)
			_, _ = w.Write(rackGem)
		default:
			otherHits.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)
	newCache := func(namespace string) (oci.Registry, error) {
		name, id := storage.ParseUpstreamCacheNamespace(namespace)
		return storage.NewCacheRegistry(raw, labels, name, id), nil
	}
	upstreams, err := packages.OpenUpstreams(rubygems.ModuleName, []config.PackageUpstream{
		{
			Name:            "rubygems",
			URL:             upstreamSrv.URL,
			Match:           []string{"**"},
			Exclude:         []string{"acme-*"},
			IndexTTL:        "5m",
			FallbackOnError: true,
		},
	}, newCache)
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{
		Registry:    hosted,
		Labels:      labels,
		ExternalURL: "https://cairn.example.com",
	}, rubygems.NewWithOptions(&rubygems.Options{Upstreams: upstreams}))
	if err != nil {
		t.Fatal(err)
	}

	// Publish one local private gem so we can verify /versions merges local + upstream.
	localGem := makeTestGem(t, sampleGemspecYAML("acme-priv", "1.0.0", "ruby"), map[string]string{"lib/priv.rb": ""})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(localGem)))
	if rec.Code != http.StatusOK {
		t.Fatalf("push local gem = %d", rec.Code)
	}

	// Excluded private gem must never leak to upstream.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/info/acme-missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("excluded GET = %d; want 404", rec.Code)
	}
	if otherHits.Load() != 0 {
		t.Fatalf("excluded gem leaked to upstream (%d hits)", otherHits.Load())
	}

	// /versions merges upstream + local hosted gem.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/versions", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "rack 3.1.8") || !strings.Contains(rec.Body.String(), "acme-priv 1.0.0") {
		t.Fatalf("GET /versions = %d:\n%s", rec.Code, rec.Body.String())
	}

	// /info/rack hits upstream once (cached by IndexTTL).
	for range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/info/rack", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != rackInfo {
			t.Fatalf("GET /info/rack = %d %q", rec.Code, rec.Body.String())
		}
	}
	if infoHits.Load() != 1 {
		t.Fatalf("infoHits = %d; want 1", infoHits.Load())
	}

	// /gems/rack-3.1.8.gem caches in u.Cache on 1st request and serves from cache on 2nd.
	for range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/gems/rack-3.1.8.gem", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), rackGem) {
			t.Fatalf("GET rack gem = %d len=%d", rec.Code, rec.Body.Len())
		}
	}
	if gemHits.Load() != 1 {
		t.Fatalf("gemHits = %d; want 1", gemHits.Load())
	}
	if !labels.IsCached("rack/rubygems") {
		t.Fatalf("expected rack/rubygems to be labeled origin=cached")
	}
	if got := labels.LookupLabels("rack/rubygems")[storage.LabelUpstream]; got != "rubygems" {
		t.Fatalf("upstream label = %q; want rubygems", got)
	}
}

func TestRubyGemsSupplyChainHardening(t *testing.T) {
	var upstreamHits atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/versions":
			_, _ = w.Write([]byte("created_at: 2026-01-01T00:00:00Z\n---\nrack 3.1.8 abc\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)
	newCache := func(namespace string) (oci.Registry, error) {
		name, id := storage.ParseUpstreamCacheNamespace(namespace)
		return storage.NewCacheRegistry(raw, labels, name, id), nil
	}
	upstreams, err := packages.OpenUpstreams(rubygems.ModuleName, []config.PackageUpstream{
		{Name: "rubygems", URL: upstreamSrv.URL, Match: []string{"**"}},
	}, newCache)
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{
		Registry: hosted,
		Labels:   labels,
	}, rubygems.NewWithOptions(&rubygems.Options{Upstreams: upstreams}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Newline in dependency name is rejected with 400.
	badGem := makeTestGem(t, `--- !ruby/object:Gem::Specification
name: bad-dep
version: !ruby/object:Gem::Version
  version: 1.0.0
platform: ruby
dependencies:
- !ruby/object:Gem::Dependency
  name: "evil\n9.9.9 |checksum:deadbeef"
  type: :runtime
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - ">="
      - !ruby/object:Gem::Version
        version: "0"
`, nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(badGem)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("newline in dep name = %d; want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. Push hosted gem, yank it, and verify re-pushing the same yanked version returns 409 Conflict.
	goodGem := makeTestGem(t, `--- !ruby/object:Gem::Specification
name: acme-gem
version: !ruby/object:Gem::Version
  version: 1.0.0
platform: ruby
`, nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(goodGem)))
	if rec.Code != http.StatusOK {
		t.Fatalf("push acme-gem = %d %s", rec.Code, rec.Body.String())
	}

	// Requesting missing version of hosted gem returns 404 with 0 upstream hits.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/rubygems/gems/acme-gem-9.9.9.gem", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing hosted gem version = %d; want 404", rec.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("hosted gem miss leaked to upstream (%d hits)", upstreamHits.Load())
	}

	// Hybrid upstream+hosted /versions omits Accept-Ranges and ignores Range header.
	req := httptest.NewRequest(http.MethodGet, "/pkg/rubygems/versions", nil)
	req.Header.Set("Range", "bytes=0-10")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("hybrid /versions with Range = %d; want 200", rec.Code)
	}
	if ar := rec.Header().Get("Accept-Ranges"); ar != "" {
		t.Fatalf("hybrid /versions Accept-Ranges = %q; want empty", ar)
	}

	// Yank 1.0.0, then re-pushing 1.0.0 must be rejected with 409 Conflict.
	yankReq := httptest.NewRequest(http.MethodDelete, "/pkg/rubygems/api/v1/gems/yank?gem_name=acme-gem&version=1.0.0", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, yankReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("yank acme-gem = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pkg/rubygems/api/v1/gems", bytes.NewReader(goodGem)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("repush yanked gem = %d; want 409", rec.Code)
	}
}
