package composer_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/composer"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci/ocimem"
)

func makeComposerZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTestRouter(t *testing.T, opts *composer.Options, basicAuth *auth.BasicAuthenticator) (*packages.Router, *sqlite.Registry, *storage.CachedLabelStore) {
	t.Helper()
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	labels, err := storage.NewCachedLabelStore(reg, 0)
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Labels:      labels,
		Auth:        basicAuth,
		ExternalURL: "https://cairn.example.com",
	}, composer.NewWithOptions(opts))
	if err != nil {
		t.Fatal(err)
	}
	return router, reg, labels
}

func TestComposerHostedLifecycleAndAuth(t *testing.T) {
	tokPush, tokPushHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	tokPull, tokPullHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	basicAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Tokens: []auth.Token{
			{
				Name:      "publisher",
				TokenHash: tokPushHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme/**"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush, auth.ActionDelete}},
				},
			},
			{
				Name:      "reader",
				TokenHash: tokPullHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme/**"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	router, _, _ := newTestRouter(t, nil, basicAuth)

	pkgZip := makeComposerZip(t, map[string]string{
		"acme-logger-1.2.0/composer.json": `{"name":"acme/logger","description":"Structured PHP logger","type":"library","require":{"php":">=8.2"}}`,
		"acme-logger-1.2.0/src/Log.php":   "<?php\nnamespace Acme;\nclass Log {}\n",
		"acme-logger-1.2.0/README.md":     "# Acme Logger\n\nFast PHP logger.\n",
	})

	// Reader cannot publish.
	req := httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/composer/upload?version=1.2.0", bytes.NewReader(pkgZip))
	req.Header.Set("Authorization", "Bearer "+tokPull)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader publish = %d; want 403", rec.Code)
	}

	// Publisher uploads via /pkg/composer/upload?version=1.2.0.
	req = httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/composer/upload?version=1.2.0", bytes.NewReader(pkgZip))
	req.Header.Set("Authorization", "Bearer "+tokPush)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("publisher upload = %d body=%s; want 201", rec.Code, rec.Body.String())
	}

	// Service index advertises metadata-url and available-packages.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/packages.json", nil)
	req.Header.Set("Authorization", "Bearer "+tokPull)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"/pkg/composer/p2/%package%.json"`) || !strings.Contains(rec.Body.String(), `"acme/logger"`) {
		t.Fatalf("packages.json = %d body=%s", rec.Code, rec.Body.String())
	}

	// Composer v2 metadata endpoint returns rewritten dist.url and shasum.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/p2/acme/logger.json", nil)
	req.Header.Set("Authorization", "Bearer "+tokPull)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("p2 metadata = %d body=%s", rec.Code, rec.Body.String())
	}
	var p2 struct {
		Packages map[string][]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Dist    struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Shasum string `json:"shasum"`
			} `json:"dist"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p2); err != nil {
		t.Fatal(err)
	}
	vers := p2.Packages["acme/logger"]
	if len(vers) != 1 || vers[0].Version != "1.2.0" || vers[0].Dist.URL != "https://cairn.example.com/pkg/composer/dist/acme/logger/1.2.0.zip" {
		t.Fatalf("unexpected p2 payload: %+v", p2)
	}

	// ~dev.json returns valid empty packages map when no dev versions exist.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/p2/acme/logger~dev.json", nil)
	req.Header.Set("Authorization", "Bearer "+tokPull)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"packages":{}}` {
		t.Fatalf("~dev.json = %d body=%s", rec.Code, rec.Body.String())
	}

	// Download dist zip and verify exact bytes.
	req = httptest.NewRequest(http.MethodGet, vers[0].Dist.URL, nil)
	req.Header.Set("Authorization", "Bearer "+tokPull)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), pkgZip) {
		t.Fatalf("dist download = %d len=%d; want 200 len=%d", rec.Code, rec.Body.Len(), len(pkgZip))
	}

	// Delete version removes it from metadata and dist.
	req = httptest.NewRequest(http.MethodDelete, "https://cairn.example.com/pkg/composer/acme/logger/1.2.0", nil)
	req.Header.Set("Authorization", "Bearer "+tokPush)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete version = %d; want 204", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, vers[0].Dist.URL, nil)
	req.Header.Set("Authorization", "Bearer "+tokPull)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted dist download = %d; want 404", rec.Code)
	}
}

func TestComposerUpstreamPullThroughCache(t *testing.T) {
	goodZip := makeComposerZip(t, map[string]string{
		"monolog-3.8.0/composer.json": `{"name":"monolog/monolog","version":"3.8.0"}`,
	})
	goodSHA1 := sha1.Sum(goodZip)
	goodSHA1Hex := hex.EncodeToString(goodSHA1[:])

	var dlHits atomic.Int32
	var privateHits atomic.Int32
	var upstreamSrv *httptest.Server
	upstreamSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p2/monolog/monolog.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packages": map[string]any{
					"monolog/monolog": []map[string]any{
						{
							"name":    "monolog/monolog",
							"version": "3.8.0",
							"dist": map[string]any{
								"type":   "zip",
								"url":    upstreamSrv.URL + "/files/monolog-3.8.0.zip",
								"shasum": goodSHA1Hex,
							},
						},
						{
							"name":    "monolog/monolog",
							"version": "3.9.0",
							"dist": map[string]any{
								"type":   "zip",
								"url":    upstreamSrv.URL + "/files/tampered.zip",
								"shasum": strings.Repeat("a", 40),
							},
						},
					},
				},
			})
		case "/files/monolog-3.8.0.zip":
			dlHits.Add(1)
			_, _ = w.Write(goodZip)
		case "/files/tampered.zip":
			_, _ = w.Write([]byte("corrupted-bytes"))
		case "/p2/acme/private.json":
			privateHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	router, _, _ := newTestRouter(t, &composer.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "packagist",
				URL:             upstreamSrv.URL,
				Match:           []string{"**"},
				Exclude:         []string{"acme/**"},
				IndexTTL:        time.Minute,
				FallbackOnError: true,
				Client:          upstreamSrv.Client(),
				Cache:           ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil)

	// Excluded private prefix never hits upstream.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/p2/acme/private.json", nil))
	if rec.Code != http.StatusNotFound || privateHits.Load() != 0 {
		t.Fatalf("excluded pkg = %d hits=%d; want 404, 0", rec.Code, privateHits.Load())
	}

	// Upstream metadata rewrites dist.url through Cairn.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/p2/monolog/monolog.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://cairn.example.com/pkg/composer/dist/monolog/monolog/3.8.0.zip") {
		t.Fatalf("upstream p2 = %d body=%s", rec.Code, rec.Body.String())
	}

	// Downloading 3.8.0 twice hits upstream zip server only once.
	for i := range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/dist/monolog/monolog/3.8.0.zip", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), goodZip) {
			t.Fatalf("download #%d = %d; want 200", i+1, rec.Code)
		}
	}
	if dlHits.Load() != 1 {
		t.Fatalf("dlHits = %d; want 1", dlHits.Load())
	}

	// Tampered upstream archive fails shasum check with 502.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/composer/dist/monolog/monolog/3.9.0.zip", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered download = %d; want 502", rec.Code)
	}
}
