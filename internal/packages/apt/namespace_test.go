package apt_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/apt"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci/ocimem"
)

func TestAPT_PerNamespaceSigningKeys(t *testing.T) {
	raw := ocimem.New()
	nsReg := storage.NewNamespaceRegistry(storage.NewHostedRegistry(raw, nil), false)

	router, err := packages.NewRouter(packages.Deps{
		Registry: nsReg,
	}, apt.NewWithOptions(&apt.Options{
		NamespaceSigners: apt.NewNamespaceSignerStore(raw),
	}))
	if err != nil {
		t.Fatal(err)
	}

	fetchKey := func(ns string) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/pkg/apt/key.gpg", nil)
		req = req.WithContext(storage.WithNamespace(req.Context(), ns))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /pkg/apt/key.gpg (%s) = %d: %s", ns, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}

	acmeKey1 := fetchKey("acme")
	acmeKey2 := fetchKey("acme")
	betaKey := fetchKey("beta")

	if !bytes.Equal(acmeKey1, acmeKey2) {
		t.Fatal("acme APT key changed between requests")
	}
	if bytes.Equal(acmeKey1, betaKey) {
		t.Fatal("acme and beta received identical APT PGP keys; expected distinct per-namespace keys")
	}

	// Simulate pod restart: a fresh NamespaceSignerStore backed by the same raw registry loads the persisted key.
	restartedRouter, err := packages.NewRouter(packages.Deps{
		Registry: nsReg,
	}, apt.NewWithOptions(&apt.Options{
		NamespaceSigners: apt.NewNamespaceSignerStore(raw),
	}))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/pkg/apt/key.gpg", nil)
	req = req.WithContext(storage.WithNamespace(req.Context(), "acme"))
	rec := httptest.NewRecorder()
	restartedRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), acmeKey1) {
		t.Fatalf("restarted APT key mismatch: status=%d", rec.Code)
	}
}
