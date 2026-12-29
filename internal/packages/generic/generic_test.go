package generic_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/generic"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci/ocimem"
)

func newTestRouter(t *testing.T, authz *auth.BasicAuthenticator) *packages.Router {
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
	}, generic.New())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRepoForPackageAndReverse(t *testing.T) {
	for _, tc := range []struct {
		name, repo string
	}{
		{"cairn", "cairn/generic"},
		{"ohseeeye/cairn", "ohseeeye/cairn/generic"},
		{"Org/Sub/Tool", "org/sub/tool/generic"},
	} {
		got, err := generic.RepoForPackage(tc.name)
		if err != nil || got != tc.repo {
			t.Fatalf("RepoForPackage(%q) = (%q, %v); want %q", tc.name, got, err, tc.repo)
		}
		back, ok := generic.PackageFromRepo(got)
		if !ok || back != strings.ToLower(tc.name) {
			t.Fatalf("PackageFromRepo(%q) = (%q, %v)", got, back, ok)
		}
	}
	for _, bad := range []string{"", "../escape", "foo//bar", "bad name"} {
		if _, err := generic.RepoForPackage(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestGenericLifecycleFlatAndNamespaced(t *testing.T) {
	router := newTestRouter(t, nil)

	// Root probe
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pkg/generic/ = %d; want 200", rec.Code)
	}

	// Reject literal "latest" as upload version
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/generic/ohseeeye/cairn/latest/bin", strings.NewReader("x")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT latest = %d; want 400", rec.Code)
	}

	amd64Bin := []byte("ELF-amd64-binary-payload")
	arm64Bin := []byte("ELF-arm64-binary-payload")
	amd64SHA256 := sha256.Sum256(amd64Bin)
	amd64SHA512 := sha512.Sum512(amd64Bin)
	arm64SHA256 := sha256.Sum256(arm64Bin)

	// Upload two assets to namespaced package ohseeeye/cairn v1.0.0
	req := httptest.NewRequest(http.MethodPut, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-amd64", bytes.NewReader(amd64Bin))
	req.Header.Set("X-Cairn-Description", "Cairn release binaries")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT amd64 = %d %s", rec.Code, rec.Body.String())
	}
	var putResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &putResp); err != nil || putResp["sha256"] != hex.EncodeToString(amd64SHA256[:]) {
		t.Fatalf("unexpected PUT response: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-arm64", bytes.NewReader(arm64Bin)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT arm64 = %d", rec.Code)
	}

	// Upload Markdown release notes
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/generic/ohseeeye/cairn/v1.0.0/_notes", strings.NewReader("## v1.0.0\n\n- Initial release\n")))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT _notes = %d", rec.Code)
	}

	// GET explicit version & GET latest alias & HEAD
	for _, u := range []string{
		"/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-amd64",
		"/pkg/generic/ohseeeye/cairn/latest/cairn-linux-amd64",
	} {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u, nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), amd64Bin) {
			t.Fatalf("GET %s = %d len=%d", u, rec.Code, rec.Body.Len())
		}
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-amd64", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD = %d len=%d", rec.Code, rec.Body.Len())
	}

	// Dynamic .sha256, .sha512, and SHA256SUMS
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/latest/cairn-linux-amd64.sha256", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != hex.EncodeToString(amd64SHA256[:]) {
		t.Fatalf("GET .sha256 = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-amd64.sha512", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != hex.EncodeToString(amd64SHA512[:]) {
		t.Fatalf("GET .sha512 = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/latest/SHA256SUMS", nil))
	wantSums := hex.EncodeToString(amd64SHA256[:]) + "  cairn-linux-amd64\n" + hex.EncodeToString(arm64SHA256[:]) + "  cairn-linux-arm64\n"
	if rec.Code != http.StatusOK || rec.Body.String() != wantSums {
		t.Fatalf("GET SHA256SUMS = %d:\ngot:\n%s\nwant:\n%s", rec.Code, rec.Body.String(), wantSums)
	}

	// GET versions.json
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/versions.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"latest":"v1.0.0"`) || !strings.Contains(rec.Body.String(), "Initial release") {
		t.Fatalf("GET versions.json = %d %s", rec.Code, rec.Body.String())
	}

	// DELETE single file (arm64); amd64 remains
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-arm64", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE single file = %d; want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-arm64", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted arm64 = %d; want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-amd64", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET remaining amd64 = %d; want 200", rec.Code)
	}

	// DELETE whole version
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/pkg/generic/ohseeeye/cairn/v1.0.0", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE whole version = %d; want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/generic/ohseeeye/cairn/latest/cairn-linux-amd64", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET after deleting version = %d; want 404", rec.Code)
	}
}

func TestGenericScopedAuth(t *testing.T) {
	readerTok, readerHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	writerTok, writerHash, err := auth.GenerateToken()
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
					{Match: []string{"acme/**"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush, auth.ActionDelete}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := newTestRouter(t, authenticator)

	// Unauth PUT -> 401
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/generic/acme/cli/1.0.0/cli", strings.NewReader("bin")))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth PUT = %d; want 401", rec.Code)
	}

	// Reader PUT -> 403
	req := httptest.NewRequest(http.MethodPut, "/pkg/generic/acme/cli/1.0.0/cli", strings.NewReader("bin"))
	req.Header.Set("Authorization", "Bearer "+readerTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader PUT = %d; want 403", rec.Code)
	}

	// Writer PUT acme/cli -> 201
	req = httptest.NewRequest(http.MethodPut, "/pkg/generic/acme/cli/1.0.0/cli", strings.NewReader("bin"))
	req.Header.Set("Authorization", "Bearer "+writerTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("writer PUT acme/cli = %d; want 201", rec.Code)
	}

	// Writer PUT other/cli -> 403
	req = httptest.NewRequest(http.MethodPut, "/pkg/generic/other/cli/1.0.0/cli", strings.NewReader("bin"))
	req.Header.Set("Authorization", "Bearer "+writerTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("writer PUT other/cli = %d; want 403", rec.Code)
	}

	// Reader GET -> 200
	req = httptest.NewRequest(http.MethodGet, "/pkg/generic/acme/cli/latest/cli", nil)
	req.Header.Set("Authorization", "Bearer "+readerTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET = %d; want 200", rec.Code)
	}
}
