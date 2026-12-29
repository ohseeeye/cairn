package packages

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ohseeeye/oci/ocimem"
)

type stubModule struct {
	name string
}

func (m stubModule) Name() string         { return m.name }
func (m stubModule) ArtifactType() string { return "application/vnd.test." + m.name }
func (m stubModule) Handler(deps Deps) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify RawPath / EscapedPath is preserved intact (critical for @scope%2Fpkg).
		_, _ = w.Write([]byte(deps.MountPrefix + "|" + r.URL.EscapedPath()))
	})
}

func TestRouterDispatchAndPreservesEncodedSlashes(t *testing.T) {
	router, err := NewRouter(Deps{Registry: ocimem.New()}, stubModule{name: "go"}, stubModule{name: "npm"})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/pkg/npm/@acme%2Fsdk", nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200", rec.Code)
	}
	if got, want := rec.Body.String(), "/pkg/npm|/pkg/npm/@acme%2Fsdk"; got != want {
		t.Fatalf("body = %q; want %q", got, want)
	}

	// Unknown module returns 404.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/unknown/foo", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown module status = %d; want 404", rec.Code)
	}
}

func TestNewRouterValidation(t *testing.T) {
	if _, err := NewRouter(Deps{}); err == nil {
		t.Fatal("expected error for nil registry")
	}
	if _, err := NewRouter(Deps{Registry: ocimem.New()}, stubModule{name: "go"}, stubModule{name: "go"}); err == nil {
		t.Fatal("expected error for duplicate module")
	}
	if _, err := NewRouter(Deps{Registry: ocimem.New()}, stubModule{name: "bad/name"}); err == nil {
		t.Fatal("expected error for module name with slash")
	}
}

func TestEncodeDecodeTagRoundTrip(t *testing.T) {
	cases := []struct {
		version string
		encoded string
	}{
		{"v1.2.3", "v1.2.3"},
		{"v1.2.3-alpha.1", "v1.2.3-alpha.1"},
		{"v2.0.0+incompatible", "v2.0.0_2b_incompatible"},
		{"1.0.0+build_1", "1.0.0_2b_build_5f_1"},
		{"v0.0.0-20261226170000-abcdef123456", "v0.0.0-20261226170000-abcdef123456"},
	}
	for _, tc := range cases {
		got := EncodeTag(tc.version)
		if got != tc.encoded {
			t.Errorf("EncodeTag(%q) = %q; want %q", tc.version, got, tc.encoded)
		}
		if back := DecodeTag(got); back != tc.version {
			t.Errorf("DecodeTag(%q) = %q; want %q", got, back, tc.version)
		}
	}
}

func TestExternalBaseURL(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://internal:5000/pkg/go/x", nil)
	if got := ExternalBaseURL(req, "https://cairn.example.com/"); got != "https://cairn.example.com" {
		t.Fatalf("configured URL = %q", got)
	}
	if got := ExternalBaseURL(req, ""); got != "http://internal:5000" {
		t.Fatalf("default URL = %q", got)
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "pkg.example.com")
	if got := ExternalBaseURL(req, ""); got != "https://pkg.example.com" {
		t.Fatalf("forwarded URL = %q", got)
	}
	tlsReq := httptest.NewRequest(http.MethodGet, "https://direct.example.com/pkg/go/x", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	if got := ExternalBaseURL(tlsReq, ""); got != "https://direct.example.com" {
		t.Fatalf("tls URL = %q", got)
	}
}
