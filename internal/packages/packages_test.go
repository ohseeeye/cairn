package packages

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/pkg/ociref"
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
		{"v2.0.0+incompatible", "v2.0.0_x2b_incompatible"},
		{"1.0.0+build_1", "1.0.0_x2b_build_x5f_1"},
		{"1_2b_3", "1_x5f_2b_x5f_3"},
		{"1!2.0.0", "1_x21_2.0.0"},
		{"1.0.0~RC1", "1.0.0_x7e_RC1"},
		{".leading", "_x2e_leading"},
		{"-leading", "_x2d_leading"},
		{"v0.0.0-20261226170000-abcdef123456", "v0.0.0-20261226170000-abcdef123456"},
	}
	for _, tc := range cases {
		got := EncodeTag(tc.version)
		if got != tc.encoded {
			t.Errorf("EncodeTag(%q) = %q; want %q", tc.version, got, tc.encoded)
		}
		if !ociref.IsValidTag(got) {
			t.Errorf("EncodeTag(%q) = %q is not a valid OCI tag", tc.version, got)
		}
		if back := DecodeTag(got); back != tc.version {
			t.Errorf("DecodeTag(%q) = %q; want %q", got, back, tc.version)
		}
	}
	// Long version falls back cleanly in EncodeCacheTag.
	longVer := "1.0.0+" + fmt.Sprintf("%0140d", 1)
	cached := EncodeCacheTag("v", longVer)
	if !ociref.IsValidTag(cached) || len(cached) > 128 {
		t.Fatalf("EncodeCacheTag(long) = %q (len=%d)", cached, len(cached))
	}
}

func FuzzEncodeDecodeTag(f *testing.F) {
	for _, seed := range []string{"v1.2.3", "1_2b_3", "v1.0.0+build_1", "1!2.0.0", "1.0.0~RC1", "_x5f_", ".dot", "-dash"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		enc := EncodeTag(s)
		if dec := DecodeTag(enc); dec != s {
			t.Fatalf("DecodeTag(EncodeTag(%q)) = %q (enc=%q)", s, dec, enc)
		}
		if len(enc) > 0 && len(enc) <= 128 && !ociref.IsValidTag(enc) {
			t.Fatalf("EncodeTag(%q) = %q is not a valid OCI tag", s, enc)
		}
	})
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
	// Untrusted remote IP (default httptest 192.0.2.1:1234) must not poison ExternalBaseURL.
	if got := ExternalBaseURL(req, ""); got != "http://internal:5000" {
		t.Fatalf("untrusted forwarded URL = %q; want http://internal:5000", got)
	}
	// Loopback proxy peer is trusted.
	req.RemoteAddr = "127.0.0.1:4242"
	if got := ExternalBaseURL(req, ""); got != "https://pkg.example.com" {
		t.Fatalf("forwarded URL = %q", got)
	}
	// Invalid X-Forwarded-Host with path/credentials is rejected.
	req.Header.Set("X-Forwarded-Host", "evil.example/inject@host")
	if got := ExternalBaseURL(req, ""); got != "https://internal:5000" {
		t.Fatalf("malformed forwarded host = %q; want https://internal:5000", got)
	}
	tlsReq := httptest.NewRequest(http.MethodGet, "https://direct.example.com/pkg/go/x", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	if got := ExternalBaseURL(tlsReq, ""); got != "https://direct.example.com" {
		t.Fatalf("tls URL = %q", got)
	}
}

type testPkgIndex struct {
	Versions map[string]bool `json:"versions"`
}

func TestConcurrentInitialCASUpdatesPreserveAllVersions(t *testing.T) {
	runBackend := func(t *testing.T, name string, reg oci.Registry) {
		t.Helper()
		const workers = 16

		// 1. Concurrent UpdateJSONIndex on a brand-new repository (prevDigest == "").
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		start := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				ver := fmt.Sprintf("1.0.%d", idx)
				err := UpdateJSONIndex(t.Context(), reg, "acme/concurrent-idx", JSONIndexSpec[testPkgIndex]{
					ArtifactType:    "application/vnd.test.pkg.v1",
					ConfigMediaType: "application/vnd.test.pkg.index.v1+json",
					MaxRetries:      40,
					Init:            func() *testPkgIndex { return &testPkgIndex{Versions: make(map[string]bool)} },
				}, func(doc *testPkgIndex) error {
					doc.Versions[ver] = true
					return nil
				})
				if err != nil {
					errs <- fmt.Errorf("worker %d: %w", idx, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("%s UpdateJSONIndex: %v", name, err)
		}
		got, _, err := ReadJSONIndex[testPkgIndex](t.Context(), reg, "acme/concurrent-idx", DefaultIndexTag)
		if err != nil {
			t.Fatalf("%s ReadJSONIndex: %v", name, err)
		}
		if len(got.Versions) != workers {
			t.Fatalf("%s lost updates: got %d versions, want %d (%v)", name, len(got.Versions), workers, got.Versions)
		}

		// 2. Concurrent UpsertVersionLayer on a brand-new version tag (prevDigest == "").
		layerDescs := make([]oci.Descriptor, workers)
		for i := range workers {
			desc, err := PushBytesBlob(t.Context(), reg, "acme/concurrent-layers", "application/octet-stream", []byte(fmt.Sprintf("file-%d", i)))
			if err != nil {
				t.Fatalf("%s PushBytesBlob: %v", name, err)
			}
			desc.Annotations = map[string]string{"org.opencontainers.image.title": fmt.Sprintf("file-%d.bin", i)}
			layerDescs[i] = desc
		}
		errs2 := make(chan error, workers)
		start2 := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start2
				err := UpsertVersionLayer(t.Context(), reg, "acme/concurrent-layers", UpsertLayerSpec{
					Tag:             "v1.0.0",
					ArtifactType:    "application/vnd.test.pkg.v1",
					ConfigMediaType: "application/vnd.test.pkg.ver.v1+json",
					MaxRetries:      40,
				}, layerDescs[idx])
				if err != nil {
					errs2 <- fmt.Errorf("layer worker %d: %w", idx, err)
				}
			}(i)
		}
		close(start2)
		wg.Wait()
		close(errs2)
		for err := range errs2 {
			t.Fatalf("%s UpsertVersionLayer: %v", name, err)
		}
		m, _, err := ReadManifest(t.Context(), reg, "acme/concurrent-layers", "v1.0.0")
		if err != nil {
			t.Fatalf("%s ReadManifest: %v", name, err)
		}
		if len(m.Layers) != workers {
			t.Fatalf("%s lost layers: got %d layers, want %d", name, len(m.Layers), workers)
		}
	}

	sqlReg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlReg.Close() }()
	runBackend(t, "sqlite", sqlReg)
	runBackend(t, "ocimem", ocimem.New())
}

type faultRegistry struct {
	oci.Registry
	getTagErr       error
	pushManifestErr error
}

func (f *faultRegistry) GetTag(ctx context.Context, repo, tag string) (oci.BlobReader, error) {
	if f.getTagErr != nil {
		return nil, f.getTagErr
	}
	return f.Registry.GetTag(ctx, repo, tag)
}

func (f *faultRegistry) PushManifest(ctx context.Context, repo string, data []byte, mediaType string, params *oci.PushManifestParameters) (oci.TaggedDescriptor, error) {
	if f.pushManifestErr != nil {
		return oci.TaggedDescriptor{}, f.pushManifestErr
	}
	return f.Registry.PushManifest(ctx, repo, data, mediaType, params)
}

func TestUpsertAndRemoveVersionLayerEdgeCases(t *testing.T) {
	raw := ocimem.New()
	d1, err := PushBytesBlob(t.Context(), raw, "acme/pkg", "application/octet-stream", []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	d1.Annotations = map[string]string{"org.opencontainers.image.title": "one.bin"}
	d2, err := PushBytesBlob(t.Context(), raw, "acme/pkg", "application/octet-stream", []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	d2.Annotations = map[string]string{"org.opencontainers.image.title": "two.bin"}

	spec := UpsertLayerSpec{
		Tag:             "v1",
		ArtifactType:    "application/vnd.test.pkg.v1",
		ConfigMediaType: "application/vnd.test.pkg.ver.v1+json",
	}
	if err := UpsertVersionLayer(t.Context(), raw, "acme/pkg", spec, d1); err != nil {
		t.Fatal(err)
	}

	// Transient GetTag error must NOT wipe existing layers.
	transient := errors.New("temporary backend outage")
	faulty := &faultRegistry{Registry: raw, getTagErr: transient}
	if err := UpsertVersionLayer(t.Context(), faulty, "acme/pkg", spec, d2); !errors.Is(err, transient) {
		t.Fatalf("UpsertVersionLayer on transient error = %v; want %v", err, transient)
	}
	m, _, err := ReadManifest(t.Context(), raw, "acme/pkg", "v1")
	if err != nil || len(m.Layers) != 1 || m.Layers[0].Annotations["org.opencontainers.image.title"] != "one.bin" {
		t.Fatalf("existing layer corrupted after transient error: m=%+v err=%v", m, err)
	}

	// Add second layer, then verify RemoveVersionLayer updates config blob count.
	if err := UpsertVersionLayer(t.Context(), raw, "acme/pkg", spec, d2); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVersionLayer(t.Context(), raw, "acme/pkg", "v1", "one.bin"); err != nil {
		t.Fatalf("RemoveVersionLayer: %v", err)
	}
	m, _, err = ReadManifest(t.Context(), raw, "acme/pkg", "v1")
	if err != nil || len(m.Layers) != 1 {
		t.Fatalf("after remove: m=%+v err=%v", m, err)
	}
	br, err := raw.GetBlob(t.Context(), "acme/pkg", m.Config.Digest)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]int
	if err := json.NewDecoder(br).Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	_ = br.Close()
	if cfg["files"] != 1 {
		t.Fatalf("config files count after remove = %d; want 1", cfg["files"])
	}

	// Conflict exhaustion on RemoveVersionLayer must return a non-nil error.
	conflictReg := &faultRegistry{Registry: raw, pushManifestErr: oci.ErrPreconditionFailed}
	if err := RemoveVersionLayer(t.Context(), conflictReg, "acme/pkg", "v1", "two.bin"); !errors.Is(err, oci.ErrPreconditionFailed) {
		t.Fatalf("RemoveVersionLayer conflict exhaustion = %v; want ErrPreconditionFailed", err)
	}
}
