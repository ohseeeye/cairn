package ui_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
)

func TestNativeOCIInspectorLayersAndManage(t *testing.T) {
	reg := seedTestRegistry(t)
	ctx := t.Context()

	// Push an OCI image with a real tar.gz layer so we can test layer browsing.
	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	fileContent := []byte("hello from container layer\n")
	_ = tw.WriteHeader(&tar.Header{Name: "etc/greeting.txt", Mode: 0644, Size: int64(len(fileContent))})
	_, _ = tw.Write(fileContent)
	_ = tw.Close()
	_ = gz.Close()

	layerBytes := layerBuf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(layerSum[:])),
		Size:      int64(len(layerBytes)),
	}
	if _, err := reg.PushBlob(ctx, "demo/layered", layerDesc, bytes.NewReader(layerBytes)); err != nil {
		t.Fatal(err)
	}
	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/sh"],"WorkingDir":"/app"}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := reg.PushBlob(ctx, "demo/layered", cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		t.Fatal(err)
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{layerDesc},
	}
	mRaw, _ := json.Marshal(m)
	if _, err := reg.PushManifest(ctx, "demo/layered", mRaw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{"v1"}}); err != nil {
		t.Fatal(err)
	}

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		AllowManage: true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Native OCI Explorer uses Cairn layout and lists repositories.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "demo/layered") || !strings.Contains(rec.Body.String(), "OCI Explorer") {
		t.Fatalf("GET /_oci = %d; missing demo/layered", rec.Code)
	}

	// Native manifest page shows image config summary and Browse Files button for tar layer.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered:v1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_oci/demo/layered:v1 = %d; want 200", rec.Code)
	}
	mBody := rec.Body.String()
	for _, want := range []string{"linux/amd64", "/bin/sh", "/app", "Browse Files", string(layerDesc.Digest)} {
		if !strings.Contains(mBody, want) {
			t.Errorf("manifest view missing %q", want)
		}
	}

	// Browse tar layer directory and file inside Cairn layout.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered/-/layer/"+string(layerDesc.Digest)+"/etc", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "greeting.txt") {
		t.Fatalf("GET layer dir /etc = %d; missing greeting.txt", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered/-/layer/"+string(layerDesc.Digest)+"/etc/greeting.txt", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello from container layer") {
		t.Fatalf("GET layer file = %d; missing content", rec.Code)
	}

	// Retag v1 -> latest via clean Manage POST.
	retagForm := url.Values{"source": {"v1"}, "target": {"latest"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/demo/layered/retag", strings.NewReader(retagForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_oci/demo/layered:latest") {
		t.Fatalf("retag = %d loc=%q; want 303 /_oci/demo/layered:latest", rec.Code, rec.Header().Get("Location"))
	}

	// Delete tag latest via clean Manage POST.
	delForm := url.Values{"tag": {"latest"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/demo/layered/delete-tag", strings.NewReader(delForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_oci/demo/layered/tags/list") {
		t.Fatalf("delete-tag = %d loc=%q; want 303 /_oci/demo/layered/tags/list", rec.Code, rec.Header().Get("Location"))
	}
	// Verify latest is gone while v1 remains.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/layered:latest", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted tag still returned %d; want 404", rec.Code)
	}
}

func TestOCIContainerSuffixClassificationAndNamespacedRoutes(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	// Push ordinary OCI container images whose repository names happen to end in /go and /git
	// or start with git/. On SQLite (indexed catalog), they must be classified as OCI, not Go/Git.
	pushOCIImage(t, reg, "myorg/go", "latest", "Container image named myorg/go")
	pushOCIImage(t, reg, "myorg/git", "v1", "Container image named myorg/git")
	pushOCIImage(t, reg, "git/runner", "v1", "Container image under git/ namespace")

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	// Catalog under ?type=oci must list all three container images with /_oci/... detail links.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?type=oci", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?type=oci = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"/_oci/myorg/go/tags/list",
		"/_oci/myorg/git/tags/list",
		"/_oci/git/runner/tags/list",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /?type=oci missing %q", want)
		}
	}

	// ?type=go and ?type=git must NOT misclassify myorg/go or myorg/git.
	for _, q := range []string{"/?type=go", "/?type=git"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+q, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d; want 200", q, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "myorg/go") || strings.Contains(rec.Body.String(), "myorg/git") {
			t.Errorf("GET %s misclassified OCI container image as non-OCI", q)
		}
	}

	// Namespaced /_oci/<repo>/tags/list renders 200 OK while unprefixed root paths return 404.
	for _, p := range []string{"/_oci/myorg/go/tags/list", "/_oci/myorg/git/tags/list", "/_oci/git/runner/tags/list", "/_oci/git/runner:v1"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d; want 200", p, rec.Code)
		}
	}
	for _, legacy := range []string{"/myorg/go/tags/list", "/git/runner/tags/list", "/myorg/go:latest"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+legacy, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET legacy root path %s = %d; want 404", legacy, rec.Code)
		}
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func buildBombTarLayer(t *testing.T, compress string) []byte {
	t.Helper()
	// Create a tar stream containing a single 1 GiB zero-filled entry.
	// Using a 64 MiB zero chunk loop directly into gzip/zstd compresses to <1.2 MiB quickly.
	var buf bytes.Buffer
	var tw *tar.Writer
	var closeComp func() error
	switch compress {
	case "gz":
		gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if err != nil {
			t.Fatal(err)
		}
		tw = tar.NewWriter(gw)
		closeComp = gw.Close
	case "zst":
		zw, err := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedFastest))
		if err != nil {
			t.Fatal(err)
		}
		tw = tar.NewWriter(zw)
		closeComp = zw.Close
	default:
		t.Fatalf("unknown compression %q", compress)
	}
	const bombSize = 1 << 30 // 1 GiB
	if err := tw.WriteHeader(&tar.Header{
		Name:     "huge-zeros.bin",
		Mode:     0o644,
		Size:     bombSize,
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(tw, io.LimitReader(zeroReader{}, bombSize)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closeComp(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOCILayerDecompressionBombGuard(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	ctx := t.Context()

	h, err := ui.New(ui.Options{
		Registry:  reg,
		Catalog:   reg,
		Manifests: reg,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, comp := range []string{"gz", "zst"} {
		t.Run(comp, func(t *testing.T) {
			layerBytes := buildBombTarLayer(t, comp)
			sum := sha256.Sum256(layerBytes)
			dig := oci.Digest("sha256:" + hex.EncodeToString(sum[:]))
			mt := "application/vnd.oci.image.layer.v1.tar+gzip"
			if comp == "zst" {
				mt = "application/vnd.oci.image.layer.v1.tar+zstd"
			}
			desc := oci.Descriptor{MediaType: mt, Digest: dig, Size: int64(len(layerBytes))}
			if _, err := reg.PushBlob(ctx, "demo/bomb", desc, bytes.NewReader(layerBytes)); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/demo/bomb/-/layer/"+string(dig), nil))
			elapsed := time.Since(start)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("bomb layer (%s) = %d body=%q; want 413", comp, rec.Code, rec.Body.String())
			}
			if elapsed > 2*time.Second {
				t.Fatalf("bomb layer (%s) took too long: %v", comp, elapsed)
			}
		})
	}
}
