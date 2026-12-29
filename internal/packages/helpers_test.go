package packages_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

func TestJSONIndexAndVersionLayerHelpers(t *testing.T) {
	ctx := context.Background()
	reg := ocimem.New()
	type sampleIdx struct {
		Name  string   `json:"name"`
		Items []string `json:"items"`
	}
	spec := packages.JSONIndexSpec[sampleIdx]{
		ArtifactType:    "application/vnd.test.v1",
		ConfigMediaType: "application/vnd.test.index.v1+json",
		Init:            func() *sampleIdx { return &sampleIdx{Name: "demo"} },
	}
	if err := packages.UpdateJSONIndex(ctx, reg, "demo/test", spec, func(idx *sampleIdx) error {
		idx.Items = append(idx.Items, "a")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := packages.UpdateJSONIndex(ctx, reg, "demo/test", spec, func(idx *sampleIdx) error {
		idx.Items = append(idx.Items, "b")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, digest, err := packages.ReadJSONIndex[sampleIdx](ctx, reg, "demo/test", "_index")
	if err != nil || digest == "" || got.Name != "demo" || len(got.Items) != 2 {
		t.Fatalf("ReadJSONIndex = (%+v, %q, %v)", got, digest, err)
	}

	b1, err := packages.PushBytesBlob(ctx, reg, "demo/test", "application/octet-stream", []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	b1.Annotations = map[string]string{"org.opencontainers.image.title": "f1.bin"}
	b2, err := packages.PushBytesBlob(ctx, reg, "demo/test", "application/octet-stream", []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	b2.Annotations = map[string]string{"org.opencontainers.image.title": "f2.bin"}

	layerSpec := packages.UpsertLayerSpec{
		Tag:             "v1",
		ArtifactType:    "application/vnd.test.v1",
		ConfigMediaType: "application/vnd.test.ver.v1+json",
	}
	if err := packages.UpsertVersionLayer(ctx, reg, "demo/test", layerSpec, b1); err != nil {
		t.Fatal(err)
	}
	if err := packages.UpsertVersionLayer(ctx, reg, "demo/test", layerSpec, b2); err != nil {
		t.Fatal(err)
	}
	if err := packages.RemoveVersionLayer(ctx, reg, "demo/test", "v1", "f1.bin"); err != nil {
		t.Fatal(err)
	}

	// ServeBlob serves remaining b2 and returns (false, nil) for missing blob.
	rec := httptest.NewRecorder()
	ok, err := packages.ServeBlob(rec, httptest.NewRequest(http.MethodGet, "/f2.bin", nil), reg, "demo/test", b2, packages.ServeBlobOptions{
		Filename:     "f2.bin",
		Attachment:   true,
		CacheControl: "no-cache",
	})
	if err != nil || !ok || rec.Body.String() != "two" {
		t.Fatalf("ServeBlob = (%v, %v, %q)", ok, err, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	ok, err = packages.ServeBlob(rec, httptest.NewRequest(http.MethodGet, "/missing", nil), reg, "demo/test", oci.Descriptor{Digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}, packages.ServeBlobOptions{})
	if err != nil || ok {
		t.Fatalf("ServeBlob(missing) = (%v, %v); want (false, nil)", ok, err)
	}
}
