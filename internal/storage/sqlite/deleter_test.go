package sqlite

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

func TestDeleteRepositoryAndGC(t *testing.T) {
	dir := t.TempDir()
	reg, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	ctx := context.Background()

	shared := []byte("shared-layer-bytes")
	uniqueA := []byte("unique-layer-a")
	uniqueB := []byte("unique-layer-b")

	// Push repo/a with multiple tags and a shared blob.
	cfgA := pushTestBlob(t, reg, "repo/a", []byte(`{"repo":"a"}`))
	sharedA := pushTestBlob(t, reg, "repo/a", shared)
	layerA := pushTestBlob(t, reg, "repo/a", uniqueA)
	mA := pushTestManifest(t, reg, "repo/a", cfgA, []oci.Descriptor{sharedA, layerA}, nil, "v1", "latest")

	// Push repo/b sharing the same shared blob plus its own unique layer.
	cfgB := pushTestBlob(t, reg, "repo/b", []byte(`{"repo":"b"}`))
	sharedB := pushTestBlob(t, reg, "repo/b", shared)
	layerB := pushTestBlob(t, reg, "repo/b", uniqueB)
	_ = pushTestManifest(t, reg, "repo/b", cfgB, []oci.Descriptor{sharedB, layerB}, nil, "v1")

	// Delete repo/a atomically via storage.DeleteRepository.
	if err := storage.DeleteRepository(ctx, reg, "repo/a"); err != nil {
		t.Fatalf("DeleteRepository(repo/a): %v", err)
	}

	// Re-deleting must return oci.ErrNameUnknown.
	if err := storage.DeleteRepository(ctx, reg, "repo/a"); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("second DeleteRepository(repo/a) = %v; want ErrNameUnknown", err)
	}

	// Reserved internal and staging repos must be denied.
	if err := storage.DeleteRepository(ctx, reg, "cairn-internal/labels"); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("DeleteRepository(cairn-internal/labels) = %v; want ErrDenied", err)
	}
	if err := storage.DeleteRepository(ctx, reg, "cairn-staging/uploads"); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("DeleteRepository(cairn-staging/uploads) = %v; want ErrDenied", err)
	}

	// repo/a must no longer appear in Repositories() and its tags/manifests must be gone.
	for name, err := range reg.Repositories(ctx, "") {
		if err != nil {
			t.Fatal(err)
		}
		if name == "repo/a" {
			t.Fatal("deleted repo/a still listed in Repositories()")
		}
	}
	if _, err := reg.ResolveTag(ctx, "repo/a", "latest"); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("ResolveTag(repo/a, latest) = %v; want ErrNameUnknown", err)
	}

	// repo/b and the shared blob must remain completely intact.
	br, err := reg.GetBlob(ctx, "repo/b", sharedB.Digest)
	if err != nil {
		t.Fatalf("GetBlob(repo/b, shared): %v", err)
	}
	got, _ := io.ReadAll(br)
	_ = br.Close()
	if string(got) != string(shared) {
		t.Fatalf("shared blob mismatch: got %q", got)
	}

	// Running GC with GracePeriod=0 reclaims repo/a's unique blobs while keeping shared & repo/b blobs.
	stats, err := reg.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if stats.BlobsDeleted == 0 {
		t.Fatalf("expected GC to reclaim unreferenced blobs from repo/a, got %+v", stats)
	}
	if blobExistsOnDisk(t, dir, layerA.Digest) || blobExistsOnDisk(t, dir, mA.Digest) {
		t.Fatal("expected repo/a unique blobs to be swept by GC")
	}
	if !blobExistsOnDisk(t, dir, sharedB.Digest) || !blobExistsOnDisk(t, dir, layerB.Digest) {
		t.Fatal("expected shared and repo/b blobs to survive GC")
	}
}

func TestCreateRepositorySurvivesGC(t *testing.T) {
	dir := t.TempDir()
	reg, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	ctx := context.Background()

	if err := storage.CreateRepository(ctx, reg, "acme/precreated"); err != nil {
		t.Fatalf("CreateRepository: %v", err)
	}
	if err := storage.CreateRepository(ctx, reg, "acme/precreated"); !errors.Is(err, storage.ErrRepoExists) {
		t.Fatalf("duplicate CreateRepository = %v; want ErrRepoExists", err)
	}
	if err := reg.SetLabels(ctx, "acme/precreated", map[string]string{
		storage.LabelVisibility: "public",
		"project":               "cairn",
	}); err != nil {
		t.Fatalf("SetLabels: %v", err)
	}

	// GC with GracePeriod=0 must preserve explicitly pre-created empty repositories.
	stats, err := reg.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if stats.ReposDeleted != 0 {
		t.Fatalf("GC deleted pre-created repo: %+v", stats)
	}

	found := false
	for sum, err := range reg.Catalog(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if sum.Name == "acme/precreated" {
			found = true
			if sum.UpdatedAt.IsZero() {
				t.Errorf("expected non-zero UpdatedAt on pre-created repo")
			}
		}
	}
	if !found {
		t.Fatal("pre-created repo missing from Catalog after GC")
	}

	// Explicit DeleteRepository removes it completely.
	if err := storage.DeleteRepository(ctx, reg, "acme/precreated"); err != nil {
		t.Fatalf("DeleteRepository: %v", err)
	}
}
