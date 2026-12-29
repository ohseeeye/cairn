package storage_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

func TestOCILabelStoreAndCombinedCacheGuards(t *testing.T) {
	ctx := t.Context()
	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	ociStore := storage.NewOCILabelStore(raw)
	labels, err := storage.NewCachedLabelStore(ociStore, 0)
	if err != nil {
		t.Fatalf("NewCachedLabelStore: %v", err)
	}

	// Set, read, delete labels via OCI-backed store.
	if err := labels.SetLabel(ctx, "acme/app", "visibility", "public"); err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(ctx, "acme/app", "project", "cairn"); err != nil {
		t.Fatal(err)
	}
	got := labels.LookupLabels("acme/app")
	if got["visibility"] != "public" || got["project"] != "cairn" {
		t.Fatalf("LookupLabels = %v", got)
	}

	// Fresh CachedLabelStore reloads persisted labels from _cairn/labels:_index.
	reloaded, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	if rgot := reloaded.LookupLabels("acme/app"); rgot["visibility"] != "public" || rgot["project"] != "cairn" {
		t.Fatalf("reloaded labels = %v", rgot)
	}

	// Hosted wrapper hides cairn-internal/labels from external reads/writes/lists.
	hosted := storage.NewHostedRegistry(raw, labels)
	if _, err := hosted.GetTag(ctx, "cairn-internal/labels", "_index"); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("hosted GetTag(cairn-internal/labels) = %v; want ErrNameUnknown", err)
	}
	for repo, err := range hosted.Repositories(ctx, "") {
		if err != nil {
			t.Fatal(err)
		}
		if storage.IsInternalRepo(repo) {
			t.Fatalf("hosted.Repositories leaked internal repo %q", repo)
		}
	}

	// Push a real hosted repo "acme/app:v1".
	pushDummyManifest := func(reg oci.Registry, repo, tag string) error {
		cfg := []byte(`{"architecture":"amd64"}`)
		sum := sha256.Sum256(cfg)
		desc := oci.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(sum[:])),
			Size:      int64(len(cfg)),
		}
		if _, err := reg.PushBlob(ctx, repo, desc, bytes.NewReader(cfg)); err != nil {
			return err
		}
		mRaw, _ := json.Marshal(oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			Config:        &desc,
		})
		_, err := reg.PushManifest(ctx, repo, mRaw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{tag}})
		return err
	}

	if err := pushDummyManifest(hosted, "acme/app", "v1"); err != nil {
		t.Fatalf("push hosted acme/app: %v", err)
	}

	// Cache registry refuses to overwrite an existing hosted repo.
	cacheA := storage.NewCacheRegistry(raw, labels, "dockerhub", "id-aaa")
	if err := pushDummyManifest(cacheA, "acme/app", "latest"); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("cache overwrite hosted repo = %v; want ErrDenied", err)
	}

	// Cache registry writes a new cached repo and stamps origin=cached & upstream.
	if err := pushDummyManifest(cacheA, "library/debian", "bookworm-slim"); err != nil {
		t.Fatalf("cache push library/debian: %v", err)
	}
	if !labels.IsCached("library/debian") {
		t.Fatal("expected library/debian to be marked cached")
	}
	if dl := labels.LookupLabels("library/debian"); dl[storage.LabelUpstream] != "dockerhub" || dl[storage.LabelUpstreamID] != "id-aaa" {
		t.Fatalf("cached labels = %v", dl)
	}

	// Different upstream identity hash cannot read stale cached repo from another account.
	cacheB := storage.NewCacheRegistry(raw, labels, "dockerhub", "id-bbb")
	if _, err := cacheB.ResolveTag(ctx, "library/debian", "bookworm-slim"); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("mismatched upstream identity ResolveTag = %v; want ErrNameUnknown", err)
	}

	// Pushing directly via hosted promotes a cached repo to hosted (clears cache labels).
	if err := pushDummyManifest(hosted, "library/debian", "custom"); err != nil {
		t.Fatalf("hosted push over cached repo: %v", err)
	}
	if labels.IsCached("library/debian") {
		t.Fatal("expected hosted push to clear cached labels")
	}

	// Label key/value validation.
	for _, bad := range []string{"", "Upper", "-bad", "has space"} {
		if err := storage.ValidateLabelKey(bad); err == nil {
			t.Errorf("accepted invalid label key %q", bad)
		}
	}
	for _, bad := range []string{"", "has space", "bad\nval"} {
		if err := storage.ValidateLabelValue(bad); err == nil {
			t.Errorf("accepted invalid label value %q", bad)
		}
	}
}
