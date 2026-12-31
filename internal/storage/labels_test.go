package storage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociserver"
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

type fakeRedirectRegistry struct {
	*sqlite.Registry
}

func (f *fakeRedirectRegistry) Redirect(_ *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	return true, "https://redirect.example.test/" + repo + "/" + string(desc.Digest), nil
}

func TestHostedAndCacheRegistryCompositionAndGuards(t *testing.T) {
	ctx := t.Context()
	raw, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	defer func() { _ = raw.Close() }()

	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatalf("NewCachedLabelStore: %v", err)
	}

	hosted := storage.NewHostedRegistry(raw, labels)

	// Optional interfaces on SQLite must be preserved through hostedRegistry.
	if _, ok := hosted.(oci.TagHistory); !ok {
		t.Fatal("NewHostedRegistry dropped oci.TagHistory")
	}
	pruner, ok := hosted.(storage.EmptyRepoPruner)
	if !ok {
		t.Fatal("NewHostedRegistry dropped storage.EmptyRepoPruner")
	}

	// Push a dummy blob + manifest to acme/app so it is a real hosted repo.
	cfg := []byte(`{"architecture":"amd64"}`)
	sum := sha256.Sum256(cfg)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(sum[:])),
		Size:      int64(len(cfg)),
	}
	if _, err := hosted.PushBlob(ctx, "acme/app", cfgDesc, bytes.NewReader(cfg)); err != nil {
		t.Fatalf("PushBlob acme/app: %v", err)
	}
	mRaw, _ := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
	})
	mDesc, err := hosted.PushManifest(ctx, "acme/app", mRaw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{"v1"}})
	if err != nil {
		t.Fatalf("PushManifest acme/app: %v", err)
	}

	// Verify TagHistory works on hosted repo and is blocked on internal repo.
	var histCount int
	for _, err := range hosted.(oci.TagHistory).TagHistory(ctx, "acme/app", "v1", nil) {
		if err != nil {
			t.Fatalf("TagHistory(acme/app): %v", err)
		}
		histCount++
	}
	if histCount == 0 {
		t.Fatal("expected at least 1 tag history entry for acme/app:v1")
	}
	for _, err := range hosted.(oci.TagHistory).TagHistory(ctx, storage.InternalRepoPrefix+"labels", "_index", nil) {
		if !errors.Is(err, oci.ErrNameUnknown) {
			t.Fatalf("TagHistory(internal) = %v; want ErrNameUnknown", err)
		}
	}

	// hostedRegistry guards Tags, Referrers, PushBlobChunkedResume, and MountBlob on internal repo.
	for _, err := range hosted.Tags(ctx, storage.InternalRepoPrefix+"labels", nil) {
		if !errors.Is(err, oci.ErrNameUnknown) {
			t.Fatalf("hosted.Tags(internal) = %v; want ErrNameUnknown", err)
		}
	}
	for _, err := range hosted.Referrers(ctx, storage.InternalRepoPrefix+"labels", mDesc.Digest, nil) {
		if !errors.Is(err, oci.ErrNameUnknown) {
			t.Fatalf("hosted.Referrers(internal) = %v; want ErrNameUnknown", err)
		}
	}
	if _, err := hosted.PushBlobChunkedResume(ctx, storage.InternalRepoPrefix+"labels", "sess", 0, 0); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("hosted.PushBlobChunkedResume(internal) = %v; want ErrDenied", err)
	}
	if _, err := hosted.MountBlob(ctx, storage.InternalRepoPrefix+"labels", "acme/app", cfgDesc.Digest); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("hosted.MountBlob(from internal) = %v; want ErrNameUnknown", err)
	}
	if _, err := hosted.MountBlob(ctx, "acme/app", storage.InternalRepoPrefix+"labels", cfgDesc.Digest); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("hosted.MountBlob(to internal) = %v; want ErrDenied", err)
	}

	// hostedRegistry blocks MountBlob into a mirrored repo.
	if err := labels.SetLabel(ctx, "mirror/app", storage.LabelOrigin, storage.OriginMirrored); err != nil {
		t.Fatal(err)
	}
	if _, err := hosted.MountBlob(ctx, "acme/app", "mirror/app", cfgDesc.Digest); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("hosted.MountBlob(to mirrored) = %v; want ErrDenied", err)
	}

	// Staging repo can be written/mounted/pruned internally through hosted,
	// yet never appears in hosted.Repositories or sqlite.Catalog.
	stagingRepo := "cairn-staging/uploads"
	if _, err := hosted.PushBlob(ctx, stagingRepo, cfgDesc, bytes.NewReader(cfg)); err != nil {
		t.Fatalf("PushBlob(staging): %v", err)
	}
	for repo, err := range hosted.Repositories(ctx, "") {
		if err != nil {
			t.Fatal(err)
		}
		if storage.IsStagingRepo(repo) {
			t.Fatalf("hosted.Repositories leaked staging repo %q", repo)
		}
	}
	for summary, err := range raw.Catalog(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if storage.IsStagingRepo(summary.Name) {
			t.Fatalf("sqlite.Catalog leaked staging repo %q", summary.Name)
		}
	}
	if _, err := hosted.MountBlob(ctx, stagingRepo, "acme/promoted", cfgDesc.Digest); err != nil {
		t.Fatalf("MountBlob(staging -> acme/promoted): %v", err)
	}
	if err := hosted.DeleteBlob(ctx, stagingRepo, cfgDesc.Digest); err != nil {
		t.Fatalf("DeleteBlob(staging): %v", err)
	}
	if err := pruner.PruneEmptyRepository(ctx, stagingRepo); err != nil {
		t.Fatalf("PruneEmptyRepository(staging): %v", err)
	}

	// Verify Redirecter + TagHistory preservation and guards on both hosted and cache wrappers.
	withRedirect := &fakeRedirectRegistry{Registry: raw}
	hostedFull := storage.NewHostedRegistry(withRedirect, labels)
	rdHosted, ok := hostedFull.(ociserver.Redirecter)
	if !ok {
		t.Fatal("NewHostedRegistry dropped ociserver.Redirecter")
	}
	if _, ok := hostedFull.(oci.TagHistory); !ok {
		t.Fatal("NewHostedRegistry full wrapper dropped oci.TagHistory")
	}
	req := httptest.NewRequest(http.MethodGet, "/v2/cairn-staging/uploads/blobs/"+string(cfgDesc.Digest), nil)
	if ok, _, _ := rdHosted.Redirect(req, cfgDesc, stagingRepo); ok {
		t.Fatal("hosted Redirect unexpectedly allowed staging repo")
	}
	if ok, _, _ := rdHosted.Redirect(req, cfgDesc, storage.InternalRepoPrefix+"labels"); ok {
		t.Fatal("hosted Redirect unexpectedly allowed internal repo")
	}
	if ok, target, err := rdHosted.Redirect(req, cfgDesc, "acme/app"); err != nil || !ok || target == "" {
		t.Fatalf("hosted Redirect(acme/app) = (%t, %q, %v); want redirect", ok, target, err)
	}

	cacheFull := storage.NewCacheRegistry(withRedirect, labels, "dockerhub", "id-1")
	if _, ok := cacheFull.(oci.TagHistory); !ok {
		t.Fatal("NewCacheRegistry dropped oci.TagHistory")
	}
	rdCache, ok := cacheFull.(ociserver.Redirecter)
	if !ok {
		t.Fatal("NewCacheRegistry dropped ociserver.Redirecter")
	}
	// cacheFull must block writes/mounts/resumes/referrers/redirects targeting hosted repo "acme/app".
	if _, err := cacheFull.PushBlobChunkedResume(ctx, "acme/app", "sess", 0, 0); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("cache.PushBlobChunkedResume(hosted) = %v; want ErrDenied", err)
	}
	if _, err := cacheFull.MountBlob(ctx, "acme/app", "library/app", cfgDesc.Digest); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("cache.MountBlob(from hosted) = %v; want ErrNameUnknown", err)
	}
	if _, err := cacheFull.MountBlob(ctx, "library/app", "acme/app", cfgDesc.Digest); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("cache.MountBlob(to hosted) = %v; want ErrDenied", err)
	}
	for range cacheFull.Referrers(ctx, "acme/app", mDesc.Digest, nil) {
		t.Fatal("cache.Referrers yielded results for hosted repo")
	}
	if ok, _, _ := rdCache.Redirect(req, cfgDesc, "acme/app"); ok {
		t.Fatal("cache Redirect unexpectedly allowed hosted repo")
	}
	if ok, _, _ := rdCache.Redirect(req, cfgDesc, stagingRepo); ok {
		t.Fatal("cache Redirect unexpectedly allowed staging repo")
	}
}

type failingLabelStore struct {
	calls atomic.Int32
}

func (f *failingLabelStore) GetLabels(context.Context, string) (map[string]string, error) {
	return nil, errors.New("s3 unavailable")
}
func (f *failingLabelStore) AllLabels(context.Context) (map[string]map[string]string, error) {
	f.calls.Add(1)
	time.Sleep(15 * time.Millisecond)
	return nil, errors.New("s3 unavailable")
}
func (f *failingLabelStore) SetLabels(context.Context, string, map[string]string) error {
	return errors.New("s3 unavailable")
}
func (f *failingLabelStore) DeleteLabel(context.Context, string, string) error {
	return errors.New("s3 unavailable")
}
func (f *failingLabelStore) DeleteRepoLabels(context.Context, string) error {
	return errors.New("s3 unavailable")
}

func TestCachedLabelStoreErrorBackoffSingleflight(t *testing.T) {
	backing := &failingLabelStore{}
	cache := storage.NewLazyCachedLabelStore(backing, time.Second)

	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = cache.LookupLabels("acme/app")
		}()
	}
	wg.Wait()

	if got := backing.calls.Load(); got != 1 {
		t.Fatalf("AllLabels called %d times under 32 concurrent lookups; want 1", got)
	}
	// Follow-up calls within the 5s error backoff window must not hit backing store again.
	for range 10 {
		_ = cache.LookupLabels("acme/app")
	}
	if got := backing.calls.Load(); got != 1 {
		t.Fatalf("AllLabels called %d times within backoff window; want 1", got)
	}
}
