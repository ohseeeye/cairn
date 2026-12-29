package mirror_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/mirror"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/pkg/ocidigest"
)

func pushSimpleImage(t *testing.T, reg oci.Registry, repo, tag, payload string) oci.TaggedDescriptor {
	t.Helper()
	ctx := context.Background()
	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","note":"` + payload + `"}`)
	cfgDesc := oci.Descriptor{
		MediaType: oci.MediaTypeImageConfig,
		Digest:    ocidigest.FromBytes(cfgBytes),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := reg.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("PushBlob cfg: %v", err)
	}
	layerBytes := []byte("layer-content-" + payload)
	layerDesc := oci.Descriptor{
		MediaType: oci.MediaTypeImageLayerGzip,
		Digest:    ocidigest.FromBytes(layerBytes),
		Size:      int64(len(layerBytes)),
	}
	if _, err := reg.PushBlob(ctx, repo, layerDesc, bytes.NewReader(layerBytes)); err != nil {
		t.Fatalf("PushBlob layer: %v", err)
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{layerDesc},
	}
	mBytes, _ := json.Marshal(m)
	td, err := reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{tag},
	})
	if err != nil {
		t.Fatalf("PushManifest(%s:%s): %v", repo, tag, err)
	}
	return td
}

func TestOCIMirrorSyncSkipUpdatePruneAndWriteProtection(t *testing.T) {
	ctx := context.Background()
	src := ocimem.New()
	pushSimpleImage(t, src, "library/alpine", "3.20", "alpine-3.20")
	pushSimpleImage(t, src, "library/alpine", "3.21", "alpine-3.21-v1")
	pushSimpleImage(t, src, "library/alpine", "3.21-rc1", "alpine-rc")
	pushSimpleImage(t, src, "library/alpine", "latest", "alpine-latest")
	pushSimpleImage(t, src, "org/private-app", "v1.0.0", "app-v1")

	dest, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	labels, err := storage.NewCachedLabelStore(dest, 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(dest, labels)

	runner := mirror.NewOCIRunner(dest, labels, []mirror.OCITarget{
		{
			Name:     "bases",
			Host:     "upstream.test",
			Interval: time.Hour,
			Source:   src,
			Repos: []mirror.OCIRepoSpec{
				{
					Src:         "library/alpine",
					Dst:         "library/alpine",
					Tags:        []string{"3.*"},
					ExcludeTags: []string{"*-rc*"},
					Prune:       true,
				},
				{
					Src:  "org/private-app",
					Dst:  "mirrored/app",
					Tags: []string{"v1.0.0"},
				},
			},
		},
	}, nil)

	// 1. Initial sync copies 3.20, 3.21 (skipping 3.21-rc1 & latest) and mirrored/app:v1.0.0.
	statuses := runner.SyncAll(ctx)
	if len(statuses) != 1 || len(statuses[0].Errors) != 0 || statuses[0].TagsSynced != 3 || statuses[0].TagsSkipped != 0 {
		t.Fatalf("initial sync unexpected status: %+v", statuses)
	}

	if !labels.IsMirrored("library/alpine") || !labels.IsMirrored("mirrored/app") {
		t.Fatalf("expected mirrored repos to be labeled origin=mirrored")
	}
	if up := labels.LookupLabels("library/alpine")[storage.LabelUpstream]; up != "bases" {
		t.Fatalf("upstream label = %q; want bases", up)
	}
	if _, err := hosted.ResolveTag(ctx, "library/alpine", "3.21-rc1"); err == nil {
		t.Fatal("excluded tag 3.21-rc1 should not have been mirrored")
	}
	if _, err := hosted.ResolveTag(ctx, "mirrored/app", "v1.0.0"); err != nil {
		t.Fatalf("renamed mirrored/app:v1.0.0 missing: %v", err)
	}

	// 2. External client pushes/deletes against mirrored repos must be rejected.
	if err := hosted.DeleteTag(ctx, "library/alpine", "3.21"); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("expected ErrDenied deleting mirrored tag, got %v", err)
	}

	// 3. Second sync with no upstream changes skips everything.
	statuses = runner.SyncAll(ctx)
	if statuses[0].TagsSynced != 0 || statuses[0].TagsSkipped != 3 || statuses[0].TagsPruned != 0 {
		t.Fatalf("unchanged sync status: %+v", statuses[0])
	}

	// 4. Update 3.21 upstream and remove 3.20 upstream -> 3rd sync updates 3.21 and prunes 3.20.
	newDesc := pushSimpleImage(t, src, "library/alpine", "3.21", "alpine-3.21-v2")
	if err := src.DeleteTag(ctx, "library/alpine", "3.20"); err != nil {
		t.Fatal(err)
	}
	statuses = runner.SyncAll(ctx)
	if statuses[0].TagsSynced != 1 || statuses[0].TagsSkipped != 1 || statuses[0].TagsPruned != 1 || len(statuses[0].Errors) != 0 {
		t.Fatalf("update+prune sync status: %+v", statuses[0])
	}
	got321, err := dest.ResolveTag(ctx, "library/alpine", "3.21")
	if err != nil || got321.Digest != newDesc.Digest {
		t.Fatalf("expected updated 3.21 digest %s, got %+v err=%v", newDesc.Digest, got321, err)
	}
	if _, err := dest.ResolveTag(ctx, "library/alpine", "3.20"); err == nil {
		t.Fatal("expected pruned tag 3.20 to be removed")
	}

	// 5. SQLite GC should immediately reclaim the superseded 3.21-v1 and pruned 3.20 manifests + blobs.
	gcStats, err := dest.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC after mirror update: %v", err)
	}
	if gcStats.ManifestsDeleted != 2 || gcStats.BlobsDeleted == 0 {
		t.Fatalf("expected GC to sweep 2 superseded/pruned manifests, got %+v", gcStats)
	}
}

func TestOCIMirrorRefusesToOverwriteHostedRepo(t *testing.T) {
	ctx := context.Background()
	src := ocimem.New()
	pushSimpleImage(t, src, "team/app", "v1", "upstream-app")

	dest := ocimem.New()
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(dest), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(dest, labels)
	localOrig := pushSimpleImage(t, hosted, "team/app", "v1", "local-hosted-app")

	runner := mirror.NewOCIRunner(dest, labels, []mirror.OCITarget{
		{
			Name:   "upstream",
			Host:   "upstream.test",
			Source: src,
			Repos:  []mirror.OCIRepoSpec{{Src: "team/app", Dst: "team/app", Tags: []string{"v1"}}},
		},
	}, nil)

	statuses := runner.SyncAll(ctx)
	if len(statuses[0].Errors) == 0 {
		t.Fatal("expected mirror to refuse overwriting existing hosted repo")
	}
	got, err := dest.ResolveTag(ctx, "team/app", "v1")
	if err != nil || got.Digest != localOrig.Digest {
		t.Fatalf("hosted repo was modified! got %v err=%v", got, err)
	}
}

func TestOCIMirrorRunnerPeriodicAndCancel(t *testing.T) {
	src := ocimem.New()
	pushSimpleImage(t, src, "library/busybox", "1.36", "bb-1.36")

	dest := ocimem.New()
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(dest), 0)
	if err != nil {
		t.Fatal(err)
	}
	runner := mirror.NewOCIRunner(dest, labels, []mirror.OCITarget{
		{
			Name:     "fast",
			Host:     "upstream.test",
			Interval: 20 * time.Millisecond,
			Source:   src,
			Repos:    []mirror.OCIRepoSpec{{Src: "library/busybox", Dst: "library/busybox", Tags: []string{"1.36"}}},
		},
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := runner.Status()
		if len(st) == 1 && st[0].Runs >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	st := runner.Status()
	if len(st) != 1 || st[0].Runs < 2 || !st[0].HasLast {
		t.Fatalf("unexpected runner status: %+v", st)
	}
}
