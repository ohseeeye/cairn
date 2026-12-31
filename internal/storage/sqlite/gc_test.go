package sqlite

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
)

func pushTestBlob(t *testing.T, reg *Registry, repo string, content []byte) oci.Descriptor {
	t.Helper()
	desc := oci.Descriptor{
		MediaType: "application/octet-stream",
		Digest:    ocidigest.FromBytes(content),
		Size:      int64(len(content)),
	}
	got, err := reg.PushBlob(context.Background(), repo, desc, bytes.NewReader(content))
	if err != nil {
		t.Fatalf("PushBlob(%s): %v", repo, err)
	}
	got.MediaType = desc.MediaType
	return got
}

func pushTestManifest(t *testing.T, reg *Registry, repo string, cfg oci.Descriptor, layers []oci.Descriptor, subject *oci.Descriptor, tags ...string) oci.TaggedDescriptor {
	t.Helper()
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfg,
		Layers:        layers,
		Subject:       subject,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	td, err := reg.PushManifest(context.Background(), repo, raw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: tags,
	})
	if err != nil {
		t.Fatalf("PushManifest(%s): %v", repo, err)
	}
	return td
}

func blobExistsOnDisk(t *testing.T, dir string, digest oci.Digest) bool {
	t.Helper()
	p, err := blobPath(dir, digest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(p)
	return err == nil
}

func TestGCSweepsSupersededManifestsAndKeepsLiveDAG(t *testing.T) {
	dir := t.TempDir()
	reg, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	ctx := context.Background()

	// 1. Repo "pkg/app": simulate CAS _index updates (v1 superseded by v2).
	cfg1 := pushTestBlob(t, reg, "pkg/app", []byte(`{"v":1}`))
	layer1 := pushTestBlob(t, reg, "pkg/app", []byte("old-layer-data"))
	m1 := pushTestManifest(t, reg, "pkg/app", cfg1, []oci.Descriptor{layer1}, nil, "_index")

	cfg2 := pushTestBlob(t, reg, "pkg/app", []byte(`{"v":2}`))
	layer2 := pushTestBlob(t, reg, "pkg/app", []byte("new-layer-data"))
	m2 := pushTestManifest(t, reg, "pkg/app", cfg2, []oci.Descriptor{layer2}, nil, "_index")

	// 2. Attach an untagged OCI 1.1 referrer (e.g. cosign signature) to live m2,
	//    and another referrer to superseded m1.
	sigLiveCfg := pushTestBlob(t, reg, "pkg/app", []byte(`{"sig":"live"}`))
	sigLive := pushTestManifest(t, reg, "pkg/app", sigLiveCfg, nil, &m2.Descriptor)
	sigDeadCfg := pushTestBlob(t, reg, "pkg/app", []byte(`{"sig":"dead"}`))
	sigDead := pushTestManifest(t, reg, "pkg/app", sigDeadCfg, nil, &m1.Descriptor)

	// 3. Multi-arch OCI Image Index in "img/multi" pointing to untagged child manifest.
	childCfg := pushTestBlob(t, reg, "img/multi", []byte(`{"arch":"amd64"}`))
	childLayer := pushTestBlob(t, reg, "img/multi", []byte("shared-layer-bytes"))
	childM := pushTestManifest(t, reg, "img/multi", childCfg, []oci.Descriptor{childLayer}, nil)
	idxDoc := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageIndex,
		Manifests:     []oci.Descriptor{childM.Descriptor},
	}
	idxRaw, _ := json.Marshal(idxDoc)
	if _, err := reg.PushManifest(ctx, "img/multi", idxRaw, oci.MediaTypeImageIndex, &oci.PushManifestParameters{Tags: []string{"latest"}}); err != nil {
		t.Fatalf("PushManifest index: %v", err)
	}

	// 4. Shared blob also mounted in "img/temp" whose tag is deleted.
	tmpCfg := pushTestBlob(t, reg, "img/temp", []byte(`{"tmp":true}`))
	tmpShared := pushTestBlob(t, reg, "img/temp", []byte("shared-layer-bytes"))
	pushTestManifest(t, reg, "img/temp", tmpCfg, []oci.Descriptor{tmpShared}, nil, "v1")
	if err := reg.DeleteTag(ctx, "img/temp", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := reg.SetLabels(ctx, "img/temp", map[string]string{"visibility": "public"}); err != nil {
		t.Fatal(err)
	}

	// 5. Abandoned chunked upload session + orphan temp file.
	bw, err := reg.PushBlobChunked(ctx, "img/temp", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bw.Write([]byte("partial-upload")); err != nil {
		t.Fatal(err)
	}
	_ = bw.Close()
	orphanTmp := filepath.Join(dir, "uploads", "blob-crash-debris")
	if err := os.WriteFile(orphanTmp, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Grace period of 1h must protect everything just created.
	graceStats, err := reg.GC(ctx, storage.GCOptions{GracePeriod: time.Hour})
	if err != nil {
		t.Fatalf("GC(grace=1h): %v", err)
	}
	if graceStats.Reclaimed() {
		t.Fatalf("expected 0 reclaimed within grace window, got %+v", graceStats)
	}

	// DryRun with GracePeriod=0 must report exact counts without deleting anything.
	dryStats, err := reg.GC(ctx, storage.GCOptions{GracePeriod: 0, DryRun: true})
	if err != nil {
		t.Fatalf("GC(dry-run): %v", err)
	}
	if dryStats.ManifestsDeleted != 3 || dryStats.UploadsDeleted != 1 || dryStats.ReposDeleted != 1 || dryStats.BlobsDeleted == 0 {
		t.Fatalf("unexpected dry-run stats: %+v", dryStats)
	}
	if !blobExistsOnDisk(t, dir, layer1.Digest) {
		t.Fatal("dry-run deleted blob file from disk")
	}

	// Real GC with GracePeriod=0 must match DryRun counts.
	realStats, err := reg.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC(real): %v", err)
	}
	if realStats.ManifestsDeleted != dryStats.ManifestsDeleted ||
		realStats.BlobsDeleted != dryStats.BlobsDeleted ||
		realStats.UploadsDeleted != dryStats.UploadsDeleted ||
		realStats.ReposDeleted != dryStats.ReposDeleted ||
		realStats.BytesFreed != dryStats.BytesFreed {
		t.Fatalf("real stats %+v != dry-run stats %+v", realStats, dryStats)
	}

	// Verify dead blobs/manifests/uploads/repos are gone.
	for _, dead := range []oci.Digest{m1.Digest, cfg1.Digest, layer1.Digest, sigDead.Digest, sigDeadCfg.Digest, tmpCfg.Digest} {
		if blobExistsOnDisk(t, dir, dead) {
			t.Errorf("expected dead blob %s to be unlinked from disk", dead)
		}
	}
	if _, err := os.Stat(orphanTmp); !os.IsNotExist(err) {
		t.Errorf("expected crash-debris temp file to be removed")
	}
	if lbls, err := reg.GetLabels(ctx, "img/temp"); err != nil || lbls["visibility"] != "public" {
		t.Errorf("expected admin visibility label to be preserved on pruned repo, got %v err=%v", lbls, err)
	}

	// Verify live DAG blobs (m2, live referrer, multi-arch child, shared blob) are intact!
	for _, live := range []oci.Digest{m2.Digest, cfg2.Digest, layer2.Digest, sigLive.Digest, sigLiveCfg.Digest, childM.Digest, childCfg.Digest, childLayer.Digest} {
		if !blobExistsOnDisk(t, dir, live) {
			t.Errorf("live blob %s was wrongly deleted from disk", live)
		}
	}
	if mr, err := reg.GetTag(ctx, "pkg/app", "_index"); err != nil {
		t.Fatalf("live _index tag broken after GC: %v", err)
	} else {
		_ = mr.Close()
	}
	if br, err := reg.GetBlob(ctx, "img/multi", childLayer.Digest); err != nil {
		t.Fatalf("shared blob broken after GC: %v", err)
	} else {
		_ = br.Close()
	}

	// Second GC pass should find nothing left to reclaim.
	secondStats, err := reg.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("second GC: %v", err)
	}
	if secondStats.Reclaimed() {
		t.Fatalf("expected clean second GC pass, got %+v", secondStats)
	}
}
