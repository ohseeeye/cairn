package sqlite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

func pushArtifact(t *testing.T, r *Registry, repo, artifactType string, annotations map[string]string, payload []byte, tags ...string) oci.TaggedDescriptor {
	t.Helper()
	ctx := t.Context()

	cfgBytes := []byte(`{}`)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.empty.v1+json",
		Digest:    ocidigest.FromBytes(cfgBytes),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := r.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("PushBlob(config): %v", err)
	}

	layerDesc := oci.Descriptor{
		MediaType: "application/octet-stream",
		Digest:    ocidigest.FromBytes(payload),
		Size:      int64(len(payload)),
	}
	if _, err := r.PushBlob(ctx, repo, layerDesc, bytes.NewReader(payload)); err != nil {
		t.Fatalf("PushBlob(layer): %v", err)
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  artifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{layerDesc},
		Annotations:   annotations,
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	td, err := r.PushManifest(ctx, repo, data, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: tags})
	if err != nil {
		t.Fatalf("PushManifest(%s): %v", repo, err)
	}
	return td
}

func TestCoreOCIOperationsAndTagHistory(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	ctx := t.Context()

	// Chunked upload + read back.
	w, err := r.PushBlobChunked(ctx, "team/app", 0)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("hello chunked world")
	if _, err := w.Write(content[:5]); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := r.PushBlobChunkedResume(ctx, "team/app", w.ID(), -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(content[5:]); err != nil {
		t.Fatal(err)
	}
	wantDigest := ocidigest.FromBytes(content)
	if _, err := w2.Commit(wantDigest); err != nil {
		t.Fatal(err)
	}
	rd, err := r.GetBlob(ctx, "team/app", wantDigest)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := io.ReadAll(rd)
	_ = rd.Close()
	if err != nil || !bytes.Equal(gotBytes, content) {
		t.Fatalf("GetBlob = %q, %v; want %q", gotBytes, err, content)
	}

	// Push manifest + IfMatch CAS + TagHistory.
	first := pushArtifact(t, r, "team/app", "application/vnd.example.v1", nil, []byte("v1"), "latest")
	secondBytes := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	if _, err := r.PushManifest(ctx, "team/app", secondBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
		Tags:    []string{"latest"},
		IfMatch: strconv.Quote("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
	}); !errors.Is(err, oci.ErrPreconditionFailed) {
		t.Fatalf("mismatched IfMatch err = %v; want ErrPreconditionFailed", err)
	}
	if _, err := r.PushManifest(ctx, "team/app", secondBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
		Tags:        []string{"latest"},
		IfNoneMatch: "*",
	}); !errors.Is(err, oci.ErrPreconditionFailed) {
		t.Fatalf("existing-tag IfNoneMatch err = %v; want ErrPreconditionFailed", err)
	}
	if _, err := r.PushManifest(ctx, "team/app", secondBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
		Tags:        []string{"created-once"},
		IfNoneMatch: "*",
	}); err != nil {
		t.Fatalf("absent-tag IfNoneMatch failed: %v", err)
	}
	if _, err := r.PushManifest(ctx, "team/app", secondBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
		Tags:    []string{"latest"},
		IfMatch: strconv.Quote(first.Digest.String()),
	}); err != nil {
		t.Fatalf("matching IfMatch failed: %v", err)
	}

	hist, err := oci.All(r.TagHistory(ctx, "team/app", "latest", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 {
		t.Fatalf("len(TagHistory) = %d; want 2", len(hist))
	}
}

func TestSchemaV2MigratesToV3(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metadata.db")

	// Seed a v2 database matching upstream ocisqlite schema version 2.
	conn, err := sqlite.OpenConn(dbPath, sqlite.OpenReadWrite|sqlite.OpenCreate|sqlite.OpenWAL)
	if err != nil {
		t.Fatal(err)
	}
	v2Schema := `
CREATE TABLE repository (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL);
CREATE TABLE blobs (digest TEXT PRIMARY KEY, size INTEGER NOT NULL CHECK (size >= 0), created_at INTEGER NOT NULL);
CREATE TABLE repository_blob (repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE, digest TEXT NOT NULL REFERENCES blobs(digest), created_at INTEGER NOT NULL, PRIMARY KEY (repository_id, digest));
CREATE INDEX repository_blob_digest ON repository_blob(digest);
CREATE TABLE manifests (repository_id INTEGER NOT NULL, digest TEXT NOT NULL, media_type TEXT NOT NULL, artifact_type TEXT NOT NULL, subject TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (repository_id, digest), FOREIGN KEY (repository_id, digest) REFERENCES repository_blob(repository_id, digest));
CREATE INDEX manifests_subject ON manifests(repository_id, subject, digest);
CREATE TABLE manifest_blob (repository_id INTEGER NOT NULL, manifest TEXT NOT NULL, blob_digest TEXT NOT NULL, PRIMARY KEY (repository_id, manifest, blob_digest), FOREIGN KEY (repository_id, manifest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE);
CREATE INDEX manifest_blob_digest ON manifest_blob(repository_id, blob_digest);
CREATE TABLE manifest_manifest (repository_id INTEGER NOT NULL, manifest TEXT NOT NULL, child_digest TEXT NOT NULL, PRIMARY KEY (repository_id, manifest, child_digest), FOREIGN KEY (repository_id, manifest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE);
CREATE INDEX manifest_manifest_child ON manifest_manifest(repository_id, child_digest);
CREATE TABLE manifest_annotations (repository_id INTEGER NOT NULL, manifest TEXT NOT NULL, annotation_key TEXT NOT NULL, annotation_value TEXT NOT NULL, PRIMARY KEY (repository_id, manifest, annotation_key), FOREIGN KEY (repository_id, manifest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE);
CREATE TABLE tag (repository_id INTEGER NOT NULL, name TEXT NOT NULL, digest TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (repository_id, name), FOREIGN KEY (repository_id, digest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE);
CREATE INDEX tag_digest ON tag(repository_id, digest);
CREATE TABLE tag_history (id INTEGER PRIMARY KEY, repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE, tag TEXT NOT NULL, digest TEXT NOT NULL, media_type TEXT NOT NULL, artifact_type TEXT NOT NULL, size INTEGER NOT NULL CHECK (size >= 0), event_type TEXT NOT NULL CHECK (event_type IN ('created', 'deleted')), created_at INTEGER NOT NULL);
CREATE INDEX tag_history_time ON tag_history(repository_id, tag, created_at DESC);
CREATE INDEX tag_history_digest ON tag_history(repository_id, tag, digest, created_at DESC);
CREATE TABLE upload (session TEXT PRIMARY KEY, repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE, size INTEGER NOT NULL DEFAULT 0 CHECK (size >= 0), created_at INTEGER NOT NULL, last_upload_at INTEGER NOT NULL);
CREATE INDEX upload_repository ON upload(repository_id);
PRAGMA user_version = 2;
`
	if err := sqlitex.ExecuteScript(conn, v2Schema, nil); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := New(dir, nil)
	if err != nil {
		t.Fatalf("New on v2 db failed: %v", err)
	}
	defer r.Close()

	var version int64
	if err := r.withConn(t.Context(), false, func(conn *sqlite.Conn) error {
		var err error
		version, err = integer(conn, "PRAGMA user_version")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if version != 8 {
		t.Fatalf("user_version = %d; want 8", version)
	}
	if err := r.SetLabels(t.Context(), "acme/app", map[string]string{"visibility": "public"}); err != nil {
		t.Fatalf("SetLabels on migrated DB: %v", err)
	}
	got, err := r.GetLabels(t.Context(), "acme/app")
	if err != nil || got["visibility"] != "public" {
		t.Fatalf("GetLabels = (%v, %v); want visibility=public", got, err)
	}
	if _, err := r.AddUserKey(t.Context(), storage.UserKey{
		ID: "k1", Username: "alice", Kind: storage.UserKeyKindSSH, Name: "laptop", Fingerprint: "SHA256:test", PublicKey: "ssh-ed25519 AAAA",
	}); err != nil {
		t.Fatalf("AddUserKey on migrated DB: %v", err)
	}
	if _, err := r.CreateMergeRequest(t.Context(), storage.MergeRequest{
		Repo: "acme/app/git", Title: "Test MR", Author: "alice", SourceBranch: "feat", TargetBranch: "main",
	}); err != nil {
		t.Fatalf("CreateMergeRequest on migrated DB: %v", err)
	}
	if _, err := r.CreateCIRun(t.Context(), storage.CIRun{
		ID: "r1", Repo: "acme/app/git", Event: storage.CIEventPush, Ref: "refs/heads/main", RefName: "main", CommitSHA: "deadbeef", Status: storage.CIStatusQueued,
	}, []storage.CIJob{{RunID: "r1", Repo: "acme/app/git", Name: "test", Status: storage.CIStatusQueued}}); err != nil {
		t.Fatalf("CreateCIRun on migrated DB: %v", err)
	}
}

func TestSparseViewSharesPoolAndBlobs(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	ctx := t.Context()
	// Sparse manifest referencing a missing child blob is rejected by strict r,
	// accepted by r.SparseView(), and visible in the same catalog.
	missingCfg := oci.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Size:      42,
	}
	mRaw, _ := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &missingCfg,
	})
	if _, err := r.PushManifest(ctx, "strict/repo", mRaw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{"v1"}}); err == nil {
		t.Fatal("strict registry accepted sparse manifest with missing config blob")
	}

	sparse := r.SparseView()
	if _, err := sparse.PushManifest(ctx, "library/debian", mRaw, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{"bookworm-slim"}}); err != nil {
		t.Fatalf("SparseView rejected sparse manifest: %v", err)
	}

	// Main strict registry sees the cached repo in the unified catalog immediately.
	found := false
	for sum, err := range r.Catalog(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if sum.Name == "library/debian" {
			found = true
		}
	}
	if !found {
		t.Fatal("unified catalog missing sparse-cached library/debian")
	}
}

func TestCatalogSearch(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	ctx := t.Context()
	const (
		npmType   = "application/vnd.ohseeeye.npm.v1"
		cargoType = "application/vnd.ohseeeye.cargo.v1"
		pypiType  = "application/vnd.ohseeeye.pypi.v1"
	)

	pushArtifact(t, r, "npm/lodash", npmType, map[string]string{
		"org.opencontainers.image.title":       "lodash",
		"org.opencontainers.image.description": "Modular utility library",
		"org.ohseeeye.pkg.scope":               "public",
	}, []byte("lodash-4.17.21"), "4.17.21", "latest")

	pushArtifact(t, r, "npm/zod", npmType, map[string]string{
		"org.opencontainers.image.title":       "zod",
		"org.opencontainers.image.description": "TypeScript schema validation",
		"org.ohseeeye.pkg.scope":               "public",
	}, []byte("zod-3.0.0"), "3.0.0")

	pushArtifact(t, r, "cargo/serde", cargoType, map[string]string{
		"org.opencontainers.image.title":       "serde",
		"org.opencontainers.image.description": "Serialization framework for Rust",
		"org.ohseeeye.pkg.scope":               "internal",
	}, []byte("serde-1.0.0"), "1.0.0")

	// Untagged-only repo should appear on unfiltered catalog (with TagCount=0),
	// but NOT match artifactType or annotation filters.
	pushArtifact(t, r, "pypi/orphan", pypiType, map[string]string{
		"org.ohseeeye.pkg.scope": "public",
	}, []byte("orphan-0.1.0"))

	// Unfiltered returns all 4 repositories in lexical order.
	all, err := oci.All(r.Catalog(ctx, nil))
	if err != nil {
		t.Fatal(err)
	}
	gotNames := func(items []storage.RepositorySummary) []string {
		out := make([]string, len(items))
		for i, it := range items {
			out[i] = it.Name
		}
		return out
	}
	if !slices.Equal(gotNames(all), []string{"cargo/serde", "npm/lodash", "npm/zod", "pypi/orphan"}) {
		t.Fatalf("unfiltered catalog = %v", gotNames(all))
	}
	if all[1].TagCount != 2 || !slices.Equal(all[1].ArtifactTypes, []string{npmType}) || all[1].UpdatedAt.IsZero() {
		t.Fatalf("unexpected npm/lodash summary: %+v", all[1])
	}
	if all[3].TagCount != 0 || len(all[3].ArtifactTypes) != 0 {
		t.Fatalf("expected untagged repo to have empty active summary: %+v", all[3])
	}

	// Prefix + Limit + StartAfter pagination.
	page1, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{Prefix: "npm/", Limit: 1}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotNames(page1), []string{"npm/lodash"}) {
		t.Fatalf("page1 = %v", gotNames(page1))
	}
	page2, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{Prefix: "npm/", StartAfter: "npm/lodash", Limit: 1}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotNames(page2), []string{"npm/zod"}) {
		t.Fatalf("page2 = %v", gotNames(page2))
	}

	// ArtifactType filter excludes untagged pypi/orphan.
	byType, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{ArtifactTypes: []string{pypiType}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(byType) != 0 {
		t.Fatalf("expected untagged pypi/orphan excluded from artifactType filter, got %v", gotNames(byType))
	}
	byType, err = oci.All(r.Catalog(ctx, &storage.CatalogParameters{ArtifactTypes: []string{npmType, cargoType}}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotNames(byType), []string{"cargo/serde", "npm/lodash", "npm/zod"}) {
		t.Fatalf("byType = %v", gotNames(byType))
	}

	// Annotation exact value and key-existence filters.
	byAnn, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{
		Annotations: map[string]string{"org.ohseeeye.pkg.scope": "public"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotNames(byAnn), []string{"npm/lodash", "npm/zod"}) {
		t.Fatalf("byAnn(public) = %v", gotNames(byAnn))
	}
	byAnnExists, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{
		Annotations: map[string]string{"org.ohseeeye.pkg.scope": ""},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotNames(byAnnExists), []string{"cargo/serde", "npm/lodash", "npm/zod"}) {
		t.Fatalf("byAnnExists = %v", gotNames(byAnnExists))
	}

	// Substring query matches description case-insensitively.
	byQuery, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{Query: "SCHEMA"}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotNames(byQuery), []string{"npm/zod"}) {
		t.Fatalf("byQuery(SCHEMA) = %v", gotNames(byQuery))
	}

	// Negative limit fails.
	if _, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{Limit: -1})); err == nil {
		t.Fatal("expected error for negative catalog limit")
	}
}

func TestManifestSearch(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	ctx := t.Context()
	const (
		npmType = "application/vnd.ohseeeye.npm.v1"
		sbom    = "application/vnd.example.sbom.v1"
	)

	m1 := pushArtifact(t, r, "npm/pkg", npmType, map[string]string{
		"org.ohseeeye.pkg.prerelease": "false",
		"org.ohseeeye.version":        "1.0.0",
	}, []byte("pkg-1.0.0"), "1.0.0", "v1")
	time.Sleep(2 * time.Millisecond)

	m2 := pushArtifact(t, r, "npm/pkg", npmType, map[string]string{
		"org.ohseeeye.pkg.prerelease": "true",
		"org.ohseeeye.version":        "2.0.0-alpha.1",
	}, []byte("pkg-2.0.0-alpha.1"), "2.0.0-alpha.1")
	time.Sleep(2 * time.Millisecond)

	m3 := pushArtifact(t, r, "npm/pkg", sbom, map[string]string{
		"org.ohseeeye.sbom": "spdx",
	}, []byte("sbom-untagged")) // untagged

	// Unknown repo returns empty iterator without error.
	empty, err := oci.All(r.Manifests(ctx, "does/not-exist", nil))
	if err != nil || len(empty) != 0 {
		t.Fatalf("unknown repo = %v, %v; want empty, nil", empty, err)
	}

	// Zero limit returns empty (capability probe).
	zero := 0
	probe, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{Limit: &zero}))
	if err != nil || len(probe) != 0 {
		t.Fatalf("zero limit = %v, %v; want empty, nil", probe, err)
	}

	// Unfiltered returns newest-first: m3, m2, m1.
	all, err := oci.All(r.Manifests(ctx, "npm/pkg", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].Digest != m3.Digest || all[1].Digest != m2.Digest || all[2].Digest != m1.Digest {
		t.Fatalf("unexpected order: %+v", all)
	}
	// Multi-tag manifest carries sorted JSON tags annotation.
	if got := all[2].Annotations[storage.ManifestTagsAnnotation]; got != `["1.0.0","v1"]` {
		t.Fatalf("m1 tags annotation = %q; want %q", got, `["1.0.0","v1"]`)
	}
	// Untagged manifest omits tags annotation.
	if _, ok := all[0].Annotations[storage.ManifestTagsAnnotation]; ok {
		t.Fatalf("expected untagged manifest to omit tags annotation: %+v", all[0].Annotations)
	}

	// Tagged=true vs Tagged=false.
	tr, fl := true, false
	tagged, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{Tagged: &tr}))
	if err != nil || len(tagged) != 2 || tagged[0].Digest != m2.Digest || tagged[1].Digest != m1.Digest {
		t.Fatalf("tagged=true: %v, %v", tagged, err)
	}
	untagged, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{Tagged: &fl}))
	if err != nil || len(untagged) != 1 || untagged[0].Digest != m3.Digest {
		t.Fatalf("tagged=false: %v, %v", untagged, err)
	}

	// TagPrefix filter.
	byPrefix, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{TagPrefix: "2.0."}))
	if err != nil || len(byPrefix) != 1 || byPrefix[0].Digest != m2.Digest {
		t.Fatalf("tagPrefix=2.0.: %v, %v", byPrefix, err)
	}

	// ArtifactType + Annotation filter.
	byAnn, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{
		ArtifactTypes: []string{npmType},
		Annotations:   map[string]string{"org.ohseeeye.pkg.prerelease": "false"},
	}))
	if err != nil || len(byAnn) != 1 || byAnn[0].Digest != m1.Digest {
		t.Fatalf("artifactType+annotation: %v, %v", byAnn, err)
	}

	// Keyset cursor pagination (limit=1 across all 3 pages).
	one := 1
	var walked []oci.Digest
	var cursor *storage.ManifestCursor
	for range 5 {
		page, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{
			Limit:  &one,
			Cursor: cursor,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		walked = append(walked, page[0].Digest)
		ts, err := time.Parse(time.RFC3339Nano, page[0].Annotations[storage.ManifestTimestampAnnotation])
		if err != nil {
			t.Fatal(err)
		}
		cursor = &storage.ManifestCursor{Timestamp: ts, Digest: page[0].Digest}
	}
	if !slices.Equal(walked, []oci.Digest{m3.Digest, m2.Digest, m1.Digest}) {
		t.Fatalf("cursor walk = %v; want [%s %s %s]", walked, m3.Digest, m2.Digest, m1.Digest)
	}

	// Since / Before bounds.
	m2TS, err := time.Parse(time.RFC3339Nano, all[1].Annotations[storage.ManifestTimestampAnnotation])
	if err != nil {
		t.Fatal(err)
	}
	newer, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{Since: m2TS}))
	if err != nil || len(newer) != 1 || newer[0].Digest != m3.Digest {
		t.Fatalf("since m2 = %v, %v", newer, err)
	}
	older, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{Before: m2TS}))
	if err != nil || len(older) != 1 || older[0].Digest != m1.Digest {
		t.Fatalf("before m2 = %v, %v", older, err)
	}

	// Invalid inputs fail cleanly.
	neg := -1
	if _, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{Limit: &neg})); err == nil {
		t.Fatal("expected error for negative limit")
	}
	if _, err := oci.All(r.Manifests(ctx, "BAD/Repo", nil)); !errors.Is(err, oci.ErrNameInvalid) {
		t.Fatalf("invalid repo err = %v; want ErrNameInvalid", err)
	}
	if _, err := oci.All(r.Manifests(ctx, "npm/pkg", &storage.ManifestSearchParameters{
		Cursor: &storage.ManifestCursor{Timestamp: time.Now(), Digest: "bad-digest"},
	})); !errors.Is(err, oci.ErrDigestInvalid) {
		t.Fatalf("invalid cursor digest err = %v; want ErrDigestInvalid", err)
	}
}

func TestContextCancellation(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := oci.All(r.Catalog(ctx, nil)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Catalog err = %v; want context.Canceled", err)
	}
	if _, err := oci.All(r.Manifests(ctx, "team/app", nil)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Manifests err = %v; want context.Canceled", err)
	}
}

func TestCatalogBatched200ReposAndAnnotationQuery(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	ctx := t.Context()
	const (
		totalRepos = 200
		npmType    = "application/vnd.ohseeeye.npm.package.v1+json"
		cargoType  = "application/vnd.ohseeeye.cargo.crate.v1+json"
	)

	for i := range totalRepos {
		if i%10 == 0 {
			repo := fmt.Sprintf("org/pkg-%03d/npm", i)
			pushArtifact(t, r, repo, npmType, map[string]string{
				"org.ohseeeye.npm.package":         fmt.Sprintf("@acme/sdk-%03d", i),
				"org.opencontainers.image.version": "1.0.0",
			}, []byte(fmt.Sprintf("npm-%d", i)), "1.0.0", "_index")
		} else {
			repo := fmt.Sprintf("crates/item-%03d/cargo", i)
			pushArtifact(t, r, repo, cargoType, map[string]string{
				"org.ohseeeye.cargo.crate": fmt.Sprintf("item-%03d", i),
			}, []byte(fmt.Sprintf("cargo-%d", i)), "0.1.0")
		}
	}

	all, err := oci.All(r.Catalog(ctx, nil))
	if err != nil {
		t.Fatalf("Catalog(all): %v", err)
	}
	if len(all) != totalRepos {
		t.Fatalf("Catalog(all) count = %d; want %d", len(all), totalRepos)
	}

	// Query by scoped npm annotation (@acme) must match all 20 npm repos via batched annotations.
	matched, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{Query: "@acme"}))
	if err != nil {
		t.Fatalf("Catalog(Query=@acme): %v", err)
	}
	if len(matched) != 20 {
		t.Fatalf("Catalog(Query=@acme) count = %d; want 20", len(matched))
	}
	for _, s := range matched {
		if s.TagCount != 2 {
			t.Errorf("repo %s TagCount = %d; want 2", s.Name, s.TagCount)
		}
		if !slices.Equal(s.ArtifactTypes, []string{npmType}) {
			t.Errorf("repo %s ArtifactTypes = %v; want [%s]", s.Name, s.ArtifactTypes, npmType)
		}
		if s.Annotations["org.ohseeeye.npm.package"] == "" {
			t.Errorf("repo %s missing npm package annotation: %+v", s.Name, s.Annotations)
		}
	}
}

func TestChunkedUploadBuffered1MiBResume(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	ctx := t.Context()
	// 2.5 MiB payload written in 16 KiB chunks crosses two 1 MiB flush thresholds.
	total := 2*1024*1024 + 512*1024
	payload := make([]byte, total)
	for i := range payload {
		payload[i] = byte((i*37 + 11) & 0xff)
	}

	split := 1*1024*1024 + 300*1024
	w1, err := r.PushBlobChunked(ctx, "acme/buffered", 0)
	if err != nil {
		t.Fatal(err)
	}
	const chunk = 16 * 1024
	for off := 0; off < split; off += chunk {
		end := min(off+chunk, split)
		if _, err := w1.Write(payload[off:end]); err != nil {
			t.Fatalf("Write part 1 at %d: %v", off, err)
		}
	}
	if got := w1.Size(); got != int64(split) {
		t.Fatalf("Size() after part 1 = %d; want %d", got, split)
	}
	if err := w1.Close(); err != nil {
		t.Fatalf("Close part 1: %v", err)
	}

	w2, err := r.PushBlobChunkedResume(ctx, "acme/buffered", w1.ID(), -1, 0)
	if err != nil {
		t.Fatalf("PushBlobChunkedResume: %v", err)
	}
	if w2.Size() != int64(split) {
		t.Fatalf("resumed Size() = %d; want %d", w2.Size(), split)
	}
	for off := split; off < total; off += chunk {
		end := min(off+chunk, total)
		if _, err := w2.Write(payload[off:end]); err != nil {
			t.Fatalf("Write part 2 at %d: %v", off, err)
		}
	}
	wantDigest := ocidigest.FromBytes(payload)
	desc, err := w2.Commit(wantDigest)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if desc.Size != int64(total) || desc.Digest != wantDigest {
		t.Fatalf("committed desc = %+v; want size=%d digest=%s", desc, total, wantDigest)
	}
	rc, err := r.GetBlob(ctx, "acme/buffered", wantDigest)
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	defer rc.Close()
	gotBytes, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("readback mismatch (len=%d err=%v)", len(gotBytes), err)
	}
}

func TestGCPreservesUserLabelsAndRefreshesCache(t *testing.T) {
	r, err := New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	ctx := t.Context()
	labels, err := storage.NewCachedLabelStore(r, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Push two repos and remove their tags so both become empty repositories.
	pushArtifact(t, r, "acme/public-empty", "", nil, []byte("a"), "v1")
	pushArtifact(t, r, "cache/system-empty", "", nil, []byte("b"), "v1")

	if err := labels.SetLabel(ctx, "acme/public-empty", storage.LabelVisibility, "public"); err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabels(ctx, "cache/system-empty", map[string]string{
		storage.LabelOrigin:     storage.OriginCached,
		storage.LabelUpstream:   "dockerhub",
		storage.LabelUpstreamID: "id-1",
	}); err != nil {
		t.Fatal(err)
	}

	if err := r.DeleteTag(ctx, "acme/public-empty", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteTag(ctx, "cache/system-empty", "v1"); err != nil {
		t.Fatal(err)
	}

	runner := storage.NewGCRunner(r, time.Hour, storage.GCOptions{GracePeriod: 0}, nil)
	runner.SetAfterSweep(func(ctx context.Context, _ storage.GCStats) {
		_ = labels.Refresh(ctx)
	})
	stats, err := runner.RunOnce(ctx)
	if err != nil {
		t.Fatalf("GCRunner.RunOnce: %v", err)
	}
	if stats.ReposDeleted != 2 {
		t.Fatalf("ReposDeleted = %d; want 2", stats.ReposDeleted)
	}

	// User-configured visibility=public label must survive GC of the empty repo.
	if got := labels.LookupLabels("acme/public-empty"); got[storage.LabelVisibility] != "public" {
		t.Fatalf("expected visibility=public preserved after GC, got %v", got)
	}
	// System-only labels on cache/system-empty must be pruned AND reflected in CachedLabelStore.
	if got := labels.LookupLabels("cache/system-empty"); len(got) != 0 {
		t.Fatalf("expected system-only labels pruned and refreshed from cache, got %v", got)
	}
}
