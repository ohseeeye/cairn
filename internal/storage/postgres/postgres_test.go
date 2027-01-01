package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	pail "github.com/ohseeeye/pail-go"
)

// memBucket is a thread-safe in-memory implementation of objectClient used for
// testing Postgres + pail-go behavior without external S3/GCS dependencies.
type memBucket struct {
	mu           sync.RWMutex
	objects      map[string]memObject
	presignURL   func(key string, expires time.Duration) (string, error)
	composeCalls atomic.Int32
}

type memObject struct {
	data        []byte
	etag        string
	contentType string
	modTime     time.Time
}

func newMemBucket() *memBucket {
	return &memBucket{
		objects: make(map[string]memObject),
		presignURL: func(key string, expires time.Duration) (string, error) {
			return fmt.Sprintf("https://storage.googleapis.com/test-bucket/%s?X-Goog-Expires=%d&X-Goog-Signature=deadbeef", key, int(expires.Seconds())), nil
		},
	}
}

func computeETag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func (m *memBucket) Stat(_ context.Context, key string) (pail.ObjectInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	obj, ok := m.objects[key]
	if !ok {
		return pail.ObjectInfo{}, pail.ErrNotFound
	}
	return pail.ObjectInfo{Key: key, Size: int64(len(obj.data)), ETag: obj.etag, ContentType: obj.contentType, LastModified: obj.modTime}, nil
}

type memObjReader struct {
	*bytes.Reader
	info pail.ObjectInfo
}

func (r *memObjReader) Close() error          { return nil }
func (r *memObjReader) Info() pail.ObjectInfo { return r.info }

func (m *memBucket) Get(_ context.Context, key string, opts *pail.GetOptions) (pail.ObjectReader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	obj, ok := m.objects[key]
	if !ok {
		return nil, pail.ErrNotFound
	}
	if opts != nil && opts.IfMatch != "" && opts.IfMatch != obj.etag {
		return nil, pail.ErrPreconditionFailed
	}
	cp := slices.Clone(obj.data)
	return &memObjReader{
		Reader: bytes.NewReader(cp),
		info:   pail.ObjectInfo{Key: key, Size: int64(len(cp)), ETag: obj.etag, ContentType: obj.contentType, LastModified: obj.modTime},
	}, nil
}

func (m *memBucket) GetRange(_ context.Context, key string, offset0, offset1 int64, opts *pail.GetOptions) (pail.ObjectReader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	obj, ok := m.objects[key]
	if !ok {
		return nil, pail.ErrNotFound
	}
	if opts != nil && opts.IfMatch != "" && opts.IfMatch != obj.etag {
		return nil, pail.ErrPreconditionFailed
	}
	if offset0 < 0 || offset1 > int64(len(obj.data)) || offset0 > offset1 {
		return nil, oci.ErrRangeInvalid
	}
	cp := slices.Clone(obj.data[offset0:offset1])
	return &memObjReader{
		Reader: bytes.NewReader(cp),
		info:   pail.ObjectInfo{Key: key, Size: int64(len(cp)), ETag: obj.etag, ContentType: obj.contentType, LastModified: obj.modTime},
	}, nil
}

func (m *memBucket) PutBytes(_ context.Context, key string, data []byte, opts *pail.PutOptions) (pail.ObjectInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if opts != nil && opts.IfNoneMatch == "*" {
		if _, exists := m.objects[key]; exists {
			return pail.ObjectInfo{}, pail.ErrPreconditionFailed
		}
	}
	cp := slices.Clone(data)
	etag := computeETag(cp)
	ct := ""
	if opts != nil {
		ct = opts.ContentType
	}
	now := time.Now().UTC()
	m.objects[key] = memObject{data: cp, etag: etag, contentType: ct, modTime: now}
	return pail.ObjectInfo{Key: key, Size: int64(len(cp)), ETag: etag, ContentType: ct, LastModified: now}, nil
}

type memObjWriter struct {
	bucket    *memBucket
	key       string
	opts      *pail.WriterOptions
	buf       bytes.Buffer
	committed bool
	canceled  bool
	uploadID  string
}

func (w *memObjWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *memObjWriter) Size() int64                 { return int64(w.buf.Len()) }
func (w *memObjWriter) ChunkSize() int              { return pail.DefaultPartSize }
func (w *memObjWriter) ID() string                  { return w.uploadID }
func (w *memObjWriter) Close() error                { return nil }
func (w *memObjWriter) Cancel() error               { w.canceled = true; return nil }
func (w *memObjWriter) Commit() (pail.ObjectInfo, error) {
	if w.canceled {
		return pail.ObjectInfo{}, errors.New("canceled")
	}
	w.committed = true
	var po *pail.PutOptions
	if w.opts != nil {
		po = &pail.PutOptions{ContentType: w.opts.ContentType, IfNoneMatch: w.opts.IfNoneMatch}
	}
	return w.bucket.PutBytes(context.Background(), w.key, w.buf.Bytes(), po)
}

func (m *memBucket) OpenWriter(_ context.Context, key string, opts *pail.WriterOptions) (pail.ObjectWriter, error) {
	return &memObjWriter{bucket: m, key: key, opts: opts, uploadID: newUploadID()}, nil
}

func (m *memBucket) Compose(_ context.Context, dstKey string, sources []pail.ComposeSource, opts *pail.ComposeOptions) (pail.ObjectInfo, error) {
	m.composeCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if opts != nil && opts.IfNoneMatch == "*" {
		if _, exists := m.objects[dstKey]; exists {
			return pail.ObjectInfo{}, pail.ErrPreconditionFailed
		}
	}
	var out bytes.Buffer
	for _, src := range sources {
		obj, ok := m.objects[src.Key]
		if !ok {
			return pail.ObjectInfo{}, pail.ErrNotFound
		}
		if src.IfMatch != "" && src.IfMatch != obj.etag {
			return pail.ObjectInfo{}, pail.ErrPreconditionFailed
		}
		out.Write(obj.data)
	}
	cp := slices.Clone(out.Bytes())
	etag := computeETag(cp)
	ct := ""
	if opts != nil {
		ct = opts.ContentType
	}
	now := time.Now().UTC()
	m.objects[dstKey] = memObject{data: cp, etag: etag, contentType: ct, modTime: now}
	return pail.ObjectInfo{Key: dstKey, Size: int64(len(cp)), ETag: etag, ContentType: ct, LastModified: now}, nil
}

func (m *memBucket) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, key)
	return nil
}

func (m *memBucket) DeleteMany(_ context.Context, keys []string, _ *pail.DeleteOptions) ([]pail.DeleteError, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.objects, k)
	}
	return nil, nil
}

func (m *memBucket) List(_ context.Context, opts *pail.ListOptions) iter.Seq2[pail.ListEntry, error] {
	m.mu.RLock()
	var entries []pail.ListEntry
	prefix := ""
	if opts != nil {
		prefix = opts.Prefix
	}
	for k, obj := range m.objects {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		entries = append(entries, pail.ListEntry{Key: k, Size: int64(len(obj.data)), ETag: obj.etag, LastModified: obj.modTime})
	}
	m.mu.RUnlock()
	slices.SortFunc(entries, func(a, b pail.ListEntry) int { return strings.Compare(a.Key, b.Key) })
	return func(yield func(pail.ListEntry, error) bool) {
		for _, e := range entries {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func (m *memBucket) PresignGet(_ context.Context, key string, expires time.Duration, _ *pail.PresignOptions) (string, error) {
	if m.presignURL == nil {
		return "", pail.ErrUnsupported
	}
	return m.presignURL(key, expires)
}

func (m *memBucket) count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.objects)
}

// --- Pure unit tests (no Postgres required) ---

func TestRedirectBehavior(t *testing.T) {
	const digest = oci.Digest("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	b := newMemBucket()

	// RedirectTTL == 0 disables redirects.
	r := &Registry{bucket: b, prefix: "cairn/", redirectTTL: 0}
	ok, u, err := r.Redirect(nil, oci.Descriptor{Digest: digest}, "team/app")
	if err != nil || ok || u != "" {
		t.Fatalf("Redirect(ttl=0) = (%t, %q, %v); want (false, '', nil)", ok, u, err)
	}

	// Positive TTL returns presigned URL.
	r.redirectTTL = 5 * time.Minute
	ok, u, err = r.Redirect(httptest.NewRequest(http.MethodGet, "/v2/team/app/blobs/"+digest.String(), nil), oci.Descriptor{Digest: digest}, "team/app")
	if err != nil || !ok || !strings.Contains(u, "cairn/blobs/sha256/e3b0c442") || !strings.Contains(u, "X-Goog-Expires=300") {
		t.Fatalf("Redirect(ttl=5m) = (%t, %q, %v)", ok, u, err)
	}

	// ErrUnsupported falls back gracefully to streaming.
	b.presignURL = nil
	ok, u, err = r.Redirect(nil, oci.Descriptor{Digest: digest}, "team/app")
	if err != nil || ok || u != "" {
		t.Fatalf("Redirect(unsupported) = (%t, %q, %v); want (false, '', nil)", ok, u, err)
	}

	// Invalid digest returns ErrDigestInvalid.
	if _, _, err := r.Redirect(nil, oci.Descriptor{Digest: "bad"}, "team/app"); !errors.Is(err, oci.ErrDigestInvalid) {
		t.Fatalf("Redirect(bad digest) err = %v; want ErrDigestInvalid", err)
	}
}

func TestCanComposeChunks(t *testing.T) {
	if canComposeChunks(nil) {
		t.Fatal("empty chunks should not be composable")
	}
	if !canComposeChunks([]uploadChunk{{Key: "k", Size: 10, ETag: "e"}}) {
		t.Fatal("single small chunk should be composable")
	}
	if canComposeChunks([]uploadChunk{{Key: "k1", Size: 100, ETag: "e1"}, {Key: "k2", Size: 100, ETag: "e2"}}) {
		t.Fatal("multiple sub-5MiB chunks should not be composable")
	}
	if !canComposeChunks([]uploadChunk{
		{Key: "k1", Size: pail.MinPartSize, ETag: "e1"},
		{Key: "k2", Size: pail.MinPartSize, ETag: "e2"},
		{Key: "k3", Size: 123, ETag: "e3"},
	}) {
		t.Fatal("equal >=5MiB non-final chunks + small tail should be composable")
	}
}

// --- Live PostgreSQL integration & conformance tests ---

var (
	sharedPGOnce sync.Once
	sharedPGDSN  string
	sharedPGErr  error
	sharedPGStop func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedPGStop != nil {
		sharedPGStop()
	}
	os.Exit(code)
}

func ensureTestPostgres(t *testing.T) string {
	t.Helper()
	if dsn := strings.TrimSpace(os.Getenv("CAIRN_TEST_POSTGRES_DSN")); dsn != "" {
		return dsn
	}
	if testing.Short() {
		t.Skip("skipping live PostgreSQL tests in -short mode (set CAIRN_TEST_POSTGRES_DSN to override)")
	}
	sharedPGOnce.Do(func() {
		if _, err := exec.LookPath("docker"); err != nil {
			sharedPGErr = fmt.Errorf("docker unavailable and CAIRN_TEST_POSTGRES_DSN unset: %w", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "-d",
			"-p", "127.0.0.1::5432",
			"-e", "POSTGRES_USER=cairn",
			"-e", "POSTGRES_PASSWORD=cairn",
			"-e", "POSTGRES_DB=cairn",
			"postgres:16-alpine",
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			sharedPGErr = fmt.Errorf("start postgres container: %w (%s)", err, strings.TrimSpace(stderr.String()))
			return
		}
		containerID := strings.TrimSpace(string(out))
		sharedPGStop = func() {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer stopCancel()
			_ = exec.CommandContext(stopCtx, "docker", "stop", containerID).Run()
		}
		portOut, err := exec.CommandContext(ctx, "docker", "port", containerID, "5432/tcp").CombinedOutput()
		if err != nil {
			sharedPGStop()
			sharedPGStop = nil
			sharedPGErr = fmt.Errorf("inspect postgres port: %w (%s)", err, string(portOut))
			return
		}
		addr := strings.TrimSpace(strings.Split(string(portOut), "\n")[0])
		dsn := fmt.Sprintf("postgres://cairn:cairn@%s/cairn?sslmode=disable", addr)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			pool, err := pgxpool.New(ctx, dsn)
			if err == nil {
				if pingErr := pool.Ping(ctx); pingErr == nil {
					pool.Close()
					sharedPGDSN = dsn
					return
				}
				pool.Close()
			}
			time.Sleep(150 * time.Millisecond)
		}
		sharedPGStop()
		sharedPGStop = nil
		sharedPGErr = errors.New("postgres container did not become ready within 30s")
	})
	if sharedPGErr != nil {
		t.Skipf("PostgreSQL unavailable: %v", sharedPGErr)
	}
	return sharedPGDSN
}

// newTestRegistry creates an isolated PostgreSQL schema per test so tests run
// cleanly and quickly against one shared PostgreSQL instance.
func newTestRegistry(t *testing.T, opts *Options) (*Registry, *memBucket) {
	t.Helper()
	baseDSN := ensureTestPostgres(t)
	ctx := t.Context()

	adminPool, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	schemaName := "test_" + newUploadID()[:16]
	if _, err := adminPool.Exec(ctx, "CREATE SCHEMA "+schemaName); err != nil {
		adminPool.Close()
		t.Fatalf("create schema %s: %v", schemaName, err)
	}
	t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = adminPool.Exec(dropCtx, "DROP SCHEMA IF EXISTS "+schemaName+" CASCADE")
		adminPool.Close()
	})

	poolCfg, err := pgxpool.ParseConfig(baseDSN)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	poolCfg.ConnConfig.RuntimeParams["search_path"] = schemaName
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		t.Fatalf("open schema pool: %v", err)
	}
	t.Cleanup(pool.Close)

	bucket := newMemBucket()
	reg, err := newWithClient(ctx, pool, bucket, opts)
	if err != nil {
		t.Fatalf("newWithClient: %v", err)
	}
	return reg, bucket
}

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

func TestPostgresConcurrentMigrateAndAutoMigrateToggle(t *testing.T) {
	noAuto := false
	r, _ := newTestRegistry(t, &Options{AutoMigrate: &noAuto})
	ctx := t.Context()

	// Without migrating, Ping works, then concurrent Migrate calls serialize cleanly.
	if err := r.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- r.Migrate(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Migrate failed: %v", err)
		}
	}
}

func TestPostgresCoreOCIChunkedUploadsCASAndRedirects(t *testing.T) {
	r, bucket := newTestRegistry(t, &Options{
		Prefix:      "cairn",
		RedirectTTL: 5 * time.Minute,
	})
	ctx := t.Context()

	// 1. Multi-chunk small upload (exercises chunkReader assembly fallback) + resume.
	w, err := r.PushBlobChunked(ctx, "team/app", 0)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("hello stateless cloud run chunked world")
	if _, err := w.Write(content[:10]); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Resuming with wrong offset fails with ErrRangeInvalid.
	if _, err := r.PushBlobChunkedResume(ctx, "team/app", w.ID(), 5, 0); !errors.Is(err, oci.ErrRangeInvalid) {
		t.Fatalf("wrong offset err = %v; want ErrRangeInvalid", err)
	}
	w2, err := r.PushBlobChunkedResume(ctx, "team/app", w.ID(), -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(content[10:]); err != nil {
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

	// Range read.
	rr, err := r.GetBlobRange(ctx, "team/app", wantDigest, 6, 15)
	if err != nil {
		t.Fatal(err)
	}
	gotRange, err := io.ReadAll(rr)
	_ = rr.Close()
	if err != nil || string(gotRange) != string(content[6:15]) {
		t.Fatalf("GetBlobRange = %q; want %q", gotRange, content[6:15])
	}

	// 2. Single-chunk upload via ReadFrom exercises server-side Compose fast path.
	beforeCompose := bucket.composeCalls.Load()
	w3, err := r.PushBlobChunked(ctx, "team/app", 0)
	if err != nil {
		t.Fatal(err)
	}
	singlePayload := []byte("compose-fast-path-payload")
	if _, err := io.Copy(w3, bytes.NewReader(singlePayload)); err != nil {
		t.Fatal(err)
	}
	singleDigest := ocidigest.FromBytes(singlePayload)
	if _, err := w3.Commit(singleDigest); err != nil {
		t.Fatal(err)
	}
	if bucket.composeCalls.Load() <= beforeCompose {
		t.Fatal("expected single-chunk upload to use bucket.Compose fast path")
	}

	// 3. MountBlob cross-repo without copying blob bytes.
	if _, err := r.MountBlob(ctx, "team/app", "team/other", singleDigest); err != nil {
		t.Fatalf("MountBlob: %v", err)
	}
	if _, err := r.ResolveBlob(ctx, "team/other", singleDigest); err != nil {
		t.Fatalf("ResolveBlob mounted: %v", err)
	}

	// 4. Presigned GET redirect through ociserver.New.
	ociHandler, err := ociserver.New(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v2/team/app/blobs/"+wantDigest.String(), nil)
	rec := httptest.NewRecorder()
	ociHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("GET blob status = %d; want 307 (body=%s)", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "cairn/blobs/sha256/"+wantDigest.Encoded()) || !strings.Contains(loc, "X-Goog-Signature=") {
		t.Fatalf("unexpected redirect Location: %q", loc)
	}

	// 5. Concurrent IfNoneMatch CAS race on tag creation (1 winner, 9 PreconditionFailed).
	indexBytes := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	var wins atomic.Int32
	var conflicts atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.PushManifest(ctx, "team/app", indexBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
				Tags:        []string{"cas-race"},
				IfNoneMatch: "*",
			})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, oci.ErrPreconditionFailed):
				conflicts.Add(1)
			default:
				t.Errorf("unexpected CAS error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 9 {
		t.Fatalf("CAS race results: wins=%d conflicts=%d; want 1 and 9", wins.Load(), conflicts.Load())
	}

	// 6. IfMatch + TagHistory + DeleteTag.
	first := pushArtifact(t, r, "team/app", "application/vnd.example.v1", nil, []byte("v1"), "latest")
	if _, err := r.PushManifest(ctx, "team/app", indexBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
		Tags:    []string{"latest"},
		IfMatch: strconv.Quote("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
	}); !errors.Is(err, oci.ErrPreconditionFailed) {
		t.Fatalf("mismatched IfMatch err = %v; want ErrPreconditionFailed", err)
	}
	if _, err := r.PushManifest(ctx, "team/app", indexBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{
		Tags:    []string{"latest"},
		IfMatch: strconv.Quote(first.Digest.String()),
	}); err != nil {
		t.Fatalf("matching IfMatch failed: %v", err)
	}
	if err := r.DeleteTag(ctx, "team/app", "latest"); err != nil {
		t.Fatalf("DeleteTag: %v", err)
	}
	hist, err := oci.All(r.TagHistory(ctx, "team/app", "latest", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 3 {
		t.Fatalf("len(TagHistory) = %d; want 3", len(hist))
	}
	if hist[0].Annotations[oci.TagHistoryEventAnnotation] != oci.TagHistoryEventDeleted {
		t.Fatalf("newest TagHistory event = %q; want deleted", hist[0].Annotations[oci.TagHistoryEventAnnotation])
	}
}

func TestPostgresCatalogManifestSearchReferrersAndCollation(t *testing.T) {
	r, _ := newTestRegistry(t, nil)
	ctx := t.Context()

	// Punctuation-rich names verify COLLATE "C" matches Go byte order:
	// '-' (0x2d) < '/' (0x2f) < 'a' (0x61).
	pushArtifact(t, r, "a/b", "application/vnd.oci.image.config.v1+json", map[string]string{
		"org.opencontainers.image.title": "Alpha Service",
	}, []byte("p1"), "v1.0", "latest")
	pushArtifact(t, r, "a-b", "application/vnd.ohseeeye.npm.v1", map[string]string{
		"org.ohseeeye.npm.package": "@acme/web",
	}, []byte("p2"), "1.0.0")
	pushArtifact(t, r, "ab", "application/vnd.oci.image.config.v1+json", nil, []byte("p3"), "v2.0")

	repos, err := oci.All(r.Repositories(ctx, ""))
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"a-b", "a/b", "ab"}
	if !slices.Equal(repos, wantOrder) {
		t.Fatalf("Repositories = %v; want %v (C byte order)", repos, wantOrder)
	}

	// Catalog search with prefix, query, artifact types, annotations.
	sums, err := oci.All(r.Catalog(ctx, &storage.CatalogParameters{
		ArtifactTypes: []string{"application/vnd.ohseeeye.npm.v1"},
	}))
	if err != nil || len(sums) != 1 || sums[0].Name != "a-b" {
		t.Fatalf("Catalog(artifactType) = %+v, %v", sums, err)
	}
	sums, err = oci.All(r.Catalog(ctx, &storage.CatalogParameters{Query: "alpha"}))
	if err != nil || len(sums) != 1 || sums[0].Name != "a/b" {
		t.Fatalf("Catalog(query=alpha) = %+v, %v", sums, err)
	}

	// Referrers + ManifestSearch.
	base := pushArtifact(t, r, "ref/app", "application/vnd.oci.image.config.v1+json", nil, []byte("base"), "v1")
	cfgBytes := []byte(`{}`)
	cfgDesc := oci.Descriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: ocidigest.FromBytes(cfgBytes), Size: int64(len(cfgBytes))}
	refManifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  "application/vnd.example.sbom.v1",
		Config:        &cfgDesc,
		Subject:       &base.Descriptor,
		Annotations:   map[string]string{"org.example.tool": "syft"},
	}
	refRaw, _ := json.Marshal(refManifest)
	if _, err := r.PushManifest(ctx, "ref/app", refRaw, oci.MediaTypeImageManifest, nil); err != nil {
		t.Fatalf("PushManifest(referrer): %v", err)
	}
	refs, err := oci.All(r.Referrers(ctx, "ref/app", base.Digest, &oci.ReferrersParameters{ArtifactType: "application/vnd.example.sbom.v1"}))
	if err != nil || len(refs) != 1 || refs[0].Annotations["org.example.tool"] != "syft" {
		t.Fatalf("Referrers = %+v, %v", refs, err)
	}

	tagged := true
	ms, err := oci.All(r.Manifests(ctx, "ref/app", &storage.ManifestSearchParameters{Tagged: &tagged, TagPrefix: "v"}))
	if err != nil || len(ms) != 1 || ms[0].Digest != base.Digest {
		t.Fatalf("Manifests(tagged, prefix=v) = %+v, %v", ms, err)
	}
}

func TestPostgresForgeStoresLabelsKeysPRsCI(t *testing.T) {
	r, _ := newTestRegistry(t, nil)
	ctx := t.Context()

	// Labels
	if err := r.SetLabels(ctx, "acme/app", map[string]string{"visibility": "public", "team": "core"}); err != nil {
		t.Fatal(err)
	}
	lbls, err := r.GetLabels(ctx, "acme/app")
	if err != nil || lbls["visibility"] != "public" || lbls["team"] != "core" {
		t.Fatalf("GetLabels = %v, %v", lbls, err)
	}
	if err := r.DeleteLabel(ctx, "acme/app", "team"); err != nil {
		t.Fatal(err)
	}
	all, err := r.AllLabels(ctx)
	if err != nil || len(all["acme/app"]) != 1 {
		t.Fatalf("AllLabels = %v, %v", all, err)
	}

	// User keys (namespace scoped + unique fingerprint enforcement)
	nsCtx := storage.WithNamespace(ctx, "tenant-a")
	k1, err := r.AddUserKey(nsCtx, storage.UserKey{
		ID: "k1", Username: "alice", Kind: storage.UserKeyKindSSH,
		Name: "laptop", Fingerprint: "SHA256:abc", PublicKey: "ssh-ed25519 AAAA",
	})
	if err != nil || k1.Namespace != "tenant-a" {
		t.Fatalf("AddUserKey: %+v, %v", k1, err)
	}
	if _, err := r.AddUserKey(nsCtx, storage.UserKey{
		ID: "k2", Username: "bob", Kind: storage.UserKeyKindSSH,
		Name: "dup", Fingerprint: "SHA256:abc", PublicKey: "ssh-ed25519 AAAA",
	}); !errors.Is(err, storage.ErrDuplicateUserKey) {
		t.Fatalf("duplicate key err = %v; want ErrDuplicateUserKey", err)
	}
	keys, err := r.ListUserKeys(nsCtx, "alice")
	if err != nil || len(keys) != 1 || keys[0].ID != "k1" {
		t.Fatalf("ListUserKeys = %+v, %v", keys, err)
	}
	if err := r.DeleteUserKey(nsCtx, "alice", "k1"); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteUserKey(nsCtx, "alice", "k1"); !errors.Is(err, storage.ErrUserKeyNotFound) {
		t.Fatalf("DeleteUserKey missing err = %v; want ErrUserKeyNotFound", err)
	}

	// Pull requests (concurrent sequential numbering + comments)
	var wg sync.WaitGroup
	prNums := make(chan int, 5)
	for i := range 5 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			created, err := r.CreatePullRequest(ctx, storage.PullRequest{
				Repo: "acme/app/git", Title: fmt.Sprintf("PR %d", i), Author: "alice",
				SourceBranch: fmt.Sprintf("feat-%d", i), TargetBranch: "main",
				BaseSHA: "aaa", HeadSHA: "bbb",
			})
			if err != nil {
				t.Errorf("CreatePullRequest: %v", err)
				return
			}
			prNums <- created.Number
		}(i)
	}
	wg.Wait()
	close(prNums)
	var nums []int
	for n := range prNums {
		nums = append(nums, n)
	}
	slices.Sort(nums)
	if !slices.Equal(nums, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("concurrent PR numbers = %v; want [1 2 3 4 5]", nums)
	}
	if _, err := r.AddPRComment(ctx, storage.PRComment{
		ID: "c1", Repo: "acme/app/git", PRNumber: 1, Author: "bob", Body: "LGTM",
	}); err != nil {
		t.Fatal(err)
	}
	comments, err := r.ListPRComments(ctx, "acme/app/git", 1)
	if err != nil || len(comments) != 1 || comments[0].Body != "LGTM" {
		t.Fatalf("ListPRComments = %+v, %v", comments, err)
	}

	// CI runs & jobs (job insertion order preserved via seq + FailIncompleteCIRuns)
	run, err := r.CreateCIRun(ctx, storage.CIRun{
		ID: "run-1", Repo: "acme/app/git", Event: storage.CIEventPush,
		Ref: "refs/heads/main", RefName: "main", CommitSHA: "deadbeef",
		Status: storage.CIStatusRunning,
	}, []storage.CIJob{
		{Name: "z-build", Status: storage.CIStatusRunning},
		{Name: "a-test", Status: storage.CIStatusQueued},
		{Name: "m-publish", Status: storage.CIStatusQueued},
	})
	if err != nil || run.Number != 1 {
		t.Fatalf("CreateCIRun: %+v, %v", run, err)
	}
	gotRun, jobs, err := r.GetCIRun(ctx, "acme/app/git", 1)
	if err != nil || gotRun.ID != "run-1" || len(jobs) != 3 {
		t.Fatalf("GetCIRun = %+v, %+v, %v", gotRun, jobs, err)
	}
	if jobs[0].Name != "z-build" || jobs[1].Name != "a-test" || jobs[2].Name != "m-publish" {
		t.Fatalf("CI jobs order not preserved: %+v", jobs)
	}
	failedCount, err := r.FailIncompleteCIRuns(ctx, "instance preempted")
	if err != nil || failedCount != 1 {
		t.Fatalf("FailIncompleteCIRuns = (%d, %v); want (1, nil)", failedCount, err)
	}
	latest, err := r.LatestCIRunForCommit(ctx, "acme/app/git", "deadbeef")
	if err != nil || latest == nil || latest.Status != storage.CIStatusFailed {
		t.Fatalf("LatestCIRunForCommit = %+v, %v", latest, err)
	}
}

func TestPostgresGCAndRepositoryLifecycle(t *testing.T) {
	r, bucket := newTestRegistry(t, &Options{Prefix: "gc"})
	ctx := t.Context()

	// Pre-created hosted repo should survive GC even when empty.
	if err := r.CreateRepository(ctx, "hosted/empty"); err != nil {
		t.Fatalf("CreateRepository: %v", err)
	}
	if err := r.CreateRepository(ctx, "hosted/empty"); !errors.Is(err, storage.ErrRepoExists) {
		t.Fatalf("duplicate CreateRepository err = %v; want ErrRepoExists", err)
	}

	// Push an image, then untag it so its manifest + unique blob become garbage.
	pushArtifact(t, r, "gc/app", "application/vnd.example.v1", nil, []byte("reclaimable-layer-bytes"), "v1")
	if err := r.DeleteTag(ctx, "gc/app", "v1"); err != nil {
		t.Fatal(err)
	}

	// Start an abandoned chunked upload so its session + chunk object are reaped.
	uw, err := r.PushBlobChunked(ctx, "gc/app", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uw.Write([]byte("abandoned-chunk")); err != nil {
		t.Fatal(err)
	}
	_ = uw.Close()

	// DryRun must not delete anything from Postgres or bucket.
	beforeCount := bucket.count()
	dryStats, err := r.GC(ctx, storage.GCOptions{GracePeriod: 0, DryRun: true})
	if err != nil {
		t.Fatalf("GC(DryRun): %v", err)
	}
	if dryStats.ManifestsDeleted != 1 || dryStats.UploadsDeleted != 1 || dryStats.BlobsDeleted == 0 || dryStats.ReposDeleted != 1 {
		t.Fatalf("unexpected DryRun stats: %+v", dryStats)
	}
	if bucket.count() != beforeCount {
		t.Fatalf("DryRun modified bucket: before=%d after=%d", beforeCount, bucket.count())
	}

	// Real sweep reclaims manifests, blobs, upload chunks, and empty repo — but keeps hosted/empty.
	stats, err := r.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if stats.ManifestsDeleted != 1 || stats.UploadsDeleted != 1 || stats.BlobsDeleted == 0 || stats.ReposDeleted != 1 {
		t.Fatalf("unexpected GC stats: %+v", stats)
	}
	if bucket.count() != 0 {
		t.Fatalf("expected all dead blobs and chunks deleted from bucket, remaining=%d", bucket.count())
	}
	repos, err := oci.All(r.Repositories(ctx, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(repos, []string{"hosted/empty"}) {
		t.Fatalf("remaining repos = %v; want [hosted/empty]", repos)
	}

	// DeleteRepository removes hosted/empty cleanly.
	if err := r.DeleteRepository(ctx, "hosted/empty"); err != nil {
		t.Fatalf("DeleteRepository: %v", err)
	}
	repos, err = oci.All(r.Repositories(ctx, ""))
	if err != nil || len(repos) != 0 {
		t.Fatalf("remaining repos after DeleteRepository = %v, %v", repos, err)
	}
}

func TestPostgresGCReachabilityIndexReferrersAndSparseView(t *testing.T) {
	r, _ := newTestRegistry(t, &Options{Prefix: "dag"})
	ctx := t.Context()

	// Create child manifest (untagged), attach it to a tagged index, and attach
	// an untagged OCI 1.1 referrer to the child manifest. Both child and referrer
	// must survive GC because they are reachable from the tagged index.
	child := pushArtifact(t, r, "dag/app", "application/vnd.oci.image.config.v1+json", nil, []byte("child-layer"))
	indexBytes, err := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageIndex,
		Manifests:     []oci.Descriptor{child.Descriptor},
	})
	if err != nil {
		t.Fatal(err)
	}
	idx, err := r.PushManifest(ctx, "dag/app", indexBytes, oci.MediaTypeImageIndex, &oci.PushManifestParameters{Tags: []string{"v1"}})
	if err != nil {
		t.Fatalf("PushManifest(index): %v", err)
	}
	cfgBytes := []byte(`{}`)
	cfgDesc := oci.Descriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: ocidigest.FromBytes(cfgBytes), Size: int64(len(cfgBytes))}
	refBytes, err := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  "application/vnd.example.sig.v1",
		Config:        &cfgDesc,
		Subject:       &child.Descriptor,
	})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := r.PushManifest(ctx, "dag/app", refBytes, oci.MediaTypeImageManifest, nil)
	if err != nil {
		t.Fatalf("PushManifest(referrer): %v", err)
	}

	// Deleting referenced child manifest must be denied on strict view.
	if err := r.DeleteManifest(ctx, "dag/app", child.Digest); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("DeleteManifest(referenced child) err = %v; want ErrDenied", err)
	}

	// GC with GracePeriod=0 must preserve index, child, and child's referrer.
	stats, err := r.GC(ctx, storage.GCOptions{GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if stats.ManifestsDeleted != 0 || stats.BlobsDeleted != 0 {
		t.Fatalf("GC unexpectedly reclaimed reachable DAG objects: %+v", stats)
	}
	if _, err := r.ResolveManifest(ctx, "dag/app", idx.Digest); err != nil {
		t.Fatalf("index lost: %v", err)
	}
	if _, err := r.ResolveManifest(ctx, "dag/app", child.Digest); err != nil {
		t.Fatalf("child lost: %v", err)
	}
	if _, err := r.ResolveManifest(ctx, "dag/app", ref.Digest); err != nil {
		t.Fatalf("referrer lost: %v", err)
	}

	// SparseView allows pushing a manifest with missing child blobs.
	sparse := r.SparseView()
	missingLayer := oci.Descriptor{
		MediaType: "application/octet-stream",
		Digest:    ocidigest.FromBytes([]byte("not-pushed")),
		Size:      10,
	}
	sparseManifest, _ := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{missingLayer},
	})
	if _, err := sparse.PushManifest(ctx, "dag/sparse", sparseManifest, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{"cached"}}); err != nil {
		t.Fatalf("SparseView.PushManifest failed: %v", err)
	}
}
