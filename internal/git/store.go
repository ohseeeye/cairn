// Package git implements OCI-backed Git repository hosting for Cairn with a
// transport-agnostic Smart Protocol (v1 + v2) engine and Smart HTTP handler.
//
// Each Git repository is stored in OCI at <repo>/git with:
//   - Immutable self-contained .pack and .idx layers
//   - A single mutable _refs manifest whose config JSON holds HEAD, refs, and
//     the ordered list of active packs, updated atomically via OCI CAS (IfMatch)
//     so multiple stateless Cairn nodes share SQLite or S3 storage safely.
package git

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/format/idxfile"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the OCI repository suffix (<repo>/git) and URL prefix (/git/).
	ModuleName = "git"

	// ArtifactType identifies Git repository manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.git.v1"

	// MediaTypeRefs is the config media type for the per-repo _refs state.
	MediaTypeRefs = "application/vnd.ohseeeye.git.refs.v1+json"
	// MediaTypePack is the layer media type for a self-contained Git .pack file.
	MediaTypePack = "application/vnd.ohseeeye.git.pack.v1"
	// MediaTypeIdx is the layer media type for a Git .idx v2 pack index file.
	MediaTypeIdx = "application/vnd.ohseeeye.git.idx.v1"
	// MediaTypeBundle is the layer media type for a pre-built Git v2 bundle
	// served via Protocol v2 bundle-uri (with S3 presigned redirects on ocis3).
	MediaTypeBundle = "application/vnd.ohseeeye.git.bundle.v1"

	// AnnotationRepo stores the canonical Git repository path (e.g. "acme/app").
	AnnotationRepo = "org.ohseeeye.git.repo"
	// AnnotationHead stores the symbolic HEAD target (e.g. "refs/heads/main").
	AnnotationHead = "org.ohseeeye.git.head"

	refsTag                    = "_refs"
	maxPackBytes               = 512 << 20 // 512 MiB client push cap
	maxThinPackInflatedBytes   = 1 << 30   // 1 GiB inflated object cap during thin-pack resolution
	largeObjectThreshold       = 4 << 20   // 4 MiB threshold for lazy FSObject streaming
	maxCASRetries              = 10
	defaultCompactionThreshold = 10 // L0 packs before tiered compaction
	maxCachedIndexes           = 512
	defaultPackWindow          = uint(10)
)

var (
	// ErrRepoExists is returned by [Store.CreateRepo] when a Git repository already exists.
	ErrRepoExists = errors.New("git repository already exists")
	// ErrRepoNotFound is returned when an operation targets a nonexistent Git repository.
	ErrRepoNotFound = errors.New("git repository not found")
	// ErrRefNotFound is returned when an operation targets a nonexistent branch or tag.
	ErrRefNotFound = errors.New("git ref not found")
	// ErrDeleteDefaultBranch is returned when attempting to delete the repository's default branch.
	ErrDeleteDefaultBranch = errors.New("cannot delete the default branch")
	// ErrInvalidRefName is returned when a branch or ref name fails validation.
	ErrInvalidRefName = errors.New("invalid git ref name")
)

// IsValidBranchName reports whether name is a safe short Git branch name
// (for example "main" or "feature/ui", without a "refs/heads/" prefix).
func IsValidBranchName(name string) bool {
	if name == "" || len(name) > 200 || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.HasPrefix(name, "-") {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "//") || strings.Contains(name, "@{") || strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".") {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if c <= 0x20 || c == 0x7f || c == '~' || c == '^' || c == ':' || c == '?' || c == '*' || c == '[' || c == '\\' {
			return false
		}
	}
	for seg := range strings.SplitSeq(name, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

// PackEntry describes one self-contained packfile + v2 index pair stored in OCI.
// Level implements LSM-tree tiering: 0 = fresh push pack (L0), 1 = compacted
// delta pack (L1), 2 = compacted base pack (L2, paired with RepoState.Bundle).
type PackEntry struct {
	PackDigest  oci.Digest `json:"pack_digest"`
	PackSize    int64      `json:"pack_size"`
	IdxDigest   oci.Digest `json:"idx_digest"`
	IdxSize     int64      `json:"idx_size"`
	Checksum    string     `json:"checksum"`
	ObjectCount uint32     `json:"object_count"`
	Level       int        `json:"level,omitempty"`
	CreatedAt   string     `json:"created_at,omitempty"`
}

// BundleEntry describes a pre-built Git v2 bundle blob generated alongside an
// L2 base pack for Protocol v2 bundle-uri clone offloading.
type BundleEntry struct {
	Digest        oci.Digest `json:"digest"`
	Size          int64      `json:"size"`
	CreationToken int64      `json:"creation_token"`
	CreatedAt     string     `json:"created_at,omitempty"`
}

// RepoState is the authoritative repository state persisted in the _refs
// manifest config blob.
type RepoState struct {
	Name         string            `json:"name"`
	ObjectFormat string            `json:"object_format"`
	Head         string            `json:"head"`
	Refs         map[string]string `json:"refs"`
	Packs        []PackEntry       `json:"packs"`
	Bundle       *BundleEntry      `json:"bundle,omitempty"`
}

func newEmptyRepoState(name string) *RepoState {
	return &RepoState{
		Name:         name,
		ObjectFormat: "sha1",
		Head:         "refs/heads/main",
		Refs:         make(map[string]string),
	}
}

func (s *RepoState) clone() *RepoState {
	cp := &RepoState{
		Name:         s.Name,
		ObjectFormat: s.ObjectFormat,
		Head:         s.Head,
		Refs:         make(map[string]string, len(s.Refs)),
		Packs:        append([]PackEntry(nil), s.Packs...),
	}
	if s.Bundle != nil {
		b := *s.Bundle
		cp.Bundle = &b
	}
	for k, v := range s.Refs {
		cp.Refs[k] = v
	}
	return cp
}

// RepoForGit validates a Git repository path (for example "acme/app" or
// "acme/app.git") and returns its canonical display name ("acme/app") and OCI
// repository name ("acme/app/git").
func RepoForGit(raw string) (cleanName string, ociRepo string, err error) {
	s := strings.Trim(strings.TrimSpace(raw), "/")
	s = strings.TrimSuffix(s, ".git")
	if s == "" {
		return "", "", errors.New("git repository path must not be empty")
	}
	parts := strings.Split(s, "/")
	if len(parts) > 8 {
		return "", "", fmt.Errorf("git repository path %q has too many path segments", raw)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") || strings.HasPrefix(seg, "-") {
			return "", "", fmt.Errorf("invalid git repository segment %q", seg)
		}
		for i := range len(seg) {
			c := seg[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
				continue
			}
			return "", "", fmt.Errorf("invalid character %q in git repository path %q", c, raw)
		}
	}
	cleanName = strings.Join(parts, "/")
	lower := strings.ToLower(cleanName)
	candidate := lower + "/" + ModuleName
	if ociref.IsValidRepository(candidate) && len(candidate) <= 255 {
		return cleanName, candidate, nil
	}
	sanitized := make([]string, len(parts))
	for i, seg := range parts {
		p := packages.SanitizeOCISegment(strings.ToLower(seg))
		if p == "" {
			p = "repo"
		}
		sanitized[i] = p
	}
	sum := sha256.Sum256([]byte(lower))
	sanitized[len(sanitized)-1] += "-h" + hex.EncodeToString(sum[:4])
	candidate = strings.Join(sanitized, "/") + "/" + ModuleName
	if !ociref.IsValidRepository(candidate) || len(candidate) > 255 {
		return "", "", fmt.Errorf("git repository %q cannot be mapped to a valid OCI repository", raw)
	}
	return cleanName, candidate, nil
}

// RepoFromOCI extracts a default display name from an OCI repo suffixed with "/git".
func RepoFromOCI(ociRepo string) (string, bool) {
	name, ok := strings.CutSuffix(ociRepo, "/"+ModuleName)
	if !ok || name == "" {
		return "", false
	}
	return name, true
}

// Store manages OCI-backed Git repository state, packfile ingestion, object
// reading, and compaction.
type Store struct {
	reg                 oci.Registry
	compactionThreshold int

	idxMu    sync.RWMutex
	idxCache map[oci.Digest][]byte

	compactMu      sync.Mutex
	compactRunning map[string]bool
	compactPending map[string]bool
	compactWG      sync.WaitGroup
	closed         bool
}

// NewStore creates an OCI-backed Git store.
func NewStore(reg oci.Registry) *Store {
	return &Store{
		reg:                 reg,
		compactionThreshold: defaultCompactionThreshold,
		idxCache:            make(map[oci.Digest][]byte),
		compactRunning:      make(map[string]bool),
		compactPending:      make(map[string]bool),
	}
}

// WaitCompaction blocks until all currently scheduled background compactions
// finish.
func (s *Store) WaitCompaction() {
	s.compactWG.Wait()
}

// Close stops scheduling new background compactions and waits for any in-flight
// compactions to complete cleanly before storage backends are closed.
func (s *Store) Close() {
	s.compactMu.Lock()
	s.closed = true
	clear(s.compactPending)
	s.compactMu.Unlock()
	s.compactWG.Wait()
}

// SetCompactionThreshold sets the pack count at which automatic compaction runs
// after a push (zero disables auto-compaction).
func (s *Store) SetCompactionThreshold(n int) {
	s.compactionThreshold = n
}

// LoadState reads the current _refs manifest state and its manifest digest.
// If the repository does not exist yet, it returns (nil, "", nil).
func (s *Store) LoadState(ctx context.Context, ociRepo string) (*RepoState, oci.Digest, error) {
	mr, err := s.reg.GetTag(ctx, ociRepo, refsTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	manifestDigest := mr.Descriptor().Digest
	manifestBytes, readErr := storage.ReadAllBounded(mr, 4<<20)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Config == nil {
		return nil, "", fmt.Errorf("git: corrupt _refs manifest for %s", ociRepo)
	}
	br, err := s.reg.GetBlob(ctx, ociRepo, manifest.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgBytes, readErr := storage.ReadAllBounded(br, 16<<20)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var st RepoState
	if err := json.Unmarshal(cfgBytes, &st); err != nil {
		return nil, "", err
	}
	if st.Refs == nil {
		st.Refs = make(map[string]string)
	}
	if st.ObjectFormat == "" {
		st.ObjectFormat = "sha1"
	}
	return &st, manifestDigest, nil
}

// UpdateState atomically mutates the repository's _refs state using OCI CAS
// (IfMatch) with retries on concurrent updates.
func (s *Store) UpdateState(ctx context.Context, ociRepo, displayName string, mutate func(*RepoState) error) (*RepoState, error) {
	for range maxCASRetries {
		cur, curDigest, err := s.LoadState(ctx, ociRepo)
		if err != nil {
			return nil, err
		}
		var next *RepoState
		if cur == nil {
			next = newEmptyRepoState(displayName)
		} else {
			next = cur.clone()
			if next.Name == "" {
				next.Name = displayName
			}
		}
		if err := mutate(next); err != nil {
			return nil, err
		}
		if err := s.commitState(ctx, ociRepo, next, curDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				continue // CAS conflict (including concurrent initial create); retry with latest state
			}
			return nil, err
		}
		return next, nil
	}
	return nil, errors.New("git: too many concurrent updates to repository refs")
}

// CreateRepo initializes a new empty Git repository at ociRepo with the given
// default branch (defaulting to "main"). Returns [ErrRepoExists] if the
// repository already exists.
func (s *Store) CreateRepo(ctx context.Context, ociRepo, displayName, defaultBranch string) (*RepoState, error) {
	branch := strings.TrimPrefix(strings.TrimSpace(defaultBranch), "refs/heads/")
	if branch == "" {
		branch = "main"
	}
	if !IsValidBranchName(branch) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRefName, defaultBranch)
	}
	cur, _, err := s.LoadState(ctx, ociRepo)
	if err != nil {
		return nil, err
	}
	if cur != nil {
		return nil, ErrRepoExists
	}
	st := newEmptyRepoState(displayName)
	st.Head = "refs/heads/" + branch
	if err := s.commitState(ctx, ociRepo, st, ""); err != nil {
		if errors.Is(err, oci.ErrPreconditionFailed) {
			return nil, ErrRepoExists
		}
		return nil, err
	}
	return st, nil
}

// SetDefaultBranch updates the repository's symbolic HEAD to refs/heads/<branch>.
// For non-empty repositories, refs/heads/<branch> must already exist.
func (s *Store) SetDefaultBranch(ctx context.Context, ociRepo, branch string) (*RepoState, error) {
	branch = strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if !IsValidBranchName(branch) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRefName, branch)
	}
	fullRef := "refs/heads/" + branch
	cur, _, err := s.LoadState(ctx, ociRepo)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrRepoNotFound
	}
	return s.UpdateState(ctx, ociRepo, cur.Name, func(st *RepoState) error {
		if len(st.Refs) > 0 {
			if _, ok := st.Refs[fullRef]; !ok {
				return ErrRefNotFound
			}
		}
		st.Head = fullRef
		return nil
	})
}

// DeleteRef removes a branch (refs/heads/...) or tag (refs/tags/...) from the
// repository. Refuses to delete the current default branch ([ErrDeleteDefaultBranch]).
func (s *Store) DeleteRef(ctx context.Context, ociRepo, fullRef string) (*RepoState, error) {
	fullRef = strings.TrimSpace(fullRef)
	if !strings.HasPrefix(fullRef, "refs/heads/") && !strings.HasPrefix(fullRef, "refs/tags/") {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRefName, fullRef)
	}
	cur, _, err := s.LoadState(ctx, ociRepo)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrRepoNotFound
	}
	return s.UpdateState(ctx, ociRepo, cur.Name, func(st *RepoState) error {
		if fullRef == st.Head {
			return ErrDeleteDefaultBranch
		}
		if _, ok := st.Refs[fullRef]; !ok {
			return ErrRefNotFound
		}
		delete(st.Refs, fullRef)
		return nil
	})
}

// DeleteRepo removes the Git repository from storage so it is no longer served
// or listed; unreferenced pack/idx/manifest blobs are reclaimed by GC.
func (s *Store) DeleteRepo(ctx context.Context, ociRepo string) error {
	cur, _, err := s.LoadState(ctx, ociRepo)
	if err != nil {
		return err
	}
	if cur == nil {
		return ErrRepoNotFound
	}
	return storage.DeleteRepository(ctx, s.reg, ociRepo)
}

func (s *Store) commitState(ctx context.Context, ociRepo string, st *RepoState, prevDigest oci.Digest) error {
	cfgBytes, err := json.Marshal(st)
	if err != nil {
		return err
	}
	cfgDesc, err := packages.PushBytesBlob(ctx, s.reg, ociRepo, MediaTypeRefs, cfgBytes)
	if err != nil {
		return err
	}

	// Reference every active .pack, .idx, and optional .bundle blob in Layers
	// so OCI referential integrity and GC preserve all live artifacts.
	seenLayer := make(map[oci.Digest]bool, len(st.Packs)*2+1)
	layers := make([]oci.Descriptor, 0, len(st.Packs)*2+1)
	for _, p := range st.Packs {
		if !seenLayer[p.PackDigest] {
			seenLayer[p.PackDigest] = true
			layers = append(layers, oci.Descriptor{
				MediaType: MediaTypePack,
				Digest:    p.PackDigest,
				Size:      p.PackSize,
			})
		}
		if !seenLayer[p.IdxDigest] {
			seenLayer[p.IdxDigest] = true
			layers = append(layers, oci.Descriptor{
				MediaType: MediaTypeIdx,
				Digest:    p.IdxDigest,
				Size:      p.IdxSize,
			})
		}
	}
	if st.Bundle != nil && st.Bundle.Digest != "" && !seenLayer[st.Bundle.Digest] {
		seenLayer[st.Bundle.Digest] = true
		layers = append(layers, oci.Descriptor{
			MediaType: MediaTypeBundle,
			Digest:    st.Bundle.Digest,
			Size:      st.Bundle.Size,
		})
	}

	ann := map[string]string{
		"org.opencontainers.image.title": st.Name,
		AnnotationRepo:                   st.Name,
		AnnotationHead:                   st.Head,
	}
	if oid := st.Refs[st.Head]; len(oid) >= 7 {
		branch := strings.TrimPrefix(st.Head, "refs/heads/")
		ann["org.opencontainers.image.version"] = branch + "@" + oid[:7]
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        layers,
		Annotations:   ann,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	_, err = storage.PushManifestCAS(ctx, s.reg, ociRepo, manifestBytes, oci.MediaTypeImageManifest, refsTag, prevDigest)
	return err
}

func (s *Store) loadIndex(ctx context.Context, ociRepo string, idxDigest oci.Digest) (*idxfile.MemoryIndex, error) {
	s.idxMu.RLock()
	raw, ok := s.idxCache[idxDigest]
	s.idxMu.RUnlock()

	if !ok {
		br, err := s.reg.GetBlob(ctx, ociRepo, idxDigest)
		if err != nil {
			return nil, err
		}
		var readErr error
		raw, readErr = io.ReadAll(br)
		_ = br.Close()
		if readErr != nil {
			return nil, readErr
		}
		s.cacheIndexBytes(idxDigest, raw)
	}

	// Decode a fresh MemoryIndex per ObjectStore because go-git's MemoryIndex
	// lazily mutates an internal offset map during FindOffset/FindHash.
	idx := idxfile.NewMemoryIndex()
	if err := idxfile.NewDecoder(bytes.NewReader(raw)).Decode(idx); err != nil {
		return nil, fmt.Errorf("git: decode pack index %s: %w", idxDigest, err)
	}
	return idx, nil
}

func (s *Store) cacheIndexBytes(idxDigest oci.Digest, raw []byte) {
	s.idxMu.Lock()
	if len(s.idxCache) >= maxCachedIndexes {
		clear(s.idxCache)
	}
	s.idxCache[idxDigest] = raw
	s.idxMu.Unlock()
}

// ObjectStore implements go-git's storer.EncodedObjectStorer across a snapshot
// of OCI packfile layers using GetBlobRange.
type ObjectStore struct {
	ctx     context.Context
	store   *Store
	ociRepo string
	packs   []PackEntry
	blobFS  *ociBlobFS

	mu        sync.Mutex
	indexes   []*lockedIndex
	packfiles []*packfile.Packfile
	packLocks []sync.Mutex
	objCache  cache.Object
}

var _ storer.EncodedObjectStorer = (*ObjectStore)(nil)

// OpenObjectStore opens a read-only EncodedObjectStorer over the given packs.
func (s *Store) OpenObjectStore(ctx context.Context, ociRepo string, packs []PackEntry) *ObjectStore {
	snap := append([]PackEntry(nil), packs...)
	return &ObjectStore{
		ctx:       ctx,
		store:     s,
		ociRepo:   ociRepo,
		packs:     snap,
		blobFS:    newOCIBlobFS(ctx, s.reg, ociRepo, snap),
		indexes:   make([]*lockedIndex, len(snap)),
		packfiles: make([]*packfile.Packfile, len(snap)),
		packLocks: make([]sync.Mutex, len(snap)),
		objCache:  cache.NewObjectLRU(8 * cache.MiByte),
	}
}

func (o *ObjectStore) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, pf := range o.packfiles {
		if pf != nil {
			o.packLocks[i].Lock()
			_ = pf.Close()
			o.packLocks[i].Unlock()
			o.packfiles[i] = nil
		}
	}
	return nil
}

func (o *ObjectStore) indexAt(i int) (*lockedIndex, error) {
	o.mu.Lock()
	idx := o.indexes[i]
	o.mu.Unlock()
	if idx != nil {
		return idx, nil
	}
	loaded, err := o.store.loadIndex(o.ctx, o.ociRepo, o.packs[i].IdxDigest)
	if err != nil {
		return nil, err
	}
	wrapped := &lockedIndex{idx: loaded}
	o.mu.Lock()
	if o.indexes[i] == nil {
		o.indexes[i] = wrapped
	} else {
		wrapped = o.indexes[i]
	}
	o.mu.Unlock()
	return wrapped, nil
}

func (o *ObjectStore) packAt(i int) (*packfile.Packfile, error) {
	o.mu.Lock()
	pf := o.packfiles[i]
	o.mu.Unlock()
	if pf != nil {
		return pf, nil
	}
	idx, err := o.indexAt(i)
	if err != nil {
		return nil, err
	}
	pe := o.packs[i]
	bf := newOCIBlobFile(o.ctx, o.store.reg, o.ociRepo, pe.PackDigest, pe.PackSize)
	opened := packfile.NewPackfileWithCache(idx, o.blobFS, bf, o.objCache, largeObjectThreshold)
	o.mu.Lock()
	if o.packfiles[i] == nil {
		o.packfiles[i] = opened
	} else {
		_ = opened.Close()
		opened = o.packfiles[i]
	}
	o.mu.Unlock()
	return opened, nil
}

func (o *ObjectStore) NewEncodedObject() plumbing.EncodedObject {
	return &plumbing.MemoryObject{}
}

func (o *ObjectStore) SetEncodedObject(_ plumbing.EncodedObject) (plumbing.Hash, error) {
	return plumbing.ZeroHash, errors.New("git: OCI object store is read-only")
}

func (o *ObjectStore) AddAlternate(_ string) error {
	return nil
}

func (o *ObjectStore) HasEncodedObject(h plumbing.Hash) error {
	for i := len(o.packs) - 1; i >= 0; i-- {
		idx, err := o.indexAt(i)
		if err != nil {
			return err
		}
		ok, err := idx.Contains(h)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return plumbing.ErrObjectNotFound
}

func (o *ObjectStore) EncodedObjectSize(h plumbing.Hash) (int64, error) {
	for i := len(o.packs) - 1; i >= 0; i-- {
		idx, err := o.indexAt(i)
		if err != nil {
			return 0, err
		}
		off, err := idx.FindOffset(h)
		if err != nil {
			continue
		}
		pf, err := o.packAt(i)
		if err != nil {
			return 0, err
		}
		o.packLocks[i].Lock()
		sz, err := pf.GetSizeByOffset(off)
		o.packLocks[i].Unlock()
		return sz, err
	}
	return 0, plumbing.ErrObjectNotFound
}

func (o *ObjectStore) EncodedObject(t plumbing.ObjectType, h plumbing.Hash) (plumbing.EncodedObject, error) {
	for i := len(o.packs) - 1; i >= 0; i-- {
		idx, err := o.indexAt(i)
		if err != nil {
			return nil, err
		}
		off, err := idx.FindOffset(h)
		if err != nil {
			continue
		}
		pf, err := o.packAt(i)
		if err != nil {
			return nil, err
		}
		o.packLocks[i].Lock()
		obj, err := pf.GetByOffset(off)
		o.packLocks[i].Unlock()
		if err != nil {
			return nil, err
		}
		if t != plumbing.AnyObject && obj.Type() != t {
			return nil, plumbing.ErrObjectNotFound
		}
		return obj, nil
	}
	return nil, plumbing.ErrObjectNotFound
}

func (o *ObjectStore) IterEncodedObjects(t plumbing.ObjectType) (storer.EncodedObjectIter, error) {
	seen := make(map[plumbing.Hash]struct{})
	var hashes []plumbing.Hash
	for i := len(o.packs) - 1; i >= 0; i-- {
		idx, err := o.indexAt(i)
		if err != nil {
			return nil, err
		}
		entries, err := idx.Entries()
		if err != nil {
			return nil, err
		}
		for {
			e, err := entries.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = entries.Close()
				return nil, err
			}
			if _, dup := seen[e.Hash]; dup {
				continue
			}
			seen[e.Hash] = struct{}{}
			hashes = append(hashes, e.Hash)
		}
		_ = entries.Close()
	}
	return storer.NewEncodedObjectLookupIter(o, t, hashes), nil
}

// overlayObjectStore writes new objects into memory while falling back to an
// existing OCI ObjectStore for resolving thin-pack REF_DELTA base objects.
type overlayObjectStore struct {
	base          storer.EncodedObjectStorer
	added         *memory.Storage
	order         []plumbing.Hash
	seen          map[plumbing.Hash]struct{}
	inflatedBytes int64
	maxInflated   int64
}

func newOverlayObjectStore(base storer.EncodedObjectStorer) *overlayObjectStore {
	return &overlayObjectStore{
		base:        base,
		added:       memory.NewStorage(),
		seen:        make(map[plumbing.Hash]struct{}),
		maxInflated: maxThinPackInflatedBytes,
	}
}

func (o *overlayObjectStore) NewEncodedObject() plumbing.EncodedObject {
	return &plumbing.MemoryObject{}
}

func (o *overlayObjectStore) SetEncodedObject(obj plumbing.EncodedObject) (plumbing.Hash, error) {
	if sz := obj.Size(); sz > 0 {
		o.inflatedBytes += sz
		if o.maxInflated > 0 && o.inflatedBytes > o.maxInflated {
			return plumbing.ZeroHash, fmt.Errorf("git: thin pack inflated size exceeds %d bytes", o.maxInflated)
		}
	}
	h, err := o.added.SetEncodedObject(obj)
	if err != nil {
		return plumbing.ZeroHash, err
	}
	if _, ok := o.seen[h]; !ok {
		o.seen[h] = struct{}{}
		o.order = append(o.order, h)
	}
	return h, nil
}

func (o *overlayObjectStore) AddAlternate(_ string) error {
	return nil
}

func (o *overlayObjectStore) HasEncodedObject(h plumbing.Hash) error {
	if err := o.added.HasEncodedObject(h); err == nil {
		return nil
	}
	if o.base != nil {
		return o.base.HasEncodedObject(h)
	}
	return plumbing.ErrObjectNotFound
}

func (o *overlayObjectStore) EncodedObjectSize(h plumbing.Hash) (int64, error) {
	if sz, err := o.added.EncodedObjectSize(h); err == nil {
		return sz, nil
	}
	if o.base != nil {
		return o.base.EncodedObjectSize(h)
	}
	return 0, plumbing.ErrObjectNotFound
}

func (o *overlayObjectStore) EncodedObject(t plumbing.ObjectType, h plumbing.Hash) (plumbing.EncodedObject, error) {
	if obj, err := o.added.EncodedObject(t, h); err == nil {
		return obj, nil
	}
	if o.base != nil {
		return o.base.EncodedObject(t, h)
	}
	return nil, plumbing.ErrObjectNotFound
}

func (o *overlayObjectStore) IterEncodedObjects(t plumbing.ObjectType) (storer.EncodedObjectIter, error) {
	return o.added.IterEncodedObjects(t)
}

// IngestPack streams an incoming Git packfile from r directly into OCI storage,
// validates its objects and checksum, builds a v2 .idx blob, and returns the
// resulting self-contained PackEntry. Thin packs (with external REF_DELTA bases
// in existing) are automatically resolved and re-encoded as self-contained
// OFS_DELTA packs so every pack stored in OCI is independently readable.
//
// If the incoming packfile contains zero objects, IngestPack returns (nil, nil).
func (s *Store) IngestPack(ctx context.Context, ociRepo string, r io.Reader, existing *ObjectStore) (*PackEntry, error) {
	streamed, err := packages.StreamBlob(ctx, s.reg, ociRepo, r, packages.StreamOptions{
		MaxBytes:  maxPackBytes,
		MediaType: MediaTypePack,
	})
	if err != nil {
		return nil, err
	}
	if streamed.Size == 0 {
		return nil, nil
	}

	blobFile := newOCIBlobFile(ctx, s.reg, ociRepo, streamed.Descriptor.Digest, streamed.Size)

	// Fast path: parse directly off the streamed OCI blob with storage=nil.
	// Self-contained packs succeed with minimal memory and zero re-encoding.
	idxWriter := &idxfile.Writer{}
	parser, err := packfile.NewParser(packfile.NewScanner(blobFile), idxWriter)
	if err != nil {
		return nil, err
	}
	checksum, parseErr := parser.Parse()
	if parseErr == nil {
		idx, err := idxWriter.Index()
		if err != nil {
			return nil, err
		}
		count, err := idx.Count()
		if err != nil {
			return nil, err
		}
		if count == 0 {
			return nil, nil
		}
		return s.finalizePackEntry(ctx, ociRepo, streamed.Descriptor.Digest, streamed.Size, checksum, uint32(count), idx)
	}

	if errors.Is(parseErr, packfile.ErrEmptyPackfile) {
		return nil, nil
	}
	if !errors.Is(parseErr, packfile.ErrReferenceDeltaNotFound) || existing == nil {
		return nil, fmt.Errorf("invalid packfile: %w", parseErr)
	}

	// Thin pack path: resolve external REF_DELTA bases against existing packs
	// and re-encode the newly pushed objects into a self-contained OFS_DELTA pack.
	if _, err := blobFile.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	overlay := newOverlayObjectStore(existing)
	thinParser, err := packfile.NewParserWithStorage(packfile.NewScanner(blobFile), overlay)
	if err != nil {
		return nil, err
	}
	if _, err := thinParser.Parse(); err != nil {
		return nil, fmt.Errorf("resolve thin pack: %w", err)
	}
	if len(overlay.order) == 0 {
		return nil, nil
	}

	entry, err := s.encodeAndStorePack(ctx, ociRepo, overlay.added, overlay.order, maxPackBytes)
	if err != nil {
		return nil, err
	}
	// Clean up raw thin-pack blob if not referenced by any existing pack.
	if !packDigestReferenced(existing.packs, streamed.Descriptor.Digest) {
		_ = s.reg.DeleteBlob(context.WithoutCancel(ctx), ociRepo, streamed.Descriptor.Digest)
	}
	return entry, nil
}

func packDigestReferenced(packs []PackEntry, d oci.Digest) bool {
	for _, p := range packs {
		if p.PackDigest == d || p.IdxDigest == d {
			return true
		}
	}
	return false
}

func (s *Store) finalizePackEntry(
	ctx context.Context,
	ociRepo string,
	packDigest oci.Digest,
	packSize int64,
	checksum plumbing.Hash,
	count uint32,
	idx *idxfile.MemoryIndex,
) (*PackEntry, error) {
	var idxBuf bytes.Buffer
	if _, err := idxfile.NewEncoder(&idxBuf).Encode(idx); err != nil {
		return nil, fmt.Errorf("git: encode pack index: %w", err)
	}
	idxBytes := idxBuf.Bytes()
	idxDesc, err := packages.PushBytesBlob(ctx, s.reg, ociRepo, MediaTypeIdx, idxBytes)
	if err != nil {
		return nil, err
	}
	s.cacheIndexBytes(idxDesc.Digest, idxBytes)
	return &PackEntry{
		PackDigest:  packDigest,
		PackSize:    packSize,
		IdxDigest:   idxDesc.Digest,
		IdxSize:     idxDesc.Size,
		Checksum:    checksum.String(),
		ObjectCount: count,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (s *Store) encodeAndStorePack(
	ctx context.Context,
	ociRepo string,
	objStore storer.EncodedObjectStorer,
	hashes []plumbing.Hash,
	maxBytes int64,
) (*PackEntry, error) {
	pr, pw := io.Pipe()
	type encodeResult struct {
		checksum plumbing.Hash
		err      error
	}
	resCh := make(chan encodeResult, 1)
	go func() {
		enc := packfile.NewEncoder(pw, objStore, false /* OFS_DELTA */)
		sum, err := enc.Encode(hashes, defaultPackWindow)
		if err != nil {
			_ = pw.CloseWithError(err)
			resCh <- encodeResult{err: err}
			return
		}
		_ = pw.Close()
		resCh <- encodeResult{checksum: sum}
	}()

	streamed, streamErr := packages.StreamBlob(ctx, s.reg, ociRepo, pr, packages.StreamOptions{
		MaxBytes:  maxBytes,
		MediaType: MediaTypePack,
	})
	_ = pr.Close()
	encRes := <-resCh
	if encRes.err != nil {
		return nil, fmt.Errorf("git: encode self-contained pack: %w", encRes.err)
	}
	if streamErr != nil {
		return nil, streamErr
	}

	blobFile := newOCIBlobFile(ctx, s.reg, ociRepo, streamed.Descriptor.Digest, streamed.Size)
	idxWriter := &idxfile.Writer{}
	parser, err := packfile.NewParser(packfile.NewScanner(blobFile), idxWriter)
	if err != nil {
		return nil, err
	}
	checksum, err := parser.Parse()
	if err != nil {
		return nil, fmt.Errorf("git: index encoded pack: %w", err)
	}
	idx, err := idxWriter.Index()
	if err != nil {
		return nil, err
	}
	return s.finalizePackEntry(ctx, ociRepo, streamed.Descriptor.Digest, streamed.Size, checksum, uint32(len(hashes)), idx)
}

// Compact runs LSM-tree tiered compaction on the repository's pack layers:
//   - If no L2 base pack exists yet, all reachable objects are merged into a
//     single L2 pack alongside a pre-built Git v2 bundle for bundle-uri clones.
//   - If an L2 base pack exists and non-L2 (L0+L1) packs are small (<25% of L2
//     size), only L0+L1 packs are merged into a single L1 pack while leaving L2
//     and its bundle untouched.
//   - Once non-L2 packs grow to >=25% of L2 size, all tiers merge into a fresh
//     L2 base pack and fresh Git v2 bundle.
//
// All swaps use OCI CAS (IfMatch) and preserve any concurrent L0 pushes.
func (s *Store) Compact(ctx context.Context, ociRepo string) (bool, error) {
	st, _, err := s.LoadState(ctx, ociRepo)
	if err != nil || st == nil || len(st.Packs) == 0 {
		return false, err
	}

	var l0, l1, l2 []PackEntry
	var deltaSize, l2Size int64
	for _, p := range st.Packs {
		switch p.Level {
		case 2:
			l2 = append(l2, p)
			l2Size += p.PackSize
		case 1:
			l1 = append(l1, p)
			deltaSize += p.PackSize
		default:
			l0 = append(l0, p)
			deltaSize += p.PackSize
		}
	}

	// Tiered L0+L1 -> L1 compaction when a single L2 base pack exists and
	// accumulated L0+L1 packs are still small relative to L2 (< 25%).
	if len(l2) == 1 && deltaSize*4 < l2Size {
		deltaPacks := append(append([]PackEntry(nil), l1...), l0...)
		if len(l0) == 0 && len(l1) <= 1 {
			return false, nil
		}
		return s.compactToL1(ctx, ociRepo, st, l2[0], deltaPacks)
	}

	// Initial promotion or L1+L2 -> L2 full compaction + bundle refresh.
	if len(st.Packs) == 1 && len(l2) == 1 && st.Bundle != nil {
		return false, nil
	}
	return s.compactToL2(ctx, ociRepo, st)
}

func (s *Store) compactToL1(ctx context.Context, ociRepo string, st *RepoState, l2Pack PackEntry, deltaPacks []PackEntry) (bool, error) {
	l2Idx, err := s.loadIndex(ctx, ociRepo, l2Pack.IdxDigest)
	if err != nil {
		return false, err
	}

	deltaStore := s.OpenObjectStore(ctx, ociRepo, deltaPacks)
	defer func() { _ = deltaStore.Close() }()

	// Collect unique object hashes from L0+L1 not already stored in L2.
	// Only reads .idx metadata in memory — L2's packfile bytes are never fetched.
	seen := make(map[plumbing.Hash]struct{})
	var hashes []plumbing.Hash
	for i := range deltaPacks {
		idx, err := deltaStore.indexAt(i)
		if err != nil {
			return false, err
		}
		entries, err := idx.Entries()
		if err != nil {
			return false, err
		}
		for {
			e, err := entries.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = entries.Close()
				return false, err
			}
			if _, dup := seen[e.Hash]; dup {
				continue
			}
			inL2, err := l2Idx.Contains(e.Hash)
			if err != nil {
				_ = entries.Close()
				return false, err
			}
			if inL2 {
				continue
			}
			seen[e.Hash] = struct{}{}
			hashes = append(hashes, e.Hash)
		}
		_ = entries.Close()
	}

	oldDeltaDigests := make(map[oci.Digest]bool, len(deltaPacks))
	for _, p := range deltaPacks {
		oldDeltaDigests[p.PackDigest] = true
	}

	var newL1 *PackEntry
	if len(hashes) > 0 {
		newL1, err = s.encodeAndStorePack(ctx, ociRepo, deltaStore, hashes, 0)
		if err != nil {
			return false, err
		}
		newL1.Level = 1
	}

	_, err = s.UpdateState(ctx, ociRepo, st.Name, func(cur *RepoState) error {
		var nextL2, nextL1, nextL0 []PackEntry
		for _, p := range cur.Packs {
			if oldDeltaDigests[p.PackDigest] {
				continue
			}
			if newL1 != nil && p.PackDigest == newL1.PackDigest {
				continue
			}
			switch p.Level {
			case 2:
				nextL2 = append(nextL2, p)
			case 1:
				nextL1 = append(nextL1, p)
			default:
				nextL0 = append(nextL0, p)
			}
		}
		if newL1 != nil {
			nextL1 = append(nextL1, *newL1)
		}
		cur.Packs = make([]PackEntry, 0, len(nextL2)+len(nextL1)+len(nextL0))
		cur.Packs = append(cur.Packs, nextL2...)
		cur.Packs = append(cur.Packs, nextL1...)
		cur.Packs = append(cur.Packs, nextL0...)
		return nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

var errCompactionStale = errors.New("git: concurrent ref update invalidated compaction pack")

func (s *Store) compactToL2(ctx context.Context, ociRepo string, st *RepoState) (bool, error) {
	snapRefs := maps.Clone(st.Refs)
	oldPacks := append([]PackEntry(nil), st.Packs...)
	oldDigests := make(map[oci.Digest]bool, len(oldPacks))
	for _, p := range oldPacks {
		oldDigests[p.PackDigest] = true
	}

	objStore := s.OpenObjectStore(ctx, ociRepo, oldPacks)
	defer func() { _ = objStore.Close() }()

	wants := make([]plumbing.Hash, 0, len(st.Refs))
	for _, oidHex := range st.Refs {
		h := plumbing.NewHash(oidHex)
		if !h.IsZero() {
			wants = append(wants, h)
		}
	}
	var hashes []plumbing.Hash
	var err error
	if len(wants) > 0 {
		hashes, _, err = collectObjects(objStore, wants, nil, nil, 0, false, nil)
		if err != nil {
			return false, err
		}
	}
	if len(hashes) == 0 {
		return false, nil
	}

	compacted, err := s.encodeAndStorePack(ctx, ociRepo, objStore, hashes, 0)
	if err != nil {
		return false, err
	}
	compacted.Level = 2

	var prevToken int64
	if st.Bundle != nil {
		prevToken = st.Bundle.CreationToken
	}
	bundle, err := s.buildBundle(ctx, ociRepo, st, *compacted, prevToken)
	if err != nil {
		return false, err
	}

	_, err = s.UpdateState(ctx, ociRepo, st.Name, func(cur *RepoState) error {
		nextPacks := []PackEntry{*compacted}
		// Preserve any newer packs pushed while compaction was running.
		for _, p := range cur.Packs {
			if !oldDigests[p.PackDigest] && p.PackDigest != compacted.PackDigest {
				nextPacks = append(nextPacks, p)
			}
		}
		if !maps.Equal(cur.Refs, snapRefs) {
			curOIDs := make([]plumbing.Hash, 0, len(cur.Refs))
			for _, oidHex := range cur.Refs {
				if h := plumbing.NewHash(oidHex); !h.IsZero() {
					curOIDs = append(curOIDs, h)
				}
			}
			if len(curOIDs) > 0 {
				checkStore := s.OpenObjectStore(ctx, ociRepo, nextPacks)
				verifyErr := verifyConnectivity(checkStore, nil, curOIDs)
				_ = checkStore.Close()
				if verifyErr != nil {
					return errCompactionStale
				}
			}
		}
		cur.Packs = nextPacks
		if cur.Bundle == nil || bundle.CreationToken > cur.Bundle.CreationToken {
			cur.Bundle = bundle
		}
		return nil
	})
	if errors.Is(err, errCompactionStale) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// buildBundle streams a standard Git v2 bundle ("# v2 git bundle\n" header +
// L2 packfile) directly into OCI storage without buffering the pack in RAM.
func (s *Store) buildBundle(ctx context.Context, ociRepo string, st *RepoState, l2Pack PackEntry, prevToken int64) (*BundleEntry, error) {
	var hdr bytes.Buffer
	hdr.WriteString("# v2 git bundle\n")
	if st.Head != "" {
		if oid := st.Refs[st.Head]; oid != "" {
			hdr.WriteString(oid)
			hdr.WriteByte(' ')
			hdr.WriteString("HEAD\n")
		}
	}
	for _, ref := range SortedRefNames(st.Refs) {
		oid := st.Refs[ref]
		if oid == "" {
			continue
		}
		hdr.WriteString(oid)
		hdr.WriteByte(' ')
		hdr.WriteString(ref)
		hdr.WriteByte('\n')
	}
	hdr.WriteByte('\n')

	packReader, err := s.reg.GetBlob(ctx, ociRepo, l2Pack.PackDigest)
	if err != nil {
		return nil, fmt.Errorf("git: open L2 pack for bundle: %w", err)
	}
	defer packReader.Close()

	streamed, err := packages.StreamBlob(ctx, s.reg, ociRepo, io.MultiReader(bytes.NewReader(hdr.Bytes()), packReader), packages.StreamOptions{
		MaxBytes:  0,
		MediaType: MediaTypeBundle,
	})
	if err != nil {
		return nil, fmt.Errorf("git: store bundle blob: %w", err)
	}

	now := time.Now().UTC()
	token := now.Unix()
	if token <= prevToken {
		token = prevToken + 1
	}
	return &BundleEntry{
		Digest:        streamed.Descriptor.Digest,
		Size:          streamed.Size,
		CreationToken: token,
		CreatedAt:     now.Format(time.RFC3339),
	}, nil
}

// MaybeCompact asynchronously schedules tiered compaction (deduplicated per
// repository via singleflight) when the repository's L0 pack count meets or
// exceeds the configured threshold.
func (s *Store) MaybeCompact(_ context.Context, ociRepo string, st *RepoState) {
	if s.compactionThreshold <= 0 || st == nil {
		return
	}
	l0Count := 0
	for _, p := range st.Packs {
		if p.Level == 0 {
			l0Count++
		}
	}
	if l0Count < s.compactionThreshold {
		return
	}

	s.compactMu.Lock()
	if s.closed {
		s.compactMu.Unlock()
		return
	}
	if s.compactRunning[ociRepo] {
		s.compactPending[ociRepo] = true
		s.compactMu.Unlock()
		return
	}
	s.compactRunning[ociRepo] = true
	s.compactWG.Add(1)
	s.compactMu.Unlock()

	go s.runAsyncCompaction(ociRepo)
}

func (s *Store) runAsyncCompaction(ociRepo string) {
	defer s.compactWG.Done()
	for {
		compactCtx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		if _, err := s.Compact(compactCtx, ociRepo); err != nil {
			slog.Warn("git: background compaction failed", "repo", ociRepo, "error", err)
		}
		cancel()

		s.compactMu.Lock()
		if !s.closed && s.compactPending[ociRepo] {
			delete(s.compactPending, ociRepo)
			s.compactMu.Unlock()
			continue
		}
		delete(s.compactRunning, ociRepo)
		delete(s.compactPending, ociRepo)
		s.compactMu.Unlock()
		return
	}
}

// Registry returns the underlying OCI registry backend.
func (s *Store) Registry() oci.Registry { return s.reg }

// SortedRefNames returns ref names in lexical order.
func SortedRefNames(refs map[string]string) []string {
	names := make([]string, 0, len(refs))
	for k := range refs {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
