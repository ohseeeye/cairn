// Package cargo implements a composable Cargo sparse registry (hosted +
// pull-through cache) backed by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/cargo:
//   - GET    /pkg/cargo/index/config.json                       sparse index config
//   - GET    /pkg/cargo/index/<prefix>/<crate>                  sparse index NDJSON
//   - PUT    /pkg/cargo/api/v1/crates/new                       cargo publish
//   - GET    /pkg/cargo/api/v1/crates/<crate>/<vers>/download   .crate download
//   - DELETE /pkg/cargo/api/v1/crates/<crate>/<vers>/yank       cargo yank
//   - PUT    /pkg/cargo/api/v1/crates/<crate>/<vers>/unyank     cargo yank --undo
//   - GET    /pkg/cargo/api/v1/crates                           cargo search
package cargo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/cargo) and OCI repository suffix (<crate>/cargo).
	ModuleName = "cargo"

	// ArtifactType identifies Cargo crate manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.cargo.v1"

	// MediaTypeIndex is the config media type for the per-crate _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.cargo.index.v1+json"
	// MediaTypeMeta is the config media type for a single version's metadata.
	MediaTypeMeta = "application/vnd.ohseeeye.cargo.metadata.v1+json"
	// MediaTypeCrate is the layer media type for a .crate tarball archive.
	MediaTypeCrate = "application/vnd.ohseeeye.cargo.crate.v1"

	// AnnotationCrate stores the canonical Cargo crate name.
	AnnotationCrate = "org.ohseeeye.cargo.crate"
	// AnnotationVersion stores the crate SemVer version string.
	AnnotationVersion = "org.ohseeeye.cargo.version"
	// AnnotationChecksum stores the hex-encoded SHA-256 checksum of the .crate file.
	AnnotationChecksum = "org.ohseeeye.cargo.cksum"
	// AnnotationYanked stores whether the crate version is yanked ("true"/"false").
	AnnotationYanked = "org.ohseeeye.cargo.yanked"

	indexTag      = "_index"
	maxMetaBytes  = 1 << 20   // 1 MiB JSON metadata
	maxCrateBytes = 128 << 20 // 128 MiB .crate tarball
	maxIndexBytes = 16 << 20  // 16 MiB upstream sparse index
	maxCASRetries = 8
)

var (
	validCrateNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	normalizeSepRe   = regexp.MustCompile(`[-_]+`)

	errVersionExists   = errors.New("crate version already exists")
	errVersionNotFound = errors.New("crate version not found")
	errNameConflict    = errors.New("crate name conflicts with existing casing/separator spelling")
	errTruncatedCrate  = errors.New("truncated crate payload")
	errTrailingData    = errors.New("unexpected trailing data")
)

type exactBodyReader struct {
	r         io.Reader
	remaining int64
	done      bool
}

func (e *exactBodyReader) Read(p []byte) (int, error) {
	if e.done {
		return 0, io.EOF
	}
	if e.remaining == 0 {
		var extra [1]byte
		n, err := e.r.Read(extra[:])
		if n > 0 {
			return 0, errTrailingData
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		e.done = true
		return 0, io.EOF
	}
	if int64(len(p)) > e.remaining {
		p = p[:e.remaining]
	}
	n, err := e.r.Read(p)
	e.remaining -= int64(n)
	if errors.Is(err, io.EOF) && e.remaining > 0 {
		return n, errTruncatedCrate
	}
	if e.remaining == 0 && err == nil {
		// Defer EOF/trailing check to next Read so bytes read are returned cleanly.
		return n, nil
	}
	return n, err
}

// Options configures the Cargo registry package.
type Options struct {
	// Upstreams lists ordered read-through pull-through cache upstreams.
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for Cargo crates.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only Cargo registry package.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a Cargo registry package with optional pull-through
// cache upstreams.
func NewWithOptions(opts *Options) *Module {
	m := &Module{}
	if opts != nil && len(opts.Upstreams) > 0 {
		m.upstreams = append([]*packages.Upstream(nil), opts.Upstreams...)
	}
	return m
}

func (*Module) Name() string         { return ModuleName }
func (*Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:      deps,
		upstreams: m.upstreams,
		checksums: make(map[string]string),
	}
}

// ValidateCrateName checks whether name is a valid Cargo crate name.
func ValidateCrateName(name string) error {
	if !validCrateNameRe.MatchString(name) {
		return fmt.Errorf("invalid crate name %q", name)
	}
	return nil
}

// NormalizeCrateName returns the canonical equivalence key used to detect
// collisions (lowercase with runs of '-' and '_' collapsed to '-').
func NormalizeCrateName(name string) (string, error) {
	if err := ValidateCrateName(name); err != nil {
		return "", err
	}
	norm := strings.ToLower(normalizeSepRe.ReplaceAllString(name, "-"))
	norm = strings.TrimRight(norm, "-")
	if norm == "" {
		return "", fmt.Errorf("invalid crate name %q", name)
	}
	return norm, nil
}

// RepoForCrate maps a Cargo crate name to its OCI repository name using the
// "/cargo" suffix (for example "serde_json" -> "serde-json/cargo").
func RepoForCrate(name string) (string, error) {
	norm, err := NormalizeCrateName(name)
	if err != nil {
		return "", err
	}
	repo := norm + "/" + ModuleName
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return "", fmt.Errorf("crate %q cannot map to a valid OCI repository", name)
	}
	return repo, nil
}

// CrateFromRepo reverses [RepoForCrate] to its normalized crate key.
func CrateFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" || strings.Contains(base, "/") {
		return "", false
	}
	if _, err := NormalizeCrateName(base); err != nil {
		return "", false
	}
	return base, true
}

// SparseIndexPath returns the Cargo sparse index relative path for crate name:
//   - len 1: 1/<name>
//   - len 2: 2/<name>
//   - len 3: 3/<first-char>/<name>
//   - len >= 4: <chars 0..1>/<chars 2..3>/<name>
func SparseIndexPath(name string) (string, error) {
	if err := ValidateCrateName(name); err != nil {
		return "", err
	}
	lower := strings.ToLower(name)
	switch len(lower) {
	case 1:
		return "1/" + lower, nil
	case 2:
		return "2/" + lower, nil
	case 3:
		return "3/" + lower[:1] + "/" + lower, nil
	default:
		return lower[:2] + "/" + lower[2:4] + "/" + lower, nil
	}
}

// IndexEntry represents one NDJSON line in a Cargo sparse index file.
type IndexEntry struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []IndexDep          `json:"deps"`
	Cksum       string              `json:"cksum"`
	Features    map[string][]string `json:"features"`
	Yanked      bool                `json:"yanked"`
	Links       *string             `json:"links"`
	V           int                 `json:"v,omitempty"`
	Features2   map[string][]string `json:"features2,omitempty"`
	RustVersion *string             `json:"rust_version,omitempty"`
}

// IndexDep represents one dependency inside an [IndexEntry].
type IndexDep struct {
	Name            string   `json:"name"`
	Req             string   `json:"req"`
	Features        []string `json:"features"`
	Optional        bool     `json:"optional"`
	DefaultFeatures bool     `json:"default_features"`
	Target          *string  `json:"target"`
	Kind            string   `json:"kind"`
	Registry        *string  `json:"registry,omitempty"`
	Package         *string  `json:"package,omitempty"`
}

type crateIndex struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	MaxVersion  string          `json:"max_version,omitempty"`
	Versions    []storedVersion `json:"versions"`
}

type storedVersion struct {
	Entry  IndexEntry `json:"entry"`
	Digest oci.Digest `json:"digest"`
	Size   int64      `json:"size"`
}

type publishMetadata struct {
	Name          string              `json:"name"`
	Vers          string              `json:"vers"`
	Deps          []publishDep        `json:"deps"`
	Features      map[string][]string `json:"features"`
	Authors       []string            `json:"authors,omitempty"`
	Description   string              `json:"description,omitempty"`
	Documentation string              `json:"documentation,omitempty"`
	Homepage      string              `json:"homepage,omitempty"`
	Readme        string              `json:"readme,omitempty"`
	ReadmeFile    string              `json:"readme_file,omitempty"`
	Keywords      []string            `json:"keywords,omitempty"`
	Categories    []string            `json:"categories,omitempty"`
	License       string              `json:"license,omitempty"`
	LicenseFile   string              `json:"license_file,omitempty"`
	Repository    string              `json:"repository,omitempty"`
	Links         *string             `json:"links,omitempty"`
	RustVersion   *string             `json:"rust_version,omitempty"`
}

type publishDep struct {
	Name               string   `json:"name"`
	VersionReq         string   `json:"version_req"`
	Features           []string `json:"features"`
	Optional           bool     `json:"optional"`
	DefaultFeatures    bool     `json:"default_features"`
	Target             *string  `json:"target"`
	Kind               string   `json:"kind"`
	Registry           *string  `json:"registry"`
	ExplicitNameInToml *string  `json:"explicit_name_in_toml"`
}

type handler struct {
	deps        packages.Deps
	upstreams   []*packages.Upstream
	configCache packages.TTLCache[string, *upstreamConfig]
	indexCache  packages.TTLCache[string, []byte]
	fillFlight  packages.Singleflight[string, struct{}]
	cksumMu     sync.RWMutex
	checksums   map[string]string // upstreamName+"\x00"+lowerCrate+"\x00"+vers -> sha256 hex
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	rel, ok := strings.CutPrefix(rawPath, h.deps.MountPrefix)
	if !ok {
		writeCargoError(w, http.StatusNotFound, "not found")
		return
	}
	rel = strings.TrimPrefix(rel, "/")

	// GET /pkg/cargo/index/config.json is read by Cargo to discover auth-required
	// and API/download endpoints; leave it readable without auth so clients know
	// auth is required (per Cargo RFC 3139), and enforce auth on all other routes.
	if rel == "index/config.json" || rel == "config.json" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleConfigJSON(w, r)
		return
	}

	// Sparse index files: GET/HEAD /pkg/cargo/index/<prefix>/<crate>
	if idxRel, ok := strings.CutPrefix(rel, "index/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleSparseIndex(w, r, idxRel)
		return
	}

	// Registry Web API: /pkg/cargo/api/v1/crates...
	if rel == "api/v1/crates/new" {
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", http.MethodPut)
			writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handlePublish(w, r)
		return
	}
	if rel == "api/v1/crates" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleSearch(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(rel, "api/v1/crates/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) != 3 {
			writeCargoError(w, http.StatusNotFound, "not found")
			return
		}
		crateName, err := url.PathUnescape(parts[0])
		if err != nil || ValidateCrateName(crateName) != nil {
			writeCargoError(w, http.StatusBadRequest, "invalid crate name")
			return
		}
		version, err := url.PathUnescape(parts[1])
		if err != nil || version == "" || strings.HasPrefix(version, "_") {
			writeCargoError(w, http.StatusBadRequest, "invalid crate version")
			return
		}
		switch parts[2] {
		case "download":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleDownload(w, r, crateName, version)
			return
		case "yank":
			if r.Method != http.MethodDelete {
				w.Header().Set("Allow", http.MethodDelete)
				writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleYank(w, r, crateName, version, true)
			return
		case "unyank":
			if r.Method != http.MethodPut {
				w.Header().Set("Allow", http.MethodPut)
				writeCargoError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleYank(w, r, crateName, version, false)
			return
		}
	}

	writeCargoError(w, http.StatusNotFound, "not found")
}

func writeCargoError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{"detail": detail}},
	})
}

func (h *handler) handleConfigJSON(w http.ResponseWriter, r *http.Request) {
	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	authRequired := h.deps.Auth != nil && !h.deps.Auth.AllowsAnonymousPull()
	if authRequired {
		if p, ok := h.deps.Auth.AuthenticateRequest(r); ok && p.ViaProxy && p.HasAnyAction(auth.ActionPull) {
			authRequired = false
		}
	}
	doc := map[string]any{
		"dl":            fmt.Sprintf("%s%s/api/v1/crates/{crate}/{version}/download", baseURL, h.deps.MountPrefix),
		"api":           baseURL + h.deps.MountPrefix,
		"auth-required": authRequired,
	}
	body, err := json.Marshal(doc)
	if err != nil {
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (h *handler) handlePublish(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, writeCargoError)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMetaBytes+maxCrateBytes+16)

	var metaLen uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &metaLen); err != nil {
		writeCargoError(w, http.StatusBadRequest, "failed to read metadata length")
		return
	}
	if metaLen == 0 || metaLen > maxMetaBytes {
		writeCargoError(w, http.StatusBadRequest, "invalid metadata length")
		return
	}
	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(r.Body, metaBytes); err != nil {
		writeCargoError(w, http.StatusBadRequest, "truncated metadata payload")
		return
	}

	var meta publishMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		writeCargoError(w, http.StatusBadRequest, "invalid metadata JSON")
		return
	}
	repo, err := RepoForCrate(meta.Name)
	if err != nil {
		writeCargoError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, writeCargoError) {
		return
	}
	if meta.Vers == "" || strings.HasPrefix(meta.Vers, "_") || strings.ContainsAny(meta.Vers, "/\\ \t\r\n") {
		writeCargoError(w, http.StatusBadRequest, fmt.Sprintf("invalid crate version %q", meta.Vers))
		return
	}
	tag := packages.EncodeTag(meta.Vers)
	if !ociref.IsValidTag(tag) {
		writeCargoError(w, http.StatusBadRequest, fmt.Sprintf("invalid crate version %q", meta.Vers))
		return
	}

	var crateLen uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &crateLen); err != nil {
		writeCargoError(w, http.StatusBadRequest, "failed to read crate length")
		return
	}
	if crateLen == 0 || crateLen > maxCrateBytes {
		writeCargoError(w, http.StatusRequestEntityTooLarge, "invalid crate length")
		return
	}

	// Fast-path duplicate & naming conflict check before streaming the .crate blob.
	if existing, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: load index before publish", "repo", repo, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	} else if existing != nil {
		if existing.Name != "" && existing.Name != meta.Name {
			writeCargoError(w, http.StatusConflict, fmt.Sprintf("crate %q already exists under spelling %q", meta.Name, existing.Name))
			return
		}
		for _, v := range existing.Versions {
			if v.Entry.Vers == meta.Vers {
				writeCargoError(w, http.StatusConflict, fmt.Sprintf("crate %s version %s already exists", meta.Name, meta.Vers))
				return
			}
		}
	}

	// Stream the .crate payload directly into the OCI blob store while enforcing
	// exact crateLen and rejecting trailing bytes before commit.
	streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, repo, &exactBodyReader{
		r:         r.Body,
		remaining: int64(crateLen),
	}, packages.StreamOptions{
		MaxBytes:    maxCrateBytes,
		MediaType:   MediaTypeCrate,
		RejectEmpty: true,
	})
	if err != nil {
		switch {
		case errors.Is(err, errTruncatedCrate):
			writeCargoError(w, http.StatusBadRequest, "truncated crate payload")
		case errors.Is(err, errTrailingData):
			writeCargoError(w, http.StatusBadRequest, "unexpected trailing data after crate payload")
		case errors.Is(err, packages.ErrStreamTooLarge):
			writeCargoError(w, http.StatusRequestEntityTooLarge, "invalid crate length")
		default:
			h.deps.Logger.ErrorContext(r.Context(), "cargo: stream crate blob", "repo", repo, "version", meta.Vers, "error", err)
			writeCargoError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}
	cksum := streamed.SHA256
	crateDesc := streamed.Descriptor
	crateDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": fmt.Sprintf("%s-%s.crate", meta.Name, meta.Vers),
		AnnotationCrate:                  meta.Name,
		AnnotationVersion:                meta.Vers,
		AnnotationChecksum:               cksum,
	}

	cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeMeta, metaBytes)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: push metadata config", "repo", repo, "version", meta.Vers, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	now := time.Now().UTC().Truncate(time.Second)
	ann := map[string]string{
		"org.opencontainers.image.title":   meta.Name,
		"org.opencontainers.image.version": meta.Vers,
		"org.opencontainers.image.created": now.Format(time.RFC3339),
		AnnotationCrate:                    meta.Name,
		AnnotationVersion:                  meta.Vers,
		AnnotationChecksum:                 cksum,
		AnnotationYanked:                   "false",
	}
	if meta.Description != "" {
		ann["org.opencontainers.image.description"] = meta.Description
	}

	verManifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{crateDesc},
		Annotations:   ann,
	}
	verManifestBytes, err := json.Marshal(verManifest)
	if err != nil {
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if _, err := h.deps.Registry.PushManifest(r.Context(), repo, verManifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{tag},
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: push version manifest", "repo", repo, "version", meta.Vers, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	entry := buildIndexEntry(meta, cksum)
	err = h.updateIndex(r.Context(), repo, meta.Name, func(idx *crateIndex) error {
		if idx.Name != "" && idx.Name != meta.Name {
			return errNameConflict
		}
		for _, v := range idx.Versions {
			if v.Entry.Vers == meta.Vers {
				return errVersionExists
			}
		}
		idx.Name = meta.Name
		if meta.Description != "" {
			idx.Description = meta.Description
		}
		idx.MaxVersion = meta.Vers
		idx.Versions = append(idx.Versions, storedVersion{
			Entry:  entry,
			Digest: crateDesc.Digest,
			Size:   crateDesc.Size,
		})
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errVersionExists):
			writeCargoError(w, http.StatusConflict, fmt.Sprintf("crate %s version %s already exists", meta.Name, meta.Vers))
		case errors.Is(err, errNameConflict):
			writeCargoError(w, http.StatusConflict, "crate name conflicts with an existing crate")
		default:
			h.deps.Logger.ErrorContext(r.Context(), "cargo: update _index", "repo", repo, "error", err)
			writeCargoError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"warnings": map[string][]string{
			"invalid_categories": {},
			"invalid_badges":     {},
			"other":              {},
		},
	})
}

func buildIndexEntry(meta publishMetadata, cksum string) IndexEntry {
	deps := make([]IndexDep, 0, len(meta.Deps))
	for _, d := range meta.Deps {
		kind := d.Kind
		if kind == "" {
			kind = "normal"
		}
		feats := d.Features
		if feats == nil {
			feats = []string{}
		}
		dep := IndexDep{
			Name:            d.Name,
			Req:             d.VersionReq,
			Features:        feats,
			Optional:        d.Optional,
			DefaultFeatures: d.DefaultFeatures,
			Target:          d.Target,
			Kind:            kind,
			Registry:        d.Registry,
		}
		if d.ExplicitNameInToml != nil && *d.ExplicitNameInToml != "" {
			pkg := d.Name
			dep.Name = *d.ExplicitNameInToml
			dep.Package = &pkg
		}
		deps = append(deps, dep)
	}
	features := meta.Features
	if features == nil {
		features = map[string][]string{}
	}
	return IndexEntry{
		Name:        meta.Name,
		Vers:        meta.Vers,
		Deps:        deps,
		Cksum:       cksum,
		Features:    features,
		Yanked:      false,
		Links:       meta.Links,
		V:           2,
		RustVersion: meta.RustVersion,
	}
}

func (h *handler) handleSparseIndex(w http.ResponseWriter, r *http.Request, idxRel string) {
	parts := strings.Split(idxRel, "/")
	if len(parts) < 2 || len(parts) > 3 {
		writeCargoError(w, http.StatusNotFound, "not found")
		return
	}
	crateRaw, err := url.PathUnescape(parts[len(parts)-1])
	if err != nil || ValidateCrateName(crateRaw) != nil {
		writeCargoError(w, http.StatusNotFound, "not found")
		return
	}
	wantPath, err := SparseIndexPath(crateRaw)
	if err != nil || strings.ToLower(idxRel) != wantPath {
		writeCargoError(w, http.StatusNotFound, "not found")
		return
	}

	repo, err := RepoForCrate(crateRaw)
	if err != nil {
		writeCargoError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeCargoError); !ok {
		return
	}

	// 1. Local hosted index first.
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: load local index", "repo", repo, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx != nil && len(idx.Versions) > 0 && strings.EqualFold(idx.Name, crateRaw) {
		var buf bytes.Buffer
		for _, v := range idx.Versions {
			line, err := json.Marshal(v.Entry)
			if err != nil {
				writeCargoError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		writeSparseIndexBody(w, r, buf.Bytes())
		return
	}

	// 2. Upstream pull-through cache fallback.
	lowerCrate := strings.ToLower(crateRaw)
	if u := packages.MatchUpstream(h.upstreams, lowerCrate); u != nil {
		h.handleUpstreamSparseIndex(w, r, u, lowerCrate, wantPath)
		return
	}
	writeCargoError(w, http.StatusNotFound, "crate not found")
}

func writeSparseIndexBody(w http.ResponseWriter, r *http.Request, body []byte) {
	sum := sha256.Sum256(body)
	etag := strconv.Quote(hex.EncodeToString(sum[:]))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (h *handler) handleDownload(w http.ResponseWriter, r *http.Request, crateName, version string) {
	repo, err := RepoForCrate(crateName)
	if err != nil {
		writeCargoError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeCargoError); !ok {
		return
	}

	// 1. Check local hosted index first.
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: load local index for download", "repo", repo, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx != nil {
		for _, v := range idx.Versions {
			if v.Entry.Vers == version && v.Digest != "" {
				h.serveCrateBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
					MediaType: MediaTypeCrate,
					Digest:    v.Digest,
					Size:      v.Size,
				}, v.Entry.Cksum)
				return
			}
		}
	}

	// 2. Fall through to first matching upstream pull-through cache.
	lowerCrate := strings.ToLower(crateName)
	if u := packages.MatchUpstream(h.upstreams, lowerCrate); u != nil {
		h.handleUpstreamDownload(w, r, u, crateName, lowerCrate, repo, version)
		return
	}
	writeCargoError(w, http.StatusNotFound, "crate version not found")
}

func (h *handler) serveCrateBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, cksum string) {
	w.Header().Set("Cache-Control", "public, immutable, max-age=31536000")
	if cksum != "" {
		w.Header().Set("ETag", strconv.Quote(cksum))
	}
	if rd, ok := reg.(ociserver.Redirecter); ok {
		redirected, location, err := rd.Redirect(r, desc, repo)
		if err == nil && redirected && location != "" {
			http.Redirect(w, r, location, http.StatusTemporaryRedirect)
			return
		}
	}
	br, err := reg.GetBlob(r.Context(), repo, desc.Digest)
	if err != nil {
		if errors.Is(err, oci.ErrBlobUnknown) || errors.Is(err, oci.ErrNameUnknown) {
			writeCargoError(w, http.StatusNotFound, "crate not found")
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "cargo: get crate blob", "repo", repo, "digest", desc.Digest, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer br.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	if size := br.Descriptor().Size; size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	} else if desc.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.Copy(w, br)
}

func (h *handler) handleYank(w http.ResponseWriter, r *http.Request, crateName, version string, yanked bool) {
	repo, err := RepoForCrate(crateName)
	if err != nil {
		writeCargoError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := auth.ActionPush
	if yanked {
		action = auth.ActionDelete
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, action, writeCargoError); !ok {
		return
	}
	err = h.updateIndex(r.Context(), repo, crateName, func(idx *crateIndex) error {
		if len(idx.Versions) == 0 {
			return errVersionNotFound
		}
		for i := range idx.Versions {
			if idx.Versions[i].Entry.Vers == version {
				idx.Versions[i].Entry.Yanked = yanked
				return nil
			}
		}
		return errVersionNotFound
	})
	if err != nil {
		if errors.Is(err, errVersionNotFound) {
			writeCargoError(w, http.StatusNotFound, "crate version not found")
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "cargo: yank update", "repo", repo, "version", version, "yanked", yanked, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (h *handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, writeCargoError)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	perPage := 10
	if raw := r.URL.Query().Get("per_page"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			perPage = n
		}
	}

	type searchCrate struct {
		Name        string `json:"name"`
		MaxVersion  string `json:"max_version"`
		Description string `json:"description"`
	}

	results := make([]searchCrate, 0)
	if h.deps.Catalog != nil {
		for summary, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
			Query:         q,
		}) {
			if err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "cargo: catalog search", "error", err)
				writeCargoError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			if !principal.Can(summary.Name, auth.ActionPull) {
				continue
			}
			name := summary.Annotations[AnnotationCrate]
			if name == "" {
				var ok bool
				name, ok = CrateFromRepo(summary.Name)
				if !ok {
					continue
				}
			}
			results = append(results, searchCrate{
				Name:        name,
				MaxVersion:  summary.Annotations["org.opencontainers.image.version"],
				Description: summary.Annotations["org.opencontainers.image.description"],
			})
		}
	} else {
		qLower := strings.ToLower(q)
		for repoName, err := range h.deps.Registry.Repositories(r.Context(), "") {
			if err != nil {
				writeCargoError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			if _, ok := CrateFromRepo(repoName); !ok {
				continue
			}
			if !principal.Can(repoName, auth.ActionPull) {
				continue
			}
			idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repoName)
			if err != nil || idx == nil {
				continue
			}
			if qLower != "" && !strings.Contains(strings.ToLower(idx.Name), qLower) && !strings.Contains(strings.ToLower(idx.Description), qLower) {
				continue
			}
			results = append(results, searchCrate{
				Name:        idx.Name,
				MaxVersion:  idx.MaxVersion,
				Description: idx.Description,
			})
		}
		slices.SortFunc(results, func(a, b searchCrate) int {
			return strings.Compare(a.Name, b.Name)
		})
	}

	total := len(results)
	if len(results) > perPage {
		results = results[:perPage]
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"crates": results,
		"meta":   map[string]int{"total": total},
	})
}

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*crateIndex, oci.Digest, error) {
	mr, err := reg.GetTag(ctx, repo, indexTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	manifestDigest := mr.Descriptor().Digest
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Config == nil {
		return nil, "", fmt.Errorf("corrupt cargo _index manifest")
	}
	br, err := reg.GetBlob(ctx, repo, manifest.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	indexBytes, readErr := io.ReadAll(br)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx crateIndex
	if err := json.Unmarshal(indexBytes, &idx); err != nil {
		return nil, "", err
	}
	return &idx, manifestDigest, nil
}

func (h *handler) updateIndex(ctx context.Context, repo, crateName string, mutate func(*crateIndex) error) error {
	for range maxCASRetries {
		idx, currentDigest, err := h.loadIndex(ctx, h.deps.Registry, repo)
		if err != nil {
			return err
		}
		if idx == nil {
			idx = &crateIndex{Name: crateName}
		}
		if err := mutate(idx); err != nil {
			return err
		}
		idxBytes, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, repo, MediaTypeIndex, idxBytes)
		if err != nil {
			return err
		}
		ann := map[string]string{
			"org.opencontainers.image.title": idx.Name,
			AnnotationCrate:                  idx.Name,
		}
		if idx.Description != "" {
			ann["org.opencontainers.image.description"] = idx.Description
		}
		if idx.MaxVersion != "" {
			ann["org.opencontainers.image.version"] = idx.MaxVersion
		}
		manifest := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Layers:        []oci.Descriptor{},
			Annotations:   ann,
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{indexTag}}
		if currentDigest != "" {
			params.IfMatch = strconv.Quote(currentDigest.String())
		}
		_, err = h.deps.Registry.PushManifest(ctx, repo, manifestBytes, oci.MediaTypeImageManifest, params)
		if err == nil {
			return nil
		}
		if currentDigest != "" && errors.Is(err, oci.ErrManifestInvalid) {
			continue // CAS conflict; retry with fresh index
		}
		return err
	}
	return errors.New("too many concurrent updates to cargo crate index")
}
