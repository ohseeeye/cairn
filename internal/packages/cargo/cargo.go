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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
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

func (*Module) Name() string { return ModuleName }

func (*Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:       deps,
		upstreams:  m.upstreams,
		indexCache: packages.TTLCache[string, []byte]{SizeFn: func(b []byte) int64 { return int64(len(b)) }},
		checksums:  packages.TTLCache[string, string]{MaxEntries: 16384},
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
	checksums   packages.TTLCache[string, string] // upstreamName+"\x00"+lowerCrate+"\x00"+vers -> sha256 hex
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
	packages.WriteJSON(w, r, doc, "no-cache")
}

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*crateIndex, oci.Digest, error) {
	idx, d, err := packages.ReadJSONIndex[crateIndex](ctx, reg, repo, indexTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, "", nil
	}
	return idx, d, err
}

func (h *handler) updateIndex(ctx context.Context, repo, crateName string, mutate func(*crateIndex) error) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[crateIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *crateIndex { return &crateIndex{Name: crateName} },
		Annotate: func(idx *crateIndex) map[string]string {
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
			return ann
		},
	}, mutate)
}
