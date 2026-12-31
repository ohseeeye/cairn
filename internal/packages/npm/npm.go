// Package npm implements a composable npm registry (hosted + pull-through cache)
// backed by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/npm:
//   - PUT    /pkg/npm/<pkg>                              publish package version(s)
//   - GET    /pkg/npm/<pkg>                              packument JSON (full or abbreviated)
//   - GET    /pkg/npm/<pkg>/-/<filename>                 tarball download
//   - GET    /pkg/npm/-/package/<pkg>/dist-tags          list dist-tags
//   - PUT    /pkg/npm/-/package/<pkg>/dist-tags/<tag>    assign dist-tag
//   - DELETE /pkg/npm/-/package/<pkg>/dist-tags/<tag>    delete dist-tag
//   - GET    /pkg/npm/-/v1/search                        search hosted packages
package npm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/npm) and OCI repository suffix (<pkg>/npm).
	ModuleName = "npm"

	// ArtifactType identifies npm package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.npm.v1"

	// MediaTypeIndex is the config media type for the per-package _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.npm.index.v1+json"
	// MediaTypeVersion is the config media type for a single version's package.json.
	MediaTypeVersion = "application/vnd.ohseeeye.npm.version.v1+json"
	// MediaTypeTarball is the layer media type for a package .tgz archive.
	MediaTypeTarball = "application/vnd.ohseeeye.npm.tarball.v1"

	// AnnotationPackage stores the canonical npm package name (e.g. "@acme/sdk").
	AnnotationPackage = "org.ohseeeye.npm.package"
	// AnnotationVersion stores the package version string.
	AnnotationVersion = "org.ohseeeye.npm.version"
	// AnnotationTarball stores the tarball filename.
	AnnotationTarball = "org.ohseeeye.npm.tarball"
	// AnnotationShasum stores the hex-encoded SHA-1 digest.
	AnnotationShasum = "org.ohseeeye.npm.shasum"
	// AnnotationIntegrity stores the SRI sha512-... integrity string.
	AnnotationIntegrity = "org.ohseeeye.npm.integrity"

	indexTag          = "_index"
	maxPublishBody    = 256 << 20 // 256 MiB
	maxTarballBytes   = 256 << 20 // 256 MiB
	maxPackumentBytes = 64 << 20  // 64 MiB
	maxCASRetries     = 8
)

// Options configures the npm registry package.
type Options struct {
	// Upstreams lists ordered read-through pull-through cache upstreams.
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for npm packages.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only npm registry package.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs an npm registry package with optional pull-through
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
		deps:        deps,
		upstreams:   m.upstreams,
		indexCache:  packages.TTLCache[string, []byte]{SizeFn: func(b []byte) int64 { return int64(len(b)) }},
		tarballURLs: packages.TTLCache[string, upstreamTarballRef]{MaxEntries: 16384},
	}
}

// ValidatePackageName checks whether name is a valid unscoped ("lodash") or
// scoped ("@acme/sdk") npm package name.
func ValidatePackageName(name string) error {
	if name == "" || len(name) > 214 {
		return fmt.Errorf("invalid npm package name %q", name)
	}
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name[1:], "/")
		if !ok || strings.Contains(pkg, "/") || !isValidNPMSegment(scope) || !isValidNPMSegment(pkg) {
			return fmt.Errorf("invalid scoped npm package name %q", name)
		}
		return nil
	}
	if strings.Contains(name, "/") || !isValidNPMSegment(name) {
		return fmt.Errorf("invalid npm package name %q", name)
	}
	return nil
}

func isValidNPMSegment(s string) bool {
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "_") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// RepoForPackage maps a canonical npm package name to its OCI repository name
// using the "/npm" suffix:
//   - "lodash"    -> "lodash/npm"
//   - "@acme/sdk" -> "acme/sdk/npm"
//
// Valid npm names containing OCI-incompatible separator sequences (such as
// "lodash._baseclone") or exceeding 255 bytes are sanitized with a deterministic
// hash suffix so distinct package names never collide.
func RepoForPackage(pkgName string) (string, error) {
	if err := ValidatePackageName(pkgName); err != nil {
		return "", err
	}
	raw := pkgName
	if strings.HasPrefix(pkgName, "@") {
		raw = pkgName[1:]
	}
	repo := raw + "/" + ModuleName
	if ociref.IsValidRepository(repo) && len(repo) <= 255 {
		return repo, nil
	}
	parts := strings.Split(raw, "/")
	norm := make([]string, 0, len(parts))
	for _, seg := range parts {
		clean := packages.SanitizeOCISegment(strings.ToLower(seg))
		if clean == "" {
			clean = "p"
		}
		norm = append(norm, clean)
	}
	sum := sha256.Sum256([]byte(pkgName))
	norm[len(norm)-1] += "-h" + hex.EncodeToString(sum[:4])
	repo = strings.Join(norm, "/") + "/" + ModuleName
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		repo = "pkg-" + hex.EncodeToString(sum[:16]) + "/" + ModuleName
	}
	return repo, nil
}

// PackageFromRepo reverses [RepoForPackage].
func PackageFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" {
		return "", false
	}
	if strings.Contains(base, "/") {
		return "@" + base, true
	}
	return base, true
}

type packageIndex struct {
	Name        string                         `json:"name"`
	Description string                         `json:"description,omitempty"`
	Readme      string                         `json:"readme,omitempty"`
	DistTags    map[string]string              `json:"dist-tags"`
	Time        map[string]string              `json:"time,omitempty"`
	Versions    map[string]indexedVersionEntry `json:"versions"`
}

type indexedVersionEntry struct {
	Metadata  map[string]any `json:"metadata"`
	Tarball   string         `json:"tarball"`
	Digest    oci.Digest     `json:"digest"`
	Size      int64          `json:"size"`
	Shasum    string         `json:"shasum"`
	Integrity string         `json:"integrity"`
}

type upstreamTarballRef struct {
	URL  string
	SHA1 string
}

type handler struct {
	deps        packages.Deps
	upstreams   []*packages.Upstream
	indexCache  packages.TTLCache[string, []byte]
	fillFlight  packages.Singleflight[string, struct{}]
	tarballURLs packages.TTLCache[string, upstreamTarballRef] // upstreamName+"\x00"+pkgName+"\x00"+filename -> upstream tarball ref
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	rel, ok := strings.CutPrefix(rawPath, h.deps.MountPrefix)
	if !ok {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}

	// GET /pkg/npm/-/v1/search
	if rel == "-/v1/search" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleSearch(w, r)
		return
	}

	// /pkg/npm/-/package/<pkg>/dist-tags[/:tag]
	if rest, ok := strings.CutPrefix(rel, "-/package/"); ok {
		h.routeDistTags(w, r, rest)
		return
	}

	// /pkg/npm/<pkg>/-/<filename> (tarball download)
	if pkgRaw, filenameRaw, ok := strings.Cut(rel, "/-/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		pkgName, err := unescapePackageName(pkgRaw)
		if err != nil {
			writeNPMError(w, http.StatusBadRequest, err.Error())
			return
		}
		filename, err := url.PathUnescape(filenameRaw)
		if err != nil || filename == "" || strings.Contains(filename, "/") || strings.Contains(filename, "..") {
			writeNPMError(w, http.StatusBadRequest, "invalid tarball filename")
			return
		}
		h.handleTarball(w, r, pkgName, filename)
		return
	}

	// /pkg/npm/<pkg> (GET packument or PUT publish)
	pkgName, err := unescapePackageName(strings.TrimSuffix(rel, "/"))
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.handlePackument(w, r, pkgName)
	case http.MethodPut:
		h.handlePublish(w, r, pkgName)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func unescapePackageName(raw string) (string, error) {
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("invalid package path escape")
	}
	if err := ValidatePackageName(decoded); err != nil {
		return "", err
	}
	return decoded, nil
}

func writeNPMError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*packageIndex, oci.Digest, error) {
	idx, d, err := packages.ReadJSONIndex[packageIndex](ctx, reg, repo, indexTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, "", nil
	}
	return idx, d, err
}

func (h *handler) updateIndex(ctx context.Context, repo, pkgName string, mutate func(*packageIndex) error) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[packageIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init: func() *packageIndex {
			return &packageIndex{
				Name:     pkgName,
				DistTags: make(map[string]string),
				Time:     make(map[string]string),
				Versions: make(map[string]indexedVersionEntry),
			}
		},
		Annotate: func(idx *packageIndex) map[string]string {
			ann := map[string]string{
				"org.opencontainers.image.title": pkgName,
				AnnotationPackage:                pkgName,
			}
			if idx.Description != "" {
				ann["org.opencontainers.image.description"] = idx.Description
			}
			if latest := idx.DistTags["latest"]; latest != "" {
				ann["org.opencontainers.image.version"] = latest
			}
			return ann
		},
	}, mutate)
}
