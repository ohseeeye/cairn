// Package composer implements a composable PHP Composer v2 package registry
// backed by Cairn's OCI storage, with optional pull-through caching from
// Packagist (https://repo.packagist.org) or private Composer repositories.
//
// Endpoints mounted at /pkg/composer:
//   - GET    /pkg/composer/packages.json                                service index (Composer v2 metadata-url)
//   - GET    /pkg/composer/p2/<vendor>/<package>.json                   version metadata JSON (also ~dev.json)
//   - GET    /pkg/composer/dist/<vendor>/<package>/<version>.zip        package zip download
//   - PUT    /pkg/composer/upload[?version=<ver>]                       publish a Composer .zip containing composer.json
//   - PUT    /pkg/composer/<vendor>/<package>/<version>.zip             publish a Composer .zip with explicit name/version
//   - DELETE /pkg/composer/<vendor>/<package>/<version>                 delete a hosted package version
package composer

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/composer) and OCI repo suffix (<vendor>/<pkg>/composer).
	ModuleName = "composer"

	// ArtifactType identifies Composer package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.composer.v1"

	// MediaTypeIndex is the config media type for the per-package _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.composer.index.v1+json"
	// MediaTypeMeta is the config media type for an individual version's composer.json.
	MediaTypeMeta = "application/vnd.ohseeeye.composer.meta.v1+json"
	// MediaTypeZip is the layer media type for a Composer .zip distribution archive.
	MediaTypeZip = "application/vnd.ohseeeye.composer.zip.v1+zip"

	// AnnotationPackage stores the canonical Composer package name ("vendor/package").
	AnnotationPackage = "org.ohseeeye.composer.package"
	// AnnotationVersion stores the canonical Composer package version.
	AnnotationVersion = "org.ohseeeye.composer.version"

	indexTag        = "_index"
	maxZipBytes     = 256 << 20 // 256 MiB
	maxComposerJSON = 4 << 20   // 4 MiB
	maxUpstreamJSON = 16 << 20  // 16 MiB
)

var composerNameRE = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)

// Options configures the Composer package registry module.
type Options struct {
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for PHP Composer packages.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only Composer package registry module.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a Composer module with optional pull-through upstreams.
func NewWithOptions(opts *Options) *Module {
	m := &Module{}
	if opts != nil && len(opts.Upstreams) > 0 {
		m.upstreams = append([]*packages.Upstream(nil), opts.Upstreams...)
	}
	return m
}

func (m *Module) Name() string         { return ModuleName }
func (m *Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:       deps,
		upstreams:  m.upstreams,
		indexCache: packages.TTLCache[string, []byte]{SizeFn: func(b []byte) int64 { return int64(len(b)) }},
		distURLs:   packages.TTLCache[string, upstreamDist]{MaxEntries: 16384},
	}
}

// NormalizePackageName validates and lowercases a Composer "vendor/package" name.
func NormalizePackageName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if !composerNameRE.MatchString(name) {
		return "", fmt.Errorf("invalid composer package name %q (want vendor/package)", raw)
	}
	return name, nil
}

// RepoForPackage maps a Composer package name ("vendor/package") to its OCI
// repository ("vendor/package/composer").
func RepoForPackage(pkgName string) (string, error) {
	norm, err := NormalizePackageName(pkgName)
	if err != nil {
		return "", err
	}
	repo := norm + "/" + ModuleName
	if !ociref.IsValidRepository(repo) {
		return "", fmt.Errorf("invalid OCI repository for composer package %q", pkgName)
	}
	return repo, nil
}

// PackageFromRepo recovers "vendor/package" from "<vendor>/<package>/composer".
func PackageFromRepo(repo string) (string, bool) {
	pkg, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || !composerNameRE.MatchString(pkg) {
		return "", false
	}
	return pkg, true
}

// ValidateVersion checks that a Composer version string is non-empty and safe.
func ValidateVersion(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 128 || strings.ContainsAny(v, "/\\ \t\r\n") {
		return "", fmt.Errorf("invalid composer version %q", v)
	}
	return v, nil
}

// PackageIndex is persisted in the _index manifest config blob.
type PackageIndex struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Type        string         `json:"type,omitempty"`
	Latest      string         `json:"latest,omitempty"`
	Versions    []VersionEntry `json:"versions"`
}

// VersionEntry records one published Composer package release.
type VersionEntry struct {
	Version    string          `json:"version"`
	Type       string          `json:"type,omitempty"`
	Time       string          `json:"time,omitempty"`
	Size       int64           `json:"size"`
	SHA1       string          `json:"sha1"`
	SHA256     string          `json:"sha256"`
	ZipDigest  oci.Digest      `json:"zip_digest"`
	MetaDigest oci.Digest      `json:"meta_digest"`
	RawMeta    json.RawMessage `json:"meta"`
}

type upstreamDist struct {
	URL    string
	SHA1   string
	Format string
}

type handler struct {
	deps       packages.Deps
	upstreams  []*packages.Upstream
	indexCache packages.TTLCache[string, []byte]
	distSF     packages.Singleflight[string, oci.Descriptor]
	distURLs   packages.TTLCache[string, upstreamDist]
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, h.deps.MountPrefix)
	rel = strings.TrimPrefix(rel, "/")

	switch {
	case rel == "packages.json":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeComposerError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleServiceIndex(w, r)

	case rel == "upload":
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			w.Header().Set("Allow", "PUT, POST")
			writeComposerError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleUpload(w, r, "", strings.TrimSpace(r.URL.Query().Get("version")))

	case strings.HasPrefix(rel, "p2/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeComposerError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleMetadata(w, r, strings.TrimPrefix(rel, "p2/"))

	case strings.HasPrefix(rel, "dist/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeComposerError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleDistDownload(w, r, strings.TrimPrefix(rel, "dist/"))

	default:
		parts := strings.Split(rel, "/")
		if len(parts) == 3 {
			vendor, pkg, verPart := parts[0], parts[1], parts[2]
			switch r.Method {
			case http.MethodPut, http.MethodPost:
				if ver, ok := strings.CutSuffix(verPart, ".zip"); ok {
					h.handleUpload(w, r, vendor+"/"+pkg, ver)
					return
				}
			case http.MethodDelete:
				h.handleDelete(w, r, vendor+"/"+pkg, verPart)
				return
			}
		}
		writeComposerError(w, http.StatusNotFound, "not found")
	}
}

func writeComposerError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (h *handler) handleServiceIndex(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, writeComposerError)
	if !ok {
		return
	}
	doc := map[string]any{
		"packages":     []any{},
		"metadata-url": h.deps.MountPrefix + "/p2/%package%.json",
	}
	if h.deps.Catalog != nil && len(h.upstreams) == 0 {
		var avail []string
		for sum, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
		}) {
			if err != nil {
				break
			}
			if !principal.Can(sum.Name, auth.ActionPull) {
				continue
			}
			if pkgName, ok := PackageFromRepo(sum.Name); ok {
				avail = append(avail, pkgName)
			}
		}
		if len(avail) > 0 {
			slices.Sort(avail)
			doc["available-packages"] = avail
		}
	}
	packages.WriteJSON(w, r, doc, "no-cache")
}

func (h *handler) handleUpload(w http.ResponseWriter, r *http.Request, hintPkg, hintVer string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, writeComposerError)
	if !ok {
		return
	}

	// If package name is known up front, stream directly to the target repo;
	// otherwise stage and MountBlob after reading composer.json from the zip.
	targetRepo := ""
	if hintPkg != "" {
		repo, err := RepoForPackage(hintPkg)
		if err != nil {
			writeComposerError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, writeComposerError) {
			return
		}
		targetRepo = repo
	}

	streamRepo := targetRepo
	staged := false
	if streamRepo == "" {
		streamRepo = packages.StagingRepo
		staged = true
	}

	streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, streamRepo, r.Body, packages.StreamOptions{
		MaxBytes:    maxZipBytes,
		MediaType:   MediaTypeZip,
		RejectEmpty: true,
		ComputeSHA1: true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			writeComposerError(w, http.StatusRequestEntityTooLarge, "package archive exceeds size limit")
			return
		}
		if errors.Is(err, packages.ErrStreamEmpty) {
			writeComposerError(w, http.StatusBadRequest, "package archive is empty")
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "composer: stream zip blob", "error", err)
		writeComposerError(w, http.StatusInternalServerError, "failed to store package archive")
		return
	}
	zipDesc := streamed.Descriptor
	sha1Hex := streamed.SHA1
	sha256Hex := streamed.SHA256

	cleanupStaging := func() {
		if staged {
			packages.CleanupStagedBlob(r.Context(), h.deps.Registry, zipDesc.Digest)
		}
	}

	readerAt := packages.NewBlobReaderAt(r.Context(), h.deps.Registry, streamRepo, zipDesc.Digest, zipDesc.Size)
	zr, err := zip.NewReader(readerAt, zipDesc.Size)
	if err != nil {
		cleanupStaging()
		writeComposerError(w, http.StatusBadRequest, "invalid zip archive: "+err.Error())
		return
	}

	metaRaw, err := extractComposerJSON(zr)
	if err != nil {
		cleanupStaging()
		writeComposerError(w, http.StatusBadRequest, err.Error())
		return
	}

	var parsed map[string]any
	if err := json.Unmarshal(metaRaw, &parsed); err != nil {
		cleanupStaging()
		writeComposerError(w, http.StatusBadRequest, "invalid composer.json: "+err.Error())
		return
	}

	nameStr, _ := parsed["name"].(string)
	if nameStr == "" {
		nameStr = hintPkg
	}
	pkgName, err := NormalizePackageName(nameStr)
	if err != nil {
		cleanupStaging()
		writeComposerError(w, http.StatusBadRequest, err.Error())
		return
	}
	if hintPkg != "" {
		if normHint, err := NormalizePackageName(hintPkg); err == nil && normHint != pkgName {
			cleanupStaging()
			writeComposerError(w, http.StatusBadRequest, fmt.Sprintf("composer.json name %q does not match URL package %q", pkgName, normHint))
			return
		}
	}

	verStr, _ := parsed["version"].(string)
	if hintVer != "" {
		verStr = hintVer
	}
	version, err := ValidateVersion(verStr)
	if err != nil {
		cleanupStaging()
		writeComposerError(w, http.StatusBadRequest, "version missing or invalid (set in composer.json, ?version=..., or URL path)")
		return
	}

	repo, err := RepoForPackage(pkgName)
	if err != nil {
		cleanupStaging()
		writeComposerError(w, http.StatusBadRequest, err.Error())
		return
	}
	if targetRepo == "" && !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, writeComposerError) {
		cleanupStaging()
		return
	}

	if staged {
		promoted, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, zipDesc, repo, MediaTypeZip)
		cleanupStaging()
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "composer: mount staged zip", "repo", repo, "error", err)
			writeComposerError(w, http.StatusInternalServerError, "failed to store package archive")
			return
		}
		zipDesc = promoted
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	parsed["name"] = pkgName
	parsed["version"] = version
	if _, ok := parsed["time"]; !ok {
		parsed["time"] = nowStr
	}
	descStr, _ := parsed["description"].(string)
	typeStr, _ := parsed["type"].(string)
	if typeStr == "" {
		typeStr = "library"
		parsed["type"] = typeStr
	}

	cleanMeta, err := json.Marshal(parsed)
	if err != nil {
		writeComposerError(w, http.StatusInternalServerError, "failed to encode metadata")
		return
	}
	metaDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeMeta, cleanMeta)
	if err != nil {
		writeComposerError(w, http.StatusInternalServerError, "failed to store metadata")
		return
	}

	zipLayer := zipDesc
	zipLayer.Annotations = map[string]string{
		"org.opencontainers.image.title": zipFilename(pkgName, version),
	}
	if _, err := packages.PushImageManifest(r.Context(), h.deps.Registry, repo, packages.EncodeCacheTag("v", version), ArtifactType, &metaDesc, []oci.Descriptor{zipLayer}, map[string]string{
		AnnotationPackage:                      pkgName,
		AnnotationVersion:                      version,
		"org.opencontainers.image.title":       pkgName,
		"org.opencontainers.image.version":     version,
		"org.opencontainers.image.description": descStr,
	}, ""); err != nil {
		writeComposerError(w, http.StatusInternalServerError, "failed to commit version manifest")
		return
	}

	entry := VersionEntry{
		Version:    version,
		Type:       typeStr,
		Time:       nowStr,
		Size:       zipDesc.Size,
		SHA1:       sha1Hex,
		SHA256:     sha256Hex,
		ZipDigest:  zipDesc.Digest,
		MetaDigest: metaDesc.Digest,
		RawMeta:    cleanMeta,
	}
	if err := h.updateIndex(r.Context(), repo, pkgName, func(idx *PackageIndex) {
		idx.Name = pkgName
		if descStr != "" {
			idx.Description = descStr
		}
		if typeStr != "" {
			idx.Type = typeStr
		}
		replaced := false
		for i := range idx.Versions {
			if idx.Versions[i].Version == version {
				idx.Versions[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Versions = append(idx.Versions, entry)
		}
		recomputeComposerLatest(idx)
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "composer: update index", "repo", repo, "error", err)
		writeComposerError(w, http.StatusInternalServerError, "failed to update package index")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"name":    pkgName,
		"version": version,
		"sha256":  sha256Hex,
		"size":    zipDesc.Size,
	})
}

func (h *handler) handleMetadata(w http.ResponseWriter, r *http.Request, tail string) {
	isDev := false
	pkgRaw, ok := strings.CutSuffix(tail, "~dev.json")
	if ok {
		isDev = true
	} else {
		pkgRaw, ok = strings.CutSuffix(tail, ".json")
		if !ok {
			writeComposerError(w, http.StatusNotFound, "not found")
			return
		}
	}
	pkgName, err := NormalizePackageName(pkgRaw)
	if err != nil {
		writeComposerError(w, http.StatusNotFound, "invalid package name")
		return
	}
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeComposerError(w, http.StatusNotFound, "invalid package name")
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeComposerError); !ok {
		return
	}

	idx, _, err := h.readIndex(r.Context(), repo)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			if u := packages.MatchUpstream(h.upstreams, pkgName); u != nil {
				h.handleUpstreamMetadata(w, r, u, pkgName, isDev)
				return
			}
			writeComposerError(w, http.StatusNotFound, "package not found")
			return
		}
		writeComposerError(w, http.StatusInternalServerError, "failed to load package index")
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	var list []map[string]any
	for _, v := range idx.Versions {
		verIsDev := strings.HasPrefix(strings.ToLower(v.Version), "dev-") || strings.HasSuffix(strings.ToLower(v.Version), "-dev")
		if verIsDev != isDev {
			continue
		}
		obj := make(map[string]any)
		_ = json.Unmarshal(v.RawMeta, &obj)
		obj["name"] = pkgName
		obj["version"] = v.Version
		obj["dist"] = map[string]any{
			"type":   "zip",
			"url":    distPublicURL(baseURL, h.deps.MountPrefix, pkgName, v.Version),
			"shasum": v.SHA1,
		}
		list = append(list, obj)
	}
	if len(list) == 0 && isDev {
		// Composer v2 requests ~dev.json alongside .json; empty packages map is valid.
		body := []byte(`{"packages":{}}`)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
		return
	}
	payload := map[string]any{
		"packages": map[string]any{
			pkgName: list,
		},
	}
	packages.WriteJSON(w, r, payload, "no-cache")
}

func (h *handler) handleDistDownload(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	if len(parts) != 3 {
		writeComposerError(w, http.StatusNotFound, "not found")
		return
	}
	pkgName, err := NormalizePackageName(parts[0] + "/" + parts[1])
	if err != nil {
		writeComposerError(w, http.StatusNotFound, "invalid package name")
		return
	}
	verRaw, ok := strings.CutSuffix(parts[2], ".zip")
	if !ok {
		writeComposerError(w, http.StatusNotFound, "not found")
		return
	}
	if unesc, err := url.PathUnescape(verRaw); err == nil {
		verRaw = unesc
	}
	version, err := ValidateVersion(verRaw)
	if err != nil {
		writeComposerError(w, http.StatusNotFound, "invalid version")
		return
	}
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeComposerError(w, http.StatusNotFound, "invalid package name")
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeComposerError); !ok {
		return
	}

	// 1. Check hosted version first (skip if labeled origin=cached so upstream cache path runs cleanly).
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)
	if !isCached {
		if served, err := h.tryServeZip(w, r, h.deps.Registry, repo, pkgName, version); err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "composer: serve hosted zip", "repo", repo, "version", version, "error", err)
			writeComposerError(w, http.StatusInternalServerError, "failed to serve archive")
			return
		} else if served {
			return
		}
		// Never fall through to public upstreams if the package is hosted locally.
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && idx != nil {
			writeComposerError(w, http.StatusNotFound, "package version not found")
			return
		} else if err != nil && !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.ErrorContext(r.Context(), "composer: load hosted index", "repo", repo, "error", err)
			writeComposerError(w, http.StatusInternalServerError, "failed to load package index")
			return
		}
	}

	// 2. Fall through to matching upstream pull-through cache.
	if u := packages.MatchUpstream(h.upstreams, pkgName); u != nil {
		h.handleUpstreamDist(w, r, u, pkgName, repo, version)
		return
	}
	writeComposerError(w, http.StatusNotFound, "package version not found")
}

func (h *handler) tryServeZip(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo, pkgName, version string) (bool, error) {
	m, _, err := packages.ReadManifest(r.Context(), reg, repo, packages.EncodeCacheTag("v", version))
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) || errors.Is(err, oci.ErrManifestInvalid) {
			return false, nil
		}
		return false, err
	}
	if len(m.Layers) == 0 {
		return false, nil
	}
	return packages.ServeBlob(w, r, reg, repo, m.Layers[0], packages.ServeBlobOptions{
		ContentType:  "application/zip",
		CacheControl: "public, max-age=31536000, immutable",
		Filename:     zipFilename(pkgName, version),
		Attachment:   true,
	})
}

func (h *handler) handleDelete(w http.ResponseWriter, r *http.Request, rawPkg, rawVer string) {
	pkgName, err := NormalizePackageName(rawPkg)
	if err != nil {
		writeComposerError(w, http.StatusBadRequest, err.Error())
		return
	}
	version, err := ValidateVersion(rawVer)
	if err != nil {
		writeComposerError(w, http.StatusBadRequest, err.Error())
		return
	}
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeComposerError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, writeComposerError); !ok {
		return
	}

	found := false
	if err := h.updateIndex(r.Context(), repo, pkgName, func(idx *PackageIndex) {
		kept := idx.Versions[:0]
		for _, v := range idx.Versions {
			if v.Version == version {
				found = true
				continue
			}
			kept = append(kept, v)
		}
		idx.Versions = kept
		recomputeComposerLatest(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			writeComposerError(w, http.StatusNotFound, "package not found")
			return
		}
		writeComposerError(w, http.StatusInternalServerError, "failed to update index")
		return
	}
	if !found {
		writeComposerError(w, http.StatusNotFound, "version not found")
		return
	}
	_ = h.deps.Registry.DeleteTag(r.Context(), repo, packages.EncodeCacheTag("v", version))
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) readIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	return packages.ReadJSONIndex[PackageIndex](ctx, h.deps.Registry, repo, indexTag)
}

func recomputeComposerLatest(idx *PackageIndex) {
	idx.Latest = ""
	for _, v := range idx.Versions {
		if idx.Latest == "" || packages.CompareVersions(v.Version, idx.Latest) > 0 {
			idx.Latest = v.Version
		}
	}
}

func (h *handler) updateIndex(ctx context.Context, repo, pkgName string, mutate func(*PackageIndex)) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[PackageIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		Init:            func() *PackageIndex { return &PackageIndex{Name: pkgName} },
		Annotate: func(idx *PackageIndex) map[string]string {
			return map[string]string{
				AnnotationPackage:                      idx.Name,
				"org.opencontainers.image.title":       idx.Name,
				"org.opencontainers.image.version":     idx.Latest,
				"org.opencontainers.image.description": idx.Description,
			}
		},
	}, func(idx *PackageIndex) error {
		mutate(idx)
		return nil
	})
}

func extractComposerJSON(zr *zip.Reader) ([]byte, error) {
	var candidate *zip.File
	bestDepth := 999
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		clean := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "./")
		clean = strings.TrimPrefix(clean, "/")
		if path.Base(clean) != "composer.json" {
			continue
		}
		depth := strings.Count(clean, "/")
		if depth <= 1 && depth < bestDepth {
			candidate = f
			bestDepth = depth
		}
	}
	if candidate == nil {
		return nil, errors.New("zip archive missing root composer.json")
	}
	rc, err := candidate.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxComposerJSON+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxComposerJSON {
		return nil, errors.New("composer.json exceeds size limit")
	}
	return data, nil
}

func distPublicURL(baseURL, mountPrefix, pkgName, version string) string {
	return fmt.Sprintf("%s%s/dist/%s/%s.zip", baseURL, mountPrefix, pkgName, url.PathEscape(version))
}

func zipFilename(pkgName, version string) string {
	safe := strings.ReplaceAll(pkgName, "/", "-")
	return fmt.Sprintf("%s-%s.zip", safe, version)
}
