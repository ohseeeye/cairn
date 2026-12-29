// Package generic implements a composable Generic Package / Binary Release
// repository (/pkg/generic) backed by Cairn's OCI storage.
//
// Endpoints mounted at /pkg/generic:
//   - GET/HEAD /pkg/generic/                                   (service probe)
//   - GET/HEAD /pkg/generic/<pkg...>/versions.json             (package & versions JSON)
//   - PUT      /pkg/generic/<pkg...>/<ver>/<filename>          (upload binary / asset)
//   - PUT      /pkg/generic/<pkg...>/<ver>/_notes              (set Markdown release notes)
//   - GET/HEAD /pkg/generic/<pkg...>/<ver>/<filename>          (download asset; <ver> may be "latest")
//   - GET/HEAD /pkg/generic/<pkg...>/<ver>/<filename>.sha256   (dynamic SHA-256 checksum)
//   - GET/HEAD /pkg/generic/<pkg...>/<ver>/<filename>.sha512   (dynamic SHA-512 checksum)
//   - GET/HEAD /pkg/generic/<pkg...>/<ver>/SHA256SUMS          (dynamic sha256sum manifest)
//   - DELETE   /pkg/generic/<pkg...>/<ver>[/<filename>]        (delete file or entire version)
package generic

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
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
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/generic) and OCI repo suffix (<pkg>/generic).
	ModuleName = "generic"

	// ArtifactType identifies Generic Package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.generic.v1"

	// MediaTypeIndex is the config media type for per-package _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.generic.index.v1+json"
	// MediaTypeVersion is the config media type for a single version manifest.
	MediaTypeVersion = "application/vnd.ohseeeye.generic.version.v1+json"
	// MediaTypeFile is the default layer media type for generic binary assets.
	MediaTypeFile = "application/octet-stream"

	// AnnotationPackage stores the generic package name (e.g. "ohseeeye/cairn").
	AnnotationPackage = "org.ohseeeye.generic.package"
	// AnnotationVersion stores the package release version (e.g. "v1.2.3").
	AnnotationVersion = "org.ohseeeye.generic.version"

	indexTag      = "_index"
	maxFileBytes  = 2 << 30 // 2 GiB
	maxNotesBytes = 256 << 10
)

var (
	validSegRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	validVersionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	validFileRE    = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)
)

// Module implements [packages.Module] for Generic Package / Binary hosting.
type Module struct{}

var _ packages.Module = (*Module)(nil)

// New constructs a Generic Package registry module.
func New() *Module { return &Module{} }

func (m *Module) Name() string         { return ModuleName }
func (m *Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{deps: deps}
}

// RepoForPackage maps a generic package name (flat like "cairn" or namespaced
// like "ohseeeye/cairn") to its canonical OCI repository ("<pkg>/generic").
func RepoForPackage(name string) (string, error) {
	name = strings.Trim(strings.TrimSpace(name), "/")
	if name == "" {
		return "", errors.New("generic package name must not be empty")
	}
	parts := strings.Split(name, "/")
	norm := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") || !validSegRE.MatchString(seg) {
			return "", fmt.Errorf("invalid generic package name %q", name)
		}
		norm = append(norm, strings.ToLower(seg))
	}
	repo := strings.Join(norm, "/") + "/" + ModuleName
	if !ociref.IsValidRepository(repo) {
		return "", fmt.Errorf("invalid OCI repository for generic package %q", name)
	}
	return repo, nil
}

// PackageFromRepo recovers the package name from "<pkg...>/generic".
func PackageFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" {
		return "", false
	}
	return base, true
}

// FileEntry describes one asset uploaded for a generic package version.
type FileEntry struct {
	Filename    string     `json:"filename"`
	Size        int64      `json:"size"`
	Digest      oci.Digest `json:"digest"`
	SHA256      string     `json:"sha256"`
	SHA512      string     `json:"sha512"`
	ContentType string     `json:"content_type,omitempty"`
	UploadedAt  string     `json:"uploaded_at"`
}

// VersionEntry records one release version and all of its assets.
type VersionEntry struct {
	Version   string      `json:"version"`
	Notes     string      `json:"notes,omitempty"`
	UpdatedAt string      `json:"updated_at"`
	Files     []FileEntry `json:"files"`
}

// PackageIndex is persisted in the per-package _index manifest config blob.
type PackageIndex struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Latest      string         `json:"latest,omitempty"`
	UpdatedAt   string         `json:"updated_at,omitempty"`
	Versions    []VersionEntry `json:"versions"`
}

type handler struct {
	deps packages.Deps
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, h.deps.MountPrefix)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil); !ok {
				return
			}
			writeText(w, r, "Cairn Generic Package repository\n", "no-cache")
			return
		}
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if strings.HasSuffix(rel, "/") {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if len(parts) >= 2 && parts[len(parts)-1] == "versions.json" {
			pkgName := strings.Join(parts[:len(parts)-1], "/")
			h.handleVersionsJSON(w, r, pkgName)
			return
		}
		if len(parts) < 3 {
			http.NotFound(w, r)
			return
		}
		pkgName := strings.Join(parts[:len(parts)-2], "/")
		version := parts[len(parts)-2]
		filename := parts[len(parts)-1]
		h.handleGetFile(w, r, pkgName, version, filename)

	case http.MethodPut:
		if len(parts) < 3 {
			http.Error(w, "expected /pkg/generic/<package>/<version>/<filename>", http.StatusBadRequest)
			return
		}
		pkgName := strings.Join(parts[:len(parts)-2], "/")
		version := parts[len(parts)-2]
		filename := parts[len(parts)-1]
		h.handlePut(w, r, pkgName, version, filename)

	case http.MethodDelete:
		if len(parts) < 2 {
			http.Error(w, "expected /pkg/generic/<package>/<version>[/<filename>]", http.StatusBadRequest)
			return
		}
		h.handleDelete(w, r, parts)

	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *handler) handlePut(w http.ResponseWriter, r *http.Request, pkgName, version, filename string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.EqualFold(version, "latest") || !validVersionRE.MatchString(version) {
		http.Error(w, fmt.Sprintf("invalid version %q", version), http.StatusBadRequest)
		return
	}
	if !validFileRE.MatchString(filename) || filename == "." || filename == ".." {
		http.Error(w, fmt.Sprintf("invalid filename %q", filename), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, nil); !ok {
		return
	}

	// Special endpoint: PUT /pkg/generic/<pkg>/<ver>/_notes stores Markdown release notes.
	if filename == "_notes" {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxNotesBytes+1))
		if err != nil {
			http.Error(w, "failed to read release notes", http.StatusBadRequest)
			return
		}
		if len(raw) > maxNotesBytes {
			http.Error(w, "release notes exceed size limit", http.StatusRequestEntityTooLarge)
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		notes := strings.TrimSpace(string(raw))
		if err := h.updateIndex(r.Context(), repo, pkgName, func(idx *PackageIndex) {
			idx.Name = pkgName
			idx.UpdatedAt = now
			v := findOrAddVersion(idx, version)
			v.Notes = notes
			v.UpdatedAt = now
			recomputeLatest(idx)
		}); err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "generic: update notes", "repo", repo, "version", version, "error", err)
			http.Error(w, "failed to save release notes", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	mt := layerMediaType(filename)
	streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, repo, r.Body, packages.StreamOptions{
		MaxBytes:      maxFileBytes,
		MediaType:     mt,
		ComputeSHA512: true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "file exceeds size limit", http.StatusRequestEntityTooLarge)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "generic: stream file", "repo", repo, "file", filename, "error", err)
		http.Error(w, "failed to store file", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	ct := contentTypeForFilename(filename)
	fe := FileEntry{
		Filename:    filename,
		Size:        streamed.Size,
		Digest:      streamed.Descriptor.Digest,
		SHA256:      streamed.SHA256,
		SHA512:      hex.EncodeToString(streamed.SHA512),
		ContentType: ct,
		UploadedAt:  now,
	}

	layerDesc := streamed.Descriptor
	layerDesc.MediaType = mt
	layerDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": filename,
	}
	if err := upsertVersionLayer(r.Context(), h.deps.Registry, repo, pkgName, version, layerDesc); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "generic: upsert version manifest", "repo", repo, "version", version, "error", err)
		http.Error(w, "failed to commit version manifest", http.StatusInternalServerError)
		return
	}

	descHeader := strings.TrimSpace(r.Header.Get("X-Cairn-Description"))
	if err := h.updateIndex(r.Context(), repo, pkgName, func(idx *PackageIndex) {
		idx.Name = pkgName
		if descHeader != "" {
			idx.Description = descHeader
		}
		idx.UpdatedAt = now
		v := findOrAddVersion(idx, version)
		v.UpdatedAt = now
		replaced := false
		for i := range v.Files {
			if v.Files[i].Filename == fe.Filename {
				v.Files[i] = fe
				replaced = true
				break
			}
		}
		if !replaced {
			v.Files = append(v.Files, fe)
		}
		recomputeLatest(idx)
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "generic: update index", "repo", repo, "error", err)
		http.Error(w, "failed to update package index", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"package":  pkgName,
		"version":  version,
		"filename": filename,
		"size":     fe.Size,
		"sha256":   fe.SHA256,
		"sha512":   fe.SHA512,
	})
}

func (h *handler) handleVersionsJSON(w http.ResponseWriter, r *http.Request, pkgName string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}
	idx, _, err := h.readIndex(r.Context(), repo)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)

	type fileResp struct {
		Filename   string `json:"filename"`
		Size       int64  `json:"size"`
		SHA256     string `json:"sha256"`
		SHA512     string `json:"sha512"`
		UploadedAt string `json:"uploaded_at"`
		URL        string `json:"url"`
	}
	type verResp struct {
		Version   string     `json:"version"`
		Notes     string     `json:"notes,omitempty"`
		UpdatedAt string     `json:"updated_at"`
		Files     []fileResp `json:"files"`
	}
	vers := make([]verResp, 0, len(idx.Versions))
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		files := make([]fileResp, 0, len(v.Files))
		for _, f := range v.Files {
			files = append(files, fileResp{
				Filename:   f.Filename,
				Size:       f.Size,
				SHA256:     f.SHA256,
				SHA512:     f.SHA512,
				UploadedAt: f.UploadedAt,
				URL:        fmt.Sprintf("%s%s/%s/%s/%s", baseURL, h.deps.MountPrefix, idx.Name, url.PathEscape(v.Version), url.PathEscape(f.Filename)),
			})
		}
		vers = append(vers, verResp{
			Version:   v.Version,
			Notes:     v.Notes,
			UpdatedAt: v.UpdatedAt,
			Files:     files,
		})
	}
	raw, err := json.Marshal(map[string]any{
		"name":        idx.Name,
		"description": idx.Description,
		"latest":      idx.Latest,
		"updated_at":  idx.UpdatedAt,
		"versions":    vers,
	})
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(raw)
}

func (h *handler) handleGetFile(w http.ResponseWriter, r *http.Request, pkgName, version, filename string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}
	idx, _, err := h.readIndex(r.Context(), repo)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	resolvedVer := version
	isLatestAlias := strings.EqualFold(version, "latest")
	if isLatestAlias {
		resolvedVer = idx.Latest
	}
	v := findVersion(idx, resolvedVer)
	if v == nil {
		http.NotFound(w, r)
		return
	}

	// 1. Exact uploaded file match takes priority.
	for _, f := range v.Files {
		if f.Filename == filename {
			cacheControl := "public, max-age=31536000, immutable"
			if isLatestAlias {
				cacheControl = "no-cache"
			}
			if served, err := serveBlobFile(w, r, h.deps.Registry, repo, oci.Descriptor{Digest: f.Digest, Size: f.Size}, f.Filename, f.ContentType, cacheControl); err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "generic: serve file", "repo", repo, "file", filename, "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			} else if served {
				return
			}
			http.NotFound(w, r)
			return
		}
	}

	// 2. Dynamic SHA256SUMS manifest.
	if filename == "SHA256SUMS" && len(v.Files) > 0 {
		sorted := append([]FileEntry(nil), v.Files...)
		slices.SortFunc(sorted, func(a, b FileEntry) int {
			return strings.Compare(a.Filename, b.Filename)
		})
		var b strings.Builder
		for _, f := range sorted {
			b.WriteString(f.SHA256)
			b.WriteString("  ")
			b.WriteString(f.Filename)
			b.WriteByte('\n')
		}
		writeText(w, r, b.String(), "no-cache")
		return
	}

	// 3. Dynamic sidecar .sha256 / .sha512 checksums.
	for _, ext := range []string{".sha256", ".sha512"} {
		if base, ok := strings.CutSuffix(filename, ext); ok && base != "" {
			for _, f := range v.Files {
				if f.Filename == base {
					sum := f.SHA256
					if ext == ".sha512" {
						sum = f.SHA512
					}
					cacheControl := "public, max-age=31536000, immutable"
					if isLatestAlias {
						cacheControl = "no-cache"
					}
					writeText(w, r, sum+"\n", cacheControl)
					return
				}
			}
		}
	}

	http.NotFound(w, r)
}

func (h *handler) handleDelete(w http.ResponseWriter, r *http.Request, parts []string) {
	// Ambiguity resolution for namespaced packages:
	//   DELETE /pkg/generic/<pkg...>/<ver>/<file>  vs  DELETE /pkg/generic/<pkg...>/<ver>
	// Check file-level target first (when len(parts) >= 3) if authorized and matching.
	if len(parts) >= 3 {
		filePkg := strings.Join(parts[:len(parts)-2], "/")
		fileVer := parts[len(parts)-2]
		fileName := parts[len(parts)-1]
		if repo, err := RepoForPackage(filePkg); err == nil {
			if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
				if v := findVersion(idx, fileVer); v != nil && hasFile(v, fileName) {
					if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
						return
					}
					h.deleteFile(w, r, repo, filePkg, fileVer, fileName)
					return
				}
			}
		}
	}

	verPkg := strings.Join(parts[:len(parts)-1], "/")
	ver := parts[len(parts)-1]
	repo, err := RepoForPackage(verPkg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
		return
	}
	h.deleteVersion(w, r, repo, verPkg, ver)
}

func (h *handler) deleteFile(w http.ResponseWriter, r *http.Request, repo, pkgName, version, filename string) {
	deleted := false
	versionEmpty := false
	if err := h.updateIndex(r.Context(), repo, pkgName, func(idx *PackageIndex) {
		for i := range idx.Versions {
			if idx.Versions[i].Version != version {
				continue
			}
			kept := idx.Versions[i].Files[:0]
			for _, f := range idx.Versions[i].Files {
				if f.Filename == filename {
					deleted = true
					continue
				}
				kept = append(kept, f)
			}
			idx.Versions[i].Files = kept
			if len(kept) == 0 {
				versionEmpty = true
				idx.Versions = append(idx.Versions[:i], idx.Versions[i+1:]...)
			}
			break
		}
		recomputeLatest(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to update index", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	if versionEmpty {
		_ = h.deps.Registry.DeleteTag(r.Context(), repo, packages.EncodeTag(version))
	} else {
		_ = removeVersionLayer(r.Context(), h.deps.Registry, repo, version, filename)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) deleteVersion(w http.ResponseWriter, r *http.Request, repo, pkgName, version string) {
	deleted := false
	if err := h.updateIndex(r.Context(), repo, pkgName, func(idx *PackageIndex) {
		for i := range idx.Versions {
			if idx.Versions[i].Version == version {
				deleted = true
				idx.Versions = append(idx.Versions[:i], idx.Versions[i+1:]...)
				break
			}
		}
		recomputeLatest(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to update index", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	_ = h.deps.Registry.DeleteTag(r.Context(), repo, packages.EncodeTag(version))
	w.WriteHeader(http.StatusNoContent)
}

func upsertVersionLayer(ctx context.Context, reg oci.Registry, repo, pkgName, version string, layer oci.Descriptor) error {
	return packages.UpsertVersionLayer(ctx, reg, repo, packages.UpsertLayerSpec{
		Tag:             packages.EncodeTag(version),
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeVersion,
		BuildConfig: func(layers []oci.Descriptor) ([]byte, error) {
			return json.Marshal(map[string]any{
				"name":    pkgName,
				"version": version,
				"files":   len(layers),
			})
		},
		Annotations: map[string]string{
			AnnotationPackage:                  pkgName,
			AnnotationVersion:                  version,
			"org.opencontainers.image.title":   pkgName,
			"org.opencontainers.image.version": version,
		},
	}, layer)
}

func removeVersionLayer(ctx context.Context, reg oci.Registry, repo, version, filename string) error {
	return packages.RemoveVersionLayer(ctx, reg, repo, packages.EncodeTag(version), filename)
}

func (h *handler) readIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	return packages.ReadJSONIndex[PackageIndex](ctx, h.deps.Registry, repo, indexTag)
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

func findVersion(idx *PackageIndex, ver string) *VersionEntry {
	for i := range idx.Versions {
		if idx.Versions[i].Version == ver {
			return &idx.Versions[i]
		}
	}
	return nil
}

func findOrAddVersion(idx *PackageIndex, ver string) *VersionEntry {
	if v := findVersion(idx, ver); v != nil {
		return v
	}
	idx.Versions = append(idx.Versions, VersionEntry{Version: ver})
	return &idx.Versions[len(idx.Versions)-1]
}

func hasFile(v *VersionEntry, filename string) bool {
	for _, f := range v.Files {
		if f.Filename == filename {
			return true
		}
	}
	return false
}

func recomputeLatest(idx *PackageIndex) {
	idx.Latest = ""
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		if len(idx.Versions[i].Files) > 0 {
			idx.Latest = idx.Versions[i].Version
			return
		}
	}
	if len(idx.Versions) > 0 {
		idx.Latest = idx.Versions[len(idx.Versions)-1].Version
	}
}

func serveBlobFile(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, filename, contentType, cacheControl string) (bool, error) {
	if contentType == "" {
		contentType = contentTypeForFilename(filename)
	}
	return packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  contentType,
		CacheControl: cacheControl,
		Filename:     filename,
		Attachment:   true,
	})
}

func writeText(w http.ResponseWriter, r *http.Request, body, cacheControl string) {
	packages.WriteText(w, r, body, cacheControl)
}

func layerMediaType(filename string) string {
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return "application/gzip"
	case strings.HasSuffix(lower, ".zip"):
		return "application/zip"
	case strings.HasSuffix(lower, ".asc"), strings.HasSuffix(lower, ".sig"):
		return "application/pgp-signature"
	case strings.HasSuffix(lower, ".json"):
		return "application/json"
	case strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".md"):
		return "text/plain"
	default:
		return MediaTypeFile
	}
}

func contentTypeForFilename(filename string) string {
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return "application/gzip"
	case strings.HasSuffix(lower, ".zip"):
		return "application/zip"
	case strings.HasSuffix(lower, ".asc"), strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".md"):
		return "text/plain; charset=utf-8"
	case strings.HasSuffix(lower, ".json"):
		return "application/json"
	default:
		if ct := mime.TypeByExtension(path.Ext(filename)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}
