// Package gomod implements a composable Go Module Proxy (GOPROXY) and module
// upload handler backed by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/go:
//   - PUT /pkg/go/upload                             publish a Go module .zip
//   - GET /pkg/go/<module>/@v/list                   list published versions
//   - GET /pkg/go/<module>/@latest                   highest SemVer .info JSON
//   - GET /pkg/go/<module>/@v/<version>.info         version metadata JSON
//   - GET /pkg/go/<module>/@v/<version>.mod          raw go.mod file
//   - GET /pkg/go/<module>/@v/<version>.zip          module zip archive
package gomod

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const (
	// ModuleName is the mount segment (/pkg/go) and OCI repository suffix (<module>/go).
	ModuleName = "go"

	// ArtifactType identifies Go module manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.go.v1"

	// MediaTypeInfo is the config media type holding GOPROXY .info JSON.
	MediaTypeInfo = "application/vnd.ohseeeye.go.info.v1+json"
	// MediaTypeMod is the layer media type holding a module's go.mod file.
	MediaTypeMod = "application/vnd.ohseeeye.go.mod.v1"
	// MediaTypeZip is the layer media type holding a module's .zip archive.
	MediaTypeZip = "application/vnd.ohseeeye.go.zip.v1"

	// AnnotationModule stores the canonical Go module path.
	AnnotationModule = "org.ohseeeye.go.module"
	// AnnotationVersion stores the canonical Go module version.
	AnnotationVersion = "org.ohseeeye.go.version"
	// AnnotationTime stores the RFC 3339 publish timestamp.
	AnnotationTime = "org.ohseeeye.go.time"

	maxZipBytes = 256 << 20 // 256 MiB
	maxModBytes = 16 << 20  // 16 MiB
)

// VersionInfo matches the standard GOPROXY .info JSON structure.
type VersionInfo struct {
	Version string    `json:"Version"`
	Time    time.Time `json:"Time"`
}

// Options configures the Go module registry package.
type Options struct {
	// Upstreams lists ordered read-through pull-through cache upstreams.
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for Go modules.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only Go module registry package.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a Go module registry package with optional
// pull-through cache upstreams.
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
	}
}

// RepoForModule maps a canonical Go module path to its OCI repository name
// using the "/go" suffix (for example "github.com/ohseeeye/cairn/go").
// Lowercase OCI-valid module paths are preserved verbatim; paths containing
// uppercase letters or '~' are normalized with a deterministic hash suffix so
// distinct case-sensitive Go module paths never collide.
func RepoForModule(modulePath string) (string, error) {
	if err := module.CheckPath(modulePath); err != nil {
		return "", fmt.Errorf("invalid module path: %w", err)
	}
	candidate := modulePath + "/" + ModuleName
	if ociref.IsValidRepository(candidate) && len(candidate) <= 255 {
		return candidate, nil
	}
	parts := strings.Split(modulePath, "/")
	norm := make([]string, 0, len(parts))
	for _, seg := range parts {
		clean := sanitizeSegment(strings.ToLower(seg))
		if clean == "" {
			clean = "m"
		}
		norm = append(norm, clean)
	}
	sum := sha256.Sum256([]byte(modulePath))
	suffix := "-u" + hex.EncodeToString(sum[:4])
	norm[len(norm)-1] += suffix
	repo := strings.Join(norm, "/") + "/" + ModuleName
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		// Fall back to a compact hash-only repo name for extraordinarily long paths.
		repo = "mod-" + hex.EncodeToString(sum[:16]) + "/" + ModuleName
	}
	return repo, nil
}

func sanitizeSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSep := true
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastSep = false
			continue
		}
		if (c == '.' || c == '-' || c == '_') && !lastSep {
			b.WriteByte('-')
			lastSep = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

type handler struct {
	deps       packages.Deps
	upstreams  []*packages.Upstream
	indexCache packages.TTLCache[string, []byte]
	fillFlight packages.Singleflight[string, struct{}]
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel, ok := strings.CutPrefix(r.URL.Path, h.deps.MountPrefix)
	if !ok {
		http.NotFound(w, r)
		return
	}

	if rel == "/upload" {
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", http.MethodPut)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleUpload(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rel = strings.TrimPrefix(rel, "/")
	if modEsc, ok := strings.CutSuffix(rel, "/@latest"); ok {
		h.handleLatest(w, r, modEsc)
		return
	}
	if modEsc, rest, ok := strings.Cut(rel, "/@v/"); ok {
		if rest == "list" {
			h.handleList(w, r, modEsc)
			return
		}
		switch {
		case strings.HasSuffix(rest, ".info"):
			h.handleVersionAsset(w, r, modEsc, strings.TrimSuffix(rest, ".info"), "info")
			return
		case strings.HasSuffix(rest, ".mod"):
			h.handleVersionAsset(w, r, modEsc, strings.TrimSuffix(rest, ".mod"), "mod")
			return
		case strings.HasSuffix(rest, ".zip"):
			h.handleVersionAsset(w, r, modEsc, strings.TrimSuffix(rest, ".zip"), "zip")
			return
		}
	}

	http.NotFound(w, r)
}

func (h *handler) handleUpload(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}

	// Stream the module zip directly into the OCI blob store's staging repo
	// (no /tmp file or full-archive RAM buffer), inspect go.mod via GetBlobRange,
	// then zero-copy promote via MountBlob once repo & permissions are verified.
	staged, err := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, r.Body, packages.StreamOptions{
		MaxBytes:    maxZipBytes,
		MediaType:   MediaTypeZip,
		RejectEmpty: true,
	})
	if err != nil {
		switch {
		case errors.Is(err, packages.ErrStreamEmpty):
			http.Error(w, "empty upload body", http.StatusBadRequest)
		case errors.Is(err, packages.ErrStreamTooLarge):
			http.Error(w, "module zip exceeds maximum size", http.StatusRequestEntityTooLarge)
		default:
			http.Error(w, "failed to read upload body", http.StatusBadRequest)
		}
		return
	}
	defer packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)

	ra := packages.NewBlobReaderAt(r.Context(), h.deps.Registry, packages.StagingRepo, staged.Descriptor.Digest, staged.Size)
	modPath, version, modBytes, err := inspectModuleZip(ra, staged.Size)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	repo, err := RepoForModule(modPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, nil) {
		return
	}
	tag := packages.EncodeTag(version)

	// Go module versions are immutable; reject duplicates.
	if _, err := h.deps.Registry.ResolveTag(r.Context(), repo, tag); err == nil {
		http.Error(w, "module version already exists", http.StatusConflict)
		return
	} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: check existing tag", "repo", repo, "tag", tag, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC().Truncate(time.Second)
	info := VersionInfo{Version: version, Time: now}
	infoBytes, err := json.Marshal(info)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeInfo, infoBytes)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: push info blob", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	modDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeMod, modBytes)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: push go.mod blob", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	modDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": "go.mod",
	}

	zipDesc, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor, repo, MediaTypeZip)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: promote zip blob", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	zipDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": version + ".zip",
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{modDesc, zipDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":   modPath,
			"org.opencontainers.image.version": version,
			"org.opencontainers.image.created": now.Format(time.RFC3339),
			AnnotationModule:                   modPath,
			AnnotationVersion:                  version,
			AnnotationTime:                     now.Format(time.RFC3339),
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if _, err := h.deps.Registry.PushManifest(r.Context(), repo, manifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{tag},
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: push manifest", "repo", repo, "tag", tag, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(infoBytes)
}

func inspectModuleZip(ra io.ReaderAt, size int64) (modPath, version string, modBytes []byte, err error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return "", "", nil, fmt.Errorf("invalid zip archive: %w", err)
	}
	if len(zr.File) == 0 {
		return "", "", nil, errors.New("module zip contains no files")
	}

	var prefix string
	var modFile *zip.File
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "..") {
			return "", "", nil, fmt.Errorf("invalid zip entry path %q", f.Name)
		}
		atIdx := strings.IndexByte(f.Name, '@')
		if atIdx <= 0 {
			return "", "", nil, fmt.Errorf("zip entry %q missing <module>@<version>/ prefix", f.Name)
		}
		afterAt := f.Name[atIdx+1:]
		slashIdx := strings.IndexByte(afterAt, '/')
		if slashIdx <= 0 {
			return "", "", nil, fmt.Errorf("zip entry %q missing <module>@<version>/ prefix", f.Name)
		}
		entryMod := f.Name[:atIdx]
		entryVer := afterAt[:slashIdx]
		entryPrefix := entryMod + "@" + entryVer + "/"
		if prefix == "" {
			prefix = entryPrefix
			modPath = entryMod
			version = entryVer
		} else if entryPrefix != prefix {
			return "", "", nil, fmt.Errorf("zip contains multiple module prefixes: %q and %q", prefix, entryPrefix)
		}
		if f.Name == prefix+"go.mod" && !f.FileInfo().IsDir() {
			modFile = f
		}
	}

	if err := module.Check(modPath, version); err != nil {
		return "", "", nil, fmt.Errorf("invalid module or version: %w", err)
	}

	if modFile != nil {
		rc, err := modFile.Open()
		if err != nil {
			return "", "", nil, fmt.Errorf("open go.mod in zip: %w", err)
		}
		defer rc.Close()
		modBytes, err = io.ReadAll(io.LimitReader(rc, maxModBytes+1))
		if err != nil {
			return "", "", nil, fmt.Errorf("read go.mod in zip: %w", err)
		}
		if len(modBytes) > maxModBytes {
			return "", "", nil, errors.New("go.mod exceeds maximum size")
		}
		parsed, err := modfile.ParseLax("go.mod", modBytes, nil)
		if err != nil {
			return "", "", nil, fmt.Errorf("invalid go.mod: %w", err)
		}
		if parsed.Module == nil || parsed.Module.Mod.Path != modPath {
			got := ""
			if parsed.Module != nil {
				got = parsed.Module.Mod.Path
			}
			return "", "", nil, fmt.Errorf("go.mod module path %q does not match zip prefix %q", got, modPath)
		}
	} else {
		if !strings.HasSuffix(version, "+incompatible") && semver.Major(version) != "v0" && semver.Major(version) != "v1" {
			return "", "", nil, errors.New("missing go.mod in module zip")
		}
		modBytes = []byte("module " + modPath + "\n")
	}

	return modPath, version, modBytes, nil
}

func (h *handler) listVersions(ctx context.Context, modPath, repo string) ([]string, error) {
	seen := make(map[string]struct{})
	if h.deps.Manifests != nil {
		tagged := true
		for desc, err := range h.deps.Manifests.Manifests(ctx, repo, &storage.ManifestSearchParameters{
			Tagged:        &tagged,
			ArtifactTypes: []string{ArtifactType},
			Annotations:   map[string]string{AnnotationModule: modPath},
		}) {
			if err != nil {
				return nil, err
			}
			if v := desc.Annotations[AnnotationVersion]; semver.IsValid(v) {
				seen[v] = struct{}{}
			}
		}
	} else {
		for tag, err := range h.deps.Registry.Tags(ctx, repo, nil) {
			if errors.Is(err, oci.ErrNameUnknown) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			v := packages.DecodeTag(tag)
			if semver.IsValid(v) {
				seen[v] = struct{}{}
			}
		}
	}
	versions := make([]string, 0, len(seen))
	for v := range seen {
		versions = append(versions, v)
	}
	slices.SortFunc(versions, semver.Compare)
	return versions, nil
}

func (h *handler) handleList(w http.ResponseWriter, r *http.Request, modEsc string) {
	modPath, err := module.UnescapePath(modEsc)
	if err != nil {
		http.Error(w, "invalid module path", http.StatusBadRequest)
		return
	}
	repo, err := RepoForModule(modPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}
	if h.deps.Labels != nil && h.deps.Labels.IsCached(repo) {
		if u := packages.MatchUpstream(h.upstreams, modPath); u != nil {
			h.handleUpstreamList(w, r, u, modPath, modEsc)
			return
		}
	}
	versions, err := h.listVersions(r.Context(), modPath, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: list versions", "module", modPath, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		if !module.IsPseudoVersion(v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		if u := packages.MatchUpstream(h.upstreams, modPath); u != nil {
			h.handleUpstreamList(w, r, u, modPath, modEsc)
			return
		}
		http.NotFound(w, r)
		return
	}
	body := strings.Join(out, "\n") + "\n"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, body)
}

func (h *handler) handleLatest(w http.ResponseWriter, r *http.Request, modEsc string) {
	modPath, err := module.UnescapePath(modEsc)
	if err != nil {
		http.Error(w, "invalid module path", http.StatusBadRequest)
		return
	}
	repo, err := RepoForModule(modPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}
	if h.deps.Labels != nil && h.deps.Labels.IsCached(repo) {
		if u := packages.MatchUpstream(h.upstreams, modPath); u != nil {
			h.handleUpstreamLatest(w, r, u, modPath, modEsc)
			return
		}
	}
	versions, err := h.listVersions(r.Context(), modPath, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: list latest", "module", modPath, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if len(versions) == 0 {
		if u := packages.MatchUpstream(h.upstreams, modPath); u != nil {
			h.handleUpstreamLatest(w, r, u, modPath, modEsc)
			return
		}
		http.NotFound(w, r)
		return
	}
	// Prefer highest non-prerelease version; fall back to highest prerelease.
	latest := ""
	for i := len(versions) - 1; i >= 0; i-- {
		if semver.Prerelease(versions[i]) == "" {
			latest = versions[i]
			break
		}
	}
	if latest == "" {
		latest = versions[len(versions)-1]
	}
	w.Header().Set("Cache-Control", "no-cache")
	served, err := h.tryServeVersionAsset(w, r, h.deps.Registry, modPath, repo, latest, "info", false)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: serve latest", "repo", repo, "version", latest, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !served {
		http.NotFound(w, r)
	}
}

func (h *handler) handleVersionAsset(w http.ResponseWriter, r *http.Request, modEsc, verEsc, kind string) {
	modPath, err := module.UnescapePath(modEsc)
	if err != nil {
		http.Error(w, "invalid module path", http.StatusBadRequest)
		return
	}
	version, err := module.UnescapeVersion(verEsc)
	if err != nil {
		http.Error(w, "invalid version", http.StatusBadRequest)
		return
	}
	if err := module.Check(modPath, version); err != nil {
		http.Error(w, "invalid module or version", http.StatusBadRequest)
		return
	}
	repo, err := RepoForModule(modPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	// 1. Local hosted storage always takes precedence.
	served, err := h.tryServeVersionAsset(w, r, h.deps.Registry, modPath, repo, version, kind, true)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: serve local asset", "repo", repo, "version", version, "kind", kind, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if served {
		return
	}

	// 2. Otherwise check the first matching pull-through upstream.
	u := packages.MatchUpstream(h.upstreams, modPath)
	if u == nil {
		http.NotFound(w, r)
		return
	}
	h.handleUpstreamVersionAsset(w, r, u, modPath, modEsc, version, verEsc, repo, kind)
}

func (h *handler) tryServeVersionAsset(w http.ResponseWriter, r *http.Request, reg oci.Registry, modPath, repo, version, kind string, immutable bool) (bool, error) {
	tag := packages.EncodeTag(version)
	mr, err := reg.GetTag(r.Context(), repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return false, nil
		}
		return false, err
	}
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return false, readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.ArtifactType != ArtifactType {
		return false, nil
	}
	if got := manifest.Annotations[AnnotationModule]; got != "" && got != modPath {
		return false, nil
	}

	var target oci.Descriptor
	var contentType string
	switch kind {
	case "info":
		if manifest.Config == nil {
			return false, nil
		}
		target = *manifest.Config
		contentType = "application/json"
	case "mod":
		for _, layer := range manifest.Layers {
			if layer.MediaType == MediaTypeMod {
				target = layer
				break
			}
		}
		contentType = "text/plain; charset=utf-8"
	case "zip":
		for _, layer := range manifest.Layers {
			if layer.MediaType == MediaTypeZip {
				target = layer
				break
			}
		}
		contentType = "application/zip"
	}
	if target.Digest == "" {
		return false, nil
	}

	if immutable {
		w.Header().Set("Cache-Control", "public, immutable, max-age=31536000")
	}

	if kind == "zip" {
		if rd, ok := reg.(ociserver.Redirecter); ok {
			redirected, location, err := rd.Redirect(r, target, repo)
			if err == nil && redirected && location != "" {
				http.Redirect(w, r, location, http.StatusTemporaryRedirect)
				return true, nil
			}
		}
	}

	br, err := reg.GetBlob(r.Context(), repo, target.Digest)
	if err != nil {
		if errors.Is(err, oci.ErrBlobUnknown) || errors.Is(err, oci.ErrNameUnknown) {
			return false, nil
		}
		return false, err
	}
	defer br.Close()

	w.Header().Set("Content-Type", contentType)
	if target.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(target.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true, nil
	}
	_, _ = io.Copy(w, br)
	return true, nil
}
