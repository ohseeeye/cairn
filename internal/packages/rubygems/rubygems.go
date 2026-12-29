// Package rubygems implements a composable RubyGems / Bundler Compact Index
// repository (/pkg/rubygems) backed by Cairn's OCI storage.
//
// Endpoints mounted at /pkg/rubygems:
//   - GET/HEAD /pkg/rubygems/                       (service probe)
//   - GET/HEAD /pkg/rubygems/names                  (Compact Index gem names)
//   - GET/HEAD /pkg/rubygems/versions               (Compact Index versions list)
//   - GET/HEAD /pkg/rubygems/info/<gem>             (Compact Index per-gem info)
//   - GET/HEAD /pkg/rubygems/gems/<file>.gem        (gem download)
//   - POST/PUT /pkg/rubygems/api/v1/gems            (gem push)
//   - DELETE   /pkg/rubygems/api/v1/gems/yank       (gem yank)
//   - GET/HEAD /pkg/rubygems/api/v1/gems/<gem>.json (gem info JSON)
//   - GET/HEAD /pkg/rubygems/api/v1/versions/<gem>.json
//   - GET/HEAD /pkg/rubygems/{specs,latest_specs,prerelease_specs}.4.8.gz
//   - GET/HEAD /pkg/rubygems/quick/Marshal.4.8/<file>.gemspec.rz
package rubygems

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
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
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/rubygems) and OCI repo suffix (<gem>/rubygems).
	ModuleName = "rubygems"

	// ArtifactType identifies RubyGems manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.rubygems.v1"

	// MediaTypeIndex is the config media type for per-gem _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.rubygems.index.v1+json"
	// MediaTypeMeta is the config media type for a single gem version manifest.
	MediaTypeMeta = "application/vnd.ohseeeye.rubygems.meta.v1+json"
	// MediaTypeGem is the layer media type for .gem archives.
	MediaTypeGem = "application/vnd.ohseeeye.rubygems.gem.v1"

	// AnnotationGem stores the RubyGem name.
	AnnotationGem = "org.ohseeeye.rubygems.gem"
	// AnnotationVersion stores the gem version (or version-platform).
	AnnotationVersion = "org.ohseeeye.rubygems.version"

	indexTag      = "_index"
	maxGemBytes   = 256 << 20 // 256 MiB
	maxIndexBytes = 32 << 20  // 32 MiB (rubygems.org /versions is ~18 MiB)
	maxCASRetries = 10
)

var validGemNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Options configures the RubyGems package registry module.
type Options struct {
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for RubyGems repositories.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only RubyGems registry module.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a RubyGems module with optional pull-through upstreams.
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
		deps:      deps,
		upstreams: m.upstreams,
	}
}

// RepoForGem maps a RubyGem name to its canonical OCI repository name
// ("<lower-gem>/rubygems").
func RepoForGem(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !validGemNameRE.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid gem name %q", name)
	}
	seg := strings.ToLower(name)
	repo := seg + "/" + ModuleName
	if !ociref.IsValidRepository(repo) {
		seg = packages.SanitizeOCISegment(seg)
		repo = seg + "/" + ModuleName
		if seg == "" || !ociref.IsValidRepository(repo) {
			return "", fmt.Errorf("invalid OCI repository for gem %q", name)
		}
	}
	return repo, nil
}

// GemFromRepo recovers the gem name from "<gem>/rubygems".
func GemFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" || strings.Contains(base, "/") {
		return "", false
	}
	return base, true
}

// VersionEntry records one published version/platform of a RubyGem.
type VersionEntry struct {
	Version          string          `json:"version"`
	Platform         string          `json:"platform"`
	FullVersion      string          `json:"full_version"`
	Filename         string          `json:"filename"`
	Prerelease       bool            `json:"prerelease,omitempty"`
	Yanked           bool            `json:"yanked,omitempty"`
	Size             int64           `json:"size"`
	Digest           oci.Digest      `json:"digest"`
	SHA256           string          `json:"sha256"`
	RequiredRuby     string          `json:"required_ruby,omitempty"`
	RequiredRubyGems string          `json:"required_rubygems,omitempty"`
	Dependencies     []GemDependency `json:"dependencies,omitempty"`
	UploadedAt       string          `json:"uploaded_at"`
}

// PackageIndex is persisted in the per-gem _index manifest config blob.
type PackageIndex struct {
	Name        string         `json:"name"`
	Summary     string         `json:"summary,omitempty"`
	Description string         `json:"description,omitempty"`
	Homepage    string         `json:"homepage,omitempty"`
	Authors     []string       `json:"authors,omitempty"`
	Licenses    []string       `json:"licenses,omitempty"`
	Latest      string         `json:"latest,omitempty"`
	UpdatedAt   string         `json:"updated_at,omitempty"`
	Versions    []VersionEntry `json:"versions"`
}

type handler struct {
	deps      packages.Deps
	upstreams []*packages.Upstream
	metaCache packages.TTLCache[string, []byte]
	gemSF     packages.Singleflight[string, oci.Descriptor]
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, h.deps.MountPrefix)
	rel = strings.TrimPrefix(rel, "/")

	if rel == "" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil); !ok {
				return
			}
			writeText(w, r, "Cairn RubyGems repository\n", "no-cache")
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch {
	case rel == "api/v1/gems":
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			h.handlePush(w, r)
			return
		}
		w.Header().Set("Allow", "POST, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

	case rel == "api/v1/gems/yank":
		if r.Method == http.MethodDelete {
			h.handleYank(w, r)
			return
		}
		w.Header().Set("Allow", "DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

	case strings.HasPrefix(rel, "api/v1/gems/") && strings.HasSuffix(rel, ".json"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gemName := strings.TrimSuffix(strings.TrimPrefix(rel, "api/v1/gems/"), ".json")
		h.handleGemJSON(w, r, gemName)

	case strings.HasPrefix(rel, "api/v1/versions/") && strings.HasSuffix(rel, ".json"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gemName := strings.TrimSuffix(strings.TrimPrefix(rel, "api/v1/versions/"), ".json")
		h.handleVersionsJSON(w, r, gemName)

	case rel == "names":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleNames(w, r)

	case rel == "versions":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleVersions(w, r)

	case strings.HasPrefix(rel, "info/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gemName := strings.TrimPrefix(rel, "info/")
		if gemName == "" || strings.Contains(gemName, "/") {
			http.NotFound(w, r)
			return
		}
		h.handleInfo(w, r, gemName)

	case strings.HasPrefix(rel, "gems/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		filename := strings.TrimPrefix(rel, "gems/")
		if filename == "" || strings.Contains(filename, "/") || !strings.HasSuffix(filename, ".gem") {
			http.NotFound(w, r)
			return
		}
		h.handleDownloadGem(w, r, filename)

	case rel == "specs.4.8.gz" || rel == "latest_specs.4.8.gz" || rel == "prerelease_specs.4.8.gz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleSpecs48(w, r, rel)

	case strings.HasPrefix(rel, "quick/Marshal.4.8/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleQuickGemspec(w, r, rel)

	default:
		http.NotFound(w, r)
	}
}

func (h *handler) handlePush(w http.ResponseWriter, r *http.Request) {
	if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil); !ok {
		return
	}

	// Stream incoming .gem into staging repo (zero RAM buffering / zero /tmp files).
	staged, err := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, r.Body, packages.StreamOptions{
		MaxBytes:    maxGemBytes,
		MediaType:   MediaTypeGem,
		RejectEmpty: true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "gem exceeds size limit", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, packages.ErrStreamEmpty) {
			http.Error(w, "empty gem payload", http.StatusBadRequest)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: stage gem", "error", err)
		http.Error(w, "failed to store gem", http.StatusInternalServerError)
		return
	}
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)
		}
	}()

	// Parse metadata.gz from the staged .gem blob.
	br, err := h.deps.Registry.GetBlob(r.Context(), packages.StagingRepo, staged.Descriptor.Digest)
	if err != nil {
		http.Error(w, "failed to read staged gem", http.StatusInternalServerError)
		return
	}
	meta, parseErr := ParseGemMetadata(br)
	_ = br.Close()
	if parseErr != nil {
		http.Error(w, "invalid gem: "+parseErr.Error(), http.StatusBadRequest)
		return
	}

	repo, err := RepoForGem(meta.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, nil); !ok {
		return
	}

	fullVer := FullVersion(meta.Version, meta.Platform)
	filename := fmt.Sprintf("%s-%s.gem", meta.Name, fullVer)

	// Reject duplicate version+platform pushes (matching RubyGems immutability).
	if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
		for _, v := range idx.Versions {
			if v.FullVersion == fullVer && !v.Yanked {
				http.Error(w, fmt.Sprintf("Repushing of gem versions is not allowed (%s %s)", meta.Name, fullVer), http.StatusConflict)
				return
			}
		}
	}

	// Promote staged blob to target repository.
	gemDesc, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor, repo, MediaTypeGem)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: promote gem blob", "repo", repo, "error", err)
		http.Error(w, "failed to commit gem blob", http.StatusInternalServerError)
		return
	}
	cleanupStaged = false
	packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)

	// Write version manifest.
	if err := pushVersionManifest(r.Context(), h.deps.Registry, repo, meta, fullVer, filename, gemDesc); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: push version manifest", "repo", repo, "version", fullVer, "error", err)
		http.Error(w, "failed to commit version manifest", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	entry := VersionEntry{
		Version:          meta.Version,
		Platform:         meta.Platform,
		FullVersion:      fullVer,
		Filename:         filename,
		Prerelease:       IsPrerelease(meta.Version),
		Size:             staged.Size,
		Digest:           gemDesc.Digest,
		SHA256:           staged.SHA256,
		RequiredRuby:     meta.RequiredRuby,
		RequiredRubyGems: meta.RequiredRubyGems,
		Dependencies:     meta.Dependencies,
		UploadedAt:       now,
	}

	if err := h.updateIndex(r.Context(), repo, meta.Name, func(idx *PackageIndex) {
		idx.Name = meta.Name
		if meta.Summary != "" {
			idx.Summary = meta.Summary
		}
		if meta.Description != "" {
			idx.Description = meta.Description
		}
		if meta.Homepage != "" {
			idx.Homepage = meta.Homepage
		}
		if len(meta.Authors) > 0 {
			idx.Authors = meta.Authors
		}
		if len(meta.Licenses) > 0 {
			idx.Licenses = meta.Licenses
		}
		idx.UpdatedAt = now

		replaced := false
		for i := range idx.Versions {
			if idx.Versions[i].FullVersion == fullVer {
				idx.Versions[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Versions = append(idx.Versions, entry)
		}
		recomputeLatest(idx)
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: update index", "repo", repo, "error", err)
		http.Error(w, "failed to update gem index", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "Successfully registered gem: %s (%s)\n", meta.Name, fullVer)
}

func (h *handler) handleYank(w http.ResponseWriter, r *http.Request) {
	if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionDelete, nil); !ok {
		return
	}
	vals := r.URL.Query()
	if r.Body != nil {
		if raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10)); err == nil && len(raw) > 0 {
			if bodyVals, err := url.ParseQuery(string(raw)); err == nil {
				for k, vs := range bodyVals {
					if vals.Get(k) == "" && len(vs) > 0 {
						vals.Set(k, vs[0])
					}
				}
			}
		}
	}
	gemName := strings.TrimSpace(vals.Get("gem_name"))
	version := strings.TrimSpace(vals.Get("version"))
	platform := strings.TrimSpace(vals.Get("platform"))
	if gemName == "" || version == "" {
		http.Error(w, "gem_name and version are required", http.StatusBadRequest)
		return
	}
	repo, err := RepoForGem(gemName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
		return
	}

	fullVer := FullVersion(version, platform)
	found := false
	if err := h.updateIndex(r.Context(), repo, gemName, func(idx *PackageIndex) {
		for i := range idx.Versions {
			if idx.Versions[i].FullVersion == fullVer || (platform == "" && idx.Versions[i].Version == version && idx.Versions[i].Platform == "ruby") {
				idx.Versions[i].Yanked = true
				found = true
				break
			}
		}
		recomputeLatest(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to yank gem", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "Successfully yanked gem: %s (%s)\n", gemName, fullVer)
}

func (h *handler) handleNames(w http.ResponseWriter, r *http.Request) {
	p, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	indexes, err := h.listHostedIndexes(r.Context(), p)
	if err != nil {
		http.Error(w, "failed to list gems", http.StatusInternalServerError)
		return
	}
	var b strings.Builder
	b.WriteString("---\n")
	for _, idx := range indexes {
		if hasActiveVersion(idx) {
			b.WriteString(idx.Name)
			b.WriteByte('\n')
		}
	}
	writeText(w, r, b.String(), "no-cache")
}

func (h *handler) handleVersions(w http.ResponseWriter, r *http.Request) {
	p, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	indexes, err := h.listHostedIndexes(r.Context(), p)
	if err != nil {
		http.Error(w, "failed to list gems", http.StatusInternalServerError)
		return
	}

	var localLines strings.Builder
	for _, idx := range indexes {
		var vers []string
		for _, v := range idx.Versions {
			if v.Yanked {
				continue
			}
			vers = append(vers, v.FullVersion)
		}
		if len(vers) == 0 {
			continue
		}
		infoBody := buildCompactInfo(idx)
		sum := md5.Sum([]byte(infoBody))
		localLines.WriteString(idx.Name)
		localLines.WriteByte(' ')
		localLines.WriteString(strings.Join(vers, ","))
		localLines.WriteByte(' ')
		localLines.WriteString(hex.EncodeToString(sum[:]))
		localLines.WriteByte('\n')
	}

	// If a default catch-all upstream is configured, proxy upstream /versions
	// and append local hosted gem lines (allowed by Bundler Compact Index spec).
	if u := h.primaryUpstream(); u != nil {
		h.handleUpstreamVersions(w, r, u, localLines.String())
		return
	}

	body := "created_at: " + time.Now().UTC().Format(time.RFC3339) + "\n---\n" + localLines.String()
	writeCompactIndexResponse(w, r, []byte(body))
}

func (h *handler) handleInfo(w http.ResponseWriter, r *http.Request, gemName string) {
	repo, err := RepoForGem(gemName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && hasActiveVersion(idx) {
			body := buildCompactInfo(idx)
			writeCompactIndexResponse(w, r, []byte(body))
			return
		}
	}
	if u := h.matchUpstream(gemName); u != nil {
		h.handleUpstreamInfo(w, r, u, gemName)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) handleDownloadGem(w http.ResponseWriter, r *http.Request, filename string) {
	gemName, ver, plat, ok := ParseGemFilename(filename)
	if !ok {
		http.NotFound(w, r)
		return
	}
	repo, err := RepoForGem(gemName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
			for _, v := range idx.Versions {
				if v.Filename == filename && !v.Yanked {
					if served, err := serveGemBlob(w, r, h.deps.Registry, repo, oci.Descriptor{Digest: v.Digest, Size: v.Size}, filename); err != nil {
						h.deps.Logger.ErrorContext(r.Context(), "rubygems: serve gem", "repo", repo, "file", filename, "error", err)
						http.Error(w, "internal server error", http.StatusInternalServerError)
						return
					} else if served {
						return
					}
				}
			}
		}
	}

	if u := h.matchUpstream(gemName); u != nil {
		h.handleUpstreamGem(w, r, u, gemName, repo, FullVersion(ver, plat), filename)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) handleGemJSON(w http.ResponseWriter, r *http.Request, gemName string) {
	repo, err := RepoForGem(gemName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && hasActiveVersion(idx) {
			baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
			var latestEntry VersionEntry
			for i := len(idx.Versions) - 1; i >= 0; i-- {
				if !idx.Versions[i].Yanked {
					latestEntry = idx.Versions[i]
					break
				}
			}
			payload := map[string]any{
				"name":         idx.Name,
				"version":      latestEntry.Version,
				"platform":     latestEntry.Platform,
				"authors":      strings.Join(idx.Authors, ", "),
				"info":         firstNonEmpty(idx.Summary, idx.Description),
				"licenses":     idx.Licenses,
				"homepage_uri": idx.Homepage,
				"gem_uri":      fmt.Sprintf("%s%s/gems/%s", baseURL, h.deps.MountPrefix, url.PathEscape(latestEntry.Filename)),
				"sha":          latestEntry.SHA256,
			}
			writeJSON(w, r, payload)
			return
		}
	}
	if u := h.matchUpstream(gemName); u != nil {
		h.handleUpstreamPassthrough(w, r, u, "api/v1/gems/"+gemName+".json", "application/json")
		return
	}
	http.NotFound(w, r)
}

func (h *handler) handleVersionsJSON(w http.ResponseWriter, r *http.Request, gemName string) {
	repo, err := RepoForGem(gemName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && hasActiveVersion(idx) {
			var out []map[string]any
			for i := len(idx.Versions) - 1; i >= 0; i-- {
				v := idx.Versions[i]
				if v.Yanked {
					continue
				}
				out = append(out, map[string]any{
					"number":       v.Version,
					"platform":     v.Platform,
					"prerelease":   v.Prerelease,
					"sha":          v.SHA256,
					"ruby_version": v.RequiredRuby,
					"created_at":   v.UploadedAt,
				})
			}
			writeJSON(w, r, out)
			return
		}
	}
	if u := h.matchUpstream(gemName); u != nil {
		h.handleUpstreamPassthrough(w, r, u, "api/v1/versions/"+gemName+".json", "application/json")
		return
	}
	http.NotFound(w, r)
}

func (h *handler) handleSpecs48(w http.ResponseWriter, r *http.Request, rel string) {
	p, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	indexes, err := h.listHostedIndexes(r.Context(), p)
	if err != nil {
		http.Error(w, "failed to list gems", http.StatusInternalServerError)
		return
	}
	if len(indexes) == 0 {
		if u := h.primaryUpstream(); u != nil {
			h.handleUpstreamPassthrough(w, r, u, rel, "application/x-gzip")
			return
		}
	}

	var specs []SpecTuple
	for _, idx := range indexes {
		switch rel {
		case "prerelease_specs.4.8.gz":
			for _, v := range idx.Versions {
				if !v.Yanked && v.Prerelease {
					specs = append(specs, SpecTuple{Name: idx.Name, Version: v.Version, Platform: v.Platform})
				}
			}
		case "latest_specs.4.8.gz":
			byPlat := make(map[string]VersionEntry)
			for _, v := range idx.Versions {
				if !v.Yanked && !v.Prerelease {
					byPlat[v.Platform] = v
				}
			}
			for _, v := range byPlat {
				specs = append(specs, SpecTuple{Name: idx.Name, Version: v.Version, Platform: v.Platform})
			}
		default: // specs.4.8.gz
			for _, v := range idx.Versions {
				if !v.Yanked && !v.Prerelease {
					specs = append(specs, SpecTuple{Name: idx.Name, Version: v.Version, Platform: v.Platform})
				}
			}
		}
	}
	slices.SortFunc(specs, func(a, b SpecTuple) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})

	gzBytes, err := EncodeSpecs48Gz(specs)
	if err != nil {
		http.Error(w, "failed to encode specs", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-gzip")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(gzBytes)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(gzBytes)
}

func (h *handler) handleQuickGemspec(w http.ResponseWriter, r *http.Request, rel string) {
	if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil); !ok {
		return
	}
	if u := h.primaryUpstream(); u != nil {
		h.handleUpstreamPassthrough(w, r, u, rel, "application/octet-stream")
		return
	}
	http.NotFound(w, r)
}

func buildCompactInfo(idx *PackageIndex) string {
	var b strings.Builder
	b.WriteString("---\n")
	for _, v := range idx.Versions {
		if v.Yanked {
			continue
		}
		b.WriteString(v.FullVersion)
		b.WriteByte(' ')
		for i, dep := range v.Dependencies {
			if i > 0 {
				b.WriteByte(',')
			}
			// Bundler Compact Index uses '&' to join multiple requirements on one dep.
			req := strings.ReplaceAll(dep.Requirements, ", ", "&")
			b.WriteString(dep.Name)
			b.WriteByte(':')
			b.WriteString(req)
		}
		b.WriteByte('|')
		var reqParts []string
		if v.SHA256 != "" {
			reqParts = append(reqParts, "checksum:"+v.SHA256)
		}
		if v.RequiredRuby != "" && v.RequiredRuby != ">= 0" {
			reqParts = append(reqParts, "ruby:"+strings.ReplaceAll(v.RequiredRuby, ", ", "&"))
		}
		if v.RequiredRubyGems != "" && v.RequiredRubyGems != ">= 0" {
			reqParts = append(reqParts, "rubygems:"+strings.ReplaceAll(v.RequiredRubyGems, ", ", "&"))
		}
		b.WriteString(strings.Join(reqParts, ","))
		b.WriteByte('\n')
	}
	return b.String()
}

func writeCompactIndexResponse(w http.ResponseWriter, r *http.Request, body []byte) {
	sum := md5.Sum(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	w.Header().Set("Accept-Ranges", "bytes")
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	// Support Bundler incremental Range requests (e.g. Range: bytes=N-).
	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func pushVersionManifest(ctx context.Context, reg oci.Registry, repo string, meta *GemMetadata, fullVer, filename string, gemDesc oci.Descriptor) error {
	cfgBytes, err := json.Marshal(map[string]any{
		"name":         meta.Name,
		"version":      meta.Version,
		"platform":     meta.Platform,
		"summary":      meta.Summary,
		"homepage":     meta.Homepage,
		"licenses":     meta.Licenses,
		"dependencies": meta.Dependencies,
	})
	if err != nil {
		return err
	}
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDesc := oci.Descriptor{
		MediaType: MediaTypeMeta,
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := reg.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		return err
	}
	layer := gemDesc
	layer.MediaType = MediaTypeGem
	layer.Annotations = map[string]string{
		"org.opencontainers.image.title": filename,
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{layer},
		Annotations: map[string]string{
			AnnotationGem:                          meta.Name,
			AnnotationVersion:                      fullVer,
			"org.opencontainers.image.title":       meta.Name,
			"org.opencontainers.image.version":     fullVer,
			"org.opencontainers.image.description": meta.Summary,
		},
	}
	mBytes, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{packages.EncodeTag(fullVer)},
	})
	return err
}

func (h *handler) readIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	mr, err := h.deps.Registry.GetTag(ctx, repo, indexTag)
	if err != nil {
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Config == nil {
		return nil, "", oci.ErrManifestInvalid
	}
	br, err := h.deps.Registry.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := io.ReadAll(io.LimitReader(br, 16<<20))
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx PackageIndex
	if err := json.Unmarshal(cfgRaw, &idx); err != nil {
		return nil, "", err
	}
	return &idx, desc.Digest, nil
}

func (h *handler) updateIndex(ctx context.Context, repo, gemName string, mutate func(*PackageIndex)) error {
	var lastErr error
	for range maxCASRetries {
		idx, prevDigest, err := h.readIndex(ctx, repo)
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
				idx = &PackageIndex{Name: gemName}
				prevDigest = ""
			} else {
				return err
			}
		}
		mutate(idx)
		cfgBytes, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgSum := sha256.Sum256(cfgBytes)
		cfgDesc := oci.Descriptor{
			MediaType: MediaTypeIndex,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := h.deps.Registry.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Annotations: map[string]string{
				AnnotationGem:                          idx.Name,
				"org.opencontainers.image.title":       idx.Name,
				"org.opencontainers.image.version":     idx.Latest,
				"org.opencontainers.image.description": firstNonEmpty(idx.Summary, idx.Description),
			},
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{indexTag}}
		if prevDigest != "" {
			params.IfMatch = `"` + string(prevDigest) + `"`
		}
		if _, err := h.deps.Registry.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, params); err != nil {
			if errors.Is(err, oci.ErrManifestInvalid) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("index CAS conflict after %d retries: %w", maxCASRetries, lastErr)
}

func (h *handler) listHostedIndexes(ctx context.Context, p auth.Principal) ([]*PackageIndex, error) {
	var repos []string
	if h.deps.Catalog != nil {
		for s, err := range h.deps.Catalog.Catalog(ctx, &storage.CatalogParameters{}) {
			if err != nil {
				return nil, err
			}
			if !strings.HasSuffix(s.Name, "/"+ModuleName) && !slices.Contains(s.ArtifactTypes, ArtifactType) {
				continue
			}
			if !p.Can(s.Name, auth.ActionPull) {
				continue
			}
			if h.deps.Labels != nil && h.deps.Labels.IsCached(s.Name) {
				continue
			}
			repos = append(repos, s.Name)
		}
	} else {
		for rName, err := range h.deps.Registry.Repositories(ctx, "") {
			if err != nil {
				return nil, err
			}
			if !strings.HasSuffix(rName, "/"+ModuleName) {
				continue
			}
			if !p.Can(rName, auth.ActionPull) {
				continue
			}
			if h.deps.Labels != nil && h.deps.Labels.IsCached(rName) {
				continue
			}
			repos = append(repos, rName)
		}
	}
	slices.Sort(repos)

	out := make([]*PackageIndex, 0, len(repos))
	for _, repo := range repos {
		if idx, _, err := h.readIndex(ctx, repo); err == nil {
			out = append(out, idx)
		}
	}
	return out, nil
}

func hasActiveVersion(idx *PackageIndex) bool {
	for _, v := range idx.Versions {
		if !v.Yanked {
			return true
		}
	}
	return false
}

func recomputeLatest(idx *PackageIndex) {
	idx.Latest = ""
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		if !idx.Versions[i].Yanked && !idx.Versions[i].Prerelease {
			idx.Latest = idx.Versions[i].Version
			return
		}
	}
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		if !idx.Versions[i].Yanked {
			idx.Latest = idx.Versions[i].Version
			return
		}
	}
}

func serveGemBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, filename string) (bool, error) {
	if rd, ok := reg.(ociserver.Redirecter); ok {
		if redirected, target, err := rd.Redirect(r, desc, repo); err == nil && redirected && target != "" {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return true, nil
		}
	}
	br, err := reg.GetBlob(r.Context(), repo, desc.Digest)
	if err != nil {
		if errors.Is(err, oci.ErrBlobUnknown) || errors.Is(err, oci.ErrNameUnknown) {
			return false, nil
		}
		return false, err
	}
	defer br.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	if desc.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true, nil
	}
	_, _ = io.Copy(w, br)
	return true, nil
}

func writeText(w http.ResponseWriter, r *http.Request, body, cacheControl string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, body)
}

func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(b)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
