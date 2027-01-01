package rubygems

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleNames(w http.ResponseWriter, r *http.Request) {
	p, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	if h.deps.Catalog != nil {
		// Indexed SQLite path: derive active hosted gem names directly from
		// RepositorySummary annotations in O(1) SQL without reading _index blobs.
		var names []string
		for sum, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
		}) {
			if err != nil {
				http.Error(w, "failed to list gems", http.StatusInternalServerError)
				return
			}
			if !p.Can(sum.Name, auth.ActionPull) {
				continue
			}
			if h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), sum.Name) {
				continue
			}
			if sum.Annotations["org.opencontainers.image.version"] == "" {
				continue
			}
			name := sum.Annotations[AnnotationGem]
			if name == "" {
				name, _ = GemFromRepo(sum.Name)
			}
			if name != "" {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		var b strings.Builder
		b.WriteString("---\n")
		for _, name := range names {
			b.WriteString(name)
			b.WriteByte('\n')
		}
		writeText(w, r, b.String(), "no-cache")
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
	writeCompactIndexResponse(w, r, []byte(body), true)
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

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && idx != nil {
			if hasActiveVersion(idx) {
				body := buildCompactInfo(idx)
				writeCompactIndexResponse(w, r, []byte(body), true)
				return
			}
			// Never fall through to public upstreams for a hosted gem.
			http.NotFound(w, r)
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

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)
	if !isCached {
		// 1. O(1) version-tag fast path for hosted gems (avoids loading _index JSON).
		fullVer := FullVersion(ver, plat)
		if m, _, err := packages.ReadManifest(r.Context(), h.deps.Registry, repo, packages.EncodeCacheTag("v", fullVer)); err == nil {
			for _, layer := range m.Layers {
				if layer.MediaType == MediaTypeGem && layer.Digest != "" && (layer.Annotations["org.opencontainers.image.title"] == "" || layer.Annotations["org.opencontainers.image.title"] == filename) {
					if served, err := serveGemBlob(w, r, h.deps.Registry, repo, layer, filename); err != nil {
						h.deps.Logger.ErrorContext(r.Context(), "rubygems: serve gem", "repo", repo, "file", filename, "error", err)
						http.Error(w, "internal server error", http.StatusInternalServerError)
						return
					} else if served {
						return
					}
				}
			}
		} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) && !errors.Is(err, oci.ErrManifestInvalid) {
			h.deps.Logger.ErrorContext(r.Context(), "rubygems: read version manifest", "repo", repo, "version", fullVer, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}

		// 2. Fallback to _index (and preserve hosted-gem 404 isolation for yanked/missing versions).
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && idx != nil {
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
			// Never fall through to public upstreams for a hosted gem.
			http.NotFound(w, r)
			return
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
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && idx != nil {
			if !hasActiveVersion(idx) {
				http.NotFound(w, r)
				return
			}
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
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && idx != nil {
			if !hasActiveVersion(idx) {
				http.NotFound(w, r)
				return
			}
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
	file := strings.TrimPrefix(rel, "quick/Marshal.4.8/")
	stem, ok := strings.CutSuffix(file, ".gemspec.rz")
	if !ok || stem == "" || strings.Contains(file, "/") {
		http.NotFound(w, r)
		return
	}
	gemName, _, _, ok := ParseGemFilename(stem + ".gem")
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
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)
	if !isCached {
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil && idx != nil {
			http.NotFound(w, r)
			return
		}
	}
	if u := h.matchUpstream(gemName); u != nil {
		h.handleUpstreamPassthrough(w, r, u, "quick/Marshal.4.8/"+url.PathEscape(file), "application/octet-stream")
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

func writeCompactIndexResponse(w http.ResponseWriter, r *http.Request, body []byte, allowRange bool) {
	sum := md5.Sum(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if allowRange {
		w.Header().Set("Accept-Ranges", "bytes")
	}
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	// Support Bundler incremental Range requests (e.g. Range: bytes=N-) when not a hybrid merged index.
	if allowRange {
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
			return
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func serveGemBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, filename string) (bool, error) {
	return packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  "application/octet-stream",
		CacheControl: "public, max-age=31536000, immutable",
		Filename:     filename,
		Attachment:   true,
	})
}
