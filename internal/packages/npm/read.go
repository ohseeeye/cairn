package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func (h *handler) handlePackument(w http.ResponseWriter, r *http.Request, pkgName string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeNPMError); !ok {
		return
	}

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: load local index", "repo", repo, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx == nil || len(idx.Versions) == 0 {
		if u := packages.MatchUpstream(h.upstreams, pkgName); u != nil {
			h.handleUpstreamPackument(w, r, u, pkgName)
			return
		}
		writeNPMError(w, http.StatusNotFound, "package not found")
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	abbreviated := strings.Contains(r.Header.Get("Accept"), "application/vnd.npm.install-v1+json")

	versions := make(map[string]any, len(idx.Versions))
	for ver, entry := range idx.Versions {
		meta := cloneMap(entry.Metadata)
		dist := map[string]any{
			"tarball":   tarballPublicURL(baseURL, h.deps.MountPrefix, pkgName, entry.Tarball),
			"shasum":    entry.Shasum,
			"integrity": entry.Integrity,
		}
		if existing, ok := meta["dist"].(map[string]any); ok {
			for k, v := range existing {
				if k != "tarball" && k != "shasum" && k != "integrity" {
					dist[k] = v
				}
			}
		}
		meta["dist"] = dist
		versions[ver] = meta
	}

	doc := map[string]any{
		"_id":       idx.Name,
		"name":      idx.Name,
		"dist-tags": idx.DistTags,
		"versions":  versions,
	}
	if !abbreviated {
		if idx.Description != "" {
			doc["description"] = idx.Description
		}
		if idx.Readme != "" {
			doc["readme"] = idx.Readme
		}
		if len(idx.Time) > 0 {
			doc["time"] = idx.Time
		}
	} else if mod := idx.Time["modified"]; mod != "" {
		doc["modified"] = mod
	}

	body, err := json.Marshal(doc)
	if err != nil {
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	ct := "application/json"
	if abbreviated {
		ct = "application/vnd.npm.install-v1+json"
	}
	packages.WriteBytes(w, r, ct, "no-cache", body)
}

func tarballPublicURL(baseURL, mountPrefix, pkgName, filename string) string {
	return fmt.Sprintf("%s%s/%s/-/%s", baseURL, mountPrefix, pkgName, url.PathEscape(filename))
}

func parseVersionFromTarball(pkgName, filename string) (string, bool) {
	shortName := pkgName
	if _, unscoped, ok := strings.Cut(pkgName, "/"); ok {
		shortName = unscoped
	}
	trimmed, ok := strings.CutSuffix(filename, ".tgz")
	if !ok {
		return "", false
	}
	ver, ok := strings.CutPrefix(trimmed, shortName+"-")
	if !ok || ver == "" {
		return "", false
	}
	return ver, true
}

func (h *handler) handleTarball(w http.ResponseWriter, r *http.Request, pkgName, filename string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeNPMError); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	// 1. O(1) version-tag fast path for hosted tarballs when version can be parsed from "<pkg>-<ver>.tgz".
	if !isCached {
		if ver, ok := parseVersionFromTarball(pkgName, filename); ok {
			if tag := packages.EncodeTag(ver); ociref.IsValidTag(tag) {
				if m, _, err := packages.ReadManifest(r.Context(), h.deps.Registry, repo, tag); err == nil {
					for _, layer := range m.Layers {
						if layer.MediaType == MediaTypeTarball && layer.Digest != "" && layer.Annotations["org.opencontainers.image.title"] == filename {
							h.serveTarballBlob(w, r, h.deps.Registry, repo, layer)
							return
						}
					}
				} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) && !errors.Is(err, oci.ErrManifestInvalid) {
					h.deps.Logger.ErrorContext(r.Context(), "npm: read version manifest for tarball", "repo", repo, "version", ver, "error", err)
					writeNPMError(w, http.StatusInternalServerError, "internal server error")
					return
				}
			}
		}
	}

	// 2. Fallback to local hosted _index (and preserve hosted-package 404 isolation).
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: load local index for tarball", "repo", repo, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx != nil && !isCached {
		for _, entry := range idx.Versions {
			if entry.Tarball == filename && entry.Digest != "" {
				h.serveTarballBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
					MediaType: MediaTypeTarball,
					Digest:    entry.Digest,
					Size:      entry.Size,
				})
				return
			}
		}
		// Never fall through to public upstreams for a hosted package (prevents dependency confusion).
		writeNPMError(w, http.StatusNotFound, "tarball not found")
		return
	}

	// 2. Fall through to first matching upstream pull-through cache.
	if u := packages.MatchUpstream(h.upstreams, pkgName); u != nil {
		h.handleUpstreamTarball(w, r, u, pkgName, repo, filename)
		return
	}
	writeNPMError(w, http.StatusNotFound, "tarball not found")
}

func (h *handler) serveTarballBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor) {
	served, err := packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  "application/octet-stream",
		CacheControl: "public, immutable, max-age=31536000",
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: get tarball blob", "repo", repo, "digest", desc.Digest, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !served {
		writeNPMError(w, http.StatusNotFound, "tarball not found")
	}
}

func (h *handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, writeNPMError)
	if !ok {
		return
	}
	q := r.URL.Query()
	text := strings.TrimSpace(q.Get("text"))
	size := 20
	if raw := q.Get("size"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 250 {
			size = n
		}
	}
	from := 0
	if raw := q.Get("from"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			from = n
		}
	}

	type searchPkg struct {
		Name        string `json:"name"`
		Version     string `json:"version,omitempty"`
		Description string `json:"description,omitempty"`
		Date        string `json:"date,omitempty"`
	}
	type searchObj struct {
		Package searchPkg `json:"package"`
	}

	objects := make([]searchObj, 0)
	if h.deps.Catalog != nil {
		for summary, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
			Query:         text,
		}) {
			if err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "npm: catalog search", "error", err)
				writeNPMError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			if !principal.Can(summary.Name, auth.ActionPull) {
				continue
			}
			name := summary.Annotations[AnnotationPackage]
			if name == "" {
				var ok bool
				name, ok = PackageFromRepo(summary.Name)
				if !ok {
					continue
				}
			}
			sp := searchPkg{
				Name:        name,
				Version:     summary.Annotations["org.opencontainers.image.version"],
				Description: summary.Annotations["org.opencontainers.image.description"],
			}
			if !summary.UpdatedAt.IsZero() {
				sp.Date = summary.UpdatedAt.UTC().Format(time.RFC3339)
			}
			objects = append(objects, searchObj{Package: sp})
		}
	}

	total := len(objects)
	if from >= len(objects) {
		objects = []searchObj{}
	} else {
		end := from + size
		if end > len(objects) {
			end = len(objects)
		}
		objects = objects[from:end]
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"objects": objects,
		"total":   total,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}
