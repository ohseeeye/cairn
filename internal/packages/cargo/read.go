package cargo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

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

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	// 1. Local hosted index first.
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: load local index", "repo", repo, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx != nil && !isCached {
		if len(idx.Versions) > 0 && strings.EqualFold(idx.Name, crateRaw) {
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
		// Never fall through to public upstreams for a hosted crate (even on hyphen/underscore mismatch).
		writeCargoError(w, http.StatusNotFound, "crate not found")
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
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	packages.WriteBytes(w, r, "text/plain; charset=utf-8", "no-cache", body)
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

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	// 1. O(1) version-tag fast path for hosted crates (avoids loading _index JSON).
	if !isCached {
		if tag := packages.EncodeTag(version); ociref.IsValidTag(tag) {
			if desc, cksum, ok, err := loadCachedCrateDesc(r.Context(), h.deps.Registry, repo, tag); err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "cargo: read version manifest for download", "repo", repo, "version", version, "error", err)
				writeCargoError(w, http.StatusInternalServerError, "internal server error")
				return
			} else if ok {
				h.serveCrateBlob(w, r, h.deps.Registry, repo, desc, cksum)
				return
			}
		}
	}

	// 2. Fallback to local hosted _index (and preserve hosted-crate 404 isolation).
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: load local index for download", "repo", repo, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx != nil && !isCached {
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
		// Never fall through to public upstreams for a hosted crate.
		writeCargoError(w, http.StatusNotFound, "crate version not found")
		return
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
	served, err := packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  "application/octet-stream",
		CacheControl: "public, immutable, max-age=31536000",
		ETag:         cksum,
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: get crate blob", "repo", repo, "digest", desc.Digest, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !served {
		writeCargoError(w, http.StatusNotFound, "crate not found")
	}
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
