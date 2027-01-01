package nuget

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func (h *handler) routeFlatContainer(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 {
		http.NotFound(w, r)
		return
	}
	idRaw, err := url.PathUnescape(parts[0])
	if err != nil {
		http.Error(w, "invalid package ID", http.StatusBadRequest)
		return
	}
	lowerID, repo, err := RepoForPackage(idRaw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	// GET /pkg/nuget/v3-flatcontainer/<id>/index.json
	if len(parts) == 2 && parts[1] == "index.json" {
		h.handleFlatVersions(w, r, lowerID, repo)
		return
	}

	// GET /pkg/nuget/v3-flatcontainer/<id>/<version>/<file>
	if len(parts) == 3 {
		verRaw, err := url.PathUnescape(parts[1])
		if err != nil || verRaw == "" {
			http.Error(w, "invalid package version", http.StatusBadRequest)
			return
		}
		fileRaw, err := url.PathUnescape(parts[2])
		if err != nil || fileRaw == "" {
			http.Error(w, "invalid filename", http.StatusBadRequest)
			return
		}
		lowerVer := strings.ToLower(verRaw)
		lowerFile := strings.ToLower(fileRaw)
		wantNupkg := fmt.Sprintf("%s.%s.nupkg", lowerID, lowerVer)
		wantNuspec := fmt.Sprintf("%s.nuspec", lowerID)
		switch lowerFile {
		case wantNupkg:
			h.handleFlatArtifact(w, r, lowerID, repo, lowerVer, false)
			return
		case wantNuspec:
			h.handleFlatArtifact(w, r, lowerID, repo, lowerVer, true)
			return
		}
	}
	http.NotFound(w, r)
}

func (h *handler) handleFlatVersions(w http.ResponseWriter, r *http.Request, lowerID, repo string) {
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load local index", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx != nil && !isCached {
		if len(idx.Versions) == 0 {
			http.NotFound(w, r)
			return
		}
		versions := make([]string, 0, len(idx.Versions))
		for _, v := range idx.Versions {
			versions = append(versions, v.LowerVersion)
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"versions": versions}, "no-cache")
		return
	}

	if u := matchUpstreamNuGet(h.upstreams, lowerID); u != nil {
		h.handleUpstreamFlatVersions(w, r, u, lowerID)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) handleFlatArtifact(w http.ResponseWriter, r *http.Request, lowerID, repo, lowerVer string, isNuspec bool) {
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	// 1. O(1) version-tag fast path for hosted artifacts (avoids loading _index JSON).
	if !isCached {
		if tag := packages.EncodeTag(lowerVer); ociref.IsValidTag(tag) {
			if m, _, err := packages.ReadManifest(r.Context(), h.deps.Registry, repo, tag); err == nil {
				wantMT := MediaTypeNupkg
				wantTitle := fmt.Sprintf("%s.%s.nupkg", lowerID, lowerVer)
				ct := "application/octet-stream"
				if isNuspec {
					wantMT = MediaTypeNuspec
					wantTitle = lowerID + ".nuspec"
					ct = "application/xml; charset=utf-8"
				}
				for _, layer := range m.Layers {
					if layer.Digest == "" || layer.MediaType != wantMT {
						continue
					}
					if title := layer.Annotations["org.opencontainers.image.title"]; title != "" && title != wantTitle {
						continue
					}
					etag := ""
					if !isNuspec {
						etag = layer.Digest.Encoded()
					}
					h.serveBlob(w, r, h.deps.Registry, repo, layer, ct, etag)
					return
				}
			} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) && !errors.Is(err, oci.ErrManifestInvalid) {
				h.deps.Logger.ErrorContext(r.Context(), "nuget: read version manifest for artifact", "repo", repo, "version", lowerVer, "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
		}
	}

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load local index for artifact", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx != nil && !isCached {
		for _, v := range idx.Versions {
			if v.LowerVersion == lowerVer {
				if isNuspec && v.NuspecDigest != "" {
					h.serveBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
						MediaType: MediaTypeNuspec,
						Digest:    v.NuspecDigest,
						Size:      v.NuspecSize,
					}, "application/xml; charset=utf-8", "")
					return
				}
				if !isNuspec && v.NupkgDigest != "" {
					h.serveBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
						MediaType: MediaTypeNupkg,
						Digest:    v.NupkgDigest,
						Size:      v.NupkgSize,
					}, "application/octet-stream", v.SHA256)
					return
				}
			}
		}
		// Never fall through to public upstreams for a hosted package.
		http.NotFound(w, r)
		return
	}

	if u := matchUpstreamNuGet(h.upstreams, lowerID); u != nil {
		h.handleUpstreamFlatArtifact(w, r, u, lowerID, repo, lowerVer, isNuspec)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) serveBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, contentType, etag string) {
	served, err := packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  contentType,
		CacheControl: "public, immutable, max-age=31536000",
		ETag:         etag,
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: get blob", "repo", repo, "digest", desc.Digest, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !served {
		http.NotFound(w, r)
	}
}

func (h *handler) routeRegistration(w http.ResponseWriter, r *http.Request, rest string) {
	idRaw, tailRaw, ok := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	if !ok || idRaw == "" || tailRaw == "" {
		http.NotFound(w, r)
		return
	}
	id, err := url.PathUnescape(idRaw)
	if err != nil {
		http.Error(w, "invalid package ID", http.StatusBadRequest)
		return
	}
	lowerID, repo, err := RepoForPackage(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	rawSegs := strings.Split(tailRaw, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, rawSeg := range rawSegs {
		seg, err := url.PathUnescape(rawSeg)
		if err != nil || !isValidRegistrationSegment(seg) {
			http.Error(w, "invalid registration path", http.StatusBadRequest)
			return
		}
		segs = append(segs, seg)
	}
	// Allow either <leaf>.json (1 segment) or page/<lower>/<upper>.json (3 segments).
	validShape := (len(segs) == 1 && strings.HasSuffix(segs[0], ".json") && len(segs[0]) > len(".json")) ||
		(len(segs) == 3 && segs[0] == "page" && strings.HasSuffix(segs[2], ".json") && len(segs[2]) > len(".json"))
	if !validShape {
		http.NotFound(w, r)
		return
	}

	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load local index for registration", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx == nil || isCached {
		if u := matchUpstreamNuGet(h.upstreams, lowerID); u != nil {
			h.handleUpstreamRegistration(w, r, u, lowerID, segs)
			return
		}
		http.NotFound(w, r)
		return
	}
	if len(idx.Versions) == 0 || len(segs) != 1 {
		http.NotFound(w, r)
		return
	}

	fileName := segs[0]
	base := packages.ExternalBaseURL(r, h.deps.ExternalURL) + h.deps.MountPrefix
	if fileName == "index.json" {
		items := make([]map[string]any, 0, len(idx.Versions))
		for _, v := range idx.Versions {
			items = append(items, buildRegistrationLeafItem(base, lowerID, v))
		}
		lowerVer := idx.Versions[0].LowerVersion
		upperVer := idx.Versions[len(idx.Versions)-1].LowerVersion
		regIndexURL := fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID)
		pageID := fmt.Sprintf("%s#page/%s/%s", regIndexURL, lowerVer, upperVer)
		doc := map[string]any{
			"@id":   regIndexURL,
			"count": 1,
			"items": []map[string]any{
				{
					"@id":    pageID,
					"count":  len(items),
					"lower":  lowerVer,
					"upper":  upperVer,
					"parent": regIndexURL,
					"items":  items,
				},
			},
		}
		writeJSON(w, r, http.StatusOK, doc, "no-cache")
		return
	}

	if ver, ok := strings.CutSuffix(fileName, ".json"); ok && ver != "" {
		lowerVer := strings.ToLower(ver)
		for _, v := range idx.Versions {
			if v.LowerVersion == lowerVer {
				leaf := map[string]any{
					"@id":            fmt.Sprintf("%s/v3/registration/%s/%s.json", base, lowerID, lowerVer),
					"catalogEntry":   buildCatalogEntry(base, lowerID, v),
					"listed":         v.Listed,
					"packageContent": nupkgPublicURL(base, lowerID, lowerVer),
					"published":      v.Published,
					"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
				}
				writeJSON(w, r, http.StatusOK, leaf, "no-cache")
				return
			}
		}
	}

	http.NotFound(w, r)
}

func isValidRegistrationSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

func nupkgPublicURL(base, lowerID, lowerVer string) string {
	return fmt.Sprintf("%s/v3-flatcontainer/%s/%s/%s.%s.nupkg", base, lowerID, lowerVer, lowerID, lowerVer)
}

func buildRegistrationLeafItem(base, lowerID string, v storedVersion) map[string]any {
	return map[string]any{
		"@id":            fmt.Sprintf("%s/v3/registration/%s/%s.json", base, lowerID, v.LowerVersion),
		"catalogEntry":   buildCatalogEntry(base, lowerID, v),
		"packageContent": nupkgPublicURL(base, lowerID, v.LowerVersion),
		"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
	}
}

func buildCatalogEntry(base, lowerID string, v storedVersion) map[string]any {
	pkgURL := nupkgPublicURL(base, lowerID, v.LowerVersion)
	entry := map[string]any{
		"@id":                      fmt.Sprintf("%s/v3/registration/%s/%s.json#catalog", base, lowerID, v.LowerVersion),
		"id":                       v.ID,
		"version":                  v.Version,
		"authors":                  v.Authors,
		"description":              v.Description,
		"summary":                  v.Summary,
		"projectUrl":               v.ProjectURL,
		"licenseUrl":               v.LicenseURL,
		"licenseExpression":        v.LicenseExpression,
		"iconUrl":                  v.IconURL,
		"tags":                     nonNilStrings(v.Tags),
		"listed":                   v.Listed,
		"requireLicenseAcceptance": v.RequireLicenseAcceptance,
		"published":                v.Published,
		"packageContent":           pkgURL,
	}
	if len(v.DependencyGroups) > 0 {
		groups := make([]map[string]any, 0, len(v.DependencyGroups))
		for _, g := range v.DependencyGroups {
			deps := make([]map[string]any, 0, len(g.Dependencies))
			for _, d := range g.Dependencies {
				deps = append(deps, map[string]any{
					"id":    d.ID,
					"range": d.Range,
				})
			}
			groups = append(groups, map[string]any{
				"targetFramework": g.TargetFramework,
				"dependencies":    deps,
			})
		}
		entry["dependencyGroups"] = groups
	}
	return entry
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (h *handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	skip := 0
	if raw := r.URL.Query().Get("skip"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			skip = n
		}
	}
	take := 20
	if raw := r.URL.Query().Get("take"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			take = n
		}
	}
	prerelease := strings.EqualFold(r.URL.Query().Get("prerelease"), "true")

	base := packages.ExternalBaseURL(r, h.deps.ExternalURL) + h.deps.MountPrefix
	qLower := strings.ToLower(q)
	data := make([]map[string]any, 0)

	if h.deps.Catalog != nil {
		// Indexed SQLite path: build search results directly from RepositorySummary
		// annotations in O(1) SQL without opening per-package _index blobs.
		for sum, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
			Query:         q,
		}) {
			if err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "nuget: catalog search", "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if !principal.Can(sum.Name, auth.ActionPull) {
				continue
			}
			if h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), sum.Name) {
				continue
			}
			if _, hasStable := sum.Annotations[annotationLatestStable]; hasStable || sum.Annotations[annotationLatestPrerelease] != "" {
				ver := sum.Annotations[annotationLatestStable]
				if prerelease {
					ver = sum.Annotations[annotationLatestPrerelease]
				}
				if ver == "" {
					continue
				}
				id := sum.Annotations[AnnotationID]
				if id == "" {
					id, _ = PackageFromRepo(sum.Name)
				}
				if id == "" {
					continue
				}
				lowerID := strings.ToLower(id)
				lowerVer := strings.ToLower(ver)
				desc := sum.Annotations["org.opencontainers.image.description"]
				summary := sum.Annotations[annotationSummary]
				authors := splitAuthors(sum.Annotations[annotationAuthors])
				data = append(data, map[string]any{
					"@id":            fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
					"@type":          "Package",
					"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
					"id":             id,
					"version":        ver,
					"description":    desc,
					"summary":        summary,
					"authors":        authors,
					"tags":           []string{},
					"totalDownloads": 0,
					"verified":       false,
					"versions": []map[string]any{
						{
							"@id":       fmt.Sprintf("%s/v3/registration/%s/%s.json", base, lowerID, lowerVer),
							"version":   ver,
							"downloads": 0,
						},
					},
				})
				continue
			}
			// Fallback for pre-existing repos written before indexed search annotations.
			if item, ok := h.buildSearchItemFromIndex(r.Context(), sum.Name, base, qLower, prerelease); ok {
				data = append(data, item)
			}
		}
	} else {
		repoNames, err := packages.ListRepos(r.Context(), h.deps, principal, ModuleName, ArtifactType, q, false)
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "nuget: list repositories", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		for _, repo := range repoNames {
			if item, ok := h.buildSearchItemFromIndex(r.Context(), repo, base, qLower, prerelease); ok {
				data = append(data, item)
			}
		}
	}

	totalHits := len(data)
	if skip >= len(data) {
		data = []map[string]any{}
	} else {
		end := skip + take
		if end > len(data) {
			end = len(data)
		}
		data = data[skip:end]
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"totalHits": totalHits,
		"data":      data,
	}, "no-cache")
}

func (h *handler) buildSearchItemFromIndex(ctx context.Context, repo, base, qLower string, prerelease bool) (map[string]any, bool) {
	idx, _, err := h.loadIndex(ctx, h.deps.Registry, repo)
	if err != nil || idx == nil || len(idx.Versions) == 0 {
		return nil, false
	}
	if qLower != "" && !strings.Contains(strings.ToLower(idx.ID), qLower) && !strings.Contains(strings.ToLower(idx.Description), qLower) {
		return nil, false
	}
	var matching []storedVersion
	for _, v := range idx.Versions {
		if !v.Listed {
			continue
		}
		if !prerelease && strings.Contains(v.Version, "-") {
			continue
		}
		matching = append(matching, v)
	}
	if len(matching) == 0 {
		return nil, false
	}
	latest := matching[0]
	for _, v := range matching[1:] {
		if packages.CompareVersions(v.Version, latest.Version) > 0 {
			latest = v
		}
	}
	verItems := make([]map[string]any, 0, len(matching))
	for _, v := range matching {
		verItems = append(verItems, map[string]any{
			"@id":       fmt.Sprintf("%s/v3/registration/%s/%s.json", base, idx.LowerID, v.LowerVersion),
			"version":   v.Version,
			"downloads": 0,
		})
	}
	return map[string]any{
		"@id":            fmt.Sprintf("%s/v3/registration/%s/index.json", base, idx.LowerID),
		"@type":          "Package",
		"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, idx.LowerID),
		"id":             latest.ID,
		"version":        latest.Version,
		"description":    latest.Description,
		"summary":        latest.Summary,
		"authors":        splitAuthors(latest.Authors),
		"tags":           nonNilStrings(latest.Tags),
		"totalDownloads": 0,
		"verified":       false,
		"versions":       verItems,
	}, true
}
