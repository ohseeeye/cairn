package nuget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

type upstreamService struct {
	PackageBaseAddress   string
	RegistrationsBaseURL string
}

// matchUpstreamNuGet matches lowerID against upstreams case-insensitively so
// PascalCase patterns like "MyCorp.*" work naturally alongside "mycorp.*".
func matchUpstreamNuGet(upstreams []*packages.Upstream, lowerID string) *packages.Upstream {
	for _, u := range upstreams {
		if u == nil {
			continue
		}
		excluded := false
		for _, pat := range u.Exclude {
			if config.MatchRepository(strings.ToLower(pat), lowerID) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		if len(u.Match) == 0 {
			return u
		}
		for _, pat := range u.Match {
			if config.MatchRepository(strings.ToLower(pat), lowerID) {
				return u
			}
		}
	}
	return nil
}

func versionCacheTag(lowerVer string) string {
	encoded := packages.EncodeTag(lowerVer)
	if ociref.IsValidTag(encoded) && len(encoded) <= 128 {
		return encoded
	}
	sum := sha256.Sum256([]byte(lowerVer))
	return "nupkg-" + hex.EncodeToString(sum[:16])
}

func (h *handler) fetchUpstreamService(ctx context.Context, u *packages.Upstream) (*upstreamService, error) {
	ttl := u.IndexTTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	return h.serviceCache.GetOrFetch(ctx, u.Name, ttl, true, func(fetchCtx context.Context) (*upstreamService, error) {
		raw, err := fetchUpstreamBytes(fetchCtx, u, u.URL, maxIndexBytes)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Resources []struct {
				ID   string `json:"@id"`
				Type string `json:"@type"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse upstream NuGet service index: %w", err)
		}
		svc := &upstreamService{}
		for _, res := range doc.Resources {
			if res.ID == "" {
				continue
			}
			switch {
			case strings.HasPrefix(res.Type, "PackageBaseAddress") && svc.PackageBaseAddress == "":
				svc.PackageBaseAddress = strings.TrimRight(res.ID, "/")
			case strings.HasPrefix(res.Type, "RegistrationsBaseUrl") && svc.RegistrationsBaseURL == "":
				svc.RegistrationsBaseURL = strings.TrimRight(res.ID, "/")
			}
		}
		if svc.PackageBaseAddress == "" {
			return nil, errors.New("upstream NuGet service index missing PackageBaseAddress resource")
		}
		return svc, nil
	})
}

func (h *handler) handleUpstreamFlatVersions(w http.ResponseWriter, r *http.Request, u *packages.Upstream, lowerID string) {
	key := u.Name + "\x00versions\x00" + lowerID
	versions, err := h.versionsCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]string, error) {
		svc, err := h.fetchUpstreamService(ctx, u)
		if err != nil {
			return nil, err
		}
		targetURL := fmt.Sprintf("%s/%s/index.json", svc.PackageBaseAddress, url.PathEscape(lowerID))
		raw, err := fetchUpstreamBytes(ctx, u, targetURL, maxIndexBytes)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Versions []string `json:"versions"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse upstream flat container index: %w", err)
		}
		if doc.Versions == nil {
			doc.Versions = []string{}
		}
		return doc.Versions, nil
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "versions", lowerID, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"versions": versions}, "no-cache")
}

func (h *handler) handleUpstreamFlatArtifact(w http.ResponseWriter, r *http.Request, u *packages.Upstream, lowerID, repo, lowerVer string, isNuspec bool) {
	tag := versionCacheTag(lowerVer)

	// 1. Check dedicated upstream OCI cache first.
	if nupkgDesc, nuspecDesc, sha256Hex, ok, err := loadCachedPackageDescs(r.Context(), u.Cache, repo, tag); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: read upstream cache", "upstream", u.Name, "repo", repo, "version", lowerVer, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	} else if ok {
		h.serveCachedArtifact(w, r, u.Cache, repo, nupkgDesc, nuspecDesc, sha256Hex, isNuspec)
		return
	}

	// 2. Cache miss: singleflight download .nupkg, extract .nuspec, persist both in u.Cache.
	key := u.Name + "\x00pkg\x00" + lowerID + "\x00" + lowerVer
	_, err := h.fillFlight.Do(r.Context(), key, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.fillPackageFromUpstream(ctx, u, lowerID, repo, lowerVer, tag)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "artifact", lowerID+"/"+lowerVer, err)
		return
	}

	nupkgDesc, nuspecDesc, sha256Hex, ok, err := loadCachedPackageDescs(r.Context(), u.Cache, repo, tag)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: serve filled cache", "upstream", u.Name, "repo", repo, "version", lowerVer, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.serveCachedArtifact(w, r, u.Cache, repo, nupkgDesc, nuspecDesc, sha256Hex, isNuspec)
}

func (h *handler) serveCachedArtifact(w http.ResponseWriter, r *http.Request, cache oci.Registry, repo string, nupkgDesc, nuspecDesc oci.Descriptor, sha256Hex string, isNuspec bool) {
	if isNuspec {
		if nuspecDesc.Digest == "" {
			http.NotFound(w, r)
			return
		}
		h.serveBlob(w, r, cache, repo, nuspecDesc, "application/xml; charset=utf-8", "")
		return
	}
	h.serveBlob(w, r, cache, repo, nupkgDesc, "application/octet-stream", sha256Hex)
}

func loadCachedPackageDescs(ctx context.Context, reg oci.Registry, repo, tag string) (oci.Descriptor, oci.Descriptor, string, bool, error) {
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return oci.Descriptor{}, oci.Descriptor{}, "", false, nil
		}
		return oci.Descriptor{}, oci.Descriptor{}, "", false, err
	}
	data, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return oci.Descriptor{}, oci.Descriptor{}, "", false, readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return oci.Descriptor{}, oci.Descriptor{}, "", false, nil
	}
	var nupkgDesc, nuspecDesc oci.Descriptor
	for _, layer := range m.Layers {
		switch layer.MediaType {
		case MediaTypeNupkg:
			nupkgDesc = layer
		case MediaTypeNuspec:
			nuspecDesc = layer
		}
	}
	if nupkgDesc.Digest == "" {
		return oci.Descriptor{}, oci.Descriptor{}, "", false, nil
	}
	shaHex := strings.TrimPrefix(nupkgDesc.Digest.String(), "sha256:")
	return nupkgDesc, nuspecDesc, shaHex, true, nil
}

func (h *handler) fillPackageFromUpstream(ctx context.Context, u *packages.Upstream, lowerID, repo, lowerVer, tag string) error {
	if _, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
		return nil
	}

	svc, err := h.fetchUpstreamService(ctx, u)
	if err != nil {
		return err
	}
	targetURL := fmt.Sprintf("%s/%s/%s/%s.%s.nupkg",
		svc.PackageBaseAddress,
		url.PathEscape(lowerID),
		url.PathEscape(lowerVer),
		url.PathEscape(lowerID),
		url.PathEscape(lowerVer),
	)
	streamed, err := streamUpstreamNupkg(ctx, u, targetURL, repo, maxNupkgBytes)
	if err != nil {
		return err
	}

	ra := packages.NewBlobReaderAt(ctx, u.Cache, repo, streamed.Descriptor.Digest, streamed.Size)
	nuspecBytes, meta, err := extractNuspecFromReaderAt(ra, streamed.Size)
	if err != nil {
		_ = u.Cache.DeleteBlob(context.WithoutCancel(ctx), repo, streamed.Descriptor.Digest)
		return fmt.Errorf("upstream nupkg %s %s invalid: %w", lowerID, lowerVer, err)
	}

	cfgDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, "application/vnd.oci.empty.v1+json", []byte("{}"))
	if err != nil {
		return err
	}
	nupkgDesc := streamed.Descriptor
	nupkgDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": fmt.Sprintf("%s.%s.nupkg", lowerID, lowerVer),
	}
	nuspecDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, MediaTypeNuspec, nuspecBytes)
	if err != nil {
		return err
	}
	nuspecDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": lowerID + ".nuspec",
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{nupkgDesc, nuspecDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":   meta.ID,
			"org.opencontainers.image.version": meta.Version,
			"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
			AnnotationID:                       meta.ID,
			AnnotationVersion:                  meta.Version,
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	_, err = u.Cache.PushManifest(ctx, repo, manifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{tag},
	})
	return err
}

func (h *handler) handleUpstreamRegistration(w http.ResponseWriter, r *http.Request, u *packages.Upstream, lowerID, fileRaw string) {
	svc, err := h.fetchUpstreamService(r.Context(), u)
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "registration-service", lowerID, err)
		return
	}
	if svc.RegistrationsBaseURL == "" {
		http.NotFound(w, r)
		return
	}
	targetURL := fmt.Sprintf("%s/%s/%s", svc.RegistrationsBaseURL, url.PathEscape(lowerID), fileRaw)
	raw, err := fetchUpstreamBytes(r.Context(), u, targetURL, maxIndexBytes)
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "registration", lowerID+"/"+fileRaw, err)
		return
	}

	// Rewrite upstream packageContent and registration URLs back through Cairn so
	// downloads hit Cairn's flat-container cache.
	base := packages.ExternalBaseURL(r, h.deps.ExternalURL) + h.deps.MountPrefix
	rewritten := rewriteRegistrationJSON(raw, svc.PackageBaseAddress, svc.RegistrationsBaseURL, base)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(rewritten)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(rewritten)
}

func rewriteRegistrationJSON(raw []byte, upstreamFlat, upstreamReg, cairnBase string) []byte {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw
	}
	cairnFlat := cairnBase + "/v3-flatcontainer"
	cairnReg := cairnBase + "/v3/registration"
	rewriteNode(doc, upstreamFlat, upstreamReg, cairnFlat, cairnReg)
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

func rewriteNode(node any, upstreamFlat, upstreamReg, cairnFlat, cairnReg string) {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if s, ok := val.(string); ok {
				if upstreamFlat != "" && strings.HasPrefix(s, upstreamFlat+"/") {
					v[k] = cairnFlat + strings.TrimPrefix(s, upstreamFlat)
				} else if upstreamReg != "" && strings.HasPrefix(s, upstreamReg+"/") {
					v[k] = cairnReg + strings.TrimPrefix(s, upstreamReg)
				}
			} else {
				rewriteNode(val, upstreamFlat, upstreamReg, cairnFlat, cairnReg)
			}
		}
	case []any:
		for _, elem := range v {
			rewriteNode(elem, upstreamFlat, upstreamReg, cairnFlat, cairnReg)
		}
	}
}

func streamUpstreamNupkg(ctx context.Context, u *packages.Upstream, targetURL, repo string, maxBytes int64) (packages.StreamedBlob, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return packages.StreamedBlob{}, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return packages.StreamedBlob{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return packages.StreamedBlob{}, packages.ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return packages.StreamedBlob{}, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}
	return packages.StreamBlob(ctx, u.Cache, repo, resp.Body, packages.StreamOptions{
		MaxBytes:    maxBytes,
		MediaType:   MediaTypeNupkg,
		RejectEmpty: true,
	})
}

func fetchUpstreamBytes(ctx context.Context, u *packages.Upstream, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, packages.ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("upstream response from %s exceeds %d bytes", targetURL, maxBytes)
	}
	return data, nil
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "nuget: upstream request failed", "upstream", upstreamName, "op", op, "target", target, "error", err)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}
