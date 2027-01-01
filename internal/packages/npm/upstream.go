package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleUpstreamPackument(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pkgName string) {
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00pack\x00"+pkgName)
	raw, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		targetURL := fmt.Sprintf("%s/%s", u.URL, escapeUpstreamPkg(pkgName))
		return packages.FetchUpstreamBytes(ctx, u, targetURL, maxPackumentBytes, "application/json")
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "packument", pkgName, err)
		return
	}

	// Rewrite every version's dist.tarball URL to point back through Cairn so
	// tarball downloads are cached and served locally.
	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	rewritten, err := h.rewritePackumentTarballs(r.Context(), u.Name, pkgName, baseURL, raw)
	if err != nil {
		h.deps.Logger.WarnContext(r.Context(), "npm: rewrite upstream packument", "upstream", u.Name, "package", pkgName, "error", err)
		writeNPMError(w, http.StatusBadGateway, "bad gateway")
		return
	}

	packages.WriteBytes(w, r, "application/json", "no-cache", rewritten)
}

func (h *handler) rewritePackumentTarballs(ctx context.Context, upstreamName, pkgName, baseURL string, raw []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	versions, ok := doc["versions"].(map[string]any)
	if !ok {
		return raw, nil
	}
	captured := make(map[string]upstreamTarballRef)
	for _, v := range versions {
		verObj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		dist, ok := verObj["dist"].(map[string]any)
		if !ok {
			continue
		}
		origURL, ok := dist["tarball"].(string)
		if !ok || origURL == "" {
			continue
		}
		if err := packages.ValidateUpstreamDownloadURL(origURL); err != nil {
			continue
		}
		parsed, err := url.Parse(origURL)
		if err != nil {
			continue
		}
		filename := path.Base(parsed.Path)
		if filename == "" || filename == "." || filename == "/" {
			continue
		}
		shasum, _ := dist["shasum"].(string)
		captured[packages.ScopedCacheKey(ctx, tarballCacheMapKey(upstreamName, pkgName, filename))] = upstreamTarballRef{
			URL:  origURL,
			SHA1: strings.TrimSpace(shasum),
		}
		dist["tarball"] = tarballPublicURL(baseURL, h.deps.MountPrefix, pkgName, filename)
	}
	for k, v := range captured {
		h.tarballURLs.Set(k, v, time.Hour)
	}
	return json.Marshal(doc)
}

func tarballCacheMapKey(upstreamName, pkgName, filename string) string {
	return upstreamName + "\x00" + pkgName + "\x00" + filename
}

func tarballCacheTag(filename string) string {
	return packages.EncodeCacheTag("tgz", filename)
}

func (h *handler) handleUpstreamTarball(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pkgName, repo, filename string) {
	tag := tarballCacheTag(filename)

	// 1. Check dedicated upstream OCI cache first.
	if desc, ok, err := loadCachedTarballDesc(r.Context(), u.Cache, repo, tag); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: read upstream tarball cache", "upstream", u.Name, "repo", repo, "file", filename, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	} else if ok {
		h.serveTarballBlob(w, r, u.Cache, repo, desc)
		return
	}

	// 2. Cache miss: singleflight download and persist into u.Cache.
	key := packages.ScopedCacheKey(r.Context(), tarballCacheMapKey(u.Name, pkgName, filename))
	_, err := h.fillFlight.Do(r.Context(), key, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.fillTarballFromUpstream(ctx, u, pkgName, repo, filename, tag)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "tarball", pkgName+"/-/"+filename, err)
		return
	}

	desc, ok, err := loadCachedTarballDesc(r.Context(), u.Cache, repo, tag)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: serve filled tarball cache", "upstream", u.Name, "repo", repo, "file", filename, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !ok {
		writeNPMError(w, http.StatusNotFound, "tarball not found")
		return
	}
	h.serveTarballBlob(w, r, u.Cache, repo, desc)
}

func loadCachedTarballDesc(ctx context.Context, reg oci.Registry, repo, tag string) (oci.Descriptor, bool, error) {
	m, _, err := packages.ReadManifest(ctx, reg, repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) || errors.Is(err, oci.ErrManifestInvalid) {
			return oci.Descriptor{}, false, nil
		}
		return oci.Descriptor{}, false, err
	}
	for _, layer := range m.Layers {
		if layer.MediaType == MediaTypeTarball && layer.Digest != "" {
			return layer, true, nil
		}
	}
	return oci.Descriptor{}, false, nil
}

func (h *handler) fillTarballFromUpstream(ctx context.Context, u *packages.Upstream, pkgName, repo, filename, tag string) error {
	if _, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
		return nil
	}

	refKey := packages.ScopedCacheKey(ctx, tarballCacheMapKey(u.Name, pkgName, filename))
	ref, _ := h.tarballURLs.Get(refKey)
	if ref.URL == "" {
		// Best-effort hydrate URL and expected shasum from upstream packument when cache is cold.
		key := packages.ScopedCacheKey(ctx, u.Name+"\x00pack\x00"+pkgName)
		if raw, err := h.indexCache.GetOrFetch(ctx, key, u.IndexTTL, u.FallbackOnError, func(fetchCtx context.Context) ([]byte, error) {
			return packages.FetchUpstreamBytes(fetchCtx, u, fmt.Sprintf("%s/%s", u.URL, escapeUpstreamPkg(pkgName)), maxPackumentBytes, "application/json")
		}); err == nil {
			_, _ = h.rewritePackumentTarballs(ctx, u.Name, pkgName, u.URL, raw)
			ref, _ = h.tarballURLs.Get(refKey)
		}
	}
	targetURL := ref.URL
	if targetURL == "" {
		targetURL = fmt.Sprintf("%s/%s/-/%s", u.URL, pkgName, url.PathEscape(filename))
	}

	streamed, err := packages.StreamUpstreamBlob(ctx, u, targetURL, repo, packages.StreamOptions{
		MaxBytes:     maxTarballBytes,
		MediaType:    MediaTypeTarball,
		ComputeSHA1:  true,
		ExpectedSHA1: ref.SHA1,
	})
	if err != nil {
		return err
	}

	cfgDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, "application/vnd.oci.empty.v1+json", []byte("{}"))
	if err != nil {
		return err
	}
	tarDesc := streamed.Descriptor
	tarDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": filename,
	}

	_, err = packages.PushImageManifest(ctx, u.Cache, repo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{tarDesc}, map[string]string{
		"org.opencontainers.image.title":   pkgName,
		"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
		AnnotationPackage:                  pkgName,
		AnnotationTarball:                  filename,
	}, "")
	return err
}

func escapeUpstreamPkg(pkgName string) string {
	if strings.HasPrefix(pkgName, "@") {
		return strings.Replace(pkgName, "/", "%2f", 1)
	}
	return url.PathEscape(pkgName)
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	packages.WriteUpstreamError(w, r, h.deps.Logger, "npm", upstreamName, op, target, err, writeNPMError)
}
