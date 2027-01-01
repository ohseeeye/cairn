package composer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleUpstreamMetadata(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pkgName string, isDev bool) {
	suffix := ".json"
	if isDev {
		suffix = "~dev.json"
	}
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00p2\x00"+pkgName+suffix)
	raw, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		targetURL := fmt.Sprintf("%s/p2/%s%s", u.URL, pkgName, suffix)
		return fetchUpstreamBytes(ctx, u, targetURL, maxUpstreamJSON)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "metadata", pkgName, err)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	rewritten, err := h.rewriteUpstreamMetadata(r.Context(), u.Name, pkgName, baseURL, raw)
	if err != nil {
		h.deps.Logger.WarnContext(r.Context(), "composer: rewrite upstream metadata", "upstream", u.Name, "package", pkgName, "error", err)
		writeComposerError(w, http.StatusBadGateway, "bad gateway")
		return
	}

	packages.WriteBytes(w, r, "application/json", "no-cache", rewritten)
}

func (h *handler) rewriteUpstreamMetadata(ctx context.Context, upstreamName, pkgName, baseURL string, raw []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	pkgs, ok := doc["packages"].(map[string]any)
	if !ok {
		return raw, nil
	}
	vers, ok := pkgs[pkgName].([]any)
	if !ok {
		return raw, nil
	}

	captured := make(map[string]upstreamDist)
	for _, item := range vers {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ver, _ := obj["version"].(string)
		dist, ok := obj["dist"].(map[string]any)
		if !ok || ver == "" {
			continue
		}
		origURL, _ := dist["url"].(string)
		if origURL == "" {
			continue
		}
		if err := packages.ValidateUpstreamDownloadURL(origURL); err != nil {
			continue
		}
		shasum, _ := dist["shasum"].(string)
		distType, _ := dist["type"].(string)
		if distType != "" && distType != "zip" {
			// Leave non-zip distributions (for example rare git-only or tar dists) untouched.
			continue
		}
		captured[packages.ScopedCacheKey(ctx, distMapKey(upstreamName, pkgName, ver))] = upstreamDist{
			URL:    origURL,
			SHA1:   shasum,
			Format: "zip",
		}
		dist["url"] = distPublicURL(baseURL, h.deps.MountPrefix, pkgName, ver)
	}
	for k, v := range captured {
		h.distURLs.Set(k, v, time.Hour)
	}
	return json.Marshal(doc)
}

func distMapKey(upstreamName, pkgName, version string) string {
	return upstreamName + "\x00" + pkgName + "\x00" + version
}

func (h *handler) handleUpstreamDist(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pkgName, repo, version string) {
	// 1. Serve from cache if already present.
	if served, err := h.tryServeZip(w, r, u.Cache, repo, pkgName, version); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "composer: serve cached zip", "upstream", u.Name, "repo", repo, "version", version, "error", err)
		writeComposerError(w, http.StatusInternalServerError, "internal server error")
		return
	} else if served {
		return
	}

	// 2. Resolve upstream dist URL (hydrating from metadata if not yet seen in memory).
	dKey := packages.ScopedCacheKey(r.Context(), distMapKey(u.Name, pkgName, version))
	distInfo, ok := h.distURLs.Get(dKey)
	if !ok {
		for _, suffix := range []string{".json", "~dev.json"} {
			raw, err := fetchUpstreamBytes(r.Context(), u, fmt.Sprintf("%s/p2/%s%s", u.URL, pkgName, suffix), maxUpstreamJSON)
			if err == nil {
				_, _ = h.rewriteUpstreamMetadata(r.Context(), u.Name, pkgName, packages.ExternalBaseURL(r, h.deps.ExternalURL), raw)
				distInfo, ok = h.distURLs.Get(dKey)
				if ok {
					break
				}
			}
		}
	}
	if !ok || distInfo.URL == "" {
		writeComposerError(w, http.StatusNotFound, "package version not found")
		return
	}

	// 3. Singleflight-stream upstream zip into u.Cache.
	sfKey := packages.ScopedCacheKey(r.Context(), u.Name+"\x00dist\x00"+repo+"\x00"+version)
	_, err := h.distSF.Do(r.Context(), sfKey, func(ctx context.Context) (oci.Descriptor, error) {
		tag := packages.EncodeCacheTag("v", version)
		if desc, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
			return desc, nil
		}
		streamed, err := packages.StreamUpstreamBlob(ctx, u, distInfo.URL, repo, packages.StreamOptions{
			MaxBytes:    maxZipBytes,
			MediaType:   MediaTypeZip,
			RejectEmpty: true,
			ComputeSHA1: true,
		})
		if err != nil {
			return oci.Descriptor{}, err
		}
		gotSHA1 := streamed.SHA1
		if distInfo.SHA1 != "" && !strings.EqualFold(distInfo.SHA1, gotSHA1) {
			_ = u.Cache.DeleteBlob(context.WithoutCancel(ctx), repo, streamed.Descriptor.Digest)
			return oci.Descriptor{}, fmt.Errorf("upstream sha1 mismatch for %s@%s: got %s want %s", pkgName, version, gotSHA1, distInfo.SHA1)
		}

		metaBytes, _ := json.Marshal(map[string]any{
			"name":    pkgName,
			"version": version,
			"dist": map[string]any{
				"type":   "zip",
				"shasum": gotSHA1,
			},
		})
		metaDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, MediaTypeMeta, metaBytes)
		if err != nil {
			return oci.Descriptor{}, err
		}
		zipLayer := streamed.Descriptor
		zipLayer.MediaType = MediaTypeZip
		zipLayer.Annotations = map[string]string{
			"org.opencontainers.image.title": zipFilename(pkgName, version),
		}
		td, err := packages.PushImageManifest(ctx, u.Cache, repo, tag, ArtifactType, &metaDesc, []oci.Descriptor{zipLayer}, map[string]string{
			AnnotationPackage:                  pkgName,
			AnnotationVersion:                  version,
			"org.opencontainers.image.title":   pkgName,
			"org.opencontainers.image.version": version,
		}, "")
		return td.Descriptor, err
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "dist", pkgName+"@"+version, err)
		return
	}

	if served, err := h.tryServeZip(w, r, u.Cache, repo, pkgName, version); err != nil || !served {
		writeComposerError(w, http.StatusBadGateway, "failed to serve cached archive")
	}
}

func fetchUpstreamBytes(ctx context.Context, u *packages.Upstream, targetURL string, maxBytes int64) ([]byte, error) {
	return packages.FetchUpstreamBytes(ctx, u, targetURL, maxBytes, "application/json")
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, kind, subject string, err error) {
	packages.WriteUpstreamError(w, r, h.deps.Logger, "composer", upstreamName, kind, subject, err, writeComposerError)
}
