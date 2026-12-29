package composer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleUpstreamMetadata(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pkgName string, isDev bool) {
	suffix := ".json"
	if isDev {
		suffix = "~dev.json"
	}
	key := u.Name + "\x00p2\x00" + pkgName + suffix
	raw, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		targetURL := fmt.Sprintf("%s/p2/%s%s", u.URL, pkgName, suffix)
		return fetchUpstreamBytes(ctx, u, targetURL, maxUpstreamJSON)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "metadata", pkgName, err)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	rewritten, err := h.rewriteUpstreamMetadata(u.Name, pkgName, baseURL, raw)
	if err != nil {
		h.deps.Logger.WarnContext(r.Context(), "composer: rewrite upstream metadata", "upstream", u.Name, "package", pkgName, "error", err)
		writeComposerError(w, http.StatusBadGateway, "bad gateway")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(rewritten)
}

func (h *handler) rewriteUpstreamMetadata(upstreamName, pkgName, baseURL string, raw []byte) ([]byte, error) {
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
		shasum, _ := dist["shasum"].(string)
		distType, _ := dist["type"].(string)
		if distType != "" && distType != "zip" {
			// Leave non-zip distributions (for example rare git-only or tar dists) untouched.
			continue
		}
		captured[distMapKey(upstreamName, pkgName, ver)] = upstreamDist{
			URL:    origURL,
			SHA1:   shasum,
			Format: "zip",
		}
		dist["url"] = distPublicURL(baseURL, h.deps.MountPrefix, pkgName, ver)
	}
	if len(captured) > 0 {
		h.distMu.Lock()
		for k, v := range captured {
			h.distURLs[k] = v
		}
		h.distMu.Unlock()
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
	dKey := distMapKey(u.Name, pkgName, version)
	h.distMu.RLock()
	distInfo, ok := h.distURLs[dKey]
	h.distMu.RUnlock()
	if !ok {
		for _, suffix := range []string{".json", "~dev.json"} {
			raw, err := fetchUpstreamBytes(r.Context(), u, fmt.Sprintf("%s/p2/%s%s", u.URL, pkgName, suffix), maxUpstreamJSON)
			if err == nil {
				_, _ = h.rewriteUpstreamMetadata(u.Name, pkgName, packages.ExternalBaseURL(r, h.deps.ExternalURL), raw)
				h.distMu.RLock()
				distInfo, ok = h.distURLs[dKey]
				h.distMu.RUnlock()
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
	sfKey := u.Name + "\x00dist\x00" + repo + "\x00" + version
	_, err := h.distSF.Do(r.Context(), sfKey, func(ctx context.Context) (oci.Descriptor, error) {
		tag := packages.EncodeTag(version)
		if desc, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
			return desc, nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, distInfo.URL, nil)
		if err != nil {
			return oci.Descriptor{}, err
		}
		resp, err := u.Client.Do(req)
		if err != nil {
			return oci.Descriptor{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			return oci.Descriptor{}, packages.ErrUpstreamNotFound
		}
		if resp.StatusCode != http.StatusOK {
			return oci.Descriptor{}, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: distInfo.URL}
		}

		streamed, err := packages.StreamBlob(ctx, u.Cache, repo, resp.Body, packages.StreamOptions{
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
		metaSum := sha256.Sum256(metaBytes)
		metaDesc := oci.Descriptor{
			MediaType: MediaTypeMeta,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(metaSum[:])),
			Size:      int64(len(metaBytes)),
		}
		if _, err := u.Cache.PushBlob(ctx, repo, metaDesc, bytes.NewReader(metaBytes)); err != nil {
			return oci.Descriptor{}, err
		}
		zipLayer := streamed.Descriptor
		zipLayer.MediaType = MediaTypeZip
		zipLayer.Annotations = map[string]string{
			"org.opencontainers.image.title": zipFilename(pkgName, version),
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &metaDesc,
			Layers:        []oci.Descriptor{zipLayer},
			Annotations: map[string]string{
				AnnotationPackage:                  pkgName,
				AnnotationVersion:                  version,
				"org.opencontainers.image.title":   pkgName,
				"org.opencontainers.image.version": version,
			},
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return oci.Descriptor{}, err
		}
		td, err := u.Cache.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
			Tags: []string{tag},
		})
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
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

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, kind, subject string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		writeComposerError(w, http.StatusNotFound, "not found")
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "composer: upstream fetch failed", "upstream", upstreamName, "kind", kind, "subject", subject, "error", err)
	writeComposerError(w, http.StatusBadGateway, "upstream registry error")
}
