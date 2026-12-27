package npm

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
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func (h *handler) handleUpstreamPackument(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pkgName string) {
	key := u.Name + "\x00pack\x00" + pkgName
	raw, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		targetURL := fmt.Sprintf("%s/%s", u.URL, escapeUpstreamPkg(pkgName))
		return fetchUpstreamBytes(ctx, u, targetURL, maxPackumentBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "packument", pkgName, err)
		return
	}

	// Rewrite every version's dist.tarball URL to point back through Cairn so
	// tarball downloads are cached and served locally.
	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	rewritten, err := h.rewritePackumentTarballs(u.Name, pkgName, baseURL, raw)
	if err != nil {
		h.deps.Logger.WarnContext(r.Context(), "npm: rewrite upstream packument", "upstream", u.Name, "package", pkgName, "error", err)
		writeNPMError(w, http.StatusBadGateway, "bad gateway")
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

func (h *handler) rewritePackumentTarballs(upstreamName, pkgName, baseURL string, raw []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	versions, ok := doc["versions"].(map[string]any)
	if !ok {
		return raw, nil
	}
	captured := make(map[string]string)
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
		parsed, err := url.Parse(origURL)
		if err != nil {
			continue
		}
		filename := path.Base(parsed.Path)
		if filename == "" || filename == "." || filename == "/" {
			continue
		}
		captured[tarballCacheMapKey(upstreamName, pkgName, filename)] = origURL
		dist["tarball"] = tarballPublicURL(baseURL, h.deps.MountPrefix, pkgName, filename)
	}
	if len(captured) > 0 {
		h.tarballMu.Lock()
		for k, v := range captured {
			h.tarballURLs[k] = v
		}
		h.tarballMu.Unlock()
	}
	return json.Marshal(doc)
}

func tarballCacheMapKey(upstreamName, pkgName, filename string) string {
	return upstreamName + "\x00" + pkgName + "\x00" + filename
}

func tarballCacheTag(filename string) string {
	encoded := packages.EncodeTag(filename)
	if ociref.IsValidTag(encoded) && len(encoded) <= 128 {
		return encoded
	}
	sum := sha256.Sum256([]byte(filename))
	return "tgz-" + hex.EncodeToString(sum[:16])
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
	key := tarballCacheMapKey(u.Name, pkgName, filename)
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
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return oci.Descriptor{}, false, nil
		}
		return oci.Descriptor{}, false, err
	}
	data, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return oci.Descriptor{}, false, readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return oci.Descriptor{}, false, nil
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

	h.tarballMu.RLock()
	targetURL := h.tarballURLs[tarballCacheMapKey(u.Name, pkgName, filename)]
	h.tarballMu.RUnlock()
	if targetURL == "" {
		targetURL = fmt.Sprintf("%s/%s/-/%s", u.URL, pkgName, url.PathEscape(filename))
	}

	tmp, err := os.CreateTemp("", "cairn-npm-cache-*.tgz")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	tarDigest, tarSize, err := fetchUpstreamToFile(ctx, u, targetURL, tmp, maxTarballBytes)
	if err != nil {
		return err
	}

	cfgDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, "application/vnd.oci.empty.v1+json", []byte("{}"))
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	tarDesc, err := u.Cache.PushBlob(ctx, repo, oci.Descriptor{
		MediaType: MediaTypeTarball,
		Digest:    tarDigest,
		Size:      tarSize,
	}, tmp)
	if err != nil {
		return err
	}
	tarDesc.MediaType = MediaTypeTarball
	tarDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": filename,
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{tarDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":   pkgName,
			"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
			AnnotationPackage:                  pkgName,
			AnnotationTarball:                  filename,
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

func escapeUpstreamPkg(pkgName string) string {
	if strings.HasPrefix(pkgName, "@") {
		return strings.Replace(pkgName, "/", "%2f", 1)
	}
	return url.PathEscape(pkgName)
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

func fetchUpstreamToFile(ctx context.Context, u *packages.Upstream, targetURL string, dst *os.File, maxBytes int64) (oci.Digest, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return "", 0, packages.ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}
	dw, err := ocidigest.NewWriter(dst, ocidigest.SHA256)
	if err != nil {
		return "", 0, err
	}
	n, err := io.Copy(dw, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxBytes {
		return "", 0, fmt.Errorf("upstream tarball from %s exceeds %d bytes", targetURL, maxBytes)
	}
	digest, err := dw.Digest()
	if err != nil {
		return "", 0, err
	}
	return digest, n, nil
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "npm: upstream request failed", "upstream", upstreamName, "op", op, "target", target, "error", err)
	writeNPMError(w, http.StatusBadGateway, "bad gateway")
}
