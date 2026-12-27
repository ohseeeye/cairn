package gomod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
)

func (h *handler) handleUpstreamList(w http.ResponseWriter, r *http.Request, u *packages.Upstream, modPath, modEsc string) {
	key := u.Name + "\x00list\x00" + modPath
	body, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(ctx, u, fmt.Sprintf("%s/%s/@v/list", u.URL, modEsc), maxModBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "list", modPath, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (h *handler) handleUpstreamLatest(w http.ResponseWriter, r *http.Request, u *packages.Upstream, modPath, modEsc string) {
	key := u.Name + "\x00latest\x00" + modPath
	body, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		raw, err := fetchUpstreamBytes(ctx, u, fmt.Sprintf("%s/%s/@latest", u.URL, modEsc), maxModBytes)
		if err != nil {
			return nil, err
		}
		var info VersionInfo
		if err := json.Unmarshal(raw, &info); err != nil || info.Version == "" {
			return nil, fmt.Errorf("invalid upstream @latest JSON: %w", err)
		}
		return raw, nil
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "latest", modPath, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (h *handler) handleUpstreamVersionAsset(w http.ResponseWriter, r *http.Request, u *packages.Upstream, modPath, modEsc, version, verEsc, repo, kind string) {
	// 1. Check the upstream's dedicated OCI cache first.
	served, err := h.tryServeVersionAsset(w, r, u.Cache, modPath, repo, version, kind, true)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: read upstream cache", "upstream", u.Name, "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if served {
		return
	}

	// 2. Cache miss: singleflight-fill the immutable version (.info, .mod, .zip) into u.Cache.
	key := u.Name + "\x00" + modPath + "\x00" + version
	_, err = h.fillFlight.Do(r.Context(), key, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.fillVersionFromUpstream(ctx, u, modPath, modEsc, version, verEsc, repo)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, kind, modPath+"@"+version, err)
		return
	}

	// 3. Serve directly from the populated OCI cache.
	served, err = h.tryServeVersionAsset(w, r, u.Cache, modPath, repo, version, kind, true)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "gomod: serve filled cache", "upstream", u.Name, "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !served {
		http.NotFound(w, r)
	}
}

func (h *handler) fillVersionFromUpstream(ctx context.Context, u *packages.Upstream, modPath, modEsc, version, verEsc, repo string) error {
	tag := packages.EncodeTag(version)
	// Double-check inside singleflight in case another waiter just populated it.
	if _, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
		return nil
	}

	base := fmt.Sprintf("%s/%s/@v/%s", u.URL, modEsc, verEsc)
	infoBytes, err := fetchUpstreamBytes(ctx, u, base+".info", maxModBytes)
	if err != nil {
		return err
	}
	var info VersionInfo
	if err := json.Unmarshal(infoBytes, &info); err != nil || info.Version == "" {
		return fmt.Errorf("invalid upstream .info JSON: %w", err)
	}
	if info.Time.IsZero() {
		info.Time = time.Now().UTC().Truncate(time.Second)
	}

	modBytes, err := fetchUpstreamBytes(ctx, u, base+".mod", maxModBytes)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp("", "cairn-gomod-cache-*.zip")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	zipDigest, zipSize, err := fetchUpstreamToFile(ctx, u, base+".zip", tmp, maxZipBytes)
	if err != nil {
		return err
	}

	cfgDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, MediaTypeInfo, infoBytes)
	if err != nil {
		return err
	}
	modDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, MediaTypeMod, modBytes)
	if err != nil {
		return err
	}
	modDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": "go.mod",
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	zipDesc, err := u.Cache.PushBlob(ctx, repo, oci.Descriptor{
		MediaType: MediaTypeZip,
		Digest:    zipDigest,
		Size:      zipSize,
	}, tmp)
	if err != nil {
		return err
	}
	zipDesc.MediaType = MediaTypeZip
	zipDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": version + ".zip",
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{modDesc, zipDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":   modPath,
			"org.opencontainers.image.version": version,
			"org.opencontainers.image.created": info.Time.UTC().Format(time.RFC3339),
			AnnotationModule:                   modPath,
			AnnotationVersion:                  version,
			AnnotationTime:                     info.Time.UTC().Format(time.RFC3339),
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
		return "", 0, fmt.Errorf("upstream archive from %s exceeds %d bytes", targetURL, maxBytes)
	}
	digest, err := dw.Digest()
	if err != nil {
		return "", 0, err
	}
	return digest, n, nil
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "gomod: upstream request failed", "upstream", upstreamName, "op", op, "target", target, "error", err)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}
