package cargo

import (
	"bufio"
	"bytes"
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
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"github.com/ohseeeye/oci/pkg/ociref"
)

type upstreamConfig struct {
	DL  string `json:"dl"`
	API string `json:"api"`
}

func cksumCacheKey(upstreamName, lowerCrate, version string) string {
	return upstreamName + "\x00" + lowerCrate + "\x00" + version
}

func crateCacheTag(version string) string {
	encoded := packages.EncodeTag(version)
	if ociref.IsValidTag(encoded) && len(encoded) <= 128 {
		return encoded
	}
	sum := sha256.Sum256([]byte(version))
	return "crate-" + hex.EncodeToString(sum[:16])
}

func (h *handler) fetchUpstreamConfig(ctx context.Context, u *packages.Upstream) (*upstreamConfig, error) {
	ttl := u.IndexTTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	return h.configCache.GetOrFetch(ctx, u.Name, ttl, true, func(fetchCtx context.Context) (*upstreamConfig, error) {
		targetURL := u.URL + "/config.json"
		raw, err := fetchUpstreamBytes(fetchCtx, u, targetURL, maxMetaBytes)
		if err != nil {
			return nil, err
		}
		var cfg upstreamConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("parse upstream config.json: %w", err)
		}
		if strings.TrimSpace(cfg.DL) == "" {
			return nil, fmt.Errorf("upstream config.json missing dl field")
		}
		return &cfg, nil
	})
}

func (h *handler) fetchUpstreamSparseIndex(ctx context.Context, u *packages.Upstream, lowerCrate, sparsePath string) ([]byte, error) {
	key := u.Name + "\x00index\x00" + lowerCrate
	raw, err := h.indexCache.GetOrFetch(ctx, key, u.IndexTTL, u.FallbackOnError, func(fetchCtx context.Context) ([]byte, error) {
		targetURL := u.URL + "/" + sparsePath
		return fetchUpstreamBytes(fetchCtx, u, targetURL, maxIndexBytes)
	})
	if err != nil {
		return nil, err
	}
	h.recordIndexChecksums(u.Name, lowerCrate, raw)
	return raw, nil
}

func (h *handler) recordIndexChecksums(upstreamName, lowerCrate string, raw []byte) {
	captured := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry struct {
			Vers  string `json:"vers"`
			Cksum string `json:"cksum"`
		}
		if err := json.Unmarshal(line, &entry); err == nil && entry.Vers != "" && entry.Cksum != "" {
			captured[cksumCacheKey(upstreamName, lowerCrate, entry.Vers)] = strings.ToLower(entry.Cksum)
		}
	}
	if len(captured) > 0 {
		h.cksumMu.Lock()
		for k, v := range captured {
			h.checksums[k] = v
		}
		h.cksumMu.Unlock()
	}
}

func (h *handler) handleUpstreamSparseIndex(w http.ResponseWriter, r *http.Request, u *packages.Upstream, lowerCrate, sparsePath string) {
	raw, err := h.fetchUpstreamSparseIndex(r.Context(), u, lowerCrate, sparsePath)
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "index", sparsePath, err)
		return
	}
	writeSparseIndexBody(w, r, raw)
}

func (h *handler) handleUpstreamDownload(w http.ResponseWriter, r *http.Request, u *packages.Upstream, crateName, lowerCrate, repo, version string) {
	tag := crateCacheTag(version)

	// 1. Check dedicated upstream OCI cache first.
	if desc, cksum, ok, err := loadCachedCrateDesc(r.Context(), u.Cache, repo, tag); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: read upstream crate cache", "upstream", u.Name, "repo", repo, "version", version, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	} else if ok {
		h.serveCrateBlob(w, r, u.Cache, repo, desc, cksum)
		return
	}

	// 2. Cache miss: singleflight download and persist into u.Cache.
	key := cksumCacheKey(u.Name, lowerCrate, version)
	_, err := h.fillFlight.Do(r.Context(), key, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.fillCrateFromUpstream(ctx, u, crateName, lowerCrate, repo, version, tag)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "download", crateName+"/"+version, err)
		return
	}

	desc, cksum, ok, err := loadCachedCrateDesc(r.Context(), u.Cache, repo, tag)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: serve filled crate cache", "upstream", u.Name, "repo", repo, "version", version, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !ok {
		writeCargoError(w, http.StatusNotFound, "crate version not found")
		return
	}
	h.serveCrateBlob(w, r, u.Cache, repo, desc, cksum)
}

func loadCachedCrateDesc(ctx context.Context, reg oci.Registry, repo, tag string) (oci.Descriptor, string, bool, error) {
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return oci.Descriptor{}, "", false, nil
		}
		return oci.Descriptor{}, "", false, err
	}
	data, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return oci.Descriptor{}, "", false, readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return oci.Descriptor{}, "", false, nil
	}
	for _, layer := range m.Layers {
		if layer.MediaType == MediaTypeCrate && layer.Digest != "" {
			cksum := layer.Annotations[AnnotationChecksum]
			if cksum == "" {
				cksum = m.Annotations[AnnotationChecksum]
			}
			return layer, cksum, true, nil
		}
	}
	return oci.Descriptor{}, "", false, nil
}

func (h *handler) fillCrateFromUpstream(ctx context.Context, u *packages.Upstream, crateName, lowerCrate, repo, version, tag string) error {
	if _, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
		return nil
	}

	cfg, err := h.fetchUpstreamConfig(ctx, u)
	if err != nil {
		return err
	}

	key := cksumCacheKey(u.Name, lowerCrate, version)
	h.cksumMu.RLock()
	wantCksum := h.checksums[key]
	h.cksumMu.RUnlock()

	if wantCksum == "" && strings.Contains(cfg.DL, "{sha256-checksum}") {
		if sparsePath, err := SparseIndexPath(crateName); err == nil {
			_, _ = h.fetchUpstreamSparseIndex(ctx, u, lowerCrate, sparsePath)
			h.cksumMu.RLock()
			wantCksum = h.checksums[key]
			h.cksumMu.RUnlock()
		}
	}

	targetURL := expandDownloadURL(cfg.DL, crateName, version, wantCksum)

	tmp, err := os.CreateTemp("", "cairn-cargo-cache-*.crate")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	crateDigest, crateSize, err := fetchUpstreamToFile(ctx, u, targetURL, tmp, maxCrateBytes)
	if err != nil {
		return err
	}
	cksum := strings.TrimPrefix(crateDigest.String(), "sha256:")
	if wantCksum != "" && !strings.EqualFold(wantCksum, cksum) {
		return fmt.Errorf("upstream crate %s %s checksum mismatch: got %s, want %s", crateName, version, cksum, wantCksum)
	}

	cfgDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, "application/vnd.oci.empty.v1+json", []byte("{}"))
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	crateDesc, err := u.Cache.PushBlob(ctx, repo, oci.Descriptor{
		MediaType: MediaTypeCrate,
		Digest:    crateDigest,
		Size:      crateSize,
	}, tmp)
	if err != nil {
		return err
	}
	crateDesc.MediaType = MediaTypeCrate
	crateDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": fmt.Sprintf("%s-%s.crate", crateName, version),
		AnnotationCrate:                  crateName,
		AnnotationVersion:                version,
		AnnotationChecksum:               cksum,
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{crateDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":   crateName,
			"org.opencontainers.image.version": version,
			"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
			AnnotationCrate:                    crateName,
			AnnotationVersion:                  version,
			AnnotationChecksum:                 cksum,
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

// expandDownloadURL expands Cargo config.json dl placeholders per the Cargo
// Registry Index Specification. If no placeholders are present, Cargo appends
// "/{crate}/{version}/download".
func expandDownloadURL(dl, crateName, version, sha256Hex string) string {
	hasPlaceholder := strings.Contains(dl, "{crate}") ||
		strings.Contains(dl, "{version}") ||
		strings.Contains(dl, "{prefix}") ||
		strings.Contains(dl, "{lowerprefix}") ||
		strings.Contains(dl, "{sha256-checksum}")
	if !hasPlaceholder {
		return fmt.Sprintf("%s/%s/%s/download", strings.TrimRight(dl, "/"), url.PathEscape(crateName), url.PathEscape(version))
	}
	prefix := sparsePrefixOnly(crateName)
	lowerPrefix := sparsePrefixOnly(strings.ToLower(crateName))
	r := strings.NewReplacer(
		"{crate}", url.PathEscape(crateName),
		"{version}", url.PathEscape(version),
		"{prefix}", prefix,
		"{lowerprefix}", lowerPrefix,
		"{sha256-checksum}", sha256Hex,
	)
	return r.Replace(dl)
}

func sparsePrefixOnly(name string) string {
	switch len(name) {
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3/" + name[:1]
	default:
		return name[:2] + "/" + name[2:4]
	}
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
		return "", 0, fmt.Errorf("upstream crate from %s exceeds %d bytes", targetURL, maxBytes)
	}
	digest, err := dw.Digest()
	if err != nil {
		return "", 0, err
	}
	return digest, n, nil
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		writeCargoError(w, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "cargo: upstream request failed", "upstream", upstreamName, "op", op, "target", target, "error", err)
	writeCargoError(w, http.StatusBadGateway, "bad gateway")
}
