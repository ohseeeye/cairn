package rubygems

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) matchUpstream(gemName string) *packages.Upstream {
	if len(h.upstreams) == 0 {
		return nil
	}
	return packages.MatchUpstream(h.upstreams, strings.ToLower(gemName))
}

func (h *handler) primaryUpstream() *packages.Upstream {
	if len(h.upstreams) == 0 {
		return nil
	}
	return h.upstreams[0]
}

func gemChecksumKey(upstreamName, gemName, fullVer string) string {
	return upstreamName + "\x00" + strings.ToLower(gemName) + "\x00" + fullVer
}

func (h *handler) fetchUpstreamInfoBytes(ctx context.Context, u *packages.Upstream, gemName string) ([]byte, error) {
	key := packages.ScopedCacheKey(ctx, u.Name+"\x00info\x00"+gemName)
	raw, err := h.metaCache.GetOrFetch(ctx, key, u.IndexTTL, u.FallbackOnError, func(fetchCtx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(fetchCtx, u, u.URL+"/info/"+gemName, maxIndexBytes)
	})
	if err != nil {
		return nil, err
	}
	h.recordInfoChecksums(ctx, u.Name, gemName, raw)
	return raw, nil
}

func (h *handler) recordInfoChecksums(ctx context.Context, upstreamName, gemName string, raw []byte) {
	captured := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line == "---" {
			continue
		}
		fullVer, rest, ok := strings.Cut(line, " ")
		if !ok || fullVer == "" {
			continue
		}
		_, reqs, ok := strings.Cut(rest, "|")
		if !ok {
			continue
		}
		for _, part := range strings.Split(reqs, ",") {
			if cksum, ok := strings.CutPrefix(strings.TrimSpace(part), "checksum:"); ok {
				cksum = strings.ToLower(strings.TrimSpace(cksum))
				if len(cksum) == 64 {
					if _, err := hex.DecodeString(cksum); err == nil {
						captured[packages.ScopedCacheKey(ctx, gemChecksumKey(upstreamName, gemName, fullVer))] = cksum
					}
				}
			}
		}
	}
	for k, v := range captured {
		h.checksums.Set(k, v, time.Hour)
	}
}

func (h *handler) handleUpstreamInfo(w http.ResponseWriter, r *http.Request, u *packages.Upstream, gemName string) {
	raw, err := h.fetchUpstreamInfoBytes(r.Context(), u, gemName)
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "info", gemName, err)
		return
	}
	writeCompactIndexResponse(w, r, raw, true)
}

func (h *handler) handleUpstreamVersions(w http.ResponseWriter, r *http.Request, u *packages.Upstream, localAppend string) {
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00versions")
	raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(ctx, u, u.URL+"/versions", maxIndexBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "versions", "/versions", err)
		return
	}
	allowRange := localAppend == ""
	if localAppend != "" {
		merged := make([]byte, 0, len(raw)+len(localAppend)+1)
		merged = append(merged, raw...)
		if len(merged) > 0 && merged[len(merged)-1] != '\n' {
			merged = append(merged, '\n')
		}
		merged = append(merged, localAppend...)
		raw = merged
	}
	writeCompactIndexResponse(w, r, raw, allowRange)
}

func (h *handler) handleUpstreamPassthrough(w http.ResponseWriter, r *http.Request, u *packages.Upstream, relPath, contentType string) {
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00raw\x00"+relPath)
	raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(ctx, u, u.URL+"/"+relPath, maxIndexBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "passthrough", relPath, err)
		return
	}
	packages.WriteBytes(w, r, contentType, "no-cache", raw)
}

func (h *handler) handleUpstreamGem(w http.ResponseWriter, r *http.Request, u *packages.Upstream, gemName, repo, fullVer, filename string) {
	// 1. Serve from cache if already present.
	if desc, ok := findCachedGemLayer(r.Context(), u.Cache, repo, fullVer); ok {
		if served, err := serveGemBlob(w, r, u.Cache, repo, desc, filename); err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "rubygems: serve cached gem", "upstream", u.Name, "repo", repo, "file", filename, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		} else if served {
			return
		}
	}

	// 2. Singleflight-stream upstream .gem into u.Cache.
	sfKey := packages.ScopedCacheKey(r.Context(), u.Name+"\x00gem\x00"+repo+"\x00"+fullVer)
	desc, err := h.gemSF.Do(r.Context(), sfKey, func(ctx context.Context) (oci.Descriptor, error) {
		if existing, ok := findCachedGemLayer(ctx, u.Cache, repo, fullVer); ok {
			return existing, nil
		}
		ckKey := packages.ScopedCacheKey(ctx, gemChecksumKey(u.Name, gemName, fullVer))
		wantSHA256, _ := h.checksums.Get(ckKey)
		if wantSHA256 == "" {
			if _, err := h.fetchUpstreamInfoBytes(ctx, u, gemName); err == nil {
				wantSHA256, _ = h.checksums.Get(ckKey)
			}
		}

		streamed, err := packages.StreamUpstreamBlob(ctx, u, u.URL+"/gems/"+filename, repo, packages.StreamOptions{
			MaxBytes:       maxGemBytes,
			MediaType:      MediaTypeGem,
			RejectEmpty:    true,
			ExpectedSHA256: wantSHA256,
		})
		if err != nil {
			return oci.Descriptor{}, err
		}

		// Best-effort parse metadata.gz from the cached .gem so UI & OCI annotations are populated.
		meta := &GemMetadata{
			Name:     gemName,
			Version:  fullVer,
			Platform: "ruby",
		}
		if _, v, p, ok := ParseGemFilename(filename); ok {
			meta.Version = v
			meta.Platform = p
		}
		if br, err := u.Cache.GetBlob(ctx, repo, streamed.Descriptor.Digest); err == nil {
			if parsed, err := ParseGemMetadata(br); err == nil {
				meta = parsed
			}
			_ = br.Close()
		}

		if err := pushVersionManifest(ctx, u.Cache, repo, meta, fullVer, filename, streamed.Descriptor); err != nil {
			return oci.Descriptor{}, err
		}
		return streamed.Descriptor, nil
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "gem", filename, err)
		return
	}

	if served, err := serveGemBlob(w, r, u.Cache, repo, desc, filename); err != nil || !served {
		http.Error(w, "failed to serve cached gem", http.StatusBadGateway)
	}
}

func findCachedGemLayer(ctx context.Context, reg oci.Registry, repo, fullVer string) (oci.Descriptor, bool) {
	m, _, err := packages.ReadManifest(ctx, reg, repo, packages.EncodeCacheTag("v", fullVer))
	if err != nil || len(m.Layers) == 0 {
		return oci.Descriptor{}, false
	}
	return m.Layers[0], true
}

func fetchUpstreamBytes(ctx context.Context, u *packages.Upstream, targetURL string, maxBytes int64) ([]byte, error) {
	return packages.FetchUpstreamBytes(ctx, u, targetURL, maxBytes, "")
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, kind, subject string, err error) {
	packages.WriteUpstreamError(w, r, h.deps.Logger, "rubygems", upstreamName, kind, subject, err, nil)
}
