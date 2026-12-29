package rubygems

import (
	"context"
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

func (h *handler) handleUpstreamInfo(w http.ResponseWriter, r *http.Request, u *packages.Upstream, gemName string) {
	key := u.Name + "\x00info\x00" + gemName
	raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(ctx, u, u.URL+"/info/"+gemName, maxIndexBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "info", gemName, err)
		return
	}
	writeCompactIndexResponse(w, r, raw)
}

func (h *handler) handleUpstreamVersions(w http.ResponseWriter, r *http.Request, u *packages.Upstream, localAppend string) {
	key := u.Name + "\x00versions"
	raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(ctx, u, u.URL+"/versions", maxIndexBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "versions", "/versions", err)
		return
	}
	if localAppend != "" {
		merged := make([]byte, 0, len(raw)+len(localAppend)+1)
		merged = append(merged, raw...)
		if len(merged) > 0 && merged[len(merged)-1] != '\n' {
			merged = append(merged, '\n')
		}
		merged = append(merged, localAppend...)
		raw = merged
	}
	writeCompactIndexResponse(w, r, raw)
}

func (h *handler) handleUpstreamPassthrough(w http.ResponseWriter, r *http.Request, u *packages.Upstream, relPath, contentType string) {
	key := u.Name + "\x00raw\x00" + relPath
	raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return fetchUpstreamBytes(ctx, u, u.URL+"/"+relPath, maxIndexBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "passthrough", relPath, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(raw)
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
	sfKey := u.Name + "\x00gem\x00" + repo + "\x00" + fullVer
	desc, err := h.gemSF.Do(r.Context(), sfKey, func(ctx context.Context) (oci.Descriptor, error) {
		if existing, ok := findCachedGemLayer(ctx, u.Cache, repo, fullVer); ok {
			return existing, nil
		}
		targetURL := u.URL + "/gems/" + filename
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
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
			return oci.Descriptor{}, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
		}

		streamed, err := packages.StreamBlob(ctx, u.Cache, repo, resp.Body, packages.StreamOptions{
			MaxBytes:    maxGemBytes,
			MediaType:   MediaTypeGem,
			RejectEmpty: true,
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
	mr, err := reg.GetTag(ctx, repo, packages.EncodeTag(fullVer))
	if err != nil {
		return oci.Descriptor{}, false
	}
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		return oci.Descriptor{}, false
	}
	var m oci.IndexOrManifest
	if json.Unmarshal(raw, &m) != nil || len(m.Layers) == 0 {
		return oci.Descriptor{}, false
	}
	return m.Layers[0], true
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

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, kind, subject string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		http.NotFound(w, r)
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "rubygems: upstream fetch failed", "upstream", upstreamName, "kind", kind, "subject", subject, "error", err)
	http.Error(w, "upstream registry error", http.StatusBadGateway)
}
