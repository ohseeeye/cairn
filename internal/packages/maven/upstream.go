package maven

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) matchUpstream(groupID, artifactID string) *packages.Upstream {
	if len(h.upstreams) == 0 {
		return nil
	}
	return packages.MatchUpstream(h.upstreams, strings.ToLower(groupID)+"/"+strings.ToLower(artifactID))
}

func (h *handler) handleUpstreamMetadata(w http.ResponseWriter, r *http.Request, u *packages.Upstream, pp parsedPath) {
	xmlRel := pp.rawRel
	if pp.checksumAlgo != "" {
		xmlRel = strings.TrimSuffix(xmlRel, "."+pp.checksumAlgo)
	}
	key := u.Name + "\x00meta\x00" + xmlRel
	raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		targetURL := u.URL + "/" + xmlRel
		return fetchUpstreamBytes(ctx, u, targetURL, maxMetadataBytes)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "metadata", xmlRel, err)
		return
	}
	writeBytesOrChecksum(w, r, raw, "application/xml; charset=utf-8", pp.checksumAlgo, "no-cache")
}

func (h *handler) handleUpstreamFile(w http.ResponseWriter, r *http.Request, u *packages.Upstream, repo string, pp parsedPath) {
	immutable := !strings.HasSuffix(pp.version, "-SNAPSHOT")
	cacheControl := "no-cache"
	if immutable {
		cacheControl = "public, max-age=31536000, immutable"
	}

	// 1. Check if the artifact file is already cached in u.Cache.
	if desc, ok := findCachedLayer(r.Context(), u.Cache, repo, pp.version, pp.filename); ok {
		if pp.checksumAlgo != "" {
			if sum := checksumForDescriptor(desc, pp.checksumAlgo); sum != "" {
				writeText(w, r, sum, cacheControl)
				return
			}
		} else {
			if served, err := serveBlobFile(w, r, u.Cache, repo, desc, pp.filename, immutable); err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "maven: serve cached artifact", "upstream", u.Name, "repo", repo, "file", pp.filename, "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			} else if served {
				return
			}
		}
	}

	// 2. Sidecar checksum request for a file not yet cached: fetch checksum from upstream.
	if pp.checksumAlgo != "" {
		key := u.Name + "\x00cksum\x00" + pp.rawRel
		raw, err := h.metaCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
			return fetchUpstreamBytes(ctx, u, u.URL+"/"+pp.rawRel, maxChecksumBytes)
		})
		if err != nil {
			h.writeUpstreamError(w, r, u.Name, "checksum", pp.rawRel, err)
			return
		}
		writeText(w, r, strings.TrimSpace(string(raw)), cacheControl)
		return
	}

	// 3. Singleflight-stream the artifact file from upstream into u.Cache.
	sfKey := u.Name + "\x00file\x00" + repo + "\x00" + pp.version + "\x00" + pp.filename
	desc, err := h.fileSF.Do(r.Context(), sfKey, func(ctx context.Context) (oci.Descriptor, error) {
		if existing, ok := findCachedLayer(ctx, u.Cache, repo, pp.version, pp.filename); ok {
			return existing, nil
		}
		targetURL := u.URL + "/" + pp.rawRel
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
			MaxBytes:      maxArtifactBytes,
			MediaType:     layerMediaType(pp.filename),
			ComputeMD5:    true,
			ComputeSHA1:   true,
			ComputeSHA512: true,
		})
		if err != nil {
			return oci.Descriptor{}, err
		}

		layerDesc := streamed.Descriptor
		layerDesc.Annotations = map[string]string{
			"org.opencontainers.image.title": pp.filename,
			annotationFileMD5:                streamed.MD5,
			annotationFileSHA1:               streamed.SHA1,
			annotationFileSHA512:             hex.EncodeToString(streamed.SHA512),
		}
		if err := upsertVersionLayer(ctx, u.Cache, repo, pp.groupID, pp.artifactID, pp.version, layerDesc); err != nil {
			return oci.Descriptor{}, err
		}
		return layerDesc, nil
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "artifact", pp.rawRel, err)
		return
	}

	if served, err := serveBlobFile(w, r, u.Cache, repo, desc, pp.filename, immutable); err != nil || !served {
		http.Error(w, "failed to serve cached artifact", http.StatusBadGateway)
	}
}

func findCachedLayer(ctx context.Context, reg oci.Registry, repo, version, filename string) (oci.Descriptor, bool) {
	mr, err := reg.GetTag(ctx, repo, packages.EncodeTag(version))
	if err != nil {
		return oci.Descriptor{}, false
	}
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		return oci.Descriptor{}, false
	}
	var m oci.IndexOrManifest
	if json.Unmarshal(raw, &m) != nil {
		return oci.Descriptor{}, false
	}
	for _, l := range m.Layers {
		if l.Annotations["org.opencontainers.image.title"] == filename {
			return l, true
		}
	}
	return oci.Descriptor{}, false
}

func checksumForDescriptor(desc oci.Descriptor, algo string) string {
	switch algo {
	case "md5":
		return desc.Annotations[annotationFileMD5]
	case "sha1":
		return desc.Annotations[annotationFileSHA1]
	case "sha256":
		if h, ok := strings.CutPrefix(string(desc.Digest), "sha256:"); ok {
			return h
		}
		return ""
	case "sha512":
		return desc.Annotations[annotationFileSHA512]
	default:
		return ""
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

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, kind, subject string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		http.NotFound(w, r)
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "maven: upstream fetch failed", "upstream", upstreamName, "kind", kind, "subject", subject, "error", err)
	http.Error(w, "upstream repository error", http.StatusBadGateway)
}
