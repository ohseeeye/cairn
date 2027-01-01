package gomod

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleUpstreamList(w http.ResponseWriter, r *http.Request, u *packages.Upstream, modPath, modEsc string) {
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00list\x00"+modPath)
	body, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		return packages.FetchUpstreamBytes(ctx, u, fmt.Sprintf("%s/%s/@v/list", u.URL, modEsc), maxModBytes, "")
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "list", modPath, err)
		return
	}
	packages.WriteBytes(w, r, "text/plain; charset=utf-8", "no-cache", body)
}

func (h *handler) handleUpstreamLatest(w http.ResponseWriter, r *http.Request, u *packages.Upstream, modPath, modEsc string) {
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00latest\x00"+modPath)
	body, err := h.indexCache.GetOrFetch(r.Context(), key, u.IndexTTL, u.FallbackOnError, func(ctx context.Context) ([]byte, error) {
		raw, err := packages.FetchUpstreamBytes(ctx, u, fmt.Sprintf("%s/%s/@latest", u.URL, modEsc), maxModBytes, "")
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
	packages.WriteBytes(w, r, "application/json", "no-cache", body)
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
	key := packages.ScopedCacheKey(r.Context(), u.Name+"\x00"+modPath+"\x00"+version)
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
	infoBytes, err := packages.FetchUpstreamBytes(ctx, u, base+".info", maxModBytes, "")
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

	modBytes, err := packages.FetchUpstreamBytes(ctx, u, base+".mod", maxModBytes, "")
	if err != nil {
		return err
	}

	zipStreamed, err := packages.StreamUpstreamBlob(ctx, u, base+".zip", repo, packages.StreamOptions{
		MaxBytes:  maxZipBytes,
		MediaType: MediaTypeZip,
	})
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

	zipDesc := zipStreamed.Descriptor
	zipDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": version + ".zip",
	}

	_, err = packages.PushImageManifest(ctx, u.Cache, repo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{modDesc, zipDesc}, map[string]string{
		"org.opencontainers.image.title":   modPath,
		"org.opencontainers.image.version": version,
		"org.opencontainers.image.created": info.Time.UTC().Format(time.RFC3339),
		AnnotationModule:                   modPath,
		AnnotationVersion:                  version,
		AnnotationTime:                     info.Time.UTC().Format(time.RFC3339),
	}, "")
	return err
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	packages.WriteUpstreamError(w, r, h.deps.Logger, "gomod", upstreamName, op, target, err, nil)
}
