package rubygems

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handlePush(w http.ResponseWriter, r *http.Request) {
	if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil); !ok {
		return
	}

	// Stream incoming .gem into staging repo (zero RAM buffering / zero /tmp files).
	staged, err := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, r.Body, packages.StreamOptions{
		MaxBytes:    maxGemBytes,
		MediaType:   MediaTypeGem,
		RejectEmpty: true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "gem exceeds size limit", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, packages.ErrStreamEmpty) {
			http.Error(w, "empty gem payload", http.StatusBadRequest)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: stage gem", "error", err)
		http.Error(w, "failed to store gem", http.StatusInternalServerError)
		return
	}
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)
		}
	}()

	// Parse metadata.gz from the staged .gem blob.
	br, err := h.deps.Registry.GetBlob(r.Context(), packages.StagingRepo, staged.Descriptor.Digest)
	if err != nil {
		http.Error(w, "failed to read staged gem", http.StatusInternalServerError)
		return
	}
	meta, parseErr := ParseGemMetadata(br)
	_ = br.Close()
	if parseErr != nil {
		http.Error(w, "invalid gem: "+parseErr.Error(), http.StatusBadRequest)
		return
	}

	repo, err := RepoForGem(meta.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, nil); !ok {
		return
	}

	fullVer := FullVersion(meta.Version, meta.Platform)
	filename := fmt.Sprintf("%s-%s.gem", meta.Name, fullVer)

	// Reject duplicate version+platform pushes (including previously yanked versions).
	if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
		for _, v := range idx.Versions {
			if v.FullVersion == fullVer {
				http.Error(w, fmt.Sprintf("Repushing of gem versions is not allowed (%s %s)", meta.Name, fullVer), http.StatusConflict)
				return
			}
		}
	}

	// Promote staged blob to target repository.
	gemDesc, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor, repo, MediaTypeGem)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: promote gem blob", "repo", repo, "error", err)
		http.Error(w, "failed to commit gem blob", http.StatusInternalServerError)
		return
	}
	cleanupStaged = false
	packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)

	// Write version manifest.
	if err := pushVersionManifest(r.Context(), h.deps.Registry, repo, meta, fullVer, filename, gemDesc); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: push version manifest", "repo", repo, "version", fullVer, "error", err)
		http.Error(w, "failed to commit version manifest", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	entry := VersionEntry{
		Version:          meta.Version,
		Platform:         meta.Platform,
		FullVersion:      fullVer,
		Filename:         filename,
		Prerelease:       IsPrerelease(meta.Version),
		Size:             staged.Size,
		Digest:           gemDesc.Digest,
		SHA256:           staged.SHA256,
		RequiredRuby:     meta.RequiredRuby,
		RequiredRubyGems: meta.RequiredRubyGems,
		Dependencies:     meta.Dependencies,
		UploadedAt:       now,
	}

	if err := h.updateIndex(r.Context(), repo, meta.Name, func(idx *PackageIndex) {
		idx.Name = meta.Name
		if meta.Summary != "" {
			idx.Summary = meta.Summary
		}
		if meta.Description != "" {
			idx.Description = meta.Description
		}
		if meta.Homepage != "" {
			idx.Homepage = meta.Homepage
		}
		if len(meta.Authors) > 0 {
			idx.Authors = meta.Authors
		}
		if len(meta.Licenses) > 0 {
			idx.Licenses = meta.Licenses
		}
		idx.UpdatedAt = now

		replaced := false
		for i := range idx.Versions {
			if idx.Versions[i].FullVersion == fullVer {
				idx.Versions[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Versions = append(idx.Versions, entry)
		}
		recomputeLatest(idx)
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "rubygems: update index", "repo", repo, "error", err)
		http.Error(w, "failed to update gem index", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "Successfully registered gem: %s (%s)\n", meta.Name, fullVer)
}

func (h *handler) handleYank(w http.ResponseWriter, r *http.Request) {
	if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionDelete, nil); !ok {
		return
	}
	vals := r.URL.Query()
	if r.Body != nil {
		if raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10)); err == nil && len(raw) > 0 {
			if bodyVals, err := url.ParseQuery(string(raw)); err == nil {
				for k, vs := range bodyVals {
					if vals.Get(k) == "" && len(vs) > 0 {
						vals.Set(k, vs[0])
					}
				}
			}
		}
	}
	gemName := strings.TrimSpace(vals.Get("gem_name"))
	version := strings.TrimSpace(vals.Get("version"))
	platform := strings.TrimSpace(vals.Get("platform"))
	if gemName == "" || version == "" {
		http.Error(w, "gem_name and version are required", http.StatusBadRequest)
		return
	}
	repo, err := RepoForGem(gemName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
		return
	}

	fullVer := FullVersion(version, platform)
	found := false
	if err := h.updateIndex(r.Context(), repo, gemName, func(idx *PackageIndex) {
		for i := range idx.Versions {
			if idx.Versions[i].FullVersion == fullVer || (platform == "" && idx.Versions[i].Version == version && idx.Versions[i].Platform == "ruby") {
				idx.Versions[i].Yanked = true
				found = true
				break
			}
		}
		recomputeLatest(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to yank gem", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	// Remove per-version tag so O(1) version-tag downloads never serve a yanked gem.
	_ = h.deps.Registry.DeleteTag(r.Context(), repo, packages.EncodeCacheTag("v", fullVer))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "Successfully yanked gem: %s (%s)\n", gemName, fullVer)
}

func pushVersionManifest(ctx context.Context, reg oci.Registry, repo string, meta *GemMetadata, fullVer, filename string, gemDesc oci.Descriptor) error {
	cfgBytes, err := json.Marshal(map[string]any{
		"name":         meta.Name,
		"version":      meta.Version,
		"platform":     meta.Platform,
		"summary":      meta.Summary,
		"homepage":     meta.Homepage,
		"licenses":     meta.Licenses,
		"dependencies": meta.Dependencies,
	})
	if err != nil {
		return err
	}
	cfgDesc, err := packages.PushBytesBlob(ctx, reg, repo, MediaTypeMeta, cfgBytes)
	if err != nil {
		return err
	}
	layer := gemDesc
	layer.MediaType = MediaTypeGem
	layer.Annotations = map[string]string{
		"org.opencontainers.image.title": filename,
	}
	_, err = packages.PushImageManifest(ctx, reg, repo, packages.EncodeCacheTag("v", fullVer), ArtifactType, &cfgDesc, []oci.Descriptor{layer}, map[string]string{
		AnnotationGem:                          meta.Name,
		AnnotationVersion:                      fullVer,
		"org.opencontainers.image.title":       meta.Name,
		"org.opencontainers.image.version":     fullVer,
		"org.opencontainers.image.description": meta.Summary,
	}, "")
	return err
}
