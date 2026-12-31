package npm

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func (h *handler) handlePublish(w http.ResponseWriter, r *http.Request, pkgName string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, writeNPMError); !ok {
		return
	}

	payload, err := parseAndStreamPublishPayload(r.Context(), h.deps.Registry, repo, r.Body, maxPublishBody, maxTarballBytes)
	if err != nil {
		switch {
		case errors.Is(err, errBodyTooLarge), errors.Is(err, packages.ErrStreamTooLarge):
			writeNPMError(w, http.StatusRequestEntityTooLarge, "publish payload exceeds maximum size")
		case errors.Is(err, errInvalidBase64):
			writeNPMError(w, http.StatusBadRequest, "invalid base64 attachment")
		case errors.Is(err, errInvalidJSON):
			writeNPMError(w, http.StatusBadRequest, "invalid JSON publish payload")
		default:
			h.deps.Logger.ErrorContext(r.Context(), "npm: stream publish payload", "repo", repo, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}
	if payload.Name != "" && payload.Name != pkgName {
		writeNPMError(w, http.StatusBadRequest, "package name in payload does not match URL")
		return
	}
	if len(payload.Versions) == 0 {
		writeNPMError(w, http.StatusBadRequest, "publish payload contains no versions")
		return
	}
	if len(payload.Attachments) == 0 {
		writeNPMError(w, http.StatusBadRequest, "publish payload contains no tarball attachment")
		return
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	published := make(map[string]indexedVersionEntry, len(payload.Versions))

	// Sort version keys for deterministic processing.
	verKeys := make([]string, 0, len(payload.Versions))
	for v := range payload.Versions {
		verKeys = append(verKeys, v)
	}
	slices.Sort(verKeys)

	for _, version := range verKeys {
		meta := payload.Versions[version]
		if version == "" || strings.HasPrefix(version, "_") || strings.ContainsAny(version, "/\\ \t\r\n") {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("invalid version %q", version))
			return
		}
		tag := packages.EncodeTag(version)
		if !ociref.IsValidTag(tag) {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("invalid version %q", version))
			return
		}
		if _, err := h.deps.Registry.ResolveTag(r.Context(), repo, tag); err == nil {
			writeNPMError(w, http.StatusConflict, fmt.Sprintf("version %s already exists", version))
			return
		} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.ErrorContext(r.Context(), "npm: check existing version", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		tarballName, att, ok := selectAttachment(pkgName, version, payload.Attachments)
		if !ok || !att.HasData {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("missing tarball attachment for version %s", version))
			return
		}

		shasum := att.Blob.SHA1
		integrity := "sha512-" + base64.StdEncoding.EncodeToString(att.Blob.SHA512)
		if existingDist, ok := meta["dist"].(map[string]any); ok {
			if clientShasum, ok := existingDist["shasum"].(string); ok && strings.TrimSpace(clientShasum) != "" {
				if !strings.EqualFold(strings.TrimSpace(clientShasum), shasum) {
					writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("tarball shasum mismatch for version %s", version))
					return
				}
			}
			if clientIntegrity, ok := existingDist["integrity"].(string); ok && strings.TrimSpace(clientIntegrity) != "" {
				if !verifyNPMIntegrity(clientIntegrity, att.Blob) {
					writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("tarball integrity mismatch for version %s", version))
					return
				}
			}
		}
		tarDesc := att.Blob.Descriptor
		tarDesc.Annotations = map[string]string{
			"org.opencontainers.image.title": tarballName,
			AnnotationShasum:                 shasum,
			AnnotationIntegrity:              integrity,
		}

		metaCopy := cloneMap(meta)
		metaCopy["name"] = pkgName
		metaCopy["version"] = version
		distMap := map[string]any{
			"shasum":    shasum,
			"integrity": integrity,
		}
		if existingDist, ok := metaCopy["dist"].(map[string]any); ok {
			for k, v := range existingDist {
				distMap[k] = v
			}
			distMap["shasum"] = shasum
			distMap["integrity"] = integrity
		}
		delete(distMap, "tarball") // rewritten dynamically on GET
		metaCopy["dist"] = distMap

		verConfigBytes, err := json.Marshal(metaCopy)
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeVersion, verConfigBytes)
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "npm: push version config", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		descText := payload.Description
		if s, ok := metaCopy["description"].(string); ok && s != "" {
			descText = s
		}
		ann := map[string]string{
			"org.opencontainers.image.title":   pkgName,
			"org.opencontainers.image.version": version,
			"org.opencontainers.image.created": now.Format(time.RFC3339),
			AnnotationPackage:                  pkgName,
			AnnotationVersion:                  version,
			AnnotationTarball:                  tarballName,
			AnnotationShasum:                   shasum,
			AnnotationIntegrity:                integrity,
		}
		if descText != "" {
			ann["org.opencontainers.image.description"] = descText
		}

		if _, err := packages.PushImageManifest(r.Context(), h.deps.Registry, repo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{tarDesc}, ann, ""); err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "npm: push version manifest", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		published[version] = indexedVersionEntry{
			Metadata:  metaCopy,
			Tarball:   tarballName,
			Digest:    tarDesc.Digest,
			Size:      tarDesc.Size,
			Shasum:    shasum,
			Integrity: integrity,
		}
	}

	// Atomically merge published versions and dist-tags into _index via IfMatch CAS.
	err = h.updateIndex(r.Context(), repo, pkgName, func(idx *packageIndex) error {
		nowStr := now.Format(time.RFC3339Nano)
		if idx.Time == nil {
			idx.Time = make(map[string]string)
		}
		if idx.Time["created"] == "" {
			idx.Time["created"] = nowStr
		}
		idx.Time["modified"] = nowStr
		if payload.Description != "" {
			idx.Description = payload.Description
		}
		if payload.Readme != "" {
			idx.Readme = payload.Readme
		}
		if idx.Versions == nil {
			idx.Versions = make(map[string]indexedVersionEntry)
		}
		for v, entry := range published {
			idx.Versions[v] = entry
			idx.Time[v] = nowStr
			if idx.Description == "" {
				if d, ok := entry.Metadata["description"].(string); ok {
					idx.Description = d
				}
			}
		}
		if idx.DistTags == nil {
			idx.DistTags = make(map[string]string)
		}
		for dt, targetVer := range payload.DistTags {
			if dt != "" && targetVer != "" {
				idx.DistTags[dt] = targetVer
			}
		}
		return nil
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: update _index", "repo", repo, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": pkgName})
}

func selectAttachment(pkgName, version string, attachments map[string]streamedAttachment) (string, streamedAttachment, bool) {
	shortName := pkgName
	if _, unscoped, ok := strings.Cut(pkgName, "/"); ok {
		shortName = unscoped
	}
	wantFilename := fmt.Sprintf("%s-%s.tgz", shortName, version)
	// Try exact matches first: "<pkg>-<ver>.tgz" or "<short>-<ver>.tgz".
	for _, candidate := range []string{fmt.Sprintf("%s-%s.tgz", pkgName, version), wantFilename} {
		if att, ok := attachments[candidate]; ok {
			return wantFilename, att, true
		}
	}
	if len(attachments) == 1 {
		for _, att := range attachments {
			return wantFilename, att, true
		}
	}
	return "", streamedAttachment{}, false
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (h *handler) routeDistTags(w http.ResponseWriter, r *http.Request, rest string) {
	pkgRaw, tagPart, ok := strings.Cut(rest, "/dist-tags")
	if !ok {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}
	pkgName, err := unescapePackageName(pkgRaw)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}

	if tagPart == "" || tagPart == "/" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeNPMError); !ok {
			return
		}
		idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		if idx == nil {
			writeNPMError(w, http.StatusNotFound, "package not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(idx.DistTags)
		return
	}

	tagRaw, ok := strings.CutPrefix(tagPart, "/")
	if !ok || tagRaw == "" || strings.Contains(tagRaw, "/") {
		writeNPMError(w, http.StatusBadRequest, "invalid dist-tag")
		return
	}
	distTag, err := url.PathUnescape(tagRaw)
	if err != nil || distTag == "" {
		writeNPMError(w, http.StatusBadRequest, "invalid dist-tag")
		return
	}

	switch r.Method {
	case http.MethodPut:
		if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, writeNPMError); !ok {
			return
		}
		var targetVersion string
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&targetVersion); err != nil || targetVersion == "" {
			writeNPMError(w, http.StatusBadRequest, "dist-tag value must be a JSON string version")
			return
		}
		var notFound bool
		err := h.updateIndex(r.Context(), repo, pkgName, func(idx *packageIndex) error {
			if _, ok := idx.Versions[targetVersion]; !ok {
				notFound = true
				return errors.New("version not found")
			}
			if idx.DistTags == nil {
				idx.DistTags = make(map[string]string)
			}
			idx.DistTags[distTag] = targetVersion
			if idx.Time == nil {
				idx.Time = make(map[string]string)
			}
			idx.Time["modified"] = time.Now().UTC().Format(time.RFC3339Nano)
			return nil
		})
		if notFound {
			writeNPMError(w, http.StatusNotFound, "version not found")
			return
		}
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case http.MethodDelete:
		if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, writeNPMError); !ok {
			return
		}
		if distTag == "latest" {
			writeNPMError(w, http.StatusBadRequest, "cannot delete latest dist-tag")
			return
		}
		var notFound bool
		err := h.updateIndex(r.Context(), repo, pkgName, func(idx *packageIndex) error {
			if len(idx.Versions) == 0 {
				notFound = true
				return errors.New("package not found")
			}
			delete(idx.DistTags, distTag)
			if idx.Time == nil {
				idx.Time = make(map[string]string)
			}
			idx.Time["modified"] = time.Now().UTC().Format(time.RFC3339Nano)
			return nil
		})
		if notFound {
			writeNPMError(w, http.StatusNotFound, "package not found")
			return
		}
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	default:
		w.Header().Set("Allow", "PUT, DELETE")
		writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// verifyNPMIntegrity checks a client-supplied Subresource Integrity string
// (space-separated tokens such as "sha512-<b64>" or "sha1-<b64>") against the
// streamed tarball hashes. At least one recognized token must match.
func verifyNPMIntegrity(sri string, blob packages.StreamedBlob) bool {
	tokens := strings.Fields(sri)
	if len(tokens) == 0 {
		return true
	}
	wantSHA512 := "sha512-" + base64.StdEncoding.EncodeToString(blob.SHA512)
	var wantSHA256 string
	if raw, err := hex.DecodeString(blob.SHA256); err == nil {
		wantSHA256 = "sha256-" + base64.StdEncoding.EncodeToString(raw)
	}
	var wantSHA1 string
	if raw, err := hex.DecodeString(blob.SHA1); err == nil {
		wantSHA1 = "sha1-" + base64.StdEncoding.EncodeToString(raw)
	}
	for _, tok := range tokens {
		if tok == wantSHA512 || (wantSHA256 != "" && tok == wantSHA256) || (wantSHA1 != "" && tok == wantSHA1) {
			return true
		}
	}
	return false
}
