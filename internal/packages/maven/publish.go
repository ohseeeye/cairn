package maven

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handlePut(w http.ResponseWriter, r *http.Request, pp parsedPath) {
	repo, err := RepoForCoordinate(pp.groupID, pp.artifactID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, nil); !ok {
		return
	}

	// Client-uploaded maven-metadata.xml (and its checksums) are accepted as safe
	// no-ops because Cairn synthesizes metadata authoritatively from _index.
	if pp.kind == kindArtifactMetadata || pp.kind == kindSnapshotMetadata {
		if pp.kind == kindSnapshotMetadata && pp.checksumAlgo == "" {
			// Best-effort capture snapshot timestamp/buildNumber if client sent it.
			if raw, err := io.ReadAll(io.LimitReader(r.Body, maxMetadataBytes)); err == nil && len(raw) > 0 {
				ts, bn := parseSnapshotMetadataXML(raw)
				if ts != "" {
					_ = h.updateIndex(r.Context(), repo, pp.groupID, pp.artifactID, func(idx *PackageIndex) {
						v := findOrAddVersion(idx, pp.version)
						v.SnapshotTimestamp = ts
						if bn > 0 {
							v.SnapshotBuildNumber = bn
						}
					})
				}
			}
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxMetadataBytes))
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// Sidecar checksum PUT (.md5 / .sha1 / .sha256 / .sha512): verify against stored file hash.
	if pp.checksumAlgo != "" {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxChecksumBytes+1))
		if err != nil || len(raw) > maxChecksumBytes {
			http.Error(w, "invalid checksum payload", http.StatusBadRequest)
			return
		}
		fields := strings.Fields(string(raw))
		if len(fields) == 0 {
			http.Error(w, "empty checksum", http.StatusBadRequest)
			return
		}
		want := strings.ToLower(fields[0])
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
			if fe, ok := findFile(idx, pp.version, pp.filename); ok {
				got := checksumForEntry(fe, pp.checksumAlgo)
				if got != "" && got != want {
					http.Error(w, fmt.Sprintf("%s checksum mismatch: got %s, uploaded %s", pp.checksumAlgo, got, want), http.StatusBadRequest)
					return
				}
			}
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// Stream artifact file directly into OCI blob store, computing all 4 Maven checksums on the fly.
	streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, repo, r.Body, packages.StreamOptions{
		MaxBytes:      maxArtifactBytes,
		MediaType:     layerMediaType(pp.filename),
		ComputeMD5:    true,
		ComputeSHA1:   true,
		ComputeSHA512: true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "artifact exceeds size limit", http.StatusRequestEntityTooLarge)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "maven: stream artifact", "repo", repo, "file", pp.filename, "error", err)
		http.Error(w, "failed to store artifact", http.StatusInternalServerError)
		return
	}

	sha512Hex := hex.EncodeToString(streamed.SHA512)
	now := time.Now().UTC()
	fe := FileEntry{
		Filename:   pp.filename,
		Size:       streamed.Size,
		Digest:     streamed.Descriptor.Digest,
		MD5:        streamed.MD5,
		SHA1:       streamed.SHA1,
		SHA256:     streamed.SHA256,
		SHA512:     sha512Hex,
		UploadedAt: now.Format(time.RFC3339),
	}

	// Extract POM metadata if this upload is a .pom file.
	var pomInfo *POMInfo
	if strings.HasSuffix(strings.ToLower(pp.filename), ".pom") && streamed.Size <= maxPOMBytes {
		if br, err := h.deps.Registry.GetBlob(r.Context(), repo, fe.Digest); err == nil {
			pomBytes, readErr := io.ReadAll(io.LimitReader(br, maxPOMBytes))
			_ = br.Close()
			if readErr == nil {
				pomInfo = ParsePOM(pomBytes)
			}
		}
	}

	// Accumulate layer into the per-version OCI manifest (CAS).
	layerDesc := streamed.Descriptor
	layerDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": pp.filename,
		annotationFileMD5:                fe.MD5,
		annotationFileSHA1:               fe.SHA1,
		annotationFileSHA512:             fe.SHA512,
	}
	if err := upsertVersionLayer(r.Context(), h.deps.Registry, repo, pp.groupID, pp.artifactID, pp.version, layerDesc); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "maven: update version manifest", "repo", repo, "version", pp.version, "error", err)
		http.Error(w, "failed to commit version manifest", http.StatusInternalServerError)
		return
	}

	// Update per-artifact _index via CAS.
	if err := h.updateIndex(r.Context(), repo, pp.groupID, pp.artifactID, func(idx *PackageIndex) {
		idx.GroupID = pp.groupID
		idx.ArtifactID = pp.artifactID
		idx.LastUpdated = now.Format("20060102150405")
		if pomInfo != nil {
			if pomInfo.Name != "" {
				idx.Name = pomInfo.Name
			}
			if pomInfo.Description != "" {
				idx.Description = pomInfo.Description
			}
			if pomInfo.URL != "" {
				idx.URL = pomInfo.URL
			}
			if pomInfo.License != "" {
				idx.License = pomInfo.License
			}
			if len(pomInfo.Dependencies) > 0 {
				idx.Dependencies = pomInfo.Dependencies
			}
		}
		v := findOrAddVersion(idx, pp.version)
		v.UpdatedAt = now.Format(time.RFC3339)
		if strings.HasSuffix(pp.version, "-SNAPSHOT") {
			if m := snapshotFileRE.FindStringSubmatch(pp.filename); len(m) >= 3 {
				v.SnapshotTimestamp = m[1]
				if bn, err := strconv.Atoi(m[2]); err == nil {
					v.SnapshotBuildNumber = bn
				}
			}
		}
		replaced := false
		for i := range v.Files {
			if v.Files[i].Filename == fe.Filename {
				v.Files[i] = fe
				replaced = true
				break
			}
		}
		if !replaced {
			v.Files = append(v.Files, fe)
		}
		recomputeLatestRelease(idx)
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "maven: update index", "repo", repo, "error", err)
		http.Error(w, "failed to update package index", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
}

func (h *handler) handleDelete(w http.ResponseWriter, r *http.Request, rel string) {
	pp, ok := parseMavenPath(rel, true)
	if !ok {
		http.NotFound(w, r)
		return
	}
	repo, err := RepoForCoordinate(pp.groupID, pp.artifactID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
		return
	}

	deleted := false
	versionEmpty := false
	if err := h.updateIndex(r.Context(), repo, pp.groupID, pp.artifactID, func(idx *PackageIndex) {
		for i := range idx.Versions {
			if idx.Versions[i].Version != pp.version {
				continue
			}
			if pp.kind == kindVersionDir {
				deleted = true
				versionEmpty = true
				idx.Versions = append(idx.Versions[:i], idx.Versions[i+1:]...)
				break
			}
			kept := idx.Versions[i].Files[:0]
			for _, f := range idx.Versions[i].Files {
				if f.Filename == pp.filename {
					deleted = true
					continue
				}
				kept = append(kept, f)
			}
			idx.Versions[i].Files = kept
			if len(kept) == 0 {
				versionEmpty = true
				idx.Versions = append(idx.Versions[:i], idx.Versions[i+1:]...)
			}
			break
		}
		recomputeLatestRelease(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to update index", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	if versionEmpty {
		_ = h.deps.Registry.DeleteTag(r.Context(), repo, packages.EncodeCacheTag("v", pp.version))
	} else if pp.kind == kindArtifactFile {
		_ = removeVersionLayer(r.Context(), h.deps.Registry, repo, pp.groupID, pp.artifactID, pp.version, pp.filename)
	}
	w.WriteHeader(http.StatusNoContent)
}

func removeVersionLayer(ctx context.Context, reg oci.Registry, repo, _, _, version, filename string) error {
	return packages.RemoveVersionLayer(ctx, reg, repo, packages.EncodeCacheTag("v", version), filename)
}

func upsertVersionLayer(ctx context.Context, reg oci.Registry, repo, groupID, artifactID, version string, layer oci.Descriptor) error {
	return packages.UpsertVersionLayer(ctx, reg, repo, packages.UpsertLayerSpec{
		Tag:             packages.EncodeCacheTag("v", version),
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeVersion,
		BuildConfig: func(layers []oci.Descriptor) ([]byte, error) {
			return json.Marshal(map[string]any{
				"group_id":    groupID,
				"artifact_id": artifactID,
				"version":     version,
				"files":       len(layers),
			})
		},
		Annotations: map[string]string{
			AnnotationGroupID:                  groupID,
			AnnotationArtifactID:               artifactID,
			AnnotationVersion:                  version,
			"org.opencontainers.image.title":   groupID + ":" + artifactID,
			"org.opencontainers.image.version": version,
		},
	}, layer)
}
