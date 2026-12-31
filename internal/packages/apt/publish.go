package apt

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleDebUpload(w http.ResponseWriter, r *http.Request, dist, comp string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	distRepo := RepoForDist(dist)
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, distRepo, auth.ActionPush, nil) {
		return
	}

	var src io.Reader = r.Body
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && strings.HasPrefix(mt, "multipart/") {
			mr, err := r.MultipartReader()
			if err != nil {
				http.Error(w, "invalid multipart upload", http.StatusBadRequest)
				return
			}
			var partReader io.Reader
			for {
				p, err := mr.NextPart()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					http.Error(w, "invalid multipart upload", http.StatusBadRequest)
					return
				}
				if p.FileName() != "" {
					partReader = p
					break
				}
				_ = p.Close()
			}
			if partReader == nil {
				http.Error(w, "multipart upload missing .deb file", http.StatusBadRequest)
				return
			}
			src = partReader
		}
	}

	// Stream directly to OCI staging (zero /tmp, computes SHA-256 + SHA-1 + MD5 on the fly).
	staged, err := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, src, packages.StreamOptions{
		MaxBytes:    maxDebBytes,
		MediaType:   MediaTypeDeb,
		RejectEmpty: true,
		ComputeSHA1: true,
		ComputeMD5:  true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "package exceeds maximum size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to stream .deb upload: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)

	ra := packages.NewBlobReaderAt(r.Context(), h.deps.Registry, packages.StagingRepo, staged.Descriptor.Digest, staged.Size)
	ctrl, err := ParseDebFromReaderAt(ra, staged.Size)
	if err != nil {
		http.Error(w, "invalid .deb package: "+err.Error(), http.StatusBadRequest)
		return
	}

	pkgRepo, err := RepoForPackage(ctrl.Package)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, pkgRepo, auth.ActionPush, nil) {
		return
	}

	debDesc, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor, pkgRepo, MediaTypeDeb)
	if err != nil {
		h.deps.Logger.Error("apt promote deb blob failed", "repo", pkgRepo, "error", err)
		http.Error(w, "failed to store .deb blob", http.StatusInternalServerError)
		return
	}

	filename := fmt.Sprintf("%s_%s_%s.deb", ctrl.Package, ctrl.Version, ctrl.Architecture)
	poolPath := fmt.Sprintf("pool/%s/%s/%s/%s", comp, poolPrefix(ctrl.Package), ctrl.Package, filename)

	// Push per-version OCI manifest <pkg>/apt:<ver>-<arch>.
	metaBytes, err := json.Marshal(ctrl)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, pkgRepo, MediaTypePackageMeta, metaBytes)
	if err != nil {
		http.Error(w, "failed to store package metadata", http.StatusInternalServerError)
		return
	}
	tag := EncodeAPTTag(ctrl.Version + "-" + ctrl.Architecture)
	if _, err := packages.PushImageManifest(r.Context(), h.deps.Registry, pkgRepo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{debDesc}, map[string]string{
		"org.opencontainers.image.title":       ctrl.Package,
		"org.opencontainers.image.version":     ctrl.Version,
		"org.opencontainers.image.description": firstLine(ctrl.Description),
		AnnotationPackage:                      ctrl.Package,
		AnnotationVersion:                      ctrl.Version,
		AnnotationArch:                         ctrl.Architecture,
		AnnotationDist:                         dist,
		AnnotationComponent:                    comp,
	}, ""); err != nil {
		http.Error(w, "failed to store package manifest", http.StatusInternalServerError)
		return
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err := h.updatePackageIndex(r.Context(), pkgRepo, ctrl.Package, func(idx *PackageIndex) error {
		idx.Name = ctrl.Package
		if d := firstLine(ctrl.Description); d != "" {
			idx.Description = d
		}
		if idx.Latest == "" || packages.CompareVersions(ctrl.Version, idx.Latest) > 0 {
			idx.Latest = ctrl.Version
		}
		entry := PackageBinaryEntry{
			Dist:         dist,
			Component:    comp,
			Package:      ctrl.Package,
			Version:      ctrl.Version,
			Architecture: ctrl.Architecture,
			Filename:     filename,
			Digest:       debDesc.Digest,
			Size:         staged.Size,
			SHA256:       staged.SHA256,
			SHA1:         staged.SHA1,
			MD5:          staged.MD5,
			Maintainer:   ctrl.Maintainer,
			Description:  firstLine(ctrl.Description),
			Section:      ctrl.Section,
			UploadedAt:   nowStr,
		}
		replaced := false
		for i, existing := range idx.Binaries {
			if existing.Dist == dist && existing.Component == comp && existing.Version == ctrl.Version && existing.Architecture == ctrl.Architecture {
				idx.Binaries[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Binaries = append(idx.Binaries, entry)
		}
		return nil
	}); err != nil {
		http.Error(w, "failed to update package index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	entry := DistBinaryEntry{
		Component:    comp,
		Package:      ctrl.Package,
		Version:      ctrl.Version,
		Architecture: ctrl.Architecture,
		Filename:     filename,
		PoolPath:     poolPath,
		Size:         staged.Size,
		SHA256:       staged.SHA256,
		SHA1:         staged.SHA1,
		MD5:          staged.MD5,
		Fields:       ctrl.Fields,
	}
	if err := h.upsertDistBinary(r.Context(), dist, comp, ctrl.Architecture, entry); err != nil {
		h.deps.Logger.Error("apt update dist index failed", "dist", dist, "error", err)
		http.Error(w, "failed to update distribution index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"package":      ctrl.Package,
		"version":      ctrl.Version,
		"architecture": ctrl.Architecture,
		"dist":         dist,
		"component":    comp,
		"filename":     filename,
	})
}

func (h *handler) handleDebDelete(w http.ResponseWriter, r *http.Request, dist, comp, pkgName, version, arch string) {
	if validateDistOrComponent(dist) != nil || validateDistOrComponent(comp) != nil {
		http.Error(w, "invalid dist or component", http.StatusBadRequest)
		return
	}
	pkgRepo, err := RepoForPackage(pkgName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	principal, ok := packages.Authorize(w, r, h.deps.Auth, pkgRepo, auth.ActionDelete, nil)
	if !ok {
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, RepoForDist(dist), auth.ActionDelete, nil) {
		return
	}

	errNotFound := errors.New("not found")
	err = h.deleteDistBinary(r.Context(), dist, comp, pkgName, version, arch, errNotFound)
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "failed to update dist index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	stillReferenced := false
	if err := h.updatePackageIndex(r.Context(), pkgRepo, pkgName, func(idx *PackageIndex) error {
		next := make([]PackageBinaryEntry, 0, len(idx.Binaries))
		stillReferenced = false
		for _, b := range idx.Binaries {
			if b.Dist == dist && b.Component == comp && b.Version == version && b.Architecture == arch {
				continue
			}
			if b.Version == version && b.Architecture == arch {
				stillReferenced = true
			}
			next = append(next, b)
		}
		idx.Binaries = next
		return nil
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "apt: update package index on deb delete", "repo", pkgRepo, "error", err)
		http.Error(w, "failed to update package index: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !stillReferenced {
		tag := EncodeAPTTag(version + "-" + arch)
		if err := h.deps.Registry.DeleteTag(r.Context(), pkgRepo, tag); err != nil && !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.WarnContext(r.Context(), "apt: delete orphaned deb version tag", "repo", pkgRepo, "tag", tag, "error", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
