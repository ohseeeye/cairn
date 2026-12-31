package apt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleSourceMultipartUpload(w http.ResponseWriter, r *http.Request, dist, comp string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	distRepo := RepoForDist(dist)
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, distRepo, auth.ActionPush, nil) {
		return
	}

	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "expected multipart/form-data upload containing .dsc and source tarballs", http.StatusBadRequest)
		return
	}

	type stagedPart struct {
		filename string
		blob     packages.StreamedBlob
		rawDSC   []byte
	}
	stagedParts := make(map[string]stagedPart)
	var dscPart *stagedPart
	defer func() {
		for _, sp := range stagedParts {
			packages.CleanupStagedBlob(r.Context(), h.deps.Registry, sp.blob.Descriptor.Digest)
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			http.Error(w, "invalid multipart upload: "+err.Error(), http.StatusBadRequest)
			return
		}
		fname := path.Base(strings.TrimSpace(part.FileName()))
		if fname == "" || fname == "." || fname == "/" {
			_ = part.Close()
			continue
		}
		if err := validatePoolFilename(fname); err != nil {
			_ = part.Close()
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if strings.HasSuffix(fname, ".dsc") {
			raw, readErr := io.ReadAll(io.LimitReader(part, maxControlBytes+1))
			_ = part.Close()
			if readErr != nil || len(raw) > maxControlBytes {
				http.Error(w, "invalid or oversized .dsc file", http.StatusBadRequest)
				return
			}
			sb, streamErr := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, strings.NewReader(string(raw)), packages.StreamOptions{
				MaxBytes:    maxControlBytes,
				MediaType:   MediaTypeDSC,
				RejectEmpty: true,
				ComputeSHA1: true,
				ComputeMD5:  true,
			})
			if streamErr != nil {
				http.Error(w, "failed to store .dsc: "+streamErr.Error(), http.StatusInternalServerError)
				return
			}
			sp := stagedPart{filename: fname, blob: sb, rawDSC: raw}
			stagedParts[fname] = sp
			cp := sp
			dscPart = &cp
			continue
		}

		sb, streamErr := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, part, packages.StreamOptions{
			MaxBytes:    maxDebBytes,
			MediaType:   MediaTypeSourceFile,
			RejectEmpty: true,
			ComputeSHA1: true,
			ComputeMD5:  true,
		})
		_ = part.Close()
		if streamErr != nil {
			if errors.Is(streamErr, packages.ErrStreamTooLarge) {
				http.Error(w, "source tarball exceeds maximum size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to stream source file: "+streamErr.Error(), http.StatusBadRequest)
			return
		}
		stagedParts[fname] = stagedPart{filename: fname, blob: sb}
	}

	if dscPart == nil {
		http.Error(w, "multipart upload must include a .dsc file", http.StatusBadRequest)
		return
	}

	dsc, err := ParseDSC(dscPart.rawDSC)
	if err != nil {
		http.Error(w, "invalid .dsc file: "+err.Error(), http.StatusBadRequest)
		return
	}

	pkgRepo, err := RepoForPackage(dsc.Source)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, pkgRepo, auth.ActionPush, nil) {
		return
	}

	// Verify all referenced tarballs are present and match exact sizes/checksums.
	type resolvedFile struct {
		sourceRepo string
		file       PackageSourceFile
	}
	var toPromote []resolvedFile
	for _, ref := range dsc.Files {
		sp, ok := stagedParts[ref.Filename]
		if !ok {
			http.Error(w, fmt.Sprintf("missing referenced source file %q in upload", ref.Filename), http.StatusBadRequest)
			return
		}
		if err := verifySourceFileChecksums(ref, sp.blob.Size, sp.blob.SHA256, sp.blob.SHA1, sp.blob.MD5); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		toPromote = append(toPromote, resolvedFile{
			sourceRepo: packages.StagingRepo,
			file: PackageSourceFile{
				Filename: ref.Filename,
				Digest:   sp.blob.Descriptor.Digest,
				Size:     sp.blob.Size,
				SHA256:   sp.blob.SHA256,
				SHA1:     sp.blob.SHA1,
				MD5:      sp.blob.MD5,
			},
		})
	}

	dscFile := PackageSourceFile{
		Filename: dscPart.filename,
		Digest:   dscPart.blob.Descriptor.Digest,
		Size:     dscPart.blob.Size,
		SHA256:   dscPart.blob.SHA256,
		SHA1:     dscPart.blob.SHA1,
		MD5:      dscPart.blob.MD5,
	}

	allFiles := make([]PackageSourceFile, 0, len(toPromote)+1)
	if _, err := h.deps.Registry.MountBlob(r.Context(), packages.StagingRepo, pkgRepo, dscFile.Digest); err != nil {
		http.Error(w, "failed to store .dsc blob", http.StatusInternalServerError)
		return
	}
	allFiles = append(allFiles, dscFile)
	for _, rf := range toPromote {
		if _, err := h.deps.Registry.MountBlob(r.Context(), rf.sourceRepo, pkgRepo, rf.file.Digest); err != nil {
			http.Error(w, "failed to store source file blob", http.StatusInternalServerError)
			return
		}
		allFiles = append(allFiles, rf.file)
	}

	if err := h.publishSourceRelease(r.Context(), dist, comp, pkgRepo, dsc, allFiles, nil); err != nil {
		h.deps.Logger.Error("apt publish source release failed", "source", dsc.Source, "error", err)
		http.Error(w, "failed to publish source package: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"source":    dsc.Source,
		"version":   dsc.Version,
		"dist":      dist,
		"component": comp,
		"files":     len(allFiles),
	})
}

func (h *handler) handleSourcePutUpload(w http.ResponseWriter, r *http.Request, dist, comp, filename string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	distRepo := RepoForDist(dist)
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, distRepo, auth.ActionPush, nil) {
		return
	}

	// Non-.dsc files are staged directly in dists/<dist>/apt so multi-node
	// ordered PUTs (tarballs -> .dsc) work statelessly across SQLite or S3.
	if !strings.HasSuffix(filename, ".dsc") {
		streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, distRepo, r.Body, packages.StreamOptions{
			MaxBytes:    maxDebBytes,
			MediaType:   MediaTypeSourceFile,
			RejectEmpty: true,
			ComputeSHA1: true,
			ComputeMD5:  true,
		})
		if err != nil {
			if errors.Is(err, packages.ErrStreamTooLarge) {
				http.Error(w, "source file exceeds maximum size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to stream source file: "+err.Error(), http.StatusBadRequest)
			return
		}
		stageKey := comp + "/" + filename
		if err := h.updateStagedSources(r.Context(), dist, func(idx *StagedSourcesIndex) {
			if idx.Files == nil {
				idx.Files = make(map[string]StagedSourceFile)
			}
			idx.Files[stageKey] = StagedSourceFile{
				Component:  comp,
				Filename:   filename,
				Digest:     streamed.Descriptor.Digest,
				Size:       streamed.Size,
				SHA256:     streamed.SHA256,
				SHA1:       streamed.SHA1,
				MD5:        streamed.MD5,
				UploadedAt: time.Now().UTC().Format(time.RFC3339),
			}
		}); err != nil {
			http.Error(w, "failed to stage source file: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"staged": filename,
			"size":   streamed.Size,
			"sha256": streamed.SHA256,
		})
		return
	}

	// .dsc upload seals the source release by verifying all referenced tarballs.
	rawDSC, err := io.ReadAll(io.LimitReader(r.Body, maxControlBytes+1))
	if err != nil || len(rawDSC) == 0 || len(rawDSC) > maxControlBytes {
		http.Error(w, "invalid or oversized .dsc file", http.StatusBadRequest)
		return
	}
	dsc, err := ParseDSC(rawDSC)
	if err != nil {
		http.Error(w, "invalid .dsc file: "+err.Error(), http.StatusBadRequest)
		return
	}
	pkgRepo, err := RepoForPackage(dsc.Source)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, pkgRepo, auth.ActionPush, nil) {
		return
	}

	stagedIdx, err := h.loadStagedSources(r.Context(), distRepo)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	pkgIdx, _, _ := h.loadPackageIndex(r.Context(), pkgRepo)

	existingByFile := make(map[string]PackageSourceFile)
	if pkgIdx != nil {
		for _, s := range pkgIdx.Sources {
			for _, f := range s.Files {
				existingByFile[f.Filename] = f
			}
		}
	}

	dscStreamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, pkgRepo, strings.NewReader(string(rawDSC)), packages.StreamOptions{
		MaxBytes:    maxControlBytes,
		MediaType:   MediaTypeDSC,
		RejectEmpty: true,
		ComputeSHA1: true,
		ComputeMD5:  true,
	})
	if err != nil {
		http.Error(w, "failed to store .dsc blob", http.StatusInternalServerError)
		return
	}
	allFiles := []PackageSourceFile{{
		Filename: filename,
		Digest:   dscStreamed.Descriptor.Digest,
		Size:     dscStreamed.Size,
		SHA256:   dscStreamed.SHA256,
		SHA1:     dscStreamed.SHA1,
		MD5:      dscStreamed.MD5,
	}}
	var consumedStageKeys []string

	for _, ref := range dsc.Files {
		stageKey := comp + "/" + ref.Filename
		if stagedIdx != nil {
			if stFile, ok := stagedIdx.Files[stageKey]; ok {
				if err := verifySourceFileChecksums(ref, stFile.Size, stFile.SHA256, stFile.SHA1, stFile.MD5); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if _, err := h.deps.Registry.MountBlob(r.Context(), distRepo, pkgRepo, stFile.Digest); err != nil {
					http.Error(w, "failed to promote staged source file", http.StatusInternalServerError)
					return
				}
				allFiles = append(allFiles, PackageSourceFile{
					Filename: ref.Filename,
					Digest:   stFile.Digest,
					Size:     stFile.Size,
					SHA256:   stFile.SHA256,
					SHA1:     stFile.SHA1,
					MD5:      stFile.MD5,
				})
				consumedStageKeys = append(consumedStageKeys, stageKey)
				continue
			}
		}
		// Allow reusing an already-published .orig.tar.* for a new Debian revision.
		if prev, ok := existingByFile[ref.Filename]; ok {
			if err := verifySourceFileChecksums(ref, prev.Size, prev.SHA256, prev.SHA1, prev.MD5); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			allFiles = append(allFiles, prev)
			continue
		}
		http.Error(w, fmt.Sprintf("referenced source file %q has not been uploaded yet", ref.Filename), http.StatusBadRequest)
		return
	}

	if err := h.publishSourceRelease(r.Context(), dist, comp, pkgRepo, dsc, allFiles, consumedStageKeys); err != nil {
		h.deps.Logger.Error("apt publish source release failed", "source", dsc.Source, "error", err)
		http.Error(w, "failed to publish source package: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"source":    dsc.Source,
		"version":   dsc.Version,
		"dist":      dist,
		"component": comp,
		"files":     len(allFiles),
	})
}

func verifySourceFileChecksums(ref DSCFileRef, size int64, sha256Hex, sha1Hex, md5Hex string) error {
	if size != ref.Size {
		return fmt.Errorf("source file %q size mismatch: got %d, want %d", ref.Filename, size, ref.Size)
	}
	if ref.SHA256 != "" && ref.SHA256 != sha256Hex {
		return fmt.Errorf("source file %q sha256 mismatch: got %s, want %s", ref.Filename, sha256Hex, ref.SHA256)
	}
	if ref.SHA1 != "" && ref.SHA1 != sha1Hex {
		return fmt.Errorf("source file %q sha1 mismatch: got %s, want %s", ref.Filename, sha1Hex, ref.SHA1)
	}
	if ref.MD5 != "" && ref.MD5 != md5Hex {
		return fmt.Errorf("source file %q md5 mismatch: got %s, want %s", ref.Filename, md5Hex, ref.MD5)
	}
	return nil
}

func (h *handler) publishSourceRelease(
	ctx context.Context,
	dist, comp, pkgRepo string,
	dsc *DSCControl,
	allFiles []PackageSourceFile,
	consumedStageKeys []string,
) error {
	metaBytes, err := json.Marshal(dsc)
	if err != nil {
		return err
	}
	cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, pkgRepo, MediaTypePackageMeta, metaBytes)
	if err != nil {
		return err
	}
	layers := make([]oci.Descriptor, 0, len(allFiles))
	for i, f := range allFiles {
		mt := MediaTypeSourceFile
		if i == 0 || strings.HasSuffix(f.Filename, ".dsc") {
			mt = MediaTypeDSC
		}
		layers = append(layers, oci.Descriptor{
			MediaType: mt,
			Digest:    f.Digest,
			Size:      f.Size,
			Annotations: map[string]string{
				"org.opencontainers.image.title": f.Filename,
			},
		})
	}
	tag := EncodeAPTTag(dsc.Version + "-source")
	if _, err := packages.PushImageManifest(ctx, h.deps.Registry, pkgRepo, tag, ArtifactType, &cfgDesc, layers, map[string]string{
		"org.opencontainers.image.title":   dsc.Source,
		"org.opencontainers.image.version": dsc.Version,
		AnnotationPackage:                  dsc.Source,
		AnnotationVersion:                  dsc.Version,
		AnnotationArch:                     "source",
		AnnotationDist:                     dist,
		AnnotationComponent:                comp,
	}, ""); err != nil {
		return err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err := h.updatePackageIndex(ctx, pkgRepo, dsc.Source, func(idx *PackageIndex) error {
		idx.Name = dsc.Source
		if idx.Latest == "" || packages.CompareVersions(dsc.Version, idx.Latest) > 0 {
			idx.Latest = dsc.Version
		}
		entry := PackageSourceEntry{
			Dist:       dist,
			Component:  comp,
			Source:     dsc.Source,
			Version:    dsc.Version,
			Binary:     dsc.Binary,
			Maintainer: dsc.Maintainer,
			DSCFile:    allFiles[0].Filename,
			Files:      allFiles,
			UploadedAt: nowStr,
		}
		replaced := false
		for i, existing := range idx.Sources {
			if existing.Dist == dist && existing.Component == comp && existing.Version == dsc.Version {
				idx.Sources[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Sources = append(idx.Sources, entry)
		}
		return nil
	}); err != nil {
		return err
	}

	dir := fmt.Sprintf("pool/%s/%s/%s", comp, poolPrefix(dsc.Source), dsc.Source)
	entry := DistSourceEntry{
		Component: comp,
		Source:    dsc.Source,
		Version:   dsc.Version,
		Directory: dir,
		Files:     allFiles,
		Fields:    dsc.Fields,
	}
	return h.upsertDistSource(ctx, dist, comp, entry, consumedStageKeys)
}

func (h *handler) handleSourceDelete(w http.ResponseWriter, r *http.Request, dist, comp, sourceName, version string) {
	if validateDistOrComponent(dist) != nil || validateDistOrComponent(comp) != nil {
		http.Error(w, "invalid dist or component", http.StatusBadRequest)
		return
	}
	pkgRepo, err := RepoForPackage(sourceName)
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
	err = h.deleteDistSource(r.Context(), dist, comp, sourceName, version, errNotFound)
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "failed to update dist index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	stillReferenced := false
	if err := h.updatePackageIndex(r.Context(), pkgRepo, sourceName, func(idx *PackageIndex) error {
		next := make([]PackageSourceEntry, 0, len(idx.Sources))
		stillReferenced = false
		for _, s := range idx.Sources {
			if s.Dist == dist && s.Component == comp && s.Version == version {
				continue
			}
			if s.Version == version {
				stillReferenced = true
			}
			next = append(next, s)
		}
		idx.Sources = next
		return nil
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "apt: update package index on source delete", "repo", pkgRepo, "error", err)
		http.Error(w, "failed to update package index: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !stillReferenced {
		tag := EncodeAPTTag(version + "-source")
		if err := h.deps.Registry.DeleteTag(r.Context(), pkgRepo, tag); err != nil && !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.WarnContext(r.Context(), "apt: delete orphaned source version tag", "repo", pkgRepo, "tag", tag, "error", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
