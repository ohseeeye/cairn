package nuget

import (
	"archive/zip"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func (h *handler) handlePush(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxNupkgBytes+4096)

	pkgReader, cleanupPart, err := openPushedNupkgReader(r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "package exceeds maximum size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer cleanupPart()

	// Stream the .nupkg directly into the OCI blob store's staging repo,
	// inspect .nuspec via GetBlobRange, authorize, then zero-copy MountBlob.
	staged, err := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, pkgReader, packages.StreamOptions{
		MaxBytes:      maxNupkgBytes,
		MediaType:     MediaTypeNupkg,
		RejectEmpty:   true,
		ComputeSHA512: true,
	})
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxErr), errors.Is(err, packages.ErrStreamTooLarge):
			http.Error(w, "package exceeds maximum size", http.StatusRequestEntityTooLarge)
		case errors.Is(err, packages.ErrStreamEmpty):
			http.Error(w, "empty package payload", http.StatusBadRequest)
		default:
			http.Error(w, "failed to read package payload", http.StatusBadRequest)
		}
		return
	}
	defer packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)

	ra := packages.NewBlobReaderAt(r.Context(), h.deps.Registry, packages.StagingRepo, staged.Descriptor.Digest, staged.Size)
	nuspecBytes, meta, err := extractNuspecFromReaderAt(ra, staged.Size)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	lowerID, repo, err := RepoForPackage(meta.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, nil) {
		return
	}
	version := strings.TrimSpace(meta.Version)
	if version == "" || strings.HasPrefix(version, "_") || strings.ContainsAny(version, "/\\ \t\r\n") {
		http.Error(w, fmt.Sprintf("invalid package version %q", version), http.StatusBadRequest)
		return
	}
	lowerVer := strings.ToLower(version)
	tag := packages.EncodeTag(lowerVer)
	if !ociref.IsValidTag(tag) {
		http.Error(w, fmt.Sprintf("invalid package version %q", version), http.StatusBadRequest)
		return
	}

	// Fast-path duplicate check before promoting blobs.
	if existing, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load index before push", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	} else if existing != nil {
		for _, v := range existing.Versions {
			if v.LowerVersion == lowerVer {
				http.Error(w, fmt.Sprintf("package %s %s already exists", meta.ID, version), http.StatusConflict)
				return
			}
		}
	}

	sha512B64 := base64.StdEncoding.EncodeToString(staged.SHA512)
	sha256Hex := staged.SHA256

	nupkgDesc, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor, repo, MediaTypeNupkg)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: promote nupkg blob", "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	nupkgDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": fmt.Sprintf("%s.%s.nupkg", lowerID, lowerVer),
		AnnotationID:                     meta.ID,
		AnnotationVersion:                version,
		AnnotationSHA512:                 sha512B64,
	}

	nuspecDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeNuspec, nuspecBytes)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: push nuspec blob", "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	nuspecDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": lowerID + ".nuspec",
	}

	now := time.Now().UTC().Truncate(time.Second)
	sv := storedVersion{
		ID:                       meta.ID,
		Version:                  version,
		LowerVersion:             lowerVer,
		Authors:                  strings.TrimSpace(meta.Authors),
		Description:              strings.TrimSpace(meta.Description),
		Summary:                  strings.TrimSpace(meta.Summary),
		ProjectURL:               strings.TrimSpace(meta.ProjectURL),
		LicenseURL:               strings.TrimSpace(meta.LicenseURL),
		LicenseExpression:        strings.TrimSpace(meta.License),
		IconURL:                  strings.TrimSpace(meta.IconURL),
		Tags:                     splitTags(meta.Tags),
		RequireLicenseAcceptance: meta.RequireLicenseAcceptance,
		DependencyGroups:         convertDepGroups(meta.Dependencies),
		Listed:                   true,
		Published:                now.Format(time.RFC3339),
		NupkgDigest:              nupkgDesc.Digest,
		NupkgSize:                nupkgDesc.Size,
		NuspecDigest:             nuspecDesc.Digest,
		NuspecSize:               nuspecDesc.Size,
		SHA512:                   sha512B64,
		SHA256:                   sha256Hex,
	}

	cfgBytes, err := json.Marshal(sv)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeMeta, cfgBytes)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: push metadata config", "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	ann := map[string]string{
		"org.opencontainers.image.title":   meta.ID,
		"org.opencontainers.image.version": version,
		"org.opencontainers.image.created": now.Format(time.RFC3339),
		AnnotationID:                       meta.ID,
		AnnotationVersion:                  version,
		AnnotationSHA512:                   sha512B64,
	}
	if sv.Description != "" {
		ann["org.opencontainers.image.description"] = sv.Description
	}

	if _, err := packages.PushImageManifest(r.Context(), h.deps.Registry, repo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{nupkgDesc, nuspecDesc}, ann, ""); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: push version manifest", "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	err = h.updateIndex(r.Context(), repo, meta.ID, lowerID, func(idx *packageIndex) error {
		for _, v := range idx.Versions {
			if v.LowerVersion == lowerVer {
				return errVersionExists
			}
		}
		idx.ID = meta.ID
		idx.LowerID = lowerID
		if sv.Description != "" {
			idx.Description = sv.Description
		}
		idx.Versions = append(idx.Versions, sv)
		recomputeNuGetLatest(idx)
		return nil
	})
	if err != nil {
		if errors.Is(err, errVersionExists) {
			http.Error(w, fmt.Sprintf("package %s %s already exists", meta.ID, version), http.StatusConflict)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "nuget: update _index", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
}

func openPushedNupkgReader(r *http.Request) (io.Reader, func(), error) {
	ct := r.Header.Get("Content-Type")
	if ct != "" {
		mediaType, params, err := mime.ParseMediaType(ct)
		if err == nil && strings.HasPrefix(mediaType, "multipart/") {
			boundary := params["boundary"]
			if boundary == "" {
				return nil, nil, errors.New("missing multipart boundary")
			}
			mr := multipart.NewReader(r.Body, boundary)
			for {
				part, err := mr.NextPart()
				if errors.Is(err, io.EOF) {
					return nil, nil, errors.New("multipart upload contains no package part")
				}
				if err != nil {
					return nil, nil, fmt.Errorf("read multipart upload: %w", err)
				}
				if part.FormName() == "package" || part.FileName() != "" {
					return part, func() { _ = part.Close() }, nil
				}
				_ = part.Close()
			}
		}
	}
	return r.Body, func() {}, nil
}

func extractNuspecFromReaderAt(ra io.ReaderAt, size int64) ([]byte, nuspecMetadata, error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, nuspecMetadata{}, fmt.Errorf("invalid nupkg zip archive: %w", err)
	}
	for _, f := range zr.File {
		if strings.Contains(f.Name, "/") || !strings.HasSuffix(strings.ToLower(f.Name), ".nuspec") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nuspecMetadata{}, fmt.Errorf("open nuspec: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(rc, maxNuspecBytes+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, nuspecMetadata{}, fmt.Errorf("read nuspec: %w", readErr)
		}
		if int64(len(raw)) > maxNuspecBytes {
			return nil, nuspecMetadata{}, errors.New("nuspec exceeds maximum size")
		}
		var doc nuspecDoc
		if err := xml.Unmarshal(raw, &doc); err != nil {
			return nil, nuspecMetadata{}, fmt.Errorf("invalid nuspec XML: %w", err)
		}
		doc.Metadata.ID = strings.TrimSpace(doc.Metadata.ID)
		doc.Metadata.Version = strings.TrimSpace(doc.Metadata.Version)
		if doc.Metadata.ID == "" || doc.Metadata.Version == "" {
			return nil, nuspecMetadata{}, errors.New("nuspec missing required id or version")
		}
		return raw, doc.Metadata, nil
	}
	return nil, nuspecMetadata{}, errors.New("nupkg archive does not contain a root .nuspec file")
}

func splitTags(raw string) []string {
	fields := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	if len(fields) == 0 {
		return nil
	}
	return fields
}

func convertDepGroups(h *nuspecDepsHolder) []storedDepGroup {
	if h == nil {
		return nil
	}
	var groups []storedDepGroup
	if len(h.Dependencies) > 0 {
		g := storedDepGroup{}
		for _, d := range h.Dependencies {
			if d.ID != "" {
				g.Dependencies = append(g.Dependencies, storedDep{ID: d.ID, Range: d.Version})
			}
		}
		if len(g.Dependencies) > 0 {
			groups = append(groups, g)
		}
	}
	for _, ng := range h.Groups {
		g := storedDepGroup{TargetFramework: ng.TargetFramework}
		for _, d := range ng.Dependencies {
			if d.ID != "" {
				g.Dependencies = append(g.Dependencies, storedDep{ID: d.ID, Range: d.Version})
			}
		}
		groups = append(groups, g)
	}
	return groups
}

func (h *handler) handleUnlist(w http.ResponseWriter, r *http.Request, id, version string) {
	lowerID, repo, err := RepoForPackage(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
		return
	}
	lowerVer := strings.ToLower(version)
	err = h.updateIndex(r.Context(), repo, id, lowerID, func(idx *packageIndex) error {
		for i := range idx.Versions {
			if idx.Versions[i].LowerVersion == lowerVer {
				idx.Versions[i].Listed = false
				recomputeNuGetLatest(idx)
				return nil
			}
		}
		return errVersionNotFound
	})
	if err != nil {
		if errors.Is(err, errVersionNotFound) {
			http.NotFound(w, r)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "nuget: unlist version", "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
