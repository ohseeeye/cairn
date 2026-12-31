package pypi

import (
	"context"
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
)

func (h *handler) handleUpload(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+4<<20)

	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" {
		http.Error(w, "invalid multipart upload", http.StatusBadRequest)
		return
	}

	mr := multipart.NewReader(r.Body, params["boundary"])
	fields := make(map[string]string)

	var (
		hasContent  bool
		filename    string
		directRepo  string
		staged      bool
		streamed    packages.StreamedBlob
		contentType string
	)
	defer func() {
		if staged && streamed.Descriptor.Digest != "" {
			packages.CleanupStagedBlob(r.Context(), h.deps.Registry, streamed.Descriptor.Digest)
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "upload exceeds maximum size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid multipart upload", http.StatusBadRequest)
			return
		}

		name := part.FormName()
		if name == "content" {
			if hasContent {
				_ = part.Close()
				http.Error(w, "multiple content parts are not supported", http.StatusBadRequest)
				return
			}
			hasContent = true
			filename = strings.TrimSpace(part.FileName())
			if !isValidFilename(filename) {
				_ = part.Close()
				http.Error(w, fmt.Sprintf("invalid distribution filename %q", filename), http.StatusBadRequest)
				return
			}
			contentType = mediaTypeForFilename(filename)

			// Stream directly into the final repository when name+version arrived
			// first (the standard twine/uv field ordering); otherwise stage into
			// StagingRepo and zero-copy promote via MountBlob once fields finish.
			targetRepo := packages.StagingRepo
			if rawName := strings.TrimSpace(fields["name"]); rawName != "" {
				if _, repo, repoErr := RepoForProject(rawName); repoErr == nil {
					if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, nil) {
						_ = part.Close()
						return
					}
					if existing, _, idxErr := h.loadIndex(r.Context(), h.deps.Registry, repo); idxErr != nil {
						_ = part.Close()
						h.deps.Logger.ErrorContext(r.Context(), "pypi: load index before upload", "repo", repo, "error", idxErr)
						http.Error(w, "internal server error", http.StatusInternalServerError)
						return
					} else if existing != nil && indexHasFilename(existing, filename) {
						_ = part.Close()
						http.Error(w, "File already exists", http.StatusConflict)
						return
					}
					targetRepo = repo
					directRepo = repo
				}
			}
			if targetRepo == packages.StagingRepo {
				staged = true
			}

			streamed, err = packages.StreamBlob(r.Context(), h.deps.Registry, targetRepo, part, packages.StreamOptions{
				MaxBytes:       maxFileBytes,
				MediaType:      contentType,
				RejectEmpty:    true,
				ComputeMD5:     true,
				ExpectedSHA256: fields["sha256_digest"],
				ExpectedMD5:    fields["md5_digest"],
			})
			_ = part.Close()
			if err != nil {
				var maxErr *http.MaxBytesError
				switch {
				case errors.As(err, &maxErr), errors.Is(err, packages.ErrStreamTooLarge):
					http.Error(w, "uploaded file exceeds maximum size", http.StatusRequestEntityTooLarge)
				case errors.Is(err, packages.ErrStreamEmpty):
					http.Error(w, "uploaded file must not be empty", http.StatusBadRequest)
				case errors.Is(err, packages.ErrDigestMismatch):
					http.Error(w, err.Error(), http.StatusBadRequest)
				default:
					h.deps.Logger.ErrorContext(r.Context(), "pypi: stream distribution blob", "repo", targetRepo, "file", filename, "error", err)
					http.Error(w, "internal server error", http.StatusInternalServerError)
				}
				return
			}
			continue
		}

		// Regular form field.
		limit := int64(64 << 10)
		if name == "description" {
			limit = 4 << 20
		}
		val, readErr := io.ReadAll(io.LimitReader(part, limit+1))
		_ = part.Close()
		if readErr != nil {
			http.Error(w, "invalid multipart upload", http.StatusBadRequest)
			return
		}
		if int64(len(val)) <= limit {
			fields[name] = string(val)
		}
	}

	if action := strings.TrimSpace(fields[":action"]); action != "" && action != "file_upload" {
		http.Error(w, fmt.Sprintf("unsupported :action %q", action), http.StatusBadRequest)
		return
	}
	if !hasContent {
		http.Error(w, "missing content file part", http.StatusBadRequest)
		return
	}

	rawName := strings.TrimSpace(fields["name"])
	version := strings.TrimSpace(fields["version"])
	if rawName == "" || version == "" {
		http.Error(w, "missing required name or version field", http.StatusBadRequest)
		return
	}
	norm, repo, err := RepoForProject(rawName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if directRepo != repo {
		if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, nil) {
			return
		}
	}
	if strings.HasPrefix(version, "_") || strings.ContainsAny(version, "/\\ \t\r\n") {
		http.Error(w, fmt.Sprintf("invalid version %q", version), http.StatusBadRequest)
		return
	}
	tag := packages.EncodeCacheTag("v", version)

	// Verify digest fields in case they appeared after the content part.
	if wantSHA := strings.ToLower(strings.TrimSpace(fields["sha256_digest"])); wantSHA != "" && wantSHA != streamed.SHA256 {
		if directRepo != "" {
			_ = h.deps.Registry.DeleteBlob(context.WithoutCancel(r.Context()), directRepo, streamed.Descriptor.Digest)
		}
		http.Error(w, "sha256_digest mismatch", http.StatusBadRequest)
		return
	}
	if wantMD5 := strings.ToLower(strings.TrimSpace(fields["md5_digest"])); wantMD5 != "" && wantMD5 != streamed.MD5 {
		if directRepo != "" {
			_ = h.deps.Registry.DeleteBlob(context.WithoutCancel(r.Context()), directRepo, streamed.Descriptor.Digest)
		}
		http.Error(w, "md5_digest mismatch", http.StatusBadRequest)
		return
	}

	blobDesc := streamed.Descriptor
	if staged {
		if existing, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo); err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "pypi: load index before promote", "repo", repo, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		} else if existing != nil && indexHasFilename(existing, filename) {
			http.Error(w, "File already exists", http.StatusConflict)
			return
		}
		blobDesc, err = packages.PromoteStagedBlob(r.Context(), h.deps.Registry, streamed.Descriptor, repo, contentType)
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "pypi: promote staged blob", "repo", repo, "file", filename, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	fileType := strings.TrimSpace(fields["filetype"])
	if fileType == "" {
		fileType = defaultFileTypeForFilename(filename)
	}
	pyVersion := strings.TrimSpace(fields["pyversion"])
	requiresPython := strings.TrimSpace(fields["requires_python"])
	now := time.Now().UTC().Truncate(time.Second)

	entry := indexedFile{
		Filename:       filename,
		Version:        version,
		MediaType:      contentType,
		Digest:         blobDesc.Digest,
		Size:           blobDesc.Size,
		SHA256:         streamed.SHA256,
		MD5:            streamed.MD5,
		FileType:       fileType,
		PyVersion:      pyVersion,
		RequiresPython: requiresPython,
		UploadTime:     now.Format(time.RFC3339),
	}

	uploadMeta := releaseConfig{
		Name:                   rawName,
		Normalized:             norm,
		Version:                version,
		MetadataVersion:        strings.TrimSpace(fields["metadata_version"]),
		Summary:                strings.TrimSpace(fields["summary"]),
		Description:            fields["description"],
		DescriptionContentType: strings.TrimSpace(fields["description_content_type"]),
		Author:                 strings.TrimSpace(fields["author"]),
		License:                strings.TrimSpace(fields["license"]),
		HomePage:               strings.TrimSpace(fields["home_page"]),
		RequiresPython:         requiresPython,
	}

	if err := h.updateReleaseManifest(r.Context(), repo, tag, uploadMeta, entry, now); err != nil {
		if errors.Is(err, errFileExists) {
			http.Error(w, "File already exists", http.StatusConflict)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "pypi: update release manifest", "repo", repo, "version", version, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	err = h.updateIndex(r.Context(), repo, rawName, norm, func(idx *projectIndex) error {
		if indexHasFilename(idx, filename) {
			return errFileExists
		}
		if rawName != "" {
			idx.Name = rawName
		}
		if uploadMeta.Summary != "" {
			idx.Summary = uploadMeta.Summary
		}
		idx.LatestVersion = version
		idx.Files = append(idx.Files, entry)
		return nil
	})
	if err != nil {
		if errors.Is(err, errFileExists) {
			http.Error(w, "File already exists", http.StatusConflict)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "pypi: update _index", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func indexHasFilename(idx *projectIndex, filename string) bool {
	for _, f := range idx.Files {
		if f.Filename == filename {
			return true
		}
	}
	return false
}

func fileLayerDescriptor(f indexedFile) oci.Descriptor {
	ann := map[string]string{
		"org.opencontainers.image.title": f.Filename,
		AnnotationFilename:               f.Filename,
		AnnotationSHA256:                 f.SHA256,
	}
	if f.FileType != "" {
		ann[AnnotationFileType] = f.FileType
	}
	if f.PyVersion != "" {
		ann[AnnotationPyVersion] = f.PyVersion
	}
	if f.RequiresPython != "" {
		ann[AnnotationRequiresPython] = f.RequiresPython
	}
	return oci.Descriptor{
		MediaType:   f.MediaType,
		Digest:      f.Digest,
		Size:        f.Size,
		Annotations: ann,
	}
}

func (h *handler) updateReleaseManifest(ctx context.Context, repo, tag string, meta releaseConfig, entry indexedFile, now time.Time) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[releaseConfig]{
		Tag:             tag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeRelease,
		MaxRetries:      maxCASRetries,
		Init:            func() *releaseConfig { c := meta; return &c },
		Layers: func(rel *releaseConfig) []oci.Descriptor {
			layers := make([]oci.Descriptor, 0, len(rel.Files))
			for _, f := range rel.Files {
				layers = append(layers, fileLayerDescriptor(f))
			}
			return layers
		},
		Annotate: func(rel *releaseConfig) map[string]string {
			ann := map[string]string{
				"org.opencontainers.image.title":   rel.Name,
				"org.opencontainers.image.version": rel.Version,
				"org.opencontainers.image.created": now.Format(time.RFC3339),
				AnnotationProject:                  rel.Normalized,
				AnnotationVersion:                  rel.Version,
			}
			if rel.Summary != "" {
				ann["org.opencontainers.image.description"] = rel.Summary
			}
			if rel.RequiresPython != "" {
				ann[AnnotationRequiresPython] = rel.RequiresPython
			}
			return ann
		},
	}, func(rel *releaseConfig) error {
		if len(rel.Files) > 0 {
			for _, f := range rel.Files {
				if f.Filename == entry.Filename {
					return errFileExists
				}
			}
			if meta.MetadataVersion != "" {
				rel.MetadataVersion = meta.MetadataVersion
			}
			if meta.Summary != "" {
				rel.Summary = meta.Summary
			}
			if meta.Description != "" {
				rel.Description = meta.Description
			}
			if meta.DescriptionContentType != "" {
				rel.DescriptionContentType = meta.DescriptionContentType
			}
			if meta.Author != "" {
				rel.Author = meta.Author
			}
			if meta.License != "" {
				rel.License = meta.License
			}
			if meta.HomePage != "" {
				rel.HomePage = meta.HomePage
			}
			if meta.RequiresPython != "" && rel.RequiresPython == "" {
				rel.RequiresPython = meta.RequiresPython
			}
		}
		rel.Files = append(rel.Files, entry)
		return nil
	})
}
