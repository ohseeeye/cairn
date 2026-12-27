// Package pypi implements a composable PyPI registry (hosted + pull-through
// cache) backed by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/pypi:
//   - POST   /pkg/pypi/                           legacy multipart upload (twine / uv publish)
//   - POST   /pkg/pypi/legacy/                    legacy multipart upload alias
//   - GET    /pkg/pypi/simple/                    root PEP 503/691 project index
//   - GET    /pkg/pypi/simple/<project>/          project PEP 503/691 file index
//   - GET    /pkg/pypi/packages/<project>/<file>  wheel / sdist download
package pypi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/pypi) and OCI repository suffix (<project>/pypi).
	ModuleName = "pypi"

	// ArtifactType identifies PyPI package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.pypi.v1"

	// MediaTypeIndex is the config media type for the per-project _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.pypi.index.v1+json"
	// MediaTypeRelease is the config media type for a single version's metadata.
	MediaTypeRelease = "application/vnd.ohseeeye.pypi.release.v1+json"
	// MediaTypeWheel is the layer media type for a Python wheel (.whl).
	MediaTypeWheel = "application/vnd.ohseeeye.pypi.wheel.v1"
	// MediaTypeSDist is the layer media type for a source distribution (.tar.gz, .zip, etc.).
	MediaTypeSDist = "application/vnd.ohseeeye.pypi.sdist.v1"

	// AnnotationProject stores the PEP 503 normalized project name.
	AnnotationProject = "org.ohseeeye.pypi.project"
	// AnnotationVersion stores the release version string.
	AnnotationVersion = "org.ohseeeye.pypi.version"
	// AnnotationFilename stores the distribution filename.
	AnnotationFilename = "org.ohseeeye.pypi.filename"
	// AnnotationFileType stores the PyPI filetype (for example bdist_wheel or sdist).
	AnnotationFileType = "org.ohseeeye.pypi.filetype"
	// AnnotationPyVersion stores the Python version tag (for example py3, cp312, source).
	AnnotationPyVersion = "org.ohseeeye.pypi.pyversion"
	// AnnotationRequiresPython stores the Requires-Python version specifier.
	AnnotationRequiresPython = "org.ohseeeye.pypi.requires-python"
	// AnnotationSHA256 stores the hex-encoded SHA-256 digest of a distribution file.
	AnnotationSHA256 = "org.ohseeeye.pypi.sha256"

	simpleJSONMediaType = "application/vnd.pypi.simple.v1+json"
	simpleHTMLMediaType = "application/vnd.pypi.simple.v1+html"
	simpleAPIVersion    = "1.1"

	indexTag       = "_index"
	maxUploadBytes = 256 << 20 // 256 MiB
	maxFileBytes   = 256 << 20 // 256 MiB
	maxIndexBytes  = 32 << 20  // 32 MiB
	maxCASRetries  = 8
)

var (
	validProjectNameRe = regexp.MustCompile(`^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$`)
	normalizeRunRe     = regexp.MustCompile(`[-_.]+`)
	errFileExists      = errors.New("file already exists")
)

// Options configures the PyPI registry package.
type Options struct {
	// Upstreams lists ordered read-through pull-through cache upstreams.
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for PyPI packages.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only PyPI registry package.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a PyPI registry package with optional pull-through
// cache upstreams.
func NewWithOptions(opts *Options) *Module {
	m := &Module{}
	if opts != nil && len(opts.Upstreams) > 0 {
		m.upstreams = append([]*packages.Upstream(nil), opts.Upstreams...)
	}
	return m
}

func (*Module) Name() string         { return ModuleName }
func (*Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:      deps,
		upstreams: m.upstreams,
		fileRefs:  make(map[string]upstreamFileRef),
	}
}

// NormalizeName validates a PEP 508 project name and returns its PEP 503
// normalized form (lowercase with runs of [-_.] collapsed to '-').
func NormalizeName(name string) (string, error) {
	if !validProjectNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid PyPI project name %q", name)
	}
	return strings.ToLower(normalizeRunRe.ReplaceAllString(name, "-")), nil
}

// RepoForProject maps a PyPI project name to its OCI repository name using the
// "/pypi" suffix (for example "My_Cool.Pkg" -> "my-cool-pkg/pypi").
func RepoForProject(name string) (string, string, error) {
	norm, err := NormalizeName(name)
	if err != nil {
		return "", "", err
	}
	repo := norm + "/" + ModuleName
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return "", "", fmt.Errorf("PyPI project %q cannot map to a valid OCI repository", name)
	}
	return norm, repo, nil
}

// ProjectFromRepo reverses [RepoForProject].
func ProjectFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" || strings.Contains(base, "/") {
		return "", false
	}
	if _, err := NormalizeName(base); err != nil {
		return "", false
	}
	return base, true
}

func isValidFilename(filename string) bool {
	if filename == "" || len(filename) > 255 ||
		strings.Contains(filename, "/") ||
		strings.Contains(filename, "\\") ||
		strings.Contains(filename, "..") ||
		strings.ContainsAny(filename, " \t\r\n\x00") {
		return false
	}
	lower := strings.ToLower(filename)
	for _, suffix := range []string{".whl", ".tar.gz", ".zip", ".tgz", ".tar.bz2", ".egg"} {
		if strings.HasSuffix(lower, suffix) && len(lower) > len(suffix) {
			return true
		}
	}
	return false
}

func mediaTypeForFilename(filename string) string {
	if strings.HasSuffix(strings.ToLower(filename), ".whl") {
		return MediaTypeWheel
	}
	return MediaTypeSDist
}

func defaultFileTypeForFilename(filename string) string {
	if strings.HasSuffix(strings.ToLower(filename), ".whl") {
		return "bdist_wheel"
	}
	return "sdist"
}

type projectIndex struct {
	Name          string        `json:"name"`
	Normalized    string        `json:"normalized"`
	Summary       string        `json:"summary,omitempty"`
	LatestVersion string        `json:"latest_version,omitempty"`
	Files         []indexedFile `json:"files"`
}

type indexedFile struct {
	Filename       string     `json:"filename"`
	Version        string     `json:"version"`
	MediaType      string     `json:"media_type"`
	Digest         oci.Digest `json:"digest"`
	Size           int64      `json:"size"`
	SHA256         string     `json:"sha256"`
	MD5            string     `json:"md5,omitempty"`
	FileType       string     `json:"filetype,omitempty"`
	PyVersion      string     `json:"pyversion,omitempty"`
	RequiresPython string     `json:"requires_python,omitempty"`
	UploadTime     string     `json:"upload_time,omitempty"`
	Yanked         bool       `json:"yanked,omitempty"`
	YankedReason   string     `json:"yanked_reason,omitempty"`
}

type releaseConfig struct {
	Name                   string        `json:"name"`
	Normalized             string        `json:"normalized"`
	Version                string        `json:"version"`
	MetadataVersion        string        `json:"metadata_version,omitempty"`
	Summary                string        `json:"summary,omitempty"`
	Description            string        `json:"description,omitempty"`
	DescriptionContentType string        `json:"description_content_type,omitempty"`
	Author                 string        `json:"author,omitempty"`
	License                string        `json:"license,omitempty"`
	HomePage               string        `json:"home_page,omitempty"`
	RequiresPython         string        `json:"requires_python,omitempty"`
	Files                  []indexedFile `json:"files"`
}

type simpleProject struct {
	Name  string       `json:"name"`
	Files []simpleFile `json:"files"`
}

type simpleFile struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython string            `json:"requires-python,omitempty"`
	Size           int64             `json:"size,omitempty"`
	UploadTime     string            `json:"upload-time,omitempty"`
	Yanked         any               `json:"yanked,omitempty"` // bool or string per PEP 691
}

type upstreamFileRef struct {
	URL    string
	SHA256 string
}

type handler struct {
	deps       packages.Deps
	upstreams  []*packages.Upstream
	indexCache packages.TTLCache[string, *simpleProject]
	fillFlight packages.Singleflight[string, struct{}]
	fileMu     sync.RWMutex
	fileRefs   map[string]upstreamFileRef // upstreamName+"\x00"+norm+"\x00"+filename -> upstream ref
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	rel, ok := strings.CutPrefix(rawPath, h.deps.MountPrefix)
	if !ok {
		http.NotFound(w, r)
		return
	}

	// Upload endpoints: POST /pkg/pypi, POST /pkg/pypi/, POST /pkg/pypi/legacy, POST /pkg/pypi/legacy/
	trimmed := strings.Trim(rel, "/")
	if trimmed == "" || trimmed == "legacy" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleUpload(w, r)
		return
	}

	// Simple API: /pkg/pypi/simple[/<project>[/]]
	if trimmed == "simple" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasSuffix(rawPath, "/") {
			http.Redirect(w, r, h.deps.MountPrefix+"/simple/", http.StatusMovedPermanently)
			return
		}
		h.handleSimpleRoot(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(rel, "/simple/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		hasSlash := strings.HasSuffix(rest, "/")
		projRaw := strings.TrimSuffix(rest, "/")
		if projRaw == "" || strings.Contains(projRaw, "/") {
			http.NotFound(w, r)
			return
		}
		projName, err := url.PathUnescape(projRaw)
		if err != nil {
			http.Error(w, "invalid project path escape", http.StatusBadRequest)
			return
		}
		norm, err := NormalizeName(projName)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !hasSlash || projName != norm {
			http.Redirect(w, r, h.deps.MountPrefix+"/simple/"+norm+"/", http.StatusMovedPermanently)
			return
		}
		h.handleSimpleProject(w, r, norm)
		return
	}

	// Package file downloads: GET/HEAD /pkg/pypi/packages/<project>/<filename>
	if rest, ok := strings.CutPrefix(rel, "/packages/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		projRaw, fileRaw, ok := strings.Cut(rest, "/")
		if !ok || projRaw == "" || fileRaw == "" || strings.Contains(fileRaw, "/") {
			http.NotFound(w, r)
			return
		}
		projName, err := url.PathUnescape(projRaw)
		if err != nil {
			http.Error(w, "invalid project path escape", http.StatusBadRequest)
			return
		}
		filename, err := url.PathUnescape(fileRaw)
		if err != nil || !isValidFilename(filename) {
			http.Error(w, "invalid distribution filename", http.StatusBadRequest)
			return
		}
		h.handleDownload(w, r, projName, filename)
		return
	}

	http.NotFound(w, r)
}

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
	tag := packages.EncodeTag(version)
	if !ociref.IsValidTag(tag) {
		http.Error(w, fmt.Sprintf("invalid version %q", version), http.StatusBadRequest)
		return
	}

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

func (h *handler) loadRelease(ctx context.Context, reg oci.Registry, repo, tag string) (*releaseConfig, oci.Digest, error) {
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	manifestDigest := mr.Descriptor().Digest
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Config == nil {
		return nil, "", fmt.Errorf("corrupt pypi release manifest")
	}
	br, err := reg.GetBlob(ctx, repo, manifest.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgBytes, readErr := io.ReadAll(br)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var cfg releaseConfig
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		return nil, "", err
	}
	return &cfg, manifestDigest, nil
}

func (h *handler) updateReleaseManifest(ctx context.Context, repo, tag string, meta releaseConfig, entry indexedFile, now time.Time) error {
	for range maxCASRetries {
		existing, currentDigest, err := h.loadRelease(ctx, h.deps.Registry, repo, tag)
		if err != nil {
			return err
		}
		rel := existing
		if rel == nil {
			c := meta
			rel = &c
		} else {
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

		cfgBytes, err := json.Marshal(rel)
		if err != nil {
			return err
		}
		cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, repo, MediaTypeRelease, cfgBytes)
		if err != nil {
			return err
		}

		layers := make([]oci.Descriptor, 0, len(rel.Files))
		for _, f := range rel.Files {
			layers = append(layers, fileLayerDescriptor(f))
		}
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

		manifest := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Layers:        layers,
			Annotations:   ann,
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{tag}}
		if currentDigest != "" {
			params.IfMatch = strconv.Quote(currentDigest.String())
		}
		_, err = h.deps.Registry.PushManifest(ctx, repo, manifestBytes, oci.MediaTypeImageManifest, params)
		if err == nil {
			return nil
		}
		if currentDigest != "" && errors.Is(err, oci.ErrManifestInvalid) {
			continue // CAS conflict; retry with fresh release manifest
		}
		return err
	}
	return errors.New("too many concurrent updates to pypi release manifest")
}

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*projectIndex, oci.Digest, error) {
	mr, err := reg.GetTag(ctx, repo, indexTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	manifestDigest := mr.Descriptor().Digest
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Config == nil {
		return nil, "", fmt.Errorf("corrupt pypi _index manifest")
	}
	br, err := reg.GetBlob(ctx, repo, manifest.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	indexBytes, readErr := io.ReadAll(br)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx projectIndex
	if err := json.Unmarshal(indexBytes, &idx); err != nil {
		return nil, "", err
	}
	return &idx, manifestDigest, nil
}

func (h *handler) updateIndex(ctx context.Context, repo, displayName, norm string, mutate func(*projectIndex) error) error {
	for range maxCASRetries {
		idx, currentDigest, err := h.loadIndex(ctx, h.deps.Registry, repo)
		if err != nil {
			return err
		}
		if idx == nil {
			idx = &projectIndex{
				Name:       displayName,
				Normalized: norm,
			}
		}
		if err := mutate(idx); err != nil {
			return err
		}
		idxBytes, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, repo, MediaTypeIndex, idxBytes)
		if err != nil {
			return err
		}
		ann := map[string]string{
			"org.opencontainers.image.title": idx.Name,
			AnnotationProject:                norm,
		}
		if idx.Summary != "" {
			ann["org.opencontainers.image.description"] = idx.Summary
		}
		if idx.LatestVersion != "" {
			ann["org.opencontainers.image.version"] = idx.LatestVersion
		}
		manifest := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Layers:        []oci.Descriptor{},
			Annotations:   ann,
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{indexTag}}
		if currentDigest != "" {
			params.IfMatch = strconv.Quote(currentDigest.String())
		}
		_, err = h.deps.Registry.PushManifest(ctx, repo, manifestBytes, oci.MediaTypeImageManifest, params)
		if err == nil {
			return nil
		}
		if currentDigest != "" && errors.Is(err, oci.ErrManifestInvalid) {
			continue // CAS conflict; retry with fresh index
		}
		return err
	}
	return errors.New("too many concurrent updates to pypi project index")
}

func (h *handler) handleSimpleRoot(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	projects, err := h.listHostedProjects(r.Context(), principal)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: list hosted projects", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	format := negotiateSimpleFormat(r.Header.Get("Accept"))
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "no-cache")

	var body []byte
	var contentType string
	switch format {
	case simpleFormatJSON:
		type projectEntry struct {
			Name string `json:"name"`
		}
		entries := make([]projectEntry, 0, len(projects))
		for _, p := range projects {
			entries = append(entries, projectEntry{Name: p})
		}
		body, err = json.Marshal(map[string]any{
			"meta":     map[string]string{"api-version": simpleAPIVersion},
			"projects": entries,
		})
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		contentType = simpleJSONMediaType
	default:
		var buf bytes.Buffer
		buf.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
		buf.WriteString(`<meta name="pypi:repository-version" content="` + simpleAPIVersion + `">` + "\n")
		buf.WriteString("<title>Simple Index</title>\n</head>\n<body>\n")
		for _, p := range projects {
			esc := html.EscapeString(p)
			fmt.Fprintf(&buf, "<a href=\"%s/\">%s</a><br/>\n", url.PathEscape(p), esc)
		}
		buf.WriteString("</body>\n</html>\n")
		body = buf.Bytes()
		if format == simpleFormatV1HTML {
			contentType = simpleHTMLMediaType + "; charset=utf-8"
		} else {
			contentType = "text/html; charset=utf-8"
		}
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (h *handler) listHostedProjects(ctx context.Context, principal auth.Principal) ([]string, error) {
	seen := make(map[string]struct{})
	if h.deps.Catalog != nil {
		for summary, err := range h.deps.Catalog.Catalog(ctx, &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
		}) {
			if err != nil {
				return nil, err
			}
			if !principal.Can(summary.Name, auth.ActionPull) {
				continue
			}
			if proj, ok := ProjectFromRepo(summary.Name); ok {
				seen[proj] = struct{}{}
			}
		}
	} else {
		for name, err := range h.deps.Registry.Repositories(ctx, "") {
			if err != nil {
				return nil, err
			}
			if !principal.Can(name, auth.ActionPull) {
				continue
			}
			if proj, ok := ProjectFromRepo(name); ok {
				seen[proj] = struct{}{}
			}
		}
	}
	projects := make([]string, 0, len(seen))
	for p := range seen {
		projects = append(projects, p)
	}
	slices.Sort(projects)
	return projects, nil
}

func (h *handler) handleSimpleProject(w http.ResponseWriter, r *http.Request, norm string) {
	_, repo, err := RepoForProject(norm)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: load local index", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	if idx != nil && len(idx.Files) > 0 {
		proj := simpleProject{
			Name:  norm,
			Files: make([]simpleFile, 0, len(idx.Files)),
		}
		for _, f := range idx.Files {
			hashes := map[string]string{}
			if f.SHA256 != "" {
				hashes["sha256"] = f.SHA256
			}
			var yanked any
			if f.Yanked {
				if f.YankedReason != "" {
					yanked = f.YankedReason
				} else {
					yanked = true
				}
			}
			proj.Files = append(proj.Files, simpleFile{
				Filename:       f.Filename,
				URL:            filePublicURL(baseURL, h.deps.MountPrefix, norm, f.Filename),
				Hashes:         hashes,
				RequiresPython: f.RequiresPython,
				Size:           f.Size,
				UploadTime:     f.UploadTime,
				Yanked:         yanked,
			})
		}
		h.writeSimpleProject(w, r, proj)
		return
	}

	if u := packages.MatchUpstream(h.upstreams, norm); u != nil {
		h.handleUpstreamSimpleProject(w, r, u, norm)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) writeSimpleProject(w http.ResponseWriter, r *http.Request, proj simpleProject) {
	format := negotiateSimpleFormat(r.Header.Get("Accept"))
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "no-cache")

	var (
		body        []byte
		contentType string
		err         error
	)
	switch format {
	case simpleFormatJSON:
		files := make([]simpleFile, len(proj.Files))
		for i, f := range proj.Files {
			if f.Hashes == nil {
				f.Hashes = map[string]string{}
			}
			files[i] = f
		}
		body, err = json.Marshal(map[string]any{
			"meta":  map[string]string{"api-version": simpleAPIVersion},
			"name":  proj.Name,
			"files": files,
		})
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		contentType = simpleJSONMediaType
	default:
		var buf bytes.Buffer
		buf.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
		buf.WriteString(`<meta name="pypi:repository-version" content="` + simpleAPIVersion + `">` + "\n")
		fmt.Fprintf(&buf, "<title>Links for %s</title>\n</head>\n<body>\n", html.EscapeString(proj.Name))
		fmt.Fprintf(&buf, "<h1>Links for %s</h1>\n", html.EscapeString(proj.Name))
		for _, f := range proj.Files {
			href := f.URL
			if sha := f.Hashes["sha256"]; sha != "" {
				href += "#sha256=" + sha
			}
			fmt.Fprintf(&buf, `<a href="%s"`, html.EscapeString(href))
			if f.RequiresPython != "" {
				fmt.Fprintf(&buf, ` data-requires-python="%s"`, html.EscapeString(f.RequiresPython))
			}
			switch y := f.Yanked.(type) {
			case bool:
				if y {
					buf.WriteString(` data-yanked=""`)
				}
			case string:
				fmt.Fprintf(&buf, ` data-yanked="%s"`, html.EscapeString(y))
			}
			fmt.Fprintf(&buf, ">%s</a><br/>\n", html.EscapeString(f.Filename))
		}
		buf.WriteString("</body>\n</html>\n")
		body = buf.Bytes()
		if format == simpleFormatV1HTML {
			contentType = simpleHTMLMediaType + "; charset=utf-8"
		} else {
			contentType = "text/html; charset=utf-8"
		}
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

type simpleFormat int

const (
	simpleFormatHTML simpleFormat = iota
	simpleFormatV1HTML
	simpleFormatJSON
)

// negotiateSimpleFormat parses the HTTP Accept header per PEP 691, choosing
// between PEP 691 JSON, PEP 691 v1 HTML, and standard text/html.
func negotiateSimpleFormat(accept string) simpleFormat {
	if strings.TrimSpace(accept) == "" {
		return simpleFormatHTML
	}
	bestFmt := simpleFormatHTML
	bestQ := -1.0
	bestPrec := -1

	for _, rawPart := range strings.Split(accept, ",") {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		media, rest, _ := strings.Cut(part, ";")
		media = strings.ToLower(strings.TrimSpace(media))
		q := 1.0
		for _, param := range strings.Split(rest, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && parsed >= 0 && parsed <= 1 {
					q = parsed
				}
			}
		}
		if q <= 0 {
			continue
		}

		var fmtCandidate simpleFormat
		var prec int
		switch media {
		case simpleJSONMediaType:
			fmtCandidate, prec = simpleFormatJSON, 4
		case "application/json":
			fmtCandidate, prec = simpleFormatJSON, 3
		case simpleHTMLMediaType:
			fmtCandidate, prec = simpleFormatV1HTML, 2
		case "text/html":
			fmtCandidate, prec = simpleFormatHTML, 1
		case "*/*", "text/*":
			fmtCandidate, prec = simpleFormatHTML, 0
		default:
			continue
		}
		if q > bestQ || (q == bestQ && prec > bestPrec) {
			bestQ = q
			bestPrec = prec
			bestFmt = fmtCandidate
		}
	}
	return bestFmt
}

func filePublicURL(baseURL, mountPrefix, norm, filename string) string {
	return fmt.Sprintf("%s%s/packages/%s/%s", baseURL, mountPrefix, url.PathEscape(norm), url.PathEscape(filename))
}

func (h *handler) handleDownload(w http.ResponseWriter, r *http.Request, projName, filename string) {
	norm, repo, err := RepoForProject(projName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	// 1. Check local hosted index first.
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: load local index for download", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx != nil {
		for _, f := range idx.Files {
			if f.Filename == filename && f.Digest != "" {
				h.serveFileBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
					MediaType: f.MediaType,
					Digest:    f.Digest,
					Size:      f.Size,
				}, f.SHA256)
				return
			}
		}
	}

	// 2. Fall through to first matching upstream pull-through cache.
	if u := packages.MatchUpstream(h.upstreams, norm); u != nil {
		h.handleUpstreamDownload(w, r, u, norm, repo, filename)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) serveFileBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, shaHex string) {
	w.Header().Set("Cache-Control", "public, immutable, max-age=31536000")
	if shaHex != "" {
		w.Header().Set("ETag", strconv.Quote(shaHex))
	}
	if rd, ok := reg.(ociserver.Redirecter); ok {
		redirected, location, err := rd.Redirect(r, desc, repo)
		if err == nil && redirected && location != "" {
			http.Redirect(w, r, location, http.StatusTemporaryRedirect)
			return
		}
	}
	br, err := reg.GetBlob(r.Context(), repo, desc.Digest)
	if err != nil {
		if errors.Is(err, oci.ErrBlobUnknown) || errors.Is(err, oci.ErrNameUnknown) {
			http.NotFound(w, r)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "pypi: get distribution blob", "repo", repo, "digest", desc.Digest, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer br.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	if size := br.Descriptor().Size; size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	} else if desc.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.Copy(w, br)
}
