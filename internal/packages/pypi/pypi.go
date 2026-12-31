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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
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

func (*Module) Name() string { return ModuleName }

func (*Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:      deps,
		upstreams: m.upstreams,
		fileRefs:  packages.TTLCache[string, upstreamFileRef]{MaxEntries: 16384},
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
	fileRefs   packages.TTLCache[string, upstreamFileRef] // upstreamName+"\x00"+norm+"\x00"+filename -> upstream ref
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

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*projectIndex, oci.Digest, error) {
	idx, d, err := packages.ReadJSONIndex[projectIndex](ctx, reg, repo, indexTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, "", nil
	}
	return idx, d, err
}

func (h *handler) updateIndex(ctx context.Context, repo, displayName, norm string, mutate func(*projectIndex) error) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[projectIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *projectIndex { return &projectIndex{Name: displayName, Normalized: norm} },
		Annotate: func(idx *projectIndex) map[string]string {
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
			return ann
		},
	}, mutate)
}
