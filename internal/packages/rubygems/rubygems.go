// Package rubygems implements a composable RubyGems / Bundler Compact Index
// repository (/pkg/rubygems) backed by Cairn's OCI storage.
//
// Endpoints mounted at /pkg/rubygems:
//   - GET/HEAD /pkg/rubygems/                       (service probe)
//   - GET/HEAD /pkg/rubygems/names                  (Compact Index gem names)
//   - GET/HEAD /pkg/rubygems/versions               (Compact Index versions list)
//   - GET/HEAD /pkg/rubygems/info/<gem>             (Compact Index per-gem info)
//   - GET/HEAD /pkg/rubygems/gems/<file>.gem        (gem download)
//   - POST/PUT /pkg/rubygems/api/v1/gems            (gem push)
//   - DELETE   /pkg/rubygems/api/v1/gems/yank       (gem yank)
//   - GET/HEAD /pkg/rubygems/api/v1/gems/<gem>.json (gem info JSON)
//   - GET/HEAD /pkg/rubygems/api/v1/versions/<gem>.json
//   - GET/HEAD /pkg/rubygems/{specs,latest_specs,prerelease_specs}.4.8.gz
//   - GET/HEAD /pkg/rubygems/quick/Marshal.4.8/<file>.gemspec.rz
package rubygems

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/rubygems) and OCI repo suffix (<gem>/rubygems).
	ModuleName = "rubygems"

	// ArtifactType identifies RubyGems manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.rubygems.v1"

	// MediaTypeIndex is the config media type for per-gem _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.rubygems.index.v1+json"
	// MediaTypeMeta is the config media type for a single gem version manifest.
	MediaTypeMeta = "application/vnd.ohseeeye.rubygems.meta.v1+json"
	// MediaTypeGem is the layer media type for .gem archives.
	MediaTypeGem = "application/vnd.ohseeeye.rubygems.gem.v1"

	// AnnotationGem stores the RubyGem name.
	AnnotationGem = "org.ohseeeye.rubygems.gem"
	// AnnotationVersion stores the gem version (or version-platform).
	AnnotationVersion = "org.ohseeeye.rubygems.version"

	indexTag      = "_index"
	maxGemBytes   = 256 << 20 // 256 MiB
	maxIndexBytes = 32 << 20  // 32 MiB (rubygems.org /versions is ~18 MiB)
)

var validGemNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Options configures the RubyGems package registry module.
type Options struct {
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for RubyGems repositories.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only RubyGems registry module.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a RubyGems module with optional pull-through upstreams.
func NewWithOptions(opts *Options) *Module {
	m := &Module{}
	if opts != nil && len(opts.Upstreams) > 0 {
		m.upstreams = append([]*packages.Upstream(nil), opts.Upstreams...)
	}
	return m
}

func (m *Module) Name() string { return ModuleName }

func (m *Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:      deps,
		upstreams: m.upstreams,
		metaCache: packages.TTLCache[string, []byte]{SizeFn: func(b []byte) int64 { return int64(len(b)) }},
		checksums: packages.TTLCache[string, string]{MaxEntries: 16384},
	}
}

// RepoForGem maps a RubyGem name to its canonical OCI repository name
// ("<lower-gem>/rubygems").
func RepoForGem(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !validGemNameRE.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid gem name %q", name)
	}
	seg := strings.ToLower(name)
	repo := seg + "/" + ModuleName
	if !ociref.IsValidRepository(repo) {
		seg = packages.SanitizeOCISegment(seg)
		repo = seg + "/" + ModuleName
		if seg == "" || !ociref.IsValidRepository(repo) {
			return "", fmt.Errorf("invalid OCI repository for gem %q", name)
		}
	}
	return repo, nil
}

// GemFromRepo recovers the gem name from "<gem>/rubygems".
func GemFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" || strings.Contains(base, "/") {
		return "", false
	}
	return base, true
}

// VersionEntry records one published version/platform of a RubyGem.
type VersionEntry struct {
	Version          string          `json:"version"`
	Platform         string          `json:"platform"`
	FullVersion      string          `json:"full_version"`
	Filename         string          `json:"filename"`
	Prerelease       bool            `json:"prerelease,omitempty"`
	Yanked           bool            `json:"yanked,omitempty"`
	Size             int64           `json:"size"`
	Digest           oci.Digest      `json:"digest"`
	SHA256           string          `json:"sha256"`
	RequiredRuby     string          `json:"required_ruby,omitempty"`
	RequiredRubyGems string          `json:"required_rubygems,omitempty"`
	Dependencies     []GemDependency `json:"dependencies,omitempty"`
	UploadedAt       string          `json:"uploaded_at"`
}

// PackageIndex is persisted in the per-gem _index manifest config blob.
type PackageIndex struct {
	Name        string         `json:"name"`
	Summary     string         `json:"summary,omitempty"`
	Description string         `json:"description,omitempty"`
	Homepage    string         `json:"homepage,omitempty"`
	Authors     []string       `json:"authors,omitempty"`
	Licenses    []string       `json:"licenses,omitempty"`
	Latest      string         `json:"latest,omitempty"`
	UpdatedAt   string         `json:"updated_at,omitempty"`
	Versions    []VersionEntry `json:"versions"`
}

type handler struct {
	deps      packages.Deps
	upstreams []*packages.Upstream
	metaCache packages.TTLCache[string, []byte]
	gemSF     packages.Singleflight[string, oci.Descriptor]
	checksums packages.TTLCache[string, string] // upstreamName+"\x00"+lowerGem+"\x00"+fullVer -> sha256
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, h.deps.MountPrefix)
	rel = strings.TrimPrefix(rel, "/")

	if rel == "" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil); !ok {
				return
			}
			writeText(w, r, "Cairn RubyGems repository\n", "no-cache")
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch {
	case rel == "api/v1/gems":
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			h.handlePush(w, r)
			return
		}
		w.Header().Set("Allow", "POST, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

	case rel == "api/v1/gems/yank":
		if r.Method == http.MethodDelete {
			h.handleYank(w, r)
			return
		}
		w.Header().Set("Allow", "DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

	case strings.HasPrefix(rel, "api/v1/gems/") && strings.HasSuffix(rel, ".json"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gemName := strings.TrimSuffix(strings.TrimPrefix(rel, "api/v1/gems/"), ".json")
		h.handleGemJSON(w, r, gemName)

	case strings.HasPrefix(rel, "api/v1/versions/") && strings.HasSuffix(rel, ".json"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gemName := strings.TrimSuffix(strings.TrimPrefix(rel, "api/v1/versions/"), ".json")
		h.handleVersionsJSON(w, r, gemName)

	case rel == "names":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleNames(w, r)

	case rel == "versions":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleVersions(w, r)

	case strings.HasPrefix(rel, "info/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gemName := strings.TrimPrefix(rel, "info/")
		if gemName == "" || strings.Contains(gemName, "/") {
			http.NotFound(w, r)
			return
		}
		h.handleInfo(w, r, gemName)

	case strings.HasPrefix(rel, "gems/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		filename := strings.TrimPrefix(rel, "gems/")
		if filename == "" || strings.Contains(filename, "/") || !strings.HasSuffix(filename, ".gem") {
			http.NotFound(w, r)
			return
		}
		h.handleDownloadGem(w, r, filename)

	case rel == "specs.4.8.gz" || rel == "latest_specs.4.8.gz" || rel == "prerelease_specs.4.8.gz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleSpecs48(w, r, rel)

	case strings.HasPrefix(rel, "quick/Marshal.4.8/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleQuickGemspec(w, r, rel)

	default:
		http.NotFound(w, r)
	}
}

func (h *handler) readIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	return packages.ReadJSONIndex[PackageIndex](ctx, h.deps.Registry, repo, indexTag)
}

func (h *handler) updateIndex(ctx context.Context, repo, gemName string, mutate func(*PackageIndex)) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[PackageIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		Init:            func() *PackageIndex { return &PackageIndex{Name: gemName} },
		Annotate: func(idx *PackageIndex) map[string]string {
			return map[string]string{
				AnnotationGem:                          idx.Name,
				"org.opencontainers.image.title":       idx.Name,
				"org.opencontainers.image.version":     idx.Latest,
				"org.opencontainers.image.description": firstNonEmpty(idx.Summary, idx.Description),
			}
		},
	}, func(idx *PackageIndex) error {
		mutate(idx)
		return nil
	})
}

func (h *handler) listHostedIndexes(ctx context.Context, p auth.Principal) ([]*PackageIndex, error) {
	repos, err := packages.ListRepos(ctx, h.deps, p, ModuleName, ArtifactType, "", true)
	if err != nil {
		return nil, err
	}
	out := make([]*PackageIndex, 0, len(repos))
	for _, repo := range repos {
		if idx, _, err := h.readIndex(ctx, repo); err == nil {
			out = append(out, idx)
		}
	}
	return out, nil
}

func hasActiveVersion(idx *PackageIndex) bool {
	for _, v := range idx.Versions {
		if !v.Yanked {
			return true
		}
	}
	return false
}

func recomputeLatest(idx *PackageIndex) {
	idx.Latest = ""
	var bestStable, bestAny string
	for _, v := range idx.Versions {
		if v.Yanked {
			continue
		}
		if bestAny == "" || packages.CompareVersions(v.Version, bestAny) > 0 {
			bestAny = v.Version
		}
		if !v.Prerelease {
			if bestStable == "" || packages.CompareVersions(v.Version, bestStable) > 0 {
				bestStable = v.Version
			}
		}
	}
	if bestStable != "" {
		idx.Latest = bestStable
	} else {
		idx.Latest = bestAny
	}
}

func writeText(w http.ResponseWriter, r *http.Request, body, cacheControl string) {
	packages.WriteText(w, r, body, cacheControl)
}

func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	packages.WriteJSON(w, r, v, "no-cache")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
