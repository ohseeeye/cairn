// Package nuget implements a composable NuGet v3 package registry (hosted +
// pull-through cache) backed by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/nuget:
//   - GET    /pkg/nuget/v3/index.json                                   service index
//   - PUT    /pkg/nuget/api/v2/package                                  dotnet nuget push
//   - DELETE /pkg/nuget/api/v2/package/<id>/<version>                   unlist version
//   - GET    /pkg/nuget/v3-flatcontainer/<id>/index.json                version list
//   - GET    /pkg/nuget/v3-flatcontainer/<id>/<ver>/<id>.<ver>.nupkg    package download
//   - GET    /pkg/nuget/v3-flatcontainer/<id>/<ver>/<id>.nuspec         nuspec download
//   - GET    /pkg/nuget/v3/registration/<id>/index.json                 registration index
//   - GET    /pkg/nuget/v3/registration/<id>/<ver>.json                 registration leaf
//   - GET    /pkg/nuget/v3/query                                        search query service
package nuget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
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
	// ModuleName is the mount segment (/pkg/nuget) and OCI repository suffix (<id>/nuget).
	ModuleName = "nuget"

	// ArtifactType identifies NuGet package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.nuget.v1"

	// MediaTypeIndex is the config media type for the per-package _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.nuget.index.v1+json"
	// MediaTypeMeta is the config media type for a single version's parsed nuspec metadata.
	MediaTypeMeta = "application/vnd.ohseeeye.nuget.metadata.v1+json"
	// MediaTypeNupkg is the layer media type for a .nupkg package archive.
	MediaTypeNupkg = "application/vnd.ohseeeye.nuget.nupkg.v1"
	// MediaTypeNuspec is the layer media type for an extracted .nuspec XML document.
	MediaTypeNuspec = "application/vnd.ohseeeye.nuget.nuspec.v1+xml"

	// AnnotationID stores the original-cased NuGet package ID (for example "Acme.Sdk").
	AnnotationID = "org.ohseeeye.nuget.id"
	// AnnotationVersion stores the NuGet package version string.
	AnnotationVersion = "org.ohseeeye.nuget.version"
	// AnnotationSHA512 stores the base64-encoded SHA-512 hash of the .nupkg archive.
	AnnotationSHA512 = "org.ohseeeye.nuget.sha512"

	indexTag       = "_index"
	maxNupkgBytes  = 256 << 20 // 256 MiB
	maxNuspecBytes = 4 << 20   // 4 MiB
	maxIndexBytes  = 16 << 20  // 16 MiB
	maxCASRetries  = 8
)

var (
	validPackageIDRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$`)

	errVersionExists   = errors.New("nuget package version already exists")
	errVersionNotFound = errors.New("nuget package version not found")
)

// Options configures the NuGet v3 registry package.
type Options struct {
	// Upstreams lists ordered read-through pull-through cache upstreams.
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for NuGet v3 packages.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only NuGet v3 registry package.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a NuGet v3 registry package with optional
// pull-through cache upstreams.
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
	}
}

// ValidatePackageID validates a NuGet package ID and returns its canonical
// lowercase form.
func ValidatePackageID(id string) (string, error) {
	if !validPackageIDRe.MatchString(id) || strings.Contains(id, "..") {
		return "", fmt.Errorf("invalid NuGet package ID %q", id)
	}
	return strings.ToLower(id), nil
}

// RepoForPackage maps a NuGet package ID to its lowercase ID and OCI repository
// name using the "/nuget" suffix (for example "Acme.Sdk" -> "acme.sdk/nuget").
// Valid NuGet IDs containing OCI-incompatible separator sequences (such as
// "Acme._Legacy") are sanitized with a deterministic hash suffix so distinct
// package IDs never collide.
func RepoForPackage(id string) (string, string, error) {
	lower, err := ValidatePackageID(id)
	if err != nil {
		return "", "", err
	}
	repo := lower + "/" + ModuleName
	if ociref.IsValidRepository(repo) && len(repo) <= 255 {
		return lower, repo, nil
	}
	clean := packages.SanitizeOCISegment(lower)
	if clean == "" {
		clean = "p"
	}
	sum := sha256.Sum256([]byte(lower))
	repo = clean + "-h" + hex.EncodeToString(sum[:4]) + "/" + ModuleName
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		repo = "pkg-" + hex.EncodeToString(sum[:16]) + "/" + ModuleName
	}
	return lower, repo, nil
}

// PackageFromRepo reverses [RepoForPackage].
func PackageFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" || strings.Contains(base, "/") {
		return "", false
	}
	if _, err := ValidatePackageID(base); err != nil {
		return "", false
	}
	return base, true
}

type nuspecDoc struct {
	XMLName  xml.Name       `xml:"package"`
	Metadata nuspecMetadata `xml:"metadata"`
}

type nuspecMetadata struct {
	ID                       string            `xml:"id"`
	Version                  string            `xml:"version"`
	Authors                  string            `xml:"authors"`
	Description              string            `xml:"description"`
	Summary                  string            `xml:"summary"`
	ProjectURL               string            `xml:"projectUrl"`
	LicenseURL               string            `xml:"licenseUrl"`
	License                  string            `xml:"license"`
	IconURL                  string            `xml:"iconUrl"`
	Tags                     string            `xml:"tags"`
	RequireLicenseAcceptance bool              `xml:"requireLicenseAcceptance"`
	Dependencies             *nuspecDepsHolder `xml:"dependencies"`
}

type nuspecDepsHolder struct {
	Dependencies []nuspecDep      `xml:"dependency"`
	Groups       []nuspecDepGroup `xml:"group"`
}

type nuspecDepGroup struct {
	TargetFramework string      `xml:"targetFramework,attr"`
	Dependencies    []nuspecDep `xml:"dependency"`
}

type nuspecDep struct {
	ID      string `xml:"id,attr"`
	Version string `xml:"version,attr"`
}

type storedDepGroup struct {
	TargetFramework string      `json:"targetFramework,omitempty"`
	Dependencies    []storedDep `json:"dependencies,omitempty"`
}

type storedDep struct {
	ID    string `json:"id"`
	Range string `json:"range,omitempty"`
}

type packageIndex struct {
	ID          string          `json:"id"`
	LowerID     string          `json:"lower_id"`
	Description string          `json:"description,omitempty"`
	Latest      string          `json:"latest,omitempty"`
	Versions    []storedVersion `json:"versions"`
}

type storedVersion struct {
	ID                       string           `json:"id"`
	Version                  string           `json:"version"`
	LowerVersion             string           `json:"lower_version"`
	Authors                  string           `json:"authors,omitempty"`
	Description              string           `json:"description,omitempty"`
	Summary                  string           `json:"summary,omitempty"`
	ProjectURL               string           `json:"project_url,omitempty"`
	LicenseURL               string           `json:"license_url,omitempty"`
	LicenseExpression        string           `json:"license_expression,omitempty"`
	IconURL                  string           `json:"icon_url,omitempty"`
	Tags                     []string         `json:"tags,omitempty"`
	RequireLicenseAcceptance bool             `json:"require_license_acceptance,omitempty"`
	DependencyGroups         []storedDepGroup `json:"dependency_groups,omitempty"`
	Listed                   bool             `json:"listed"`
	Published                string           `json:"published"`
	NupkgDigest              oci.Digest       `json:"nupkg_digest"`
	NupkgSize                int64            `json:"nupkg_size"`
	NuspecDigest             oci.Digest       `json:"nuspec_digest"`
	NuspecSize               int64            `json:"nuspec_size"`
	SHA512                   string           `json:"sha512"`
	SHA256                   string           `json:"sha256"`
}

type handler struct {
	deps          packages.Deps
	upstreams     []*packages.Upstream
	serviceCache  packages.TTLCache[string, *upstreamService]
	versionsCache packages.TTLCache[string, []string]
	fillFlight    packages.Singleflight[string, struct{}]
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	rel, ok := strings.CutPrefix(rawPath, h.deps.MountPrefix)
	if !ok {
		http.NotFound(w, r)
		return
	}
	rel = strings.TrimPrefix(rel, "/")

	// Service index: GET/HEAD /pkg/nuget/v3/index.json (or /pkg/nuget/index.json)
	if rel == "v3/index.json" || rel == "index.json" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleServiceIndex(w, r)
		return
	}

	// Publish & unlist: /pkg/nuget/api/v2/package[/:id/:version]
	if rel == "api/v2/package" || rel == "api/v2/package/" {
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", http.MethodPut)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handlePush(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(rel, "api/v2/package/"); ok {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		idRaw, verRaw, ok := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
		if !ok || idRaw == "" || verRaw == "" || strings.Contains(verRaw, "/") {
			http.NotFound(w, r)
			return
		}
		id, err := url.PathUnescape(idRaw)
		if err != nil {
			http.Error(w, "invalid package ID", http.StatusBadRequest)
			return
		}
		ver, err := url.PathUnescape(verRaw)
		if err != nil {
			http.Error(w, "invalid package version", http.StatusBadRequest)
			return
		}
		h.handleUnlist(w, r, id, ver)
		return
	}

	// Flat container: /pkg/nuget/v3-flatcontainer/<id>/...
	if rest, ok := strings.CutPrefix(rel, "v3-flatcontainer/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.routeFlatContainer(w, r, rest)
		return
	}

	// Registration: /pkg/nuget/v3/registration/<id>/...
	if rest, ok := strings.CutPrefix(rel, "v3/registration/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.routeRegistration(w, r, rest)
		return
	}

	// Search query service: /pkg/nuget/v3/query
	if rel == "v3/query" || rel == "v3/query/" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleSearch(w, r)
		return
	}

	http.NotFound(w, r)
}

func (h *handler) handleServiceIndex(w http.ResponseWriter, r *http.Request) {
	base := packages.ExternalBaseURL(r, h.deps.ExternalURL) + h.deps.MountPrefix
	doc := map[string]any{
		"version": "3.0.0",
		"resources": []map[string]string{
			{"@id": base + "/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
			{"@id": base + "/api/v2/package", "@type": "PackagePublish/2.0.0"},
			{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.6.0"},
			{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.0.0-rc"},
			{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.0.0-beta"},
			{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl"},
			{"@id": base + "/v3/query", "@type": "SearchQueryService/3.5.0"},
			{"@id": base + "/v3/query", "@type": "SearchQueryService/3.0.0-rc"},
			{"@id": base + "/v3/query", "@type": "SearchQueryService/3.0.0-beta"},
			{"@id": base + "/v3/query", "@type": "SearchQueryService"},
		},
	}
	writeJSON(w, r, http.StatusOK, doc, "no-cache")
}

func writeJSON(w http.ResponseWriter, r *http.Request, _ int, v any, cacheControl string) {
	packages.WriteJSON(w, r, v, cacheControl)
}

const (
	annotationLatestStable     = "org.ohseeeye.nuget.latest_stable"
	annotationLatestPrerelease = "org.ohseeeye.nuget.latest_prerelease"
	annotationAuthors          = "org.ohseeeye.nuget.authors"
	annotationSummary          = "org.ohseeeye.nuget.summary"
)

func recomputeNuGetLatest(idx *packageIndex) {
	stable, anyListed := "", ""
	for _, v := range idx.Versions {
		if !v.Listed {
			continue
		}
		if anyListed == "" || packages.CompareVersions(v.Version, anyListed) > 0 {
			anyListed = v.Version
		}
		if !strings.Contains(v.Version, "-") {
			if stable == "" || packages.CompareVersions(v.Version, stable) > 0 {
				stable = v.Version
			}
		}
	}
	if stable != "" {
		idx.Latest = stable
	} else {
		idx.Latest = anyListed
	}
}

func splitAuthors(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*packageIndex, oci.Digest, error) {
	idx, d, err := packages.ReadJSONIndex[packageIndex](ctx, reg, repo, indexTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, "", nil
	}
	return idx, d, err
}

func (h *handler) updateIndex(ctx context.Context, repo, id, lowerID string, mutate func(*packageIndex) error) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[packageIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *packageIndex { return &packageIndex{ID: id, LowerID: lowerID} },
		Annotate: func(idx *packageIndex) map[string]string {
			var stable, anyListed, authors, summary string
			for _, v := range idx.Versions {
				if !v.Listed {
					continue
				}
				if anyListed == "" || packages.CompareVersions(v.Version, anyListed) > 0 {
					anyListed = v.Version
					if stable == "" {
						authors = v.Authors
						summary = v.Summary
					}
				}
				if !strings.Contains(v.Version, "-") {
					if stable == "" || packages.CompareVersions(v.Version, stable) > 0 {
						stable = v.Version
						authors = v.Authors
						summary = v.Summary
					}
				}
			}
			ann := map[string]string{
				"org.opencontainers.image.title": idx.ID,
				AnnotationID:                     idx.ID,
				annotationLatestStable:           stable,
				annotationLatestPrerelease:       anyListed,
			}
			if authors != "" {
				ann[annotationAuthors] = authors
			}
			if summary != "" {
				ann[annotationSummary] = summary
			}
			if idx.Description != "" {
				ann["org.opencontainers.image.description"] = idx.Description
			}
			if idx.Latest != "" {
				ann["org.opencontainers.image.version"] = idx.Latest
			}
			return ann
		},
	}, mutate)
}
