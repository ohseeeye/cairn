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
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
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

func (*Module) Name() string         { return ModuleName }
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

func (h *handler) routeFlatContainer(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 {
		http.NotFound(w, r)
		return
	}
	idRaw, err := url.PathUnescape(parts[0])
	if err != nil {
		http.Error(w, "invalid package ID", http.StatusBadRequest)
		return
	}
	lowerID, repo, err := RepoForPackage(idRaw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	// GET /pkg/nuget/v3-flatcontainer/<id>/index.json
	if len(parts) == 2 && parts[1] == "index.json" {
		h.handleFlatVersions(w, r, lowerID, repo)
		return
	}

	// GET /pkg/nuget/v3-flatcontainer/<id>/<version>/<file>
	if len(parts) == 3 {
		verRaw, err := url.PathUnescape(parts[1])
		if err != nil || verRaw == "" {
			http.Error(w, "invalid package version", http.StatusBadRequest)
			return
		}
		fileRaw, err := url.PathUnescape(parts[2])
		if err != nil || fileRaw == "" {
			http.Error(w, "invalid filename", http.StatusBadRequest)
			return
		}
		lowerVer := strings.ToLower(verRaw)
		lowerFile := strings.ToLower(fileRaw)
		wantNupkg := fmt.Sprintf("%s.%s.nupkg", lowerID, lowerVer)
		wantNuspec := fmt.Sprintf("%s.nuspec", lowerID)
		switch lowerFile {
		case wantNupkg:
			h.handleFlatArtifact(w, r, lowerID, repo, lowerVer, false)
			return
		case wantNuspec:
			h.handleFlatArtifact(w, r, lowerID, repo, lowerVer, true)
			return
		}
	}
	http.NotFound(w, r)
}

func (h *handler) handleFlatVersions(w http.ResponseWriter, r *http.Request, lowerID, repo string) {
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load local index", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx != nil && !isCached {
		if len(idx.Versions) == 0 {
			http.NotFound(w, r)
			return
		}
		versions := make([]string, 0, len(idx.Versions))
		for _, v := range idx.Versions {
			versions = append(versions, v.LowerVersion)
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"versions": versions}, "no-cache")
		return
	}

	if u := matchUpstreamNuGet(h.upstreams, lowerID); u != nil {
		h.handleUpstreamFlatVersions(w, r, u, lowerID)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) handleFlatArtifact(w http.ResponseWriter, r *http.Request, lowerID, repo, lowerVer string, isNuspec bool) {
	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)

	// 1. O(1) version-tag fast path for hosted artifacts (avoids loading _index JSON).
	if !isCached {
		if tag := packages.EncodeTag(lowerVer); ociref.IsValidTag(tag) {
			if m, _, err := packages.ReadManifest(r.Context(), h.deps.Registry, repo, tag); err == nil {
				wantMT := MediaTypeNupkg
				wantTitle := fmt.Sprintf("%s.%s.nupkg", lowerID, lowerVer)
				ct := "application/octet-stream"
				if isNuspec {
					wantMT = MediaTypeNuspec
					wantTitle = lowerID + ".nuspec"
					ct = "application/xml; charset=utf-8"
				}
				for _, layer := range m.Layers {
					if layer.Digest == "" || layer.MediaType != wantMT {
						continue
					}
					if title := layer.Annotations["org.opencontainers.image.title"]; title != "" && title != wantTitle {
						continue
					}
					etag := ""
					if !isNuspec {
						etag = layer.Digest.Encoded()
					}
					h.serveBlob(w, r, h.deps.Registry, repo, layer, ct, etag)
					return
				}
			} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) && !errors.Is(err, oci.ErrManifestInvalid) {
				h.deps.Logger.ErrorContext(r.Context(), "nuget: read version manifest for artifact", "repo", repo, "version", lowerVer, "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
		}
	}

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load local index for artifact", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx != nil && !isCached {
		for _, v := range idx.Versions {
			if v.LowerVersion == lowerVer {
				if isNuspec && v.NuspecDigest != "" {
					h.serveBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
						MediaType: MediaTypeNuspec,
						Digest:    v.NuspecDigest,
						Size:      v.NuspecSize,
					}, "application/xml; charset=utf-8", "")
					return
				}
				if !isNuspec && v.NupkgDigest != "" {
					h.serveBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
						MediaType: MediaTypeNupkg,
						Digest:    v.NupkgDigest,
						Size:      v.NupkgSize,
					}, "application/octet-stream", v.SHA256)
					return
				}
			}
		}
		// Never fall through to public upstreams for a hosted package.
		http.NotFound(w, r)
		return
	}

	if u := matchUpstreamNuGet(h.upstreams, lowerID); u != nil {
		h.handleUpstreamFlatArtifact(w, r, u, lowerID, repo, lowerVer, isNuspec)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) serveBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, contentType, etag string) {
	served, err := packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  contentType,
		CacheControl: "public, immutable, max-age=31536000",
		ETag:         etag,
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: get blob", "repo", repo, "digest", desc.Digest, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !served {
		http.NotFound(w, r)
	}
}

func (h *handler) routeRegistration(w http.ResponseWriter, r *http.Request, rest string) {
	idRaw, tailRaw, ok := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	if !ok || idRaw == "" || tailRaw == "" {
		http.NotFound(w, r)
		return
	}
	id, err := url.PathUnescape(idRaw)
	if err != nil {
		http.Error(w, "invalid package ID", http.StatusBadRequest)
		return
	}
	lowerID, repo, err := RepoForPackage(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	rawSegs := strings.Split(tailRaw, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, rawSeg := range rawSegs {
		seg, err := url.PathUnescape(rawSeg)
		if err != nil || !isValidRegistrationSegment(seg) {
			http.Error(w, "invalid registration path", http.StatusBadRequest)
			return
		}
		segs = append(segs, seg)
	}
	// Allow either <leaf>.json (1 segment) or page/<lower>/<upper>.json (3 segments).
	validShape := (len(segs) == 1 && strings.HasSuffix(segs[0], ".json") && len(segs[0]) > len(".json")) ||
		(len(segs) == 3 && segs[0] == "page" && strings.HasSuffix(segs[2], ".json") && len(segs[2]) > len(".json"))
	if !validShape {
		http.NotFound(w, r)
		return
	}

	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "nuget: load local index for registration", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx == nil || isCached {
		if u := matchUpstreamNuGet(h.upstreams, lowerID); u != nil {
			h.handleUpstreamRegistration(w, r, u, lowerID, segs)
			return
		}
		http.NotFound(w, r)
		return
	}
	if len(idx.Versions) == 0 || len(segs) != 1 {
		http.NotFound(w, r)
		return
	}

	fileName := segs[0]
	base := packages.ExternalBaseURL(r, h.deps.ExternalURL) + h.deps.MountPrefix
	if fileName == "index.json" {
		items := make([]map[string]any, 0, len(idx.Versions))
		for _, v := range idx.Versions {
			items = append(items, buildRegistrationLeafItem(base, lowerID, v))
		}
		lowerVer := idx.Versions[0].LowerVersion
		upperVer := idx.Versions[len(idx.Versions)-1].LowerVersion
		regIndexURL := fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID)
		pageID := fmt.Sprintf("%s#page/%s/%s", regIndexURL, lowerVer, upperVer)
		doc := map[string]any{
			"@id":   regIndexURL,
			"count": 1,
			"items": []map[string]any{
				{
					"@id":    pageID,
					"count":  len(items),
					"lower":  lowerVer,
					"upper":  upperVer,
					"parent": regIndexURL,
					"items":  items,
				},
			},
		}
		writeJSON(w, r, http.StatusOK, doc, "no-cache")
		return
	}

	if ver, ok := strings.CutSuffix(fileName, ".json"); ok && ver != "" {
		lowerVer := strings.ToLower(ver)
		for _, v := range idx.Versions {
			if v.LowerVersion == lowerVer {
				leaf := map[string]any{
					"@id":            fmt.Sprintf("%s/v3/registration/%s/%s.json", base, lowerID, lowerVer),
					"catalogEntry":   buildCatalogEntry(base, lowerID, v),
					"listed":         v.Listed,
					"packageContent": nupkgPublicURL(base, lowerID, lowerVer),
					"published":      v.Published,
					"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
				}
				writeJSON(w, r, http.StatusOK, leaf, "no-cache")
				return
			}
		}
	}

	http.NotFound(w, r)
}

func isValidRegistrationSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

func nupkgPublicURL(base, lowerID, lowerVer string) string {
	return fmt.Sprintf("%s/v3-flatcontainer/%s/%s/%s.%s.nupkg", base, lowerID, lowerVer, lowerID, lowerVer)
}

func buildRegistrationLeafItem(base, lowerID string, v storedVersion) map[string]any {
	return map[string]any{
		"@id":            fmt.Sprintf("%s/v3/registration/%s/%s.json", base, lowerID, v.LowerVersion),
		"catalogEntry":   buildCatalogEntry(base, lowerID, v),
		"packageContent": nupkgPublicURL(base, lowerID, v.LowerVersion),
		"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
	}
}

func buildCatalogEntry(base, lowerID string, v storedVersion) map[string]any {
	pkgURL := nupkgPublicURL(base, lowerID, v.LowerVersion)
	entry := map[string]any{
		"@id":                      fmt.Sprintf("%s/v3/registration/%s/%s.json#catalog", base, lowerID, v.LowerVersion),
		"id":                       v.ID,
		"version":                  v.Version,
		"authors":                  v.Authors,
		"description":              v.Description,
		"summary":                  v.Summary,
		"projectUrl":               v.ProjectURL,
		"licenseUrl":               v.LicenseURL,
		"licenseExpression":        v.LicenseExpression,
		"iconUrl":                  v.IconURL,
		"tags":                     nonNilStrings(v.Tags),
		"listed":                   v.Listed,
		"requireLicenseAcceptance": v.RequireLicenseAcceptance,
		"published":                v.Published,
		"packageContent":           pkgURL,
	}
	if len(v.DependencyGroups) > 0 {
		groups := make([]map[string]any, 0, len(v.DependencyGroups))
		for _, g := range v.DependencyGroups {
			deps := make([]map[string]any, 0, len(g.Dependencies))
			for _, d := range g.Dependencies {
				deps = append(deps, map[string]any{
					"id":    d.ID,
					"range": d.Range,
				})
			}
			groups = append(groups, map[string]any{
				"targetFramework": g.TargetFramework,
				"dependencies":    deps,
			})
		}
		entry["dependencyGroups"] = groups
	}
	return entry
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (h *handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	skip := 0
	if raw := r.URL.Query().Get("skip"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			skip = n
		}
	}
	take := 20
	if raw := r.URL.Query().Get("take"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			take = n
		}
	}
	prerelease := strings.EqualFold(r.URL.Query().Get("prerelease"), "true")

	base := packages.ExternalBaseURL(r, h.deps.ExternalURL) + h.deps.MountPrefix
	qLower := strings.ToLower(q)
	data := make([]map[string]any, 0)

	if h.deps.Catalog != nil {
		// Indexed SQLite path: build search results directly from RepositorySummary
		// annotations in O(1) SQL without opening per-package _index blobs.
		for sum, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
			Query:         q,
		}) {
			if err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "nuget: catalog search", "error", err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if !principal.Can(sum.Name, auth.ActionPull) {
				continue
			}
			if h.deps.Labels != nil && h.deps.Labels.IsCached(sum.Name) {
				continue
			}
			if _, hasStable := sum.Annotations[annotationLatestStable]; hasStable || sum.Annotations[annotationLatestPrerelease] != "" {
				ver := sum.Annotations[annotationLatestStable]
				if prerelease {
					ver = sum.Annotations[annotationLatestPrerelease]
				}
				if ver == "" {
					continue
				}
				id := sum.Annotations[AnnotationID]
				if id == "" {
					id, _ = PackageFromRepo(sum.Name)
				}
				if id == "" {
					continue
				}
				lowerID := strings.ToLower(id)
				lowerVer := strings.ToLower(ver)
				desc := sum.Annotations["org.opencontainers.image.description"]
				summary := sum.Annotations[annotationSummary]
				authors := splitAuthors(sum.Annotations[annotationAuthors])
				data = append(data, map[string]any{
					"@id":            fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
					"@type":          "Package",
					"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, lowerID),
					"id":             id,
					"version":        ver,
					"description":    desc,
					"summary":        summary,
					"authors":        authors,
					"tags":           []string{},
					"totalDownloads": 0,
					"verified":       false,
					"versions": []map[string]any{
						{
							"@id":       fmt.Sprintf("%s/v3/registration/%s/%s.json", base, lowerID, lowerVer),
							"version":   ver,
							"downloads": 0,
						},
					},
				})
				continue
			}
			// Fallback for pre-existing repos written before indexed search annotations.
			if item, ok := h.buildSearchItemFromIndex(r.Context(), sum.Name, base, qLower, prerelease); ok {
				data = append(data, item)
			}
		}
	} else {
		repoNames, err := packages.ListRepos(r.Context(), h.deps, principal, ModuleName, ArtifactType, q, false)
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "nuget: list repositories", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		for _, repo := range repoNames {
			if item, ok := h.buildSearchItemFromIndex(r.Context(), repo, base, qLower, prerelease); ok {
				data = append(data, item)
			}
		}
	}

	totalHits := len(data)
	if skip >= len(data) {
		data = []map[string]any{}
	} else {
		end := skip + take
		if end > len(data) {
			end = len(data)
		}
		data = data[skip:end]
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"totalHits": totalHits,
		"data":      data,
	}, "no-cache")
}

func (h *handler) buildSearchItemFromIndex(ctx context.Context, repo, base, qLower string, prerelease bool) (map[string]any, bool) {
	idx, _, err := h.loadIndex(ctx, h.deps.Registry, repo)
	if err != nil || idx == nil || len(idx.Versions) == 0 {
		return nil, false
	}
	if qLower != "" && !strings.Contains(strings.ToLower(idx.ID), qLower) && !strings.Contains(strings.ToLower(idx.Description), qLower) {
		return nil, false
	}
	var matching []storedVersion
	for _, v := range idx.Versions {
		if !v.Listed {
			continue
		}
		if !prerelease && strings.Contains(v.Version, "-") {
			continue
		}
		matching = append(matching, v)
	}
	if len(matching) == 0 {
		return nil, false
	}
	latest := matching[0]
	for _, v := range matching[1:] {
		if packages.CompareVersions(v.Version, latest.Version) > 0 {
			latest = v
		}
	}
	verItems := make([]map[string]any, 0, len(matching))
	for _, v := range matching {
		verItems = append(verItems, map[string]any{
			"@id":       fmt.Sprintf("%s/v3/registration/%s/%s.json", base, idx.LowerID, v.LowerVersion),
			"version":   v.Version,
			"downloads": 0,
		})
	}
	return map[string]any{
		"@id":            fmt.Sprintf("%s/v3/registration/%s/index.json", base, idx.LowerID),
		"@type":          "Package",
		"registration":   fmt.Sprintf("%s/v3/registration/%s/index.json", base, idx.LowerID),
		"id":             latest.ID,
		"version":        latest.Version,
		"description":    latest.Description,
		"summary":        latest.Summary,
		"authors":        splitAuthors(latest.Authors),
		"tags":           nonNilStrings(latest.Tags),
		"totalDownloads": 0,
		"verified":       false,
		"versions":       verItems,
	}, true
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
