// Package npm implements a composable npm registry (hosted + pull-through cache)
// backed by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/npm:
//   - PUT    /pkg/npm/<pkg>                              publish package version(s)
//   - GET    /pkg/npm/<pkg>                              packument JSON (full or abbreviated)
//   - GET    /pkg/npm/<pkg>/-/<filename>                 tarball download
//   - GET    /pkg/npm/-/package/<pkg>/dist-tags          list dist-tags
//   - PUT    /pkg/npm/-/package/<pkg>/dist-tags/<tag>    assign dist-tag
//   - DELETE /pkg/npm/-/package/<pkg>/dist-tags/<tag>    delete dist-tag
//   - GET    /pkg/npm/-/v1/search                        search hosted packages
package npm

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
	// ModuleName is the mount segment (/pkg/npm) and OCI repository suffix (<pkg>/npm).
	ModuleName = "npm"

	// ArtifactType identifies npm package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.npm.v1"

	// MediaTypeIndex is the config media type for the per-package _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.npm.index.v1+json"
	// MediaTypeVersion is the config media type for a single version's package.json.
	MediaTypeVersion = "application/vnd.ohseeeye.npm.version.v1+json"
	// MediaTypeTarball is the layer media type for a package .tgz archive.
	MediaTypeTarball = "application/vnd.ohseeeye.npm.tarball.v1"

	// AnnotationPackage stores the canonical npm package name (e.g. "@acme/sdk").
	AnnotationPackage = "org.ohseeeye.npm.package"
	// AnnotationVersion stores the package version string.
	AnnotationVersion = "org.ohseeeye.npm.version"
	// AnnotationTarball stores the tarball filename.
	AnnotationTarball = "org.ohseeeye.npm.tarball"
	// AnnotationShasum stores the hex-encoded SHA-1 digest.
	AnnotationShasum = "org.ohseeeye.npm.shasum"
	// AnnotationIntegrity stores the SRI sha512-... integrity string.
	AnnotationIntegrity = "org.ohseeeye.npm.integrity"

	indexTag          = "_index"
	maxPublishBody    = 256 << 20 // 256 MiB
	maxTarballBytes   = 256 << 20 // 256 MiB
	maxPackumentBytes = 64 << 20  // 64 MiB
	maxCASRetries     = 8
)

// Options configures the npm registry package.
type Options struct {
	// Upstreams lists ordered read-through pull-through cache upstreams.
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for npm packages.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only npm registry package.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs an npm registry package with optional pull-through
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
		deps:        deps,
		upstreams:   m.upstreams,
		tarballURLs: make(map[string]string),
	}
}

// ValidatePackageName checks whether name is a valid unscoped ("lodash") or
// scoped ("@acme/sdk") npm package name.
func ValidatePackageName(name string) error {
	if name == "" || len(name) > 214 {
		return fmt.Errorf("invalid npm package name %q", name)
	}
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name[1:], "/")
		if !ok || strings.Contains(pkg, "/") || !isValidNPMSegment(scope) || !isValidNPMSegment(pkg) {
			return fmt.Errorf("invalid scoped npm package name %q", name)
		}
		return nil
	}
	if strings.Contains(name, "/") || !isValidNPMSegment(name) {
		return fmt.Errorf("invalid npm package name %q", name)
	}
	return nil
}

func isValidNPMSegment(s string) bool {
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "_") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// RepoForPackage maps a canonical npm package name to its OCI repository name
// using the "/npm" suffix:
//   - "lodash"    -> "lodash/npm"
//   - "@acme/sdk" -> "acme/sdk/npm"
//
// Valid npm names containing OCI-incompatible separator sequences (such as
// "lodash._baseclone") or exceeding 255 bytes are sanitized with a deterministic
// hash suffix so distinct package names never collide.
func RepoForPackage(pkgName string) (string, error) {
	if err := ValidatePackageName(pkgName); err != nil {
		return "", err
	}
	raw := pkgName
	if strings.HasPrefix(pkgName, "@") {
		raw = pkgName[1:]
	}
	repo := raw + "/" + ModuleName
	if ociref.IsValidRepository(repo) && len(repo) <= 255 {
		return repo, nil
	}
	parts := strings.Split(raw, "/")
	norm := make([]string, 0, len(parts))
	for _, seg := range parts {
		clean := packages.SanitizeOCISegment(strings.ToLower(seg))
		if clean == "" {
			clean = "p"
		}
		norm = append(norm, clean)
	}
	sum := sha256.Sum256([]byte(pkgName))
	norm[len(norm)-1] += "-h" + hex.EncodeToString(sum[:4])
	repo = strings.Join(norm, "/") + "/" + ModuleName
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		repo = "pkg-" + hex.EncodeToString(sum[:16]) + "/" + ModuleName
	}
	return repo, nil
}

// PackageFromRepo reverses [RepoForPackage].
func PackageFromRepo(repo string) (string, bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok || base == "" {
		return "", false
	}
	if strings.Contains(base, "/") {
		return "@" + base, true
	}
	return base, true
}

type packageIndex struct {
	Name        string                         `json:"name"`
	Description string                         `json:"description,omitempty"`
	Readme      string                         `json:"readme,omitempty"`
	DistTags    map[string]string              `json:"dist-tags"`
	Time        map[string]string              `json:"time,omitempty"`
	Versions    map[string]indexedVersionEntry `json:"versions"`
}

type indexedVersionEntry struct {
	Metadata  map[string]any `json:"metadata"`
	Tarball   string         `json:"tarball"`
	Digest    oci.Digest     `json:"digest"`
	Size      int64          `json:"size"`
	Shasum    string         `json:"shasum"`
	Integrity string         `json:"integrity"`
}

type handler struct {
	deps        packages.Deps
	upstreams   []*packages.Upstream
	indexCache  packages.TTLCache[string, []byte]
	fillFlight  packages.Singleflight[string, struct{}]
	tarballMu   sync.RWMutex
	tarballURLs map[string]string // upstreamName+"\x00"+pkgName+"\x00"+filename -> upstream tarball URL
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	rel, ok := strings.CutPrefix(rawPath, h.deps.MountPrefix)
	if !ok {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}

	// GET /pkg/npm/-/v1/search
	if rel == "-/v1/search" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleSearch(w, r)
		return
	}

	// /pkg/npm/-/package/<pkg>/dist-tags[/:tag]
	if rest, ok := strings.CutPrefix(rel, "-/package/"); ok {
		h.routeDistTags(w, r, rest)
		return
	}

	// /pkg/npm/<pkg>/-/<filename> (tarball download)
	if pkgRaw, filenameRaw, ok := strings.Cut(rel, "/-/"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		pkgName, err := unescapePackageName(pkgRaw)
		if err != nil {
			writeNPMError(w, http.StatusBadRequest, err.Error())
			return
		}
		filename, err := url.PathUnescape(filenameRaw)
		if err != nil || filename == "" || strings.Contains(filename, "/") || strings.Contains(filename, "..") {
			writeNPMError(w, http.StatusBadRequest, "invalid tarball filename")
			return
		}
		h.handleTarball(w, r, pkgName, filename)
		return
	}

	// /pkg/npm/<pkg> (GET packument or PUT publish)
	pkgName, err := unescapePackageName(strings.TrimSuffix(rel, "/"))
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.handlePackument(w, r, pkgName)
	case http.MethodPut:
		h.handlePublish(w, r, pkgName)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func unescapePackageName(raw string) (string, error) {
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("invalid package path escape")
	}
	if err := ValidatePackageName(decoded); err != nil {
		return "", err
	}
	return decoded, nil
}

func writeNPMError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

type publishPayload struct {
	Name        string                       `json:"name"`
	Description string                       `json:"description"`
	Readme      string                       `json:"readme"`
	DistTags    map[string]string            `json:"dist-tags"`
	Versions    map[string]map[string]any    `json:"versions"`
	Attachments map[string]publishAttachment `json:"_attachments"`
}

type publishAttachment struct {
	ContentType string `json:"content_type"`
	Data        string `json:"data"`
	Length      int64  `json:"length"`
}

func (h *handler) handlePublish(w http.ResponseWriter, r *http.Request, pkgName string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, writeNPMError); !ok {
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxPublishBody+1))
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, "failed to read publish payload")
		return
	}
	if int64(len(rawBody)) > maxPublishBody {
		writeNPMError(w, http.StatusRequestEntityTooLarge, "publish payload exceeds maximum size")
		return
	}

	var payload publishPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		writeNPMError(w, http.StatusBadRequest, "invalid JSON publish payload")
		return
	}
	if payload.Name != "" && payload.Name != pkgName {
		writeNPMError(w, http.StatusBadRequest, "package name in payload does not match URL")
		return
	}
	if len(payload.Versions) == 0 {
		writeNPMError(w, http.StatusBadRequest, "publish payload contains no versions")
		return
	}
	if len(payload.Attachments) == 0 {
		writeNPMError(w, http.StatusBadRequest, "publish payload contains no tarball attachment")
		return
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	published := make(map[string]indexedVersionEntry, len(payload.Versions))

	// Sort version keys for deterministic processing.
	verKeys := make([]string, 0, len(payload.Versions))
	for v := range payload.Versions {
		verKeys = append(verKeys, v)
	}
	slices.Sort(verKeys)

	for _, version := range verKeys {
		meta := payload.Versions[version]
		if version == "" || strings.HasPrefix(version, "_") || strings.ContainsAny(version, "/\\ \t\r\n") {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("invalid version %q", version))
			return
		}
		tag := packages.EncodeTag(version)
		if !ociref.IsValidTag(tag) {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("invalid version %q", version))
			return
		}
		if _, err := h.deps.Registry.ResolveTag(r.Context(), repo, tag); err == nil {
			writeNPMError(w, http.StatusConflict, fmt.Sprintf("version %s already exists", version))
			return
		} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.ErrorContext(r.Context(), "npm: check existing version", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		tarballName, att, ok := selectAttachment(pkgName, version, payload.Attachments)
		if !ok {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("missing tarball attachment for version %s", version))
			return
		}
		tgzBytes, err := base64.StdEncoding.DecodeString(att.Data)
		if err != nil {
			writeNPMError(w, http.StatusBadRequest, fmt.Sprintf("invalid base64 attachment for %s", version))
			return
		}
		if int64(len(tgzBytes)) > maxTarballBytes {
			writeNPMError(w, http.StatusRequestEntityTooLarge, "tarball exceeds maximum size")
			return
		}

		sha1Sum := sha1.Sum(tgzBytes)
		shasum := hex.EncodeToString(sha1Sum[:])
		sha512Sum := sha512.Sum512(tgzBytes)
		integrity := "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum[:])

		tarDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeTarball, tgzBytes)
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "npm: push tarball blob", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		tarDesc.Annotations = map[string]string{
			"org.opencontainers.image.title": tarballName,
			AnnotationShasum:                 shasum,
			AnnotationIntegrity:              integrity,
		}

		metaCopy := cloneMap(meta)
		metaCopy["name"] = pkgName
		metaCopy["version"] = version
		distMap := map[string]any{
			"shasum":    shasum,
			"integrity": integrity,
		}
		if existingDist, ok := metaCopy["dist"].(map[string]any); ok {
			for k, v := range existingDist {
				distMap[k] = v
			}
			distMap["shasum"] = shasum
			distMap["integrity"] = integrity
		}
		delete(distMap, "tarball") // rewritten dynamically on GET
		metaCopy["dist"] = distMap

		verConfigBytes, err := json.Marshal(metaCopy)
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeVersion, verConfigBytes)
		if err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "npm: push version config", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		descText := payload.Description
		if s, ok := metaCopy["description"].(string); ok && s != "" {
			descText = s
		}
		ann := map[string]string{
			"org.opencontainers.image.title":   pkgName,
			"org.opencontainers.image.version": version,
			"org.opencontainers.image.created": now.Format(time.RFC3339),
			AnnotationPackage:                  pkgName,
			AnnotationVersion:                  version,
			AnnotationTarball:                  tarballName,
			AnnotationShasum:                   shasum,
			AnnotationIntegrity:                integrity,
		}
		if descText != "" {
			ann["org.opencontainers.image.description"] = descText
		}

		verManifest := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Layers:        []oci.Descriptor{tarDesc},
			Annotations:   ann,
		}
		verManifestBytes, err := json.Marshal(verManifest)
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		if _, err := h.deps.Registry.PushManifest(r.Context(), repo, verManifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
			Tags: []string{tag},
		}); err != nil {
			h.deps.Logger.ErrorContext(r.Context(), "npm: push version manifest", "repo", repo, "version", version, "error", err)
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		published[version] = indexedVersionEntry{
			Metadata:  metaCopy,
			Tarball:   tarballName,
			Digest:    tarDesc.Digest,
			Size:      tarDesc.Size,
			Shasum:    shasum,
			Integrity: integrity,
		}
	}

	// Atomically merge published versions and dist-tags into _index via IfMatch CAS.
	err = h.updateIndex(r.Context(), repo, pkgName, func(idx *packageIndex) error {
		nowStr := now.Format(time.RFC3339Nano)
		if idx.Time == nil {
			idx.Time = make(map[string]string)
		}
		if idx.Time["created"] == "" {
			idx.Time["created"] = nowStr
		}
		idx.Time["modified"] = nowStr
		if payload.Description != "" {
			idx.Description = payload.Description
		}
		if payload.Readme != "" {
			idx.Readme = payload.Readme
		}
		if idx.Versions == nil {
			idx.Versions = make(map[string]indexedVersionEntry)
		}
		for v, entry := range published {
			idx.Versions[v] = entry
			idx.Time[v] = nowStr
			if idx.Description == "" {
				if d, ok := entry.Metadata["description"].(string); ok {
					idx.Description = d
				}
			}
		}
		if idx.DistTags == nil {
			idx.DistTags = make(map[string]string)
		}
		for dt, targetVer := range payload.DistTags {
			if dt != "" && targetVer != "" {
				idx.DistTags[dt] = targetVer
			}
		}
		return nil
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: update _index", "repo", repo, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": pkgName})
}

func selectAttachment(pkgName, version string, attachments map[string]publishAttachment) (string, publishAttachment, bool) {
	shortName := pkgName
	if _, unscoped, ok := strings.Cut(pkgName, "/"); ok {
		shortName = unscoped
	}
	wantFilename := fmt.Sprintf("%s-%s.tgz", shortName, version)
	// Try exact matches first: "<pkg>-<ver>.tgz" or "<short>-<ver>.tgz".
	for _, candidate := range []string{fmt.Sprintf("%s-%s.tgz", pkgName, version), wantFilename} {
		if att, ok := attachments[candidate]; ok {
			return wantFilename, att, true
		}
	}
	if len(attachments) == 1 {
		for _, att := range attachments {
			return wantFilename, att, true
		}
	}
	return "", publishAttachment{}, false
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (h *handler) loadIndex(ctx context.Context, reg oci.Registry, repo string) (*packageIndex, oci.Digest, error) {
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
		return nil, "", fmt.Errorf("corrupt npm _index manifest")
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
	var idx packageIndex
	if err := json.Unmarshal(indexBytes, &idx); err != nil {
		return nil, "", err
	}
	return &idx, manifestDigest, nil
}

func (h *handler) updateIndex(ctx context.Context, repo, pkgName string, mutate func(*packageIndex) error) error {
	for range maxCASRetries {
		idx, currentDigest, err := h.loadIndex(ctx, h.deps.Registry, repo)
		if err != nil {
			return err
		}
		if idx == nil {
			idx = &packageIndex{
				Name:     pkgName,
				DistTags: make(map[string]string),
				Time:     make(map[string]string),
				Versions: make(map[string]indexedVersionEntry),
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
			"org.opencontainers.image.title": pkgName,
			AnnotationPackage:                pkgName,
		}
		if idx.Description != "" {
			ann["org.opencontainers.image.description"] = idx.Description
		}
		if latest := idx.DistTags["latest"]; latest != "" {
			ann["org.opencontainers.image.version"] = latest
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
	return errors.New("too many concurrent updates to npm package index")
}

func (h *handler) handlePackument(w http.ResponseWriter, r *http.Request, pkgName string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeNPMError); !ok {
		return
	}

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: load local index", "repo", repo, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx == nil || len(idx.Versions) == 0 {
		if u := packages.MatchUpstream(h.upstreams, pkgName); u != nil {
			h.handleUpstreamPackument(w, r, u, pkgName)
			return
		}
		writeNPMError(w, http.StatusNotFound, "package not found")
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	abbreviated := strings.Contains(r.Header.Get("Accept"), "application/vnd.npm.install-v1+json")

	versions := make(map[string]any, len(idx.Versions))
	for ver, entry := range idx.Versions {
		meta := cloneMap(entry.Metadata)
		dist := map[string]any{
			"tarball":   tarballPublicURL(baseURL, h.deps.MountPrefix, pkgName, entry.Tarball),
			"shasum":    entry.Shasum,
			"integrity": entry.Integrity,
		}
		if existing, ok := meta["dist"].(map[string]any); ok {
			for k, v := range existing {
				if k != "tarball" && k != "shasum" && k != "integrity" {
					dist[k] = v
				}
			}
		}
		meta["dist"] = dist
		versions[ver] = meta
	}

	doc := map[string]any{
		"_id":       idx.Name,
		"name":      idx.Name,
		"dist-tags": idx.DistTags,
		"versions":  versions,
	}
	if !abbreviated {
		if idx.Description != "" {
			doc["description"] = idx.Description
		}
		if idx.Readme != "" {
			doc["readme"] = idx.Readme
		}
		if len(idx.Time) > 0 {
			doc["time"] = idx.Time
		}
	} else if mod := idx.Time["modified"]; mod != "" {
		doc["modified"] = mod
	}

	body, err := json.Marshal(doc)
	if err != nil {
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if abbreviated {
		w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func tarballPublicURL(baseURL, mountPrefix, pkgName, filename string) string {
	return fmt.Sprintf("%s%s/%s/-/%s", baseURL, mountPrefix, pkgName, url.PathEscape(filename))
}

func (h *handler) handleTarball(w http.ResponseWriter, r *http.Request, pkgName, filename string) {
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeNPMError); !ok {
		return
	}

	// 1. Check local hosted index first.
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "npm: load local index for tarball", "repo", repo, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if idx != nil {
		for _, entry := range idx.Versions {
			if entry.Tarball == filename && entry.Digest != "" {
				h.serveTarballBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
					MediaType: MediaTypeTarball,
					Digest:    entry.Digest,
					Size:      entry.Size,
				})
				return
			}
		}
	}

	// 2. Fall through to first matching upstream pull-through cache.
	if u := packages.MatchUpstream(h.upstreams, pkgName); u != nil {
		h.handleUpstreamTarball(w, r, u, pkgName, repo, filename)
		return
	}
	writeNPMError(w, http.StatusNotFound, "tarball not found")
}

func (h *handler) serveTarballBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor) {
	w.Header().Set("Cache-Control", "public, immutable, max-age=31536000")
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
			writeNPMError(w, http.StatusNotFound, "tarball not found")
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "npm: get tarball blob", "repo", repo, "digest", desc.Digest, "error", err)
		writeNPMError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer br.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	if desc.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.Copy(w, br)
}

func (h *handler) routeDistTags(w http.ResponseWriter, r *http.Request, rest string) {
	pkgRaw, tagPart, ok := strings.Cut(rest, "/dist-tags")
	if !ok {
		writeNPMError(w, http.StatusNotFound, "not found")
		return
	}
	pkgName, err := unescapePackageName(pkgRaw)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}
	repo, err := RepoForPackage(pkgName)
	if err != nil {
		writeNPMError(w, http.StatusBadRequest, err.Error())
		return
	}

	if tagPart == "" || tagPart == "/" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, writeNPMError); !ok {
			return
		}
		idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		if idx == nil {
			writeNPMError(w, http.StatusNotFound, "package not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(idx.DistTags)
		return
	}

	tagRaw, ok := strings.CutPrefix(tagPart, "/")
	if !ok || tagRaw == "" || strings.Contains(tagRaw, "/") {
		writeNPMError(w, http.StatusBadRequest, "invalid dist-tag")
		return
	}
	distTag, err := url.PathUnescape(tagRaw)
	if err != nil || distTag == "" {
		writeNPMError(w, http.StatusBadRequest, "invalid dist-tag")
		return
	}

	switch r.Method {
	case http.MethodPut:
		if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, writeNPMError); !ok {
			return
		}
		var targetVersion string
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&targetVersion); err != nil || targetVersion == "" {
			writeNPMError(w, http.StatusBadRequest, "dist-tag value must be a JSON string version")
			return
		}
		var notFound bool
		err := h.updateIndex(r.Context(), repo, pkgName, func(idx *packageIndex) error {
			if _, ok := idx.Versions[targetVersion]; !ok {
				notFound = true
				return errors.New("version not found")
			}
			if idx.DistTags == nil {
				idx.DistTags = make(map[string]string)
			}
			idx.DistTags[distTag] = targetVersion
			if idx.Time == nil {
				idx.Time = make(map[string]string)
			}
			idx.Time["modified"] = time.Now().UTC().Format(time.RFC3339Nano)
			return nil
		})
		if notFound {
			writeNPMError(w, http.StatusNotFound, "version not found")
			return
		}
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case http.MethodDelete:
		if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, writeNPMError); !ok {
			return
		}
		if distTag == "latest" {
			writeNPMError(w, http.StatusBadRequest, "cannot delete latest dist-tag")
			return
		}
		var notFound bool
		err := h.updateIndex(r.Context(), repo, pkgName, func(idx *packageIndex) error {
			if len(idx.Versions) == 0 {
				notFound = true
				return errors.New("package not found")
			}
			delete(idx.DistTags, distTag)
			if idx.Time == nil {
				idx.Time = make(map[string]string)
			}
			idx.Time["modified"] = time.Now().UTC().Format(time.RFC3339Nano)
			return nil
		})
		if notFound {
			writeNPMError(w, http.StatusNotFound, "package not found")
			return
		}
		if err != nil {
			writeNPMError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	default:
		w.Header().Set("Allow", "PUT, DELETE")
		writeNPMError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, writeNPMError)
	if !ok {
		return
	}
	q := r.URL.Query()
	text := strings.TrimSpace(q.Get("text"))
	size := 20
	if raw := q.Get("size"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 250 {
			size = n
		}
	}
	from := 0
	if raw := q.Get("from"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			from = n
		}
	}

	type searchPkg struct {
		Name        string `json:"name"`
		Version     string `json:"version,omitempty"`
		Description string `json:"description,omitempty"`
		Date        string `json:"date,omitempty"`
	}
	type searchObj struct {
		Package searchPkg `json:"package"`
	}

	objects := make([]searchObj, 0)
	if h.deps.Catalog != nil {
		for summary, err := range h.deps.Catalog.Catalog(r.Context(), &storage.CatalogParameters{
			ArtifactTypes: []string{ArtifactType},
			Query:         text,
		}) {
			if err != nil {
				h.deps.Logger.ErrorContext(r.Context(), "npm: catalog search", "error", err)
				writeNPMError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			if !principal.Can(summary.Name, auth.ActionPull) {
				continue
			}
			name := summary.Annotations[AnnotationPackage]
			if name == "" {
				var ok bool
				name, ok = PackageFromRepo(summary.Name)
				if !ok {
					continue
				}
			}
			sp := searchPkg{
				Name:        name,
				Version:     summary.Annotations["org.opencontainers.image.version"],
				Description: summary.Annotations["org.opencontainers.image.description"],
			}
			if !summary.UpdatedAt.IsZero() {
				sp.Date = summary.UpdatedAt.UTC().Format(time.RFC3339)
			}
			objects = append(objects, searchObj{Package: sp})
		}
	}

	total := len(objects)
	if from >= len(objects) {
		objects = []searchObj{}
	} else {
		end := from + size
		if end > len(objects) {
			end = len(objects)
		}
		objects = objects[from:end]
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"objects": objects,
		"total":   total,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}
