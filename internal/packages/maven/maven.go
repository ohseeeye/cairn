// Package maven implements a composable Maven 2 repository (/pkg/maven) backed
// by Cairn's OCI storage, supporting Maven, Gradle, sbt, and Bazel clients for
// Java, Kotlin, Scala, Groovy, Clojure, and Android artifacts.
//
// Endpoints mounted at /pkg/maven:
//   - GET/HEAD /pkg/maven/<group>/<artifact>/maven-metadata.xml[.md5|.sha1|.sha256|.sha512]
//   - GET/HEAD /pkg/maven/<group>/<artifact>/<ver>-SNAPSHOT/maven-metadata.xml[.md5|.sha1|.sha256|.sha512]
//   - GET/HEAD /pkg/maven/<group>/<artifact>/<ver>/<file>[.md5|.sha1|.sha256|.sha512]
//   - PUT      /pkg/maven/<group>/<artifact>/<ver>/<file>[.md5|.sha1|.sha256|.sha512]
//   - PUT      /pkg/maven/<group>/<artifact>/maven-metadata.xml[.md5|.sha1|.sha256|.sha512]
//   - DELETE   /pkg/maven/<group>/<artifact>/<ver>[/<file>]
package maven

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/maven) and OCI repo suffix (<group>/<artifact>/maven).
	ModuleName = "maven"

	// ArtifactType identifies Maven artifact manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.maven.v1"

	// MediaTypeIndex is the config media type for per-artifact _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.maven.index.v1+json"
	// MediaTypeVersion is the config media type for a single version's manifest.
	MediaTypeVersion = "application/vnd.ohseeeye.maven.version.v1+json"
	// MediaTypeFile is the default layer media type for Maven artifact files.
	MediaTypeFile = "application/vnd.ohseeeye.maven.file.v1"

	// AnnotationGroupID stores the Maven groupId (e.g. "com.acme").
	AnnotationGroupID = "org.ohseeeye.maven.group_id"
	// AnnotationArtifactID stores the Maven artifactId (e.g. "my-lib").
	AnnotationArtifactID = "org.ohseeeye.maven.artifact_id"
	// AnnotationVersion stores the Maven version (e.g. "1.2.3").
	AnnotationVersion = "org.ohseeeye.maven.version"

	indexTag             = "_index"
	maxArtifactBytes     = 512 << 20 // 512 MiB
	maxPOMBytes          = 4 << 20   // 4 MiB
	maxMetadataBytes     = 8 << 20   // 8 MiB
	maxChecksumBytes     = 1024
	maxCASRetries        = 10
	annotationFileMD5    = "org.ohseeeye.maven.md5"
	annotationFileSHA1   = "org.ohseeeye.maven.sha1"
	annotationFileSHA512 = "org.ohseeeye.maven.sha512"
)

var coordSegmentRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
var snapshotFileRE = regexp.MustCompile(`-(\d{8}\.\d{6})-(\d+)(?:-([A-Za-z0-9._-]+))?\.([A-Za-z0-9.]+)$`)

// Options configures the Maven package registry module.
type Options struct {
	Upstreams []*packages.Upstream
}

// Module implements [packages.Module] for Maven 2 repositories.
type Module struct {
	upstreams []*packages.Upstream
}

var _ packages.Module = (*Module)(nil)

// New constructs a hosted-only Maven registry module.
func New() *Module { return NewWithOptions(nil) }

// NewWithOptions constructs a Maven module with optional pull-through upstreams.
func NewWithOptions(opts *Options) *Module {
	m := &Module{}
	if opts != nil && len(opts.Upstreams) > 0 {
		m.upstreams = append([]*packages.Upstream(nil), opts.Upstreams...)
	}
	return m
}

func (m *Module) Name() string         { return ModuleName }
func (m *Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:      deps,
		upstreams: m.upstreams,
	}
}

// RepoForCoordinate maps a Maven (groupId, artifactId) pair to its canonical
// OCI repository name ("<groupId>/<artifactId>/maven", lowercased).
func RepoForCoordinate(groupID, artifactID string) (string, error) {
	groupID = strings.TrimSpace(groupID)
	artifactID = strings.TrimSpace(artifactID)
	if groupID == "" || artifactID == "" || strings.Contains(groupID, "/") || strings.Contains(artifactID, "/") {
		return "", fmt.Errorf("invalid maven coordinate %q:%q", groupID, artifactID)
	}
	for _, part := range strings.Split(groupID, ".") {
		if part == "" || !coordSegmentRE.MatchString(part) {
			return "", fmt.Errorf("invalid maven groupId %q", groupID)
		}
	}
	if !coordSegmentRE.MatchString(artifactID) {
		return "", fmt.Errorf("invalid maven artifactId %q", artifactID)
	}
	repo := strings.ToLower(groupID) + "/" + strings.ToLower(artifactID) + "/" + ModuleName
	if !ociref.IsValidRepository(repo) {
		return "", fmt.Errorf("invalid OCI repository for maven coordinate %s:%s", groupID, artifactID)
	}
	return repo, nil
}

// CoordinateFromRepo recovers "groupId:artifactId" from "<groupId>/<artifactId>/maven".
func CoordinateFromRepo(repo string) (groupID, artifactID string, ok bool) {
	base, ok := strings.CutSuffix(repo, "/"+ModuleName)
	if !ok {
		return "", "", false
	}
	g, a, ok := strings.Cut(base, "/")
	if !ok || g == "" || a == "" || strings.Contains(a, "/") {
		return "", "", false
	}
	return g, a, true
}

// POMDependency summarizes one <dependency> entry from a Maven POM.
type POMDependency struct {
	GroupID    string `json:"group_id"`
	ArtifactID string `json:"artifact_id"`
	Version    string `json:"version,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

// FileEntry describes one artifact file stored for a Maven version.
type FileEntry struct {
	Filename   string     `json:"filename"`
	Size       int64      `json:"size"`
	Digest     oci.Digest `json:"digest"`
	MD5        string     `json:"md5"`
	SHA1       string     `json:"sha1"`
	SHA256     string     `json:"sha256"`
	SHA512     string     `json:"sha512"`
	UploadedAt string     `json:"uploaded_at"`
}

// VersionEntry records one Maven version (release or SNAPSHOT) and its files.
type VersionEntry struct {
	Version             string      `json:"version"`
	UpdatedAt           string      `json:"updated_at"`
	SnapshotTimestamp   string      `json:"snapshot_timestamp,omitempty"`
	SnapshotBuildNumber int         `json:"snapshot_build_number,omitempty"`
	Files               []FileEntry `json:"files"`
}

// PackageIndex is persisted in the _index manifest config blob.
type PackageIndex struct {
	GroupID      string          `json:"group_id"`
	ArtifactID   string          `json:"artifact_id"`
	Name         string          `json:"name,omitempty"`
	Description  string          `json:"description,omitempty"`
	URL          string          `json:"url,omitempty"`
	License      string          `json:"license,omitempty"`
	Latest       string          `json:"latest,omitempty"`
	Release      string          `json:"release,omitempty"`
	LastUpdated  string          `json:"last_updated,omitempty"`
	Dependencies []POMDependency `json:"dependencies,omitempty"`
	Versions     []VersionEntry  `json:"versions"`
}

type pathKind int

const (
	kindArtifactFile pathKind = iota + 1
	kindArtifactMetadata
	kindSnapshotMetadata
	kindVersionDir
)

type parsedPath struct {
	kind         pathKind
	groupPath    string // "com/acme"
	groupID      string // "com.acme"
	artifactID   string // "my-lib"
	version      string // "1.2.3" or "1.2.3-SNAPSHOT"
	filename     string // base filename without checksum suffix
	checksumAlgo string // "", "md5", "sha1", "sha256", "sha512"
	rawRel       string // full original relative path
}

func parseMavenPath(rel string, allowVersionDir bool) (parsedPath, bool) {
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || strings.HasSuffix(rel, "/") {
		return parsedPath{}, false
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return parsedPath{}, false
		}
	}

	last := parts[len(parts)-1]
	baseName, algo := stripChecksumSuffix(last)

	if baseName == "maven-metadata.xml" {
		if len(parts) >= 4 && strings.HasSuffix(parts[len(parts)-2], "-SNAPSHOT") {
			gParts := parts[:len(parts)-3]
			return parsedPath{
				kind:         kindSnapshotMetadata,
				groupPath:    strings.Join(gParts, "/"),
				groupID:      strings.Join(gParts, "."),
				artifactID:   parts[len(parts)-3],
				version:      parts[len(parts)-2],
				filename:     baseName,
				checksumAlgo: algo,
				rawRel:       rel,
			}, true
		}
		if len(parts) >= 3 {
			gParts := parts[:len(parts)-2]
			return parsedPath{
				kind:         kindArtifactMetadata,
				groupPath:    strings.Join(gParts, "/"),
				groupID:      strings.Join(gParts, "."),
				artifactID:   parts[len(parts)-2],
				filename:     baseName,
				checksumAlgo: algo,
				rawRel:       rel,
			}, true
		}
		return parsedPath{}, false
	}

	if allowVersionDir && len(parts) >= 3 && algo == "" {
		// Distinguish DELETE /<group>/<artifact>/<ver> from DELETE /<group>/<artifact>/<ver>/<file>.
		// Maven artifact files conventionally start with "<artifactId>-" (or end in known artifact extensions).
		if len(parts) == 3 || (!strings.HasPrefix(baseName, parts[len(parts)-3]+"-") && !hasArtifactExt(baseName)) {
			gParts := parts[:len(parts)-2]
			return parsedPath{
				kind:       kindVersionDir,
				groupPath:  strings.Join(gParts, "/"),
				groupID:    strings.Join(gParts, "."),
				artifactID: parts[len(parts)-2],
				version:    parts[len(parts)-1],
				rawRel:     rel,
			}, true
		}
	}

	if len(parts) >= 4 {
		gParts := parts[:len(parts)-3]
		return parsedPath{
			kind:         kindArtifactFile,
			groupPath:    strings.Join(gParts, "/"),
			groupID:      strings.Join(gParts, "."),
			artifactID:   parts[len(parts)-3],
			version:      parts[len(parts)-2],
			filename:     baseName,
			checksumAlgo: algo,
			rawRel:       rel,
		}, true
	}

	return parsedPath{}, false
}

func hasArtifactExt(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".jar", ".pom", ".war", ".aar", ".ear", ".zip", ".module", ".asc", ".xml", ".json", ".tar.gz", ".tgz"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func stripChecksumSuffix(name string) (base, algo string) {
	for _, ext := range []string{".md5", ".sha1", ".sha256", ".sha512"} {
		if b, ok := strings.CutSuffix(name, ext); ok && b != "" {
			return b, strings.TrimPrefix(ext, ".")
		}
	}
	return name, ""
}

type handler struct {
	deps      packages.Deps
	upstreams []*packages.Upstream
	metaCache packages.TTLCache[string, []byte]
	fileSF    packages.Singleflight[string, oci.Descriptor]
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, h.deps.MountPrefix)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if _, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil); !ok {
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "Cairn Maven 2 repository\n")
			}
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		pp, ok := parseMavenPath(rel, false)
		if !ok {
			http.NotFound(w, r)
			return
		}
		h.handleGet(w, r, pp)

	case http.MethodPut:
		pp, ok := parseMavenPath(rel, false)
		if !ok {
			http.Error(w, "invalid maven path", http.StatusBadRequest)
			return
		}
		h.handlePut(w, r, pp)

	case http.MethodDelete:
		h.handleDelete(w, r, rel)

	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *handler) handlePut(w http.ResponseWriter, r *http.Request, pp parsedPath) {
	repo, err := RepoForCoordinate(pp.groupID, pp.artifactID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPush, nil); !ok {
		return
	}

	// Client-uploaded maven-metadata.xml (and its checksums) are accepted as safe
	// no-ops because Cairn synthesizes metadata authoritatively from _index.
	if pp.kind == kindArtifactMetadata || pp.kind == kindSnapshotMetadata {
		if pp.kind == kindSnapshotMetadata && pp.checksumAlgo == "" {
			// Best-effort capture snapshot timestamp/buildNumber if client sent it.
			if raw, err := io.ReadAll(io.LimitReader(r.Body, maxMetadataBytes)); err == nil && len(raw) > 0 {
				ts, bn := parseSnapshotMetadataXML(raw)
				if ts != "" {
					_ = h.updateIndex(r.Context(), repo, pp.groupID, pp.artifactID, func(idx *PackageIndex) {
						v := findOrAddVersion(idx, pp.version)
						v.SnapshotTimestamp = ts
						if bn > 0 {
							v.SnapshotBuildNumber = bn
						}
					})
				}
			}
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxMetadataBytes))
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// Sidecar checksum PUT (.md5 / .sha1 / .sha256 / .sha512): verify against stored file hash.
	if pp.checksumAlgo != "" {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxChecksumBytes+1))
		if err != nil || len(raw) > maxChecksumBytes {
			http.Error(w, "invalid checksum payload", http.StatusBadRequest)
			return
		}
		fields := strings.Fields(string(raw))
		if len(fields) == 0 {
			http.Error(w, "empty checksum", http.StatusBadRequest)
			return
		}
		want := strings.ToLower(fields[0])
		if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
			if fe, ok := findFile(idx, pp.version, pp.filename); ok {
				got := checksumForEntry(fe, pp.checksumAlgo)
				if got != "" && got != want {
					http.Error(w, fmt.Sprintf("%s checksum mismatch: got %s, uploaded %s", pp.checksumAlgo, got, want), http.StatusBadRequest)
					return
				}
			}
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// Stream artifact file directly into OCI blob store, computing all 4 Maven checksums on the fly.
	streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, repo, r.Body, packages.StreamOptions{
		MaxBytes:      maxArtifactBytes,
		MediaType:     layerMediaType(pp.filename),
		ComputeMD5:    true,
		ComputeSHA1:   true,
		ComputeSHA512: true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "artifact exceeds size limit", http.StatusRequestEntityTooLarge)
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "maven: stream artifact", "repo", repo, "file", pp.filename, "error", err)
		http.Error(w, "failed to store artifact", http.StatusInternalServerError)
		return
	}

	sha512Hex := hex.EncodeToString(streamed.SHA512)
	now := time.Now().UTC()
	fe := FileEntry{
		Filename:   pp.filename,
		Size:       streamed.Size,
		Digest:     streamed.Descriptor.Digest,
		MD5:        streamed.MD5,
		SHA1:       streamed.SHA1,
		SHA256:     streamed.SHA256,
		SHA512:     sha512Hex,
		UploadedAt: now.Format(time.RFC3339),
	}

	// Extract POM metadata if this upload is a .pom file.
	var pomInfo *POMInfo
	if strings.HasSuffix(strings.ToLower(pp.filename), ".pom") && streamed.Size <= maxPOMBytes {
		if br, err := h.deps.Registry.GetBlob(r.Context(), repo, fe.Digest); err == nil {
			pomBytes, readErr := io.ReadAll(io.LimitReader(br, maxPOMBytes))
			_ = br.Close()
			if readErr == nil {
				pomInfo = ParsePOM(pomBytes)
			}
		}
	}

	// Accumulate layer into the per-version OCI manifest (CAS).
	layerDesc := streamed.Descriptor
	layerDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": pp.filename,
		annotationFileMD5:                fe.MD5,
		annotationFileSHA1:               fe.SHA1,
		annotationFileSHA512:             fe.SHA512,
	}
	if err := upsertVersionLayer(r.Context(), h.deps.Registry, repo, pp.groupID, pp.artifactID, pp.version, layerDesc); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "maven: update version manifest", "repo", repo, "version", pp.version, "error", err)
		http.Error(w, "failed to commit version manifest", http.StatusInternalServerError)
		return
	}

	// Update per-artifact _index via CAS.
	if err := h.updateIndex(r.Context(), repo, pp.groupID, pp.artifactID, func(idx *PackageIndex) {
		idx.GroupID = pp.groupID
		idx.ArtifactID = pp.artifactID
		idx.LastUpdated = now.Format("20060102150405")
		if pomInfo != nil {
			if pomInfo.Name != "" {
				idx.Name = pomInfo.Name
			}
			if pomInfo.Description != "" {
				idx.Description = pomInfo.Description
			}
			if pomInfo.URL != "" {
				idx.URL = pomInfo.URL
			}
			if pomInfo.License != "" {
				idx.License = pomInfo.License
			}
			if len(pomInfo.Dependencies) > 0 {
				idx.Dependencies = pomInfo.Dependencies
			}
		}
		v := findOrAddVersion(idx, pp.version)
		v.UpdatedAt = now.Format(time.RFC3339)
		if strings.HasSuffix(pp.version, "-SNAPSHOT") {
			if m := snapshotFileRE.FindStringSubmatch(pp.filename); len(m) >= 3 {
				v.SnapshotTimestamp = m[1]
				if bn, err := strconv.Atoi(m[2]); err == nil {
					v.SnapshotBuildNumber = bn
				}
			}
		}
		replaced := false
		for i := range v.Files {
			if v.Files[i].Filename == fe.Filename {
				v.Files[i] = fe
				replaced = true
				break
			}
		}
		if !replaced {
			v.Files = append(v.Files, fe)
		}
		recomputeLatestRelease(idx)
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "maven: update index", "repo", repo, "error", err)
		http.Error(w, "failed to update package index", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
}

func (h *handler) handleGet(w http.ResponseWriter, r *http.Request, pp parsedPath) {
	repo, err := RepoForCoordinate(pp.groupID, pp.artifactID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCached(repo)

	switch pp.kind {
	case kindArtifactMetadata:
		if !isCached {
			if idx, _, err := h.readIndex(r.Context(), repo); err == nil && len(idx.Versions) > 0 {
				xmlBytes := buildArtifactMetadataXML(idx)
				writeBytesOrChecksum(w, r, xmlBytes, "application/xml; charset=utf-8", pp.checksumAlgo, "no-cache")
				return
			}
		}
		if u := h.matchUpstream(pp.groupID, pp.artifactID); u != nil {
			h.handleUpstreamMetadata(w, r, u, pp)
			return
		}
		http.NotFound(w, r)

	case kindSnapshotMetadata:
		if !isCached {
			if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
				if v := findVersion(idx, pp.version); v != nil && len(v.Files) > 0 {
					xmlBytes := buildSnapshotMetadataXML(idx, v)
					writeBytesOrChecksum(w, r, xmlBytes, "application/xml; charset=utf-8", pp.checksumAlgo, "no-cache")
					return
				}
			}
		}
		if u := h.matchUpstream(pp.groupID, pp.artifactID); u != nil {
			h.handleUpstreamMetadata(w, r, u, pp)
			return
		}
		http.NotFound(w, r)

	case kindArtifactFile:
		if !isCached {
			if idx, _, err := h.readIndex(r.Context(), repo); err == nil {
				if fe, ok := findFile(idx, pp.version, pp.filename); ok {
					if pp.checksumAlgo != "" {
						sum := checksumForEntry(fe, pp.checksumAlgo)
						writeText(w, r, sum, "public, max-age=31536000, immutable")
						return
					}
					if served, err := serveBlobFile(w, r, h.deps.Registry, repo, oci.Descriptor{Digest: fe.Digest, Size: fe.Size}, pp.filename, !strings.HasSuffix(pp.version, "-SNAPSHOT")); err != nil {
						h.deps.Logger.ErrorContext(r.Context(), "maven: serve hosted artifact", "repo", repo, "file", pp.filename, "error", err)
						http.Error(w, "internal server error", http.StatusInternalServerError)
						return
					} else if served {
						return
					}
				}
			}
		}
		if u := h.matchUpstream(pp.groupID, pp.artifactID); u != nil {
			h.handleUpstreamFile(w, r, u, repo, pp)
			return
		}
		http.NotFound(w, r)
	}
}

func (h *handler) handleDelete(w http.ResponseWriter, r *http.Request, rel string) {
	pp, ok := parseMavenPath(rel, true)
	if !ok {
		http.NotFound(w, r)
		return
	}
	repo, err := RepoForCoordinate(pp.groupID, pp.artifactID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionDelete, nil); !ok {
		return
	}

	deleted := false
	versionEmpty := false
	if err := h.updateIndex(r.Context(), repo, pp.groupID, pp.artifactID, func(idx *PackageIndex) {
		for i := range idx.Versions {
			if idx.Versions[i].Version != pp.version {
				continue
			}
			if pp.kind == kindVersionDir {
				deleted = true
				versionEmpty = true
				idx.Versions = append(idx.Versions[:i], idx.Versions[i+1:]...)
				break
			}
			kept := idx.Versions[i].Files[:0]
			for _, f := range idx.Versions[i].Files {
				if f.Filename == pp.filename {
					deleted = true
					continue
				}
				kept = append(kept, f)
			}
			idx.Versions[i].Files = kept
			if len(kept) == 0 {
				versionEmpty = true
				idx.Versions = append(idx.Versions[:i], idx.Versions[i+1:]...)
			}
			break
		}
		recomputeLatestRelease(idx)
	}); err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to update index", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	if versionEmpty {
		_ = h.deps.Registry.DeleteTag(r.Context(), repo, packages.EncodeTag(pp.version))
	} else if pp.kind == kindArtifactFile {
		_ = removeVersionLayer(r.Context(), h.deps.Registry, repo, pp.groupID, pp.artifactID, pp.version, pp.filename)
	}
	w.WriteHeader(http.StatusNoContent)
}

func removeVersionLayer(ctx context.Context, reg oci.Registry, repo, groupID, artifactID, version, filename string) error {
	tag := packages.EncodeTag(version)
	for range maxCASRetries {
		mr, err := reg.GetTag(ctx, repo, tag)
		if err != nil {
			return err
		}
		prevDigest := mr.Descriptor().Digest
		raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
		_ = mr.Close()
		if readErr != nil {
			return readErr
		}
		var cur oci.IndexOrManifest
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		kept := make([]oci.Descriptor, 0, len(cur.Layers))
		for _, l := range cur.Layers {
			if l.Annotations["org.opencontainers.image.title"] == filename {
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) == len(cur.Layers) {
			return nil
		}
		cur.Layers = kept
		mBytes, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		_, err = reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
			Tags:    []string{tag},
			IfMatch: `"` + string(prevDigest) + `"`,
		})
		if errors.Is(err, oci.ErrManifestInvalid) {
			continue
		}
		return err
	}
	return nil
}

func upsertVersionLayer(ctx context.Context, reg oci.Registry, repo, groupID, artifactID, version string, layer oci.Descriptor) error {
	tag := packages.EncodeTag(version)
	filename := layer.Annotations["org.opencontainers.image.title"]
	var lastErr error
	for range maxCASRetries {
		var (
			layers     []oci.Descriptor
			prevDigest oci.Digest
		)
		if mr, err := reg.GetTag(ctx, repo, tag); err == nil {
			prevDigest = mr.Descriptor().Digest
			raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
			_ = mr.Close()
			if readErr == nil {
				var cur oci.IndexOrManifest
				if json.Unmarshal(raw, &cur) == nil {
					layers = cur.Layers
				}
			}
		}
		replaced := false
		for i := range layers {
			if layers[i].Annotations["org.opencontainers.image.title"] == filename {
				layers[i] = layer
				replaced = true
				break
			}
		}
		if !replaced {
			layers = append(layers, layer)
		}

		cfgBytes, err := json.Marshal(map[string]any{
			"group_id":    groupID,
			"artifact_id": artifactID,
			"version":     version,
			"files":       len(layers),
		})
		if err != nil {
			return err
		}
		cfgSum := sha256.Sum256(cfgBytes)
		cfgDesc := oci.Descriptor{
			MediaType: MediaTypeVersion,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := reg.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}

		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Layers:        layers,
			Annotations: map[string]string{
				AnnotationGroupID:                  groupID,
				AnnotationArtifactID:               artifactID,
				AnnotationVersion:                  version,
				"org.opencontainers.image.title":   groupID + ":" + artifactID,
				"org.opencontainers.image.version": version,
			},
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{tag}}
		if prevDigest != "" {
			params.IfMatch = `"` + string(prevDigest) + `"`
		}
		if _, err := reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, params); err != nil {
			if errors.Is(err, oci.ErrManifestInvalid) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("version manifest CAS conflict after %d retries: %w", maxCASRetries, lastErr)
}

func (h *handler) readIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	mr, err := h.deps.Registry.GetTag(ctx, repo, indexTag)
	if err != nil {
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Config == nil {
		return nil, "", oci.ErrManifestInvalid
	}
	br, err := h.deps.Registry.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := io.ReadAll(io.LimitReader(br, 16<<20))
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx PackageIndex
	if err := json.Unmarshal(cfgRaw, &idx); err != nil {
		return nil, "", err
	}
	return &idx, desc.Digest, nil
}

func (h *handler) updateIndex(ctx context.Context, repo, groupID, artifactID string, mutate func(*PackageIndex)) error {
	var lastErr error
	for range maxCASRetries {
		idx, prevDigest, err := h.readIndex(ctx, repo)
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
				idx = &PackageIndex{GroupID: groupID, ArtifactID: artifactID}
				prevDigest = ""
			} else {
				return err
			}
		}
		mutate(idx)
		cfgBytes, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgSum := sha256.Sum256(cfgBytes)
		cfgDesc := oci.Descriptor{
			MediaType: MediaTypeIndex,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := h.deps.Registry.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Annotations: map[string]string{
				AnnotationGroupID:                      idx.GroupID,
				AnnotationArtifactID:                   idx.ArtifactID,
				"org.opencontainers.image.title":       idx.GroupID + ":" + idx.ArtifactID,
				"org.opencontainers.image.version":     idx.Latest,
				"org.opencontainers.image.description": idx.Description,
			},
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{indexTag}}
		if prevDigest != "" {
			params.IfMatch = `"` + string(prevDigest) + `"`
		}
		if _, err := h.deps.Registry.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, params); err != nil {
			if errors.Is(err, oci.ErrManifestInvalid) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("index CAS conflict after %d retries: %w", maxCASRetries, lastErr)
}

func findVersion(idx *PackageIndex, ver string) *VersionEntry {
	for i := range idx.Versions {
		if idx.Versions[i].Version == ver {
			return &idx.Versions[i]
		}
	}
	return nil
}

func findOrAddVersion(idx *PackageIndex, ver string) *VersionEntry {
	if v := findVersion(idx, ver); v != nil {
		return v
	}
	idx.Versions = append(idx.Versions, VersionEntry{Version: ver})
	return &idx.Versions[len(idx.Versions)-1]
}

func findFile(idx *PackageIndex, ver, filename string) (FileEntry, bool) {
	v := findVersion(idx, ver)
	if v == nil {
		return FileEntry{}, false
	}
	for _, f := range v.Files {
		if f.Filename == filename {
			return f, true
		}
	}
	return FileEntry{}, false
}

func recomputeLatestRelease(idx *PackageIndex) {
	idx.Latest = ""
	idx.Release = ""
	if len(idx.Versions) == 0 {
		return
	}
	idx.Latest = idx.Versions[len(idx.Versions)-1].Version
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		if !strings.HasSuffix(idx.Versions[i].Version, "-SNAPSHOT") {
			idx.Release = idx.Versions[i].Version
			break
		}
	}
}

func checksumForEntry(fe FileEntry, algo string) string {
	switch algo {
	case "md5":
		return fe.MD5
	case "sha1":
		return fe.SHA1
	case "sha256":
		return fe.SHA256
	case "sha512":
		return fe.SHA512
	default:
		return ""
	}
}

func computeChecksum(data []byte, algo string) string {
	switch algo {
	case "md5":
		s := md5.Sum(data)
		return hex.EncodeToString(s[:])
	case "sha1":
		s := sha1.Sum(data)
		return hex.EncodeToString(s[:])
	case "sha256":
		s := sha256.Sum256(data)
		return hex.EncodeToString(s[:])
	case "sha512":
		s := sha512.Sum512(data)
		return hex.EncodeToString(s[:])
	default:
		return ""
	}
}

func writeBytesOrChecksum(w http.ResponseWriter, r *http.Request, data []byte, contentType, algo, cacheControl string) {
	if algo != "" {
		writeText(w, r, computeChecksum(data, algo), cacheControl)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data)
}

func writeText(w http.ResponseWriter, r *http.Request, body, cacheControl string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, body)
}

func serveBlobFile(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, filename string, immutable bool) (bool, error) {
	if rd, ok := reg.(ociserver.Redirecter); ok {
		if redirected, target, err := rd.Redirect(r, desc, repo); err == nil && redirected && target != "" {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return true, nil
		}
	}
	br, err := reg.GetBlob(r.Context(), repo, desc.Digest)
	if err != nil {
		if errors.Is(err, oci.ErrBlobUnknown) || errors.Is(err, oci.ErrNameUnknown) {
			return false, nil
		}
		return false, err
	}
	defer br.Close()

	ct := contentTypeForFilename(filename)
	w.Header().Set("Content-Type", ct)
	if immutable {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if desc.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true, nil
	}
	_, _ = io.Copy(w, br)
	return true, nil
}

func layerMediaType(filename string) string {
	switch strings.ToLower(path.Ext(filename)) {
	case ".jar", ".war", ".aar", ".zip":
		return "application/java-archive"
	case ".pom", ".xml":
		return "application/xml"
	case ".module", ".json":
		return "application/json"
	case ".asc":
		return "application/pgp-signature"
	default:
		return MediaTypeFile
	}
}

func contentTypeForFilename(filename string) string {
	switch strings.ToLower(path.Ext(filename)) {
	case ".pom", ".xml":
		return "application/xml; charset=utf-8"
	case ".jar", ".war", ".aar":
		return "application/java-archive"
	case ".module", ".json":
		return "application/json"
	case ".asc":
		return "text/plain; charset=utf-8"
	default:
		if ct := mime.TypeByExtension(path.Ext(filename)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

// --- XML Metadata & POM Helpers ---

type artifactMetadataXML struct {
	XMLName    xml.Name `xml:"metadata"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Versioning struct {
		Latest      string   `xml:"latest,omitempty"`
		Release     string   `xml:"release,omitempty"`
		Versions    []string `xml:"versions>version"`
		LastUpdated string   `xml:"lastUpdated,omitempty"`
	} `xml:"versioning"`
}

func buildArtifactMetadataXML(idx *PackageIndex) []byte {
	var doc artifactMetadataXML
	doc.GroupID = idx.GroupID
	doc.ArtifactID = idx.ArtifactID
	doc.Versioning.Latest = idx.Latest
	doc.Versioning.Release = idx.Release
	doc.Versioning.LastUpdated = idx.LastUpdated
	for _, v := range idx.Versions {
		doc.Versioning.Versions = append(doc.Versioning.Versions, v.Version)
	}
	out, _ := xml.MarshalIndent(doc, "", "  ")
	return append([]byte(xml.Header), append(out, '\n')...)
}

type snapshotVersionXML struct {
	Classifier string `xml:"classifier,omitempty"`
	Extension  string `xml:"extension"`
	Value      string `xml:"value"`
	Updated    string `xml:"updated"`
}

type snapshotMetadataXML struct {
	XMLName    xml.Name `xml:"metadata"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Version    string   `xml:"version"`
	Versioning struct {
		Snapshot *struct {
			Timestamp   string `xml:"timestamp"`
			BuildNumber int    `xml:"buildNumber"`
		} `xml:"snapshot,omitempty"`
		LastUpdated      string               `xml:"lastUpdated,omitempty"`
		SnapshotVersions []snapshotVersionXML `xml:"snapshotVersions>snapshotVersion"`
	} `xml:"versioning"`
}

func buildSnapshotMetadataXML(idx *PackageIndex, v *VersionEntry) []byte {
	var doc snapshotMetadataXML
	doc.GroupID = idx.GroupID
	doc.ArtifactID = idx.ArtifactID
	doc.Version = v.Version
	updated := strings.ReplaceAll(v.SnapshotTimestamp, ".", "")
	if updated == "" {
		updated = idx.LastUpdated
	}
	doc.Versioning.LastUpdated = updated
	if v.SnapshotTimestamp != "" {
		bn := v.SnapshotBuildNumber
		if bn <= 0 {
			bn = 1
		}
		doc.Versioning.Snapshot = &struct {
			Timestamp   string `xml:"timestamp"`
			BuildNumber int    `xml:"buildNumber"`
		}{Timestamp: v.SnapshotTimestamp, BuildNumber: bn}
	}
	baseVer := strings.TrimSuffix(v.Version, "-SNAPSHOT")
	seen := make(map[string]snapshotVersionXML)
	for _, f := range v.Files {
		m := snapshotFileRE.FindStringSubmatch(f.Filename)
		if len(m) < 5 {
			continue
		}
		ts, bn, classifier, ext := m[1], m[2], m[3], m[4]
		key := classifier + "\x00" + ext
		seen[key] = snapshotVersionXML{
			Classifier: classifier,
			Extension:  ext,
			Value:      baseVer + "-" + ts + "-" + bn,
			Updated:    strings.ReplaceAll(ts, ".", ""),
		}
	}
	var keys []string
	for k := range seen {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		doc.Versioning.SnapshotVersions = append(doc.Versioning.SnapshotVersions, seen[k])
	}
	out, _ := xml.MarshalIndent(doc, "", "  ")
	return append([]byte(xml.Header), append(out, '\n')...)
}

func parseSnapshotMetadataXML(raw []byte) (timestamp string, buildNumber int) {
	var doc struct {
		Versioning struct {
			Snapshot struct {
				Timestamp   string `xml:"timestamp"`
				BuildNumber int    `xml:"buildNumber"`
			} `xml:"snapshot"`
		} `xml:"versioning"`
	}
	if xml.Unmarshal(raw, &doc) != nil {
		return "", 0
	}
	return strings.TrimSpace(doc.Versioning.Snapshot.Timestamp), doc.Versioning.Snapshot.BuildNumber
}

// POMInfo holds summary metadata extracted from a Maven .pom file.
type POMInfo struct {
	Name         string
	Description  string
	URL          string
	License      string
	Dependencies []POMDependency
}

// ParsePOM extracts display metadata and dependencies from raw POM XML bytes.
func ParsePOM(raw []byte) *POMInfo {
	var doc struct {
		Name        string `xml:"name"`
		Description string `xml:"description"`
		URL         string `xml:"url"`
		Licenses    []struct {
			Name string `xml:"name"`
		} `xml:"licenses>license"`
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
			Scope      string `xml:"scope"`
		} `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	out := &POMInfo{
		Name:        strings.TrimSpace(doc.Name),
		Description: strings.TrimSpace(doc.Description),
		URL:         strings.TrimSpace(doc.URL),
	}
	if len(doc.Licenses) > 0 {
		out.License = strings.TrimSpace(doc.Licenses[0].Name)
	}
	for _, d := range doc.Dependencies {
		g := strings.TrimSpace(d.GroupID)
		a := strings.TrimSpace(d.ArtifactID)
		if g == "" || a == "" {
			continue
		}
		out.Dependencies = append(out.Dependencies, POMDependency{
			GroupID:    g,
			ArtifactID: a,
			Version:    strings.TrimSpace(d.Version),
			Scope:      strings.TrimSpace(d.Scope),
		})
	}
	return out
}
