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
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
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

func (m *Module) Name() string { return ModuleName }

func (m *Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:      deps,
		upstreams: m.upstreams,
		metaCache: packages.TTLCache[string, []byte]{SizeFn: func(b []byte) int64 { return int64(len(b)) }},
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

var mavenSegmentRE = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)

func hasInvalidMavenChars(rel string) bool {
	trimmed := strings.TrimPrefix(rel, "/")
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(strings.TrimSuffix(trimmed, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." || !mavenSegmentRE.MatchString(seg) {
			return true
		}
	}
	return false
}

func parseMavenPath(rel string, allowVersionDir bool) (parsedPath, bool) {
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || strings.HasSuffix(rel, "/") {
		return parsedPath{}, false
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || !mavenSegmentRE.MatchString(seg) {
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
		if hasInvalidMavenChars(rel) {
			http.Error(w, "invalid maven path", http.StatusBadRequest)
			return
		}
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
		if hasInvalidMavenChars(rel) {
			http.Error(w, "invalid maven path", http.StatusBadRequest)
			return
		}
		h.handleDelete(w, r, rel)

	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *handler) readIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	return packages.ReadJSONIndex[PackageIndex](ctx, h.deps.Registry, repo, indexTag)
}

func (h *handler) updateIndex(ctx context.Context, repo, groupID, artifactID string, mutate func(*PackageIndex)) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[PackageIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		Init:            func() *PackageIndex { return &PackageIndex{GroupID: groupID, ArtifactID: artifactID} },
		Annotate: func(idx *PackageIndex) map[string]string {
			return map[string]string{
				AnnotationGroupID:                      idx.GroupID,
				AnnotationArtifactID:                   idx.ArtifactID,
				"org.opencontainers.image.title":       idx.GroupID + ":" + idx.ArtifactID,
				"org.opencontainers.image.version":     idx.Latest,
				"org.opencontainers.image.description": idx.Description,
			}
		},
	}, func(idx *PackageIndex) error {
		mutate(idx)
		return nil
	})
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
	for _, v := range idx.Versions {
		if idx.Latest == "" || packages.CompareVersions(v.Version, idx.Latest) > 0 {
			idx.Latest = v.Version
		}
		if !strings.HasSuffix(v.Version, "-SNAPSHOT") {
			if idx.Release == "" || packages.CompareVersions(v.Version, idx.Release) > 0 {
				idx.Release = v.Version
			}
		}
	}
}
