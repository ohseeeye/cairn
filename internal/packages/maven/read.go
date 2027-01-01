package maven

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleGet(w http.ResponseWriter, r *http.Request, pp parsedPath) {
	repo, err := RepoForCoordinate(pp.groupID, pp.artifactID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	// O(1) version-tag fast path for hosted release artifacts (avoids loading _index JSON).
	if !isCached && pp.kind == kindArtifactFile && !strings.HasSuffix(pp.version, "-SNAPSHOT") {
		if m, _, err := packages.ReadManifest(r.Context(), h.deps.Registry, repo, packages.EncodeCacheTag("v", pp.version)); err == nil {
			for _, layer := range m.Layers {
				if layer.Digest == "" || layer.Annotations["org.opencontainers.image.title"] != pp.filename {
					continue
				}
				if pp.checksumAlgo != "" {
					var sum string
					switch pp.checksumAlgo {
					case "md5":
						sum = layer.Annotations[annotationFileMD5]
					case "sha1":
						sum = layer.Annotations[annotationFileSHA1]
					case "sha256":
						sum = layer.Digest.Encoded()
					case "sha512":
						sum = layer.Annotations[annotationFileSHA512]
					}
					if sum != "" {
						writeText(w, r, sum, "public, max-age=31536000, immutable")
						return
					}
					break
				}
				if served, err := serveBlobFile(w, r, h.deps.Registry, repo, layer, pp.filename, true); err != nil {
					h.deps.Logger.ErrorContext(r.Context(), "maven: serve hosted release artifact", "repo", repo, "file", pp.filename, "error", err)
					http.Error(w, "internal server error", http.StatusInternalServerError)
					return
				} else if served {
					return
				}
			}
		} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) && !errors.Is(err, oci.ErrManifestInvalid) {
			h.deps.Logger.ErrorContext(r.Context(), "maven: read version manifest", "repo", repo, "version", pp.version, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	var hostedIdx *PackageIndex
	if !isCached {
		idx, _, err := h.readIndex(r.Context(), repo)
		if err == nil {
			hostedIdx = idx
		} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.ErrorContext(r.Context(), "maven: load local index", "repo", repo, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	switch pp.kind {
	case kindArtifactMetadata:
		if hostedIdx != nil {
			if len(hostedIdx.Versions) > 0 {
				xmlBytes := buildArtifactMetadataXML(hostedIdx)
				writeBytesOrChecksum(w, r, xmlBytes, "application/xml; charset=utf-8", pp.checksumAlgo, "no-cache")
				return
			}
			http.NotFound(w, r)
			return
		}
		if u := h.matchUpstream(pp.groupID, pp.artifactID); u != nil {
			h.handleUpstreamMetadata(w, r, u, pp)
			return
		}
		http.NotFound(w, r)

	case kindSnapshotMetadata:
		if hostedIdx != nil {
			if v := findVersion(hostedIdx, pp.version); v != nil && len(v.Files) > 0 {
				xmlBytes := buildSnapshotMetadataXML(hostedIdx, v)
				writeBytesOrChecksum(w, r, xmlBytes, "application/xml; charset=utf-8", pp.checksumAlgo, "no-cache")
				return
			}
			http.NotFound(w, r)
			return
		}
		if u := h.matchUpstream(pp.groupID, pp.artifactID); u != nil {
			h.handleUpstreamMetadata(w, r, u, pp)
			return
		}
		http.NotFound(w, r)

	case kindArtifactFile:
		if hostedIdx != nil {
			if fe, ok := findFile(hostedIdx, pp.version, pp.filename); ok {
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
			// Never fall through to public upstreams for a hosted Maven coordinate.
			http.NotFound(w, r)
			return
		}
		if u := h.matchUpstream(pp.groupID, pp.artifactID); u != nil {
			h.handleUpstreamFile(w, r, u, repo, pp)
			return
		}
		http.NotFound(w, r)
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
		packages.WriteText(w, r, computeChecksum(data, algo), cacheControl)
		return
	}
	packages.WriteBytes(w, r, contentType, cacheControl, data)
}

func writeText(w http.ResponseWriter, r *http.Request, body, cacheControl string) {
	packages.WriteText(w, r, body, cacheControl)
}

func serveBlobFile(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, filename string, immutable bool) (bool, error) {
	cc := "no-cache"
	if immutable {
		cc = "public, max-age=31536000, immutable"
	}
	return packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  contentTypeForFilename(filename),
		CacheControl: cc,
	})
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
