package apt

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/oci"
)

// PackageBinaryEntry records one binary .deb release inside a package's _index.
type PackageBinaryEntry struct {
	Dist         string     `json:"dist"`
	Component    string     `json:"component"`
	Package      string     `json:"package"`
	Version      string     `json:"version"`
	Architecture string     `json:"architecture"`
	Filename     string     `json:"filename"`
	Digest       oci.Digest `json:"digest"`
	Size         int64      `json:"size"`
	SHA256       string     `json:"sha256"`
	SHA1         string     `json:"sha1"`
	MD5          string     `json:"md5"`
	Maintainer   string     `json:"maintainer,omitempty"`
	Description  string     `json:"description,omitempty"`
	Section      string     `json:"section,omitempty"`
	UploadedAt   string     `json:"uploaded_at,omitempty"`
}

// PackageSourceFile records one file (.dsc or tarball) belonging to a source release.
type PackageSourceFile struct {
	Filename string     `json:"filename"`
	Digest   oci.Digest `json:"digest"`
	Size     int64      `json:"size"`
	SHA256   string     `json:"sha256"`
	SHA1     string     `json:"sha1"`
	MD5      string     `json:"md5"`
}

// PackageSourceEntry records one deb-src release inside a package's _index.
type PackageSourceEntry struct {
	Dist       string              `json:"dist"`
	Component  string              `json:"component"`
	Source     string              `json:"source"`
	Version    string              `json:"version"`
	Binary     string              `json:"binary,omitempty"`
	Maintainer string              `json:"maintainer,omitempty"`
	DSCFile    string              `json:"dsc_file"`
	Files      []PackageSourceFile `json:"files"`
	UploadedAt string              `json:"uploaded_at,omitempty"`
}

// PackageIndex is persisted in <pkg>/apt:_index config JSON for UI display and
// O(1) pool file lookup.
type PackageIndex struct {
	Name        string               `json:"name"`
	Description string               `json:"description,omitempty"`
	Latest      string               `json:"latest,omitempty"`
	Binaries    []PackageBinaryEntry `json:"binaries,omitempty"`
	Sources     []PackageSourceEntry `json:"sources,omitempty"`
}

// DistBinaryEntry stores full RFC-822 metadata for one binary package in a dist.
type DistBinaryEntry struct {
	Component    string         `json:"component"`
	Package      string         `json:"package"`
	Version      string         `json:"version"`
	Architecture string         `json:"architecture"`
	Filename     string         `json:"filename"`
	PoolPath     string         `json:"pool_path"`
	Size         int64          `json:"size"`
	SHA256       string         `json:"sha256"`
	SHA1         string         `json:"sha1"`
	MD5          string         `json:"md5"`
	Fields       []ControlField `json:"fields"`
}

// DistSourceEntry stores full RFC-822 metadata for one source package in a dist.
type DistSourceEntry struct {
	Component string              `json:"component"`
	Source    string              `json:"source"`
	Version   string              `json:"version"`
	Directory string              `json:"directory"`
	Files     []PackageSourceFile `json:"files"` // includes .dsc first, then tarballs
	Fields    []ControlField      `json:"fields"`
}

// StagedSourceFile records a tarball uploaded via staged PUT before its .dsc arrives.
type StagedSourceFile struct {
	Component  string     `json:"component"`
	Filename   string     `json:"filename"`
	Digest     oci.Digest `json:"digest"`
	Size       int64      `json:"size"`
	SHA256     string     `json:"sha256"`
	SHA1       string     `json:"sha1"`
	MD5        string     `json:"md5"`
	UploadedAt string     `json:"uploaded_at,omitempty"`
}

// GeneratedIndexFile records one pre-built APT index blob stored in dists/<dist>/apt.
type GeneratedIndexFile struct {
	Path   string     `json:"path"` // relative to dists/<dist>/, e.g. "main/binary-amd64/Packages.gz"
	Digest oci.Digest `json:"digest"`
	Size   int64      `json:"size"`
	SHA256 string     `json:"sha256"`
	SHA1   string     `json:"sha1"`
	MD5    string     `json:"md5"`
}

// DistIndex is persisted in dists/<dist>/apt:_index config JSON.
type DistIndex struct {
	Dist              string                        `json:"dist"`
	Binaries          []DistBinaryEntry             `json:"binaries,omitempty"`
	Sources           []DistSourceEntry             `json:"sources,omitempty"`
	StagedSourceFiles map[string]StagedSourceFile   `json:"staged_source_files,omitempty"`
	Files             map[string]GeneratedIndexFile `json:"files,omitempty"`
}

type renderedFile struct {
	RelPath string
	Data    []byte
	SHA256  string
	SHA1    string
	MD5     string
}

func makeRenderedFile(relPath string, data []byte) renderedFile {
	s256 := sha256.Sum256(data)
	s1 := sha1.Sum(data)
	m5 := md5.Sum(data)
	return renderedFile{
		RelPath: relPath,
		Data:    data,
		SHA256:  hex.EncodeToString(s256[:]),
		SHA1:    hex.EncodeToString(s1[:]),
		MD5:     hex.EncodeToString(m5[:]),
	}
}

func gzipBytes(in []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(in); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// renderDistIndexes builds all Packages, Packages.gz, Sources, Sources.gz,
// Release, Release.gpg, and InRelease payloads for idx.
func renderDistIndexes(idx *DistIndex, origin, label string, signer *Signer) ([]renderedFile, error) {
	if origin == "" {
		origin = "Cairn"
	}
	if label == "" {
		label = "Cairn"
	}

	compSet := make(map[string]bool)
	archSet := make(map[string]bool)
	for _, b := range idx.Binaries {
		compSet[b.Component] = true
		archSet[b.Architecture] = true
	}
	for _, s := range idx.Sources {
		compSet[s.Component] = true
	}

	components := make([]string, 0, len(compSet))
	for c := range compSet {
		components = append(components, c)
	}
	slices.Sort(components)

	archs := make([]string, 0, len(archSet))
	for a := range archSet {
		archs = append(archs, a)
	}
	slices.Sort(archs)
	if len(archs) == 0 && len(components) > 0 {
		archs = []string{"all"}
	}

	var indexFiles []renderedFile
	for _, comp := range components {
		// Binary Packages per architecture (including Architecture: all in every arch).
		for _, arch := range archs {
			var matching []DistBinaryEntry
			for _, b := range idx.Binaries {
				if b.Component != comp {
					continue
				}
				if b.Architecture == arch || b.Architecture == "all" {
					matching = append(matching, b)
				}
			}
			slices.SortFunc(matching, func(a, b DistBinaryEntry) int {
				if c := strings.Compare(a.Package, b.Package); c != 0 {
					return c
				}
				if c := strings.Compare(a.Version, b.Version); c != 0 {
					return c
				}
				return strings.Compare(a.Architecture, b.Architecture)
			})
			pkgBytes := renderPackagesFile(matching)
			relPlain := comp + "/binary-" + arch + "/Packages"
			indexFiles = append(indexFiles, makeRenderedFile(relPlain, pkgBytes))

			gzData, err := gzipBytes(pkgBytes)
			if err != nil {
				return nil, err
			}
			indexFiles = append(indexFiles, makeRenderedFile(relPlain+".gz", gzData))
		}

		// Source index (Sources + Sources.gz) for deb-src.
		var matchingSrc []DistSourceEntry
		for _, s := range idx.Sources {
			if s.Component == comp {
				matchingSrc = append(matchingSrc, s)
			}
		}
		slices.SortFunc(matchingSrc, func(a, b DistSourceEntry) int {
			if c := strings.Compare(a.Source, b.Source); c != 0 {
				return c
			}
			return strings.Compare(a.Version, b.Version)
		})
		srcBytes := renderSourcesFile(matchingSrc)
		relSrc := comp + "/source/Sources"
		indexFiles = append(indexFiles, makeRenderedFile(relSrc, srcBytes))

		srcGZ, err := gzipBytes(srcBytes)
		if err != nil {
			return nil, err
		}
		indexFiles = append(indexFiles, makeRenderedFile(relSrc+".gz", srcGZ))
	}

	slices.SortFunc(indexFiles, func(a, b renderedFile) int {
		return strings.Compare(a.RelPath, b.RelPath)
	})

	releaseBytes := renderReleaseFile(idx.Dist, origin, label, archs, components, indexFiles, time.Now().UTC())
	out := make([]renderedFile, 0, len(indexFiles)+3)
	out = append(out, indexFiles...)
	out = append(out, makeRenderedFile("Release", releaseBytes))

	if signer != nil {
		inRelease, releaseGPG, err := signer.SignRelease(releaseBytes)
		if err != nil {
			return nil, err
		}
		out = append(out, makeRenderedFile("InRelease", inRelease))
		out = append(out, makeRenderedFile("Release.gpg", releaseGPG))
	}
	return out, nil
}

func renderPackagesFile(entries []DistBinaryEntry) []byte {
	var buf bytes.Buffer
	for i, e := range entries {
		if i > 0 {
			buf.WriteByte('\n')
		}
		for _, f := range e.Fields {
			switch strings.ToLower(f.Key) {
			case "filename", "size", "md5sum", "sha1", "sha256":
				continue
			}
			buf.WriteString(f.Key)
			buf.WriteString(": ")
			buf.WriteString(f.Value)
			buf.WriteByte('\n')
		}
		fmt.Fprintf(&buf, "Filename: %s\n", e.PoolPath)
		fmt.Fprintf(&buf, "Size: %d\n", e.Size)
		fmt.Fprintf(&buf, "MD5sum: %s\n", e.MD5)
		fmt.Fprintf(&buf, "SHA1: %s\n", e.SHA1)
		fmt.Fprintf(&buf, "SHA256: %s\n", e.SHA256)
	}
	return buf.Bytes()
}

func renderSourcesFile(entries []DistSourceEntry) []byte {
	var buf bytes.Buffer
	for i, e := range entries {
		if i > 0 {
			buf.WriteByte('\n')
		}
		fmt.Fprintf(&buf, "Package: %s\n", e.Source)
		for _, f := range e.Fields {
			switch strings.ToLower(f.Key) {
			case "source", "package", "directory", "files", "checksums-sha1", "checksums-sha256":
				continue
			}
			buf.WriteString(f.Key)
			buf.WriteString(": ")
			buf.WriteString(f.Value)
			buf.WriteByte('\n')
		}
		fmt.Fprintf(&buf, "Directory: %s\n", e.Directory)
		buf.WriteString("Files:\n")
		for _, f := range e.Files {
			fmt.Fprintf(&buf, " %s %d %s\n", f.MD5, f.Size, f.Filename)
		}
		buf.WriteString("Checksums-Sha1:\n")
		for _, f := range e.Files {
			fmt.Fprintf(&buf, " %s %d %s\n", f.SHA1, f.Size, f.Filename)
		}
		buf.WriteString("Checksums-Sha256:\n")
		for _, f := range e.Files {
			fmt.Fprintf(&buf, " %s %d %s\n", f.SHA256, f.Size, f.Filename)
		}
	}
	return buf.Bytes()
}

func renderReleaseFile(dist, origin, label string, archs, components []string, files []renderedFile, now time.Time) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Origin: %s\n", origin)
	fmt.Fprintf(&buf, "Label: %s\n", label)
	fmt.Fprintf(&buf, "Suite: %s\n", dist)
	fmt.Fprintf(&buf, "Codename: %s\n", dist)
	fmt.Fprintf(&buf, "Date: %s\n", now.UTC().Format("Mon, 02 Jan 2006 15:04:05 UTC"))
	fmt.Fprintf(&buf, "Architectures: %s\n", strings.Join(archs, " "))
	fmt.Fprintf(&buf, "Components: %s\n", strings.Join(components, " "))
	buf.WriteString("MD5Sum:\n")
	for _, f := range files {
		fmt.Fprintf(&buf, " %s %16s %s\n", f.MD5, strconv.Itoa(len(f.Data)), f.RelPath)
	}
	buf.WriteString("SHA1:\n")
	for _, f := range files {
		fmt.Fprintf(&buf, " %s %16s %s\n", f.SHA1, strconv.Itoa(len(f.Data)), f.RelPath)
	}
	buf.WriteString("SHA256:\n")
	for _, f := range files {
		fmt.Fprintf(&buf, " %s %16s %s\n", f.SHA256, strconv.Itoa(len(f.Data)), f.RelPath)
	}
	return buf.Bytes()
}
