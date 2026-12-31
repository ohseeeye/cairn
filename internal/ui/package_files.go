package ui

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"golang.org/x/mod/modfile"
)

const (
	maxArchiveInspectBytes   = 32 << 20  // 32 MiB cap for in-memory package archive inspection
	maxDecompressedScanBytes = 128 << 20 // 128 MiB cap on total decompressed bytes scanned
	maxArchiveEntries        = 5000
)

var errDecompressedLimitExceeded = errors.New("decompressed archive exceeds 128 MiB scan limit")

type goModDep struct {
	Path     string
	Version  string
	Indirect bool
}

type goModInfo struct {
	ModulePath string
	GoVersion  string
	Deps       []goModDep
}

type packageFileNode struct {
	Path  string
	Size  int64
	IsDir bool
	data  []byte // lazily populated only for zip/tar extraction
}

type packageArchive struct {
	Filename string
	Files    map[string]*packageFileNode
	Dirs     map[string]bool
	rawBytes []byte
	isZip    bool
	prefix   string
}

type pkgFilesPageData struct {
	basePageData
	Ecosystem    string
	EcoLabel     string
	Repo         string
	DisplayName  string
	Version      string
	Filename     string
	PackageURL   string
	FilesURL     string
	SettingsURL  string
	ShowSettings bool
	OCIURL       string
	CurrentPath  string
	Breadcrumbs  []gitBreadcrumb
	ParentURL    string
	Entries      []gitTreeEntry
	ReadmeName   string
	ReadmeHTML   template.HTML
	// Single-file view fields (when ViewingFile is true):
	ViewingFile  bool
	ViewFilename string
	RawURL       string
	ToggleURL    string
	IsMarkdown   bool
	RenderAsMD   bool
	MarkdownHTML template.HTML
	IsImage      bool
	IsBinary     bool
	IsTooLarge   bool
	SizeLabel    string
	LineCount    int
	LangName     string
	CodeHTML     template.HTML
}

func (h *handler) loadPackageArchive(ctx context.Context, eco, repo, version, requestedFile string) (*packageArchive, error) {
	return h.loadPackageArchiveForFile(ctx, eco, repo, version, requestedFile, "")
}

func (h *handler) loadPackageArchiveForFile(ctx context.Context, eco, repo, version, requestedFile, targetFile string) (*packageArchive, error) {
	m, _, err := packages.ReadManifest(ctx, h.scopedReg, repo, packages.EncodeCacheTag("v", version))
	if err != nil {
		return nil, err
	}

	layer, ok := selectArchiveLayer(eco, m.Layers, requestedFile)
	if !ok {
		return nil, oci.ErrBlobUnknown
	}
	if layer.Size > maxArchiveInspectBytes {
		return nil, fmt.Errorf("archive exceeds %s inspection limit", formatBytes(maxArchiveInspectBytes))
	}
	br, err := h.scopedReg.GetBlob(ctx, repo, layer.Digest)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(br, maxArchiveInspectBytes+1))
	_ = br.Close()
	if readErr != nil {
		return nil, readErr
	}
	if int64(len(raw)) > maxArchiveInspectBytes {
		return nil, fmt.Errorf("archive exceeds %s inspection limit", formatBytes(maxArchiveInspectBytes))
	}

	filename := layer.Annotations["org.opencontainers.image.title"]
	return parsePackageArchive(eco, filename, raw, targetFile)
}

func selectArchiveLayer(eco string, layers []oci.Descriptor, requestedFile string) (oci.Descriptor, bool) {
	if requestedFile != "" {
		for _, l := range layers {
			if l.Annotations["org.opencontainers.image.title"] == requestedFile {
				return l, true
			}
		}
	}
	// Prefer explicit archive media types / extensions.
	for _, l := range layers {
		mt := strings.ToLower(l.MediaType)
		title := strings.ToLower(l.Annotations["org.opencontainers.image.title"])
		if strings.Contains(mt, "zip") || strings.Contains(mt, "gzip") || strings.Contains(mt, "tar") || strings.Contains(mt, "crate") || strings.Contains(mt, "nupkg") || strings.Contains(mt, "wheel") || strings.Contains(mt, "java-archive") || strings.Contains(mt, "rubygems") {
			return l, true
		}
		if strings.HasSuffix(title, ".zip") || strings.HasSuffix(title, ".tgz") || strings.HasSuffix(title, ".tar.gz") || strings.HasSuffix(title, ".whl") || strings.HasSuffix(title, ".crate") || strings.HasSuffix(title, ".nupkg") || strings.HasSuffix(title, ".jar") || strings.HasSuffix(title, ".war") || strings.HasSuffix(title, ".aar") || strings.HasSuffix(title, ".gem") {
			return l, true
		}
	}
	if eco != "go" && len(layers) > 0 {
		return layers[0], true
	}
	return oci.Descriptor{}, false
}

func parsePackageArchive(eco, filename string, raw []byte, targetFile string) (*packageArchive, error) {
	if eco == "rubygems" || strings.HasSuffix(strings.ToLower(filename), ".gem") {
		if dataTgz, err := extractGemDataTarGz(raw); err == nil {
			return parseTarGzArchive(eco, filename, dataTgz, targetFile)
		}
	}
	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 3 && raw[3] == 4 {
		return parseZipArchive(eco, filename, raw)
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		return parseTarGzArchive(eco, filename, raw, targetFile)
	}
	return nil, errors.New("unsupported archive format")
}

func extractGemDataTarGz(gemRaw []byte) ([]byte, error) {
	tr := tar.NewReader(bytes.NewReader(gemRaw))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, err
		}
		if strings.TrimPrefix(hdr.Name, "./") == "data.tar.gz" {
			return io.ReadAll(io.LimitReader(tr, maxArchiveInspectBytes))
		}
	}
}

func parseZipArchive(eco, filename string, raw []byte) (*packageArchive, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) > maxArchiveEntries*4 {
		return nil, fmt.Errorf("archive exceeds maximum entry limit (%d entries)", len(zr.File))
	}
	var rawPaths []string
	for _, f := range zr.File {
		if len(rawPaths) >= maxArchiveEntries {
			break
		}
		clean := cleanArchivePath(f.Name)
		if clean != "" {
			rawPaths = append(rawPaths, clean)
		}
	}
	prefix := detectCommonArchivePrefix(eco, rawPaths)

	arch := &packageArchive{
		Filename: filename,
		Files:    make(map[string]*packageFileNode),
		Dirs:     map[string]bool{"": true},
		rawBytes: raw,
		isZip:    true,
		prefix:   prefix,
	}
	count := 0
	for _, f := range zr.File {
		if count >= maxArchiveEntries {
			break
		}
		count++
		clean := cleanArchivePath(f.Name)
		if clean == "" {
			continue
		}
		rel := strings.TrimPrefix(clean, prefix)
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			continue
		}
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		arch.addEntry(rel, int64(f.UncompressedSize64), isDir, nil)
	}
	return arch, nil
}

func shouldBufferTarEntry(clean, targetFile string) bool {
	if targetFile != "" {
		return clean == targetFile || strings.HasSuffix(clean, "/"+targetFile)
	}
	// When no specific file is requested (directory / overview view), only buffer
	// top-level (or single-wrapper-dir) README* or go.mod for summary rendering.
	base := clean
	if idx := strings.IndexByte(clean, '/'); idx >= 0 {
		rest := clean[idx+1:]
		if strings.Contains(rest, "/") {
			return false
		}
		base = rest
	}
	lower := strings.ToLower(base)
	return lower == "go.mod" || lower == "readme" || lower == "readme.md" || lower == "readme.markdown" || lower == "readme.txt"
}

func parseTarGzArchive(eco, filename string, raw []byte, targetFile string) (*packageArchive, error) {
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	lr := &io.LimitedReader{R: gr, N: maxDecompressedScanBytes + 1}
	tr := tar.NewReader(lr)

	type rawTarItem struct {
		path  string
		size  int64
		isDir bool
		data  []byte
	}
	var items []rawTarItem
	var rawPaths []string

	for len(items) < maxArchiveEntries {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, errDecompressedLimitExceeded
			}
			return nil, err
		}
		if lr.N <= 0 {
			return nil, errDecompressedLimitExceeded
		}
		clean := cleanArchivePath(hdr.Name)
		if clean == "" {
			continue
		}
		isDir := hdr.Typeflag == tar.TypeDir
		if !isDir && hdr.Size > lr.N {
			return nil, errDecompressedLimitExceeded
		}
		var data []byte
		if !isDir && (hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA) && hdr.Size <= maxBlobViewBytes && shouldBufferTarEntry(clean, targetFile) {
			b, err := io.ReadAll(io.LimitReader(tr, maxBlobViewBytes+1))
			if err == nil && len(b) <= maxBlobViewBytes {
				data = b
			}
		}
		items = append(items, rawTarItem{path: clean, size: hdr.Size, isDir: isDir, data: data})
		rawPaths = append(rawPaths, clean)
	}

	prefix := detectCommonArchivePrefix(eco, rawPaths)
	arch := &packageArchive{
		Filename: filename,
		Files:    make(map[string]*packageFileNode),
		Dirs:     map[string]bool{"": true},
		rawBytes: raw,
		isZip:    false,
		prefix:   prefix,
	}
	for _, it := range items {
		rel := strings.TrimPrefix(it.path, prefix)
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			continue
		}
		arch.addEntry(rel, it.size, it.isDir, it.data)
	}
	return arch, nil
}

func (a *packageArchive) addEntry(rel string, size int64, isDir bool, data []byte) {
	// Register all ancestor directories.
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		a.Dirs[strings.Join(parts[:i], "/")] = true
	}
	if isDir {
		a.Dirs[rel] = true
		return
	}
	a.Files[rel] = &packageFileNode{
		Path: rel,
		Size: size,
		data: data,
	}
}

func cleanArchivePath(raw string) string {
	raw = strings.ReplaceAll(raw, "\\", "/")
	raw = strings.TrimPrefix(raw, "./")
	raw = strings.Trim(raw, "/")
	if raw == "" {
		return ""
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == "/" || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return ""
	}
	return cleaned
}

// detectCommonArchivePrefix strips standard single wrapper directories:
//   - Go module zip: "<module>@<version>/" (multi-segment prefix ending at the segment containing "@")
//   - npm tarball: "package/"
//   - Cargo crate / PyPI sdist: "<name>-<version>/"
func detectCommonArchivePrefix(eco string, paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	if eco == "go" {
		// Go zips always prefix entries with "<modulePath>@<version>/".
		first := paths[0]
		if idx := strings.Index(first, "@"); idx > 0 {
			rest := first[idx:]
			if slash := strings.Index(rest, "/"); slash > 0 {
				candidate := first[:idx+slash+1]
				allMatch := true
				for _, p := range paths {
					if !strings.HasPrefix(p, candidate) {
						allMatch = false
						break
					}
				}
				if allMatch {
					return candidate
				}
			}
		}
		return ""
	}
	if eco == "nuget" {
		return ""
	}
	// For npm, cargo, or single-root sdist tarballs, check if all files share one top-level dir.
	firstSlash := strings.Index(paths[0], "/")
	if firstSlash <= 0 {
		return ""
	}
	candidate := paths[0][:firstSlash+1]
	// For wheels (.whl), do not strip the package directory itself (it contains *.dist-info alongside the package).
	if eco == "pypi" && strings.HasSuffix(strings.TrimSuffix(candidate, "/"), ".dist-info") {
		return ""
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, candidate) {
			return ""
		}
	}
	// Only strip if the ecosystem normally wraps everything in one root folder.
	if eco == "npm" || eco == "cargo" || eco == "pypi" || eco == "composer" {
		return candidate
	}
	return ""
}

func (a *packageArchive) listDir(dirPath, baseURL string) ([]gitTreeEntry, bool) {
	dirPath = strings.Trim(dirPath, "/")
	if !a.Dirs[dirPath] {
		return nil, false
	}
	seenDirs := make(map[string]bool)
	var entries []gitTreeEntry

	prefix := ""
	if dirPath != "" {
		prefix = dirPath + "/"
	}

	for d := range a.Dirs {
		if d == "" || d == dirPath || !strings.HasPrefix(d, prefix) {
			continue
		}
		rest := strings.TrimPrefix(d, prefix)
		name, _, _ := strings.Cut(rest, "/")
		if name == "" || seenDirs[name] {
			continue
		}
		seenDirs[name] = true
		childPath := name
		if dirPath != "" {
			childPath = dirPath + "/" + name
		}
		entries = append(entries, gitTreeEntry{
			Name:  name,
			Path:  childPath,
			IsDir: true,
			URL:   baseURL + "/" + escapePathSegments(childPath),
		})
	}

	for p, f := range a.Files {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		rest := strings.TrimPrefix(p, prefix)
		if strings.Contains(rest, "/") {
			continue
		}
		entries = append(entries, gitTreeEntry{
			Name: rest,
			Path: p,
			Size: formatBytes(f.Size),
			URL:  baseURL + "/" + escapePathSegments(p),
		})
	}

	slices.SortFunc(entries, func(x, y gitTreeEntry) int {
		if x.IsDir != y.IsDir {
			if x.IsDir {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
	})
	return entries, true
}

func (a *packageArchive) readFile(relPath string) ([]byte, int64, bool) {
	relPath = strings.Trim(relPath, "/")
	node, ok := a.Files[relPath]
	if !ok {
		return nil, 0, false
	}
	if node.Size > maxBlobViewBytes {
		return nil, node.Size, true
	}
	if node.data != nil {
		return node.data, node.Size, true
	}
	if a.isZip {
		zr, err := zip.NewReader(bytes.NewReader(a.rawBytes), int64(len(a.rawBytes)))
		if err != nil {
			return nil, node.Size, false
		}
		for _, f := range zr.File {
			clean := cleanArchivePath(f.Name)
			rel := strings.TrimPrefix(strings.TrimPrefix(clean, a.prefix), "/")
			if rel != relPath {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, node.Size, false
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxBlobViewBytes+1))
			_ = rc.Close()
			if err != nil {
				return nil, node.Size, false
			}
			return b, node.Size, true
		}
	}
	// Fallback re-scan for tar.gz files not pre-buffered.
	gr, err := gzip.NewReader(bytes.NewReader(a.rawBytes))
	if err != nil {
		return nil, node.Size, false
	}
	defer gr.Close()
	lr := &io.LimitedReader{R: gr, N: maxDecompressedScanBytes + 1}
	tr := tar.NewReader(lr)
	for {
		hdr, err := tr.Next()
		if err != nil || lr.N <= 0 {
			return nil, node.Size, false
		}
		clean := cleanArchivePath(hdr.Name)
		rel := strings.TrimPrefix(strings.TrimPrefix(clean, a.prefix), "/")
		if rel != relPath {
			if hdr.Size > lr.N {
				return nil, node.Size, false
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxBlobViewBytes+1))
		if err != nil {
			return nil, node.Size, false
		}
		return b, node.Size, true
	}
}

func (a *packageArchive) findReadme(dirPath string) (string, []byte) {
	dirPath = strings.Trim(dirPath, "/")
	prefix := ""
	if dirPath != "" {
		prefix = dirPath + "/"
	}
	candidates := []string{"readme.md", "readme.markdown", "readme.txt", "readme"}
	for _, want := range candidates {
		for p := range a.Files {
			if !strings.HasPrefix(p, prefix) {
				continue
			}
			rest := strings.TrimPrefix(p, prefix)
			if strings.Contains(rest, "/") {
				continue
			}
			if strings.ToLower(rest) == want {
				data, _, ok := a.readFile(p)
				if ok && len(data) > 0 && !isBinaryContent(data) {
					return rest, data
				}
			}
		}
	}
	return "", nil
}

func parseGoModSummary(raw []byte) *goModInfo {
	f, err := modfile.ParseLax("go.mod", raw, nil)
	if err != nil || f == nil {
		return nil
	}
	info := &goModInfo{}
	if f.Module != nil {
		info.ModulePath = f.Module.Mod.Path
	}
	if f.Go != nil {
		info.GoVersion = f.Go.Version
	}
	for _, req := range f.Require {
		info.Deps = append(info.Deps, goModDep{
			Path:     req.Mod.Path,
			Version:  req.Mod.Version,
			Indirect: req.Indirect,
		})
	}
	return info
}

func ecoDisplayLabel(eco string) string {
	for _, m := range allEcosystems {
		if m.Key == eco {
			return m.Label
		}
	}
	return eco
}

func (h *handler) handlePackageSubroute(w http.ResponseWriter, r *http.Request, p auth.Principal, eco, repo, sub string) {
	kind, tail, ok := strings.Cut(sub, "/")
	if !ok || tail == "" {
		http.NotFound(w, r)
		return
	}
	verSeg, subPath, _ := strings.Cut(tail, "/")
	version := verSeg
	if version == "" {
		http.NotFound(w, r)
		return
	}
	if subPath != "" {
		subPath = strings.Trim(path.Clean("/"+subPath), "/")
	}

	reqFile := r.URL.Query().Get("file")
	arch, err := h.loadPackageArchiveForFile(r.Context(), eco, repo, version, reqFile, subPath)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) || errors.Is(err, oci.ErrBlobUnknown) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, errDecompressedLimitExceeded) {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "unable to inspect package archive: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}

	if kind == "raw" {
		if subPath == "" {
			http.NotFound(w, r)
			return
		}
		data, size, ok := arch.readFile(subPath)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if size > maxBlobViewBytes {
			http.Error(w, "file too large to preview inline", http.StatusRequestEntityTooLarge)
			return
		}
		w.Header().Set("Content-Type", safeRawContentType(subPath))
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(data)
		return
	}

	if kind != "files" {
		http.NotFound(w, r)
		return
	}

	_, _, displayName := classifyRepository(repo, nil, nil, false)
	if eco == "go" {
		if modData, _, ok := arch.readFile("go.mod"); ok {
			if gm := parseGoModSummary(modData); gm != nil && gm.ModulePath != "" {
				displayName = gm.ModulePath
			}
		}
	}

	pkgURL := "/packages/" + eco + "/" + repo
	filesBase := pkgURL + "/-/files/" + url.PathEscape(version)
	rawBase := pkgURL + "/-/raw/" + url.PathEscape(version)
	ociURL := "/_oci/" + repo + ":" + packages.EncodeCacheTag("v", version)
	settingsURL := pkgURL + "/-/settings"
	showSettings := h.canAccessRepoSettings(p, repo) || h.isMirrored(repo)

	// Check if subPath refers to a file first.
	if subPath != "" {
		if node, isFile := arch.Files[subPath]; isFile {
			filename := path.Base(subPath)
			data := pkgFilesPageData{
				basePageData: h.baseData(r, p, filename+" · "+displayName+"@"+version, "catalog"),
				Ecosystem:    eco,
				EcoLabel:     ecoDisplayLabel(eco),
				Repo:         repo,
				DisplayName:  displayName,
				Version:      version,
				Filename:     arch.Filename,
				PackageURL:   pkgURL,
				FilesURL:     filesBase,
				SettingsURL:  settingsURL,
				ShowSettings: showSettings,
				OCIURL:       ociURL,
				CurrentPath:  subPath,
				Breadcrumbs:  buildArchiveBreadcrumbs(displayName, filesBase, subPath),
				ViewingFile:  true,
				ViewFilename: filename,
				RawURL:       rawBase + "/" + escapePathSegments(subPath),
				SizeLabel:    formatBytes(node.Size),
			}
			if node.Size > maxBlobViewBytes {
				data.IsTooLarge = true
			} else {
				content, _, ok := arch.readFile(subPath)
				if !ok {
					http.NotFound(w, r)
					return
				}
				switch {
				case isImageFilename(filename):
					data.IsImage = true
				case isBinaryContent(content):
					data.IsBinary = true
				default:
					data.IsMarkdown = isMarkdownFilename(filename)
					wantRaw := r.URL.Query().Get("view") == "source"
					if data.IsMarkdown && !wantRaw {
						data.RenderAsMD = true
						data.ToggleURL = filesBase + "/" + escapePathSegments(subPath) + "?view=source"
						if res, err := renderMarkdown(content, "", "", ""); err == nil {
							data.MarkdownHTML = res.HTML
							data.basePageData.HasMermaid = res.HasMermaid
							data.basePageData.ChromaCSS = chromaThemeCSS()
						}
					} else {
						if data.IsMarkdown {
							data.ToggleURL = filesBase + "/" + escapePathSegments(subPath)
						}
						codeHTML, lineCount, lang := highlightFile(filename, content)
						data.CodeHTML = codeHTML
						data.LineCount = lineCount
						data.LangName = lang
						data.basePageData.ChromaCSS = chromaThemeCSS()
					}
				}
			}
			renderTemplate(w, r, pkgFilesTmpl, data)
			return
		}
	}

	entries, ok := arch.listDir(subPath, filesBase)
	if !ok {
		http.NotFound(w, r)
		return
	}
	parentURL := ""
	if subPath != "" {
		parent := path.Dir(subPath)
		if parent == "." || parent == "/" {
			parentURL = filesBase
		} else {
			parentURL = filesBase + "/" + escapePathSegments(parent)
		}
	}

	data := pkgFilesPageData{
		basePageData: h.baseData(r, p, displayName+"@"+version+" · Files", "catalog"),
		Ecosystem:    eco,
		EcoLabel:     ecoDisplayLabel(eco),
		Repo:         repo,
		DisplayName:  displayName,
		Version:      version,
		Filename:     arch.Filename,
		PackageURL:   pkgURL,
		FilesURL:     filesBase,
		SettingsURL:  settingsURL,
		ShowSettings: showSettings,
		OCIURL:       ociURL,
		CurrentPath:  subPath,
		Breadcrumbs:  buildArchiveBreadcrumbs(displayName, filesBase, subPath),
		ParentURL:    parentURL,
		Entries:      entries,
	}
	if rName, rBytes := arch.findReadme(subPath); rName != "" {
		data.ReadmeName = rName
		if res, err := renderMarkdown(rBytes, "", "", ""); err == nil {
			data.ReadmeHTML = res.HTML
			data.basePageData.HasMermaid = res.HasMermaid
			data.basePageData.ChromaCSS = chromaThemeCSS()
		}
	}
	renderTemplate(w, r, pkgFilesTmpl, data)
}

func buildArchiveBreadcrumbs(rootLabel, filesBase, currentPath string) []gitBreadcrumb {
	crumbs := []gitBreadcrumb{{Name: rootLabel, URL: filesBase}}
	if currentPath == "" {
		return crumbs
	}
	parts := strings.Split(currentPath, "/")
	for i, part := range parts {
		sub := strings.Join(parts[:i+1], "/")
		crumbs = append(crumbs, gitBreadcrumb{
			Name: part,
			URL:  filesBase + "/" + escapePathSegments(sub),
		})
	}
	return crumbs
}
