package ui

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/oci"
)

type ociLayerPageData struct {
	basePageData
	Repo         string
	Digest       string
	ShortDigest  string
	TagsURL      string
	BlobURL      string
	CurrentPath  string
	Breadcrumbs  []gitBreadcrumb
	ParentURL    string
	Entries      []gitTreeEntry
	EntryCount   int
	Truncated    bool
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

func (h *handler) handleOCISubroute(w http.ResponseWriter, r *http.Request, p auth.Principal, repo, sub string) {
	if sub == "settings" {
		h.handleOCISettings(w, r, p, repo)
		return
	}
	kind, tail, ok := strings.Cut(sub, "/")
	if !ok || tail == "" {
		http.NotFound(w, r)
		return
	}
	switch kind {
	case "blob":
		dig := oci.Digest(tail)
		br, err := h.scopedReg.GetBlob(r.Context(), repo, dig)
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrBlobUnknown) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "failed to load blob", http.StatusInternalServerError)
			return
		}
		defer br.Close()
		desc := br.Descriptor()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", shortDigest(dig)+".bin"))
		if desc.Size > 0 {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", desc.Size))
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.Copy(w, br)

	case "layer", "layer-raw":
		digStr, subPath, _ := strings.Cut(tail, "/")
		dig := oci.Digest(digStr)
		if subPath != "" {
			subPath = strings.Trim(path.Clean("/"+subPath), "/")
		}
		h.handleOCILayer(w, r, p, repo, dig, subPath, kind == "layer-raw")

	default:
		http.NotFound(w, r)
	}
}

func (h *handler) handleOCILayer(w http.ResponseWriter, r *http.Request, p auth.Principal, repo string, dig oci.Digest, subPath string, rawOnly bool) {
	br, err := h.scopedReg.GetBlob(r.Context(), repo, dig)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrBlobUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to open layer", http.StatusInternalServerError)
		return
	}
	desc := br.Descriptor()
	if desc.Size > maxOCILayerInspectBytes {
		_ = br.Close()
		http.Error(w, fmt.Sprintf("layer exceeds %s inline inspection limit (download raw blob instead)", formatBytes(maxOCILayerInspectBytes)), http.StatusRequestEntityTooLarge)
		return
	}
	compLR := &io.LimitedReader{R: br, N: maxOCILayerInspectBytes + 1}
	arch, truncated, err := parseTarLayer(compLR, subPath)
	_ = br.Close()
	if err != nil {
		if compLR.N <= 0 {
			http.Error(w, fmt.Sprintf("layer exceeds %s inline inspection limit", formatBytes(maxOCILayerInspectBytes)), http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, errDecompressedLimitExceeded) {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "layer is not a readable tar archive: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if compLR.N <= 0 {
		http.Error(w, fmt.Sprintf("layer exceeds %s inline inspection limit", formatBytes(maxOCILayerInspectBytes)), http.StatusRequestEntityTooLarge)
		return
	}

	if rawOnly {
		if subPath == "" {
			http.NotFound(w, r)
			return
		}
		node, ok := arch.Files[subPath]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if node.Size > maxBlobViewBytes {
			http.Error(w, "file too large to preview", http.StatusRequestEntityTooLarge)
			return
		}
		w.Header().Set("Content-Type", safeRawContentType(subPath))
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(node.data)
		return
	}

	layerBase := "/_oci/" + repo + "/-/layer/" + string(dig)
	rawBase := "/_oci/" + repo + "/-/layer-raw/" + string(dig)
	tagsURL := "/_oci/" + repo + "/tags/list"
	blobURL := "/_oci/" + repo + "/-/blob/" + string(dig)

	if subPath != "" {
		if node, isFile := arch.Files[subPath]; isFile {
			filename := path.Base(subPath)
			data := ociLayerPageData{
				basePageData: h.baseData(r, p, filename+" · Layer "+shortDigest(dig), "oci"),
				Repo:         repo,
				Digest:       string(dig),
				ShortDigest:  shortDigest(dig),
				TagsURL:      tagsURL,
				BlobURL:      blobURL,
				CurrentPath:  subPath,
				Breadcrumbs:  buildArchiveBreadcrumbs("/", layerBase, subPath),
				ViewingFile:  true,
				ViewFilename: filename,
				RawURL:       rawBase + "/" + escapePathSegments(subPath),
				SizeLabel:    formatBytes(node.Size),
			}
			if node.Size > maxBlobViewBytes {
				data.IsTooLarge = true
			} else {
				content := node.data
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
						data.ToggleURL = layerBase + "/" + escapePathSegments(subPath) + "?view=source"
						if res, err := renderMarkdown(content, "", "", ""); err == nil {
							data.MarkdownHTML = res.HTML
							data.basePageData.HasMermaid = res.HasMermaid
							data.basePageData.ChromaCSS = chromaThemeCSS()
						}
					} else {
						if data.IsMarkdown {
							data.ToggleURL = layerBase + "/" + escapePathSegments(subPath)
						}
						codeHTML, lineCount, lang := highlightFile(filename, content)
						data.CodeHTML = codeHTML
						data.LineCount = lineCount
						data.LangName = lang
						data.basePageData.ChromaCSS = chromaThemeCSS()
					}
				}
			}
			renderTemplate(w, r, ociLayerTmpl, data)
			return
		}
	}

	entries, ok := arch.listDir(subPath, layerBase)
	if !ok {
		http.NotFound(w, r)
		return
	}
	parentURL := ""
	if subPath != "" {
		parent := path.Dir(subPath)
		if parent == "." || parent == "/" {
			parentURL = layerBase
		} else {
			parentURL = layerBase + "/" + escapePathSegments(parent)
		}
	}

	data := ociLayerPageData{
		basePageData: h.baseData(r, p, "Layer "+shortDigest(dig)+" · "+repo, "oci"),
		Repo:         repo,
		Digest:       string(dig),
		ShortDigest:  shortDigest(dig),
		TagsURL:      tagsURL,
		BlobURL:      blobURL,
		CurrentPath:  subPath,
		Breadcrumbs:  buildArchiveBreadcrumbs("/", layerBase, subPath),
		ParentURL:    parentURL,
		Entries:      entries,
		EntryCount:   len(arch.Files),
		Truncated:    truncated,
	}
	renderTemplate(w, r, ociLayerTmpl, data)
}

func parseTarLayer(src io.Reader, targetFile string) (*packageArchive, bool, error) {
	br := bufio.NewReaderSize(src, 32<<10)
	magic, _ := br.Peek(4)

	var decomp io.Reader = br
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, false, err
		}
		defer gr.Close()
		decomp = gr
	case len(magic) >= 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd:
		zr, err := zstd.NewReader(br,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(64<<20),
		)
		if err != nil {
			return nil, false, err
		}
		defer zr.Close()
		decomp = zr
	}

	lr := &io.LimitedReader{R: decomp, N: maxDecompressedScanBytes + 1}
	tr := tar.NewReader(lr)
	arch := &packageArchive{
		Files: make(map[string]*packageFileNode),
		Dirs:  map[string]bool{"": true},
	}
	count := 0
	truncated := false
	for {
		if count >= maxOCILayerEntries {
			truncated = true
			break
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, false, errDecompressedLimitExceeded
			}
			return nil, false, err
		}
		if lr.N <= 0 {
			return nil, false, errDecompressedLimitExceeded
		}
		count++
		clean := cleanArchivePath(hdr.Name)
		if clean == "" {
			if hdr.Size > lr.N {
				return nil, false, errDecompressedLimitExceeded
			}
			continue
		}
		isDir := hdr.Typeflag == tar.TypeDir
		if !isDir && hdr.Size > lr.N {
			return nil, false, errDecompressedLimitExceeded
		}
		var data []byte
		if !isDir && targetFile != "" && clean == targetFile && hdr.Size <= maxBlobViewBytes {
			b, err := io.ReadAll(io.LimitReader(tr, maxBlobViewBytes+1))
			if err == nil && len(b) <= maxBlobViewBytes {
				data = b
			}
		}
		arch.addEntry(clean, hdr.Size, isDir, data)
	}
	return arch, truncated, nil
}

func isBrowsableTarLayer(mediaType, title string) bool {
	mt := strings.ToLower(mediaType)
	t := strings.ToLower(title)
	if strings.Contains(mt, ".tar") || strings.Contains(mt, "+tar") || strings.HasSuffix(mt, "tar+gzip") || strings.HasSuffix(mt, "tar+zstd") {
		return true
	}
	return strings.HasSuffix(t, ".tar") || strings.HasSuffix(t, ".tar.gz") || strings.HasSuffix(t, ".tgz") || strings.HasSuffix(t, ".tar.zst")
}
