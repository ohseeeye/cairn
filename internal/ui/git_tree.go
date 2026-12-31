package ui

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
)

type gitTreeEntry struct {
	Name   string
	Path   string
	IsDir  bool
	IsLink bool
	IsSub  bool
	Mode   string
	Size   string
	URL    string
}

type gitTreePageData struct {
	basePageData
	Repo        gitRepoHeader
	CurrentPath string
	Breadcrumbs []gitBreadcrumb
	ParentURL   string
	HeadCommit  *gitCommitSummary
	Entries     []gitTreeEntry
	ReadmeName  string
	ReadmeHTML  template.HTML
	HasMermaid  bool
	IsEmptyRepo bool
}

type gitBlobPageData struct {
	basePageData
	Repo         gitRepoHeader
	CurrentPath  string
	Filename     string
	Breadcrumbs  []gitBreadcrumb
	RawURL       string
	ToggleURL    string
	IsMarkdown   bool
	RenderAsMD   bool
	MarkdownHTML template.HTML
	HasMermaid   bool
	IsImage      bool
	IsBinary     bool
	IsTooLarge   bool
	SizeLabel    string
	LineCount    int
	LangName     string
	CodeHTML     template.HTML
	RawCode      string
}

func (h *handler) renderGitTree(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, ref, subPath string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, ref, "code")

	if len(st.Refs) == 0 {
		data := gitTreePageData{
			basePageData: h.baseData(r, p, displayName+" (Git)", "catalog"),
			Repo:         header,
			IsEmptyRepo:  true,
		}
		renderTemplate(w, r, gitTreeTmpl, data)
		return
	}

	commit, err := resolveCommitForRef(st, objStore, ref)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rootTree, err := commit.Tree()
	if err != nil {
		http.Error(w, "failed to read git tree", http.StatusInternalServerError)
		return
	}

	targetTree := rootTree
	if subPath != "" {
		targetTree, err = rootTree.Tree(subPath)
		if err != nil {
			// If user navigated to /-/tree/<ref>/<file>, redirect cleanly to /-/blob/.
			if _, fileErr := rootTree.File(subPath); fileErr == nil {
				http.Redirect(w, r, header.BasePath+"/-/blob/"+escapePathSegments(ref)+"/"+escapePathSegments(subPath), http.StatusSeeOther)
				return
			}
			http.NotFound(w, r)
			return
		}
	}

	escRef := escapePathSegments(ref)
	entries := make([]gitTreeEntry, 0, len(targetTree.Entries))
	var readmeEntry *object.TreeEntry
	for i := range targetTree.Entries {
		e := targetTree.Entries[i]
		entryPath := e.Name
		if subPath != "" {
			entryPath = subPath + "/" + e.Name
		}
		item := gitTreeEntry{
			Name: e.Name,
			Path: entryPath,
			Mode: fmt.Sprintf("%06o", uint32(e.Mode)),
		}
		switch e.Mode {
		case filemode.Dir:
			item.IsDir = true
			item.URL = header.BasePath + "/-/tree/" + escRef + "/" + escapePathSegments(entryPath)
		case filemode.Submodule:
			item.IsSub = true
			item.Size = e.Hash.String()[:8]
		case filemode.Symlink:
			item.IsLink = true
			item.URL = header.BasePath + "/-/blob/" + escRef + "/" + escapePathSegments(entryPath)
		default:
			item.URL = header.BasePath + "/-/blob/" + escRef + "/" + escapePathSegments(entryPath)
			if sz, err := objStore.EncodedObjectSize(e.Hash); err == nil {
				item.Size = formatBytes(sz)
			}
			if readmeEntry == nil && strings.EqualFold(e.Name, "README.md") {
				cp := e
				readmeEntry = &cp
			}
		}
		entries = append(entries, item)
	}

	// Sort directories first, then files, alphabetically.
	slices.SortFunc(entries, func(a, b gitTreeEntry) int {
		if a.IsDir != b.IsDir {
			if a.IsDir {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	parentURL := ""
	if subPath != "" {
		parent := path.Dir(subPath)
		if parent == "." || parent == "" {
			parentURL = header.BasePath + "/-/tree/" + escRef
		} else {
			parentURL = header.BasePath + "/-/tree/" + escRef + "/" + escapePathSegments(parent)
		}
	}

	var readmeName string
	var readmeHTML template.HTML
	var hasMermaid bool
	if readmeEntry != nil {
		if blob, err := object.GetBlob(objStore, readmeEntry.Hash); err == nil && blob.Size <= maxBlobViewBytes {
			if br, err := blob.Reader(); err == nil {
				raw, readErr := io.ReadAll(io.LimitReader(br, maxBlobViewBytes))
				_ = br.Close()
				if readErr == nil {
					readmePath := readmeEntry.Name
					if subPath != "" {
						readmePath = subPath + "/" + readmeEntry.Name
					}
					viewBase := header.BasePath + "/-/blob/" + escRef
					rawBase := header.BasePath + "/-/raw/" + escRef
					if res, err := renderMarkdown(raw, readmePath, viewBase, rawBase); err == nil {
						readmeName = readmeEntry.Name
						readmeHTML = res.HTML
						hasMermaid = res.HasMermaid
					}
				}
			}
		}
	}

	headSum := h.commitSummaryFrom(r, objStore, commit, header.BasePath)
	h.attachCommitCI(r, ociRepo, header.BasePath, &headSum)
	base := h.baseData(r, p, displayName, "catalog")
	base.ChromaCSS = chromaThemeCSS()
	base.HasMermaid = hasMermaid
	data := gitTreePageData{
		basePageData: base,
		Repo:         header,
		CurrentPath:  subPath,
		Breadcrumbs:  buildBreadcrumbs(header.BasePath, ref, subPath, false),
		ParentURL:    parentURL,
		HeadCommit:   &headSum,
		Entries:      entries,
		ReadmeName:   readmeName,
		ReadmeHTML:   readmeHTML,
		HasMermaid:   hasMermaid,
	}
	renderTemplate(w, r, gitTreeTmpl, data)
}

func (h *handler) renderGitBlob(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, ref, subPath string,
) {
	commit, err := resolveCommitForRef(st, objStore, ref)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rootTree, err := commit.Tree()
	if err != nil {
		http.Error(w, "failed to read git tree", http.StatusInternalServerError)
		return
	}
	file, err := rootTree.File(subPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, ref, "code")
	escRef := escapePathSegments(ref)
	escPath := escapePathSegments(subPath)
	rawURL := header.BasePath + "/-/raw/" + escRef + "/" + escPath
	filename := path.Base(subPath)

	base := h.baseData(r, p, filename+" · "+displayName, "catalog")
	base.ChromaCSS = chromaThemeCSS()

	data := gitBlobPageData{
		basePageData: base,
		Repo:         header,
		CurrentPath:  subPath,
		Filename:     filename,
		Breadcrumbs:  buildBreadcrumbs(header.BasePath, ref, subPath, true),
		RawURL:       rawURL,
		SizeLabel:    formatBytes(file.Size),
	}

	if isImageFilename(filename) {
		data.IsImage = true
		renderTemplate(w, r, gitBlobTmpl, data)
		return
	}

	if file.Size > maxBlobViewBytes {
		data.IsTooLarge = true
		renderTemplate(w, r, gitBlobTmpl, data)
		return
	}

	br, err := file.Reader()
	if err != nil {
		http.Error(w, "failed to read file", http.StatusInternalServerError)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(br, maxBlobViewBytes+1))
	_ = br.Close()
	if err != nil {
		http.Error(w, "failed to read file", http.StatusInternalServerError)
		return
	}
	if int64(len(raw)) > maxBlobViewBytes {
		data.IsTooLarge = true
		renderTemplate(w, r, gitBlobTmpl, data)
		return
	}

	if isBinaryContent(raw) {
		data.IsBinary = true
		renderTemplate(w, r, gitBlobTmpl, data)
		return
	}

	if isMarkdownFilename(filename) {
		data.IsMarkdown = true
		plain := r.URL.Query().Get("plain") == "1"
		if !plain {
			viewBase := header.BasePath + "/-/blob/" + escRef
			rawBase := header.BasePath + "/-/raw/" + escRef
			if res, err := renderMarkdown(raw, subPath, viewBase, rawBase); err == nil {
				data.RenderAsMD = true
				data.MarkdownHTML = res.HTML
				data.HasMermaid = res.HasMermaid
				data.basePageData.HasMermaid = res.HasMermaid
				data.ToggleURL = header.BasePath + "/-/blob/" + escRef + "/" + escPath + "?plain=1"
				data.RawCode = string(raw)
				renderTemplate(w, r, gitBlobTmpl, data)
				return
			}
		}
		data.ToggleURL = header.BasePath + "/-/blob/" + escRef + "/" + escPath
	}

	rendered, lineCount, langName := highlightFile(filename, raw)
	data.CodeHTML = rendered
	data.LineCount = lineCount
	data.LangName = langName
	data.RawCode = string(raw)
	renderTemplate(w, r, gitBlobTmpl, data)
}

func (h *handler) serveGitRaw(
	w http.ResponseWriter,
	r *http.Request,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ref, subPath string,
) {
	commit, err := resolveCommitForRef(st, objStore, ref)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rootTree, err := commit.Tree()
	if err != nil {
		http.Error(w, "failed to read git tree", http.StatusInternalServerError)
		return
	}
	file, err := rootTree.File(subPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	br, err := file.Reader()
	if err != nil {
		http.Error(w, "failed to read file", http.StatusInternalServerError)
		return
	}
	defer br.Close()

	// Strict CSP + nosniff so untrusted repository files (HTML, JS, SVG)
	// cannot execute scripts on Cairn's origin.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(file.Size, 10))

	w.Header().Set("Content-Type", safeRawContentType(subPath))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, br)
}

// safeRawContentType maps a raw repository or archive file path to a safe
// Content-Type: only inline image types are served as images; HTML, JS, XML,
// and all other content are forced to text/plain; charset=utf-8 to prevent
// stored XSS on Cairn's origin.
func safeRawContentType(filename string) string {
	ext := strings.ToLower(path.Ext(filename))
	switch ext {
	case ".svg":
		return "image/svg+xml"
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".avif":
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
		return "application/octet-stream"
	default:
		return "text/plain; charset=utf-8"
	}
}

func (h *handler) serveGitArchive(
	w http.ResponseWriter,
	r *http.Request,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	displayName, spec string,
) {
	var format, ref string
	switch {
	case strings.HasSuffix(spec, ".tar.gz"):
		format = "tar.gz"
		ref = strings.TrimSuffix(spec, ".tar.gz")
	case strings.HasSuffix(spec, ".zip"):
		format = "zip"
		ref = strings.TrimSuffix(spec, ".zip")
	default:
		http.NotFound(w, r)
		return
	}

	commit, err := resolveCommitForRef(st, objStore, ref)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tree, err := commit.Tree()
	if err != nil {
		http.Error(w, "failed to load git tree", http.StatusInternalServerError)
		return
	}

	repoBase := path.Base(displayName)
	safeRef := strings.NewReplacer("/", "-", "\\", "-", " ", "_", "\r", "", "\n", "").Replace(ref)
	prefix := repoBase + "-" + safeRef
	filename := prefix + "." + format
	modTime := commit.Author.When.UTC()
	if modTime.IsZero() {
		modTime = time.Unix(0, 0).UTC()
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if disposition == "" {
		disposition = `attachment; filename="archive.` + format + `"`
	}

	var fileCount int
	var totalBytes int64
	ctx := r.Context()

	if format == "tar.gz" {
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", disposition)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		gw := gzip.NewWriter(w)
		tw := tar.NewWriter(gw)
		_ = tree.Files().ForEach(func(f *object.File) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if f.Mode == filemode.Submodule {
				return nil
			}
			fileCount++
			if fileCount > maxGitArchiveFiles {
				return errors.New("git archive file count limit exceeded")
			}
			if f.Mode == filemode.Symlink {
				target, err := f.Contents()
				if err != nil {
					return err
				}
				totalBytes += int64(len(target))
				if totalBytes > maxGitArchiveBytes {
					return errors.New("git archive size limit exceeded")
				}
				return tw.WriteHeader(&tar.Header{
					Name:     prefix + "/" + f.Name,
					Typeflag: tar.TypeSymlink,
					Linkname: target,
					Mode:     0o777,
					ModTime:  modTime,
				})
			}
			if f.Size < 0 || totalBytes+f.Size > maxGitArchiveBytes {
				return errors.New("git archive size limit exceeded")
			}
			hdr := &tar.Header{
				Name:    prefix + "/" + f.Name,
				Size:    f.Size,
				Mode:    0o644,
				ModTime: modTime,
			}
			if f.Mode == filemode.Executable {
				hdr.Mode = 0o755
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			fr, err := f.Reader()
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(tw, io.LimitReader(fr, f.Size))
			_ = fr.Close()
			totalBytes += n
			return copyErr
		})
		_ = tw.Close()
		_ = gw.Close()
		return
	}

	// Stream ZIP archive directly to the HTTP response without buffering in memory.
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", disposition)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	zw := zip.NewWriter(w)
	_ = tree.Files().ForEach(func(f *object.File) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.Mode == filemode.Submodule {
			return nil
		}
		fileCount++
		if fileCount > maxGitArchiveFiles {
			return errors.New("git archive file count limit exceeded")
		}
		fh := &zip.FileHeader{
			Name:     prefix + "/" + f.Name,
			Method:   zip.Deflate,
			Modified: modTime,
		}
		if f.Mode == filemode.Symlink {
			target, err := f.Contents()
			if err != nil {
				return err
			}
			totalBytes += int64(len(target))
			if totalBytes > maxGitArchiveBytes {
				return errors.New("git archive size limit exceeded")
			}
			fh.SetMode(fs.ModeSymlink | 0o777)
			fw, err := zw.CreateHeader(fh)
			if err != nil {
				return err
			}
			_, err = io.WriteString(fw, target)
			return err
		}
		if f.Size < 0 || totalBytes+f.Size > maxGitArchiveBytes {
			return errors.New("git archive size limit exceeded")
		}
		if f.Mode == filemode.Executable {
			fh.SetMode(0o755)
		} else {
			fh.SetMode(0o644)
		}
		fw, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		fr, err := f.Reader()
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(fw, io.LimitReader(fr, f.Size))
		_ = fr.Close()
		totalBytes += n
		return copyErr
	})
	_ = zw.Close()
}
