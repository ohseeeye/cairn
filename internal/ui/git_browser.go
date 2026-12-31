package ui

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/diff"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/generic"
	"github.com/ohseeeye/cairn/internal/storage"
)

const (
	maxBlobViewBytes    = 2 << 20 // 2 MiB max inline text view
	maxDiffFiles        = 64
	maxDiffLines        = 2000
	commitsPerPage      = 30
	maxCompareCommits   = 100
	maxBaseAncestorWalk = 4096
	maxGitArchiveFiles  = 50_000
	maxGitArchiveBytes  = 512 << 20 // 512 MiB uncompressed archive cap
)

type gitRefOption struct {
	Name   string
	Kind   string // "branch" or "tag"
	URL    string
	Active bool
}

type gitBreadcrumb struct {
	Name string
	URL  string
}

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

type gitCommitSummary struct {
	Hash        string
	ShortHash   string
	Subject     string
	Body        string
	AuthorName  string
	AuthorMail  string
	When        string
	URL         string
	TreeURL     string
	Parents     []string
	SigStatus   string // "", "verified", "unverified", "invalid"
	SigFormat   string // "ssh" or "gpg"
	SigSigner   string
	SigKeyID    string
	SigReason   string
	CIStatus    string
	CIClass     string
	CIRunNumber int
	CIRunURL    string
}

type gitDiffLine struct {
	Class string
	Text  string
}

type gitDiffFile struct {
	Name     string
	Status   string // added, deleted, modified, renamed, binary
	Added    int
	Deleted  int
	IsBinary bool
	Lines    []gitDiffLine
}

type gitRepoHeader struct {
	DisplayName   string
	OCIRepo       string
	BasePath      string // "/git/<displayName>"
	CloneURL      string
	SSHCloneURL   string
	OCIURL        string
	ReleasesURL   string
	ActiveTab     string // "code", "commits", "refs", "compare", "settings"
	CurrentRef    string
	DefaultBranch string
	RefCount      int
	PackCount     int
	HasBundle     bool
	RefOptions    []gitRefOption
	TarGzURL      string
	ZipURL        string
	IsPublic      bool
	UserLabels    []labelPill
	CanEditLabels bool
	CanPush       bool
	CanDelete     bool
	HasMRs        bool
	OpenMRCount   int
	HasCI         bool
	CurrentURL    string
	FlashMsg      string
	FlashErr      string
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

type gitCommitsPageData struct {
	basePageData
	Repo    gitRepoHeader
	Commits []gitCommitSummary
	NextURL string
}

type gitCommitDetailPageData struct {
	basePageData
	Repo        gitRepoHeader
	Commit      gitCommitSummary
	Files       []gitDiffFile
	TotalAdd    int
	TotalDel    int
	DiffTrimmed bool
	DiffDataURL string
	DiffFileURL string
}

type gitRefRow struct {
	Name       string
	FullRef    string
	Kind       string
	IsHead     bool
	ShortOID   string
	Subject    string
	Author     string
	When       string
	TreeURL    string
	CompareURL string
	TarGzURL   string
	ZipURL     string
	SigStatus  string
	SigFormat  string
	SigSigner  string
	SigKeyID   string
}

type gitRefsPageData struct {
	basePageData
	Repo     gitRepoHeader
	Branches []gitRefRow
	Tags     []gitRefRow
}

type gitComparePageData struct {
	basePageData
	Repo           gitRepoHeader
	BaseRef        string
	HeadRef        string
	ThreeDot       bool
	MergeBaseShort string
	SwapURL        string
	CreateMRURL    string
	SameRef        bool
	Error          string
	Commits        []gitCommitSummary
	CommitsTrimmed bool
	Files          []gitDiffFile
	TotalAdd       int
	TotalDel       int
	DiffTrimmed    bool
	DiffDataURL    string
	DiffFileURL    string
}

type gitNewRepoPageData struct {
	basePageData
	Name          string
	DefaultBranch string
	Public        bool
	CanSetPublic  bool
	Error         string
}

type gitSettingsPageData struct {
	basePageData
	Repo     gitRepoHeader
	Branches []string
	Settings repoSettingsData
}

func redirectWithFlash(w http.ResponseWriter, r *http.Request, target, key, val string) {
	u, err := url.Parse(target)
	if err != nil {
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	q := u.Query()
	q.Set(key, val)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (h *handler) handleGitBrowser(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rest := strings.TrimPrefix(r.URL.Path, "/git/")
	if rest == "" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.Redirect(w, r, "/?type=git", http.StatusSeeOther)
		return
	}

	// Go vanity import discovery: GET /git/<repo>[/<subpkg>]?go-get=1
	if r.URL.Query().Get("go-get") == "1" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleGoGet(w, r, p, rest)
		return
	}

	// Create new Git repository form/action: /git/-/new
	if rest == "-/new" {
		if !h.opts.GitEnabled {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			h.renderGitNewRepo(w, r, p, http.StatusOK, "", "main", false, "")
		case http.MethodPost:
			h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
				h.handleGitNewRepoSubmit(w, r, p)
			})).ServeHTTP(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	rawRepo, actionPath, hasAction := strings.Cut(rest, "/-/")
	displayName, ociRepo, err := gitpkg.RepoForGit(rawRepo)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// POST management actions under /git/<repo>/-/{default-branch,delete-ref,delete}
	if r.Method == http.MethodPost && hasAction {
		if !h.opts.AllowManage {
			http.Error(w, "management actions are disabled", http.StatusForbidden)
			return
		}
		h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
			h.handleGitManagePost(w, r, p, ociRepo, displayName, actionPath)
		})).ServeHTTP(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !p.Can(ociRepo, auth.ActionPull) {
		if p.Anonymous {
			http.Redirect(w, r, "/_login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	store := gitpkg.NewStore(h.scopedReg)
	st, _, err := store.LoadState(r.Context(), ociRepo)
	if err != nil {
		http.Error(w, "failed to load git repository", http.StatusInternalServerError)
		return
	}
	if st == nil {
		http.NotFound(w, r)
		return
	}
	if st.Name != "" {
		displayName = st.Name
	}

	objStore := store.OpenObjectStore(r.Context(), ociRepo, st.Packs)
	defer objStore.Close()

	baseURL := packages.ExternalBaseURL(r, h.opts.ExternalURL)

	if !hasAction {
		defaultRef := defaultRefName(st)
		h.renderGitTree(w, r, p, st, objStore, ociRepo, displayName, baseURL, defaultRef, "")
		return
	}

	action, sub, _ := strings.Cut(actionPath, "/")
	switch action {
	case "tree":
		ref, subPath, ok := resolveRefAndPath(st, objStore, sub)
		if !ok {
			http.NotFound(w, r)
			return
		}
		h.renderGitTree(w, r, p, st, objStore, ociRepo, displayName, baseURL, ref, subPath)
	case "blob":
		ref, subPath, ok := resolveRefAndPath(st, objStore, sub)
		if !ok || subPath == "" {
			http.NotFound(w, r)
			return
		}
		h.renderGitBlob(w, r, p, st, objStore, ociRepo, displayName, baseURL, ref, subPath)
	case "raw":
		ref, subPath, ok := resolveRefAndPath(st, objStore, sub)
		if !ok || subPath == "" {
			http.NotFound(w, r)
			return
		}
		h.serveGitRaw(w, r, st, objStore, ref, subPath)
	case "commits":
		ref := sub
		if ref == "" {
			ref = defaultRefName(st)
		}
		h.renderGitCommits(w, r, p, st, objStore, ociRepo, displayName, baseURL, ref)
	case "commit":
		h.renderGitCommitDetail(w, r, p, st, objStore, ociRepo, displayName, baseURL, sub)
	case "refs":
		h.renderGitRefs(w, r, p, st, objStore, ociRepo, displayName, baseURL)
	case "mrs":
		h.handleGitMRGet(w, r, p, st, objStore, ociRepo, displayName, baseURL, sub)
	case "ci":
		h.handleGitCIGet(w, r, p, st, ociRepo, displayName, baseURL, sub)
	case "diff-data":
		h.handleGitDiffData(w, r, st, objStore, ociRepo)
	case "diff-file":
		h.handleGitDiffFile(w, r, objStore)
	case "compare":
		h.renderGitCompare(w, r, p, st, objStore, ociRepo, displayName, baseURL, sub)
	case "settings":
		h.renderGitSettings(w, r, p, st, ociRepo, displayName, baseURL)
	case "archive":
		h.serveGitArchive(w, r, st, objStore, displayName, sub)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) handleGoGet(w http.ResponseWriter, r *http.Request, p auth.Principal, rest string) {
	clean := strings.Trim(strings.TrimSuffix(rest, ".git"), "/")
	if clean == "" {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(clean, "/")
	if len(parts) > 16 {
		parts = parts[:16]
	}

	store := gitpkg.NewStore(h.scopedReg)
	var (
		matchedState *gitpkg.RepoState
		matchedName  string
		sawForbidden bool
	)
	for n := min(len(parts), 8); n >= 1; n-- {
		candidate := strings.Join(parts[:n], "/")
		disp, ociRepo, err := gitpkg.RepoForGit(candidate)
		if err != nil {
			continue
		}
		if !p.Can(ociRepo, auth.ActionPull) {
			sawForbidden = true
			continue
		}
		st, _, err := store.LoadState(r.Context(), ociRepo)
		if err != nil || st == nil {
			continue
		}
		matchedState = st
		matchedName = disp
		if st.Name != "" {
			matchedName = st.Name
		}
		break
	}
	if matchedState == nil {
		if sawForbidden {
			if p.Anonymous && h.opts.Auth != nil {
				w.Header().Set("WWW-Authenticate", h.opts.Auth.Challenge())
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.NotFound(w, r)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.opts.ExternalURL)
	host := strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://")
	importPrefix := host + "/git/" + matchedName
	repoRoot := baseURL + "/git/" + matchedName
	cloneURL := repoRoot + ".git"
	defRef := escapePathSegments(defaultRefName(matchedState))

	doc := fmt.Sprintf(
		"<!DOCTYPE html>\n<html><head>\n<meta name=\"go-import\" content=\"%s git %s\">\n<meta name=\"go-source\" content=\"%s %s %s/-/tree/%s{/dir} %s/-/blob/%s{/dir}/{file}#L{line}\">\n</head><body></body></html>\n",
		html.EscapeString(importPrefix),
		html.EscapeString(cloneURL),
		html.EscapeString(importPrefix),
		html.EscapeString(repoRoot),
		html.EscapeString(repoRoot),
		html.EscapeString(defRef),
		html.EscapeString(repoRoot),
		html.EscapeString(defRef),
	)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(doc)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, doc)
}

func defaultRefName(st *gitpkg.RepoState) string {
	if st.Head != "" && (st.Refs[st.Head] != "" || len(st.Refs) == 0) {
		return strings.TrimPrefix(st.Head, "refs/heads/")
	}
	if st.Refs["refs/heads/main"] != "" {
		return "main"
	}
	if st.Refs["refs/heads/master"] != "" {
		return "master"
	}
	for _, ref := range gitpkg.SortedRefNames(st.Refs) {
		if strings.HasPrefix(ref, "refs/heads/") {
			return strings.TrimPrefix(ref, "refs/heads/")
		}
	}
	for _, ref := range gitpkg.SortedRefNames(st.Refs) {
		return strings.TrimPrefix(ref, "refs/tags/")
	}
	return "main"
}

// resolveRefAndPath splits "<ref>[/<path>]" using the repository's actual
// branch/tag names (supporting slash-containing branch names like "feature/ui")
// and falling back to commit hashes.
func resolveRefAndPath(st *gitpkg.RepoState, objStore *gitpkg.ObjectStore, raw string) (refName, subPath string, ok bool) {
	raw = strings.Trim(raw, "/")
	if raw == "" {
		return defaultRefName(st), "", true
	}

	bestRef := ""
	for fullRef := range st.Refs {
		short := fullRef
		switch {
		case strings.HasPrefix(fullRef, "refs/heads/"):
			short = strings.TrimPrefix(fullRef, "refs/heads/")
		case strings.HasPrefix(fullRef, "refs/tags/"):
			short = strings.TrimPrefix(fullRef, "refs/tags/")
		}
		if raw == short || strings.HasPrefix(raw, short+"/") {
			if len(short) > len(bestRef) {
				bestRef = short
			}
		}
	}
	if bestRef != "" {
		rest := strings.TrimPrefix(raw, bestRef)
		rest = strings.TrimPrefix(rest, "/")
		return bestRef, cleanSubPath(rest), true
	}

	first, rest, _ := strings.Cut(raw, "/")
	if len(first) == 40 && isHexString(first) {
		h := plumbing.NewHash(first)
		if objStore.HasEncodedObject(h) == nil {
			return first, cleanSubPath(rest), true
		}
	}
	return "", "", false
}

func cleanSubPath(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	cleaned := path.Clean("/" + p)
	return strings.TrimPrefix(cleaned, "/")
}

func isHexString(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func resolveCommitForRef(st *gitpkg.RepoState, objStore *gitpkg.ObjectStore, ref string) (*object.Commit, error) {
	var oidHex string
	if v := st.Refs["refs/heads/"+ref]; v != "" {
		oidHex = v
	} else if v := st.Refs["refs/tags/"+ref]; v != "" {
		oidHex = v
	} else if v := st.Refs[ref]; v != "" {
		oidHex = v
	} else if len(ref) == 40 && isHexString(ref) {
		oidHex = ref
	} else {
		return nil, plumbing.ErrObjectNotFound
	}

	h := plumbing.NewHash(oidHex)
	if c, err := object.GetCommit(objStore, h); err == nil {
		return c, nil
	}
	// Peel annotated tag if ref points to a tag object.
	if tag, err := object.GetTag(objStore, h); err == nil {
		return tag.Commit()
	}
	return nil, plumbing.ErrObjectNotFound
}

func (h *handler) buildRepoHeader(r *http.Request, p auth.Principal, st *gitpkg.RepoState, ociRepo, displayName, baseURL, currentRef, activeTab string) gitRepoHeader {
	ctx := r.Context()
	basePath := "/git/" + displayName
	opts := make([]gitRefOption, 0, len(st.Refs))
	for _, full := range gitpkg.SortedRefNames(st.Refs) {
		switch {
		case strings.HasPrefix(full, "refs/heads/"):
			name := strings.TrimPrefix(full, "refs/heads/")
			opts = append(opts, gitRefOption{
				Name:   name,
				Kind:   "branch",
				URL:    basePath + "/-/tree/" + escapePathSegments(name),
				Active: name == currentRef,
			})
		case strings.HasPrefix(full, "refs/tags/"):
			name := strings.TrimPrefix(full, "refs/tags/")
			opts = append(opts, gitRefOption{
				Name:   name,
				Kind:   "tag",
				URL:    basePath + "/-/tree/" + escapePathSegments(name),
				Active: name == currentRef,
			})
		}
	}
	escRef := escapePathSegments(currentRef)
	releasesURL := ""
	if genRepo, err := generic.RepoForPackage(displayName); err == nil {
		if _, err := h.scopedReg.ResolveTag(ctx, genRepo, "_index"); err == nil {
			releasesURL = "/packages/generic/" + genRepo
		}
	}
	_, _, isPublic, userLabels := h.extractLabelMeta(ociRepo)
	return gitRepoHeader{
		DisplayName:   displayName,
		OCIRepo:       ociRepo,
		BasePath:      basePath,
		CloneURL:      fmt.Sprintf("%s/git/%s.git", baseURL, displayName),
		SSHCloneURL:   formatSSHCloneURL(h.opts.SSHExternalURL, h.opts.SSHListen, baseURL, displayName),
		OCIURL:        "/_oci/" + ociRepo + "/tags/list",
		ReleasesURL:   releasesURL,
		ActiveTab:     activeTab,
		CurrentRef:    currentRef,
		DefaultBranch: defaultRefName(st),
		RefCount:      len(st.Refs),
		PackCount:     len(st.Packs),
		HasBundle:     st.Bundle != nil,
		RefOptions:    opts,
		TarGzURL:      basePath + "/-/archive/" + escRef + ".tar.gz",
		ZipURL:        basePath + "/-/archive/" + escRef + ".zip",
		IsPublic:      isPublic,
		UserLabels:    userLabels,
		CanEditLabels: h.opts.AllowManage && h.opts.Labels != nil && p.FullAccess,
		CanPush:       h.opts.AllowManage && p.Can(ociRepo, auth.ActionPush),
		CanDelete:     h.opts.AllowManage && p.Can(ociRepo, auth.ActionDelete),
		HasMRs:        h.opts.MergeRequests != nil,
		OpenMRCount:   h.openMRCount(r, ociRepo),
		HasCI:         h.opts.CIStore != nil || h.opts.CIManager != nil,
		CurrentURL:    r.URL.Path,
		FlashMsg:      r.URL.Query().Get("msg"),
		FlashErr:      r.URL.Query().Get("err"),
	}
}

func buildBreadcrumbs(basePath, ref, currentPath string, lastIsFile bool) []gitBreadcrumb {
	if currentPath == "" {
		return nil
	}
	parts := strings.Split(currentPath, "/")
	out := make([]gitBreadcrumb, 0, len(parts))
	escRef := escapePathSegments(ref)
	for i, seg := range parts {
		sub := strings.Join(parts[:i+1], "/")
		kind := "tree"
		if lastIsFile && i == len(parts)-1 {
			kind = "blob"
		}
		out = append(out, gitBreadcrumb{
			Name: seg,
			URL:  basePath + "/-/" + kind + "/" + escRef + "/" + escapePathSegments(sub),
		})
	}
	return out
}

func formatSSHCloneURL(sshExternalURL, sshListen, httpBaseURL, displayName string) string {
	if ext := strings.TrimSpace(sshExternalURL); ext != "" {
		if strings.HasPrefix(ext, "ssh://") {
			return strings.TrimRight(ext, "/") + "/" + displayName + ".git"
		}
		if strings.HasSuffix(ext, ":") || strings.HasSuffix(ext, "/") {
			return ext + displayName + ".git"
		}
		return ext + ":" + displayName + ".git"
	}
	if sshListen == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(sshListen)
	if err != nil || port == "" {
		return ""
	}
	host := "localhost"
	if parsed, err := url.Parse(httpBaseURL); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	if port == "22" {
		return fmt.Sprintf("git@%s:%s.git", host, displayName)
	}
	return fmt.Sprintf("ssh://git@%s:%s/%s.git", host, port, displayName)
}

func (h *handler) commitSummaryFrom(r *http.Request, objStore *gitpkg.ObjectStore, c *object.Commit, basePath string) gitCommitSummary {
	msg := strings.TrimSpace(c.Message)
	subject, body, _ := strings.Cut(msg, "\n")
	body = strings.TrimSpace(body)
	parents := make([]string, 0, len(c.ParentHashes))
	for _, ph := range c.ParentHashes {
		parents = append(parents, ph.String())
	}
	hashStr := c.Hash.String()
	var sig gitpkg.SignatureInfo
	if objStore != nil {
		sig = gitpkg.VerifyCommitObjectSignature(r.Context(), objStore, c.Hash, h.opts.KeyStore)
	} else {
		sig = gitpkg.VerifyCommitSignature(r.Context(), c, h.opts.KeyStore)
	}
	return gitCommitSummary{
		Hash:       hashStr,
		ShortHash:  hashStr[:min(8, len(hashStr))],
		Subject:    subject,
		Body:       body,
		AuthorName: c.Author.Name,
		AuthorMail: c.Author.Email,
		When:       c.Author.When.UTC().Format("2006-01-02 15:04 UTC"),
		URL:        basePath + "/-/commit/" + hashStr,
		TreeURL:    basePath + "/-/tree/" + hashStr,
		Parents:    parents,
		SigStatus:  string(sig.Status),
		SigFormat:  sig.Format,
		SigSigner:  sig.Signer,
		SigKeyID:   sig.KeyID,
		SigReason:  sig.Reason,
	}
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

func (h *handler) renderGitCommits(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, ref string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, ref, "commits")

	startRef := ref
	if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) == 40 && isHexString(after) {
		startRef = after
	}

	startCommit, err := resolveCommitForRef(st, objStore, startRef)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Walk first-parent/BFS history in reverse chronological order (capped to
	// commitsPerPage + 1 to detect whether a next page exists).
	commits := make([]gitCommitSummary, 0, commitsPerPage)
	seen := make(map[plumbing.Hash]bool)
	cur := startCommit
	var nextHash string
	for cur != nil {
		if seen[cur.Hash] {
			break
		}
		seen[cur.Hash] = true
		if len(commits) == commitsPerPage {
			nextHash = cur.Hash.String()
			break
		}
		commits = append(commits, h.commitSummaryFrom(r, objStore, cur, header.BasePath))
		if len(cur.ParentHashes) == 0 {
			break
		}
		next, err := object.GetCommit(objStore, cur.ParentHashes[0])
		if err != nil {
			break
		}
		cur = next
	}

	nextURL := ""
	if nextHash != "" {
		nextURL = header.BasePath + "/-/commits/" + escapePathSegments(ref) + "?after=" + nextHash
	}

	data := gitCommitsPageData{
		basePageData: h.baseData(r, p, "Commits · "+displayName, "catalog"),
		Repo:         header,
		Commits:      commits,
		NextURL:      nextURL,
	}
	renderTemplate(w, r, gitCommitsTmpl, data)
}

func (h *handler) renderGitCommitDetail(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, sha string,
) {
	if len(sha) != 40 || !isHexString(sha) {
		http.NotFound(w, r)
		return
	}
	commit, err := object.GetCommit(objStore, plumbing.NewHash(sha))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	commitTree, err := commit.Tree()
	if err != nil {
		http.Error(w, "failed to load commit tree", http.StatusInternalServerError)
		return
	}

	var parentTree *object.Tree
	if len(commit.ParentHashes) > 0 {
		if parent, err := object.GetCommit(objStore, commit.ParentHashes[0]); err == nil {
			parentTree, _ = parent.Tree()
		}
	}
	if parentTree == nil {
		parentTree = &object.Tree{}
	}

	files, totalAdd, totalDel, trimmed, err := buildTreeDiff(parentTree, commitTree)
	if err != nil {
		http.Error(w, "failed to generate commit diff", http.StatusInternalServerError)
		return
	}

	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "commits")
	sum := h.commitSummaryFrom(r, objStore, commit, header.BasePath)
	h.attachCommitCI(r, ociRepo, header.BasePath, &sum)
	base := h.baseData(r, p, sum.ShortHash+" · "+displayName, "catalog")
	base.HasDiffs = len(files) > 0
	data := gitCommitDetailPageData{
		basePageData: base,
		Repo:         header,
		Commit:       sum,
		Files:        files,
		TotalAdd:     totalAdd,
		TotalDel:     totalDel,
		DiffTrimmed:  trimmed,
		DiffDataURL:  header.BasePath + "/-/diff-data?commit=" + url.QueryEscape(sum.Hash),
		DiffFileURL:  header.BasePath + "/-/diff-file",
	}
	renderTemplate(w, r, gitCommitDetailTmpl, data)
}

func buildTreeDiff(fromTree, toTree *object.Tree) (files []gitDiffFile, totalAdd, totalDel int, trimmed bool, err error) {
	if fromTree == nil {
		fromTree = &object.Tree{}
	}
	if toTree == nil {
		toTree = &object.Tree{}
	}
	patch, err := fromTree.Patch(toTree)
	if err != nil {
		return nil, 0, 0, false, err
	}

	totalLines := 0
	for _, fp := range patch.FilePatches() {
		if len(files) >= maxDiffFiles || totalLines >= maxDiffLines {
			trimmed = true
			break
		}
		from, to := fp.Files()
		df := gitDiffFile{IsBinary: fp.IsBinary()}
		switch {
		case from == nil && to != nil:
			df.Name = to.Path()
			df.Status = "added"
		case from != nil && to == nil:
			df.Name = from.Path()
			df.Status = "deleted"
		case from != nil && to != nil && from.Path() != to.Path():
			df.Name = from.Path() + " → " + to.Path()
			df.Status = "renamed"
		case to != nil:
			df.Name = to.Path()
			df.Status = "modified"
		}

		if !fp.IsBinary() {
			for _, chunk := range fp.Chunks() {
				content := chunk.Content()
				if content == "" {
					continue
				}
				lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
				var prefix, cls string
				switch chunk.Type() {
				case diff.Add:
					prefix, cls = "+", "diff-add"
				case diff.Delete:
					prefix, cls = "-", "diff-del"
				default:
					prefix, cls = " ", ""
				}
				for _, ln := range lines {
					if totalLines >= maxDiffLines {
						trimmed = true
						break
					}
					if chunk.Type() == diff.Add {
						df.Added++
						totalAdd++
					} else if chunk.Type() == diff.Delete {
						df.Deleted++
						totalDel++
					}
					df.Lines = append(df.Lines, gitDiffLine{Class: cls, Text: prefix + ln})
					totalLines++
				}
			}
		}
		files = append(files, df)
	}
	return files, totalAdd, totalDel, trimmed, nil
}

func (h *handler) collectCompareCommits(r *http.Request, objStore *gitpkg.ObjectStore, baseCommit, headCommit *object.Commit, basePath string) ([]gitCommitSummary, bool) {
	if baseCommit.Hash == headCommit.Hash {
		return nil, false
	}
	baseAncestors := map[plumbing.Hash]bool{baseCommit.Hash: true}
	queue := []*object.Commit{baseCommit}
	for len(queue) > 0 && len(baseAncestors) < maxBaseAncestorWalk {
		cur := queue[0]
		queue = queue[1:]
		for _, ph := range cur.ParentHashes {
			if baseAncestors[ph] {
				continue
			}
			baseAncestors[ph] = true
			if parent, err := object.GetCommit(objStore, ph); err == nil {
				queue = append(queue, parent)
			}
		}
	}

	seen := map[plumbing.Hash]bool{}
	walk := []*object.Commit{headCommit}
	rawCommits := make([]*object.Commit, 0, 16)
	trimmed := false
	for len(walk) > 0 {
		cur := walk[0]
		walk = walk[1:]
		if baseAncestors[cur.Hash] || seen[cur.Hash] {
			continue
		}
		seen[cur.Hash] = true
		if len(rawCommits) >= maxCompareCommits {
			trimmed = true
			break
		}
		rawCommits = append(rawCommits, cur)
		for _, ph := range cur.ParentHashes {
			if !baseAncestors[ph] && !seen[ph] {
				if parent, err := object.GetCommit(objStore, ph); err == nil {
					walk = append(walk, parent)
				}
			}
		}
	}
	slices.SortFunc(rawCommits, func(a, b *object.Commit) int {
		if a.Committer.When.After(b.Committer.When) {
			return -1
		}
		if a.Committer.When.Before(b.Committer.When) {
			return 1
		}
		return strings.Compare(a.Hash.String(), b.Hash.String())
	})
	out := make([]gitCommitSummary, 0, len(rawCommits))
	for _, c := range rawCommits {
		out = append(out, h.commitSummaryFrom(r, objStore, c, basePath))
	}
	return out, trimmed
}

func (h *handler) renderGitCompare(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, spec string,
) {
	defRef := defaultRefName(st)
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defRef, "compare")

	// Canonicalize ?base=X&head=Y form submissions to /-/compare/X...Y.
	if spec == "" {
		qBase := strings.TrimSpace(r.URL.Query().Get("base"))
		qHead := strings.TrimSpace(r.URL.Query().Get("head"))
		if qBase != "" && qHead != "" {
			http.Redirect(w, r, header.BasePath+"/-/compare/"+escapePathSegments(qBase)+"..."+escapePathSegments(qHead), http.StatusSeeOther)
			return
		}
	}

	baseRef := defRef
	headRef := defRef
	threeDot := true
	if spec != "" {
		if b, hd, ok := strings.Cut(spec, "..."); ok {
			baseRef, headRef, threeDot = b, hd, true
		} else if b, hd, ok := strings.Cut(spec, ".."); ok {
			baseRef, headRef, threeDot = b, hd, false
		} else {
			headRef = spec
		}
	} else {
		// Default head to the first non-default branch when one exists.
		for _, opt := range header.RefOptions {
			if opt.Kind == "branch" && opt.Name != baseRef {
				headRef = opt.Name
				break
			}
		}
	}

	sep := "..."
	if !threeDot {
		sep = ".."
	}
	data := gitComparePageData{
		basePageData: h.baseData(r, p, fmt.Sprintf("Compare %s%s%s · %s", baseRef, sep, headRef, displayName), "catalog"),
		Repo:         header,
		BaseRef:      baseRef,
		HeadRef:      headRef,
		ThreeDot:     threeDot,
		SwapURL:      header.BasePath + "/-/compare/" + escapePathSegments(headRef) + sep + escapePathSegments(baseRef),
	}
	if header.HasMRs && header.CanPush && baseRef != headRef && st.Refs["refs/heads/"+baseRef] != "" && st.Refs["refs/heads/"+headRef] != "" {
		data.CreateMRURL = mrCreateURL(header.BasePath, headRef, baseRef)
	}

	if len(st.Refs) == 0 {
		data.SameRef = true
		renderTemplate(w, r, gitCompareTmpl, data)
		return
	}

	baseCommit, err := resolveCommitForRef(st, objStore, baseRef)
	if err != nil {
		data.Error = fmt.Sprintf("Base ref %q not found.", baseRef)
		renderTemplateStatus(w, r, http.StatusNotFound, gitCompareTmpl, data)
		return
	}
	headCommit, err := resolveCommitForRef(st, objStore, headRef)
	if err != nil {
		data.Error = fmt.Sprintf("Head ref %q not found.", headRef)
		renderTemplateStatus(w, r, http.StatusNotFound, gitCompareTmpl, data)
		return
	}

	if baseCommit.Hash == headCommit.Hash {
		data.SameRef = true
		renderTemplate(w, r, gitCompareTmpl, data)
		return
	}

	diffBaseCommit := baseCommit
	if threeDot {
		if bases, err := baseCommit.MergeBase(headCommit); err == nil && len(bases) > 0 {
			diffBaseCommit = bases[0]
			data.MergeBaseShort = bases[0].Hash.String()[:8]
		}
	}
	fromTree, err := diffBaseCommit.Tree()
	if err != nil {
		http.Error(w, "failed to load base tree", http.StatusInternalServerError)
		return
	}
	toTree, err := headCommit.Tree()
	if err != nil {
		http.Error(w, "failed to load head tree", http.StatusInternalServerError)
		return
	}

	files, totalAdd, totalDel, diffTrimmed, err := buildTreeDiff(fromTree, toTree)
	if err != nil {
		http.Error(w, "failed to compute compare diff", http.StatusInternalServerError)
		return
	}
	commits, commitsTrimmed := h.collectCompareCommits(r, objStore, baseCommit, headCommit, header.BasePath)

	data.Commits = commits
	data.CommitsTrimmed = commitsTrimmed
	data.Files = files
	data.TotalAdd = totalAdd
	data.TotalDel = totalDel
	data.DiffTrimmed = diffTrimmed
	if len(files) > 0 {
		mode := "three"
		if !threeDot {
			mode = "two"
		}
		data.HasDiffs = true
		data.DiffDataURL = fmt.Sprintf("%s/-/diff-data?base=%s&head=%s&mode=%s", header.BasePath, url.QueryEscape(baseRef), url.QueryEscape(headRef), mode)
		data.DiffFileURL = header.BasePath + "/-/diff-file"
	}
	renderTemplate(w, r, gitCompareTmpl, data)
}

func (h *handler) renderGitNewRepo(w http.ResponseWriter, r *http.Request, p auth.Principal, status int, name, defaultBranch string, public bool, errMsg string) {
	if !h.opts.AllowManage || (h.opts.Auth != nil && !p.HasAnyAction(auth.ActionPush)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data := gitNewRepoPageData{
		basePageData:  h.baseData(r, p, "New Git Repository", "catalog"),
		Name:          name,
		DefaultBranch: defaultBranch,
		Public:        public,
		CanSetPublic:  h.opts.Labels != nil && p.FullAccess,
		Error:         errMsg,
	}
	renderTemplateStatus(w, r, status, gitNewRepoTmpl, data)
}

func (h *handler) handleGitNewRepoSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if !h.opts.AllowManage || (h.opts.Auth != nil && !p.HasAnyAction(auth.ActionPush)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	rawName := strings.TrimSpace(r.FormValue("name"))
	defaultBranch := strings.TrimSpace(r.FormValue("default_branch"))
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	makePublic := r.FormValue("visibility") == "public"

	displayName, ociRepo, err := gitpkg.RepoForGit(rawName)
	if err != nil {
		h.renderGitNewRepo(w, r, p, http.StatusBadRequest, rawName, defaultBranch, makePublic, err.Error())
		return
	}
	if !p.Can(ociRepo, auth.ActionPush) {
		h.renderGitNewRepo(w, r, p, http.StatusForbidden, rawName, defaultBranch, makePublic, "you do not have push permission for "+displayName)
		return
	}

	store := gitpkg.NewStore(h.scopedReg)
	if _, err := store.CreateRepo(r.Context(), ociRepo, displayName, defaultBranch); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, gitpkg.ErrRepoExists) {
			status = http.StatusConflict
		} else if errors.Is(err, gitpkg.ErrInvalidRefName) {
			status = http.StatusBadRequest
		}
		h.renderGitNewRepo(w, r, p, status, rawName, defaultBranch, makePublic, err.Error())
		return
	}
	if makePublic && h.opts.Labels != nil && p.FullAccess {
		_ = h.opts.Labels.SetLabel(r.Context(), ociRepo, storage.LabelVisibility, "public")
	}
	redirectWithFlash(w, r, "/git/"+displayName, "msg", "Created repository "+displayName)
}

func (h *handler) renderGitSettings(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "settings")
	if !header.CanPush && !header.CanDelete && !header.CanEditLabels {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var branches []string
	for _, full := range gitpkg.SortedRefNames(st.Refs) {
		if b, ok := strings.CutPrefix(full, "refs/heads/"); ok {
			branches = append(branches, b)
		}
	}
	data := gitSettingsPageData{
		basePageData: h.baseData(r, p, "Settings · "+displayName, "catalog"),
		Repo:         header,
		Branches:     branches,
		Settings:     h.buildRepoSettings(p, ociRepo, displayName, "Git repository", header.BasePath+"/-/settings", "/?type=git", true),
	}
	renderTemplate(w, r, gitSettingsTmpl, data)
}

func (h *handler) handleGitManagePost(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName, actionPath string) {
	if sub, ok := strings.CutPrefix(actionPath, "mrs/"); ok {
		h.handleGitMRPost(w, r, p, ociRepo, displayName, sub)
		return
	}
	if sub, ok := strings.CutPrefix(actionPath, "ci/"); ok {
		h.handleGitCIPost(w, r, p, ociRepo, displayName, sub)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	basePath := "/git/" + displayName
	store := gitpkg.NewStore(h.scopedReg)

	switch actionPath {
	case "default-branch":
		if !p.Can(ociRepo, auth.ActionPush) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		branch := strings.TrimSpace(r.FormValue("branch"))
		next := safeNextURL(r.FormValue("next"))
		if next == "/" {
			next = basePath + "/-/refs"
		}
		if _, err := store.SetDefaultBranch(r.Context(), ociRepo, branch); err != nil {
			redirectWithFlash(w, r, next, "err", err.Error())
			return
		}
		redirectWithFlash(w, r, next, "msg", fmt.Sprintf("Default branch set to %s", strings.TrimPrefix(branch, "refs/heads/")))

	case "delete-ref":
		if !p.Can(ociRepo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		fullRef := strings.TrimSpace(r.FormValue("ref"))
		next := safeNextURL(r.FormValue("next"))
		if next == "/" {
			next = basePath + "/-/refs"
		}
		if _, err := store.DeleteRef(r.Context(), ociRepo, fullRef); err != nil {
			redirectWithFlash(w, r, next, "err", err.Error())
			return
		}
		short := strings.TrimPrefix(strings.TrimPrefix(fullRef, "refs/heads/"), "refs/tags/")
		redirectWithFlash(w, r, next, "msg", fmt.Sprintf("Deleted ref %s", short))

	case "delete":
		if !p.Can(ociRepo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		confirm := strings.TrimSpace(r.FormValue("confirm"))
		if confirm != displayName {
			redirectWithFlash(w, r, basePath+"/-/settings", "err", fmt.Sprintf("Confirmation must match %q", displayName))
			return
		}
		if err := store.DeleteRepo(r.Context(), ociRepo); err != nil {
			redirectWithFlash(w, r, basePath+"/-/settings", "err", "failed to delete repository: "+err.Error())
			return
		}
		if h.opts.Labels != nil {
			_ = h.opts.Labels.DeleteRepoLabels(r.Context(), ociRepo)
		}
		if h.opts.MergeRequests != nil {
			_ = h.opts.MergeRequests.DeleteRepoMergeRequests(r.Context(), ociRepo)
		}
		if h.opts.CIStore != nil {
			_ = h.opts.CIStore.DeleteRepoCIRuns(r.Context(), ociRepo)
		}
		redirectWithFlash(w, r, "/?type=git", "msg", fmt.Sprintf("Deleted Git repository %s", displayName))

	default:
		http.NotFound(w, r)
	}
}

func (h *handler) renderGitRefs(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "refs")
	defEsc := escapePathSegments(header.DefaultBranch)
	var branches, tags []gitRefRow

	for _, full := range gitpkg.SortedRefNames(st.Refs) {
		oidHex := st.Refs[full]
		shortOID := oidHex[:min(8, len(oidHex))]
		row := gitRefRow{FullRef: full, ShortOID: shortOID}

		if c, err := resolveCommitForRef(st, objStore, full); err == nil {
			subject, _, _ := strings.Cut(strings.TrimSpace(c.Message), "\n")
			row.Subject = subject
			row.Author = c.Author.Name
			row.When = c.Author.When.UTC().Format("2006-01-02")
		}

		switch {
		case strings.HasPrefix(full, "refs/heads/"):
			name := strings.TrimPrefix(full, "refs/heads/")
			esc := escapePathSegments(name)
			row.Name = name
			row.Kind = "branch"
			row.IsHead = full == st.Head
			row.TreeURL = header.BasePath + "/-/tree/" + esc
			if !row.IsHead {
				row.CompareURL = header.BasePath + "/-/compare/" + defEsc + "..." + esc
			}
			row.TarGzURL = header.BasePath + "/-/archive/" + esc + ".tar.gz"
			row.ZipURL = header.BasePath + "/-/archive/" + esc + ".zip"
			branches = append(branches, row)
		case strings.HasPrefix(full, "refs/tags/"):
			name := strings.TrimPrefix(full, "refs/tags/")
			esc := escapePathSegments(name)
			row.Name = name
			row.Kind = "tag"
			row.TreeURL = header.BasePath + "/-/tree/" + esc
			row.TarGzURL = header.BasePath + "/-/archive/" + esc + ".tar.gz"
			row.ZipURL = header.BasePath + "/-/archive/" + esc + ".zip"
			if tagObj, err := object.GetTag(objStore, plumbing.NewHash(oidHex)); err == nil {
				sig := gitpkg.VerifyTagObjectSignature(r.Context(), objStore, tagObj.Hash, h.opts.KeyStore)
				row.SigStatus = string(sig.Status)
				row.SigFormat = sig.Format
				row.SigSigner = sig.Signer
				row.SigKeyID = sig.KeyID
			}
			tags = append(tags, row)
		}
	}

	data := gitRefsPageData{
		basePageData: h.baseData(r, p, "Refs · "+displayName, "catalog"),
		Repo:         header,
		Branches:     branches,
		Tags:         tags,
	}
	renderTemplate(w, r, gitRefsTmpl, data)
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
