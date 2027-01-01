package ui

import (
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/generic"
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
	HasPRs        bool
	OpenPRCount   int
	HasCI         bool
	CurrentURL    string
	FlashMsg      string
	FlashErr      string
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
	defer func() { _ = objStore.Close() }()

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
	case "prs":
		h.handleGitPRGet(w, r, p, st, objStore, ociRepo, displayName, baseURL, sub)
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
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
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
	_, _, isPublic, userLabels := h.extractLabelMeta(ctx, ociRepo)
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
		HasPRs:        h.opts.PullRequests != nil,
		OpenPRCount:   h.openPRCount(r, ociRepo),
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
