package ui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
)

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
		_ = h.opts.Labels.SetLabelContext(r.Context(), ociRepo, storage.LabelVisibility, "public")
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
		Settings:     h.buildRepoSettings(r.Context(), p, ociRepo, displayName, "Git repository", header.BasePath+"/-/settings", "/?type=git", true),
	}
	renderTemplate(w, r, gitSettingsTmpl, data)
}

func (h *handler) handleGitManagePost(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName, actionPath string) {
	if sub, ok := strings.CutPrefix(actionPath, "prs/"); ok {
		h.handleGitPRPost(w, r, p, ociRepo, displayName, sub)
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
			_ = h.opts.Labels.DeleteRepoLabelsContext(r.Context(), ociRepo)
		}
		if h.opts.PullRequests != nil {
			_ = h.opts.PullRequests.DeleteRepoPullRequests(r.Context(), ociRepo)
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
