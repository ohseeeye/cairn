package ui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
)

var (
	gitMRListTmpl   = mustParsePage("git_mr_list", gitRepoHeaderHTML+gitMRListContentHTML)
	gitMRNewTmpl    = mustParsePage("git_mr_new", gitRepoHeaderHTML+gitMRNewContentHTML)
	gitMRDetailTmpl = mustParsePage("git_mr_detail", gitRepoHeaderHTML+gitMRDetailContentHTML)
)

type gitMRRow struct {
	Number       int
	Title        string
	Author       string
	SourceBranch string
	TargetBranch string
	State        string
	CreatedAt    string
	URL          string
}

type gitMRListPageData struct {
	basePageData
	Repo        gitRepoHeader
	StateFilter string
	OpenCount   int
	MergedCount int
	ClosedCount int
	Items       []gitMRRow
}

type gitMRNewPageData struct {
	basePageData
	Repo         gitRepoHeader
	Branches     []string
	SourceBranch string
	TargetBranch string
	Title        string
	Description  string
	Error        string
}

type gitMRCommentView struct {
	Author    string
	CreatedAt string
	BodyHTML  template.HTML
	FilePath  string
	Line      int
	Side      string
}

type gitMRCIJobView struct {
	Name        string
	Status      string
	StatusClass string
	Icon        string
	Duration    string
	URL         string
}

type gitMRDetailPageData struct {
	basePageData
	Repo                gitRepoHeader
	MR                  storage.MergeRequest
	LiveHeadSHA         string
	RequireSignedPushes bool
	DescriptionHTML     template.HTML
	CreatedAtLabel      string
	MergedAtLabel       string
	ClosedAtLabel       string
	ShortMergeSHA       string
	MergeCommitURL      string
	MergeCheck          *gitpkg.MergeCheck
	MergeCheckErr       string
	SourceMissing       bool
	TargetMissing       bool
	CanComment          bool
	Comments            []gitMRCommentView
	Commits             []gitCommitSummary
	CommitsTrimmed      bool
	Files               []gitDiffFile
	TotalAdd            int
	TotalDel            int
	DiffTrimmed         bool
	CIRun               *storage.CIRun
	CIClass             string
	CIRunURL            string
	CIJobs              []gitMRCIJobView
	ReleasePreviewTag   string
	DiffDataURL         string
	DiffFileURL         string
	CommentURL          string
}

func (h *handler) handleGitMRGet(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, sub string,
) {
	if h.opts.MergeRequests == nil {
		http.NotFound(w, r)
		return
	}
	sub = strings.Trim(sub, "/")
	switch {
	case sub == "":
		h.renderGitMRList(w, r, p, st, ociRepo, displayName, baseURL)
	case sub == "new":
		h.renderGitMRNew(w, r, p, st, ociRepo, displayName, baseURL, http.StatusOK,
			strings.TrimSpace(r.URL.Query().Get("source")),
			strings.TrimSpace(r.URL.Query().Get("target")),
			strings.TrimSpace(r.URL.Query().Get("title")),
			"", "")
	default:
		num, err := strconv.Atoi(sub)
		if err != nil || num <= 0 {
			http.NotFound(w, r)
			return
		}
		h.renderGitMRDetail(w, r, p, st, objStore, ociRepo, displayName, baseURL, num)
	}
}

func (h *handler) handleGitMRPost(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	ociRepo, displayName, sub string,
) {
	if h.opts.MergeRequests == nil {
		http.NotFound(w, r)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
	}
	sub = strings.Trim(sub, "/")
	if sub == "new" {
		h.handleGitMRCreateSubmit(w, r, p, ociRepo, displayName)
		return
	}

	numStr, op, ok := strings.Cut(sub, "/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	num, err := strconv.Atoi(numStr)
	if err != nil || num <= 0 {
		http.NotFound(w, r)
		return
	}

	switch op {
	case "comment":
		h.handleGitMRCommentSubmit(w, r, p, ociRepo, displayName, num)
	case "merge":
		h.handleGitMRMergeSubmit(w, r, p, ociRepo, displayName, num)
	case "close":
		h.handleGitMRStateChange(w, r, p, ociRepo, displayName, num, storage.MRStateClosed)
	case "reopen":
		h.handleGitMRStateChange(w, r, p, ociRepo, displayName, num, storage.MRStateOpen)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) renderGitMRList(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "mrs")
	all, err := h.opts.MergeRequests.ListMergeRequests(r.Context(), ociRepo, "")
	if err != nil {
		http.Error(w, "failed to list merge requests", http.StatusInternalServerError)
		return
	}

	stateFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	switch stateFilter {
	case storage.MRStateOpen, storage.MRStateMerged, storage.MRStateClosed, "all":
	default:
		stateFilter = storage.MRStateOpen
	}

	var openCount, mergedCount, closedCount int
	var rows []gitMRRow
	for _, mr := range all {
		switch mr.State {
		case storage.MRStateOpen:
			openCount++
		case storage.MRStateMerged:
			mergedCount++
		case storage.MRStateClosed:
			closedCount++
		}
		if stateFilter != "all" && mr.State != stateFilter {
			continue
		}
		rows = append(rows, gitMRRow{
			Number:       mr.Number,
			Title:        mr.Title,
			Author:       mr.Author,
			SourceBranch: mr.SourceBranch,
			TargetBranch: mr.TargetBranch,
			State:        mr.State,
			CreatedAt:    mr.CreatedAt.UTC().Format("2006-01-02"),
			URL:          fmt.Sprintf("%s/-/mrs/%d", header.BasePath, mr.Number),
		})
	}
	header.OpenMRCount = openCount

	data := gitMRListPageData{
		basePageData: h.baseData(r, p, "Merge Requests · "+displayName, "catalog"),
		Repo:         header,
		StateFilter:  stateFilter,
		OpenCount:    openCount,
		MergedCount:  mergedCount,
		ClosedCount:  closedCount,
		Items:        rows,
	}
	renderTemplate(w, r, gitMRListTmpl, data)
}

func sortedBranchNames(st *gitpkg.RepoState) []string {
	var branches []string
	for _, full := range gitpkg.SortedRefNames(st.Refs) {
		if b, ok := strings.CutPrefix(full, "refs/heads/"); ok {
			branches = append(branches, b)
		}
	}
	return branches
}

func (h *handler) renderGitMRNew(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
	status int,
	sourceBranch, targetBranch, title, desc, errMsg string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "mrs")
	if !header.CanPush {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	branches := sortedBranchNames(st)
	if targetBranch == "" {
		targetBranch = header.DefaultBranch
	}
	if sourceBranch == "" {
		for _, b := range branches {
			if b != targetBranch {
				sourceBranch = b
				break
			}
		}
	}
	if title == "" && sourceBranch != "" && sourceBranch != targetBranch {
		title = fmt.Sprintf("Merge %s into %s", sourceBranch, targetBranch)
	}
	data := gitMRNewPageData{
		basePageData: h.baseData(r, p, "New Merge Request · "+displayName, "catalog"),
		Repo:         header,
		Branches:     branches,
		SourceBranch: sourceBranch,
		TargetBranch: targetBranch,
		Title:        title,
		Description:  desc,
		Error:        errMsg,
	}
	renderTemplateStatus(w, r, status, gitMRNewTmpl, data)
}

func (h *handler) handleGitMRCreateSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	store := gitpkg.NewStore(h.scopedReg)
	st, _, err := store.LoadState(r.Context(), ociRepo)
	if err != nil || st == nil {
		http.NotFound(w, r)
		return
	}
	if st.Name != "" {
		displayName = st.Name
	}

	sourceBranch := strings.TrimPrefix(strings.TrimSpace(r.FormValue("source_branch")), "refs/heads/")
	targetBranch := strings.TrimPrefix(strings.TrimSpace(r.FormValue("target_branch")), "refs/heads/")
	title := strings.TrimSpace(r.FormValue("title"))
	desc := strings.TrimSpace(r.FormValue("description"))
	baseURL := packages.ExternalBaseURL(r, h.opts.ExternalURL)

	renderErr := func(status int, msg string) {
		h.renderGitMRNew(w, r, p, st, ociRepo, displayName, baseURL, status, sourceBranch, targetBranch, title, desc, msg)
	}

	if sourceBranch == "" || targetBranch == "" {
		renderErr(http.StatusBadRequest, "Source and target branches are required.")
		return
	}
	if sourceBranch == targetBranch {
		renderErr(http.StatusBadRequest, "Source and target branches must be different.")
		return
	}
	headSHA := st.Refs["refs/heads/"+sourceBranch]
	baseSHA := st.Refs["refs/heads/"+targetBranch]
	if headSHA == "" {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Source branch %q does not exist.", sourceBranch))
		return
	}
	if baseSHA == "" {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Target branch %q does not exist.", targetBranch))
		return
	}
	const (
		maxMRTitleBytes = 256
		maxMRBodyBytes  = 64 << 10 // 64 KiB
	)
	if title == "" {
		title = fmt.Sprintf("Merge %s into %s", sourceBranch, targetBranch)
	}
	if len(title) > maxMRTitleBytes {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Title must not exceed %d characters.", maxMRTitleBytes))
		return
	}
	if len(desc) > maxMRBodyBytes {
		renderErr(http.StatusBadRequest, "Description exceeds the 64 KiB limit.")
		return
	}

	author := p.DisplayName()
	if author == "" {
		author = "local"
	}
	created, err := h.opts.MergeRequests.CreateMergeRequest(r.Context(), storage.MergeRequest{
		Repo:         ociRepo,
		Title:        title,
		Description:  desc,
		Author:       author,
		SourceBranch: sourceBranch,
		TargetBranch: targetBranch,
		State:        storage.MRStateOpen,
		BaseSHA:      baseSHA,
		HeadSHA:      headSHA,
	})
	if err != nil {
		renderErr(http.StatusInternalServerError, "Failed to create merge request: "+err.Error())
		return
	}
	if h.opts.CIManager != nil {
		_, _ = h.opts.CIManager.TriggerMR(r.Context(), ociRepo, displayName, created.Number, sourceBranch, targetBranch, headSHA, author)
	}
	redirectWithFlash(w, r, fmt.Sprintf("/git/%s/-/mrs/%d", displayName, created.Number), "msg", fmt.Sprintf("Opened merge request #%d", created.Number))
}

func (h *handler) renderGitMRDetail(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL string,
	number int,
) {
	mr, err := h.opts.MergeRequests.GetMergeRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrMergeRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to load merge request", http.StatusInternalServerError)
		return
	}

	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "mrs")

	var descHTML template.HTML
	var hasMermaid bool
	if strings.TrimSpace(mr.Description) != "" {
		if res, err := renderMarkdown([]byte(mr.Description), "", "", ""); err == nil {
			descHTML = res.HTML
			hasMermaid = res.HasMermaid
		}
	}

	rawComments, err := h.opts.MergeRequests.ListMRComments(r.Context(), ociRepo, number)
	if err != nil {
		http.Error(w, "failed to load comments", http.StatusInternalServerError)
		return
	}
	comments := make([]gitMRCommentView, 0, len(rawComments))
	for _, c := range rawComments {
		var bodyHTML template.HTML
		if res, err := renderMarkdown([]byte(c.Body), "", "", ""); err == nil {
			bodyHTML = res.HTML
			if res.HasMermaid {
				hasMermaid = true
			}
		}
		comments = append(comments, gitMRCommentView{
			Author:    c.Author,
			CreatedAt: c.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			BodyHTML:  bodyHTML,
			FilePath:  c.FilePath,
			Line:      c.Line,
			Side:      c.Side,
		})
	}

	// Resolve live base/head commits for open MRs (falling back to snapshotted
	// SHAs for merged/closed MRs whose source branch may have been deleted).
	baseSHA := mr.BaseSHA
	headSHA := mr.HeadSHA
	var (
		mergeCheck    *gitpkg.MergeCheck
		mergeCheckErr string
		sourceMissing bool
		targetMissing bool
	)
	if mr.State == storage.MRStateOpen {
		liveTarget := st.Refs["refs/heads/"+mr.TargetBranch]
		liveSource := st.Refs["refs/heads/"+mr.SourceBranch]
		if liveTarget == "" {
			targetMissing = true
		} else {
			baseSHA = liveTarget
		}
		if liveSource == "" {
			sourceMissing = true
		} else {
			headSHA = liveSource
		}
		if !sourceMissing && !targetMissing {
			store := gitpkg.NewStore(h.scopedReg)
			if chk, err := store.CheckMergeability(r.Context(), ociRepo, mr.SourceBranch, mr.TargetBranch); err == nil {
				mergeCheck = &chk
			} else {
				mergeCheckErr = err.Error()
			}
		}
	}

	var (
		commits        []gitCommitSummary
		commitsTrimmed bool
		files          []gitDiffFile
		totalAdd       int
		totalDel       int
		diffTrimmed    bool
	)
	if len(baseSHA) == 40 && len(headSHA) == 40 {
		baseCommit, baseErr := object.GetCommit(objStore, plumbing.NewHash(baseSHA))
		headCommit, headErr := object.GetCommit(objStore, plumbing.NewHash(headSHA))
		if baseErr == nil && headErr == nil && baseCommit.Hash != headCommit.Hash {
			diffBase := baseCommit
			if bases, err := baseCommit.MergeBase(headCommit); err == nil && len(bases) > 0 {
				diffBase = bases[0]
			}
			fromTree, _ := diffBase.Tree()
			toTree, _ := headCommit.Tree()
			if f, a, d, tr, err := buildTreeDiff(fromTree, toTree); err == nil {
				files, totalAdd, totalDel, diffTrimmed = f, a, d, tr
			}
			commits, commitsTrimmed = h.collectCompareCommits(r, objStore, baseCommit, headCommit, header.BasePath)
		}
	}

	base := h.baseData(r, p, fmt.Sprintf("!%d %s · %s", mr.Number, mr.Title, displayName), "catalog")
	base.ChromaCSS = chromaThemeCSS()
	base.HasMermaid = hasMermaid
	base.HasDiffs = len(files) > 0

	var ciRun *storage.CIRun
	var ciClass, ciRunURL, releasePreview string
	var ciJobs []gitMRCIJobView
	if h.opts.CIStore != nil && headSHA != "" {
		if run, err := h.opts.CIStore.LatestCIRunForCommit(r.Context(), ociRepo, headSHA); err == nil && run != nil {
			ciRun = run
			ciClass = ciStatusBadgeClass(run.Status)
			ciRunURL = fmt.Sprintf("%s/-/ci/%d", header.BasePath, run.Number)
			if _, jobs, err := h.opts.CIStore.GetCIRun(r.Context(), ociRepo, run.Number); err == nil {
				for _, j := range jobs {
					ciJobs = append(ciJobs, gitMRCIJobView{
						Name:        j.Name,
						Status:      j.Status,
						StatusClass: ciStatusBadgeClass(j.Status),
						Icon:        ciStatusIcon(j.Status),
						Duration:    formatCIDuration(j.StartedAt, j.FinishedAt),
						URL:         ciRunURL + "#job-" + url.PathEscape(j.Name),
					})
				}
			}
		}
	}
	if mr.State == storage.MRStateOpen && h.opts.CIManager != nil && !sourceMissing && !targetMissing {
		if tag, ok := h.opts.CIManager.PreviewMRReleaseTag(r.Context(), ociRepo, mr.TargetBranch, mr.SourceBranch); ok {
			releasePreview = tag
		}
	}

	data := gitMRDetailPageData{
		basePageData:        base,
		Repo:                header,
		MR:                  *mr,
		LiveHeadSHA:         headSHA,
		RequireSignedPushes: h.opts.Status.RequireSignedPushes,
		DescriptionHTML:     descHTML,
		CreatedAtLabel:      mr.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
		MergeCheck:          mergeCheck,
		MergeCheckErr:       mergeCheckErr,
		SourceMissing:       sourceMissing,
		TargetMissing:       targetMissing,
		CanComment:          h.opts.AllowManage && (h.opts.Auth == nil || !p.Anonymous),
		Comments:            comments,
		Commits:             commits,
		CommitsTrimmed:      commitsTrimmed,
		Files:               files,
		TotalAdd:            totalAdd,
		TotalDel:            totalDel,
		DiffTrimmed:         diffTrimmed,
		CIRun:               ciRun,
		CIClass:             ciClass,
		CIRunURL:            ciRunURL,
		CIJobs:              ciJobs,
		ReleasePreviewTag:   releasePreview,
		DiffDataURL:         fmt.Sprintf("%s/-/diff-data?mr=%d", header.BasePath, mr.Number),
		DiffFileURL:         header.BasePath + "/-/diff-file",
		CommentURL:          fmt.Sprintf("%s/-/mrs/%d/comment", header.BasePath, mr.Number),
	}
	if mr.MergedAt != nil {
		data.MergedAtLabel = mr.MergedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	if mr.ClosedAt != nil {
		data.ClosedAtLabel = mr.ClosedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	if len(mr.MergeSHA) >= 8 {
		data.ShortMergeSHA = mr.MergeSHA[:8]
		data.MergeCommitURL = header.BasePath + "/-/commit/" + mr.MergeSHA
	}
	renderTemplate(w, r, gitMRDetailTmpl, data)
}

func (h *handler) handleGitMRCommentSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPull) || (h.opts.Auth != nil && p.Anonymous) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	isJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") ||
		strings.Contains(r.Header.Get("Accept"), "application/json")
	detailURL := fmt.Sprintf("/git/%s/-/mrs/%d", displayName, number)

	var (
		body     string
		filePath string
		line     int
		side     string
	)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var req struct {
			Body     string `json:"body"`
			FilePath string `json:"file_path"`
			Line     int    `json:"line"`
			Side     string `json:"side"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		body = strings.TrimSpace(req.Body)
		filePath = cleanSubPath(req.FilePath)
		line = req.Line
		side = strings.TrimSpace(req.Side)
	} else {
		body = strings.TrimSpace(r.FormValue("body"))
		filePath = cleanSubPath(r.FormValue("file_path"))
		if rawLine := strings.TrimSpace(r.FormValue("line")); rawLine != "" {
			if n, err := strconv.Atoi(rawLine); err == nil && n > 0 {
				line = n
			}
		}
		side = strings.TrimSpace(r.FormValue("side"))
	}
	if filePath != "" {
		if line <= 0 {
			line = 1
		}
		if side != "deletions" {
			side = "additions"
		}
	} else {
		line = 0
		side = ""
	}

	fail := func(status int, msg string) {
		if isJSON {
			http.Error(w, msg, status)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", msg)
	}

	if body == "" {
		fail(http.StatusBadRequest, "Comment body must not be empty")
		return
	}
	if len(body) > 64<<10 {
		fail(http.StatusRequestEntityTooLarge, "Comment body exceeds 64 KiB limit")
		return
	}
	author := p.DisplayName()
	if author == "" {
		author = "local"
	}
	var idBytes [12]byte
	_, _ = rand.Read(idBytes[:])
	created, err := h.opts.MergeRequests.AddMRComment(r.Context(), storage.MRComment{
		ID:       hex.EncodeToString(idBytes[:]),
		Repo:     ociRepo,
		MRNumber: number,
		Author:   author,
		Body:     body,
		FilePath: filePath,
		Line:     line,
		Side:     side,
	})
	if err != nil {
		fail(http.StatusInternalServerError, "Failed to post comment: "+err.Error())
		return
	}
	if isJSON {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(inlineCommentJSON{
			ID:        created.ID,
			Author:    created.Author,
			Body:      created.Body,
			CreatedAt: created.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			FilePath:  created.FilePath,
			Line:      created.Line,
			Side:      created.Side,
		})
		return
	}
	redirectWithFlash(w, r, detailURL, "msg", "Comment added")
}

func (h *handler) handleGitMRMergeSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/mrs/%d", displayName, number)
	mr, err := h.opts.MergeRequests.GetMergeRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrMergeRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	if mr.State != storage.MRStateOpen {
		redirectWithFlash(w, r, detailURL, "err", "Only open merge requests can be merged")
		return
	}

	expectedHeadSHA := strings.TrimSpace(r.FormValue("head_sha"))
	if expectedHeadSHA == "" {
		redirectWithFlash(w, r, detailURL, "err", "Missing head_sha; reload and review the latest commits before merging")
		return
	}

	method := gitpkg.MergeMethod(strings.TrimSpace(r.FormValue("method")))
	if method == "" {
		if h.opts.Status.RequireSignedPushes {
			method = gitpkg.MergeMethodFF
		} else {
			method = gitpkg.MergeMethodMerge
		}
	}
	if h.opts.Status.RequireSignedPushes && method != gitpkg.MergeMethodFF {
		redirectWithFlash(w, r, detailURL, "err", "Only fast-forward merges are permitted when require_signed_pushes is enabled")
		return
	}
	deleteSource := r.FormValue("delete_source") == "1"
	if deleteSource && !p.Can(ociRepo, auth.ActionDelete) {
		deleteSource = false
	}

	authorName := p.DisplayName()
	if authorName == "" {
		authorName = "Cairn"
	}
	authorEmail := authorName
	if !strings.Contains(authorEmail, "@") {
		authorEmail += "@cairn.local"
	}

	commitMsg := fmt.Sprintf("%s (!%d)", mr.Title, mr.Number)
	if method == gitpkg.MergeMethodMerge {
		commitMsg = fmt.Sprintf("Merge branch %q into %s (!%d)\n\n%s", mr.SourceBranch, mr.TargetBranch, mr.Number, mr.Title)
	} else if method == gitpkg.MergeMethodSquash && strings.TrimSpace(mr.Description) != "" {
		commitMsg = fmt.Sprintf("%s (!%d)\n\n%s", mr.Title, mr.Number, strings.TrimSpace(mr.Description))
	}

	store := gitpkg.NewStore(h.scopedReg)
	res, err := store.MergeBranches(r.Context(), ociRepo, gitpkg.MergeOptions{
		SourceBranch:       mr.SourceBranch,
		TargetBranch:       mr.TargetBranch,
		Method:             method,
		AuthorName:         authorName,
		AuthorEmail:        authorEmail,
		CommitMessage:      commitMsg,
		DeleteSourceBranch: deleteSource,
		ExpectedHeadSHA:    expectedHeadSHA,
	})
	if err != nil {
		if errors.Is(err, gitpkg.ErrMergeRefChanged) {
			if st, _, loadErr := store.LoadState(r.Context(), ociRepo); loadErr == nil && st != nil {
				if liveHead := st.Refs["refs/heads/"+mr.SourceBranch]; liveHead != "" && liveHead != mr.HeadSHA {
					mr.HeadSHA = liveHead
					mr.UpdatedAt = time.Now().UTC()
					_ = h.opts.MergeRequests.UpdateMergeRequest(r.Context(), *mr)
				}
			}
			redirectWithFlash(w, r, detailURL, "err", "Source branch changed since you loaded this page; please review the updated diff before merging")
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}

	now := time.Now().UTC()
	mr.State = storage.MRStateMerged
	mr.BaseSHA = res.BaseSHA
	mr.HeadSHA = res.HeadSHA
	mr.MergeSHA = res.MergeSHA
	mr.MergeMethod = string(res.Method)
	mr.MergedBy = authorName
	mr.MergedAt = &now
	mr.UpdatedAt = now
	if err := h.opts.MergeRequests.UpdateMergeRequest(r.Context(), *mr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", "Merged in Git, but failed to update MR record: "+err.Error())
		return
	}
	if h.opts.CIManager != nil {
		_, _ = h.opts.CIManager.TriggerPush(r.Context(), ociRepo, displayName, "refs/heads/"+mr.TargetBranch, res.MergeSHA, authorName)
	}

	msg := fmt.Sprintf("Merged !%d into %s (%s)", mr.Number, mr.TargetBranch, res.Method)
	if res.DeletedSourceBranch {
		msg += fmt.Sprintf(" and deleted %s", mr.SourceBranch)
	}
	redirectWithFlash(w, r, detailURL, "msg", msg)
}

func (h *handler) handleGitMRStateChange(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int, newState string) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/mrs/%d", displayName, number)
	mr, err := h.opts.MergeRequests.GetMergeRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrMergeRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	if mr.State == storage.MRStateMerged {
		redirectWithFlash(w, r, detailURL, "err", "Merged requests cannot change state")
		return
	}
	now := time.Now().UTC()
	mr.State = newState
	mr.UpdatedAt = now
	if newState == storage.MRStateClosed {
		mr.ClosedAt = &now
	} else {
		mr.ClosedAt = nil
	}
	if err := h.opts.MergeRequests.UpdateMergeRequest(r.Context(), *mr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	verb := "Closed"
	if newState == storage.MRStateOpen {
		verb = "Reopened"
	}
	redirectWithFlash(w, r, detailURL, "msg", fmt.Sprintf("%s merge request #%d", verb, mr.Number))
}

func (h *handler) openMRCount(ctx *http.Request, ociRepo string) int {
	if h.opts.MergeRequests == nil {
		return 0
	}
	open, err := h.opts.MergeRequests.ListMergeRequests(ctx.Context(), ociRepo, storage.MRStateOpen)
	if err != nil {
		return 0
	}
	return len(open)
}

func mrCreateURL(basePath, sourceBranch, targetBranch string) string {
	v := url.Values{}
	if sourceBranch != "" {
		v.Set("source", sourceBranch)
	}
	if targetBranch != "" {
		v.Set("target", targetBranch)
	}
	return basePath + "/-/mrs/new?" + v.Encode()
}

const gitMRListContentHTML = `
<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px;">
  <div class="tabs" style="margin-bottom:0;">
    <a class="tab-pill {{if eq .StateFilter "open"}}active{{end}}" href="{{.Repo.BasePath}}/-/mrs?state=open">Open <span class="tab-count">{{.OpenCount}}</span></a>
    <a class="tab-pill {{if eq .StateFilter "merged"}}active{{end}}" href="{{.Repo.BasePath}}/-/mrs?state=merged">Merged <span class="tab-count">{{.MergedCount}}</span></a>
    <a class="tab-pill {{if eq .StateFilter "closed"}}active{{end}}" href="{{.Repo.BasePath}}/-/mrs?state=closed">Closed <span class="tab-count">{{.ClosedCount}}</span></a>
    <a class="tab-pill {{if eq .StateFilter "all"}}active{{end}}" href="{{.Repo.BasePath}}/-/mrs?state=all">All</a>
  </div>
  {{if .Repo.CanPush}}
    <a class="btn btn-primary" href="{{.Repo.BasePath}}/-/mrs/new">+ New Merge Request</a>
  {{end}}
</div>

<div class="card" style="padding:0;overflow-x:auto;">
  {{if .Items}}
    <table>
      <tbody>
        {{range .Items}}
          <tr>
            <td style="width:1%;white-space:nowrap;">
              {{if eq .State "open"}}
                <span class="badge badge-pub">Open</span>
              {{else if eq .State "merged"}}
                <span class="badge badge-mirror">Merged</span>
              {{else}}
                <span class="badge badge-tag">Closed</span>
              {{end}}
            </td>
            <td>
              <a href="{{.URL}}" style="font-weight:600;color:var(--text);">!{{.Number}} {{.Title}}</a>
              <div style="font-size:0.8rem;color:var(--muted);margin-top:2px;">
                <code class="mono">{{.SourceBranch}}</code> &rarr; <code class="mono">{{.TargetBranch}}</code>
                &middot; opened by <strong>{{.Author}}</strong> on {{.CreatedAt}}
              </div>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  {{else}}
    <div class="empty">
      <h2>No {{if ne .StateFilter "all"}}{{.StateFilter}} {{end}}merge requests</h2>
      <p>Push a feature branch and open a merge request to review diffs and merge directly into <code class="mono">{{.Repo.DefaultBranch}}</code>.</p>
    </div>
  {{end}}
</div>
`

const gitMRNewContentHTML = `
<div class="card" style="max-width:720px;">
  <h2 style="margin:0 0 6px;font-size:1.25rem;">New Merge Request</h2>
  <p style="margin:0 0 18px;color:var(--muted);font-size:0.9rem;">Compare a source branch against a target branch and open a merge request for review.</p>

  {{if .Error}}<div class="alert">{{.Error}}</div>{{end}}

  {{if lt (len .Branches) 2}}
    <div class="empty">
      <p>Push at least two branches to this repository before opening a merge request.</p>
    </div>
  {{else}}
    <form method="POST" action="{{.Repo.BasePath}}/-/mrs/new">
      <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px;">
        <div class="field" style="flex:1;min-width:200px;margin-bottom:0;">
          <label for="mr-source">Source branch</label>
          <select id="mr-source" name="source_branch" class="ref-select" style="width:100%;">
            {{range .Branches}}
              <option value="{{.}}" {{if eq . $.SourceBranch}}selected{{end}}>{{.}}</option>
            {{end}}
          </select>
        </div>
        <div class="field" style="flex:1;min-width:200px;margin-bottom:0;">
          <label for="mr-target">Target branch</label>
          <select id="mr-target" name="target_branch" class="ref-select" style="width:100%;">
            {{range .Branches}}
              <option value="{{.}}" {{if eq . $.TargetBranch}}selected{{end}}>{{.}}</option>
            {{end}}
          </select>
        </div>
      </div>
      <div class="field">
        <label for="mr-title">Title</label>
        <input id="mr-title" name="title" type="text" value="{{.Title}}" required autofocus>
      </div>
      <div class="field">
        <label for="mr-desc">Description (Markdown supported)</label>
        <textarea id="mr-desc" name="description" rows="6" placeholder="Summarize what changed and why..." style="width:100%;padding:9px 11px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-family:inherit;font-size:0.9rem;">{{.Description}}</textarea>
      </div>
      <div style="display:flex;gap:10px;justify-content:flex-end;">
        <a class="btn" href="{{.Repo.BasePath}}/-/mrs">Cancel</a>
        <button type="submit" class="btn btn-primary">Create Merge Request</button>
      </div>
    </form>
  {{end}}
</div>
`

const gitMRDetailContentHTML = `
<div class="card" style="margin-bottom:18px;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;">
    <div>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        {{if eq .MR.State "open"}}
          <span class="badge badge-pub">Open</span>
        {{else if eq .MR.State "merged"}}
          <span class="badge badge-mirror">Merged</span>
        {{else}}
          <span class="badge badge-tag">Closed</span>
        {{end}}
        <span class="mono" style="font-size:0.84rem;color:var(--muted);">!{{.MR.Number}}</span>
        <span class="mono" style="font-size:0.84rem;color:var(--muted);">
          <strong>{{.MR.SourceBranch}}</strong> &rarr; <strong>{{.MR.TargetBranch}}</strong>
        </span>
      </div>
      <h2 style="margin:0 0 6px;font-size:1.3rem;">{{.MR.Title}}</h2>
      <div style="font-size:0.85rem;color:var(--muted);">
        Opened by <strong>{{.MR.Author}}</strong> &middot; {{.CreatedAtLabel}}
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <a class="btn" href="{{.Repo.BasePath}}/-/mrs">&larr; All MRs</a>
    </div>
  </div>
  {{if .DescriptionHTML}}
    <div style="margin-top:16px;padding-top:16px;border-top:1px solid var(--border);">
      <article class="markdown-body">{{.DescriptionHTML}}</article>
    </div>
  {{end}}
</div>

{{if eq .MR.State "merged"}}
  <div class="card" style="margin-bottom:18px;border-color:#7c3aed;">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
      <div>
        <span class="badge badge-mirror" style="margin-right:8px;">Merged</span>
        Merged into <code class="mono">{{.MR.TargetBranch}}</code> by <strong>{{.MR.MergedBy}}</strong>
        {{if .MR.MergeMethod}}via <code class="mono">{{.MR.MergeMethod}}</code>{{end}}
        {{if .MergedAtLabel}}&middot; {{.MergedAtLabel}}{{end}}
      </div>
      {{if .MergeCommitURL}}
        <a class="btn mono" href="{{.MergeCommitURL}}">Commit {{.ShortMergeSHA}} &rarr;</a>
      {{end}}
    </div>
  </div>
{{else if eq .MR.State "closed"}}
  <div class="card" style="margin-bottom:18px;">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
      <div style="color:var(--muted);">This merge request is closed{{if .ClosedAtLabel}} ({{.ClosedAtLabel}}){{end}}.</div>
      {{if .Repo.CanPush}}
        <form method="POST" action="{{.Repo.BasePath}}/-/mrs/{{.MR.Number}}/reopen" style="margin:0;">
          <button type="submit" class="btn">Reopen</button>
        </form>
      {{end}}
    </div>
  </div>
{{else}}
  <div class="card" style="margin-bottom:18px;">
    {{if or .CIRun .ReleasePreviewTag}}
      <div style="margin-bottom:12px;padding-bottom:12px;border-bottom:1px solid var(--border);">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          {{if .CIRun}}
            <a class="badge {{.CIClass}}" href="{{.CIRunURL}}">CI #{{.CIRun.Number}}: {{.CIRun.Status}}</a>
            <span style="font-size:0.84rem;color:var(--muted);">for latest commit <code class="mono">{{slice .CIRun.CommitSHA 0 8}}</code></span>
          {{end}}
          {{if .ReleasePreviewTag}}
            <span class="badge badge-pub mono">Will release {{.ReleasePreviewTag}} on merge</span>
          {{end}}
        </div>
        {{if .CIJobs}}
          <div class="ci-checks-list">
            {{range .CIJobs}}
              <a class="ci-check-pill ci-check-{{.Status}}" href="{{.URL}}" title="{{.Name}}: {{.Status}} ({{.Duration}})">
                <span class="ci-check-icon">{{.Icon}}</span>
                <strong class="mono">{{.Name}}</strong>
                <span style="color:var(--muted);">{{.Status}}</span>
                {{if ne .Duration "—"}}<span class="mono" style="color:var(--muted);font-size:0.74rem;">{{.Duration}}</span>{{end}}
              </a>
            {{end}}
          </div>
        {{end}}
      </div>
    {{end}}
    {{if or .SourceMissing .TargetMissing}}
      <div style="color:var(--danger);font-size:0.9rem;margin-bottom:12px;">
        {{if .SourceMissing}}Source branch <code class="mono">{{.MR.SourceBranch}}</code> no longer exists.{{end}}
        {{if .TargetMissing}}Target branch <code class="mono">{{.MR.TargetBranch}}</code> no longer exists.{{end}}
      </div>
    {{else if .MergeCheckErr}}
      <div class="alert">{{.MergeCheckErr}}</div>
    {{else if .MergeCheck}}
      {{if .MergeCheck.AlreadyMerged}}
        <div style="color:var(--muted);font-size:0.9rem;margin-bottom:12px;">
          <code class="mono">{{.MR.SourceBranch}}</code> has no unmerged commits relative to <code class="mono">{{.MR.TargetBranch}}</code>.
        </div>
      {{else if .MergeCheck.Mergeable}}
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;">
          <span class="badge badge-pub">Ready to merge</span>
          <span style="font-size:0.88rem;color:var(--muted);">
            {{if .MergeCheck.CanFastForward}}Clean fast-forward available (merge commit and squash also supported).{{else}}No conflicting files — ready for merge commit or squash.{{end}}
          </span>
        </div>
        {{if .Repo.CanPush}}
          {{if and .RequireSignedPushes (not .MergeCheck.CanFastForward)}}
            <div style="color:var(--muted);font-size:0.88rem;">Fast-forward merge is required when <code class="mono">require_signed_pushes</code> is enabled; rebase <code class="mono">{{.MR.SourceBranch}}</code> onto <code class="mono">{{.MR.TargetBranch}}</code> locally with signed commits and push.</div>
          {{else}}
            <form method="POST" action="{{.Repo.BasePath}}/-/mrs/{{.MR.Number}}/merge" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
              <input type="hidden" name="head_sha" value="{{.LiveHeadSHA}}">
              <select name="method" class="ref-select" aria-label="Merge strategy">
                {{if not .RequireSignedPushes}}
                  <option value="merge">Merge commit</option>
                  <option value="squash">Squash and merge</option>
                {{end}}
                {{if .MergeCheck.CanFastForward}}<option value="ff">Fast-forward</option>{{end}}
              </select>
              {{if .Repo.CanDelete}}
                <label style="display:inline-flex;align-items:center;gap:6px;font-size:0.86rem;color:var(--muted);cursor:pointer;">
                  <input type="checkbox" name="delete_source" value="1">
                  Delete <code class="mono">{{.MR.SourceBranch}}</code>
                </label>
              {{end}}
              <button type="submit" class="btn btn-primary">Merge</button>
            </form>
          {{end}}
        {{end}}
      {{else}}
        <div style="margin-bottom:12px;">
          <span class="badge badge-warn" style="margin-right:8px;">Merge conflict</span>
          <span style="font-size:0.9rem;">Conflicting file(s): <code class="mono">{{join .MergeCheck.Conflicts ", "}}</code></span>
          <p style="margin:8px 0 0;font-size:0.84rem;color:var(--muted);">Resolve locally with <code class="mono">git fetch origin &amp;&amp; git rebase origin/{{.MR.TargetBranch}}</code> and push to update this MR.</p>
        </div>
      {{end}}
    {{end}}
    {{if .Repo.CanPush}}
      <div style="margin-top:12px;padding-top:12px;border-top:1px solid var(--border);display:flex;justify-content:flex-end;">
        <form method="POST" action="{{.Repo.BasePath}}/-/mrs/{{.MR.Number}}/close" style="margin:0;">
          <button type="submit" class="btn">Close MR</button>
        </form>
      </div>
    {{end}}
  </div>
{{end}}

{{if .Commits}}
  <details class="card collapsible-card" style="padding:0;overflow:hidden;margin-bottom:20px;">
    <summary class="blob-header">
      <strong><span class="collapsible-caret">&#9656;</span>Commits ({{len .Commits}}{{if .CommitsTrimmed}}+{{end}})</strong>
      <span class="mono" style="font-size:0.8rem;color:var(--muted);">{{.MR.TargetBranch}} &rarr; {{.MR.SourceBranch}}</span>
    </summary>
    <div style="overflow-x:auto;">
      <table>
        <tbody>
          {{range .Commits}}
            <tr>
              <td><a href="{{.URL}}" style="font-weight:600;color:var(--text);">{{.Subject}}</a></td>
              <td style="color:var(--muted);white-space:nowrap;">{{.AuthorName}}</td>
              <td class="mono" style="color:var(--muted);font-size:0.82rem;white-space:nowrap;">{{.When}}</td>
              <td class="mono" style="text-align:right;white-space:nowrap;">
                {{if eq .SigStatus "verified"}}<span class="badge badge-pub" style="margin-right:6px;" title="Signed by {{.SigSigner}} ({{.SigFormat}} {{.SigKeyID}})">Verified</span>{{else if eq .SigStatus "unverified"}}<span class="badge badge-tag" style="margin-right:6px;" title="{{.SigReason}}">Unverified</span>{{else if eq .SigStatus "invalid"}}<span class="badge badge-warn" style="margin-right:6px;" title="{{.SigReason}}">Invalid sig</span>{{end}}
                <a href="{{.URL}}">{{.ShortHash}}</a>
              </td>
            </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </details>
{{end}}

<div class="card" style="margin-bottom:20px;">
  <h3 style="margin:0 0 14px;font-size:1.05rem;">Discussion ({{len .Comments}})</h3>
  {{range .Comments}}
    <div style="border:1px solid var(--border);border-radius:8px;padding:12px 14px;margin-bottom:12px;">
      <div style="font-size:0.82rem;color:var(--muted);margin-bottom:8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span><strong>{{.Author}}</strong> &middot; {{.CreatedAt}}</span>
        {{if .FilePath}}<span class="badge badge-tag mono">{{.FilePath}}:{{.Line}}</span>{{end}}
      </div>
      <article class="markdown-body">{{.BodyHTML}}</article>
    </div>
  {{end}}
  {{if .CanComment}}
    <form method="POST" action="{{.Repo.BasePath}}/-/mrs/{{.MR.Number}}/comment">
      <div class="field">
        <label for="mr-comment-body">Leave a comment</label>
        <textarea id="mr-comment-body" name="body" rows="3" placeholder="Add a review note or comment (Markdown supported)..." required style="width:100%;padding:9px 11px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-family:inherit;font-size:0.9rem;"></textarea>
      </div>
      <button type="submit" class="btn btn-primary">Comment</button>
    </form>
  {{end}}
</div>

{{if .Files}}
  <div class="cairn-diff-app" data-diff-url="{{.DiffDataURL}}" data-file-url="{{.DiffFileURL}}" data-comment-url="{{.CommentURL}}" data-can-comment="{{if .CanComment}}true{{else}}false{{end}}" data-scope-key="mr:{{.Repo.OCIRepo}}:{{.MR.Number}}">
  <div style="margin-bottom:12px;font-size:0.88rem;color:var(--muted);">
    Showing <strong>{{len .Files}}</strong> changed file{{if ne (len .Files) 1}}s{{end}}
    (<span style="color:#16a34a;font-weight:600;">+{{.TotalAdd}}</span> /
     <span style="color:var(--danger);font-weight:600;">-{{.TotalDel}}</span>)
    {{if .DiffTrimmed}}<span class="badge badge-tag" style="margin-left:8px;">diff truncated</span>{{end}}
  </div>

  {{range .Files}}
    <div class="card" style="padding:0;overflow:hidden;margin-bottom:16px;">
      <div class="blob-header">
        <div class="mono" style="font-size:0.84rem;">
          <span class="badge badge-tag" style="margin-right:6px;">{{.Status}}</span>
          <strong>{{.Name}}</strong>
        </div>
        <div class="mono" style="font-size:0.8rem;">
          {{if .IsBinary}}
            <span style="color:var(--muted);">binary</span>
          {{else}}
            <span style="color:#16a34a;">+{{.Added}}</span>
            <span style="color:var(--danger);margin-left:6px;">-{{.Deleted}}</span>
          {{end}}
        </div>
      </div>
      {{if not .IsBinary}}
        <div class="code-wrap">
          <table class="diff-table">
            <tbody>
              {{range .Lines}}
                <tr class="{{.Class}}"><td class="lc">{{.Text}}</td></tr>
              {{end}}
            </tbody>
          </table>
        </div>
      {{end}}
    </div>
  {{end}}
  </div>
{{end}}
`
