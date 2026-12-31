package ui

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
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
