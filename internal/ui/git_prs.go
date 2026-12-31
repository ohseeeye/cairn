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

type gitPRRow struct {
	Number       int
	Title        string
	Author       string
	SourceBranch string
	TargetBranch string
	State        string
	CreatedAt    string
	URL          string
}

type gitPRListPageData struct {
	basePageData
	Repo        gitRepoHeader
	StateFilter string
	OpenCount   int
	MergedCount int
	ClosedCount int
	Items       []gitPRRow
}

type gitPRNewPageData struct {
	basePageData
	Repo         gitRepoHeader
	Branches     []string
	SourceBranch string
	TargetBranch string
	Title        string
	Description  string
	Error        string
}

type gitPRCommentView struct {
	Author    string
	CreatedAt string
	BodyHTML  template.HTML
	FilePath  string
	Line      int
	Side      string
}

type gitPRCIJobView struct {
	Name        string
	Status      string
	StatusClass string
	Icon        string
	Duration    string
	URL         string
}

type gitPRDetailPageData struct {
	basePageData
	Repo                gitRepoHeader
	PR                  storage.PullRequest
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
	Comments            []gitPRCommentView
	Commits             []gitCommitSummary
	CommitsTrimmed      bool
	Files               []gitDiffFile
	TotalAdd            int
	TotalDel            int
	DiffTrimmed         bool
	CIRun               *storage.CIRun
	CIClass             string
	CIRunURL            string
	CIJobs              []gitPRCIJobView
	ReleasePreviewTag   string
	DiffDataURL         string
	DiffFileURL         string
	CommentURL          string
}

func (h *handler) handleGitPRGet(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, sub string,
) {
	if h.opts.PullRequests == nil {
		http.NotFound(w, r)
		return
	}
	sub = strings.Trim(sub, "/")
	switch sub {
	case "":
		h.renderGitPRList(w, r, p, st, ociRepo, displayName, baseURL)
	case "new":
		h.renderGitPRNew(w, r, p, st, ociRepo, displayName, baseURL, http.StatusOK,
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
		h.renderGitPRDetail(w, r, p, st, objStore, ociRepo, displayName, baseURL, num)
	}
}

func (h *handler) handleGitPRPost(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	ociRepo, displayName, sub string,
) {
	if h.opts.PullRequests == nil {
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
		h.handleGitPRCreateSubmit(w, r, p, ociRepo, displayName)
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
	case "edit":
		h.handleGitPREditSubmit(w, r, p, ociRepo, displayName, num)
	case "comment":
		h.handleGitPRCommentSubmit(w, r, p, ociRepo, displayName, num)
	case "merge":
		h.handleGitPRMergeSubmit(w, r, p, ociRepo, displayName, num)
	case "close":
		h.handleGitPRStateChange(w, r, p, ociRepo, displayName, num, storage.PRStateClosed)
	case "reopen":
		h.handleGitPRStateChange(w, r, p, ociRepo, displayName, num, storage.PRStateOpen)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) renderGitPRList(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "prs")
	all, err := h.opts.PullRequests.ListPullRequests(r.Context(), ociRepo, "")
	if err != nil {
		http.Error(w, "failed to list pull requests", http.StatusInternalServerError)
		return
	}

	stateFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	switch stateFilter {
	case storage.PRStateOpen, storage.PRStateMerged, storage.PRStateClosed, "all":
	default:
		stateFilter = storage.PRStateOpen
	}

	var openCount, mergedCount, closedCount int
	var rows []gitPRRow
	for _, pr := range all {
		switch pr.State {
		case storage.PRStateOpen:
			openCount++
		case storage.PRStateMerged:
			mergedCount++
		case storage.PRStateClosed:
			closedCount++
		}
		if stateFilter != "all" && pr.State != stateFilter {
			continue
		}
		rows = append(rows, gitPRRow{
			Number:       pr.Number,
			Title:        pr.Title,
			Author:       pr.Author,
			SourceBranch: pr.SourceBranch,
			TargetBranch: pr.TargetBranch,
			State:        pr.State,
			CreatedAt:    pr.CreatedAt.UTC().Format("2006-01-02"),
			URL:          fmt.Sprintf("%s/-/prs/%d", header.BasePath, pr.Number),
		})
	}
	header.OpenPRCount = openCount

	data := gitPRListPageData{
		basePageData: h.baseData(r, p, "Pull Requests · "+displayName, "catalog"),
		Repo:         header,
		StateFilter:  stateFilter,
		OpenCount:    openCount,
		MergedCount:  mergedCount,
		ClosedCount:  closedCount,
		Items:        rows,
	}
	renderTemplate(w, r, gitPRListTmpl, data)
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

func (h *handler) renderGitPRNew(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
	status int,
	sourceBranch, targetBranch, title, desc, errMsg string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "prs")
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
	data := gitPRNewPageData{
		basePageData: h.baseData(r, p, "New Pull Request · "+displayName, "catalog"),
		Repo:         header,
		Branches:     branches,
		SourceBranch: sourceBranch,
		TargetBranch: targetBranch,
		Title:        title,
		Description:  desc,
		Error:        errMsg,
	}
	renderTemplateStatus(w, r, status, gitPRNewTmpl, data)
}

func (h *handler) renderGitPRDetail(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL string,
	number int,
) {
	pr, err := h.opts.PullRequests.GetPullRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrPullRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to load pull request", http.StatusInternalServerError)
		return
	}

	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "prs")

	var descHTML template.HTML
	var hasMermaid bool
	if strings.TrimSpace(pr.Description) != "" {
		if res, err := renderMarkdown([]byte(pr.Description), "", "", ""); err == nil {
			descHTML = res.HTML
			hasMermaid = res.HasMermaid
		}
	}

	rawComments, err := h.opts.PullRequests.ListPRComments(r.Context(), ociRepo, number)
	if err != nil {
		http.Error(w, "failed to load comments", http.StatusInternalServerError)
		return
	}
	comments := make([]gitPRCommentView, 0, len(rawComments))
	for _, c := range rawComments {
		var bodyHTML template.HTML
		if res, err := renderMarkdown([]byte(c.Body), "", "", ""); err == nil {
			bodyHTML = res.HTML
			if res.HasMermaid {
				hasMermaid = true
			}
		}
		comments = append(comments, gitPRCommentView{
			Author:    c.Author,
			CreatedAt: c.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			BodyHTML:  bodyHTML,
			FilePath:  c.FilePath,
			Line:      c.Line,
			Side:      c.Side,
		})
	}

	// Resolve live base/head commits for open PRs (falling back to snapshotted
	// SHAs for merged/closed PRs whose source branch may have been deleted).
	baseSHA := pr.BaseSHA
	headSHA := pr.HeadSHA
	var (
		mergeCheck    *gitpkg.MergeCheck
		mergeCheckErr string
		sourceMissing bool
		targetMissing bool
	)
	if pr.State == storage.PRStateOpen {
		liveTarget := st.Refs["refs/heads/"+pr.TargetBranch]
		liveSource := st.Refs["refs/heads/"+pr.SourceBranch]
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
			if chk, err := store.CheckMergeability(r.Context(), ociRepo, pr.SourceBranch, pr.TargetBranch); err == nil {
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

	base := h.baseData(r, p, fmt.Sprintf("#%d %s · %s", pr.Number, pr.Title, displayName), "catalog")
	base.ChromaCSS = chromaThemeCSS()
	base.HasMermaid = hasMermaid
	base.HasDiffs = len(files) > 0

	var ciRun *storage.CIRun
	var ciClass, ciRunURL, releasePreview string
	var ciJobs []gitPRCIJobView
	if h.opts.CIStore != nil && headSHA != "" {
		if run, err := h.opts.CIStore.LatestCIRunForCommit(r.Context(), ociRepo, headSHA); err == nil && run != nil {
			ciRun = run
			ciClass = ciStatusBadgeClass(run.Status)
			ciRunURL = fmt.Sprintf("%s/-/ci/%d", header.BasePath, run.Number)
			if _, jobs, err := h.opts.CIStore.GetCIRun(r.Context(), ociRepo, run.Number); err == nil {
				for _, j := range jobs {
					ciJobs = append(ciJobs, gitPRCIJobView{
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
	if pr.State == storage.PRStateOpen && h.opts.CIManager != nil && !sourceMissing && !targetMissing {
		if tag, ok := h.opts.CIManager.PreviewPRReleaseTag(r.Context(), ociRepo, pr.TargetBranch, pr.SourceBranch); ok {
			releasePreview = tag
		}
	}

	data := gitPRDetailPageData{
		basePageData:        base,
		Repo:                header,
		PR:                  *pr,
		LiveHeadSHA:         headSHA,
		RequireSignedPushes: h.opts.Status.RequireSignedPushes,
		DescriptionHTML:     descHTML,
		CreatedAtLabel:      pr.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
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
		DiffDataURL:         fmt.Sprintf("%s/-/diff-data?pr=%d", header.BasePath, pr.Number),
		DiffFileURL:         header.BasePath + "/-/diff-file",
		CommentURL:          fmt.Sprintf("%s/-/prs/%d/comment", header.BasePath, pr.Number),
	}
	if pr.MergedAt != nil {
		data.MergedAtLabel = pr.MergedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	if pr.ClosedAt != nil {
		data.ClosedAtLabel = pr.ClosedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	if len(pr.MergeSHA) >= 8 {
		data.ShortMergeSHA = pr.MergeSHA[:8]
		data.MergeCommitURL = header.BasePath + "/-/commit/" + pr.MergeSHA
	}
	renderTemplate(w, r, gitPRDetailTmpl, data)
}

func (h *handler) openPRCount(ctx *http.Request, ociRepo string) int {
	if h.opts.PullRequests == nil {
		return 0
	}
	open, err := h.opts.PullRequests.ListPullRequests(ctx.Context(), ociRepo, storage.PRStateOpen)
	if err != nil {
		return 0
	}
	return len(open)
}

func prCreateURL(basePath, sourceBranch, targetBranch string) string {
	v := url.Values{}
	if sourceBranch != "" {
		v.Set("source", sourceBranch)
	}
	if targetBranch != "" {
		v.Set("target", targetBranch)
	}
	return basePath + "/-/prs/new?" + v.Encode()
}
