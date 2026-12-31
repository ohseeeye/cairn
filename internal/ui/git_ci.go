package ui

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
)

type gitCIRunRow struct {
	Number       int
	Status       string
	StatusClass  string
	Event        string
	RefName      string
	TargetBranch string
	PRNumber     int
	ShortSHA     string
	CommitURL    string
	ReleaseTag   string
	TriggerUser  string
	CreatedAt    string
	Duration     string
	URL          string
}

type gitCIListPageData struct {
	basePageData
	Repo       gitRepoHeader
	CIEnabled  bool
	Runs       []gitCIRunRow
	Refs       []string
	CanTrigger bool
}

type gitCIJobView struct {
	Name        string
	Status      string
	StatusClass string
	ExitCode    int
	Duration    string
	Logs        string
	Artifacts   []storage.PublishedArtifact
}

type gitCIDetailPageData struct {
	basePageData
	Repo        gitRepoHeader
	CIEnabled   bool
	Run         storage.CIRun
	StatusClass string
	ShortSHA    string
	CommitURL   string
	CreatedAt   string
	Duration    string
	IsActive    bool
	CanControl  bool
	Jobs        []gitCIJobView
}

func ciStatusBadgeClass(status string) string {
	switch status {
	case storage.CIStatusPassed:
		return "badge-pub"
	case storage.CIStatusFailed:
		return "badge-warn"
	case storage.CIStatusRunning, storage.CIStatusQueued:
		return "badge-cache"
	default:
		return "badge-tag"
	}
}

func ciStatusIcon(status string) string {
	switch status {
	case storage.CIStatusPassed:
		return "✓"
	case storage.CIStatusFailed:
		return "✕"
	case storage.CIStatusRunning:
		return "●"
	case storage.CIStatusQueued:
		return "◷"
	default:
		return "○"
	}
}

func formatCIDuration(started, finished *time.Time) string {
	if started == nil {
		return "—"
	}
	end := time.Now().UTC()
	if finished != nil {
		end = *finished
	}
	d := end.Sub(*started).Round(time.Second)
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return "<1s"
	}
	return d.String()
}

func (h *handler) attachCommitCI(r *http.Request, ociRepo, basePath string, sum *gitCommitSummary) {
	if h.opts.CIStore == nil || sum == nil || sum.Hash == "" {
		return
	}
	run, err := h.opts.CIStore.LatestCIRunForCommit(r.Context(), ociRepo, sum.Hash)
	if err != nil || run == nil {
		return
	}
	sum.CIStatus = run.Status
	sum.CIClass = ciStatusBadgeClass(run.Status)
	sum.CIRunNumber = run.Number
	sum.CIRunURL = fmt.Sprintf("%s/-/ci/%d", basePath, run.Number)
}

func (h *handler) handleGitCIGet(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL, sub string,
) {
	if h.opts.CIStore == nil && h.opts.CIManager == nil {
		http.NotFound(w, r)
		return
	}
	sub = strings.Trim(sub, "/")
	if sub == "" {
		h.renderGitCIList(w, r, p, st, ociRepo, displayName, baseURL)
		return
	}
	num, err := strconv.Atoi(sub)
	if err != nil || num <= 0 {
		http.NotFound(w, r)
		return
	}
	h.renderGitCIDetail(w, r, p, st, ociRepo, displayName, baseURL, num)
}

func (h *handler) handleGitCIPost(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	ociRepo, displayName, sub string,
) {
	if h.opts.CIManager == nil {
		http.Error(w, "CI runner is not enabled", http.StatusForbidden)
		return
	}
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	basePath := "/git/" + displayName
	sub = strings.Trim(sub, "/")
	if sub == "run" {
		ref := strings.TrimSpace(r.FormValue("ref"))
		user := p.DisplayName()
		if user == "" {
			user = "local"
		}
		run, err := h.opts.CIManager.TriggerManual(r.Context(), ociRepo, displayName, ref, user)
		if err != nil {
			redirectWithFlash(w, r, basePath+"/-/ci", "err", err.Error())
			return
		}
		if run == nil {
			redirectWithFlash(w, r, basePath+"/-/ci", "err", "No CI pipeline matched")
			return
		}
		redirectWithFlash(w, r, fmt.Sprintf("%s/-/ci/%d", basePath, run.Number), "msg", fmt.Sprintf("Started CI run #%d", run.Number))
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
	detailURL := fmt.Sprintf("%s/-/ci/%d", basePath, num)

	switch op {
	case "cancel":
		if h.opts.CIManager.CancelRun(ociRepo, num) {
			redirectWithFlash(w, r, detailURL, "msg", fmt.Sprintf("Cancellation requested for run #%d", num))
		} else {
			redirectWithFlash(w, r, detailURL, "err", "Run is no longer active")
		}
	case "rerun":
		if h.opts.CIStore == nil {
			http.NotFound(w, r)
			return
		}
		prev, _, err := h.opts.CIStore.GetCIRun(r.Context(), ociRepo, num)
		if err != nil {
			redirectWithFlash(w, r, basePath+"/-/ci", "err", err.Error())
			return
		}
		user := p.DisplayName()
		if user == "" {
			user = "local"
		}
		run, err := h.opts.CIManager.TriggerManual(r.Context(), ociRepo, displayName, prev.Ref, user)
		if err != nil {
			redirectWithFlash(w, r, detailURL, "err", err.Error())
			return
		}
		redirectWithFlash(w, r, fmt.Sprintf("%s/-/ci/%d", basePath, run.Number), "msg", fmt.Sprintf("Re-ran pipeline as #%d", run.Number))
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) renderGitCIList(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "ci")
	var rows []gitCIRunRow
	if h.opts.CIStore != nil {
		runs, err := h.opts.CIStore.ListCIRuns(r.Context(), ociRepo, 50)
		if err != nil {
			http.Error(w, "failed to load CI runs", http.StatusInternalServerError)
			return
		}
		for _, run := range runs {
			shortSHA := run.CommitSHA
			if len(shortSHA) > 8 {
				shortSHA = shortSHA[:8]
			}
			rows = append(rows, gitCIRunRow{
				Number:       run.Number,
				Status:       run.Status,
				StatusClass:  ciStatusBadgeClass(run.Status),
				Event:        run.Event,
				RefName:      run.RefName,
				TargetBranch: run.TargetBranch,
				PRNumber:     run.PRNumber,
				ShortSHA:     shortSHA,
				CommitURL:    header.BasePath + "/-/commit/" + run.CommitSHA,
				ReleaseTag:   run.ReleaseTag,
				TriggerUser:  run.TriggerUser,
				CreatedAt:    run.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
				Duration:     formatCIDuration(run.StartedAt, run.FinishedAt),
				URL:          fmt.Sprintf("%s/-/ci/%d", header.BasePath, run.Number),
			})
		}
	}

	var refs []string
	for _, full := range gitpkg.SortedRefNames(st.Refs) {
		if b, ok := strings.CutPrefix(full, "refs/heads/"); ok {
			refs = append(refs, b)
		} else if t, ok := strings.CutPrefix(full, "refs/tags/"); ok {
			refs = append(refs, t)
		}
	}

	data := gitCIListPageData{
		basePageData: h.baseData(r, p, "CI Pipelines · "+displayName, "catalog"),
		Repo:         header,
		CIEnabled:    h.opts.CIManager != nil,
		Runs:         rows,
		Refs:         refs,
		CanTrigger:   h.opts.CIManager != nil && header.CanPush && len(refs) > 0,
	}
	renderTemplate(w, r, gitCIListTmpl, data)
}

func (h *handler) renderGitCIDetail(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	ociRepo, displayName, baseURL string,
	number int,
) {
	if h.opts.CIStore == nil {
		http.NotFound(w, r)
		return
	}
	run, jobs, err := h.opts.CIStore.GetCIRun(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrCIRunNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to load CI run", http.StatusInternalServerError)
		return
	}

	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "ci")
	shortSHA := run.CommitSHA
	if len(shortSHA) > 8 {
		shortSHA = shortSHA[:8]
	}

	jobViews := make([]gitCIJobView, 0, len(jobs))
	for _, j := range jobs {
		jobViews = append(jobViews, gitCIJobView{
			Name:        j.Name,
			Status:      j.Status,
			StatusClass: ciStatusBadgeClass(j.Status),
			ExitCode:    j.ExitCode,
			Duration:    formatCIDuration(j.StartedAt, j.FinishedAt),
			Logs:        j.Logs,
			Artifacts:   j.Artifacts,
		})
	}

	isActive := run.Status == storage.CIStatusQueued || run.Status == storage.CIStatusRunning
	data := gitCIDetailPageData{
		basePageData: h.baseData(r, p, fmt.Sprintf("CI #%d · %s", run.Number, displayName), "catalog"),
		Repo:         header,
		CIEnabled:    h.opts.CIManager != nil,
		Run:          *run,
		StatusClass:  ciStatusBadgeClass(run.Status),
		ShortSHA:     shortSHA,
		CommitURL:    header.BasePath + "/-/commit/" + run.CommitSHA,
		CreatedAt:    run.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
		Duration:     formatCIDuration(run.StartedAt, run.FinishedAt),
		IsActive:     isActive,
		CanControl:   h.opts.CIManager != nil && header.CanPush,
		Jobs:         jobViews,
	}
	renderTemplate(w, r, gitCIDetailTmpl, data)
}
