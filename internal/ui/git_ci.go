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

var (
	gitCIListTmpl   = mustParsePage("git_ci_list", gitRepoHeaderHTML+gitCIListContentHTML)
	gitCIDetailTmpl = mustParsePage("git_ci_detail", gitRepoHeaderHTML+gitCIDetailContentHTML)
)

type gitCIRunRow struct {
	Number       int
	Status       string
	StatusClass  string
	Event        string
	RefName      string
	TargetBranch string
	MRNumber     int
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
				MRNumber:     run.MRNumber,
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

const gitCIListContentHTML = `
<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px;">
  <div>
    <h2 style="margin:0;font-size:1.2rem;">CI Pipelines</h2>
    <p style="margin:4px 0 0;font-size:0.86rem;color:var(--muted);">Compose-native pipelines defined in <code class="mono">cairn.compose.yaml</code>.</p>
  </div>
  {{if .CanTrigger}}
    <form method="POST" action="{{.Repo.BasePath}}/-/ci/run" style="display:flex;gap:8px;align-items:center;margin:0;">
      <select name="ref" class="ref-select" aria-label="Ref to run">
        {{range .Refs}}
          <option value="{{.}}" {{if eq . $.Repo.DefaultBranch}}selected{{end}}>{{.}}</option>
        {{end}}
      </select>
      <button type="submit" class="btn btn-primary">Run Pipeline</button>
    </form>
  {{end}}
</div>

{{if not .CIEnabled}}
  <div class="card" style="margin-bottom:16px;font-size:0.88rem;color:var(--muted);">
    CI runner is currently disabled (<code class="mono">ci.enabled: false</code>). Historical runs are shown read-only.
  </div>
{{end}}

{{if .Runs}}
  <div class="card" style="padding:0;overflow-x:auto;">
    <table>
      <thead>
        <tr>
          <th>Run</th>
          <th>Status</th>
          <th>Trigger</th>
          <th>Ref</th>
          <th>Commit</th>
          <th>Release</th>
          <th style="text-align:right;">Duration</th>
        </tr>
      </thead>
      <tbody>
        {{range .Runs}}
          <tr>
            <td class="mono"><a href="{{.URL}}" style="font-weight:600;">#{{.Number}}</a></td>
            <td><span class="badge {{.StatusClass}}">{{.Status}}</span></td>
            <td>
              <span class="badge badge-tag">{{.Event}}</span>
              {{if gt .MRNumber 0}}<a href="{{$.Repo.BasePath}}/-/mrs/{{.MRNumber}}" style="margin-left:4px;font-size:0.82rem;">!{{.MRNumber}}</a>{{end}}
            </td>
            <td class="mono" style="font-size:0.84rem;">{{.RefName}}</td>
            <td class="mono" style="font-size:0.84rem;"><a href="{{.CommitURL}}">{{.ShortSHA}}</a></td>
            <td>{{if .ReleaseTag}}<span class="badge badge-pub mono">{{.ReleaseTag}}</span>{{else}}<span style="color:var(--muted);">—</span>{{end}}</td>
            <td class="mono" style="text-align:right;font-size:0.82rem;color:var(--muted);">{{.Duration}} &middot; {{.CreatedAt}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{else}}
  <div class="card empty">
    <h2>No CI runs yet</h2>
    <p>Add a <code class="mono">cairn.compose.yaml</code> file to this repository and push a commit to run your first Compose CI pipeline.</p>
  </div>
{{end}}
`

const gitCIDetailContentHTML = `
<div class="card" style="margin-bottom:18px;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;">
    <div>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        <span class="badge {{.StatusClass}}">{{.Run.Status}}</span>
        <span class="badge badge-tag">{{.Run.Event}}</span>
        {{if .Run.ReleaseTag}}<span class="badge badge-pub mono">Release {{.Run.ReleaseTag}}</span>{{end}}
        {{if gt .Run.MRNumber 0}}<a class="badge badge-tag" href="{{.Repo.BasePath}}/-/mrs/{{.Run.MRNumber}}">MR !{{.Run.MRNumber}}</a>{{end}}
      </div>
      <h2 style="margin:0 0 6px;font-size:1.25rem;">Pipeline #{{.Run.Number}} &middot; <code class="mono">{{.Run.RefName}}</code></h2>
      <div style="font-size:0.86rem;color:var(--muted);">
        Commit <a class="mono" href="{{.CommitURL}}">{{.ShortSHA}}</a>
        {{if .Run.TriggerUser}}&middot; triggered by <strong>{{.Run.TriggerUser}}</strong>{{end}}
        &middot; {{.CreatedAt}}
        &middot; Duration: <span class="mono">{{.Duration}}</span>
      </div>
      {{if .Run.Error}}
        <div class="alert" style="margin-top:12px;margin-bottom:0;">{{.Run.Error}}</div>
      {{end}}
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <a class="btn" href="{{.Repo.BasePath}}/-/ci">&larr; All Runs</a>
      {{if .CanControl}}
        {{if .IsActive}}
          <form method="POST" action="{{.Repo.BasePath}}/-/ci/{{.Run.Number}}/cancel" style="margin:0;">
            <button type="submit" class="btn">Cancel</button>
          </form>
        {{else}}
          <form method="POST" action="{{.Repo.BasePath}}/-/ci/{{.Run.Number}}/rerun" style="margin:0;">
            <button type="submit" class="btn btn-primary">Re-run</button>
          </form>
        {{end}}
      {{end}}
    </div>
  </div>
</div>

{{range .Jobs}}
  <div id="job-{{.Name}}" class="card" style="padding:0;overflow:hidden;margin-bottom:16px;scroll-margin-top:80px;">
    <div class="blob-header">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span class="badge {{.StatusClass}}">{{.Status}}</span>
        <strong class="mono">{{.Name}}</strong>
        {{if ne .ExitCode 0}}<span class="badge badge-warn mono">exit {{.ExitCode}}</span>{{end}}
      </div>
      <div class="mono" style="font-size:0.8rem;color:var(--muted);">{{.Duration}}</div>
    </div>
    {{if .Artifacts}}
      <div style="padding:10px 16px;border-bottom:1px solid var(--border);background:var(--accent-soft);font-size:0.85rem;">
        <strong style="margin-right:8px;">Published:</strong>
        {{range .Artifacts}}
          {{if .URL}}
            <a class="badge badge-pub mono" href="{{.URL}}" style="margin-right:6px;">{{.Type}}: {{.Name}}</a>
          {{else}}
            <span class="badge badge-pub mono" style="margin-right:6px;">{{.Type}}: {{.Name}}</span>
          {{end}}
        {{end}}
      </div>
    {{end}}
    {{if .Logs}}
      <pre class="code" style="margin:0;border:0;border-radius:0;max-height:520px;overflow:auto;">{{.Logs}}</pre>
    {{else}}
      <div style="padding:14px 16px;font-size:0.84rem;color:var(--muted);">No log output yet.</div>
    {{end}}
  </div>
{{end}}

{{if .IsActive}}
  <script>setTimeout(function(){ window.location.reload(); }, 3500);</script>
{{end}}
`
