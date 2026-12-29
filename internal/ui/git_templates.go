package ui

var (
	gitTreeTmpl         = mustParsePage("git_tree", gitRepoHeaderHTML+gitTreeContentHTML)
	gitBlobTmpl         = mustParsePage("git_blob", gitRepoHeaderHTML+gitBlobContentHTML)
	gitCommitsTmpl      = mustParsePage("git_commits", gitRepoHeaderHTML+gitCommitsContentHTML)
	gitCommitDetailTmpl = mustParsePage("git_commit_detail", gitRepoHeaderHTML+gitCommitDetailContentHTML)
	gitRefsTmpl         = mustParsePage("git_refs", gitRepoHeaderHTML+gitRefsContentHTML)
)

const gitRepoHeaderHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Back to catalog</a>
  &nbsp;/&nbsp;
  <a href="/?type=git">Git</a>
</div>

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
      <span class="badge badge-git">Git</span>
      <span class="badge badge-tag">{{.Repo.RefCount}} refs</span>
      <span class="badge badge-tag">{{.Repo.PackCount}} pack{{if ne .Repo.PackCount 1}}s{{end}}</span>
      {{if .Repo.HasBundle}}<span class="badge badge-tag">bundle-uri</span>{{end}}
    </div>
    <h1><a href="{{.Repo.BasePath}}" style="color:var(--text);">{{.Repo.DisplayName}}</a></h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    {{if .Repo.ReleasesURL}}<a class="btn" href="{{.Repo.ReleasesURL}}">Releases &rarr;</a>{{end}}
    <a class="btn" href="{{.Repo.TarGzURL}}">.tar.gz</a>
    <a class="btn" href="{{.Repo.ZipURL}}">.zip</a>
    <a class="btn" href="{{.Repo.OCIURL}}">Inspect OCI Artifact &rarr;</a>
  </div>
</div>

<div class="git-toolbar">
  <div class="git-subnav">
    <a class="tab-pill {{if eq .Repo.ActiveTab "code"}}active{{end}}" href="{{.Repo.BasePath}}/-/tree/{{.Repo.CurrentRef}}">Code</a>
    <a class="tab-pill {{if eq .Repo.ActiveTab "commits"}}active{{end}}" href="{{.Repo.BasePath}}/-/commits/{{.Repo.CurrentRef}}">Commits</a>
    <a class="tab-pill {{if eq .Repo.ActiveTab "refs"}}active{{end}}" href="{{.Repo.BasePath}}/-/refs">Branches &amp; Tags</a>
  </div>
  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
    {{if .Repo.RefOptions}}
      <select class="ref-select" aria-label="Switch branch or tag" onchange="if(this.value)location.href=this.value">
        {{range .Repo.RefOptions}}
          <option value="{{.URL}}" {{if .Active}}selected{{end}}>{{if eq .Kind "tag"}}tag: {{end}}{{.Name}}</option>
        {{end}}
      </select>
    {{end}}
    <div class="clone-pill">
      <code class="mono">{{.Repo.CloneURL}}</code>
      <button type="button" class="btn" style="padding:4px 9px;font-size:0.78rem;" data-copy="git clone {{.Repo.CloneURL}}">Copy clone</button>
    </div>
  </div>
</div>
`

const gitTreeContentHTML = `
{{if .IsEmptyRepo}}
  <div class="card empty">
    <h2>Empty Git repository</h2>
    <p>Push your first commits to this repository:</p>
    <pre class="code" style="text-align:left;max-width:640px;margin:14px auto;">git remote add origin {{.Repo.CloneURL}}
git push -u origin main</pre>
  </div>
{{else}}
  {{if .Breadcrumbs}}
    <div class="breadcrumbs mono">
      <a href="{{.Repo.BasePath}}/-/tree/{{.Repo.CurrentRef}}">{{.Repo.DisplayName}}</a>
      {{range .Breadcrumbs}}
        <span>/</span>
        <a href="{{.URL}}">{{.Name}}</a>
      {{end}}
    </div>
  {{end}}

  {{if .HeadCommit}}
    <div class="commit-bar">
      <div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
        <strong>{{.HeadCommit.AuthorName}}</strong>
        <a href="{{.HeadCommit.URL}}" style="color:var(--text);margin-left:6px;">{{.HeadCommit.Subject}}</a>
      </div>
      <div class="mono" style="color:var(--muted);font-size:0.82rem;white-space:nowrap;">
        <a href="{{.HeadCommit.URL}}">{{.HeadCommit.ShortHash}}</a> &middot; {{.HeadCommit.When}}
      </div>
    </div>
  {{end}}

  <div class="card" style="padding:0;overflow-x:auto;margin-bottom:22px;">
    <table class="tree-table">
      <tbody>
        {{if .ParentURL}}
          <tr>
            <td class="mono"><a href="{{.ParentURL}}">..</a></td>
            <td></td>
            <td></td>
          </tr>
        {{end}}
        {{range .Entries}}
          <tr>
            <td class="mono">
              {{if .IsDir}}
                <span class="tree-icon">&#128193;</span> <a href="{{.URL}}" style="font-weight:600;">{{.Name}}/</a>
              {{else if .IsSub}}
                <span class="tree-icon">&#128279;</span> {{.Name}} <span class="badge badge-tag">submodule</span>
              {{else if .IsLink}}
                <span class="tree-icon">&#10148;</span> <a href="{{.URL}}">{{.Name}}</a> <span class="badge badge-tag">symlink</span>
              {{else}}
                <span class="tree-icon">&#128196;</span> <a href="{{.URL}}">{{.Name}}</a>
              {{end}}
            </td>
            <td class="mono" style="color:var(--muted);font-size:0.8rem;text-align:right;white-space:nowrap;">{{.Size}}</td>
            <td class="mono" style="color:var(--muted);font-size:0.78rem;text-align:right;width:1%;white-space:nowrap;">{{.Mode}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  {{if .ReadmeHTML}}
    <div class="card">
      <div class="snippet-label" style="margin-bottom:14px;">{{.ReadmeName}}</div>
      <article class="markdown-body">{{.ReadmeHTML}}</article>
    </div>
  {{end}}
{{end}}
`

const gitBlobContentHTML = `
<div class="breadcrumbs mono">
  <a href="{{.Repo.BasePath}}/-/tree/{{.Repo.CurrentRef}}">{{.Repo.DisplayName}}</a>
  {{range .Breadcrumbs}}
    <span>/</span>
    <a href="{{.URL}}">{{.Name}}</a>
  {{end}}
</div>

<div class="card" style="padding:0;overflow:hidden;">
  <div class="blob-header">
    <div class="mono" style="font-size:0.85rem;">
      <strong>{{.Filename}}</strong>
      <span style="color:var(--muted);margin-left:8px;">{{.SizeLabel}}{{if .LineCount}} &middot; {{.LineCount}} lines{{end}}{{if .LangName}} &middot; {{.LangName}}{{end}}</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      {{if .IsMarkdown}}
        <a class="btn" href="{{.ToggleURL}}">{{if .RenderAsMD}}Source{{else}}Rendered{{end}}</a>
      {{end}}
      {{if .RawCode}}
        <button type="button" class="btn" data-copy-target="raw-blob-payload">Copy</button>
      {{end}}
      <a class="btn" href="{{.RawURL}}">Raw</a>
    </div>
  </div>

  {{if .IsImage}}
    <div class="image-stage">
      <img src="{{.RawURL}}" alt="{{.CurrentPath}}">
    </div>
  {{else if .IsBinary}}
    <div class="empty">
      <h2>Binary file</h2>
      <p>Binary content ({{.SizeLabel}}) cannot be displayed inline.</p>
      <p><a class="btn btn-primary" href="{{.RawURL}}" download="{{.Filename}}">Download raw file</a></p>
    </div>
  {{else if .IsTooLarge}}
    <div class="empty">
      <h2>File too large to render inline</h2>
      <p>This file is {{.SizeLabel}} (inline preview limit is 2 MiB).</p>
      <p><a class="btn btn-primary" href="{{.RawURL}}" download="{{.Filename}}">Download raw file</a></p>
    </div>
  {{else if .RenderAsMD}}
    <div style="padding:24px 28px;">
      <article class="markdown-body">{{.MarkdownHTML}}</article>
    </div>
  {{else}}
    <div class="code-wrap">{{.CodeHTML}}</div>
  {{end}}
  {{if .RawCode}}<textarea id="raw-blob-payload" style="display:none;">{{.RawCode}}</textarea>{{end}}
</div>
`

const gitCommitsContentHTML = `
<div class="card" style="padding:0;overflow-x:auto;">
  <table>
    <thead>
      <tr>
        <th>Commit</th>
        <th>Author</th>
        <th>Date</th>
        <th style="text-align:right;">Browse</th>
      </tr>
    </thead>
    <tbody>
      {{range .Commits}}
        <tr>
          <td>
            <a href="{{.URL}}" style="font-weight:600;color:var(--text);">{{.Subject}}</a>
          </td>
          <td style="color:var(--muted);white-space:nowrap;">{{.AuthorName}}</td>
          <td class="mono" style="color:var(--muted);font-size:0.82rem;white-space:nowrap;">{{.When}}</td>
          <td class="mono" style="text-align:right;white-space:nowrap;">
            <a href="{{.URL}}">{{.ShortHash}}</a> &middot; <a href="{{.TreeURL}}">Tree</a>
          </td>
        </tr>
      {{end}}
    </tbody>
  </table>
</div>
{{if .NextURL}}
  <div style="margin-top:16px;text-align:right;">
    <a class="btn" href="{{.NextURL}}">Older commits &rarr;</a>
  </div>
{{end}}
`

const gitCommitDetailContentHTML = `
<div class="card" style="margin-bottom:18px;">
  <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:flex-start;">
    <div>
      <h2 style="margin:0 0 6px;font-size:1.2rem;">{{.Commit.Subject}}</h2>
      {{if .Commit.Body}}<pre class="readme" style="margin:8px 0 12px;color:var(--muted);">{{.Commit.Body}}</pre>{{end}}
      <div style="font-size:0.86rem;color:var(--muted);">
        <strong>{{.Commit.AuthorName}}</strong> &lt;{{.Commit.AuthorMail}}&gt; &middot; {{.Commit.When}}
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <span class="badge badge-tag">{{.Commit.ShortHash}}</span>
      <a class="btn" href="{{.Commit.TreeURL}}">Browse files</a>
    </div>
  </div>
  {{if .Commit.Parents}}
    <div style="margin-top:10px;font-size:0.82rem;color:var(--muted);" class="mono">
      Parents:
      {{range .Commit.Parents}}
        <a href="{{$.Repo.BasePath}}/-/commit/{{.}}">{{slice . 0 8}}</a>
      {{end}}
    </div>
  {{end}}
</div>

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
`

const gitRefsContentHTML = `
<div class="card" style="padding:0;overflow-x:auto;margin-bottom:20px;">
  <div class="blob-header"><strong>Branches ({{len .Branches}})</strong></div>
  {{if .Branches}}
    <table>
      <tbody>
        {{range .Branches}}
          <tr>
            <td class="mono" style="font-weight:600;">
              <a href="{{.TreeURL}}">{{.Name}}</a>
              {{if .IsHead}}<span class="badge badge-git" style="margin-left:6px;">default</span>{{end}}
            </td>
            <td style="color:var(--muted);">{{.Subject}}</td>
            <td class="mono" style="color:var(--muted);font-size:0.8rem;white-space:nowrap;">{{.ShortOID}} &middot; {{.When}}</td>
            <td style="text-align:right;white-space:nowrap;">
              <a href="{{.TarGzURL}}">.tar.gz</a> &middot; <a href="{{.ZipURL}}">.zip</a>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  {{else}}
    <div class="empty"><p>No branches yet.</p></div>
  {{end}}
</div>

<div class="card" style="padding:0;overflow-x:auto;">
  <div class="blob-header"><strong>Tags ({{len .Tags}})</strong></div>
  {{if .Tags}}
    <table>
      <tbody>
        {{range .Tags}}
          <tr>
            <td class="mono" style="font-weight:600;"><a href="{{.TreeURL}}">{{.Name}}</a></td>
            <td style="color:var(--muted);">{{.Subject}}</td>
            <td class="mono" style="color:var(--muted);font-size:0.8rem;white-space:nowrap;">{{.ShortOID}} &middot; {{.When}}</td>
            <td style="text-align:right;white-space:nowrap;">
              <a href="{{.TarGzURL}}">.tar.gz</a> &middot; <a href="{{.ZipURL}}">.zip</a>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  {{else}}
    <div class="empty"><p>No tags yet.</p></div>
  {{end}}
</div>
`
