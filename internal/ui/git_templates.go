package ui

var (
	gitTreeTmpl         = mustParsePage("git_tree", gitRepoHeaderHTML+gitTreeContentHTML)
	gitBlobTmpl         = mustParsePage("git_blob", gitRepoHeaderHTML+gitBlobContentHTML)
	gitCommitsTmpl      = mustParsePage("git_commits", gitRepoHeaderHTML+gitCommitsContentHTML)
	gitCommitDetailTmpl = mustParsePage("git_commit_detail", gitRepoHeaderHTML+gitCommitDetailContentHTML)
	gitRefsTmpl         = mustParsePage("git_refs", gitRepoHeaderHTML+gitRefsContentHTML)
	gitCompareTmpl      = mustParsePage("git_compare", gitRepoHeaderHTML+gitCompareContentHTML)
	gitSettingsTmpl     = mustParsePage("git_settings", gitRepoHeaderHTML+gitSettingsContentHTML)
	gitNewRepoTmpl      = mustParsePage("git_new_repo", gitNewRepoContentHTML)
)

const gitRepoHeaderHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Back to catalog</a>
  &nbsp;/&nbsp;
  <a href="/?type=git">Git</a>
</div>

{{if .Repo.FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.Repo.FlashMsg}}</div>
{{end}}
{{if .Repo.FlashErr}}
  <div class="alert">{{.Repo.FlashErr}}</div>
{{end}}

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-git">Git</span>
      <span class="badge badge-tag">{{.Repo.RefCount}} refs</span>
      <span class="badge badge-tag">{{.Repo.PackCount}} pack{{if ne .Repo.PackCount 1}}s{{end}}</span>
      {{if .Repo.HasBundle}}<span class="badge badge-tag">bundle-uri</span>{{end}}
      {{if .Repo.IsPublic}}<span class="badge badge-pub">Public</span>{{end}}
      {{range .Repo.UserLabels}}
        <span class="badge badge-tag" style="display:inline-flex;align-items:center;gap:4px;">
          <a href="{{.URL}}" style="color:inherit;">{{.Key}}={{.Value}}</a>
          {{if $.Repo.CanEditLabels}}
            <form method="POST" action="/_manage/{{$.Repo.OCIRepo}}/labels" style="display:inline;margin:0;">
              <input type="hidden" name="op" value="delete">
              <input type="hidden" name="key" value="{{.Key}}">
              <input type="hidden" name="next" value="{{$.Repo.CurrentURL}}">
              <button type="submit" style="border:0;background:none;color:var(--muted);cursor:pointer;padding:0 2px;font-size:0.85em;" title="Remove label">&times;</button>
            </form>
          {{end}}
        </span>
      {{end}}
    </div>
    <h1><a href="{{.Repo.BasePath}}" style="color:var(--text);">{{.Repo.DisplayName}}</a></h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    {{if .Repo.CanEditLabels}}
      <form method="POST" action="/_manage/{{.Repo.OCIRepo}}/labels" style="margin:0;">
        <input type="hidden" name="op" value="toggle-public">
        <input type="hidden" name="next" value="{{.Repo.CurrentURL}}">
        <button type="submit" class="btn">{{if .Repo.IsPublic}}Make Private{{else}}Make Public{{end}}</button>
      </form>
      <details style="position:relative;">
        <summary class="btn" style="list-style:none;">+ Label</summary>
        <div class="card" style="position:absolute;right:0;top:42px;width:270px;z-index:20;box-shadow:0 12px 28px rgba(0,0,0,0.22);">
          <form method="POST" action="/_manage/{{.Repo.OCIRepo}}/labels">
            <input type="hidden" name="op" value="set">
            <input type="hidden" name="next" value="{{.Repo.CurrentURL}}">
            <div class="field"><label>Key</label><input name="key" type="text" placeholder="project" required></div>
            <div class="field"><label>Value</label><input name="value" type="text" placeholder="cairn" required></div>
            <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center;">Save Label</button>
          </form>
        </div>
      </details>
    {{end}}
    {{if .Repo.ReleasesURL}}<a class="btn" href="{{.Repo.ReleasesURL}}">Releases &rarr;</a>{{end}}
    <a class="btn" href="{{.Repo.OCIURL}}">Inspect OCI &rarr;</a>
  </div>
</div>

<nav class="git-tabbar" aria-label="Repository sections">
  <a class="git-tab {{if eq .Repo.ActiveTab "code"}}active{{end}}" href="{{.Repo.BasePath}}/-/tree/{{.Repo.CurrentRef}}">Code</a>
  {{if .Repo.HasMRs}}
    <a class="git-tab {{if eq .Repo.ActiveTab "mrs"}}active{{end}}" href="{{.Repo.BasePath}}/-/mrs">Merge Requests{{if gt .Repo.OpenMRCount 0}} <span class="tab-count">{{.Repo.OpenMRCount}}</span>{{end}}</a>
  {{end}}
  {{if .Repo.HasCI}}
    <a class="git-tab {{if eq .Repo.ActiveTab "ci"}}active{{end}}" href="{{.Repo.BasePath}}/-/ci">CI</a>
  {{end}}
  <a class="git-tab {{if eq .Repo.ActiveTab "commits"}}active{{end}}" href="{{.Repo.BasePath}}/-/commits/{{.Repo.CurrentRef}}">Commits</a>
  <a class="git-tab {{if eq .Repo.ActiveTab "refs"}}active{{end}}" href="{{.Repo.BasePath}}/-/refs">Refs</a>
  <a class="git-tab {{if eq .Repo.ActiveTab "compare"}}active{{end}}" href="{{.Repo.BasePath}}/-/compare">Compare</a>
  {{if or .Repo.CanPush .Repo.CanDelete .Repo.CanEditLabels}}
    <a class="git-tab {{if eq .Repo.ActiveTab "settings"}}active{{end}}" href="{{.Repo.BasePath}}/-/settings">Settings</a>
  {{end}}
</nav>

{{if or (eq .Repo.ActiveTab "code") (eq .Repo.ActiveTab "commits")}}
  <div class="git-code-bar">
    <div>
      {{if .Repo.RefOptions}}
        <select class="ref-select" aria-label="Switch branch or tag" onchange="if(this.value)location.href=this.value">
          {{range .Repo.RefOptions}}
            <option value="{{.URL}}" {{if .Active}}selected{{end}}>{{if eq .Kind "tag"}}tag: {{end}}{{.Name}}</option>
          {{end}}
        </select>
      {{end}}
    </div>
    <details class="clone-menu">
      <summary class="btn btn-primary">&lt;/&gt; Clone &#9662;</summary>
      <div class="card clone-popover">
        <div class="clone-popover-label">HTTPS</div>
        <div class="clone-pill" style="margin-bottom:10px;">
          <code class="mono">{{.Repo.CloneURL}}</code>
          <button type="button" class="btn" style="padding:4px 9px;font-size:0.78rem;" data-copy="git clone {{.Repo.CloneURL}}">Copy</button>
        </div>
        {{if .Repo.SSHCloneURL}}
          <div class="clone-popover-label">SSH</div>
          <div class="clone-pill" style="margin-bottom:10px;">
            <code class="mono">{{.Repo.SSHCloneURL}}</code>
            <button type="button" class="btn" style="padding:4px 9px;font-size:0.78rem;" data-copy="git clone {{.Repo.SSHCloneURL}}">Copy</button>
          </div>
        {{end}}
        {{if gt .Repo.RefCount 0}}
          <div style="border-top:1px solid var(--border);padding-top:10px;margin-top:4px;display:flex;gap:8px;flex-wrap:wrap;">
            <a class="btn" style="flex:1;justify-content:center;font-size:0.8rem;" href="{{.Repo.TarGzURL}}">Download .tar.gz</a>
            <a class="btn" style="flex:1;justify-content:center;font-size:0.8rem;" href="{{.Repo.ZipURL}}">Download .zip</a>
          </div>
        {{end}}
      </div>
    </details>
  </div>
{{end}}
`

const gitTreeContentHTML = `
{{if .IsEmptyRepo}}
  <div class="card empty">
    <h2>Empty Git repository</h2>
    <p>Push your first commits to this repository:</p>
    <pre class="code" style="text-align:left;max-width:640px;margin:14px auto;">git init -b {{.Repo.DefaultBranch}}
git remote add origin {{if .Repo.SSHCloneURL}}{{.Repo.SSHCloneURL}}{{else}}{{.Repo.CloneURL}}{{end}}
git push -u origin {{.Repo.DefaultBranch}}</pre>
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
      <div class="mono" style="color:var(--muted);font-size:0.82rem;white-space:nowrap;display:flex;align-items:center;gap:6px;">
        {{if .HeadCommit.CIStatus}}<a class="badge {{.HeadCommit.CIClass}}" href="{{.HeadCommit.CIRunURL}}" title="CI run #{{.HeadCommit.CIRunNumber}}: {{.HeadCommit.CIStatus}}">CI: {{.HeadCommit.CIStatus}}</a>{{end}}
        {{if eq .HeadCommit.SigStatus "verified"}}<span class="badge badge-pub" title="Signed by {{.HeadCommit.SigSigner}} ({{.HeadCommit.SigFormat}} {{.HeadCommit.SigKeyID}})">Verified</span>{{else if eq .HeadCommit.SigStatus "unverified"}}<span class="badge badge-tag" title="{{.HeadCommit.SigReason}}">Unverified</span>{{else if eq .HeadCommit.SigStatus "invalid"}}<span class="badge badge-warn" title="{{.HeadCommit.SigReason}}">Invalid sig</span>{{end}}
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
            {{if eq .SigStatus "verified"}}<span class="badge badge-pub" style="margin-right:6px;" title="Signed by {{.SigSigner}} ({{.SigFormat}} {{.SigKeyID}})">Verified</span>{{else if eq .SigStatus "unverified"}}<span class="badge badge-tag" style="margin-right:6px;" title="{{.SigReason}}">Unverified</span>{{else if eq .SigStatus "invalid"}}<span class="badge badge-warn" style="margin-right:6px;" title="{{.SigReason}}">Invalid sig</span>{{end}}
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
      {{if .Commit.CIStatus}}
        <a class="badge {{.Commit.CIClass}}" href="{{.Commit.CIRunURL}}">CI #{{.Commit.CIRunNumber}}: {{.Commit.CIStatus}}</a>
      {{end}}
      {{if eq .Commit.SigStatus "verified"}}
        <span class="badge badge-pub" title="Signed by {{.Commit.SigSigner}} ({{.Commit.SigFormat}} {{.Commit.SigKeyID}})">Verified</span>
      {{else if eq .Commit.SigStatus "unverified"}}
        <span class="badge badge-tag" title="{{.Commit.SigReason}}">Unverified</span>
      {{else if eq .Commit.SigStatus "invalid"}}
        <span class="badge badge-warn" title="{{.Commit.SigReason}}">Invalid signature</span>
      {{end}}
      <span class="badge badge-tag">{{.Commit.ShortHash}}</span>
      <a class="btn" href="{{.Commit.TreeURL}}">Browse files</a>
    </div>
  </div>
  {{if .Commit.SigStatus}}
    <div style="margin-top:10px;font-size:0.82rem;color:var(--muted);">
      {{if eq .Commit.SigStatus "verified"}}
        Signed by <strong>{{.Commit.SigSigner}}</strong> via <code class="mono">{{.Commit.SigFormat}}</code>{{if .Commit.SigKeyID}} (<code class="mono">{{.Commit.SigKeyID}}</code>){{end}}
      {{else}}
        Signature ({{.Commit.SigFormat}}): {{.Commit.SigReason}}{{if .Commit.SigKeyID}} · <code class="mono">{{.Commit.SigKeyID}}</code>{{end}}
      {{end}}
    </div>
  {{end}}
  {{if .Commit.Parents}}
    <div style="margin-top:10px;font-size:0.82rem;color:var(--muted);" class="mono">
      Parents:
      {{range .Commit.Parents}}
        <a href="{{$.Repo.BasePath}}/-/commit/{{.}}">{{slice . 0 8}}</a>
      {{end}}
    </div>
  {{end}}
</div>

<div class="cairn-diff-app" data-diff-url="{{.DiffDataURL}}" data-file-url="{{.DiffFileURL}}" data-scope-key="commit:{{.Repo.OCIRepo}}:{{.Commit.Hash}}">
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
              <div style="display:inline-flex;gap:8px;align-items:center;">
                {{if .CompareURL}}<a class="btn" style="padding:4px 9px;font-size:0.78rem;" href="{{.CompareURL}}">Compare</a>{{end}}
                {{if and $.Repo.CanPush (not .IsHead)}}
                  <form method="POST" action="{{$.Repo.BasePath}}/-/default-branch" style="display:inline;margin:0;">
                    <input type="hidden" name="branch" value="{{.Name}}">
                    <input type="hidden" name="next" value="{{$.Repo.BasePath}}/-/refs">
                    <button type="submit" class="btn" style="padding:4px 9px;font-size:0.78rem;">Set default</button>
                  </form>
                {{end}}
                {{if and $.Repo.CanDelete (not .IsHead)}}
                  <form method="POST" action="{{$.Repo.BasePath}}/-/delete-ref" style="display:inline;margin:0;" onsubmit="return confirm('Delete branch {{.Name}}?')">
                    <input type="hidden" name="ref" value="{{.FullRef}}">
                    <input type="hidden" name="next" value="{{$.Repo.BasePath}}/-/refs">
                    <button type="submit" class="btn" style="padding:4px 9px;font-size:0.78rem;color:var(--danger);">Delete</button>
                  </form>
                {{end}}
                <a href="{{.TarGzURL}}">.tar.gz</a> &middot; <a href="{{.ZipURL}}">.zip</a>
              </div>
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
            <td class="mono" style="font-weight:600;">
              <a href="{{.TreeURL}}">{{.Name}}</a>
              {{if eq .SigStatus "verified"}}<span class="badge badge-pub" style="margin-left:6px;" title="Signed by {{.SigSigner}} ({{.SigFormat}} {{.SigKeyID}})">Verified</span>{{else if eq .SigStatus "unverified"}}<span class="badge badge-tag" style="margin-left:6px;">Unverified</span>{{else if eq .SigStatus "invalid"}}<span class="badge badge-warn" style="margin-left:6px;">Invalid sig</span>{{end}}
            </td>
            <td style="color:var(--muted);">{{.Subject}}</td>
            <td class="mono" style="color:var(--muted);font-size:0.8rem;white-space:nowrap;">{{.ShortOID}} &middot; {{.When}}</td>
            <td style="text-align:right;white-space:nowrap;">
              <div style="display:inline-flex;gap:8px;align-items:center;">
                {{if $.Repo.CanDelete}}
                  <form method="POST" action="{{$.Repo.BasePath}}/-/delete-ref" style="display:inline;margin:0;" onsubmit="return confirm('Delete tag {{.Name}}?')">
                    <input type="hidden" name="ref" value="{{.FullRef}}">
                    <input type="hidden" name="next" value="{{$.Repo.BasePath}}/-/refs">
                    <button type="submit" class="btn" style="padding:4px 9px;font-size:0.78rem;color:var(--danger);">Delete</button>
                  </form>
                {{end}}
                <a href="{{.TarGzURL}}">.tar.gz</a> &middot; <a href="{{.ZipURL}}">.zip</a>
              </div>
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

const gitCompareContentHTML = `
<div class="card" style="margin-bottom:18px;">
  <form method="GET" action="{{.Repo.BasePath}}/-/compare" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
    <label style="font-size:0.85rem;color:var(--muted);">Base:</label>
    <select class="ref-select" name="base" aria-label="Base ref">
      {{range .Repo.RefOptions}}
        <option value="{{.Name}}" {{if eq .Name $.BaseRef}}selected{{end}}>{{if eq .Kind "tag"}}tag: {{end}}{{.Name}}</option>
      {{end}}
    </select>
    <span class="mono" style="color:var(--muted);">{{if .ThreeDot}}...{{else}}..{{end}}</span>
    <label style="font-size:0.85rem;color:var(--muted);">Compare:</label>
    <select class="ref-select" name="head" aria-label="Compare ref">
      {{range .Repo.RefOptions}}
        <option value="{{.Name}}" {{if eq .Name $.HeadRef}}selected{{end}}>{{if eq .Kind "tag"}}tag: {{end}}{{.Name}}</option>
      {{end}}
    </select>
    <button type="submit" class="btn btn-primary">Compare</button>
    {{if .SwapURL}}<a class="btn" href="{{.SwapURL}}">Swap</a>{{end}}
    {{if .CreateMRURL}}<a class="btn btn-primary" href="{{.CreateMRURL}}">Create Merge Request</a>{{end}}
    {{if .MergeBaseShort}}<span class="badge badge-tag mono" style="margin-left:auto;">merge-base {{.MergeBaseShort}}</span>{{end}}
  </form>
</div>

{{if .Error}}
  <div class="alert">{{.Error}}</div>
{{else if .SameRef}}
  <div class="card empty">
    <h2>Nothing to compare</h2>
    <p><code class="mono">{{.BaseRef}}</code> and <code class="mono">{{.HeadRef}}</code> point to the same commit. Pick two different branches or tags above.</p>
  </div>
{{else}}
  {{if .Commits}}
    <details class="card collapsible-card" style="padding:0;overflow:hidden;margin-bottom:20px;">
      <summary class="blob-header">
        <strong><span class="collapsible-caret">&#9656;</span>Commits ({{len .Commits}}{{if .CommitsTrimmed}}+{{end}})</strong>
        <span class="mono" style="font-size:0.8rem;color:var(--muted);">{{.BaseRef}} &rarr; {{.HeadRef}}</span>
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

  {{if not .Files}}
    <div class="card empty"><p>No file differences between these revisions.</p></div>
  {{else}}
    <div class="cairn-diff-app" data-diff-url="{{.DiffDataURL}}" data-file-url="{{.DiffFileURL}}" data-scope-key="compare:{{.Repo.OCIRepo}}:{{.BaseRef}}:{{.HeadRef}}">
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
{{end}}
`

const gitSettingsContentHTML = `
{{if .Repo.CanPush}}
  <div class="card" style="margin-bottom:20px;">
    <h2 style="margin:0 0 8px;font-size:1.1rem;">Default Branch</h2>
    <p style="margin:0 0 14px;color:var(--muted);font-size:0.9rem;">Controls the symbolic <code class="mono">HEAD</code> served on clone and shown by default in the code browser.</p>
    <form method="POST" action="{{.Repo.BasePath}}/-/default-branch" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
      <input type="hidden" name="next" value="{{.Repo.BasePath}}/-/settings">
      {{if .Branches}}
        <select class="ref-select" name="branch" aria-label="Default branch">
          {{range .Branches}}
            <option value="{{.}}" {{if eq . $.Repo.DefaultBranch}}selected{{end}}>{{.}}</option>
          {{end}}
        </select>
      {{else}}
        <input name="branch" type="text" value="{{.Repo.DefaultBranch}}" placeholder="main" required style="padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);">
      {{end}}
      <button type="submit" class="btn btn-primary">Update default branch</button>
    </form>
  </div>
{{end}}

{{if .Repo.CanDelete}}
  <div class="card" style="border-color:var(--danger);">
    <h2 style="margin:0 0 8px;font-size:1.1rem;color:var(--danger);">Danger Zone</h2>
    <p style="margin:0 0 14px;color:var(--muted);font-size:0.9rem;">Deleting <code class="mono">{{.Repo.DisplayName}}</code> removes its <code class="mono">_refs</code> tag and labels. Underlying pack blobs will be reclaimed by garbage collection.</p>
    <form method="POST" action="{{.Repo.BasePath}}/-/delete" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
      <input name="confirm" type="text" placeholder="Type {{.Repo.DisplayName}} to confirm" required style="min-width:260px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);">
      <button type="submit" class="btn" style="border-color:var(--danger);color:var(--danger);">Delete repository</button>
    </form>
  </div>
{{end}}
`

const gitNewRepoContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Back to catalog</a>
  &nbsp;/&nbsp;
  <a href="/?type=git">Git</a>
</div>

<div class="card" style="max-width:560px;margin:0 auto;">
  <h1 style="margin:0 0 6px;font-size:1.35rem;">Create Git Repository</h1>
  <p style="margin:0 0 18px;color:var(--muted);font-size:0.9rem;">Initialize an empty OCI-backed Git repository ready for <code class="mono">git push</code>.</p>

  {{if .Error}}<div class="alert">{{.Error}}</div>{{end}}

  <form method="POST" action="/git/-/new">
    <div class="field">
      <label for="repo-name">Repository path</label>
      <input id="repo-name" name="name" type="text" value="{{.Name}}" placeholder="owner/my-project" required autofocus>
    </div>
    <div class="field">
      <label for="default-branch">Default branch</label>
      <input id="default-branch" name="default_branch" type="text" value="{{.DefaultBranch}}" placeholder="main">
    </div>
    {{if .CanSetPublic}}
      <div class="field">
        <label for="repo-vis">Visibility</label>
        <select id="repo-vis" name="visibility" class="ref-select" style="width:100%;">
          <option value="private" {{if not .Public}}selected{{end}}>Private (default)</option>
          <option value="public" {{if .Public}}selected{{end}}>Public (visibility=public)</option>
        </select>
      </div>
    {{end}}
    <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:18px;">
      <a class="btn" href="/?type=git">Cancel</a>
      <button type="submit" class="btn btn-primary">Create repository</button>
    </div>
  </form>
</div>
`
