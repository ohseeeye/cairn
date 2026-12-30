package ui

var (
	ociReposTmpl    = mustParsePage("oci_repos", ociReposContentHTML)
	ociTagsTmpl     = mustParsePage("oci_tags", ociTagsContentHTML)
	ociManifestTmpl = mustParsePage("oci_manifest", ociManifestContentHTML)
	ociLayerTmpl    = mustParsePage("oci_layer", ociLayerContentHTML)
)

const ociReposContentHTML = `
<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <h1 style="margin:0 0 4px;">OCI Explorer</h1>
    <p style="margin:0;color:var(--muted);font-size:0.9rem;">Browse raw OCI repositories, tags, manifests, layers, and backing artifacts.</p>
  </div>
</div>

<form class="search-bar" method="GET" action="/_oci">
  {{if ne .Scope "all"}}<input type="hidden" name="scope" value="{{.Scope}}">{{end}}
  <input type="search" name="q" value="{{.Query}}" placeholder="Filter OCI repositories...">
  <button type="submit" class="btn btn-primary">Search</button>
  {{if .Query}}<a class="btn" href="/_oci">Clear</a>{{end}}
</form>

<div class="tabs">
  <a class="tab-pill {{if eq .Scope "all"}}active{{end}}" href="/_oci{{if .Query}}?q={{.Query}}{{end}}">All ({{.TotalCount}})</a>
  <a class="tab-pill {{if eq .Scope "oci"}}active{{end}}" href="/_oci?scope=oci{{if .Query}}&amp;q={{.Query}}{{end}}">Container &amp; OCI Images</a>
  <a class="tab-pill {{if eq .Scope "backing"}}active{{end}}" href="/_oci?scope=backing{{if .Query}}&amp;q={{.Query}}{{end}}">Package &amp; Git Artifacts</a>
  <a class="tab-pill {{if eq .Scope "cached"}}active{{end}}" href="/_oci?scope=cached{{if .Query}}&amp;q={{.Query}}{{end}}">Cached Upstreams</a>
</div>

{{if .Rows}}
  <div class="card" style="padding:0;overflow-x:auto;">
    <table>
      <thead>
        <tr>
          <th>Repository</th>
          <th>Type</th>
          <th>Tags</th>
          <th>Updated</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {{range .Rows}}
          <tr>
            <td class="mono" style="font-weight:600;">
              <a href="{{.TagsURL}}">{{.Repo}}</a>
              {{if .IsPublic}}<span class="badge badge-pub" style="margin-left:6px;">Public</span>{{end}}
              {{if .IsMirrored}}<span class="badge badge-mirror" style="margin-left:6px;">mirrored{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
              {{if .IsCached}}<span class="badge badge-cache" style="margin-left:6px;">cached{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
            </td>
            <td><span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span></td>
            <td class="mono">{{if gt .TagCount 0}}{{.TagCount}}{{else}}&mdash;{{end}}</td>
            <td style="color:var(--muted);font-size:0.84rem;">{{if .UpdatedLabel}}{{.UpdatedLabel}}{{else}}&mdash;{{end}}</td>
            <td style="text-align:right;white-space:nowrap;">
              {{if .ForgeURL}}<a href="{{.ForgeURL}}" style="margin-right:10px;">Forge View</a>{{end}}
              <a href="{{.TagsURL}}">Tags &rarr;</a>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{if gt .TotalPages 1}}
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:16px;flex-wrap:wrap;font-size:0.86rem;color:var(--muted);">
      <span>Showing {{.ShowingStart}}&ndash;{{.ShowingEnd}} of {{.FilteredCount}}</span>
      <div style="display:flex;align-items:center;gap:8px;">
        {{if .PrevPageURL}}<a class="btn" href="{{.PrevPageURL}}">&larr; Previous</a>{{else}}<span class="btn" style="opacity:0.45;pointer-events:none;">&larr; Previous</span>{{end}}
        <span>Page {{.Page}} of {{.TotalPages}}</span>
        {{if .NextPageURL}}<a class="btn" href="{{.NextPageURL}}">Next &rarr;</a>{{else}}<span class="btn" style="opacity:0.45;pointer-events:none;">Next &rarr;</span>{{end}}
      </div>
    </div>
  {{end}}
{{else}}
  <div class="card empty">
    <h2>No OCI repositories found</h2>
    <p>Push an image via <code class="mono">docker push</code> or <code class="mono">oras push</code> to get started.</p>
  </div>
{{end}}
`

const ociTagsContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Catalog</a>
  &nbsp;/&nbsp;
  <a href="/_oci">OCI Explorer</a>
  &nbsp;/&nbsp;
  <span class="mono">{{.Repo}}</span>
</div>

{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

<div class="detail-header" style="margin-bottom:18px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
      <span class="badge badge-tag">{{.TotalTags}} {{if eq .TotalTags 1}}tag{{else}}tags{{end}}</span>
      {{if .IsPublic}}<span class="badge badge-pub">Public</span>{{end}}
      {{if .IsMirrored}}<span class="badge badge-mirror">mirrored{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{if .IsCached}}<span class="badge badge-cache">cached{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{range .UserLabels}}
        <span class="badge badge-tag" style="display:inline-flex;align-items:center;gap:4px;">
          <a href="{{.URL}}" style="color:inherit;">{{.Key}}={{.Value}}</a>
          {{if $.CanEditLabels}}
            <form method="POST" action="/_manage/{{$.Repo}}/labels" style="display:inline;margin:0;">
              <input type="hidden" name="op" value="delete">
              <input type="hidden" name="key" value="{{.Key}}">
              <input type="hidden" name="next" value="{{$.CurrentURL}}">
              <button type="submit" style="border:0;background:none;color:var(--muted);cursor:pointer;padding:0 2px;font-size:0.85em;" title="Remove label">&times;</button>
            </form>
          {{end}}
        </span>
      {{end}}
    </div>
    <h1 class="mono" style="font-size:1.45rem;">{{.Repo}}</h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    {{if .CanEditLabels}}
      <form method="POST" action="/_manage/{{.Repo}}/labels" style="margin:0;">
        <input type="hidden" name="op" value="toggle-public">
        <input type="hidden" name="next" value="{{.CurrentURL}}">
        <button type="submit" class="btn">{{if .IsPublic}}Make Private{{else}}Make Public{{end}}</button>
      </form>
      <details style="position:relative;">
        <summary class="btn" style="list-style:none;">+ Label</summary>
        <div class="card" style="position:absolute;right:0;top:42px;width:270px;z-index:20;box-shadow:0 12px 28px rgba(0,0,0,0.22);">
          <form method="POST" action="/_manage/{{.Repo}}/labels">
            <input type="hidden" name="op" value="set">
            <input type="hidden" name="next" value="{{.CurrentURL}}">
            <div class="field"><label>Key</label><input name="key" type="text" placeholder="project" required></div>
            <div class="field"><label>Value</label><input name="value" type="text" placeholder="cairn" required></div>
            <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center;">Save Label</button>
          </form>
        </div>
      </details>
    {{end}}
    {{if .ForgeURL}}<a class="btn" href="{{.ForgeURL}}">Open {{.EcoLabel}} View &rarr;</a>{{end}}
    {{if and .CanPush (or .Tags .InternalTags)}}
      <details style="position:relative;">
        <summary class="btn btn-primary" style="list-style:none;">+ Add Tag</summary>
        <div class="card" style="position:absolute;right:0;top:42px;width:300px;z-index:20;box-shadow:0 12px 28px rgba(0,0,0,0.22);">
          <form method="POST" action="/_manage/{{.Repo}}/retag">
            <div class="field">
              <label>Source tag</label>
              <select name="source" class="ref-select" style="width:100%;padding:8px;">
                {{range .Tags}}<option value="{{.Tag}}">{{.Tag}} ({{.ShortDigest}})</option>{{end}}
                {{range .InternalTags}}<option value="{{.Tag}}">{{.Tag}} ({{.ShortDigest}})</option>{{end}}
              </select>
            </div>
            <div class="field">
              <label>New tag name</label>
              <input name="target" type="text" placeholder="e.g. latest or prod" required pattern="[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}">
            </div>
            <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center;">Create Tag</button>
          </form>
        </div>
      </details>
    {{end}}
  </div>
</div>

{{if .PullSnippet}}
  <div class="card snippet-box" style="margin-bottom:20px;">
    <div class="snippet-label">Pull Image</div>
    <pre class="code">{{.PullSnippet}}</pre>
    <button type="button" class="copy-btn" data-copy="{{.PullSnippet}}">Copy</button>
  </div>
{{end}}

{{if .Tags}}
  <div class="card" style="padding:0;overflow-x:auto;margin-bottom:20px;">
    <table>
      <thead>
        <tr>
          <th>Tag</th>
          <th>Digest</th>
          <th>Type</th>
          <th>Platforms</th>
          <th>Size</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {{range .Tags}}
          <tr>
            <td class="mono" style="font-weight:600;"><a href="{{.DetailURL}}">{{.Tag}}</a></td>
            <td class="mono" style="font-size:0.82rem;color:var(--muted);">
              {{.ShortDigest}}
              {{if .Digest}}<button type="button" class="btn" data-copy="{{.Digest}}" style="padding:2px 7px;font-size:0.72rem;margin-left:6px;">Copy</button>{{end}}
            </td>
            <td><span class="badge badge-tag">{{.TypeLabel}}</span></td>
            <td class="mono" style="font-size:0.8rem;color:var(--muted);">{{if .Platforms}}{{.Platforms}}{{else}}&mdash;{{end}}</td>
            <td class="mono">{{.Size}}</td>
            <td style="text-align:right;white-space:nowrap;">
              <a class="btn" href="{{.DetailURL}}" style="padding:4px 10px;font-size:0.8rem;">Inspect</a>
              {{if $.CanDelete}}
                <form method="POST" action="/_manage/{{$.Repo}}/delete-tag" style="display:inline;margin-left:6px;" onsubmit="return confirm('Delete tag {{.Tag}} from {{$.Repo}}?');">
                  <input type="hidden" name="tag" value="{{.Tag}}">
                  <button type="submit" class="btn" style="padding:4px 10px;font-size:0.8rem;color:var(--danger);border-color:rgba(220,38,38,0.35);">Delete</button>
                </form>
              {{end}}
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{if gt .TotalPages 1}}
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin:-8px 0 20px;flex-wrap:wrap;font-size:0.86rem;color:var(--muted);">
      <span>Showing {{.ShowingStart}}&ndash;{{.ShowingEnd}} of {{.TotalTags}} tags</span>
      <div style="display:flex;align-items:center;gap:8px;">
        {{if .PrevPageURL}}<a class="btn" href="{{.PrevPageURL}}">&larr; Previous</a>{{else}}<span class="btn" style="opacity:0.45;pointer-events:none;">&larr; Previous</span>{{end}}
        <span>Page {{.Page}} of {{.TotalPages}}</span>
        {{if .NextPageURL}}<a class="btn" href="{{.NextPageURL}}">Next &rarr;</a>{{else}}<span class="btn" style="opacity:0.45;pointer-events:none;">Next &rarr;</span>{{end}}
      </div>
    </div>
  {{end}}
{{else if not .InternalTags}}
  <div class="card empty" style="margin-bottom:20px;">
    <h2>No tags remaining</h2>
    <p>All tags have been removed from <code class="mono">{{.Repo}}</code>.</p>
  </div>
{{end}}

{{if .InternalTags}}
  <details class="card" {{if not .Tags}}open{{end}}>
    <summary style="cursor:pointer;font-weight:600;font-size:0.9rem;color:var(--muted);">
      Internal Index / Refs Tags ({{len .InternalTags}})
    </summary>
    <p style="margin:8px 0 12px;font-size:0.84rem;color:var(--muted);">
      Atomic metadata tags maintained by Cairn for package indexes (<code class="mono">_index</code>) and Git references (<code class="mono">_refs</code>).
    </p>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Tag</th><th>Digest</th><th>Type</th><th>Size</th><th></th></tr>
        </thead>
        <tbody>
          {{range .InternalTags}}
            <tr>
              <td class="mono" style="font-weight:600;"><a href="{{.DetailURL}}">{{.Tag}}</a></td>
              <td class="mono" style="font-size:0.82rem;color:var(--muted);">{{.ShortDigest}}</td>
              <td><span class="badge badge-tag">{{.TypeLabel}}</span></td>
              <td class="mono">{{.Size}}</td>
              <td style="text-align:right;"><a class="btn" href="{{.DetailURL}}" style="padding:4px 10px;font-size:0.8rem;">Inspect</a></td>
            </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </details>
{{end}}
`

const ociManifestContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Catalog</a>
  &nbsp;/&nbsp;
  <a href="/_oci">OCI Explorer</a>
  &nbsp;/&nbsp;
  <a class="mono" href="{{.TagsURL}}">{{.Repo}}</a>
  &nbsp;/&nbsp;
  <span class="mono">{{.Ref}}</span>
</div>

{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

<div class="detail-header" style="margin-bottom:18px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
      {{if .Tag}}<span class="badge badge-tag">:{{.Tag}}</span>{{end}}
      {{if .ArtifactType}}<span class="badge badge-tag">{{.ArtifactType}}</span>{{else if .MediaType}}<span class="badge badge-tag">{{.MediaType}}</span>{{end}}
      <span class="badge badge-tag">{{.TotalSize}}</span>
    </div>
    <h1 class="mono" style="font-size:1.35rem;word-break:break-all;">{{.Repo}}{{if .Tag}}:{{.Tag}}{{else}}@{{.ShortDigest}}{{end}}</h1>
    {{if .Digest}}
      <div class="mono" style="font-size:0.82rem;color:var(--muted);display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span>{{.Digest}}</span>
        <button type="button" class="btn" data-copy="{{.Digest}}" style="padding:2px 8px;font-size:0.74rem;">Copy Digest</button>
      </div>
    {{end}}
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    {{if .ForgeURL}}<a class="btn" href="{{.ForgeURL}}">Open {{.EcoLabel}} View &rarr;</a>{{end}}
    <a class="btn" href="{{.TagsURL}}">&larr; All Tags</a>
    {{if .CanPush}}
      <details style="position:relative;">
        <summary class="btn" style="list-style:none;">+ Add Tag</summary>
        <div class="card" style="position:absolute;right:0;top:42px;width:280px;z-index:20;box-shadow:0 12px 28px rgba(0,0,0,0.22);">
          <form method="POST" action="/_manage/{{.Repo}}/retag">
            <input type="hidden" name="source" value="{{.Digest}}">
            <div class="field">
              <label>New tag for this manifest</label>
              <input name="target" type="text" placeholder="e.g. latest or v1" required pattern="[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}">
            </div>
            <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center;">Assign Tag</button>
          </form>
        </div>
      </details>
    {{end}}
    {{if .CanDelete}}
      {{if .Tag}}
        <form method="POST" action="/_manage/{{.Repo}}/delete-tag" style="margin:0;" onsubmit="return confirm('Delete tag {{.Tag}}?');">
          <input type="hidden" name="tag" value="{{.Tag}}">
          <button type="submit" class="btn" style="color:var(--danger);border-color:rgba(220,38,38,0.35);">Delete Tag</button>
        </form>
      {{end}}
      {{if .Digest}}
        <form method="POST" action="/_manage/{{.Repo}}/delete-manifest" style="margin:0;" onsubmit="return confirm('Permanently delete manifest {{.ShortDigest}} and any tags pointing to it?');">
          <input type="hidden" name="digest" value="{{.Digest}}">
          <button type="submit" class="btn" style="color:var(--danger);border-color:rgba(220,38,38,0.35);">Delete Manifest</button>
        </form>
      {{end}}
    {{end}}
  </div>
</div>

{{if .PullSnippet}}
  <div class="card snippet-box" style="margin-bottom:20px;">
    <div class="snippet-label">Pull Command</div>
    <pre class="code">{{.PullSnippet}}</pre>
    <button type="button" class="copy-btn" data-copy="{{.PullSnippet}}">Copy</button>
  </div>
{{end}}

{{if .IsIndex}}
  <div class="card" style="padding:0;overflow-x:auto;margin-bottom:20px;">
    <div class="blob-header">
      <strong style="font-size:0.9rem;">Platform Manifests ({{len .Manifests}})</strong>
    </div>
    <table>
      <thead><tr><th>Platform</th><th>Digest</th><th>Media Type</th><th>Size</th><th></th></tr></thead>
      <tbody>
        {{range .Manifests}}
          <tr>
            <td class="mono" style="font-weight:600;">
              {{.Platform}}
              {{if .Extra}}<span class="badge badge-tag" style="margin-left:6px;">{{.Extra}}</span>{{end}}
            </td>
            <td class="mono"><a href="{{.URL}}">{{.ShortDigest}}</a></td>
            <td class="mono" style="font-size:0.8rem;color:var(--muted);">{{.MediaType}}</td>
            <td class="mono">{{.Size}}</td>
            <td style="text-align:right;"><a class="btn" href="{{.URL}}" style="padding:4px 10px;font-size:0.8rem;">Inspect &rarr;</a></td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}

{{if .ImageConfig}}
  <div class="card" style="margin-bottom:20px;">
    <div class="snippet-label" style="margin-bottom:12px;">Container Image Configuration</div>
    <div class="kv-grid" style="margin-bottom:0;">
      {{if .ImageConfig.OS}}
        <div class="kv"><div class="kv-k">Platform</div><div class="kv-v mono">{{.ImageConfig.OS}}/{{.ImageConfig.Architecture}}</div></div>
      {{end}}
      {{if .ImageConfig.Created}}
        <div class="kv"><div class="kv-k">Created</div><div class="kv-v" style="font-size:0.92rem;">{{.ImageConfig.Created}}</div></div>
      {{end}}
      {{if .ImageConfig.Entrypoint}}
        <div class="kv"><div class="kv-k">Entrypoint</div><div class="kv-v mono" style="font-size:0.86rem;">{{.ImageConfig.Entrypoint}}</div></div>
      {{end}}
      {{if .ImageConfig.Cmd}}
        <div class="kv"><div class="kv-k">Command</div><div class="kv-v mono" style="font-size:0.86rem;">{{.ImageConfig.Cmd}}</div></div>
      {{end}}
      {{if .ImageConfig.WorkDir}}
        <div class="kv"><div class="kv-k">Workdir</div><div class="kv-v mono" style="font-size:0.86rem;">{{.ImageConfig.WorkDir}}</div></div>
      {{end}}
      {{if .ImageConfig.User}}
        <div class="kv"><div class="kv-k">User</div><div class="kv-v mono" style="font-size:0.86rem;">{{.ImageConfig.User}}</div></div>
      {{end}}
      {{if .ImageConfig.Ports}}
        <div class="kv"><div class="kv-k">Exposed Ports</div><div class="kv-v mono" style="font-size:0.86rem;">{{join .ImageConfig.Ports ", "}}</div></div>
      {{end}}
    </div>
  </div>
{{end}}

{{if .Layers}}
  <div class="card" style="padding:0;overflow-x:auto;margin-bottom:20px;">
    <div class="blob-header">
      <strong style="font-size:0.9rem;">Layers ({{len .Layers}})</strong>
    </div>
    <table>
      <thead><tr><th>#</th><th>Digest</th><th>Title / Media Type</th><th>Size</th><th></th></tr></thead>
      <tbody>
        {{range .Layers}}
          <tr>
            <td class="mono" style="color:var(--muted);">{{.Index}}</td>
            <td class="mono" style="font-size:0.82rem;">{{.Short}}</td>
            <td class="mono" style="font-size:0.8rem;">
              {{if .Title}}<div style="font-weight:600;">{{.Title}}</div>{{end}}
              <div style="color:var(--muted);">{{.MediaType}}</div>
            </td>
            <td class="mono">{{.Size}}</td>
            <td style="text-align:right;white-space:nowrap;">
              {{if .CanBrowse}}<a class="btn" href="{{.BrowseURL}}" style="padding:4px 10px;font-size:0.8rem;margin-right:6px;">Browse Files</a>{{end}}
              <a class="btn" href="{{.BlobURL}}" style="padding:4px 10px;font-size:0.8rem;">Download</a>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}

{{if .Annotations}}
  <div class="card" style="padding:0;overflow-x:auto;margin-bottom:20px;">
    <div class="blob-header"><strong style="font-size:0.9rem;">Annotations ({{len .Annotations}})</strong></div>
    <table>
      <thead><tr><th>Key</th><th>Value</th></tr></thead>
      <tbody>
        {{range .Annotations}}
          <tr>
            <td class="mono" style="font-size:0.82rem;color:var(--muted);">{{.Key}}</td>
            <td class="mono" style="font-size:0.84rem;word-break:break-word;">{{.Value}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}

{{if .Referrers}}
  <div class="card" style="padding:0;overflow-x:auto;margin-bottom:20px;">
    <div class="blob-header"><strong style="font-size:0.9rem;">Referrers ({{len .Referrers}})</strong></div>
    <table>
      <thead><tr><th>Digest</th><th>Artifact Type</th><th>Size</th><th></th></tr></thead>
      <tbody>
        {{range .Referrers}}
          <tr>
            <td class="mono"><a href="{{.URL}}">{{.ShortDigest}}</a></td>
            <td class="mono" style="font-size:0.82rem;">{{if .ArtifactType}}{{.ArtifactType}}{{else}}{{.MediaType}}{{end}}</td>
            <td class="mono">{{.Size}}</td>
            <td style="text-align:right;"><a class="btn" href="{{.URL}}" style="padding:4px 10px;font-size:0.8rem;">Inspect &rarr;</a></td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}

{{if .ConfigJSON}}
  <details class="card" style="margin-bottom:20px;padding:0;overflow:hidden;" {{if not .ImageConfig}}open{{end}}>
    <summary class="blob-header" style="cursor:pointer;">
      <span style="font-weight:600;font-size:0.9rem;">Config Blob <span class="mono" style="color:var(--muted);font-weight:400;margin-left:6px;">{{.ConfigSize}}</span></span>
      <a class="btn" href="{{.ConfigBlobURL}}" style="padding:3px 9px;font-size:0.78rem;">Download Config</a>
    </summary>
    <div class="code-wrap">{{.ConfigJSON}}</div>
  </details>
{{end}}

<details class="card" style="padding:0;overflow:hidden;">
  <summary class="blob-header" style="cursor:pointer;">
    <span style="font-weight:600;font-size:0.9rem;">Raw Manifest JSON</span>
    <button type="button" class="btn" data-copy="{{.RawManifestTx}}" style="padding:3px 9px;font-size:0.78rem;">Copy JSON</button>
  </summary>
  <div class="code-wrap">{{.RawManifest}}</div>
</details>
`

const ociLayerContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Catalog</a>
  &nbsp;/&nbsp;
  <a href="/_oci">OCI Explorer</a>
  &nbsp;/&nbsp;
  <a class="mono" href="{{.TagsURL}}">{{.Repo}}</a>
  &nbsp;/&nbsp;
  <span class="mono">layer {{.ShortDigest}}</span>
</div>

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-oci">Layer Filesystem</span>
      <span class="badge badge-tag">{{.ShortDigest}}</span>
      {{if .Truncated}}<span class="badge badge-warn">first 10,000 entries shown</span>{{end}}
    </div>
    <h1 class="mono" style="font-size:1.35rem;">{{.Repo}}</h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;">
    <a class="btn" href="{{.TagsURL}}">&larr; Repository Tags</a>
    <a class="btn" href="{{.BlobURL}}">Download Layer</a>
  </div>
</div>

<div class="breadcrumbs mono">
  {{range $i, $c := .Breadcrumbs}}
    {{if $i}}<span>/</span>{{end}}
    <a href="{{$c.URL}}">{{$c.Name}}</a>
  {{end}}
</div>

{{if .ViewingFile}}
  <div class="card" style="padding:0;overflow:hidden;">
    <div class="blob-header">
      <div class="mono" style="font-size:0.86rem;">
        <strong>{{.ViewFilename}}</strong>
        <span style="color:var(--muted);margin-left:10px;">{{.SizeLabel}}{{if .LineCount}} &middot; {{.LineCount}} lines{{end}}{{if .LangName}} &middot; {{.LangName}}{{end}}</span>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        {{if .IsMarkdown}}
          <a class="btn" href="{{.ToggleURL}}" style="padding:4px 10px;font-size:0.8rem;">{{if .RenderAsMD}}Source{{else}}Rendered{{end}}</a>
        {{end}}
        <a class="btn" href="{{.RawURL}}" style="padding:4px 10px;font-size:0.8rem;">Raw</a>
      </div>
    </div>
    {{if .IsTooLarge}}
      <div class="empty">
        <p>File is too large ({{.SizeLabel}}) to preview inline.</p>
        <a class="btn" href="{{.RawURL}}">Download Raw File</a>
      </div>
    {{else if .IsImage}}
      <div class="image-stage"><img src="{{.RawURL}}" alt="{{.ViewFilename}}"></div>
    {{else if .IsBinary}}
      <div class="empty">
        <p>Binary file ({{.SizeLabel}}).</p>
        <a class="btn" href="{{.RawURL}}">Download Raw File</a>
      </div>
    {{else if .RenderAsMD}}
      <div style="padding:22px;"><article class="markdown-body">{{.MarkdownHTML}}</article></div>
    {{else}}
      <div class="code-wrap">{{.CodeHTML}}</div>
    {{end}}
  </div>
{{else}}
  <div class="card" style="padding:0;overflow:hidden;">
    <table class="tree-table">
      <tbody>
        {{if .ParentURL}}
          <tr><td class="mono" colspan="2"><a href="{{.ParentURL}}">..</a></td></tr>
        {{end}}
        {{range .Entries}}
          <tr>
            <td class="mono">
              <span class="tree-icon">{{if .IsDir}}&#x1F4C1;{{else}}&#x1F4C4;{{end}}</span>
              <a href="{{.URL}}">{{.Name}}{{if .IsDir}}/{{end}}</a>
            </td>
            <td class="mono" style="text-align:right;color:var(--muted);font-size:0.82rem;">{{if not .IsDir}}{{.Size}}{{end}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}
`
