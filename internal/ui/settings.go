package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

// repoSettingsData supplies the shared Visibility, Labels, and Danger Zone
// cards rendered on every artifact type's Settings tab (Git, Packages, OCI).
type repoSettingsData struct {
	OCIRepo       string
	DisplayName   string
	ArtifactKind  string // e.g. "Git repository", "npm package", "OCI image"
	IsGit         bool
	SettingsURL   string
	DeleteNextURL string
	IsPublic      bool
	IsCached      bool
	IsMirrored    bool
	Upstream      string
	UserLabels    []labelPill
	CanEditLabels bool
	CanDelete     bool
}

type pkgSettingsPageData struct {
	basePageData
	Ecosystem   string
	EcoLabel    string
	Repo        string
	DisplayName string
	PackageURL  string
	FilesURL    string
	OCIURL      string
	SettingsURL string
	IsPublic    bool
	IsCached    bool
	IsMirrored  bool
	Upstream    string
	UserLabels  []labelPill
	Settings    repoSettingsData
	FlashMsg    string
	FlashErr    string
}

type ociSettingsPageData struct {
	basePageData
	Repo        string
	Ecosystem   string
	EcoLabel    string
	ForgeURL    string
	TagsURL     string
	SettingsURL string
	IsPublic    bool
	IsCached    bool
	IsMirrored  bool
	Upstream    string
	UserLabels  []labelPill
	Settings    repoSettingsData
	FlashMsg    string
	FlashErr    string
}

var (
	pkgSettingsTmpl = mustParsePage("pkg_settings", pkgSettingsContentHTML+repoSettingsCardsHTML)
	ociSettingsTmpl = mustParsePage("oci_settings", ociSettingsContentHTML+repoSettingsCardsHTML)
)

func (h *handler) buildRepoSettings(
	p auth.Principal,
	ociRepo, displayName, artifactKind, settingsURL, deleteNextURL string,
	isGit bool,
) repoSettingsData {
	isCached, upstream, isPublic, userLabels := h.extractLabelMeta(ociRepo)
	isMirrored := h.isMirrored(ociRepo)
	canEditLabels := h.opts.AllowManage && h.opts.Labels != nil && p.FullAccess
	canDelete := h.opts.AllowManage && !isMirrored && p.Can(ociRepo, auth.ActionDelete)
	return repoSettingsData{
		OCIRepo:       ociRepo,
		DisplayName:   displayName,
		ArtifactKind:  artifactKind,
		IsGit:         isGit,
		SettingsURL:   settingsURL,
		DeleteNextURL: deleteNextURL,
		IsPublic:      isPublic,
		IsCached:      isCached,
		IsMirrored:    isMirrored,
		Upstream:      upstream,
		UserLabels:    userLabels,
		CanEditLabels: canEditLabels,
		CanDelete:     canDelete,
	}
}

func (h *handler) canAccessRepoSettings(p auth.Principal, ociRepo string) bool {
	if !h.opts.AllowManage {
		return false
	}
	if h.opts.Labels != nil && p.FullAccess {
		return true
	}
	if p.Can(ociRepo, auth.ActionDelete) {
		return true
	}
	return false
}

func (h *handler) repoExistsInRegistry(ctx context.Context, repo string) (bool, error) {
	for _, err := range h.scopedReg.Tags(ctx, repo, &oci.TagsParameters{Limit: 1}) {
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	}
	for name, err := range h.scopedReg.Repositories(ctx, "") {
		if err != nil {
			return false, err
		}
		if name == repo {
			return true, nil
		}
	}
	return false, nil
}

func (h *handler) handlePackageSettings(w http.ResponseWriter, r *http.Request, p auth.Principal, eco, repo string) {
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return
	}
	if !h.canAccessRepoSettings(p, repo) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	exists, err := h.repoExistsInRegistry(r.Context(), repo)
	if err != nil {
		if errors.Is(err, oci.ErrDenied) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "failed to load package", http.StatusInternalServerError)
		return
	}
	if !exists && r.URL.Query().Get("msg") == "" && r.URL.Query().Get("err") == "" {
		http.NotFound(w, r)
		return
	}

	_, ecoLabel, displayName := classifyRepository(repo, nil, nil, false)
	if lbl := ecoDisplayLabel(eco); lbl != "" {
		ecoLabel = lbl
	}
	pkgURL := "/packages/" + eco + "/" + repo
	settingsURL := pkgURL + "/-/settings"
	ociURL := "/_oci/" + repo + "/tags/list"
	deleteNext := "/?type=" + eco

	artifactKind := ecoLabel + " package"
	if eco == "generic" {
		artifactKind = "artifact repository"
	}

	filesURL := ""
	if eco != "git" && eco != "apt" && eco != "generic" {
		if tags, err := h.listCachedVersionTags(r.Context(), repo); err == nil && len(tags) > 0 {
			if latest := packages.DecodeTag(tags[0]); latest != "" {
				filesURL = pkgURL + "/-/files/" + url.PathEscape(latest)
			}
		}
	}

	settings := h.buildRepoSettings(p, repo, displayName, artifactKind, settingsURL, deleteNext, false)
	data := pkgSettingsPageData{
		basePageData: h.baseData(r, p, "Settings · "+displayName, "catalog"),
		Ecosystem:    eco,
		EcoLabel:     ecoLabel,
		Repo:         repo,
		DisplayName:  displayName,
		PackageURL:   pkgURL,
		FilesURL:     filesURL,
		OCIURL:       ociURL,
		SettingsURL:  settingsURL,
		IsPublic:     settings.IsPublic,
		IsCached:     settings.IsCached,
		IsMirrored:   settings.IsMirrored,
		Upstream:     settings.Upstream,
		UserLabels:   settings.UserLabels,
		Settings:     settings,
		FlashMsg:     r.URL.Query().Get("msg"),
		FlashErr:     r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, pkgSettingsTmpl, data)
}

func (h *handler) handleOCISettings(w http.ResponseWriter, r *http.Request, p auth.Principal, repo string) {
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return
	}
	if !h.canAccessRepoSettings(p, repo) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	exists, err := h.repoExistsInRegistry(r.Context(), repo)
	if err != nil {
		if errors.Is(err, oci.ErrDenied) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "failed to load repository", http.StatusInternalServerError)
		return
	}
	if !exists && r.URL.Query().Get("msg") == "" && r.URL.Query().Get("err") == "" {
		http.NotFound(w, r)
		return
	}

	ecoKey, ecoLabel, displayName := classifyRepository(repo, nil, nil, false)
	forgeURL := ""
	if ecoKey == "git" {
		forgeURL = "/git/" + displayName
	} else if ecoKey != "oci" && !isInternalAPTDistRepo(repo, nil) {
		forgeURL = "/packages/" + ecoKey + "/" + repo
	}
	tagsURL := "/_oci/" + repo + "/tags/list"
	settingsURL := "/_oci/" + repo + "/-/settings"

	artifactKind := "OCI repository"
	if ecoKey == "git" {
		artifactKind = "Git repository"
	} else if ecoKey != "oci" {
		artifactKind = ecoLabel + " package"
	}

	settings := h.buildRepoSettings(p, repo, repo, artifactKind, settingsURL, "/_oci", ecoKey == "git")
	data := ociSettingsPageData{
		basePageData: h.baseData(r, p, "Settings · "+repo+" · OCI", "oci"),
		Repo:         repo,
		Ecosystem:    ecoKey,
		EcoLabel:     ecoLabel,
		ForgeURL:     forgeURL,
		TagsURL:      tagsURL,
		SettingsURL:  settingsURL,
		IsPublic:     settings.IsPublic,
		IsCached:     settings.IsCached,
		IsMirrored:   settings.IsMirrored,
		Upstream:     settings.Upstream,
		UserLabels:   settings.UserLabels,
		Settings:     settings,
		FlashMsg:     r.URL.Query().Get("msg"),
		FlashErr:     r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, ociSettingsTmpl, data)
}

func confirmMatchesRepo(confirm, repo string) (bool, string) {
	confirm = strings.TrimSpace(confirm)
	_, _, canonDisplay := classifyRepository(repo, nil, nil, false)
	if canonDisplay == "" {
		canonDisplay = repo
	}
	if confirm == "" {
		return false, canonDisplay
	}
	if confirm == repo || confirm == canonDisplay || strings.EqualFold(confirm, canonDisplay) {
		return true, canonDisplay
	}
	return false, canonDisplay
}

const repoSettingsCardsHTML = `
{{with .Settings}}
  {{if .CanEditLabels}}
    <div class="card" style="margin-bottom:20px;">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;">
        <div>
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">
            <h2 style="margin:0;font-size:1.1rem;">Visibility</h2>
            {{if .IsPublic}}
              <span class="badge badge-pub">Public</span>
            {{else}}
              <span class="badge badge-tag">Private</span>
            {{end}}
          </div>
          <p style="margin:0;color:var(--muted);font-size:0.9rem;">
            {{if .IsPublic}}
              Publicly readable (<code class="mono">visibility=public</code>). Anonymous users can view and pull from this repository.
            {{else}}
              Private repository. Only authenticated users with repository access can view or pull.
            {{end}}
          </p>
        </div>
        <form method="POST" action="/_manage/{{.OCIRepo}}/labels" style="margin:0;">
          <input type="hidden" name="op" value="toggle-public">
          <input type="hidden" name="next" value="{{.SettingsURL}}">
          <button type="submit" class="btn">{{if .IsPublic}}Make Private{{else}}Make Public{{end}}</button>
        </form>
      </div>
    </div>

    <div class="card" style="margin-bottom:20px;">
      <h2 style="margin:0 0 6px;font-size:1.1rem;">Labels</h2>
      <p style="margin:0 0 14px;color:var(--muted);font-size:0.9rem;">Attach key/value labels for catalog filtering and label-based access rules (for example <code class="mono">project=cairn</code>).</p>
      {{if .UserLabels}}
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px;">
          {{range .UserLabels}}
            <span class="badge badge-tag" style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;font-size:0.82rem;">
              <a href="{{.URL}}" style="color:inherit;">{{.Key}}={{.Value}}</a>
              <form method="POST" action="/_manage/{{$.Settings.OCIRepo}}/labels" style="display:inline;margin:0;">
                <input type="hidden" name="op" value="delete">
                <input type="hidden" name="key" value="{{.Key}}">
                <input type="hidden" name="next" value="{{$.Settings.SettingsURL}}">
                <button type="submit" style="border:0;background:none;color:var(--muted);cursor:pointer;padding:0 2px;font-size:1em;line-height:1;" title="Remove label {{.Key}}">&times;</button>
              </form>
            </span>
          {{end}}
        </div>
      {{else}}
        <p style="margin:0 0 14px;color:var(--muted);font-size:0.85rem;font-style:italic;">No custom labels set.</p>
      {{end}}
      <form method="POST" action="/_manage/{{.OCIRepo}}/labels" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
        <input type="hidden" name="op" value="set">
        <input type="hidden" name="next" value="{{.SettingsURL}}">
        <input name="key" type="text" placeholder="key (e.g. project)" required style="min-width:150px;flex:1;max-width:220px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);">
        <input name="value" type="text" placeholder="value (e.g. cairn)" required style="min-width:150px;flex:1;max-width:240px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);">
        <button type="submit" class="btn btn-primary">Add Label</button>
      </form>
    </div>
  {{end}}

  {{if .IsMirrored}}
    <div class="card" style="border-color:var(--border);">
      <h2 style="margin:0 0 8px;font-size:1.1rem;">Danger Zone</h2>
      <p style="margin:0;color:var(--muted);font-size:0.9rem;">
        <code class="mono">{{.DisplayName}}</code> is managed by an OCI mirror{{if .Upstream}} (<code class="mono">{{.Upstream}}</code>){{end}} and cannot be deleted from the UI. Remove it from <code class="mono">mirrors.oci</code> in your configuration to stop syncing and allow deletion.
      </p>
    </div>
  {{else if .CanDelete}}
    <div class="card" style="border-color:var(--danger);">
      <h2 style="margin:0 0 8px;font-size:1.1rem;color:var(--danger);">Danger Zone</h2>
      {{if .IsCached}}
        <p style="margin:0 0 14px;color:var(--muted);font-size:0.9rem;">
          Purging <code class="mono">{{.DisplayName}}</code> removes all cached tags, manifests, and cache labels from Cairn. The upstream source{{if .Upstream}} (<code class="mono">{{.Upstream}}</code>){{end}} is unaffected and will be re-cached on the next pull.
        </p>
      {{else if .IsGit}}
        <p style="margin:0 0 14px;color:var(--muted);font-size:0.9rem;">
          Permanently deleting <code class="mono">{{.DisplayName}}</code> removes its Git refs, manifests, labels, merge requests, and CI history. Unreferenced blobs will be reclaimed by garbage collection.
        </p>
      {{else}}
        <p style="margin:0 0 14px;color:var(--muted);font-size:0.9rem;">
          Permanently deleting <code class="mono">{{.DisplayName}}</code> removes all tags, manifests, and labels from <code class="mono">{{.OCIRepo}}</code>. Unreferenced blobs will be reclaimed by garbage collection.
        </p>
      {{end}}
      <form method="POST" action="/_manage/{{.OCIRepo}}/delete-repo" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
        <input type="hidden" name="next" value="{{.DeleteNextURL}}">
        <input type="hidden" name="settings_url" value="{{.SettingsURL}}">
        <input name="confirm" type="text" placeholder="Type {{.DisplayName}} to confirm" required style="min-width:260px;flex:1;max-width:360px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);">
        <button type="submit" class="btn" style="border-color:var(--danger);color:var(--danger);">
          {{if .IsCached}}Purge from cache{{else}}Delete {{.ArtifactKind}}{{end}}
        </button>
      </form>
    </div>
  {{end}}
{{end}}
`

const pkgSettingsContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Back to catalog</a>
  &nbsp;/&nbsp;
  <a href="/?type={{.Ecosystem}}">{{.EcoLabel}}</a>
  &nbsp;/&nbsp;
  <a href="{{.PackageURL}}">{{.DisplayName}}</a>
</div>

{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
      {{if .IsPublic}}<span class="badge badge-pub">Public</span>{{end}}
      {{if .IsMirrored}}<span class="badge badge-mirror">mirrored{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{if .IsCached}}<span class="badge badge-cache">cached{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{range .UserLabels}}<a class="badge badge-tag" href="{{.URL}}">{{.Key}}={{.Value}}</a>{{end}}
    </div>
    <h1><a href="{{.PackageURL}}" style="color:var(--text);">{{.DisplayName}}</a></h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    <a class="btn" href="{{.OCIURL}}">Inspect OCI &rarr;</a>
  </div>
</div>

<nav class="git-tabbar" aria-label="Package sections">
  <a class="git-tab" href="{{.PackageURL}}">Overview</a>
  {{if .FilesURL}}<a class="git-tab" href="{{.FilesURL}}">Files</a>{{end}}
  <a class="git-tab active" href="{{.SettingsURL}}">Settings</a>
</nav>
`

const ociSettingsContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Catalog</a>
  &nbsp;/&nbsp;
  <a href="/_oci">OCI Explorer</a>
  &nbsp;/&nbsp;
  <a class="mono" href="{{.TagsURL}}">{{.Repo}}</a>
</div>

{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
      {{if .IsPublic}}<span class="badge badge-pub">Public</span>{{end}}
      {{if .IsMirrored}}<span class="badge badge-mirror">mirrored{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{if .IsCached}}<span class="badge badge-cache">cached{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{range .UserLabels}}<a class="badge badge-tag" href="{{.URL}}">{{.Key}}={{.Value}}</a>{{end}}
    </div>
    <h1 class="mono" style="font-size:1.45rem;"><a href="{{.TagsURL}}" style="color:var(--text);">{{.Repo}}</a></h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    {{if .ForgeURL}}<a class="btn" href="{{.ForgeURL}}">Open {{.EcoLabel}} View &rarr;</a>{{end}}
  </div>
</div>

<nav class="git-tabbar" aria-label="OCI repository sections">
  <a class="git-tab" href="{{.TagsURL}}">Tags</a>
  <a class="git-tab active" href="{{.SettingsURL}}">Settings</a>
</nav>
`
