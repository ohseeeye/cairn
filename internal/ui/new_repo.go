package ui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/apt"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/packages/composer"
	"github.com/ohseeeye/cairn/internal/packages/generic"
	"github.com/ohseeeye/cairn/internal/packages/gomod"
	"github.com/ohseeeye/cairn/internal/packages/maven"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/cairn/internal/packages/rubygems"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

type newRepoTypeOption struct {
	Key         string
	Label       string
	Placeholder string
	Hint        string
}

type newRepoPageData struct {
	basePageData
	Types         []newRepoTypeOption
	SelectedType  string
	Name          string
	DefaultBranch string
	Public        bool
	LabelsRaw     string
	CanSetLabels  bool
	Error         string
}

var newRepoTmpl = mustParsePage("new_repo", newRepoContentHTML)

func (h *handler) availableNewRepoTypes() []newRepoTypeOption {
	var opts []newRepoTypeOption
	if h.opts.GitEnabled {
		opts = append(opts, newRepoTypeOption{
			Key:         "git",
			Label:       "Git Repository",
			Placeholder: "owner/my-project",
			Hint:        "Path for git clone/push (stored in OCI as <path>/git).",
		})
	}
	if h.supportsPrecreateRepo() {
		opts = append(opts,
			newRepoTypeOption{
				Key:         "oci",
				Label:       "OCI Container / Artifact",
				Placeholder: "owner/my-image",
				Hint:        "Lowercase OCI repository path for docker push or oras push.",
			},
			newRepoTypeOption{
				Key:         "go",
				Label:       "Go Module",
				Placeholder: "github.com/owner/my-module",
				Hint:        "Go module path (e.g. github.com/acme/lib).",
			},
			newRepoTypeOption{
				Key:         "npm",
				Label:       "npm Package",
				Placeholder: "@scope/my-pkg or my-pkg",
				Hint:        "Scoped (@scope/name) or unscoped npm package name.",
			},
			newRepoTypeOption{
				Key:         "pypi",
				Label:       "PyPI Package",
				Placeholder: "my-package",
				Hint:        "Python project name (PEP 503 normalized).",
			},
			newRepoTypeOption{
				Key:         "cargo",
				Label:       "Cargo Crate",
				Placeholder: "my-crate",
				Hint:        "Rust crate name.",
			},
			newRepoTypeOption{
				Key:         "nuget",
				Label:       "NuGet Package",
				Placeholder: "Acme.MyLibrary",
				Hint:        ".NET NuGet package ID.",
			},
			newRepoTypeOption{
				Key:         "composer",
				Label:       "Composer Package",
				Placeholder: "vendor/package",
				Hint:        "PHP Composer vendor/package name.",
			},
			newRepoTypeOption{
				Key:         "maven",
				Label:       "Maven Artifact",
				Placeholder: "com.example:my-artifact",
				Hint:        "Maven coordinate in groupId:artifactId format.",
			},
			newRepoTypeOption{
				Key:         "rubygems",
				Label:       "RubyGems Gem",
				Placeholder: "my-gem",
				Hint:        "Ruby gem name.",
			},
			newRepoTypeOption{
				Key:         "generic",
				Label:       "Generic Artifact",
				Placeholder: "my-app",
				Hint:        "Generic binary/release package name.",
			},
			newRepoTypeOption{
				Key:         "apt",
				Label:       "APT Package",
				Placeholder: "my-tool",
				Hint:        "Debian/Ubuntu APT package name.",
			},
		)
	}
	return opts
}

func (h *handler) handleNewRepo(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if !h.canCreateRepo(p) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		selected := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
		h.renderNewRepo(w, r, p, http.StatusOK, selected, "", "main", false, "", "")
	case http.MethodPost:
		h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.handleNewRepoSubmit(w, r, p)
		})).ServeHTTP(w, r)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *handler) renderNewRepo(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	status int,
	selectedType, name, defaultBranch string,
	public bool,
	labelsRaw, errMsg string,
) {
	types := h.availableNewRepoTypes()
	if len(types) == 0 {
		http.NotFound(w, r)
		return
	}
	validType := false
	for _, t := range types {
		if t.Key == selectedType {
			validType = true
			break
		}
	}
	if !validType {
		selectedType = types[0].Key
	}
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	data := newRepoPageData{
		basePageData:  h.baseData(r, p, "New Repository", "catalog"),
		Types:         types,
		SelectedType:  selectedType,
		Name:          name,
		DefaultBranch: defaultBranch,
		Public:        public,
		LabelsRaw:     labelsRaw,
		CanSetLabels:  h.opts.Labels != nil && p.FullAccess,
		Error:         errMsg,
	}
	renderTemplateStatus(w, r, status, newRepoTmpl, data)
}

func resolveNewRepoTarget(repoType, rawName string) (displayName, ociRepo, redirectURL string, err error) {
	rawName = strings.TrimSpace(rawName)
	if rawName == "" {
		return "", "", "", errors.New("repository name is required")
	}
	switch repoType {
	case "git":
		clean, repo, err := gitpkg.RepoForGit(rawName)
		if err != nil {
			return "", "", "", err
		}
		return clean, repo, "/git/" + clean, nil
	case "oci":
		clean := strings.Trim(rawName, "/")
		if !ociref.IsValidRepository(clean) || len(clean) > 255 {
			return "", "", "", fmt.Errorf("invalid OCI repository name %q (must be lowercase segments separated by /)", rawName)
		}
		if storage.IsInternalRepo(clean) || storage.IsStagingRepo(clean) {
			return "", "", "", fmt.Errorf("repository name %q is reserved", clean)
		}
		return clean, clean, "/_oci/" + clean + "/tags/list", nil
	case "go":
		repo, err := gomod.RepoForModule(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/go/" + repo, nil
	case "npm":
		repo, err := npm.RepoForPackage(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/npm/" + repo, nil
	case "pypi":
		norm, repo, err := pypi.RepoForProject(rawName)
		if err != nil {
			return "", "", "", err
		}
		return norm, repo, "/packages/pypi/" + repo, nil
	case "cargo":
		repo, err := cargo.RepoForCrate(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/cargo/" + repo, nil
	case "nuget":
		norm, repo, err := nuget.RepoForPackage(rawName)
		if err != nil {
			return "", "", "", err
		}
		return norm, repo, "/packages/nuget/" + repo, nil
	case "composer":
		repo, err := composer.RepoForPackage(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/composer/" + repo, nil
	case "maven":
		g, a, ok := strings.Cut(rawName, ":")
		if !ok || strings.TrimSpace(g) == "" || strings.TrimSpace(a) == "" {
			return "", "", "", errors.New("maven name must be in groupId:artifactId format (e.g. com.example:my-lib)")
		}
		g, a = strings.TrimSpace(g), strings.TrimSpace(a)
		repo, err := maven.RepoForCoordinate(g, a)
		if err != nil {
			return "", "", "", err
		}
		return g + ":" + a, repo, "/packages/maven/" + repo, nil
	case "rubygems":
		repo, err := rubygems.RepoForGem(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/rubygems/" + repo, nil
	case "generic":
		repo, err := generic.RepoForPackage(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/generic/" + repo, nil
	case "apt":
		repo, err := apt.RepoForPackage(rawName)
		if err != nil {
			return "", "", "", err
		}
		return rawName, repo, "/packages/apt/" + repo, nil
	default:
		return "", "", "", fmt.Errorf("unsupported repository type %q", repoType)
	}
}

func parseInitialLabels(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := make(map[string]string)
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	for _, entry := range fields {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("invalid label %q: expected key=value", entry)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if storage.IsSystemLabelKey(k) {
			return nil, fmt.Errorf("label key %q is reserved", k)
		}
		if err := storage.ValidateLabelKey(k); err != nil {
			return nil, err
		}
		if err := storage.ValidateLabelValue(v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func (h *handler) handleNewRepoSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	repoType := strings.ToLower(strings.TrimSpace(r.FormValue("type")))
	rawName := strings.TrimSpace(r.FormValue("name"))
	defaultBranch := strings.TrimSpace(r.FormValue("default_branch"))
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	makePublic := r.FormValue("visibility") == "public"
	labelsRaw := strings.TrimSpace(r.FormValue("labels"))

	if repoType == "git" && !h.opts.GitEnabled {
		h.renderNewRepo(w, r, p, http.StatusBadRequest, repoType, rawName, defaultBranch, makePublic, labelsRaw, "Git hosting is disabled")
		return
	}

	displayName, ociRepo, redirectURL, err := resolveNewRepoTarget(repoType, rawName)
	if err != nil {
		h.renderNewRepo(w, r, p, http.StatusBadRequest, repoType, rawName, defaultBranch, makePublic, labelsRaw, err.Error())
		return
	}
	if !p.Can(ociRepo, auth.ActionPush) {
		h.renderNewRepo(w, r, p, http.StatusForbidden, repoType, rawName, defaultBranch, makePublic, labelsRaw, "you do not have push permission for "+displayName)
		return
	}

	var initLabels map[string]string
	if h.opts.Labels != nil && p.FullAccess {
		initLabels, err = parseInitialLabels(labelsRaw)
		if err != nil {
			h.renderNewRepo(w, r, p, http.StatusBadRequest, repoType, rawName, defaultBranch, makePublic, labelsRaw, err.Error())
			return
		}
		if makePublic {
			if initLabels == nil {
				initLabels = make(map[string]string)
			}
			initLabels[storage.LabelVisibility] = "public"
		}
	}

	if repoType == "git" {
		store := gitpkg.NewStore(h.scopedReg)
		if _, err := store.CreateRepo(r.Context(), ociRepo, displayName, defaultBranch); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, gitpkg.ErrRepoExists) {
				status = http.StatusConflict
			} else if errors.Is(err, gitpkg.ErrInvalidRefName) {
				status = http.StatusBadRequest
			}
			h.renderNewRepo(w, r, p, status, repoType, rawName, defaultBranch, makePublic, labelsRaw, err.Error())
			return
		}
	} else {
		if err := storage.CreateRepository(r.Context(), h.scopedReg, ociRepo); err != nil {
			status := http.StatusInternalServerError
			switch {
			case errors.Is(err, storage.ErrRepoExists):
				status = http.StatusConflict
			case errors.Is(err, oci.ErrNameInvalid):
				status = http.StatusBadRequest
			case errors.Is(err, oci.ErrDenied):
				status = http.StatusForbidden
			case errors.Is(err, oci.ErrUnsupported):
				status = http.StatusNotImplemented
			}
			h.renderNewRepo(w, r, p, status, repoType, rawName, defaultBranch, makePublic, labelsRaw, err.Error())
			return
		}
	}

	if len(initLabels) > 0 && h.opts.Labels != nil && p.FullAccess {
		_ = h.opts.Labels.SetLabels(r.Context(), ociRepo, initLabels)
	}
	redirectWithFlash(w, r, redirectURL, "msg", "Created repository "+displayName)
}

func (h *handler) loadEmptyPackageDetail(eco, repo, baseURL string) packageDetailData {
	_, ecoLabel, displayName := classifyRepository(repo, nil, nil, false)
	if lbl := ecoDisplayLabel(eco); lbl != "" {
		ecoLabel = lbl
	}
	var snippets []snippet
	switch eco {
	case "go":
		snippets = []snippet{
			{Label: "Publish Go module zip", Code: fmt.Sprintf("curl -X PUT --data-binary @v0.1.0.zip %s/pkg/go/upload", baseURL)},
			{Label: "Configure GOPROXY", Code: fmt.Sprintf("export GOPROXY=%s/pkg/go,direct", baseURL)},
		}
	case "npm":
		snippets = []snippet{
			{Label: "Publish package", Code: fmt.Sprintf("npm publish --registry %s/pkg/npm/", baseURL)},
			{Label: "Configure registry", Code: fmt.Sprintf("npm config set registry %s/pkg/npm/", baseURL)},
		}
	case "pypi":
		snippets = []snippet{
			{Label: "Upload with twine", Code: fmt.Sprintf("twine upload --repository-url %s/pkg/pypi/ dist/*", baseURL)},
			{Label: "Install with pip", Code: fmt.Sprintf("pip install --index-url %s/pkg/pypi/simple/ %s", baseURL, displayName)},
		}
	case "cargo":
		snippets = []snippet{
			{Label: "Publish crate", Code: "cargo publish --registry cairn"},
			{Label: ".cargo/config.toml", Code: fmt.Sprintf("[registries.cairn]\nindex = \"sparse+%s/pkg/cargo/index/\"", baseURL)},
		}
	case "nuget":
		snippets = []snippet{
			{Label: "Push package", Code: fmt.Sprintf("dotnet nuget push *.nupkg --source %s/pkg/nuget/v3/index.json", baseURL)},
		}
	case "composer":
		snippets = []snippet{
			{Label: "Upload package zip", Code: fmt.Sprintf("curl -X PUT --data-binary @package.zip %s/pkg/composer/upload", baseURL)},
		}
	case "maven":
		g, a, _ := maven.CoordinateFromRepo(repo)
		snippets = mavenSnippets(baseURL, g, a, "0.1.0")
	case "rubygems":
		snippets = []snippet{
			{Label: "Push gem", Code: fmt.Sprintf("gem push --host %s/pkg/rubygems %s-0.1.0.gem", baseURL, displayName)},
		}
	case "generic":
		snippets = []snippet{
			{Label: "Upload artifact", Code: fmt.Sprintf("curl -X PUT --data-binary @artifact.tar.gz %s/pkg/generic/%s/0.1.0/artifact.tar.gz", baseURL, displayName)},
		}
	case "apt":
		snippets = []snippet{
			{Label: "Upload .deb package", Code: fmt.Sprintf("curl -X PUT --data-binary @%s.deb %s/pkg/apt/pool/stable/main/%s.deb", displayName, baseURL, displayName)},
		}
	}
	return packageDetailData{
		Ecosystem:   eco,
		EcoLabel:    ecoLabel,
		Repo:        repo,
		DisplayName: displayName,
		Description: "Empty repository — no versions published yet.",
		Snippets:    snippets,
	}
}

func ociPushSnippet(r *http.Request, externalURL, repo string) string {
	host := registryHostFromBase(packages.ExternalBaseURL(r, externalURL))
	return fmt.Sprintf("docker tag my-image:latest %s/%s:v1\ndocker push %s/%s:v1", host, repo, host, repo)
}

const newRepoContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Back to catalog</a>
</div>

<div class="card" style="max-width:580px;margin:0 auto;">
  <h1 style="margin:0 0 6px;font-size:1.35rem;">Create Repository</h1>
  <p style="margin:0 0 18px;color:var(--muted);font-size:0.9rem;">Initialize a repository and optionally pre-configure visibility and access-control labels before pushing content.</p>

  {{if .Error}}<div class="alert">{{.Error}}</div>{{end}}

  <form method="POST" action="/new">
    <div class="field">
      <label for="repo-type">Type</label>
      <select id="repo-type" name="type" class="ref-select" style="width:100%;padding:9px 12px;font-size:0.92rem;">
        {{range .Types}}
          <option value="{{.Key}}" data-placeholder="{{.Placeholder}}" data-hint="{{.Hint}}" {{if eq .Key $.SelectedType}}selected{{end}}>{{.Label}}</option>
        {{end}}
      </select>
    </div>

    <div class="field">
      <label for="repo-name">Name</label>
      <input id="repo-name" name="name" type="text" value="{{.Name}}" placeholder="owner/my-project" required autofocus>
      <div id="repo-name-hint" style="font-size:0.8rem;color:var(--muted);"></div>
    </div>

    <div class="field" id="default-branch-field"{{if ne .SelectedType "git"}} style="display:none;"{{end}}>
      <label for="default-branch">Default branch</label>
      <input id="default-branch" name="default_branch" type="text" value="{{.DefaultBranch}}" placeholder="main">
    </div>

    {{if .CanSetLabels}}
      <div class="field">
        <label for="repo-vis">Visibility</label>
        <select id="repo-vis" name="visibility" class="ref-select" style="width:100%;padding:9px 12px;font-size:0.92rem;">
          <option value="private" {{if not .Public}}selected{{end}}>Private (default)</option>
          <option value="public" {{if .Public}}selected{{end}}>Public (visibility=public)</option>
        </select>
      </div>
      <div class="field">
        <label for="repo-labels">Labels <span style="color:var(--muted);font-weight:400;">(optional)</span></label>
        <input id="repo-labels" name="labels" type="text" value="{{.LabelsRaw}}" placeholder="project=cairn, team=platform">
        <div style="font-size:0.8rem;color:var(--muted);">Comma-separated <code class="mono">key=value</code> pairs for catalog filtering and label-based access policies.</div>
      </div>
    {{end}}

    <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:18px;">
      <a class="btn" href="/">Cancel</a>
      <button type="submit" class="btn btn-primary">Create repository</button>
    </div>
  </form>
</div>

<script>
(function() {
  var sel = document.getElementById("repo-type");
  var nameInput = document.getElementById("repo-name");
  var hintEl = document.getElementById("repo-name-hint");
  var branchField = document.getElementById("default-branch-field");
  if (!sel) return;
  function sync() {
    var opt = sel.options[sel.selectedIndex];
    if (!opt) return;
    nameInput.placeholder = opt.getAttribute("data-placeholder") || "";
    hintEl.textContent = opt.getAttribute("data-hint") || "";
    if (branchField) branchField.style.display = sel.value === "git" ? "" : "none";
  }
  sel.addEventListener("change", sync);
  sync();
})();
</script>
`
