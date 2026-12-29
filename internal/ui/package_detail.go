package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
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
	"github.com/ohseeeye/oci"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

type snippet struct {
	Label string
	Code  string
}

type versionRow struct {
	Version     string
	Filename    string
	Badges      []string
	Meta        string
	Size        string
	DownloadURL string
	ModURL      string
	FilesURL    string
	OCIURL      string
}

type packageDetailData struct {
	basePageData
	Ecosystem     string
	EcoLabel      string
	Repo          string
	DisplayName   string
	LatestVersion string
	Description   string
	Readme        string
	ReadmeHTML    template.HTML
	OCIURL        string
	FilesURL      string
	GitURL        string
	GoMod         *goModInfo
	POMLicense    string
	POMDeps       []maven.POMDependency
	GemLicense    string
	GemDeps       []rubygems.GemDependency
	RootFiles     []gitTreeEntry
	Snippets      []snippet
	DistTags      map[string]string
	Versions      []versionRow
	IsCached      bool
	Upstream      string
	IsPublic      bool
	UserLabels    []labelPill
	CanEditLabels bool
	CurrentURL    string
	FlashMsg      string
	FlashErr      string
}

func (h *handler) handlePackageDetail(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/packages/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	basePart, subPart, hasSub := strings.Cut(rest, "/-/")
	eco, repo, ok := strings.Cut(basePart, "/")
	if !ok || eco == "" || repo == "" {
		http.NotFound(w, r)
		return
	}
	if !p.Can(repo, auth.ActionPull) {
		if p.Anonymous {
			http.Redirect(w, r, "/_login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if hasSub {
		h.handlePackageSubroute(w, r, p, eco, repo, subPart)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.opts.ExternalURL)
	var (
		detail packageDetailData
		err    error
	)
	switch eco {
	case "git":
		detail, err = h.loadGitDetail(r.Context(), repo, baseURL)
	case "go":
		detail, err = h.loadGoDetail(r.Context(), repo, baseURL)
	case "npm":
		detail, err = h.loadNPMDetail(r.Context(), repo, baseURL)
	case "pypi":
		detail, err = h.loadPyPIDetail(r.Context(), repo, baseURL)
	case "cargo":
		detail, err = h.loadCargoDetail(r.Context(), repo, baseURL)
	case "nuget":
		detail, err = h.loadNuGetDetail(r.Context(), repo, baseURL)
	case "composer":
		detail, err = h.loadComposerDetail(r.Context(), repo, baseURL)
	case "maven":
		detail, err = h.loadMavenDetail(r.Context(), repo, baseURL)
	case "rubygems":
		detail, err = h.loadRubyGemsDetail(r.Context(), repo, baseURL)
	case "generic":
		detail, err = h.loadGenericDetail(r.Context(), repo, baseURL)
	case "apt":
		detail, err = h.loadAPTDetail(r.Context(), repo, baseURL)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		if (errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown)) &&
			eco != "git" && eco != "apt" && h.opts.Labels != nil && h.opts.Labels.IsCached(repo) {
			detail, err = h.loadCachedPackageDetail(r.Context(), eco, repo, baseURL)
		}
	}
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to load package details", http.StatusInternalServerError)
		return
	}

	// Enrich with README / Files link from latest archive when applicable.
	if detail.LatestVersion != "" && eco != "git" && eco != "apt" && eco != "generic" {
		detail.FilesURL = "/packages/" + eco + "/" + repo + "/-/files/" + url.PathEscape(detail.LatestVersion)
		if detail.ReadmeHTML == "" && detail.Readme == "" {
			if arch, err := h.loadPackageArchive(r.Context(), eco, repo, detail.LatestVersion, ""); err == nil {
				if _, rBytes := arch.findReadme(""); len(rBytes) > 0 {
					if res, err := renderMarkdown(rBytes, "", "", ""); err == nil {
						detail.ReadmeHTML = res.HTML
						if res.HasMermaid {
							detail.basePageData.HasMermaid = true
						}
					}
				}
			}
		}
	}

	isCached, upstream, isPublic, userLabels := h.extractLabelMeta(repo)
	hasMermaid := detail.basePageData.HasMermaid
	detail.basePageData = h.baseData(r, p, detail.DisplayName+" ("+detail.EcoLabel+")", "catalog")
	detail.basePageData.HasMermaid = hasMermaid
	if detail.ReadmeHTML != "" {
		detail.basePageData.ChromaCSS = chromaThemeCSS()
	}
	detail.OCIURL = "/" + repo + "/tags/list"
	detail.IsCached = isCached
	detail.Upstream = upstream
	detail.IsPublic = isPublic
	detail.UserLabels = userLabels
	detail.CanEditLabels = h.opts.AllowManage && h.opts.Labels != nil && p.FullAccess
	detail.CurrentURL = "/packages/" + eco + "/" + repo
	detail.FlashMsg = r.URL.Query().Get("msg")
	detail.FlashErr = r.URL.Query().Get("err")
	renderTemplate(w, r, packageDetailTmpl, detail)
}

func (h *handler) loadCachedPackageDetail(ctx context.Context, eco, repo, baseURL string) (packageDetailData, error) {
	_, ecoLabel, displayName := classifyRepository(repo, nil, nil)
	var tags []string
	for tag, err := range h.scopedReg.Tags(ctx, repo, nil) {
		if err != nil {
			return packageDetailData{}, err
		}
		if tag == "_index" || tag == "_refs" {
			continue
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return packageDetailData{}, oci.ErrNameUnknown
	}
	slices.SortFunc(tags, func(a, b string) int { return strings.Compare(b, a) })

	rows := make([]versionRow, 0, len(tags))
	latest := packages.DecodeTag(tags[0])
	for _, tag := range tags {
		ver := packages.DecodeTag(tag)
		rows = append(rows, versionRow{
			Version:  ver,
			FilesURL: "/packages/" + eco + "/" + repo + "/-/files/" + url.PathEscape(ver),
			OCIURL:   "/" + repo + ":" + url.PathEscape(tag),
		})
	}

	var snippets []snippet
	switch eco {
	case "npm":
		snippets = []snippet{
			{Label: "Configure registry", Code: fmt.Sprintf("npm config set registry %s/pkg/npm/", baseURL)},
			{Label: "Install package", Code: fmt.Sprintf("npm install %s", displayName)},
		}
	case "pypi":
		snippets = []snippet{
			{Label: "Install with pip", Code: fmt.Sprintf("pip install --index-url %s/pkg/pypi/simple/ %s", baseURL, displayName)},
		}
	case "cargo":
		snippets = []snippet{
			{Label: ".cargo/config.toml", Code: fmt.Sprintf("[registries.cairn]\nindex = \"sparse+%s/pkg/cargo/index/\"", baseURL)},
		}
	case "nuget":
		snippets = []snippet{
			{Label: "Add NuGet source", Code: fmt.Sprintf("dotnet nuget add source %s/pkg/nuget/v3/index.json --name cairn", baseURL)},
		}
	case "composer":
		snippets = []snippet{
			{Label: "Configure Composer repo", Code: fmt.Sprintf("composer config repositories.cairn composer %s/pkg/composer", baseURL)},
			{Label: "Require package", Code: fmt.Sprintf("composer require %s", displayName)},
		}
	case "maven":
		g, a, _ := maven.CoordinateFromRepo(repo)
		snippets = mavenSnippets(baseURL, g, a, latest)
	case "rubygems":
		snippets = rubygemsSnippets(baseURL, displayName, latest)
	}

	return packageDetailData{
		Ecosystem:     eco,
		EcoLabel:      ecoLabel,
		Repo:          repo,
		DisplayName:   displayName,
		LatestVersion: latest,
		Description:   "Cached pull-through package",
		Snippets:      snippets,
		Versions:      rows,
	}, nil
}

func (h *handler) readIndexConfig(ctx context.Context, repo string) ([]byte, error) {
	mr, err := h.scopedReg.GetTag(ctx, repo, "_index")
	if err != nil {
		return nil, err
	}
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return nil, readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil || m.Config == nil {
		return nil, oci.ErrManifestInvalid
	}
	br, err := h.scopedReg.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, err
	}
	defer br.Close()
	return io.ReadAll(br)
}

func (h *handler) loadGoDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	modPath := strings.TrimSuffix(repo, "/"+gomod.ModuleName)
	var versions []string
	for tag, err := range h.scopedReg.Tags(ctx, repo, nil) {
		if err != nil {
			return packageDetailData{}, err
		}
		v := packages.DecodeTag(tag)
		if semver.IsValid(v) {
			versions = append(versions, v)
		}
	}
	if len(versions) == 0 {
		return packageDetailData{}, oci.ErrNameUnknown
	}
	slices.SortFunc(versions, func(a, b string) int { return semver.Compare(b, a) })
	latest := versions[0]

	// Read latest manifest annotations for exact module path (handles uppercase paths).
	if mr, err := h.scopedReg.GetTag(ctx, repo, packages.EncodeTag(latest)); err == nil {
		raw, _ := io.ReadAll(mr)
		_ = mr.Close()
		var m oci.IndexOrManifest
		if json.Unmarshal(raw, &m) == nil && m.Annotations[gomod.AnnotationModule] != "" {
			modPath = m.Annotations[gomod.AnnotationModule]
		}
	}

	escMod, err := module.EscapePath(modPath)
	if err != nil {
		escMod = modPath
	}

	rows := make([]versionRow, 0, len(versions))
	for _, v := range versions {
		escVer, _ := module.EscapeVersion(v)
		if escVer == "" {
			escVer = v
		}
		rows = append(rows, versionRow{
			Version:     v,
			Filename:    v + ".zip",
			DownloadURL: fmt.Sprintf("%s/pkg/go/%s/@v/%s.zip", baseURL, escMod, escVer),
			ModURL:      fmt.Sprintf("%s/pkg/go/%s/@v/%s.mod", baseURL, escMod, escVer),
			FilesURL:    "/packages/go/" + repo + "/-/files/" + url.PathEscape(v),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(v),
		})
	}

	detail := packageDetailData{
		Ecosystem:     "go",
		EcoLabel:      "Go",
		Repo:          repo,
		DisplayName:   modPath,
		LatestVersion: latest,
		Snippets: []snippet{
			{Label: "Fetch module", Code: fmt.Sprintf("GOPROXY=%s/pkg/go go get %s@%s", baseURL, modPath, latest)},
			{Label: "Publish module zip", Code: fmt.Sprintf("curl -X PUT --data-binary @%s.zip %s/pkg/go/upload", latest, baseURL)},
		},
		Versions: rows,
	}

	// Inspect latest module zip to populate go.mod summary, root files, and README.
	if arch, err := h.loadPackageArchive(ctx, "go", repo, latest, ""); err == nil {
		if modBytes, _, ok := arch.readFile("go.mod"); ok {
			detail.GoMod = parseGoModSummary(modBytes)
		}
		filesBase := "/packages/go/" + repo + "/-/files/" + url.PathEscape(latest)
		if entries, ok := arch.listDir("", filesBase); ok {
			detail.RootFiles = entries
		}
		if _, rBytes := arch.findReadme(""); len(rBytes) > 0 {
			if res, err := renderMarkdown(rBytes, "", "", ""); err == nil {
				detail.ReadmeHTML = res.HTML
				detail.basePageData.HasMermaid = res.HasMermaid
			}
		}
	}

	// Link to companion Cairn Git repository if one exists for this module path.
	if _, restPath, hasHost := strings.Cut(modPath, "/"); hasHost && restPath != "" {
		if cleanGit, gitRepo, err := gitpkg.RepoForGit(restPath); err == nil {
			if _, err := h.scopedReg.ResolveTag(ctx, gitRepo, "_refs"); err == nil {
				detail.GitURL = "/git/" + cleanGit
			}
		}
	}

	return detail, nil
}

func (h *handler) loadNPMDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx struct {
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Readme      string            `json:"readme"`
		DistTags    map[string]string `json:"dist-tags"`
		Time        map[string]string `json:"time"`
		Versions    map[string]struct {
			Tarball string `json:"tarball"`
			Size    int64  `json:"size"`
			Shasum  string `json:"shasum"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	pkgName := idx.Name
	if pkgName == "" {
		if p, ok := npm.PackageFromRepo(repo); ok {
			pkgName = p
		} else {
			pkgName = repo
		}
	}

	// Build reverse map version -> dist-tag badges.
	verTags := make(map[string][]string)
	for dt, ver := range idx.DistTags {
		verTags[ver] = append(verTags[ver], dt)
	}
	for ver := range verTags {
		slices.Sort(verTags[ver])
	}

	verKeys := make([]string, 0, len(idx.Versions))
	for v := range idx.Versions {
		verKeys = append(verKeys, v)
	}
	slices.SortFunc(verKeys, func(a, b string) int { return strings.Compare(b, a) })

	rows := make([]versionRow, 0, len(verKeys))
	for _, v := range verKeys {
		entry := idx.Versions[v]
		meta := ""
		if len(entry.Shasum) >= 12 {
			meta = "sha1:" + entry.Shasum[:12]
		}
		rows = append(rows, versionRow{
			Version:     v,
			Filename:    entry.Tarball,
			Badges:      verTags[v],
			Meta:        meta,
			Size:        formatBytes(entry.Size),
			DownloadURL: fmt.Sprintf("%s/pkg/npm/%s/-/%s", baseURL, pkgName, url.PathEscape(entry.Tarball)),
			FilesURL:    "/packages/npm/" + repo + "/-/files/" + url.PathEscape(v),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(v),
		})
	}

	latest := idx.DistTags["latest"]
	if latest == "" && len(verKeys) > 0 {
		latest = verKeys[0]
	}

	var readmeHTML template.HTML
	var hasMermaid bool
	if strings.TrimSpace(idx.Readme) != "" {
		if res, err := renderMarkdown([]byte(idx.Readme), "", "", ""); err == nil {
			readmeHTML = res.HTML
			hasMermaid = res.HasMermaid
		}
	}

	out := packageDetailData{
		Ecosystem:     "npm",
		EcoLabel:      "npm",
		Repo:          repo,
		DisplayName:   pkgName,
		LatestVersion: latest,
		Description:   idx.Description,
		Readme:        idx.Readme,
		ReadmeHTML:    readmeHTML,
		DistTags:      idx.DistTags,
		Snippets: []snippet{
			{Label: "Configure registry", Code: fmt.Sprintf("npm config set registry %s/pkg/npm/", baseURL)},
			{Label: "Install package", Code: fmt.Sprintf("npm install %s", pkgName)},
		},
		Versions: rows,
	}
	if hasMermaid {
		out.basePageData.HasMermaid = true
	}
	return out, nil
}

func (h *handler) loadPyPIDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx struct {
		Name          string `json:"name"`
		Normalized    string `json:"normalized"`
		Summary       string `json:"summary"`
		LatestVersion string `json:"latest_version"`
		Files         []struct {
			Filename       string `json:"filename"`
			Version        string `json:"version"`
			Size           int64  `json:"size"`
			SHA256         string `json:"sha256"`
			FileType       string `json:"filetype"`
			RequiresPython string `json:"requires_python"`
			Yanked         bool   `json:"yanked"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	displayName := idx.Name
	if displayName == "" {
		displayName = idx.Normalized
	}
	norm := idx.Normalized
	if norm == "" {
		if p, ok := pypi.ProjectFromRepo(repo); ok {
			norm = p
		}
	}

	rows := make([]versionRow, 0, len(idx.Files))
	for i := len(idx.Files) - 1; i >= 0; i-- {
		f := idx.Files[i]
		var badges []string
		if f.FileType != "" {
			badges = append(badges, f.FileType)
		}
		if f.Yanked {
			badges = append(badges, "yanked")
		}
		meta := f.RequiresPython
		if len(f.SHA256) >= 12 {
			if meta != "" {
				meta += " · "
			}
			meta += "sha256:" + f.SHA256[:12]
		}
		rows = append(rows, versionRow{
			Version:     f.Version,
			Filename:    f.Filename,
			Badges:      badges,
			Meta:        meta,
			Size:        formatBytes(f.Size),
			DownloadURL: fmt.Sprintf("%s/pkg/pypi/packages/%s/%s", baseURL, url.PathEscape(norm), url.PathEscape(f.Filename)),
			FilesURL:    "/packages/pypi/" + repo + "/-/files/" + url.PathEscape(f.Version) + "?file=" + url.QueryEscape(f.Filename),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(f.Version),
		})
	}

	return packageDetailData{
		Ecosystem:     "pypi",
		EcoLabel:      "PyPI",
		Repo:          repo,
		DisplayName:   displayName,
		LatestVersion: idx.LatestVersion,
		Description:   idx.Summary,
		Snippets: []snippet{
			{Label: "Install with pip", Code: fmt.Sprintf("pip install --index-url %s/pkg/pypi/simple/ %s", baseURL, displayName)},
			{Label: "Install with uv", Code: fmt.Sprintf("uv pip install --default-index %s/pkg/pypi/simple/ %s", baseURL, displayName)},
			{Label: "Publish with twine", Code: fmt.Sprintf("twine upload --repository-url %s/pkg/pypi/ dist/*", baseURL)},
		},
		Versions: rows,
	}, nil
}

func (h *handler) loadCargoDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		MaxVersion  string `json:"max_version"`
		Versions    []struct {
			Entry cargo.IndexEntry `json:"entry"`
			Size  int64            `json:"size"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	crateName := idx.Name
	if crateName == "" {
		if c, ok := cargo.CrateFromRepo(repo); ok {
			crateName = c
		}
	}

	rows := make([]versionRow, 0, len(idx.Versions))
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		var badges []string
		if v.Entry.Yanked {
			badges = append(badges, "yanked")
		}
		meta := fmt.Sprintf("%d deps", len(v.Entry.Deps))
		if len(v.Entry.Cksum) >= 12 {
			meta += " · sha256:" + v.Entry.Cksum[:12]
		}
		rows = append(rows, versionRow{
			Version:     v.Entry.Vers,
			Filename:    fmt.Sprintf("%s-%s.crate", crateName, v.Entry.Vers),
			Badges:      badges,
			Meta:        meta,
			Size:        formatBytes(v.Size),
			DownloadURL: fmt.Sprintf("%s/pkg/cargo/api/v1/crates/%s/%s/download", baseURL, url.PathEscape(crateName), url.PathEscape(v.Entry.Vers)),
			FilesURL:    "/packages/cargo/" + repo + "/-/files/" + url.PathEscape(v.Entry.Vers),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(v.Entry.Vers),
		})
	}

	return packageDetailData{
		Ecosystem:     "cargo",
		EcoLabel:      "Cargo",
		Repo:          repo,
		DisplayName:   crateName,
		LatestVersion: idx.MaxVersion,
		Description:   idx.Description,
		Snippets: []snippet{
			{Label: ".cargo/config.toml", Code: fmt.Sprintf("[registries.cairn]\nindex = \"sparse+%s/pkg/cargo/index/\"", baseURL)},
			{Label: "Cargo.toml dependency", Code: fmt.Sprintf("%s = { version = %q, registry = \"cairn\" }", crateName, idx.MaxVersion)},
		},
		Versions: rows,
	}, nil
}

func (h *handler) loadNuGetDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx struct {
		ID          string `json:"id"`
		LowerID     string `json:"lower_id"`
		Description string `json:"description"`
		Latest      string `json:"latest"`
		Versions    []struct {
			ID           string `json:"id"`
			Version      string `json:"version"`
			LowerVersion string `json:"lower_version"`
			Authors      string `json:"authors"`
			Listed       bool   `json:"listed"`
			NupkgSize    int64  `json:"nupkg_size"`
			SHA256       string `json:"sha256"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	pkgID := idx.ID
	lowerID := idx.LowerID
	if lowerID == "" {
		if p, ok := nuget.PackageFromRepo(repo); ok {
			lowerID = p
		}
	}
	if pkgID == "" {
		pkgID = lowerID
	}

	rows := make([]versionRow, 0, len(idx.Versions))
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		var badges []string
		if !v.Listed {
			badges = append(badges, "unlisted")
		}
		meta := v.Authors
		if len(v.SHA256) >= 12 {
			if meta != "" {
				meta += " · "
			}
			meta += "sha256:" + v.SHA256[:12]
		}
		rows = append(rows, versionRow{
			Version:     v.Version,
			Filename:    fmt.Sprintf("%s.%s.nupkg", lowerID, v.LowerVersion),
			Badges:      badges,
			Meta:        meta,
			Size:        formatBytes(v.NupkgSize),
			DownloadURL: fmt.Sprintf("%s/pkg/nuget/v3-flatcontainer/%s/%s/%s.%s.nupkg", baseURL, url.PathEscape(lowerID), url.PathEscape(v.LowerVersion), url.PathEscape(lowerID), url.PathEscape(v.LowerVersion)),
			FilesURL:    "/packages/nuget/" + repo + "/-/files/" + url.PathEscape(v.LowerVersion),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(v.LowerVersion),
		})
	}

	return packageDetailData{
		Ecosystem:     "nuget",
		EcoLabel:      "NuGet",
		Repo:          repo,
		DisplayName:   pkgID,
		LatestVersion: idx.Latest,
		Description:   idx.Description,
		Snippets: []snippet{
			{Label: "Add NuGet source", Code: fmt.Sprintf("dotnet nuget add source %s/pkg/nuget/v3/index.json --name cairn", baseURL)},
			{Label: "Add package", Code: fmt.Sprintf("dotnet add package %s --version %s --source cairn", pkgID, idx.Latest)},
		},
		Versions: rows,
	}, nil
}

func (h *handler) loadComposerDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx composer.PackageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	pkgName := idx.Name
	if pkgName == "" {
		if p, ok := composer.PackageFromRepo(repo); ok {
			pkgName = p
		} else {
			pkgName = repo
		}
	}

	rows := make([]versionRow, 0, len(idx.Versions))
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		var badges []string
		if v.Type != "" && v.Type != "library" {
			badges = append(badges, v.Type)
		}
		meta := ""
		if len(v.SHA256) >= 12 {
			meta = "sha256:" + v.SHA256[:12]
		}
		rows = append(rows, versionRow{
			Version:     v.Version,
			Filename:    strings.ReplaceAll(pkgName, "/", "-") + "-" + v.Version + ".zip",
			Badges:      badges,
			Meta:        meta,
			Size:        formatBytes(v.Size),
			DownloadURL: fmt.Sprintf("%s/pkg/composer/dist/%s/%s.zip", baseURL, pkgName, url.PathEscape(v.Version)),
			FilesURL:    "/packages/composer/" + repo + "/-/files/" + url.PathEscape(v.Version),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(v.Version),
		})
	}

	return packageDetailData{
		Ecosystem:     "composer",
		EcoLabel:      "Composer",
		Repo:          repo,
		DisplayName:   pkgName,
		LatestVersion: idx.Latest,
		Description:   idx.Description,
		Snippets: []snippet{
			{Label: "Configure Composer repository", Code: fmt.Sprintf("composer config repositories.cairn composer %s/pkg/composer", baseURL)},
			{Label: "Require package", Code: fmt.Sprintf("composer require %s", pkgName)},
			{Label: "Publish zip archive", Code: fmt.Sprintf("curl -X PUT --data-binary @pkg.zip %s/pkg/composer/upload?version=%s", baseURL, idx.Latest)},
		},
		Versions: rows,
	}, nil
}

func mavenSnippets(baseURL, groupID, artifactID, version string) []snippet {
	if version == "" {
		version = "1.0.0"
	}
	return []snippet{
		{
			Label: "Maven pom.xml",
			Code: fmt.Sprintf(`<repository>
  <id>cairn</id>
  <url>%s/pkg/maven</url>
</repository>

<dependency>
  <groupId>%s</groupId>
  <artifactId>%s</artifactId>
  <version>%s</version>
</dependency>`, baseURL, groupID, artifactID, version),
		},
		{
			Label: "Gradle (build.gradle.kts)",
			Code: fmt.Sprintf(`repositories {
    maven { url = uri("%s/pkg/maven") }
}

dependencies {
    implementation("%s:%s:%s")
}`, baseURL, groupID, artifactID, version),
		},
	}
}

func isMavenArchiveFile(filename string) bool {
	lower := strings.ToLower(filename)
	return strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".war") || strings.HasSuffix(lower, ".aar") || strings.HasSuffix(lower, ".zip")
}

func (h *handler) loadMavenDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		if (errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown)) &&
			h.opts.Labels != nil && h.opts.Labels.IsCached(repo) {
			return h.loadCachedMavenDetail(ctx, repo, baseURL)
		}
		return packageDetailData{}, err
	}
	var idx maven.PackageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	groupID, artifactID := idx.GroupID, idx.ArtifactID
	if groupID == "" || artifactID == "" {
		g, a, _ := maven.CoordinateFromRepo(repo)
		if groupID == "" {
			groupID = g
		}
		if artifactID == "" {
			artifactID = a
		}
	}
	groupPath := strings.ReplaceAll(groupID, ".", "/")

	var rows []versionRow
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		for _, f := range v.Files {
			var badges []string
			if strings.HasSuffix(v.Version, "-SNAPSHOT") {
				badges = append(badges, "snapshot")
			}
			meta := ""
			if len(f.SHA256) >= 12 {
				meta = "sha256:" + f.SHA256[:12]
			}
			filesURL := ""
			if isMavenArchiveFile(f.Filename) {
				filesURL = "/packages/maven/" + repo + "/-/files/" + url.PathEscape(v.Version) + "?file=" + url.QueryEscape(f.Filename)
			}
			rows = append(rows, versionRow{
				Version:     v.Version,
				Filename:    f.Filename,
				Badges:      badges,
				Meta:        meta,
				Size:        formatBytes(f.Size),
				DownloadURL: fmt.Sprintf("%s/pkg/maven/%s/%s/%s/%s", baseURL, groupPath, url.PathEscape(artifactID), url.PathEscape(v.Version), url.PathEscape(f.Filename)),
				FilesURL:    filesURL,
				OCIURL:      "/" + repo + ":" + packages.EncodeTag(v.Version),
			})
		}
	}

	desc := idx.Description
	if desc == "" && idx.Name != "" && idx.Name != groupID+":"+artifactID {
		desc = idx.Name
	}
	return packageDetailData{
		Ecosystem:     "maven",
		EcoLabel:      "Maven",
		Repo:          repo,
		DisplayName:   groupID + ":" + artifactID,
		LatestVersion: idx.Latest,
		Description:   desc,
		POMLicense:    idx.License,
		POMDeps:       idx.Dependencies,
		Snippets:      mavenSnippets(baseURL, groupID, artifactID, idx.Latest),
		Versions:      rows,
	}, nil
}

func (h *handler) loadCachedMavenDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	groupID, artifactID, _ := maven.CoordinateFromRepo(repo)
	var tags []string
	for tag, err := range h.scopedReg.Tags(ctx, repo, nil) {
		if err != nil {
			return packageDetailData{}, err
		}
		if tag == "_index" || tag == "_refs" {
			continue
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return packageDetailData{}, oci.ErrNameUnknown
	}
	slices.SortFunc(tags, func(a, b string) int { return strings.Compare(b, a) })

	latest := packages.DecodeTag(tags[0])
	var (
		rows       []versionRow
		desc       string
		pomLicense string
		pomDeps    []maven.POMDependency
	)
	for ti, tag := range tags {
		ver := packages.DecodeTag(tag)
		mr, err := h.scopedReg.GetTag(ctx, repo, tag)
		if err != nil {
			continue
		}
		mRaw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
		_ = mr.Close()
		if readErr != nil {
			continue
		}
		var m oci.IndexOrManifest
		if json.Unmarshal(mRaw, &m) != nil {
			continue
		}
		if g := m.Annotations[maven.AnnotationGroupID]; g != "" {
			groupID = g
		}
		if a := m.Annotations[maven.AnnotationArtifactID]; a != "" {
			artifactID = a
		}
		groupPath := strings.ReplaceAll(groupID, ".", "/")
		for _, l := range m.Layers {
			fname := l.Annotations["org.opencontainers.image.title"]
			if fname == "" {
				continue
			}
			if ti == 0 && strings.HasSuffix(strings.ToLower(fname), ".pom") && l.Size <= 4<<20 {
				if br, err := h.scopedReg.GetBlob(ctx, repo, l.Digest); err == nil {
					if pomRaw, err := io.ReadAll(io.LimitReader(br, 4<<20)); err == nil {
						if info := maven.ParsePOM(pomRaw); info != nil {
							if info.Description != "" {
								desc = info.Description
							} else if info.Name != "" {
								desc = info.Name
							}
							pomLicense = info.License
							pomDeps = info.Dependencies
						}
					}
					_ = br.Close()
				}
			}
			meta := ""
			if hStr, ok := strings.CutPrefix(string(l.Digest), "sha256:"); ok && len(hStr) >= 12 {
				meta = "sha256:" + hStr[:12]
			}
			filesURL := ""
			if isMavenArchiveFile(fname) {
				filesURL = "/packages/maven/" + repo + "/-/files/" + url.PathEscape(ver) + "?file=" + url.QueryEscape(fname)
			}
			rows = append(rows, versionRow{
				Version:     ver,
				Filename:    fname,
				Meta:        meta,
				Size:        formatBytes(l.Size),
				DownloadURL: fmt.Sprintf("%s/pkg/maven/%s/%s/%s/%s", baseURL, groupPath, url.PathEscape(artifactID), url.PathEscape(ver), url.PathEscape(fname)),
				FilesURL:    filesURL,
				OCIURL:      "/" + repo + ":" + url.PathEscape(tag),
			})
		}
	}
	if desc == "" {
		desc = "Cached pull-through Maven artifact"
	}
	return packageDetailData{
		Ecosystem:     "maven",
		EcoLabel:      "Maven",
		Repo:          repo,
		DisplayName:   groupID + ":" + artifactID,
		LatestVersion: latest,
		Description:   desc,
		POMLicense:    pomLicense,
		POMDeps:       pomDeps,
		Snippets:      mavenSnippets(baseURL, groupID, artifactID, latest),
		Versions:      rows,
	}, nil
}

func rubygemsSnippets(baseURL, gemName, version string) []snippet {
	verPart := ""
	if version != "" {
		verPart = fmt.Sprintf(", %q", "~> "+version)
	}
	return []snippet{
		{
			Label: "Gemfile (Bundler)",
			Code:  fmt.Sprintf("source %q do\n  gem %q%s\nend", baseURL+"/pkg/rubygems", gemName, verPart),
		},
		{
			Label: "Bundler mirror / gem push",
			Code:  fmt.Sprintf("bundle config mirror.https://rubygems.org %s/pkg/rubygems\ngem push --host %s/pkg/rubygems %s-%s.gem", baseURL, baseURL, gemName, version),
		},
	}
}

func (h *handler) loadRubyGemsDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		if (errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown)) &&
			h.opts.Labels != nil && h.opts.Labels.IsCached(repo) {
			return h.loadCachedRubyGemsDetail(ctx, repo, baseURL)
		}
		return packageDetailData{}, err
	}
	var idx rubygems.PackageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	gemName := idx.Name
	if gemName == "" {
		if g, ok := rubygems.GemFromRepo(repo); ok {
			gemName = g
		} else {
			gemName = repo
		}
	}

	rows := make([]versionRow, 0, len(idx.Versions))
	var latestDeps []rubygems.GemDependency
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		if len(latestDeps) == 0 && !v.Yanked {
			latestDeps = v.Dependencies
		}
		var badges []string
		if v.Platform != "" && v.Platform != "ruby" {
			badges = append(badges, v.Platform)
		}
		if v.Prerelease {
			badges = append(badges, "pre")
		}
		if v.Yanked {
			badges = append(badges, "yanked")
		}
		meta := ""
		if v.RequiredRuby != "" && v.RequiredRuby != ">= 0" {
			meta = "ruby " + v.RequiredRuby
		}
		if len(v.SHA256) >= 12 {
			if meta != "" {
				meta += " · "
			}
			meta += "sha256:" + v.SHA256[:12]
		}
		rows = append(rows, versionRow{
			Version:     v.FullVersion,
			Filename:    v.Filename,
			Badges:      badges,
			Meta:        meta,
			Size:        formatBytes(v.Size),
			DownloadURL: fmt.Sprintf("%s/pkg/rubygems/gems/%s", baseURL, url.PathEscape(v.Filename)),
			FilesURL:    "/packages/rubygems/" + repo + "/-/files/" + url.PathEscape(v.FullVersion),
			OCIURL:      "/" + repo + ":" + packages.EncodeTag(v.FullVersion),
		})
	}

	desc := idx.Summary
	if desc == "" {
		desc = idx.Description
	}
	return packageDetailData{
		Ecosystem:     "rubygems",
		EcoLabel:      "RubyGems",
		Repo:          repo,
		DisplayName:   gemName,
		LatestVersion: idx.Latest,
		Description:   desc,
		GemLicense:    strings.Join(idx.Licenses, ", "),
		GemDeps:       latestDeps,
		Snippets:      rubygemsSnippets(baseURL, gemName, idx.Latest),
		Versions:      rows,
	}, nil
}

func (h *handler) loadCachedRubyGemsDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	gemName, _ := rubygems.GemFromRepo(repo)
	var tags []string
	for tag, err := range h.scopedReg.Tags(ctx, repo, nil) {
		if err != nil {
			return packageDetailData{}, err
		}
		if tag == "_index" || tag == "_refs" {
			continue
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return packageDetailData{}, oci.ErrNameUnknown
	}
	slices.SortFunc(tags, func(a, b string) int { return strings.Compare(b, a) })

	latest := packages.DecodeTag(tags[0])
	var (
		rows       []versionRow
		desc       string
		gemLicense string
		gemDeps    []rubygems.GemDependency
	)
	for ti, tag := range tags {
		ver := packages.DecodeTag(tag)
		mr, err := h.scopedReg.GetTag(ctx, repo, tag)
		if err != nil {
			continue
		}
		mRaw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
		_ = mr.Close()
		if readErr != nil {
			continue
		}
		var m oci.IndexOrManifest
		if json.Unmarshal(mRaw, &m) != nil {
			continue
		}
		if n := m.Annotations[rubygems.AnnotationGem]; n != "" {
			gemName = n
		}
		if ti == 0 && m.Config != nil {
			if br, err := h.scopedReg.GetBlob(ctx, repo, m.Config.Digest); err == nil {
				if cfgRaw, err := io.ReadAll(io.LimitReader(br, 2<<20)); err == nil {
					var cfg struct {
						Summary      string                   `json:"summary"`
						Licenses     []string                 `json:"licenses"`
						Dependencies []rubygems.GemDependency `json:"dependencies"`
					}
					if json.Unmarshal(cfgRaw, &cfg) == nil {
						desc = cfg.Summary
						gemLicense = strings.Join(cfg.Licenses, ", ")
						gemDeps = cfg.Dependencies
					}
				}
				_ = br.Close()
			}
		}
		fname := gemName + "-" + ver + ".gem"
		var size int64
		var meta string
		if len(m.Layers) > 0 {
			if t := m.Layers[0].Annotations["org.opencontainers.image.title"]; t != "" {
				fname = t
			}
			size = m.Layers[0].Size
			if hStr, ok := strings.CutPrefix(string(m.Layers[0].Digest), "sha256:"); ok && len(hStr) >= 12 {
				meta = "sha256:" + hStr[:12]
			}
		}
		rows = append(rows, versionRow{
			Version:     ver,
			Filename:    fname,
			Meta:        meta,
			Size:        formatBytes(size),
			DownloadURL: fmt.Sprintf("%s/pkg/rubygems/gems/%s", baseURL, url.PathEscape(fname)),
			FilesURL:    "/packages/rubygems/" + repo + "/-/files/" + url.PathEscape(ver),
			OCIURL:      "/" + repo + ":" + url.PathEscape(tag),
		})
	}
	if desc == "" {
		desc = "Cached pull-through RubyGem"
	}
	return packageDetailData{
		Ecosystem:     "rubygems",
		EcoLabel:      "RubyGems",
		Repo:          repo,
		DisplayName:   gemName,
		LatestVersion: latest,
		Description:   desc,
		GemLicense:    gemLicense,
		GemDeps:       gemDeps,
		Snippets:      rubygemsSnippets(baseURL, gemName, latest),
		Versions:      rows,
	}, nil
}

func isGenericArchiveFile(filename string) bool {
	lower := strings.ToLower(filename)
	return strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".zip")
}

func (h *handler) loadGenericDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx generic.PackageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	pkgName := idx.Name
	if pkgName == "" {
		if p, ok := generic.PackageFromRepo(repo); ok {
			pkgName = p
		} else {
			pkgName = repo
		}
	}

	var (
		rows        []versionRow
		latestNotes string
		sampleFile  string
		latestFiles string
	)
	for i := len(idx.Versions) - 1; i >= 0; i-- {
		v := idx.Versions[i]
		if v.Version == idx.Latest && v.Notes != "" {
			latestNotes = v.Notes
		}
		for _, f := range v.Files {
			if sampleFile == "" {
				sampleFile = f.Filename
			}
			var badges []string
			if v.Version == idx.Latest {
				badges = append(badges, "latest")
			}
			meta := ""
			if len(f.SHA256) >= 12 {
				meta = "sha256:" + f.SHA256[:12]
			}
			filesURL := ""
			if isGenericArchiveFile(f.Filename) {
				filesURL = "/packages/generic/" + repo + "/-/files/" + url.PathEscape(v.Version) + "?file=" + url.QueryEscape(f.Filename)
				if v.Version == idx.Latest && latestFiles == "" {
					latestFiles = filesURL
				}
			}
			rows = append(rows, versionRow{
				Version:     v.Version,
				Filename:    f.Filename,
				Badges:      badges,
				Meta:        meta,
				Size:        formatBytes(f.Size),
				DownloadURL: fmt.Sprintf("%s/pkg/generic/%s/%s/%s", baseURL, pkgName, url.PathEscape(v.Version), url.PathEscape(f.Filename)),
				FilesURL:    filesURL,
				OCIURL:      "/" + repo + ":" + packages.EncodeTag(v.Version),
			})
		}
	}
	if sampleFile == "" {
		sampleFile = "artifact.tar.gz"
	}
	latestVer := idx.Latest
	if latestVer == "" {
		latestVer = "v1.0.0"
	}

	var readmeHTML template.HTML
	var hasMermaid bool
	if strings.TrimSpace(latestNotes) != "" {
		if res, err := renderMarkdown([]byte(latestNotes), "", "", ""); err == nil {
			readmeHTML = res.HTML
			hasMermaid = res.HasMermaid
		}
	}

	detail := packageDetailData{
		Ecosystem:     "generic",
		EcoLabel:      "Generic",
		Repo:          repo,
		DisplayName:   pkgName,
		LatestVersion: idx.Latest,
		Description:   idx.Description,
		ReadmeHTML:    readmeHTML,
		FilesURL:      latestFiles,
		Snippets: []snippet{
			{
				Label: "Download latest asset",
				Code:  fmt.Sprintf("curl -fSLO %s/pkg/generic/%s/latest/%s\ncurl -fsSL %s/pkg/generic/%s/latest/SHA256SUMS", baseURL, pkgName, sampleFile, baseURL, pkgName),
			},
			{
				Label: "Upload release asset",
				Code:  fmt.Sprintf("curl -T ./%s %s/pkg/generic/%s/%s/%s", sampleFile, baseURL, pkgName, latestVer, sampleFile),
			},
		},
		Versions: rows,
	}
	if hasMermaid {
		detail.basePageData.HasMermaid = true
	}

	// Link to companion Cairn Git repository if one exists for this package name.
	if cleanGit, gitRepo, err := gitpkg.RepoForGit(pkgName); err == nil {
		if _, err := h.scopedReg.ResolveTag(ctx, gitRepo, "_refs"); err == nil {
			detail.GitURL = "/git/" + cleanGit
		}
	}
	return detail, nil
}

func (h *handler) loadGitDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	store := gitpkg.NewStore(h.scopedReg)
	st, _, err := store.LoadState(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	if st == nil {
		return packageDetailData{}, oci.ErrNameUnknown
	}
	displayName := st.Name
	if displayName == "" {
		if n, ok := gitpkg.RepoFromOCI(repo); ok {
			displayName = n
		} else {
			displayName = repo
		}
	}

	objStore := store.OpenObjectStore(ctx, repo, st.Packs)
	defer objStore.Close()

	rows := make([]versionRow, 0, len(st.Refs))
	for _, refName := range gitpkg.SortedRefNames(st.Refs) {
		oidHex := st.Refs[refName]
		shortOID := oidHex
		if len(shortOID) > 10 {
			shortOID = shortOID[:10]
		}
		var badges []string
		label := refName
		switch {
		case strings.HasPrefix(refName, "refs/heads/"):
			label = strings.TrimPrefix(refName, "refs/heads/")
			badges = append(badges, "branch")
			if refName == st.Head {
				badges = append(badges, "HEAD")
			}
		case strings.HasPrefix(refName, "refs/tags/"):
			label = strings.TrimPrefix(refName, "refs/tags/")
			badges = append(badges, "tag")
		}
		meta := ""
		if c, err := object.GetCommit(objStore, plumbing.NewHash(oidHex)); err == nil {
			subject, _, _ := strings.Cut(strings.TrimSpace(c.Message), "\n")
			if len(subject) > 72 {
				subject = subject[:72] + "…"
			}
			meta = fmt.Sprintf("%s · %s · %s", subject, c.Author.Name, c.Author.When.UTC().Format("2006-01-02"))
		} else if tag, err := object.GetTag(objStore, plumbing.NewHash(oidHex)); err == nil {
			subject, _, _ := strings.Cut(strings.TrimSpace(tag.Message), "\n")
			if len(subject) > 72 {
				subject = subject[:72] + "…"
			}
			meta = fmt.Sprintf("annotated tag · %s", subject)
		}
		rows = append(rows, versionRow{
			Version:  label,
			Filename: shortOID,
			Badges:   badges,
			Meta:     meta,
			OCIURL:   "/" + repo + ":_refs",
		})
	}

	latest := ""
	if headOID := st.Refs[st.Head]; len(headOID) >= 7 {
		latest = strings.TrimPrefix(st.Head, "refs/heads/") + "@" + headOID[:7]
	}

	cloneURL := fmt.Sprintf("%s/git/%s.git", baseURL, displayName)
	return packageDetailData{
		Ecosystem:     "git",
		EcoLabel:      "Git",
		Repo:          repo,
		DisplayName:   displayName,
		LatestVersion: latest,
		Description:   fmt.Sprintf("%d refs · %d OCI packfile(s)", len(st.Refs), len(st.Packs)),
		Snippets: []snippet{
			{Label: "Clone repository", Code: fmt.Sprintf("git clone %s", cloneURL)},
			{Label: "Push existing repo", Code: fmt.Sprintf("git remote add origin %s && git push -u origin %s", cloneURL, strings.TrimPrefix(st.Head, "refs/heads/"))},
		},
		Versions: rows,
	}, nil
}

func (h *handler) loadAPTDetail(ctx context.Context, repo, baseURL string) (packageDetailData, error) {
	raw, err := h.readIndexConfig(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}
	var idx apt.PackageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return packageDetailData{}, err
	}
	pkgName := idx.Name
	if pkgName == "" {
		if p, ok := apt.PackageFromRepo(repo); ok {
			pkgName = p
		} else {
			pkgName = repo
		}
	}

	prefix := pkgName[:1]
	if strings.HasPrefix(pkgName, "lib") && len(pkgName) >= 4 {
		prefix = pkgName[:4]
	}

	distSample := "bookworm"
	compSample := "main"
	rows := make([]versionRow, 0, len(idx.Binaries)+len(idx.Sources))
	for i := len(idx.Binaries) - 1; i >= 0; i-- {
		b := idx.Binaries[i]
		distSample, compSample = b.Dist, b.Component
		meta := b.Section
		if len(b.SHA256) >= 12 {
			if meta != "" {
				meta += " · "
			}
			meta += "sha256:" + b.SHA256[:12]
		}
		rows = append(rows, versionRow{
			Version:     b.Version,
			Filename:    b.Filename,
			Badges:      []string{b.Dist + "/" + b.Component, b.Architecture},
			Meta:        meta,
			Size:        formatBytes(b.Size),
			DownloadURL: fmt.Sprintf("%s/pkg/apt/pool/%s/%s/%s/%s", baseURL, url.PathEscape(b.Component), url.PathEscape(prefix), url.PathEscape(pkgName), url.PathEscape(b.Filename)),
			OCIURL:      "/" + repo + ":" + apt.EncodeAPTTag(b.Version+"-"+b.Architecture),
		})
	}
	for i := len(idx.Sources) - 1; i >= 0; i-- {
		s := idx.Sources[i]
		distSample, compSample = s.Dist, s.Component
		var totalSize int64
		for _, f := range s.Files {
			totalSize += f.Size
		}
		rows = append(rows, versionRow{
			Version:     s.Version,
			Filename:    s.DSCFile,
			Badges:      []string{s.Dist + "/" + s.Component, "source"},
			Meta:        fmt.Sprintf("%d source file(s)", len(s.Files)),
			Size:        formatBytes(totalSize),
			DownloadURL: fmt.Sprintf("%s/pkg/apt/pool/%s/%s/%s/%s", baseURL, url.PathEscape(s.Component), url.PathEscape(prefix), url.PathEscape(pkgName), url.PathEscape(s.DSCFile)),
			OCIURL:      "/" + repo + ":" + apt.EncodeAPTTag(s.Version+"-source"),
		})
	}

	snippets := []snippet{
		{
			Label: "Configure APT source",
			Code: fmt.Sprintf(
				"curl -fsSL %s/pkg/apt/key.gpg -o /etc/apt/keyrings/cairn.asc\ncat <<EOF > /etc/apt/sources.list.d/cairn.sources\nTypes: deb deb-src\nURIs: %s/pkg/apt\nSuites: %s\nComponents: %s\nSigned-By: /etc/apt/keyrings/cairn.asc\nEOF",
				baseURL, baseURL, distSample, compSample,
			),
		},
		{
			Label: "Install package",
			Code:  fmt.Sprintf("apt-get update && apt-get install %s", pkgName),
		},
	}
	if len(idx.Sources) > 0 {
		snippets = append(snippets, snippet{
			Label: "Fetch source package",
			Code:  fmt.Sprintf("apt-get source %s", pkgName),
		})
	}

	return packageDetailData{
		Ecosystem:     "apt",
		EcoLabel:      "APT",
		Repo:          repo,
		DisplayName:   pkgName,
		LatestVersion: idx.Latest,
		Description:   idx.Description,
		Snippets:      snippets,
		Versions:      rows,
	}, nil
}

func formatBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
	}
}
