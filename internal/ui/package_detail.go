package ui

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/maven"
	"github.com/ohseeeye/cairn/internal/packages/rubygems"
	"github.com/ohseeeye/oci"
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
	IsMirrored    bool
	Upstream      string
	IsPublic      bool
	UserLabels    []labelPill
	CanEditLabels bool
	ShowSettings  bool
	SettingsURL   string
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
		if subPart == "settings" {
			h.handlePackageSettings(w, r, p, eco, repo)
			return
		}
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
	if err != nil && (errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown)) {
		if exists, checkErr := h.repoExistsInRegistry(r.Context(), repo); checkErr == nil && exists {
			detail = h.loadEmptyPackageDetail(eco, repo, baseURL)
			err = nil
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
	isMirrored := h.isMirrored(repo)
	hasMermaid := detail.basePageData.HasMermaid
	detail.basePageData = h.baseData(r, p, detail.DisplayName+" ("+detail.EcoLabel+")", "catalog")
	detail.basePageData.HasMermaid = hasMermaid
	if detail.ReadmeHTML != "" {
		detail.basePageData.ChromaCSS = chromaThemeCSS()
	}
	detail.OCIURL = "/_oci/" + repo + "/tags/list"
	detail.IsCached = isCached
	detail.IsMirrored = isMirrored
	detail.Upstream = upstream
	detail.IsPublic = isPublic
	detail.UserLabels = userLabels
	detail.CanEditLabels = h.opts.AllowManage && h.opts.Labels != nil && p.FullAccess
	detail.ShowSettings = h.canAccessRepoSettings(p, repo) || isMirrored
	detail.SettingsURL = "/packages/" + eco + "/" + repo + "/-/settings"
	detail.CurrentURL = "/packages/" + eco + "/" + repo
	detail.FlashMsg = r.URL.Query().Get("msg")
	detail.FlashErr = r.URL.Query().Get("err")
	renderTemplate(w, r, packageDetailTmpl, detail)
}

func (h *handler) listCachedVersionTags(ctx context.Context, repo string) ([]string, error) {
	var tags []string
	for tag, err := range h.scopedReg.Tags(ctx, repo, nil) {
		if err != nil {
			return nil, err
		}
		if tag == "_index" || tag == "_refs" {
			continue
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return nil, oci.ErrNameUnknown
	}
	slices.SortFunc(tags, func(a, b string) int { return strings.Compare(b, a) })
	return tags, nil
}

func (h *handler) loadCachedPackageDetail(ctx context.Context, eco, repo, baseURL string) (packageDetailData, error) {
	_, ecoLabel, displayName := classifyRepository(repo, nil, nil, false)
	tags, err := h.listCachedVersionTags(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}

	rows := make([]versionRow, 0, len(tags))
	latest := packages.DecodeTag(tags[0])
	for _, tag := range tags {
		ver := packages.DecodeTag(tag)
		rows = append(rows, versionRow{
			Version:  ver,
			FilesURL: "/packages/" + eco + "/" + repo + "/-/files/" + url.PathEscape(ver),
			OCIURL:   "/_oci/" + repo + ":" + url.PathEscape(tag),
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
	m, _, err := packages.ReadManifest(ctx, h.scopedReg, repo, packages.DefaultIndexTag)
	if err != nil {
		return nil, err
	}
	if m.Config == nil {
		return nil, oci.ErrManifestInvalid
	}
	br, err := h.scopedReg.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, err
	}
	defer br.Close()
	return io.ReadAll(br)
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
