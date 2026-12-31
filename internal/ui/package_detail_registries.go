package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/url"
	"slices"
	"strings"

	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/packages/composer"
	"github.com/ohseeeye/cairn/internal/packages/gomod"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/oci"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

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
	if m, _, err := packages.ReadManifest(ctx, h.scopedReg, repo, packages.EncodeTag(latest)); err == nil && m.Annotations[gomod.AnnotationModule] != "" {
		modPath = m.Annotations[gomod.AnnotationModule]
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeTag(v),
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeTag(v),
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeCacheTag("v", f.Version),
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeTag(v.Entry.Vers),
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeTag(v.LowerVersion),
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeCacheTag("v", v.Version),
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
