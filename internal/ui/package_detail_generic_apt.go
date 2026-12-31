package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/url"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/apt"
	"github.com/ohseeeye/cairn/internal/packages/generic"
	"github.com/ohseeeye/oci"
)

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
				OCIURL:      "/_oci/" + repo + ":" + packages.EncodeCacheTag("v", v.Version),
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
		detail.HasMermaid = true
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
	defer func() { _ = objStore.Close() }()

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
			OCIURL:   "/_oci/" + repo + ":_refs",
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
			OCIURL:      "/_oci/" + repo + ":" + apt.EncodeAPTTag(b.Version+"-"+b.Architecture),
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
			OCIURL:      "/_oci/" + repo + ":" + apt.EncodeAPTTag(s.Version+"-source"),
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
