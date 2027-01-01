package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/maven"
	"github.com/ohseeeye/cairn/internal/packages/rubygems"
	"github.com/ohseeeye/oci"
)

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
			h.opts.Labels != nil && h.opts.Labels.IsCachedContext(ctx, repo) {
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
				OCIURL:      "/_oci/" + repo + ":" + packages.EncodeCacheTag("v", v.Version),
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
	tags, err := h.listCachedVersionTags(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}

	latest := packages.DecodeTag(tags[0])
	var (
		rows       []versionRow
		desc       string
		pomLicense string
		pomDeps    []maven.POMDependency
	)
	for ti, tag := range tags {
		ver := packages.DecodeTag(tag)
		m, _, err := packages.ReadManifest(ctx, h.scopedReg, repo, tag)
		if err != nil {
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
				OCIURL:      "/_oci/" + repo + ":" + url.PathEscape(tag),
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
			h.opts.Labels != nil && h.opts.Labels.IsCachedContext(ctx, repo) {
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
			OCIURL:      "/_oci/" + repo + ":" + packages.EncodeCacheTag("v", v.FullVersion),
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
	tags, err := h.listCachedVersionTags(ctx, repo)
	if err != nil {
		return packageDetailData{}, err
	}

	latest := packages.DecodeTag(tags[0])
	var (
		rows       []versionRow
		desc       string
		gemLicense string
		gemDeps    []rubygems.GemDependency
	)
	for ti, tag := range tags {
		ver := packages.DecodeTag(tag)
		m, _, err := packages.ReadManifest(ctx, h.scopedReg, repo, tag)
		if err != nil {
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
			OCIURL:      "/_oci/" + repo + ":" + url.PathEscape(tag),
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
