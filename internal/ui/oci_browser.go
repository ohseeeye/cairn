package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

const (
	maxOCILayerInspectBytes = 64 << 20 // 64 MiB compressed layer cap for inline browsing
	maxOCILayerEntries      = 10000
	maxOCIConfigViewBytes   = 256 << 10
)

type ociRepoListRow struct {
	Repo         string
	DisplayName  string
	Ecosystem    string
	EcoLabel     string
	TagCount     int
	UpdatedLabel string
	TagsURL      string
	ForgeURL     string
	IsCached     bool
	IsMirrored   bool
	Upstream     string
	IsPublic     bool
}

type ociReposPageData struct {
	basePageData
	Query         string
	Scope         string // "all", "oci", "backing", "cached"
	Rows          []ociRepoListRow
	TotalCount    int
	FilteredCount int
	Page          int
	TotalPages    int
	ShowingStart  int
	ShowingEnd    int
	PrevPageURL   string
	NextPageURL   string
}

type ociTagRow struct {
	Tag          string
	Digest       string
	ShortDigest  string
	TypeLabel    string
	Size         string
	Platforms    string
	DetailURL    string
	IsInternal   bool
	ArtifactType string
}

type ociTagsPageData struct {
	basePageData
	Repo          string
	Ecosystem     string
	EcoLabel      string
	ForgeURL      string
	PullSnippet   string
	PushSnippet   string
	Tags          []ociTagRow
	InternalTags  []ociTagRow
	TotalTags     int
	Page          int
	TotalPages    int
	ShowingStart  int
	ShowingEnd    int
	PrevPageURL   string
	NextPageURL   string
	CanPush       bool
	CanDelete     bool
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

func (h *handler) handleOCIRepos(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))
	if scope != "oci" && scope != "backing" && scope != "cached" {
		scope = "all"
	}

	var allRows []ociRepoListRow
	if h.opts.Catalog != nil {
		for summary, err := range h.opts.Catalog.Catalog(r.Context(), &storage.CatalogParameters{Query: q}) {
			if err != nil {
				http.Error(w, "failed to load repositories", http.StatusInternalServerError)
				return
			}
			if storage.IsInternalRepo(summary.Name) || storage.IsStagingRepo(summary.Name) || !p.Can(summary.Name, auth.ActionPull) {
				continue
			}
			ecoKey, ecoLabel, displayName := classifyRepository(summary.Name, summary.ArtifactTypes, summary.Annotations, summary.TagCount > 0)
			forgeURL := ""
			if ecoKey == "git" {
				forgeURL = "/git/" + displayName
			} else if ecoKey != "oci" && !isInternalAPTDistRepo(summary.Name, summary.ArtifactTypes) {
				forgeURL = "/packages/" + ecoKey + "/" + summary.Name
			}
			isCached, upstream, isPublic, _ := h.extractLabelMeta(r.Context(), summary.Name)
			allRows = append(allRows, ociRepoListRow{
				Repo:         summary.Name,
				DisplayName:  displayName,
				Ecosystem:    ecoKey,
				EcoLabel:     ecoLabel,
				TagCount:     summary.TagCount,
				UpdatedLabel: formatUpdatedTime(summary.UpdatedAt),
				TagsURL:      "/_oci/" + summary.Name + "/tags/list",
				ForgeURL:     forgeURL,
				IsCached:     isCached,
				IsMirrored:   h.isMirrored(r.Context(), summary.Name),
				Upstream:     upstream,
				IsPublic:     isPublic,
			})
		}
	} else {
		qLower := strings.ToLower(q)
		for repoName, err := range h.scopedReg.Repositories(r.Context(), "") {
			if err != nil {
				http.Error(w, "failed to load repositories", http.StatusInternalServerError)
				return
			}
			if storage.IsInternalRepo(repoName) || storage.IsStagingRepo(repoName) {
				continue
			}
			if qLower != "" && !strings.Contains(strings.ToLower(repoName), qLower) {
				continue
			}
			ecoKey, ecoLabel, displayName := classifyRepository(repoName, nil, nil, false)
			forgeURL := ""
			if ecoKey == "git" {
				forgeURL = "/git/" + displayName
			} else if ecoKey != "oci" && !isInternalAPTDistRepo(repoName, nil) {
				forgeURL = "/packages/" + ecoKey + "/" + repoName
			}
			isCached, upstream, isPublic, _ := h.extractLabelMeta(r.Context(), repoName)
			allRows = append(allRows, ociRepoListRow{
				Repo:        repoName,
				DisplayName: displayName,
				Ecosystem:   ecoKey,
				EcoLabel:    ecoLabel,
				TagsURL:     "/_oci/" + repoName + "/tags/list",
				ForgeURL:    forgeURL,
				IsCached:    isCached,
				IsMirrored:  h.isMirrored(r.Context(), repoName),
				Upstream:    upstream,
				IsPublic:    isPublic,
			})
		}
	}

	slices.SortFunc(allRows, func(a, b ociRepoListRow) int {
		return strings.Compare(a.Repo, b.Repo)
	})

	filtered := allRows
	if scope != "all" {
		filtered = make([]ociRepoListRow, 0, len(allRows))
		for _, row := range allRows {
			switch scope {
			case "oci":
				if row.Ecosystem == "oci" {
					filtered = append(filtered, row)
				}
			case "backing":
				if row.Ecosystem != "oci" {
					filtered = append(filtered, row)
				}
			case "cached":
				if row.IsCached {
					filtered = append(filtered, row)
				}
			}
		}
	}

	const pageSize = 50
	totalFiltered := len(filtered)
	page, totalPages, start, end := paginateBounds(r.URL.Query().Get("page"), totalFiltered, pageSize)
	pageRows := filtered[start:end]
	prevPageURL, nextPageURL := "", ""
	if page > 1 {
		prevPageURL = ociReposPageURL(scope, q, page-1)
	}
	if page < totalPages {
		nextPageURL = ociReposPageURL(scope, q, page+1)
	}
	showingStart := 0
	if totalFiltered > 0 {
		showingStart = start + 1
	}

	data := ociReposPageData{
		basePageData:  h.baseData(r, p, "OCI Explorer", "oci"),
		Query:         q,
		Scope:         scope,
		Rows:          pageRows,
		TotalCount:    len(allRows),
		FilteredCount: totalFiltered,
		Page:          page,
		TotalPages:    totalPages,
		ShowingStart:  showingStart,
		ShowingEnd:    end,
		PrevPageURL:   prevPageURL,
		NextPageURL:   nextPageURL,
	}
	renderTemplate(w, r, ociReposTmpl, data)
}

func ociReposPageURL(scope, q string, page int) string {
	v := url.Values{}
	if scope != "" && scope != "all" {
		v.Set("scope", scope)
	}
	if q != "" {
		v.Set("q", q)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return "/_oci"
	}
	return "/_oci?" + v.Encode()
}

func (h *handler) handleOCIPath(w http.ResponseWriter, r *http.Request, p auth.Principal, rawPath string) {
	if rawPath == "" {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Subroutes using /-/ delimiter: /_oci/<repo>/-/layer/<digest>[/<path>], /_oci/<repo>/-/layer-raw/<digest>/<path>, /_oci/<repo>/-/blob/<digest>
	if repo, sub, hasSub := strings.Cut(rawPath, "/-/"); hasSub && repo != "" {
		if !h.authorizeOCIPull(w, r, p, repo) {
			return
		}
		h.handleOCISubroute(w, r, p, repo, sub)
		return
	}

	// Repository tags list: /_oci/<repo>/tags/list
	if repo, ok := strings.CutSuffix(rawPath, "/tags/list"); ok && repo != "" {
		if !h.authorizeOCIPull(w, r, p, repo) {
			return
		}
		h.handleOCITagsList(w, r, p, repo)
		return
	}

	// Digest manifest view: /_oci/<repo>@<digest>
	if repo, dig, ok := strings.Cut(rawPath, "@"); ok && repo != "" && dig != "" {
		if !h.authorizeOCIPull(w, r, p, repo) {
			return
		}
		h.handleOCIManifest(w, r, p, repo, "", oci.Digest(dig))
		return
	}

	// Tag manifest view: /_oci/<repo>:<tag>
	if idx := strings.LastIndex(rawPath, ":"); idx > 0 && idx < len(rawPath)-1 {
		repo := rawPath[:idx]
		tag := rawPath[idx+1:]
		if !strings.Contains(tag, "/") {
			if !h.authorizeOCIPull(w, r, p, repo) {
				return
			}
			h.handleOCIManifest(w, r, p, repo, tag, "")
			return
		}
	}

	http.NotFound(w, r)
}

func (h *handler) authorizeOCIPull(w http.ResponseWriter, r *http.Request, p auth.Principal, repo string) bool {
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return false
	}
	if p.Can(repo, auth.ActionPull) {
		return true
	}
	if p.Anonymous {
		http.Redirect(w, r, "/_login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return false
	}
	http.Error(w, "access denied", http.StatusForbidden)
	return false
}

func isInternalOCITag(tag string) bool {
	return tag == "_index" || tag == "_refs" || tag == "_staged" || strings.HasPrefix(tag, "_comp_")
}

func (h *handler) handleOCITagsList(w http.ResponseWriter, r *http.Request, p auth.Principal, repo string) {
	ctx := r.Context()
	const tagsPageSize = 50

	var (
		userTags      []ociTagRow
		internalTags  []ociTagRow
		artifactTypes []string
		totalUserTags int
		page          int
		totalPages    int
		showingStart  int
		showingEnd    int
	)

	if h.opts.Manifests != nil {
		// Indexed SQLite path: fetch all tagged manifests in one query instead of
		// issuing N sequential GetTag reads.
		tagged := true
		var allUserTags []ociTagRow
		atSeen := make(map[string]struct{})
		for desc, err := range h.opts.Manifests.Manifests(ctx, repo, &storage.ManifestSearchParameters{Tagged: &tagged}) {
			if err != nil {
				if errors.Is(err, oci.ErrNameUnknown) {
					http.NotFound(w, r)
					return
				}
				if errors.Is(err, oci.ErrDenied) {
					http.Error(w, "access denied", http.StatusForbidden)
					return
				}
				http.Error(w, "failed to list tags", http.StatusInternalServerError)
				return
			}
			var tags []string
			if rawTags := desc.Annotations[storage.ManifestTagsAnnotation]; rawTags != "" {
				_ = json.Unmarshal([]byte(rawTags), &tags)
			}
			if desc.ArtifactType != "" {
				if _, ok := atSeen[desc.ArtifactType]; !ok {
					atSeen[desc.ArtifactType] = struct{}{}
					artifactTypes = append(artifactTypes, desc.ArtifactType)
				}
			}
			typeLabel := shortMediaType(desc.MediaType)
			if desc.ArtifactType != "" {
				typeLabel = shortMediaType(desc.ArtifactType)
			}
			for _, tag := range tags {
				row := ociTagRow{
					Tag:          tag,
					Digest:       string(desc.Digest),
					ShortDigest:  shortDigest(desc.Digest),
					ArtifactType: desc.ArtifactType,
					TypeLabel:    typeLabel,
					Size:         formatBytes(desc.Size),
					DetailURL:    "/_oci/" + repo + ":" + url.PathEscape(tag),
					IsInternal:   isInternalOCITag(tag),
				}
				if row.IsInternal {
					internalTags = append(internalTags, row)
				} else {
					allUserTags = append(allUserTags, row)
				}
			}
		}
		if len(allUserTags) == 0 && len(internalTags) == 0 {
			exists, _ := h.repoExistsInRegistry(ctx, repo)
			if !exists && r.URL.Query().Get("msg") == "" && r.URL.Query().Get("err") == "" {
				http.NotFound(w, r)
				return
			}
		}
		slices.SortFunc(allUserTags, func(a, b ociTagRow) int { return strings.Compare(a.Tag, b.Tag) })
		slices.SortFunc(internalTags, func(a, b ociTagRow) int { return strings.Compare(a.Tag, b.Tag) })
		totalUserTags = len(allUserTags)
		var start, end int
		page, totalPages, start, end = paginateBounds(r.URL.Query().Get("page"), totalUserTags, tagsPageSize)
		userTags = allUserTags[start:end]
		if totalUserTags > 0 {
			showingStart = start + 1
			showingEnd = end
		}
	} else {
		var userTagNames, internalTagNames []string
		for tag, err := range h.scopedReg.Tags(ctx, repo, nil) {
			if err != nil {
				if errors.Is(err, oci.ErrNameUnknown) {
					http.NotFound(w, r)
					return
				}
				if errors.Is(err, oci.ErrDenied) {
					http.Error(w, "access denied", http.StatusForbidden)
					return
				}
				http.Error(w, "failed to list tags", http.StatusInternalServerError)
				return
			}
			if isInternalOCITag(tag) {
				internalTagNames = append(internalTagNames, tag)
			} else {
				userTagNames = append(userTagNames, tag)
			}
		}
		if len(userTagNames) == 0 && len(internalTagNames) == 0 {
			exists, _ := h.repoExistsInRegistry(ctx, repo)
			if !exists && r.URL.Query().Get("msg") == "" && r.URL.Query().Get("err") == "" {
				http.NotFound(w, r)
				return
			}
		}
		totalUserTags = len(userTagNames)
		var start, end int
		page, totalPages, start, end = paginateBounds(r.URL.Query().Get("page"), totalUserTags, tagsPageSize)
		pageTagNames := userTagNames[start:end]
		if totalUserTags > 0 {
			showingStart = start + 1
			showingEnd = end
		}

		// Inspect only the current page's user tags + internal tags with bounded 8-way concurrency.
		userTags = make([]ociTagRow, len(pageTagNames))
		internalTags = make([]ociTagRow, len(internalTagNames))
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for i, tag := range pageTagNames {
			wg.Add(1)
			go func(idx int, t string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				userTags[idx] = h.inspectTagRow(ctx, repo, t)
			}(i, tag)
		}
		for i, tag := range internalTagNames {
			wg.Add(1)
			go func(idx int, t string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				internalTags[idx] = h.inspectTagRow(ctx, repo, t)
			}(i, tag)
		}
		wg.Wait()

		for _, row := range userTags {
			if row.ArtifactType != "" {
				artifactTypes = append(artifactTypes, row.ArtifactType)
			}
		}
		for _, row := range internalTags {
			if row.ArtifactType != "" {
				artifactTypes = append(artifactTypes, row.ArtifactType)
			}
		}
	}

	ecoKey, ecoLabel, displayName := classifyRepository(repo, artifactTypes, nil, len(userTags)+len(internalTags) > 0)
	forgeURL := ""
	if ecoKey == "git" {
		forgeURL = "/git/" + displayName
	} else if ecoKey != "oci" && !isInternalAPTDistRepo(repo, artifactTypes) {
		forgeURL = "/packages/" + ecoKey + "/" + repo
	}

	pullSnippet := ""
	pushSnippet := ""
	if ecoKey == "oci" {
		if len(userTags) > 0 {
			host := registryHostFromBase(packages.ExternalBaseURL(r, h.opts.ExternalURL))
			pullSnippet = fmt.Sprintf("docker pull %s/%s:%s", host, repo, userTags[0].Tag)
		} else {
			pushSnippet = ociPushSnippet(r, h.opts.ExternalURL, repo)
		}
	}

	baseTagsURL := "/_oci/" + repo + "/tags/list"
	prevPageURL, nextPageURL := "", ""
	if page > 1 {
		if page == 2 {
			prevPageURL = baseTagsURL
		} else {
			prevPageURL = baseTagsURL + "?page=" + strconv.Itoa(page-1)
		}
	}
	if page < totalPages {
		nextPageURL = baseTagsURL + "?page=" + strconv.Itoa(page+1)
	}

	isCached, upstream, isPublic, userLabels := h.extractLabelMeta(r.Context(), repo)
	isMirrored := h.isMirrored(r.Context(), repo)
	data := ociTagsPageData{
		basePageData:  h.baseData(r, p, repo+" · OCI", "oci"),
		Repo:          repo,
		Ecosystem:     ecoKey,
		EcoLabel:      ecoLabel,
		ForgeURL:      forgeURL,
		PullSnippet:   pullSnippet,
		PushSnippet:   pushSnippet,
		Tags:          userTags,
		InternalTags:  internalTags,
		TotalTags:     totalUserTags,
		Page:          page,
		TotalPages:    totalPages,
		ShowingStart:  showingStart,
		ShowingEnd:    showingEnd,
		PrevPageURL:   prevPageURL,
		NextPageURL:   nextPageURL,
		CanPush:       h.opts.AllowManage && !isCached && !isMirrored && p.Can(repo, auth.ActionPush),
		CanDelete:     h.opts.AllowManage && !isCached && !isMirrored && p.Can(repo, auth.ActionDelete),
		IsCached:      isCached,
		IsMirrored:    isMirrored,
		Upstream:      upstream,
		IsPublic:      isPublic,
		UserLabels:    userLabels,
		CanEditLabels: h.opts.AllowManage && h.opts.Labels != nil && p.FullAccess,
		ShowSettings:  h.canAccessRepoSettings(p, repo) || isMirrored,
		SettingsURL:   "/_oci/" + repo + "/-/settings",
		CurrentURL:    baseTagsURL,
		FlashMsg:      r.URL.Query().Get("msg"),
		FlashErr:      r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, ociTagsTmpl, data)
}

func (h *handler) inspectTagRow(ctx context.Context, repo, tag string) ociTagRow {
	row := ociTagRow{
		Tag:        tag,
		DetailURL:  "/_oci/" + repo + ":" + url.PathEscape(tag),
		IsInternal: isInternalOCITag(tag),
	}
	mr, err := h.scopedReg.GetTag(ctx, repo, tag)
	if err != nil {
		return row
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, 2<<20))
	_ = mr.Close()
	row.Digest = string(desc.Digest)
	row.ShortDigest = shortDigest(desc.Digest)
	if readErr != nil {
		return row
	}
	var m oci.IndexOrManifest
	if json.Unmarshal(raw, &m) != nil {
		row.TypeLabel = shortMediaType(desc.MediaType)
		row.Size = formatBytes(int64(len(raw)))
		return row
	}
	row.ArtifactType = m.ArtifactType
	if m.ArtifactType != "" {
		row.TypeLabel = shortMediaType(m.ArtifactType)
	} else if m.MediaType != "" {
		row.TypeLabel = shortMediaType(m.MediaType)
	} else {
		row.TypeLabel = shortMediaType(desc.MediaType)
	}
	if len(m.Manifests) > 0 {
		var plats []string
		var total int64
		for _, child := range m.Manifests {
			total += child.Size
			if child.Platform != nil && child.Platform.OS != "" && child.Platform.OS != "unknown" {
				p := child.Platform.OS + "/" + child.Platform.Architecture
				if child.Platform.Variant != "" {
					p += "/" + child.Platform.Variant
				}
				plats = append(plats, p)
			}
		}
		row.Platforms = strings.Join(plats, ", ")
		if total > 0 {
			row.Size = formatBytes(total)
		} else {
			row.Size = formatBytes(int64(len(raw)))
		}
	} else {
		var total int64
		if m.Config != nil {
			total += m.Config.Size
		}
		for _, l := range m.Layers {
			total += l.Size
		}
		if total == 0 {
			total = int64(len(raw))
		}
		row.Size = formatBytes(total)
	}
	return row
}

func shortDigest(d oci.Digest) string {
	s := string(d)
	if algo, hexPart, ok := strings.Cut(s, ":"); ok && len(hexPart) > 12 {
		return algo + ":" + hexPart[:12]
	}
	return s
}

func shortMediaType(mt string) string {
	switch mt {
	case oci.MediaTypeImageIndex:
		return "OCI Index"
	case oci.MediaTypeDockerManifestList:
		return "Docker Manifest List"
	case oci.MediaTypeImageManifest:
		return "OCI Image"
	case oci.MediaTypeDockerManifest:
		return "Docker Image"
	}
	mt = strings.TrimPrefix(mt, "application/vnd.")
	if len(mt) > 42 {
		return mt[:39] + "…"
	}
	return mt
}

func registryHostFromBase(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err == nil && u.Host != "" {
		return u.Host
	}
	return strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://")
}
