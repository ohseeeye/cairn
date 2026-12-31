package ui

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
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

type ociChildManifestRow struct {
	Platform    string
	Digest      string
	ShortDigest string
	MediaType   string
	Size        string
	URL         string
	Extra       string
}

type ociLayerRow struct {
	Index      int
	Digest     string
	Short      string
	MediaType  string
	Title      string
	Size       string
	CanBrowse  bool
	BrowseURL  string
	BlobURL    string
	IsArtifact bool
}

type ociAnnotationRow struct {
	Key   string
	Value string
}

type ociReferrerRow struct {
	Digest       string
	ShortDigest  string
	ArtifactType string
	MediaType    string
	Size         string
	URL          string
}

type ociImageConfigSummary struct {
	OS           string
	Architecture string
	Created      string
	Entrypoint   string
	Cmd          string
	WorkDir      string
	User         string
	EnvCount     int
	Ports        []string
}

type ociManifestPageData struct {
	basePageData
	Repo          string
	Ref           string
	Tag           string
	Digest        string
	ShortDigest   string
	MediaType     string
	ArtifactType  string
	Ecosystem     string
	EcoLabel      string
	ForgeURL      string
	TagsURL       string
	TotalSize     string
	IsIndex       bool
	PullSnippet   string
	Manifests     []ociChildManifestRow
	Layers        []ociLayerRow
	Annotations   []ociAnnotationRow
	Referrers     []ociReferrerRow
	ImageConfig   *ociImageConfigSummary
	ConfigDigest  string
	ConfigSize    string
	ConfigBlobURL string
	ConfigJSON    template.HTML
	RawManifest   template.HTML
	RawManifestTx string
	CanPush       bool
	CanDelete     bool
	FlashMsg      string
	FlashErr      string
}

type ociLayerPageData struct {
	basePageData
	Repo         string
	Digest       string
	ShortDigest  string
	TagsURL      string
	BlobURL      string
	CurrentPath  string
	Breadcrumbs  []gitBreadcrumb
	ParentURL    string
	Entries      []gitTreeEntry
	EntryCount   int
	Truncated    bool
	ViewingFile  bool
	ViewFilename string
	RawURL       string
	ToggleURL    string
	IsMarkdown   bool
	RenderAsMD   bool
	MarkdownHTML template.HTML
	IsImage      bool
	IsBinary     bool
	IsTooLarge   bool
	SizeLabel    string
	LineCount    int
	LangName     string
	CodeHTML     template.HTML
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
			isCached, upstream, isPublic, _ := h.extractLabelMeta(summary.Name)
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
				IsMirrored:   h.isMirrored(summary.Name),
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
			isCached, upstream, isPublic, _ := h.extractLabelMeta(repoName)
			allRows = append(allRows, ociRepoListRow{
				Repo:        repoName,
				DisplayName: displayName,
				Ecosystem:   ecoKey,
				EcoLabel:    ecoLabel,
				TagsURL:     "/_oci/" + repoName + "/tags/list",
				ForgeURL:    forgeURL,
				IsCached:    isCached,
				IsMirrored:  h.isMirrored(repoName),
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
		page          = 1
		totalPages    = 1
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

	isCached, upstream, isPublic, userLabels := h.extractLabelMeta(repo)
	isMirrored := h.isMirrored(repo)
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

func (h *handler) handleOCIManifest(w http.ResponseWriter, r *http.Request, p auth.Principal, repo, tag string, dig oci.Digest) {
	ctx := r.Context()
	var (
		mr  oci.BlobReader
		err error
	)
	if tag != "" {
		mr, err = h.scopedReg.GetTag(ctx, repo, tag)
	} else {
		mr, err = h.scopedReg.GetManifest(ctx, repo, dig)
	}
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, oci.ErrDenied) {
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		http.Error(w, "failed to load manifest", http.StatusInternalServerError)
		return
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		http.Error(w, "failed to read manifest", http.StatusInternalServerError)
		return
	}

	var m oci.IndexOrManifest
	_ = json.Unmarshal(raw, &m)

	var prettyManifest bytes.Buffer
	if json.Indent(&prettyManifest, raw, "", "  ") != nil {
		prettyManifest.Write(raw)
	}
	manifestHTML, _, _ := highlightFile("manifest.json", prettyManifest.Bytes())

	ecoKey, ecoLabel, displayName := classifyRepository(repo, []string{m.ArtifactType}, m.Annotations, true)
	forgeURL := ""
	if ecoKey == "git" {
		forgeURL = "/git/" + displayName
	} else if ecoKey != "oci" && !isInternalAPTDistRepo(repo, []string{m.ArtifactType}) {
		forgeURL = "/packages/" + ecoKey + "/" + repo
	}

	refLabel := tag
	if refLabel == "" {
		refLabel = shortDigest(desc.Digest)
	}
	pullSnippet := ""
	if ecoKey == "oci" {
		host := registryHostFromBase(packages.ExternalBaseURL(r, h.opts.ExternalURL))
		if tag != "" {
			pullSnippet = fmt.Sprintf("docker pull %s/%s:%s", host, repo, tag)
		} else {
			pullSnippet = fmt.Sprintf("docker pull %s/%s@%s", host, repo, desc.Digest)
		}
	}

	var totalSize int64
	var childRows []ociChildManifestRow
	for _, child := range m.Manifests {
		totalSize += child.Size
		plat := "—"
		if child.Platform != nil && child.Platform.OS != "" {
			plat = child.Platform.OS + "/" + child.Platform.Architecture
			if child.Platform.Variant != "" {
				plat += "/" + child.Platform.Variant
			}
		}
		extra := ""
		if child.Annotations["vnd.docker.reference.type"] != "" {
			extra = child.Annotations["vnd.docker.reference.type"]
		}
		childRows = append(childRows, ociChildManifestRow{
			Platform:    plat,
			Digest:      string(child.Digest),
			ShortDigest: shortDigest(child.Digest),
			MediaType:   shortMediaType(child.MediaType),
			Size:        formatBytes(child.Size),
			URL:         "/_oci/" + repo + "@" + string(child.Digest),
			Extra:       extra,
		})
	}

	var layerRows []ociLayerRow
	for i, l := range m.Layers {
		totalSize += l.Size
		title := l.Annotations["org.opencontainers.image.title"]
		canBrowse := isBrowsableTarLayer(l.MediaType, title)
		layerRows = append(layerRows, ociLayerRow{
			Index:     i + 1,
			Digest:    string(l.Digest),
			Short:     shortDigest(l.Digest),
			MediaType: l.MediaType,
			Title:     title,
			Size:      formatBytes(l.Size),
			CanBrowse: canBrowse,
			BrowseURL: "/_oci/" + repo + "/-/layer/" + string(l.Digest),
			BlobURL:   "/_oci/" + repo + "/-/blob/" + string(l.Digest),
		})
	}

	var (
		imgCfg        *ociImageConfigSummary
		cfgDigest     string
		cfgSize       string
		cfgBlobURL    string
		cfgHTML       template.HTML
		hasConfigJSON bool
	)
	if m.Config != nil && m.Config.Digest != "" {
		totalSize += m.Config.Size
		cfgDigest = string(m.Config.Digest)
		cfgSize = formatBytes(m.Config.Size)
		cfgBlobURL = "/_oci/" + repo + "/-/blob/" + cfgDigest
		if m.Config.Size > 0 && m.Config.Size <= maxOCIConfigViewBytes {
			if br, err := h.scopedReg.GetBlob(ctx, repo, m.Config.Digest); err == nil {
				cfgBytes, err := io.ReadAll(io.LimitReader(br, maxOCIConfigViewBytes+1))
				_ = br.Close()
				if err == nil && len(cfgBytes) > 0 && len(cfgBytes) <= maxOCIConfigViewBytes && json.Valid(cfgBytes) {
					hasConfigJSON = true
					imgCfg = parseImageConfigSummary(m.Config.MediaType, cfgBytes)
					var prettyCfg bytes.Buffer
					if json.Indent(&prettyCfg, cfgBytes, "", "  ") != nil {
						prettyCfg.Write(cfgBytes)
					}
					cfgHTML, _, _ = highlightFile("config.json", prettyCfg.Bytes())
				}
			}
		}
	}
	if totalSize == 0 {
		totalSize = int64(len(raw))
	}

	var annRows []ociAnnotationRow
	for k, v := range m.Annotations {
		annRows = append(annRows, ociAnnotationRow{Key: k, Value: v})
	}
	slices.SortFunc(annRows, func(a, b ociAnnotationRow) int {
		return strings.Compare(a.Key, b.Key)
	})

	var refRows []ociReferrerRow
	if desc.Digest != "" {
		for refDesc, err := range h.scopedReg.Referrers(ctx, repo, desc.Digest, nil) {
			if err != nil {
				break
			}
			refRows = append(refRows, ociReferrerRow{
				Digest:       string(refDesc.Digest),
				ShortDigest:  shortDigest(refDesc.Digest),
				ArtifactType: refDesc.ArtifactType,
				MediaType:    shortMediaType(refDesc.MediaType),
				Size:         formatBytes(refDesc.Size),
				URL:          "/_oci/" + repo + "@" + string(refDesc.Digest),
			})
		}
	}

	mediaType := m.MediaType
	if mediaType == "" {
		mediaType = desc.MediaType
	}

	isCached := h.opts.Labels != nil && h.opts.Labels.IsCached(repo)
	isMirrored := h.isMirrored(repo)
	isInternalTag := tag == "_index" || tag == "_refs"
	data := ociManifestPageData{
		basePageData:  h.baseData(r, p, repo+":"+refLabel+" · OCI", "oci"),
		Repo:          repo,
		Ref:           refLabel,
		Tag:           tag,
		Digest:        string(desc.Digest),
		ShortDigest:   shortDigest(desc.Digest),
		MediaType:     mediaType,
		ArtifactType:  m.ArtifactType,
		Ecosystem:     ecoKey,
		EcoLabel:      ecoLabel,
		ForgeURL:      forgeURL,
		TagsURL:       "/_oci/" + repo + "/tags/list",
		TotalSize:     formatBytes(totalSize),
		IsIndex:       len(m.Manifests) > 0,
		PullSnippet:   pullSnippet,
		Manifests:     childRows,
		Layers:        layerRows,
		Annotations:   annRows,
		Referrers:     refRows,
		ImageConfig:   imgCfg,
		ConfigDigest:  cfgDigest,
		ConfigSize:    cfgSize,
		ConfigBlobURL: cfgBlobURL,
		ConfigJSON:    cfgHTML,
		RawManifest:   manifestHTML,
		RawManifestTx: prettyManifest.String(),
		CanPush:       h.opts.AllowManage && !isCached && !isMirrored && p.Can(repo, auth.ActionPush),
		CanDelete:     h.opts.AllowManage && !isCached && !isMirrored && !isInternalTag && p.Can(repo, auth.ActionDelete),
		FlashMsg:      r.URL.Query().Get("msg"),
		FlashErr:      r.URL.Query().Get("err"),
	}
	if hasConfigJSON || len(raw) > 0 {
		data.basePageData.ChromaCSS = chromaThemeCSS()
	}
	renderTemplate(w, r, ociManifestTmpl, data)
}

func (h *handler) handleOCISubroute(w http.ResponseWriter, r *http.Request, p auth.Principal, repo, sub string) {
	if sub == "settings" {
		h.handleOCISettings(w, r, p, repo)
		return
	}
	kind, tail, ok := strings.Cut(sub, "/")
	if !ok || tail == "" {
		http.NotFound(w, r)
		return
	}
	switch kind {
	case "blob":
		dig := oci.Digest(tail)
		br, err := h.scopedReg.GetBlob(r.Context(), repo, dig)
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrBlobUnknown) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "failed to load blob", http.StatusInternalServerError)
			return
		}
		defer br.Close()
		desc := br.Descriptor()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", shortDigest(dig)+".bin"))
		if desc.Size > 0 {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", desc.Size))
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.Copy(w, br)

	case "layer", "layer-raw":
		digStr, subPath, _ := strings.Cut(tail, "/")
		dig := oci.Digest(digStr)
		if subPath != "" {
			subPath = strings.Trim(path.Clean("/"+subPath), "/")
		}
		h.handleOCILayer(w, r, p, repo, dig, subPath, kind == "layer-raw")

	default:
		http.NotFound(w, r)
	}
}

func (h *handler) handleOCILayer(w http.ResponseWriter, r *http.Request, p auth.Principal, repo string, dig oci.Digest, subPath string, rawOnly bool) {
	br, err := h.scopedReg.GetBlob(r.Context(), repo, dig)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrBlobUnknown) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to open layer", http.StatusInternalServerError)
		return
	}
	desc := br.Descriptor()
	if desc.Size > maxOCILayerInspectBytes {
		_ = br.Close()
		http.Error(w, fmt.Sprintf("layer exceeds %s inline inspection limit (download raw blob instead)", formatBytes(maxOCILayerInspectBytes)), http.StatusRequestEntityTooLarge)
		return
	}
	compLR := &io.LimitedReader{R: br, N: maxOCILayerInspectBytes + 1}
	arch, truncated, err := parseTarLayer(compLR, subPath)
	_ = br.Close()
	if err != nil {
		if compLR.N <= 0 {
			http.Error(w, fmt.Sprintf("layer exceeds %s inline inspection limit", formatBytes(maxOCILayerInspectBytes)), http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, errDecompressedLimitExceeded) {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "layer is not a readable tar archive: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if compLR.N <= 0 {
		http.Error(w, fmt.Sprintf("layer exceeds %s inline inspection limit", formatBytes(maxOCILayerInspectBytes)), http.StatusRequestEntityTooLarge)
		return
	}

	if rawOnly {
		if subPath == "" {
			http.NotFound(w, r)
			return
		}
		node, ok := arch.Files[subPath]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if node.Size > maxBlobViewBytes {
			http.Error(w, "file too large to preview", http.StatusRequestEntityTooLarge)
			return
		}
		w.Header().Set("Content-Type", safeRawContentType(subPath))
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(node.data)
		return
	}

	layerBase := "/_oci/" + repo + "/-/layer/" + string(dig)
	rawBase := "/_oci/" + repo + "/-/layer-raw/" + string(dig)
	tagsURL := "/_oci/" + repo + "/tags/list"
	blobURL := "/_oci/" + repo + "/-/blob/" + string(dig)

	if subPath != "" {
		if node, isFile := arch.Files[subPath]; isFile {
			filename := path.Base(subPath)
			data := ociLayerPageData{
				basePageData: h.baseData(r, p, filename+" · Layer "+shortDigest(dig), "oci"),
				Repo:         repo,
				Digest:       string(dig),
				ShortDigest:  shortDigest(dig),
				TagsURL:      tagsURL,
				BlobURL:      blobURL,
				CurrentPath:  subPath,
				Breadcrumbs:  buildArchiveBreadcrumbs("/", layerBase, subPath),
				ViewingFile:  true,
				ViewFilename: filename,
				RawURL:       rawBase + "/" + escapePathSegments(subPath),
				SizeLabel:    formatBytes(node.Size),
			}
			if node.Size > maxBlobViewBytes {
				data.IsTooLarge = true
			} else {
				content := node.data
				switch {
				case isImageFilename(filename):
					data.IsImage = true
				case isBinaryContent(content):
					data.IsBinary = true
				default:
					data.IsMarkdown = isMarkdownFilename(filename)
					wantRaw := r.URL.Query().Get("view") == "source"
					if data.IsMarkdown && !wantRaw {
						data.RenderAsMD = true
						data.ToggleURL = layerBase + "/" + escapePathSegments(subPath) + "?view=source"
						if res, err := renderMarkdown(content, "", "", ""); err == nil {
							data.MarkdownHTML = res.HTML
							data.basePageData.HasMermaid = res.HasMermaid
							data.basePageData.ChromaCSS = chromaThemeCSS()
						}
					} else {
						if data.IsMarkdown {
							data.ToggleURL = layerBase + "/" + escapePathSegments(subPath)
						}
						codeHTML, lineCount, lang := highlightFile(filename, content)
						data.CodeHTML = codeHTML
						data.LineCount = lineCount
						data.LangName = lang
						data.basePageData.ChromaCSS = chromaThemeCSS()
					}
				}
			}
			renderTemplate(w, r, ociLayerTmpl, data)
			return
		}
	}

	entries, ok := arch.listDir(subPath, layerBase)
	if !ok {
		http.NotFound(w, r)
		return
	}
	parentURL := ""
	if subPath != "" {
		parent := path.Dir(subPath)
		if parent == "." || parent == "/" {
			parentURL = layerBase
		} else {
			parentURL = layerBase + "/" + escapePathSegments(parent)
		}
	}

	data := ociLayerPageData{
		basePageData: h.baseData(r, p, "Layer "+shortDigest(dig)+" · "+repo, "oci"),
		Repo:         repo,
		Digest:       string(dig),
		ShortDigest:  shortDigest(dig),
		TagsURL:      tagsURL,
		BlobURL:      blobURL,
		CurrentPath:  subPath,
		Breadcrumbs:  buildArchiveBreadcrumbs("/", layerBase, subPath),
		ParentURL:    parentURL,
		Entries:      entries,
		EntryCount:   len(arch.Files),
		Truncated:    truncated,
	}
	renderTemplate(w, r, ociLayerTmpl, data)
}

func parseTarLayer(src io.Reader, targetFile string) (*packageArchive, bool, error) {
	br := bufio.NewReaderSize(src, 32<<10)
	magic, _ := br.Peek(4)

	var decomp io.Reader = br
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, false, err
		}
		defer gr.Close()
		decomp = gr
	case len(magic) >= 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd:
		zr, err := zstd.NewReader(br,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(64<<20),
		)
		if err != nil {
			return nil, false, err
		}
		defer zr.Close()
		decomp = zr
	}

	lr := &io.LimitedReader{R: decomp, N: maxDecompressedScanBytes + 1}
	tr := tar.NewReader(lr)
	arch := &packageArchive{
		Files: make(map[string]*packageFileNode),
		Dirs:  map[string]bool{"": true},
	}
	count := 0
	truncated := false
	for {
		if count >= maxOCILayerEntries {
			truncated = true
			break
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, false, errDecompressedLimitExceeded
			}
			return nil, false, err
		}
		if lr.N <= 0 {
			return nil, false, errDecompressedLimitExceeded
		}
		count++
		clean := cleanArchivePath(hdr.Name)
		if clean == "" {
			if hdr.Size > lr.N {
				return nil, false, errDecompressedLimitExceeded
			}
			continue
		}
		isDir := hdr.Typeflag == tar.TypeDir
		if !isDir && hdr.Size > lr.N {
			return nil, false, errDecompressedLimitExceeded
		}
		var data []byte
		if !isDir && targetFile != "" && clean == targetFile && hdr.Size <= maxBlobViewBytes {
			b, err := io.ReadAll(io.LimitReader(tr, maxBlobViewBytes+1))
			if err == nil && len(b) <= maxBlobViewBytes {
				data = b
			}
		}
		arch.addEntry(clean, hdr.Size, isDir, data)
	}
	return arch, truncated, nil
}

func (h *handler) handleOCIManage(w http.ResponseWriter, r *http.Request, p auth.Principal, rest string) {
	if !h.opts.AllowManage {
		http.Error(w, "management actions are disabled", http.StatusForbidden)
		return
	}
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 || idx >= len(rest)-1 {
		http.NotFound(w, r)
		return
	}
	repo := rest[:idx]
	action := rest[idx+1:]
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	isCached := h.opts.Labels != nil && h.opts.Labels.IsCached(repo)
	isMirrored := h.isMirrored(repo)
	if (isCached || isMirrored) && (action == "retag" || action == "delete-tag" || action == "delete-manifest") {
		http.Error(w, "cannot mutate cached or mirrored repository", http.StatusForbidden)
		return
	}

	tagsURL := "/_oci/" + repo + "/tags/list"
	redirectWith := func(target, key, val string) {
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		http.Redirect(w, r, target+sep+key+"="+url.QueryEscape(val), http.StatusSeeOther)
	}

	switch action {
	case "retag":
		if !p.Can(repo, auth.ActionPush) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		source := strings.TrimSpace(r.FormValue("source"))
		target := strings.TrimSpace(r.FormValue("target"))
		if target == "_index" || target == "_refs" {
			http.Error(w, "cannot modify reserved internal tag", http.StatusBadRequest)
			return
		}
		if !isValidOCITagName(target) {
			redirectWith(tagsURL, "err", fmt.Sprintf("invalid tag name %q", target))
			return
		}
		var (
			mr  oci.BlobReader
			err error
		)
		if strings.Contains(source, ":") {
			mr, err = h.scopedReg.GetManifest(r.Context(), repo, oci.Digest(source))
		} else {
			mr, err = h.scopedReg.GetTag(r.Context(), repo, source)
		}
		if err != nil {
			redirectWith(tagsURL, "err", "source manifest not found")
			return
		}
		desc := mr.Descriptor()
		raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
		_ = mr.Close()
		if readErr != nil {
			redirectWith(tagsURL, "err", "failed to read source manifest")
			return
		}
		if _, err := h.scopedReg.PushManifest(r.Context(), repo, raw, desc.MediaType, &oci.PushManifestParameters{
			Digest: desc.Digest,
			Tags:   []string{target},
		}); err != nil {
			redirectWith(tagsURL, "err", "failed to create tag: "+err.Error())
			return
		}
		redirectWith("/_oci/"+repo+":"+url.PathEscape(target), "msg", fmt.Sprintf("Tagged %s", target))

	case "delete-tag":
		if !p.Can(repo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		tag := strings.TrimSpace(r.FormValue("tag"))
		if tag == "_index" || tag == "_refs" {
			http.Error(w, "cannot delete reserved internal tag", http.StatusBadRequest)
			return
		}
		if tag == "" {
			redirectWith(tagsURL, "err", "tag name is required")
			return
		}
		if err := h.scopedReg.DeleteTag(r.Context(), repo, tag); err != nil {
			redirectWith(tagsURL, "err", "failed to delete tag: "+err.Error())
			return
		}
		redirectWith(tagsURL, "msg", fmt.Sprintf("Deleted tag %s", tag))

	case "delete-manifest":
		if !p.Can(repo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		dig := oci.Digest(strings.TrimSpace(r.FormValue("digest")))
		if dig == "" {
			redirectWith(tagsURL, "err", "manifest digest is required")
			return
		}
		if err := h.scopedReg.DeleteManifest(r.Context(), repo, dig); err != nil {
			redirectWith(tagsURL, "err", "failed to delete manifest: "+err.Error())
			return
		}
		redirectWith(tagsURL, "msg", fmt.Sprintf("Deleted manifest %s", shortDigest(dig)))

	case "delete-repo":
		if !p.Can(repo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		settingsURL := safeNextURL(r.FormValue("settings_url"))
		if settingsURL == "/" {
			settingsURL = "/_oci/" + repo + "/-/settings"
		}
		if isMirrored {
			redirectWith(settingsURL, "err", "cannot delete a mirrored repository (remove it from mirrors.oci first)")
			return
		}
		confirm := strings.TrimSpace(r.FormValue("confirm"))
		okConfirm, canonDisplay := confirmMatchesRepo(confirm, repo)
		if !okConfirm {
			redirectWith(settingsURL, "err", fmt.Sprintf("Confirmation must match %q", canonDisplay))
			return
		}
		if err := storage.DeleteRepository(r.Context(), h.scopedReg, repo); err != nil {
			redirectWith(settingsURL, "err", "failed to delete repository: "+err.Error())
			return
		}
		cleanupCtx := context.WithoutCancel(r.Context())
		if h.opts.Labels != nil {
			_ = h.opts.Labels.DeleteRepoLabels(cleanupCtx, repo)
		}
		if h.opts.MergeRequests != nil {
			_ = h.opts.MergeRequests.DeleteRepoMergeRequests(cleanupCtx, repo)
		}
		if h.opts.CIStore != nil {
			_ = h.opts.CIStore.DeleteRepoCIRuns(cleanupCtx, repo)
		}
		next := safeNextURL(r.FormValue("next"))
		if isCached {
			redirectWith(next, "msg", fmt.Sprintf("Purged cached repository %s", canonDisplay))
			return
		}
		redirectWith(next, "msg", fmt.Sprintf("Deleted %s", canonDisplay))

	case "labels":
		if h.opts.Labels == nil || !p.FullAccess {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if storage.IsInternalRepo(repo) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next := safeNextURL(r.FormValue("next"))
		if next == "/" {
			next = tagsURL
		}
		op := strings.TrimSpace(r.FormValue("op"))
		switch op {
		case "toggle-public":
			cur := h.opts.Labels.LookupLabels(repo)
			if cur[storage.LabelVisibility] == "public" {
				if err := h.opts.Labels.DeleteLabel(r.Context(), repo, storage.LabelVisibility); err != nil {
					redirectWith(next, "err", "failed to update visibility: "+err.Error())
					return
				}
				redirectWith(next, "msg", "Repository set to private")
			} else {
				if err := h.opts.Labels.SetLabel(r.Context(), repo, storage.LabelVisibility, "public"); err != nil {
					redirectWith(next, "err", "failed to update visibility: "+err.Error())
					return
				}
				redirectWith(next, "msg", "Repository set to public (visibility=public)")
			}
		case "set":
			key := strings.ToLower(strings.TrimSpace(r.FormValue("key")))
			val := strings.TrimSpace(r.FormValue("value"))
			if storage.IsSystemLabelKey(key) {
				redirectWith(next, "err", fmt.Sprintf("label key %q is reserved", key))
				return
			}
			if err := h.opts.Labels.SetLabel(r.Context(), repo, key, val); err != nil {
				redirectWith(next, "err", err.Error())
				return
			}
			redirectWith(next, "msg", fmt.Sprintf("Set label %s=%s", key, val))
		case "delete":
			key := strings.ToLower(strings.TrimSpace(r.FormValue("key")))
			if storage.IsSystemLabelKey(key) {
				redirectWith(next, "err", fmt.Sprintf("label key %q is reserved", key))
				return
			}
			if err := h.opts.Labels.DeleteLabel(r.Context(), repo, key); err != nil {
				redirectWith(next, "err", err.Error())
				return
			}
			redirectWith(next, "msg", fmt.Sprintf("Removed label %s", key))
		default:
			redirectWith(next, "err", "unknown label action")
		}

	default:
		http.NotFound(w, r)
	}
}

func isValidOCITagName(tag string) bool {
	if len(tag) == 0 || len(tag) > 128 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		isWord := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if i == 0 {
			if !isWord {
				return false
			}
			continue
		}
		if !isWord && c != '.' && c != '-' {
			return false
		}
	}
	return true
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

func isBrowsableTarLayer(mediaType, title string) bool {
	mt := strings.ToLower(mediaType)
	t := strings.ToLower(title)
	if strings.Contains(mt, ".tar") || strings.Contains(mt, "+tar") || strings.HasSuffix(mt, "tar+gzip") || strings.HasSuffix(mt, "tar+zstd") {
		return true
	}
	return strings.HasSuffix(t, ".tar") || strings.HasSuffix(t, ".tar.gz") || strings.HasSuffix(t, ".tgz") || strings.HasSuffix(t, ".tar.zst")
}

func parseImageConfigSummary(mediaType string, raw []byte) *ociImageConfigSummary {
	mt := strings.ToLower(mediaType)
	if !strings.Contains(mt, "image.config") && !strings.Contains(mt, "container.image") {
		return nil
	}
	var cfg struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Created      string `json:"created"`
		Config       struct {
			Entrypoint   []string            `json:"Entrypoint"`
			Cmd          []string            `json:"Cmd"`
			WorkingDir   string              `json:"WorkingDir"`
			User         string              `json:"User"`
			Env          []string            `json:"Env"`
			ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		} `json:"config"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	if cfg.OS == "" && cfg.Architecture == "" && len(cfg.Config.Entrypoint) == 0 && len(cfg.Config.Cmd) == 0 {
		return nil
	}
	created := cfg.Created
	if t, err := time.Parse(time.RFC3339Nano, cfg.Created); err == nil {
		created = t.UTC().Format("2006-01-02 15:04 UTC")
	}
	var ports []string
	for port := range cfg.Config.ExposedPorts {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return &ociImageConfigSummary{
		OS:           cfg.OS,
		Architecture: cfg.Architecture,
		Created:      created,
		Entrypoint:   strings.Join(cfg.Config.Entrypoint, " "),
		Cmd:          strings.Join(cfg.Config.Cmd, " "),
		WorkDir:      cfg.Config.WorkingDir,
		User:         cfg.Config.User,
		EnvCount:     len(cfg.Config.Env),
		Ports:        ports,
	}
}

func registryHostFromBase(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err == nil && u.Host != "" {
		return u.Host
	}
	return strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://")
}
