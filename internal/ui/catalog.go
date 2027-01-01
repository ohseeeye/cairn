package ui

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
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
)

type ecosystemMeta struct {
	Key          string // "oci", "go", "npm", "pypi", "cargo", "nuget"
	Label        string // "OCI", "Go", "npm", "PyPI", "Cargo", "NuGet"
	ArtifactType string
}

var allEcosystems = []ecosystemMeta{
	{Key: "oci", Label: "OCI"},
	{Key: "git", Label: "Git", ArtifactType: gitpkg.ArtifactType},
	{Key: "go", Label: "Go", ArtifactType: gomod.ArtifactType},
	{Key: "npm", Label: "npm", ArtifactType: npm.ArtifactType},
	{Key: "pypi", Label: "PyPI", ArtifactType: pypi.ArtifactType},
	{Key: "cargo", Label: "Cargo", ArtifactType: cargo.ArtifactType},
	{Key: "nuget", Label: "NuGet", ArtifactType: nuget.ArtifactType},
	{Key: "composer", Label: "Composer", ArtifactType: composer.ArtifactType},
	{Key: "maven", Label: "Maven", ArtifactType: maven.ArtifactType},
	{Key: "rubygems", Label: "RubyGems", ArtifactType: rubygems.ArtifactType},
	{Key: "generic", Label: "Generic", ArtifactType: generic.ArtifactType},
	{Key: "apt", Label: "APT", ArtifactType: apt.ArtifactType},
}

func classifyRepository(repo string, artifactTypes []string, annotations map[string]string, hasIndexedCatalog bool) (ecoKey, ecoLabel, displayName string) {
	for _, at := range artifactTypes {
		switch at {
		case gitpkg.ArtifactType:
			name := annotations[gitpkg.AnnotationRepo]
			if name == "" {
				if r, ok := gitpkg.RepoFromOCI(repo); ok {
					name = r
				} else {
					name = repo
				}
			}
			return "git", "Git", name
		case gomod.ArtifactType:
			name := annotations[gomod.AnnotationModule]
			if name == "" {
				name = strings.TrimSuffix(repo, "/"+gomod.ModuleName)
			}
			return "go", "Go", name
		case npm.ArtifactType:
			name := annotations[npm.AnnotationPackage]
			if name == "" {
				if p, ok := npm.PackageFromRepo(repo); ok {
					name = p
				} else {
					name = repo
				}
			}
			return "npm", "npm", name
		case pypi.ArtifactType:
			name := annotations["org.opencontainers.image.title"]
			if name == "" {
				if p, ok := pypi.ProjectFromRepo(repo); ok {
					name = p
				} else {
					name = repo
				}
			}
			return "pypi", "PyPI", name
		case cargo.ArtifactType:
			name := annotations[cargo.AnnotationCrate]
			if name == "" {
				if c, ok := cargo.CrateFromRepo(repo); ok {
					name = c
				} else {
					name = repo
				}
			}
			return "cargo", "Cargo", name
		case nuget.ArtifactType:
			name := annotations[nuget.AnnotationID]
			if name == "" {
				if p, ok := nuget.PackageFromRepo(repo); ok {
					name = p
				} else {
					name = repo
				}
			}
			return "nuget", "NuGet", name
		case composer.ArtifactType:
			name := annotations[composer.AnnotationPackage]
			if name == "" {
				if p, ok := composer.PackageFromRepo(repo); ok {
					name = p
				} else {
					name = repo
				}
			}
			return "composer", "Composer", name
		case maven.ArtifactType:
			g := annotations[maven.AnnotationGroupID]
			a := annotations[maven.AnnotationArtifactID]
			if g != "" && a != "" {
				return "maven", "Maven", g + ":" + a
			}
			if g, a, ok := maven.CoordinateFromRepo(repo); ok {
				return "maven", "Maven", g + ":" + a
			}
			return "maven", "Maven", repo
		case rubygems.ArtifactType:
			name := annotations[rubygems.AnnotationGem]
			if name == "" {
				if g, ok := rubygems.GemFromRepo(repo); ok {
					name = g
				} else {
					name = repo
				}
			}
			return "rubygems", "RubyGems", name
		case generic.ArtifactType:
			name := annotations[generic.AnnotationPackage]
			if name == "" {
				if p, ok := generic.PackageFromRepo(repo); ok {
					name = p
				} else {
					name = repo
				}
			}
			return "generic", "Generic", name
		case apt.ArtifactType:
			name := annotations[apt.AnnotationPackage]
			if name == "" {
				if p, ok := apt.PackageFromRepo(repo); ok {
					name = p
				} else {
					name = repo
				}
			}
			return "apt", "APT", name
		}
	}

	if hasIndexedCatalog {
		return "oci", "OCI", repo
	}

	// Suffix fallback when running on non-SQLite storage (memory / S3) without
	// indexed artifactTypes.
	switch {
	case strings.HasSuffix(repo, "/"+gitpkg.ModuleName):
		if r, ok := gitpkg.RepoFromOCI(repo); ok {
			return "git", "Git", r
		}
	case strings.HasSuffix(repo, "/"+gomod.ModuleName):
		return "go", "Go", strings.TrimSuffix(repo, "/"+gomod.ModuleName)
	case strings.HasSuffix(repo, "/"+npm.ModuleName):
		if p, ok := npm.PackageFromRepo(repo); ok {
			return "npm", "npm", p
		}
	case strings.HasSuffix(repo, "/"+pypi.ModuleName):
		if p, ok := pypi.ProjectFromRepo(repo); ok {
			return "pypi", "PyPI", p
		}
	case strings.HasSuffix(repo, "/"+cargo.ModuleName):
		if c, ok := cargo.CrateFromRepo(repo); ok {
			return "cargo", "Cargo", c
		}
	case strings.HasSuffix(repo, "/"+nuget.ModuleName):
		if p, ok := nuget.PackageFromRepo(repo); ok {
			return "nuget", "NuGet", p
		}
	case strings.HasSuffix(repo, "/"+composer.ModuleName):
		if p, ok := composer.PackageFromRepo(repo); ok {
			return "composer", "Composer", p
		}
	case strings.HasSuffix(repo, "/"+maven.ModuleName):
		if g, a, ok := maven.CoordinateFromRepo(repo); ok {
			return "maven", "Maven", g + ":" + a
		}
	case strings.HasSuffix(repo, "/"+rubygems.ModuleName):
		if g, ok := rubygems.GemFromRepo(repo); ok {
			return "rubygems", "RubyGems", g
		}
	case strings.HasSuffix(repo, "/"+generic.ModuleName):
		if p, ok := generic.PackageFromRepo(repo); ok {
			return "generic", "Generic", p
		}
	case strings.HasSuffix(repo, "/"+apt.ModuleName):
		if p, ok := apt.PackageFromRepo(repo); ok {
			return "apt", "APT", p
		}
	}
	return "oci", "OCI", repo
}

type labelPill struct {
	Key   string
	Value string
	URL   string
}

type catalogItem struct {
	Repo          string
	DisplayName   string
	Ecosystem     string
	EcoLabel      string
	Description   string
	LatestVersion string
	TagCount      int
	UpdatedAt     time.Time
	UpdatedLabel  string
	DetailURL     string
	OCIURL        string
	IsCached      bool
	IsMirrored    bool
	Upstream      string
	IsPublic      bool
	UserLabels    []labelPill
}

type filterTab struct {
	Key    string
	Label  string
	Count  int
	Active bool
	URL    string
}

func (h *handler) extractLabelMeta(ctx context.Context, repo string) (isCached bool, upstream string, isPublic bool, userLabels []labelPill) {
	if h.opts.Labels == nil {
		return false, "", false, nil
	}
	lbls := h.opts.Labels.LookupLabelsContext(ctx, repo)
	if len(lbls) == 0 {
		return false, "", false, nil
	}
	isCached = lbls[storage.LabelOrigin] == storage.OriginCached
	upstream = lbls[storage.LabelUpstream]
	isPublic = lbls[storage.LabelVisibility] == "public"
	for k, v := range lbls {
		if storage.IsSystemLabelKey(k) {
			continue
		}
		if k == storage.LabelVisibility && v == "public" {
			continue
		}
		userLabels = append(userLabels, labelPill{
			Key:   k,
			Value: v,
			URL:   "/?label=" + url.QueryEscape(k+":"+v),
		})
	}
	slices.SortFunc(userLabels, func(a, b labelPill) int {
		return strings.Compare(a.Key, b.Key)
	})
	return isCached, upstream, isPublic, userLabels
}

func (h *handler) isMirrored(ctx context.Context, repo string) bool {
	return h.opts.Labels != nil && h.opts.Labels.IsMirroredContext(ctx, repo)
}

func (h *handler) handleCatalog(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	selectedType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	selectedOrigin := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("origin")))
	if selectedOrigin != "hosted" && selectedOrigin != "cached" && selectedOrigin != "mirrored" {
		selectedOrigin = "all"
	}
	labelFilter := strings.TrimSpace(r.URL.Query().Get("label"))
	labelKey, labelVal, hasLabelFilter := strings.Cut(labelFilter, ":")
	selectedSort := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort")))
	if selectedSort != "updated" {
		selectedSort = "name"
	}

	items, err := h.loadCatalogItems(r.Context(), p, q)
	if err != nil {
		http.Error(w, "failed to load catalog", http.StatusInternalServerError)
		return
	}

	if hasLabelFilter && labelKey != "" && labelVal != "" {
		matched := make([]catalogItem, 0, len(items))
		for _, it := range items {
			lbls := h.opts.Labels.LookupLabelsContext(r.Context(), it.Repo)
			if lbls[labelKey] == labelVal {
				matched = append(matched, it)
			}
		}
		items = matched
	}

	hostedCount, mirroredCount, cachedCount := 0, 0, 0
	for _, it := range items {
		switch {
		case it.IsMirrored:
			mirroredCount++
		case it.IsCached:
			cachedCount++
		default:
			hostedCount++
		}
	}

	originFiltered := items
	if selectedOrigin != "all" {
		originFiltered = make([]catalogItem, 0, len(items))
		for _, it := range items {
			if (selectedOrigin == "cached" && it.IsCached) ||
				(selectedOrigin == "mirrored" && it.IsMirrored) ||
				(selectedOrigin == "hosted" && !it.IsCached && !it.IsMirrored) {
				originFiltered = append(originFiltered, it)
			}
		}
	}

	counts := map[string]int{"all": len(originFiltered)}
	for _, it := range originFiltered {
		counts[it.Ecosystem]++
	}

	filtered := originFiltered
	if selectedType != "" && selectedType != "all" {
		filtered = make([]catalogItem, 0, counts[selectedType])
		for _, it := range originFiltered {
			if it.Ecosystem == selectedType {
				filtered = append(filtered, it)
			}
		}
	}

	sortCatalogItems(filtered, selectedSort)

	const pageSize = 50
	totalFiltered := len(filtered)
	page, totalPages, start, end := paginateBounds(r.URL.Query().Get("page"), totalFiltered, pageSize)
	pageItems := filtered[start:end]
	prevPageURL, nextPageURL := "", ""
	if page > 1 {
		prevPageURL = catalogPageURL(selectedType, selectedOrigin, q, labelFilter, selectedSort, page-1)
	}
	if page < totalPages {
		nextPageURL = catalogPageURL(selectedType, selectedOrigin, q, labelFilter, selectedSort, page+1)
	}
	showingStart := 0
	if totalFiltered > 0 {
		showingStart = start + 1
	}

	tabs := make([]filterTab, 0, len(allEcosystems)+1)
	tabs = append(tabs, filterTab{
		Key:    "all",
		Label:  "All",
		Count:  counts["all"],
		Active: selectedType == "" || selectedType == "all",
		URL:    catalogFilterURL("", selectedOrigin, q, labelFilter, selectedSort),
	})
	for _, eco := range allEcosystems {
		if counts[eco.Key] == 0 && selectedType != eco.Key {
			continue
		}
		tabs = append(tabs, filterTab{
			Key:    eco.Key,
			Label:  eco.Label,
			Count:  counts[eco.Key],
			Active: selectedType == eco.Key,
			URL:    catalogFilterURL(eco.Key, selectedOrigin, q, labelFilter, selectedSort),
		})
	}

	originTabs := []filterTab{
		{Key: "all", Label: "All", Count: len(items), Active: selectedOrigin == "all", URL: catalogFilterURL(selectedType, "all", q, labelFilter, selectedSort)},
		{Key: "hosted", Label: "Hosted", Count: hostedCount, Active: selectedOrigin == "hosted", URL: catalogFilterURL(selectedType, "hosted", q, labelFilter, selectedSort)},
	}
	if mirroredCount > 0 || selectedOrigin == "mirrored" {
		originTabs = append(originTabs, filterTab{Key: "mirrored", Label: "Mirrored", Count: mirroredCount, Active: selectedOrigin == "mirrored", URL: catalogFilterURL(selectedType, "mirrored", q, labelFilter, selectedSort)})
	}
	if cachedCount > 0 || selectedOrigin == "cached" {
		originTabs = append(originTabs, filterTab{Key: "cached", Label: "Cached", Count: cachedCount, Active: selectedOrigin == "cached", URL: catalogFilterURL(selectedType, "cached", q, labelFilter, selectedSort)})
	}

	var sortTabs []filterTab
	if h.opts.Catalog != nil || selectedSort == "updated" {
		sortTabs = []filterTab{
			{Key: "name", Label: "Name", Active: selectedSort == "name", URL: catalogFilterURL(selectedType, selectedOrigin, q, labelFilter, "name")},
			{Key: "updated", Label: "Recently updated", Active: selectedSort == "updated", URL: catalogFilterURL(selectedType, selectedOrigin, q, labelFilter, "updated")},
		}
	}

	canCreateRepo := h.canCreateRepo(p)
	newRepoURL := "/new"
	if selectedType != "" && selectedType != "all" {
		newRepoURL = "/new?type=" + url.QueryEscape(selectedType)
	}

	data := catalogPageData{
		basePageData:   h.baseData(r, p, "Catalog", "catalog"),
		Query:          q,
		SelectedType:   selectedType,
		SelectedOrigin: selectedOrigin,
		SelectedSort:   selectedSort,
		LabelFilter:    labelFilter,
		ClearLabelURL:  catalogFilterURL(selectedType, selectedOrigin, q, "", selectedSort),
		ClearQueryURL:  catalogFilterURL(selectedType, selectedOrigin, "", labelFilter, selectedSort),
		OriginTabs:     originTabs,
		SortTabs:       sortTabs,
		HasCached:      cachedCount > 0 || mirroredCount > 0 || selectedOrigin != "all",
		Tabs:           tabs,
		Items:          pageItems,
		TotalCount:     len(items),
		FilteredCount:  totalFiltered,
		Page:           page,
		TotalPages:     totalPages,
		ShowingStart:   showingStart,
		ShowingEnd:     end,
		PrevPageURL:    prevPageURL,
		NextPageURL:    nextPageURL,
		CanCreateGit:   h.opts.AllowManage && h.opts.GitEnabled && (h.opts.Auth == nil || p.HasAnyAction(auth.ActionPush)),
		CanCreateRepo:  canCreateRepo,
		NewRepoURL:     newRepoURL,
		FlashMsg:       r.URL.Query().Get("msg"),
		FlashErr:       r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, catalogTmpl, data)
}

func (h *handler) supportsPrecreateRepo() bool {
	_, ok := oci.As[storage.RepositoryCreator](h.opts.Registry)
	return ok
}

func (h *handler) canCreateRepo(p auth.Principal) bool {
	if !h.opts.AllowManage {
		return false
	}
	if h.opts.Auth != nil && !p.HasAnyAction(auth.ActionPush) {
		return false
	}
	return h.opts.GitEnabled || h.supportsPrecreateRepo()
}

func catalogFilterURL(ecoType, origin, q, label, sortBy string) string {
	return catalogPageURL(ecoType, origin, q, label, sortBy, 1)
}

func catalogPageURL(ecoType, origin, q, label, sortBy string, page int) string {
	v := url.Values{}
	if ecoType != "" && ecoType != "all" {
		v.Set("type", ecoType)
	}
	if origin != "" && origin != "all" {
		v.Set("origin", origin)
	}
	if q != "" {
		v.Set("q", q)
	}
	if label != "" {
		v.Set("label", label)
	}
	if sortBy != "" && sortBy != "name" {
		v.Set("sort", sortBy)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return "/"
	}
	return "/?" + v.Encode()
}

func paginateBounds(rawPage string, total, pageSize int) (page, totalPages, start, end int) {
	if pageSize <= 0 {
		pageSize = 50
	}
	totalPages = max(1, (total+pageSize-1)/pageSize)
	page = 1
	if n, err := strconv.Atoi(strings.TrimSpace(rawPage)); err == nil && n > 1 {
		page = n
	}
	if page > totalPages {
		page = totalPages
	}
	start = min((page-1)*pageSize, total)
	end = min(start+pageSize, total)
	return page, totalPages, start, end
}

func compareCatalogByName(a, b catalogItem) int {
	if c := strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)); c != 0 {
		return c
	}
	if c := strings.Compare(a.DisplayName, b.DisplayName); c != 0 {
		return c
	}
	if c := strings.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
		return c
	}
	return strings.Compare(a.Repo, b.Repo)
}

func sortCatalogItems(items []catalogItem, sortBy string) {
	if sortBy == "updated" {
		slices.SortFunc(items, func(a, b catalogItem) int {
			if !a.UpdatedAt.Equal(b.UpdatedAt) {
				if a.UpdatedAt.After(b.UpdatedAt) {
					return -1
				}
				return 1
			}
			return compareCatalogByName(a, b)
		})
		return
	}
	slices.SortFunc(items, compareCatalogByName)
}

func (h *handler) loadCatalogItems(ctx context.Context, p auth.Principal, q string) ([]catalogItem, error) {
	items := make([]catalogItem, 0)
	if h.opts.Catalog != nil {
		for summary, err := range h.opts.Catalog.Catalog(ctx, &storage.CatalogParameters{
			Query: q,
		}) {
			if err != nil {
				return nil, err
			}
			if !p.Can(summary.Name, auth.ActionPull) {
				continue
			}
			if storage.IsInternalRepo(summary.Name) || storage.IsStagingRepo(summary.Name) || isInternalAPTDistRepo(summary.Name, summary.ArtifactTypes) {
				continue
			}
			ecoKey, ecoLabel, displayName := classifyRepository(summary.Name, summary.ArtifactTypes, summary.Annotations, summary.TagCount > 0)
			detailURL := "/_oci/" + summary.Name + "/tags/list"
			if ecoKey == "git" {
				detailURL = "/git/" + displayName
			} else if ecoKey != "oci" {
				detailURL = "/packages/" + ecoKey + "/" + summary.Name
			}
			isCached, upstream, isPublic, userLabels := h.extractLabelMeta(ctx, summary.Name)
			tagCount := summary.TagCount
			if !isCached && ecoKey != "oci" && ecoKey != "go" && tagCount > 0 {
				// Exclude internal _index / _refs tag from displayed version count.
				tagCount--
			}
			items = append(items, catalogItem{
				Repo:          summary.Name,
				DisplayName:   displayName,
				Ecosystem:     ecoKey,
				EcoLabel:      ecoLabel,
				Description:   summary.Annotations["org.opencontainers.image.description"],
				LatestVersion: summary.Annotations["org.opencontainers.image.version"],
				TagCount:      tagCount,
				UpdatedAt:     summary.UpdatedAt,
				UpdatedLabel:  formatUpdatedTime(summary.UpdatedAt),
				DetailURL:     detailURL,
				OCIURL:        "/_oci/" + summary.Name + "/tags/list",
				IsCached:      isCached,
				IsMirrored:    h.isMirrored(ctx, summary.Name),
				Upstream:      upstream,
				IsPublic:      isPublic,
				UserLabels:    userLabels,
			})
		}
	} else {
		qLower := strings.ToLower(q)
		for repoName, err := range h.scopedReg.Repositories(ctx, "") {
			if err != nil {
				return nil, err
			}
			if storage.IsInternalRepo(repoName) || storage.IsStagingRepo(repoName) || isInternalAPTDistRepo(repoName, nil) {
				continue
			}
			ecoKey, ecoLabel, displayName := classifyRepository(repoName, nil, nil, false)
			if qLower != "" && !strings.Contains(strings.ToLower(repoName), qLower) && !strings.Contains(strings.ToLower(displayName), qLower) {
				continue
			}
			detailURL := "/_oci/" + repoName + "/tags/list"
			if ecoKey == "git" {
				detailURL = "/git/" + displayName
			} else if ecoKey != "oci" {
				detailURL = "/packages/" + ecoKey + "/" + repoName
			}
			isCached, upstream, isPublic, userLabels := h.extractLabelMeta(ctx, repoName)
			items = append(items, catalogItem{
				Repo:        repoName,
				DisplayName: displayName,
				Ecosystem:   ecoKey,
				EcoLabel:    ecoLabel,
				DetailURL:   detailURL,
				OCIURL:      "/_oci/" + repoName + "/tags/list",
				IsCached:    isCached,
				IsMirrored:  h.isMirrored(ctx, repoName),
				Upstream:    upstream,
				IsPublic:    isPublic,
				UserLabels:  userLabels,
			})
		}
	}

	// Enforce deterministic alphabetical ordering by display name by default.
	slices.SortFunc(items, compareCatalogByName)
	return items, nil
}

func isInternalAPTDistRepo(repo string, artifactTypes []string) bool {
	if strings.HasPrefix(repo, "dists/") && strings.HasSuffix(repo, "/"+apt.ModuleName) {
		return true
	}
	return slices.Contains(artifactTypes, apt.ArtifactTypeDist)
}

func formatUpdatedTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		m := int(d.Minutes())
		if m == 1 {
			return "1 min ago"
		}
		return itoa(m) + " mins ago"
	case d < 24*time.Hour:
		hrs := int(d.Hours())
		if hrs == 1 {
			return "1 hr ago"
		}
		return itoa(hrs) + " hrs ago"
	default:
		return t.UTC().Format("2006-01-02")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
