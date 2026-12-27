package ui

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages/apt"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/packages/gomod"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/cairn/internal/storage"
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
	{Key: "apt", Label: "APT", ArtifactType: apt.ArtifactType},
}

func classifyRepository(repo string, artifactTypes []string, annotations map[string]string) (ecoKey, ecoLabel, displayName string) {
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
	case strings.HasSuffix(repo, "/"+apt.ModuleName):
		if p, ok := apt.PackageFromRepo(repo); ok {
			return "apt", "APT", p
		}
	}
	return "oci", "OCI", repo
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
}

type filterTab struct {
	Key    string
	Label  string
	Count  int
	Active bool
	URL    string
}

func (h *handler) handleCatalog(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	selectedType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))

	items, err := h.loadCatalogItems(r.Context(), p, q)
	if err != nil {
		http.Error(w, "failed to load catalog", http.StatusInternalServerError)
		return
	}

	counts := map[string]int{"all": len(items)}
	for _, it := range items {
		counts[it.Ecosystem]++
	}

	filtered := items
	if selectedType != "" && selectedType != "all" {
		filtered = make([]catalogItem, 0, counts[selectedType])
		for _, it := range items {
			if it.Ecosystem == selectedType {
				filtered = append(filtered, it)
			}
		}
	}

	tabs := make([]filterTab, 0, len(allEcosystems)+1)
	tabs = append(tabs, filterTab{
		Key:    "all",
		Label:  "All",
		Count:  counts["all"],
		Active: selectedType == "" || selectedType == "all",
		URL:    catalogFilterURL("", q),
	})
	for _, eco := range allEcosystems {
		tabs = append(tabs, filterTab{
			Key:    eco.Key,
			Label:  eco.Label,
			Count:  counts[eco.Key],
			Active: selectedType == eco.Key,
			URL:    catalogFilterURL(eco.Key, q),
		})
	}

	data := catalogPageData{
		basePageData: h.baseData(r, p, "Catalog", "catalog"),
		Query:        q,
		SelectedType: selectedType,
		Tabs:         tabs,
		Items:        filtered,
		TotalCount:   len(items),
	}
	renderTemplate(w, r, catalogTmpl, data)
}

func catalogFilterURL(ecoType, q string) string {
	v := url.Values{}
	if ecoType != "" && ecoType != "all" {
		v.Set("type", ecoType)
	}
	if q != "" {
		v.Set("q", q)
	}
	if len(v) == 0 {
		return "/"
	}
	return "/?" + v.Encode()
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
			if isInternalAPTDistRepo(summary.Name, summary.ArtifactTypes) {
				continue
			}
			ecoKey, ecoLabel, displayName := classifyRepository(summary.Name, summary.ArtifactTypes, summary.Annotations)
			detailURL := "/" + summary.Name + "/tags/list"
			if ecoKey == "git" {
				detailURL = "/git/" + displayName
			} else if ecoKey != "oci" {
				detailURL = "/packages/" + ecoKey + "/" + summary.Name
			}
			tagCount := summary.TagCount
			if ecoKey != "oci" && ecoKey != "go" && tagCount > 0 {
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
				OCIURL:        "/" + summary.Name + "/tags/list",
			})
		}
	} else {
		qLower := strings.ToLower(q)
		for repoName, err := range h.scopedReg.Repositories(ctx, "") {
			if err != nil {
				return nil, err
			}
			if isInternalAPTDistRepo(repoName, nil) {
				continue
			}
			ecoKey, ecoLabel, displayName := classifyRepository(repoName, nil, nil)
			if qLower != "" && !strings.Contains(strings.ToLower(repoName), qLower) && !strings.Contains(strings.ToLower(displayName), qLower) {
				continue
			}
			detailURL := "/" + repoName + "/tags/list"
			if ecoKey == "git" {
				detailURL = "/git/" + displayName
			} else if ecoKey != "oci" {
				detailURL = "/packages/" + ecoKey + "/" + repoName
			}
			items = append(items, catalogItem{
				Repo:        repoName,
				DisplayName: displayName,
				Ecosystem:   ecoKey,
				EcoLabel:    ecoLabel,
				DetailURL:   detailURL,
				OCIURL:      "/" + repoName + "/tags/list",
			})
		}
	}

	// Sort most-recently-updated first, then lexically by display name.
	slices.SortFunc(items, func(a, b catalogItem) int {
		if !a.UpdatedAt.Equal(b.UpdatedAt) {
			if a.UpdatedAt.After(b.UpdatedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
	})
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
