package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

// repoSettingsData supplies the shared Visibility, Labels, and Danger Zone
// cards rendered on every artifact type's Settings tab (Git, Packages, OCI).
type repoSettingsData struct {
	OCIRepo       string
	DisplayName   string
	ArtifactKind  string // e.g. "Git repository", "npm package", "OCI image"
	IsGit         bool
	SettingsURL   string
	DeleteNextURL string
	IsPublic      bool
	IsCached      bool
	IsMirrored    bool
	Upstream      string
	UserLabels    []labelPill
	CanEditLabels bool
	CanDelete     bool
}

type pkgSettingsPageData struct {
	basePageData
	Ecosystem   string
	EcoLabel    string
	Repo        string
	DisplayName string
	PackageURL  string
	FilesURL    string
	OCIURL      string
	SettingsURL string
	IsPublic    bool
	IsCached    bool
	IsMirrored  bool
	Upstream    string
	UserLabels  []labelPill
	Settings    repoSettingsData
	FlashMsg    string
	FlashErr    string
}

type ociSettingsPageData struct {
	basePageData
	Repo        string
	Ecosystem   string
	EcoLabel    string
	ForgeURL    string
	TagsURL     string
	SettingsURL string
	IsPublic    bool
	IsCached    bool
	IsMirrored  bool
	Upstream    string
	UserLabels  []labelPill
	Settings    repoSettingsData
	FlashMsg    string
	FlashErr    string
}

func (h *handler) buildRepoSettings(
	ctx context.Context,
	p auth.Principal,
	ociRepo, displayName, artifactKind, settingsURL, deleteNextURL string,
	isGit bool,
) repoSettingsData {
	isCached, upstream, isPublic, userLabels := h.extractLabelMeta(ctx, ociRepo)
	isMirrored := h.isMirrored(ctx, ociRepo)
	canEditLabels := h.opts.AllowManage && h.opts.Labels != nil && p.FullAccess
	canDelete := h.opts.AllowManage && !isMirrored && p.Can(ociRepo, auth.ActionDelete)
	return repoSettingsData{
		OCIRepo:       ociRepo,
		DisplayName:   displayName,
		ArtifactKind:  artifactKind,
		IsGit:         isGit,
		SettingsURL:   settingsURL,
		DeleteNextURL: deleteNextURL,
		IsPublic:      isPublic,
		IsCached:      isCached,
		IsMirrored:    isMirrored,
		Upstream:      upstream,
		UserLabels:    userLabels,
		CanEditLabels: canEditLabels,
		CanDelete:     canDelete,
	}
}

func (h *handler) canAccessRepoSettings(p auth.Principal, ociRepo string) bool {
	if !h.opts.AllowManage {
		return false
	}
	if h.opts.Labels != nil && p.FullAccess {
		return true
	}
	if p.Can(ociRepo, auth.ActionDelete) {
		return true
	}
	return false
}

func (h *handler) repoExistsInRegistry(ctx context.Context, repo string) (bool, error) {
	for _, err := range h.scopedReg.Tags(ctx, repo, &oci.TagsParameters{Limit: 1}) {
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	}
	for name, err := range h.scopedReg.Repositories(ctx, "") {
		if err != nil {
			return false, err
		}
		if name == repo {
			return true, nil
		}
	}
	return false, nil
}

func (h *handler) handlePackageSettings(w http.ResponseWriter, r *http.Request, p auth.Principal, eco, repo string) {
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return
	}
	if !h.canAccessRepoSettings(p, repo) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	exists, err := h.repoExistsInRegistry(r.Context(), repo)
	if err != nil {
		if errors.Is(err, oci.ErrDenied) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "failed to load package", http.StatusInternalServerError)
		return
	}
	if !exists && r.URL.Query().Get("msg") == "" && r.URL.Query().Get("err") == "" {
		http.NotFound(w, r)
		return
	}

	_, ecoLabel, displayName := classifyRepository(repo, nil, nil, false)
	if lbl := ecoDisplayLabel(eco); lbl != "" {
		ecoLabel = lbl
	}
	pkgURL := "/packages/" + eco + "/" + repo
	settingsURL := pkgURL + "/-/settings"
	ociURL := "/_oci/" + repo + "/tags/list"
	deleteNext := "/?type=" + eco

	artifactKind := ecoLabel + " package"
	if eco == "generic" {
		artifactKind = "artifact repository"
	}

	filesURL := ""
	if eco != "git" && eco != "apt" && eco != "generic" {
		if tags, err := h.listCachedVersionTags(r.Context(), repo); err == nil && len(tags) > 0 {
			if latest := packages.DecodeTag(tags[0]); latest != "" {
				filesURL = pkgURL + "/-/files/" + url.PathEscape(latest)
			}
		}
	}

	settings := h.buildRepoSettings(r.Context(), p, repo, displayName, artifactKind, settingsURL, deleteNext, false)
	data := pkgSettingsPageData{
		basePageData: h.baseData(r, p, "Settings · "+displayName, "catalog"),
		Ecosystem:    eco,
		EcoLabel:     ecoLabel,
		Repo:         repo,
		DisplayName:  displayName,
		PackageURL:   pkgURL,
		FilesURL:     filesURL,
		OCIURL:       ociURL,
		SettingsURL:  settingsURL,
		IsPublic:     settings.IsPublic,
		IsCached:     settings.IsCached,
		IsMirrored:   settings.IsMirrored,
		Upstream:     settings.Upstream,
		UserLabels:   settings.UserLabels,
		Settings:     settings,
		FlashMsg:     r.URL.Query().Get("msg"),
		FlashErr:     r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, pkgSettingsTmpl, data)
}

func (h *handler) handleOCISettings(w http.ResponseWriter, r *http.Request, p auth.Principal, repo string) {
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return
	}
	if !h.canAccessRepoSettings(p, repo) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	exists, err := h.repoExistsInRegistry(r.Context(), repo)
	if err != nil {
		if errors.Is(err, oci.ErrDenied) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "failed to load repository", http.StatusInternalServerError)
		return
	}
	if !exists && r.URL.Query().Get("msg") == "" && r.URL.Query().Get("err") == "" {
		http.NotFound(w, r)
		return
	}

	ecoKey, ecoLabel, displayName := classifyRepository(repo, nil, nil, false)
	forgeURL := ""
	if ecoKey == "git" {
		forgeURL = "/git/" + displayName
	} else if ecoKey != "oci" && !isInternalAPTDistRepo(repo, nil) {
		forgeURL = "/packages/" + ecoKey + "/" + repo
	}
	tagsURL := "/_oci/" + repo + "/tags/list"
	settingsURL := "/_oci/" + repo + "/-/settings"

	artifactKind := "OCI repository"
	if ecoKey == "git" {
		artifactKind = "Git repository"
	} else if ecoKey != "oci" {
		artifactKind = ecoLabel + " package"
	}

	settings := h.buildRepoSettings(r.Context(), p, repo, repo, artifactKind, settingsURL, "/_oci", ecoKey == "git")
	data := ociSettingsPageData{
		basePageData: h.baseData(r, p, "Settings · "+repo+" · OCI", "oci"),
		Repo:         repo,
		Ecosystem:    ecoKey,
		EcoLabel:     ecoLabel,
		ForgeURL:     forgeURL,
		TagsURL:      tagsURL,
		SettingsURL:  settingsURL,
		IsPublic:     settings.IsPublic,
		IsCached:     settings.IsCached,
		IsMirrored:   settings.IsMirrored,
		Upstream:     settings.Upstream,
		UserLabels:   settings.UserLabels,
		Settings:     settings,
		FlashMsg:     r.URL.Query().Get("msg"),
		FlashErr:     r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, ociSettingsTmpl, data)
}

func confirmMatchesRepo(confirm, repo string) (bool, string) {
	confirm = strings.TrimSpace(confirm)
	_, _, canonDisplay := classifyRepository(repo, nil, nil, false)
	if canonDisplay == "" {
		canonDisplay = repo
	}
	if confirm == "" {
		return false, canonDisplay
	}
	if confirm == repo || confirm == canonDisplay || strings.EqualFold(confirm, canonDisplay) {
		return true, canonDisplay
	}
	return false, canonDisplay
}
