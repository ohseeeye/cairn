package ui

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/mirror"
	"github.com/ohseeeye/cairn/internal/storage"
)

//go:embed templates
var templateFS embed.FS

type basePageData struct {
	Title       string
	ActiveNav   string
	AuthEnabled bool
	SignedIn    bool
	CanSignOut  bool
	ShowKeysNav bool
	Principal   string
	BaseURL     string
	ChromaCSS   template.CSS
	HasMermaid  bool
	HasDiffs    bool
}

type loginPageData struct {
	basePageData
	Next      string
	Username  string
	Error     string
	HasUsers  bool
	HasTokens bool
	HasProxy  bool
}

type catalogPageData struct {
	basePageData
	Query          string
	SelectedType   string
	SelectedOrigin string
	SelectedSort   string
	LabelFilter    string
	ClearLabelURL  string
	ClearQueryURL  string
	OriginTabs     []filterTab
	SortTabs       []filterTab
	HasCached      bool
	Tabs           []filterTab
	Items          []catalogItem
	TotalCount     int
	FilteredCount  int
	Page           int
	TotalPages     int
	ShowingStart   int
	ShowingEnd     int
	PrevPageURL    string
	NextPageURL    string
	CanCreateGit   bool
	CanCreateRepo  bool
	NewRepoURL     string
	FlashMsg       string
	FlashErr       string
}

type statusPageData struct {
	basePageData
	Status       StatusInfo
	GC           storage.GCStatus
	GCBytesFreed string
	Mirrors      []mirror.TargetStatus
}

var (
	stylesCSS  = template.CSS(mustReadTemplate("styles.css"))
	layoutHTML = mustReadTemplate("layout.html")

	tmplFuncs = template.FuncMap{
		"join":   strings.Join,
		"styles": func() template.CSS { return stylesCSS },
	}

	catalogTmpl       = mustParsePage("catalog", "catalog.html")
	packageDetailTmpl = mustParsePage("package_detail", "package_detail.html")
	pkgFilesTmpl      = mustParsePage("pkg_files", "package_files.html")
	statusTmpl        = mustParsePage("status", "status.html")
	loginTmpl         = mustParsePage("login", "login.html")
	keysTmpl          = mustParsePage("keys", "keys.html")
	newRepoTmpl       = mustParsePage("new_repo", "new_repo.html")
	pkgSettingsTmpl   = mustParsePage("pkg_settings", "pkg_settings.html", "repo_settings_cards.html")
	ociSettingsTmpl   = mustParsePage("oci_settings", "oci_settings.html", "repo_settings_cards.html")

	gitTreeTmpl         = mustParsePage("git_tree", "git/header.html", "git/tree.html")
	gitBlobTmpl         = mustParsePage("git_blob", "git/header.html", "git/blob.html")
	gitCommitsTmpl      = mustParsePage("git_commits", "git/header.html", "git/commits.html")
	gitCommitDetailTmpl = mustParsePage("git_commit_detail", "git/header.html", "git/commit_detail.html")
	gitRefsTmpl         = mustParsePage("git_refs", "git/header.html", "git/refs.html")
	gitCompareTmpl      = mustParsePage("git_compare", "git/header.html", "git/compare.html")
	gitSettingsTmpl     = mustParsePage("git_settings", "git/header.html", "git/settings.html", "repo_settings_cards.html")
	gitNewRepoTmpl      = mustParsePage("git_new_repo", "git/new_repo.html")
	gitCIListTmpl       = mustParsePage("git_ci_list", "git/header.html", "git/ci_list.html")
	gitCIDetailTmpl     = mustParsePage("git_ci_detail", "git/header.html", "git/ci_detail.html")
	gitMRListTmpl       = mustParsePage("git_mr_list", "git/header.html", "git/mr_list.html")
	gitMRNewTmpl        = mustParsePage("git_mr_new", "git/header.html", "git/mr_new.html")
	gitMRDetailTmpl     = mustParsePage("git_mr_detail", "git/header.html", "git/mr_detail.html")

	ociReposTmpl    = mustParsePage("oci_repos", "oci/repos.html")
	ociTagsTmpl     = mustParsePage("oci_tags", "oci/tags.html")
	ociManifestTmpl = mustParsePage("oci_manifest", "oci/manifest.html")
	ociLayerTmpl    = mustParsePage("oci_layer", "oci/layer.html")
)

func mustReadTemplate(path string) string {
	b, err := fs.ReadFile(templateFS, "templates/"+path)
	if err != nil {
		panic("ui: read embedded template " + path + ": " + err.Error())
	}
	return string(b)
}

func mustParsePage(name string, parts ...string) *template.Template {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(mustReadTemplate(p))
	}
	t := template.Must(template.New("layout").Funcs(tmplFuncs).Parse(layoutHTML))
	return template.Must(t.New("content").Parse(b.String()))
}

func renderTemplate(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data any) {
	renderTemplateStatus(w, r, http.StatusOK, tmpl, data)
}

func renderTemplateStatus(w http.ResponseWriter, r *http.Request, status int, tmpl *template.Template, data any) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(buf.Bytes())
}
