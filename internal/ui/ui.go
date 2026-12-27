// Package ui implements Cairn's package-aware forge web interface layered in
// front of ociui.
//
// Cairn serves:
//   - GET  /                           Unified Forge Catalog (containers + Go/npm/PyPI/Cargo/NuGet)
//   - GET  /packages/<eco>/<name>      Ecosystem-aware package detail page + setup snippets
//   - GET  /status                     Read-only registry configuration & upstream overview
//   - GET  /favicon.svg                Cairn logo icon
//   - GET  /_login, POST /_login       Unified browser session login (Basic user or API token)
//   - POST /_logout                    Clear browser session
//   - GET  /_oci                       Direct link to raw ociui catalog
//
// All remaining paths (/<repo>/tags/list, /<repo>:<tag>, /fs/..., /layers/...,
// /_manage/..., etc.) pass straight through to ociui with the authenticated
// Principal attached to the request context.
package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociui"
)

// EcosystemStatus summarizes one configured package ecosystem for /status.
type EcosystemStatus struct {
	Name        string
	DisplayName string
	MountPath   string
	Enabled     bool
	Upstreams   []UpstreamStatus
}

// UpstreamStatus summarizes one pull-through upstream (with no secrets) for /status.
type UpstreamStatus struct {
	Name            string
	Target          string
	Match           []string
	Exclude         []string
	IndexTTL        string
	FallbackOnError bool
}

// StatusInfo supplies read-only runtime metadata displayed on /status.
type StatusInfo struct {
	Storage       string
	AuthMode      string
	AnonymousPull bool
	AllowManage   bool
	ExternalURL   string
	Ecosystems    []EcosystemStatus
	OCIUpstreams  []UpstreamStatus
}

// Options configures Cairn's forge web interface.
type Options struct {
	Registry    oci.Registry
	Catalog     storage.CatalogSearch
	Manifests   storage.ManifestSearch
	Auth        *auth.BasicAuthenticator
	AllowManage bool
	SessionTTL  time.Duration
	ExternalURL string
	LogoSVG     []byte
	Status      StatusInfo
}

type handler struct {
	opts      Options
	scopedReg oci.Registry
	ociUI     http.Handler
	sessions  *sessionManager
	csrf      *http.CrossOriginProtection
}

// New constructs Cairn's forge web handler layered seamlessly in front of ociui.
func New(opts Options) (http.Handler, error) {
	if opts.Registry == nil {
		return nil, fmt.Errorf("ui: registry must not be nil")
	}
	sessions, err := newSessionManager(opts.SessionTTL)
	if err != nil {
		return nil, err
	}
	scoped := opts.Registry
	if opts.Auth != nil {
		scoped = opts.Auth.ScopeRegistry(opts.Registry)
	}
	// Auth is enforced once at Cairn's UI boundary (sharing one cairn_session
	// cookie and Principal across Cairn's forge pages and ociui).
	ociHandler := ociui.NewWithOptions(scoped, &ociui.Options{
		AllowManage: opts.AllowManage,
	})
	return &handler{
		opts:      opts,
		scopedReg: scoped,
		ociUI:     ociHandler,
		sessions:  sessions,
		csrf:      http.NewCrossOriginProtection(),
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Static brand icon stays accessible even on the login page.
	if r.URL.Path == "/favicon.svg" || r.URL.Path == "/assets/logo.svg" {
		if len(h.opts.LogoSVG) > 0 {
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_, _ = w.Write(h.opts.LogoSVG)
			return
		}
	}

	// Auth endpoints when auth is configured.
	if h.opts.Auth != nil {
		switch r.URL.Path {
		case "/_login":
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				h.handleLoginPage(w, r, http.StatusOK, "", "")
			case http.MethodPost:
				h.csrf.Handler(http.HandlerFunc(h.handleLoginSubmit)).ServeHTTP(w, r)
			default:
				w.Header().Set("Allow", "GET, HEAD, POST")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		case "/_logout":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			h.csrf.Handler(http.HandlerFunc(h.handleLogout)).ServeHTTP(w, r)
			return
		}
	}

	principal, ok := h.sessions.resolvePrincipal(r, h.opts.Auth)
	if !ok {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next := r.URL.RequestURI()
			http.Redirect(w, r, "/_login?next="+url.QueryEscape(safeNextURL(next)), http.StatusSeeOther)
			return
		}
		w.Header().Set("WWW-Authenticate", h.opts.Auth.Challenge())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	r = r.WithContext(auth.WithPrincipal(r.Context(), principal))

	switch {
	case r.URL.Path == "/":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleCatalog(w, r, principal)
	case r.URL.Path == "/status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleStatus(w, r, principal)
	case strings.HasPrefix(r.URL.Path, "/git/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rawRepo := strings.TrimPrefix(r.URL.Path, "/git/")
		if _, ociRepo, err := gitpkg.RepoForGit(rawRepo); err == nil {
			http.Redirect(w, r, "/packages/git/"+ociRepo, http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
	case strings.HasPrefix(r.URL.Path, "/packages/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handlePackageDetail(w, r, principal)
	case r.URL.Path == "/_oci":
		clone := r.Clone(r.Context())
		clone.URL.Path = "/"
		h.ociUI.ServeHTTP(w, clone)
	default:
		h.ociUI.ServeHTTP(w, r)
	}
}

func (h *handler) handleLoginPage(w http.ResponseWriter, r *http.Request, status int, errMsg, username string) {
	next := safeNextURL(r.URL.Query().Get("next"))
	if r.Method == http.MethodPost {
		next = safeNextURL(r.FormValue("next"))
	}
	data := loginPageData{
		basePageData: h.baseData(r, auth.Principal{}, "Sign in", ""),
		Next:         next,
		Username:     username,
		Error:        errMsg,
		HasUsers:     h.opts.Auth != nil && h.opts.Auth.HasUsers(),
	}
	w.Header().Set("Cache-Control", "no-store")
	renderTemplateStatus(w, r, status, loginTmpl, data)
}

func (h *handler) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	next := safeNextURL(r.FormValue("next"))

	// Support both standard Basic user login and API token login (either
	// username="__token__" + password=<token>, or leaving username empty and
	// pasting a cairn_... token into password).
	req := r.Clone(r.Context())
	if username == "" && password != "" {
		req.Header = req.Header.Clone()
		req.Header.Set("Authorization", "Bearer "+password)
	} else {
		req.Header = req.Header.Clone()
		req.SetBasicAuth(username, password)
	}
	principal, ok := h.opts.Auth.AuthenticateRequest(req)
	if !ok || principal.Anonymous {
		h.handleLoginPage(w, r, http.StatusUnauthorized, errInvalidCredentials.Error(), username)
		return
	}
	if err := h.sessions.setCookie(w, r, principal); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (h *handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	h.sessions.clearCookie(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *handler) baseData(r *http.Request, p auth.Principal, title, activeNav string) basePageData {
	return basePageData{
		Title:       title,
		ActiveNav:   activeNav,
		AuthEnabled: h.opts.Auth != nil,
		SignedIn:    h.opts.Auth != nil && !p.Anonymous && (p.Username != "" || p.TokenName != ""),
		Principal:   p.DisplayName(),
		BaseURL:     packages.ExternalBaseURL(r, h.opts.ExternalURL),
	}
}

func (h *handler) handleStatus(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	data := statusPageData{
		basePageData: h.baseData(r, p, "Registry Status", "status"),
		Status:       h.opts.Status,
	}
	renderTemplate(w, r, statusTmpl, data)
}
