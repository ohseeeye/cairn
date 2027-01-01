// Package ui implements Cairn's unified package-aware forge web interface.
//
// Cairn serves:
//   - GET  /                                        Unified Forge Catalog
//   - GET  /packages/<eco>/<repo>                   Package detail, go.mod, README & snippets
//   - GET  /packages/<eco>/<repo>/-/files/<ver>/... Package archive tree & syntax-highlighted file viewer
//   - GET  /packages/<eco>/<repo>/-/raw/<ver>/...   Sandboxed raw file from package archive
//   - GET  /git/<repo>...                           Git code browser, diffs, commits & archives
//   - GET  /status                                  Read-only registry status & upstreams
//   - GET  /_oci                                    Native OCI Explorer repository index
//   - GET  /_oci, /_oci/<repo>/tags/list, /_oci/<repo>:<tag>, /_oci/<repo>@<digest>
//     Native OCI tag, manifest, layer & referrer inspector
//   - POST /_manage/<repo>/{retag,delete-tag,delete-manifest,delete-repo,labels}
//     CSRF-protected, permission-scoped OCI management
//   - GET  /_login, POST /_login, POST /_logout     Browser session authentication
package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/ci"
	"github.com/ohseeeye/cairn/internal/mirror"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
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
	Version             string
	Commit              string
	Storage             string
	AuthMode            string
	AnonymousPull       bool
	AllowManage         bool
	ExternalURL         string
	SSHListen           string
	SSHExternalURL      string
	RequireSignedPushes bool
	CIEnabled           bool
	CIRuntime           string
	CIConcurrency       int
	Ecosystems          []EcosystemStatus
	OCIUpstreams        []UpstreamStatus
}

// Options configures Cairn's forge web interface.
type Options struct {
	Registry       oci.Registry
	Catalog        storage.CatalogSearch
	Manifests      storage.ManifestSearch
	Labels         *storage.CachedLabelStore
	Auth           *auth.BasicAuthenticator
	KeyStore       auth.KeyStore
	UserKeys       *auth.StorageKeyStore
	PullRequests   storage.PullRequestStore
	CIStore        storage.CIStore
	CIManager      *ci.Manager
	GCRunner       *storage.GCRunner
	MirrorRunner   *mirror.OCIRunner
	AllowManage    bool
	GitEnabled     bool
	SessionTTL     time.Duration
	SessionSecret  []byte
	ExternalURL    string
	SSHListen      string
	SSHExternalURL string
	LogoSVG        []byte
	Status         StatusInfo
}

type handler struct {
	opts      Options
	scopedReg oci.Registry
	sessions  *sessionManager
	csrf      *http.CrossOriginProtection
}

const maxUIFormBytes = 256 << 10 // 256 KiB cap on HTML form POST bodies

// New constructs Cairn's unified forge web handler.
func New(opts Options) (http.Handler, error) {
	if opts.Registry == nil {
		return nil, fmt.Errorf("ui: registry must not be nil")
	}
	trustProxy := func(r *http.Request) bool {
		return opts.Auth.IsTrustedProxy(r)
	}
	sessions, err := newSessionManager(opts.SessionTTL, opts.SessionSecret, opts.ExternalURL, trustProxy)
	if err != nil {
		return nil, err
	}
	scoped := opts.Registry
	if opts.Auth != nil {
		scoped = opts.Auth.ScopeRegistry(opts.Registry)
	}
	if opts.KeyStore == nil && opts.UserKeys != nil {
		opts.KeyStore = opts.UserKeys
	}
	csrf := http.NewCrossOriginProtection()
	if ext := strings.TrimSpace(opts.ExternalURL); ext != "" {
		if u, err := url.Parse(ext); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			_ = csrf.AddTrustedOrigin(u.Scheme + "://" + u.Host)
		}
	}
	return &handler{
		opts:      opts,
		scopedReg: scoped,
		sessions:  sessions,
		csrf:      csrf,
	}, nil
}

func (h *handler) isTrustedProxy(r *http.Request) bool {
	return h.opts.Auth.IsTrustedProxy(r)
}

func (h *handler) externalBaseURL(r *http.Request) string {
	return packages.ExternalBaseURLForProxy(r, h.opts.ExternalURL, h.isTrustedProxy)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Static brand icon and bundled JS assets stay accessible without login redirect.
	switch r.URL.Path {
	case "/favicon.svg", "/assets/logo.svg":
		if len(h.opts.LogoSVG) > 0 {
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_, _ = w.Write(h.opts.LogoSVG)
			return
		}
	case "/assets/cairn-diffs.js":
		serveEmbeddedGzipJS(w, r, cairnDiffsJSGz, cairnDiffsJSETag)
		return
	case "/assets/cairn-diffs-worker.js":
		serveEmbeddedGzipJS(w, r, cairnDiffsWorkerJSGz, cairnDiffsWorkerJSETag)
		return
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
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(!strings.HasPrefix(r.URL.Path, "/git/") || r.URL.Query().Get("go-get") != "1") {
			next := r.URL.RequestURI()
			http.Redirect(w, r, "/_login?next="+url.QueryEscape(safeNextURL(next)), http.StatusSeeOther)
			return
		}
		w.Header().Set("WWW-Authenticate", h.opts.Auth.Challenge())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	ctx := auth.WithPrincipal(r.Context(), principal)
	if principal.Namespace != "" {
		ctx = storage.WithNamespace(ctx, principal.Namespace)
	}
	r = r.WithContext(ctx)

	switch {
	case r.URL.Path == "/":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleCatalog(w, r, principal)
	case r.URL.Path == "/new":
		h.handleNewRepo(w, r, principal)
	case r.URL.Path == "/status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleStatus(w, r, principal)
	case r.URL.Path == "/profile" || strings.HasPrefix(r.URL.Path, "/profile/"):
		h.handleProfile(w, r, principal)
	case strings.HasPrefix(r.URL.Path, "/git/"):
		h.handleGitBrowser(w, r, principal)
	case strings.HasPrefix(r.URL.Path, "/packages/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handlePackageDetail(w, r, principal)
	case strings.HasPrefix(r.URL.Path, "/_manage/"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/_manage/")
		h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.handleOCIManage(w, r, principal, rest)
		})).ServeHTTP(w, r)
	case r.URL.Path == "/_oci":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleOCIRepos(w, r, principal)
	case strings.HasPrefix(r.URL.Path, "/_oci/"):
		h.handleOCIPath(w, r, principal, strings.TrimPrefix(r.URL.Path, "/_oci/"))
	default:
		http.NotFound(w, r)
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
		HasTokens:    h.opts.Auth != nil && h.opts.Auth.HasTokens(),
		HasProxy:     h.opts.Auth != nil && h.opts.Auth.HasProxy(),
	}
	w.Header().Set("Cache-Control", "no-store")
	renderTemplateStatus(w, r, status, loginTmpl, data)
}

func (h *handler) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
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
	signedIn := h.opts.Auth != nil && !p.Anonymous && (p.Username != "" || p.TokenName != "")
	return basePageData{
		Title:       title,
		ActiveNav:   activeNav,
		AuthEnabled: h.opts.Auth != nil,
		SignedIn:    signedIn,
		CanSignOut:  signedIn && !p.ViaProxy,
		Principal:   p.DisplayName(),
		BaseURL:     h.externalBaseURL(r),
	}
}

func (h *handler) handleStatus(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if h.opts.Auth != nil && p.Anonymous {
		http.Redirect(w, r, "/_login?next="+url.QueryEscape("/status"), http.StatusSeeOther)
		return
	}
	fullDetails := h.opts.Auth == nil || p.FullAccess

	statusInfo := h.opts.Status
	if !fullDetails {
		redactedOCI := make([]UpstreamStatus, len(statusInfo.OCIUpstreams))
		for i, u := range statusInfo.OCIUpstreams {
			u.Target = ""
			u.Exclude = nil
			redactedOCI[i] = u
		}
		statusInfo.OCIUpstreams = redactedOCI

		redactedEcos := make([]EcosystemStatus, len(statusInfo.Ecosystems))
		for i, eco := range statusInfo.Ecosystems {
			if len(eco.Upstreams) > 0 {
				ups := make([]UpstreamStatus, len(eco.Upstreams))
				for j, u := range eco.Upstreams {
					u.Target = ""
					u.Exclude = nil
					ups[j] = u
				}
				eco.Upstreams = ups
			}
			redactedEcos[i] = eco
		}
		statusInfo.Ecosystems = redactedEcos
	}

	var gcStatus storage.GCStatus
	if h.opts.GCRunner != nil {
		gcStatus = h.opts.GCRunner.Status()
		if !fullDetails {
			gcStatus.Last.Err = ""
		}
	}
	var mirrors []mirror.TargetStatus
	if h.opts.MirrorRunner != nil {
		rawMirrors := h.opts.MirrorRunner.Status()
		mirrors = make([]mirror.TargetStatus, len(rawMirrors))
		for i, m := range rawMirrors {
			if !fullDetails {
				m.Host = ""
				m.Errors = nil
			}
			mirrors[i] = m
		}
	}
	data := statusPageData{
		basePageData: h.baseData(r, p, "Registry Status", "status"),
		Status:       statusInfo,
		GC:           gcStatus,
		GCBytesFreed: formatBytes(gcStatus.Last.BytesFreed),
		Mirrors:      mirrors,
	}
	renderTemplate(w, r, statusTmpl, data)
}
