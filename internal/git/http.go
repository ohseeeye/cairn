package git

import (
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

// MountPrefix is the URL path prefix under which Git Smart HTTP endpoints are
// served (for example /git/acme/app.git/info/refs).
const MountPrefix = "/git"

// HTTPOptions configures Cairn's Git Smart HTTP handler.
type HTTPOptions struct {
	Registry            oci.Registry
	Auth                *auth.BasicAuthenticator
	Logger              *slog.Logger
	CompactionThreshold int
}

// HTTPHandler serves Git Smart HTTP (Protocol v1 and v2) requests mounted
// under /git/<repo>[.git]/{info/refs,git-upload-pack,git-receive-pack}.
type HTTPHandler struct {
	service *Service
	auth    *auth.BasicAuthenticator
	logger  *slog.Logger
}

// NewHTTPHandler constructs Cairn's Git Smart HTTP handler.
func NewHTTPHandler(opts HTTPOptions) *HTTPHandler {
	store := NewStore(opts.Registry)
	if opts.CompactionThreshold > 0 {
		store.SetCompactionThreshold(opts.CompactionThreshold)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &HTTPHandler{
		service: NewService(store),
		auth:    opts.Auth,
		logger:  logger,
	}
}

// Store returns the underlying OCI-backed Git store.
func (h *HTTPHandler) Store() *Store { return h.service.Store }

// Service returns the transport-agnostic Git wire protocol service.
func (h *HTTPHandler) Service() *Service { return h.service }

// IsSmartHTTPPath reports whether path targets a Git Smart HTTP protocol
// endpoint under /git/. Browser requests to /git/<repo> return false so they
// can fall through to Cairn's web UI.
func IsSmartHTTPPath(path string) bool {
	if !strings.HasPrefix(path, MountPrefix+"/") {
		return false
	}
	return strings.HasSuffix(path, "/info/refs") ||
		strings.HasSuffix(path, "/git-upload-pack") ||
		strings.HasSuffix(path, "/git-receive-pack")
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, MountPrefix+"/")
	if !ok || rest == "" {
		http.NotFound(w, r)
		return
	}

	switch {
	case strings.HasSuffix(rest, "/info/refs"):
		rawRepo := strings.TrimSuffix(rest, "/info/refs")
		h.handleInfoRefs(w, r, rawRepo)
	case strings.HasSuffix(rest, "/git-upload-pack"):
		rawRepo := strings.TrimSuffix(rest, "/git-upload-pack")
		h.handleUploadPack(w, r, rawRepo)
	case strings.HasSuffix(rest, "/git-receive-pack"):
		rawRepo := strings.TrimSuffix(rest, "/git-receive-pack")
		h.handleReceivePack(w, r, rawRepo)
	default:
		http.NotFound(w, r)
	}
}

func (h *HTTPHandler) handleInfoRefs(w http.ResponseWriter, r *http.Request, rawRepo string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	service := r.URL.Query().Get("service")
	var action auth.Action
	switch service {
	case serviceUploadPack:
		action = auth.ActionPull
	case serviceReceivePack:
		action = auth.ActionPush
	default:
		http.Error(w, "dumb HTTP protocol is not supported; pass ?service=git-upload-pack or git-receive-pack", http.StatusForbidden)
		return
	}

	_, ociRepo, err := RepoForGit(rawRepo)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.auth, ociRepo, action, nil); !ok {
		return
	}

	protoVer := parseGitProtocolVersion(r.Header.Get("Git-Protocol"))
	w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}

	if err := writePktString(w, "# service="+service+"\n"); err != nil {
		return
	}
	if err := writeFlush(w); err != nil {
		return
	}
	if err := h.service.AdvertiseRefs(r.Context(), ociRepo, service, protoVer, w); err != nil {
		h.logger.Error("git info/refs failed", "repo", ociRepo, "service", service, "error", err)
	}
}

func (h *HTTPHandler) handleUploadPack(w http.ResponseWriter, r *http.Request, rawRepo string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_, ociRepo, err := RepoForGit(rawRepo)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.auth, ociRepo, auth.ActionPull, nil); !ok {
		return
	}

	body, closeBody, err := maybeGunzip(r)
	if err != nil {
		http.Error(w, "invalid gzip request body", http.StatusBadRequest)
		return
	}
	defer closeBody()

	protoVer := parseGitProtocolVersion(r.Header.Get("Git-Protocol"))
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	if err := h.service.UploadPack(r.Context(), ociRepo, protoVer, true, body, w); err != nil {
		h.logger.Error("git upload-pack failed", "repo", ociRepo, "proto", protoVer, "error", err)
	}
}

func (h *HTTPHandler) handleReceivePack(w http.ResponseWriter, r *http.Request, rawRepo string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	displayName, ociRepo, err := RepoForGit(rawRepo)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.auth, ociRepo, auth.ActionPush, nil); !ok {
		return
	}

	body, closeBody, err := maybeGunzip(r)
	if err != nil {
		http.Error(w, "invalid gzip request body", http.StatusBadRequest)
		return
	}
	defer closeBody()

	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	if err := h.service.ReceivePack(r.Context(), ociRepo, displayName, body, w); err != nil {
		h.logger.Error("git receive-pack failed", "repo", ociRepo, "error", err)
	}
}

func parseGitProtocolVersion(hdr string) int {
	for _, part := range strings.Split(hdr, ":") {
		if strings.TrimSpace(part) == "version=2" {
			return 2
		}
	}
	return 1
}

func maybeGunzip(r *http.Request) (io.Reader, func(), error) {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		return r.Body, func() {}, nil
	}
	gr, err := gzip.NewReader(r.Body)
	if err != nil {
		return nil, nil, err
	}
	return gr, func() { _ = gr.Close() }, nil
}
