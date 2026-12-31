package git

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

const maxUploadPackReqBytes = 8 << 20 // 8 MiB post-decompression cap for upload-pack negotiation

var errRequestBodyTooLarge = errors.New("request body exceeds maximum size")

type strictLimitReader struct {
	r         io.Reader
	remaining int64
}

func (l *strictLimitReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, errRequestBodyTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

type writeTracker struct {
	w       http.ResponseWriter
	wrote   bool
	headers func()
}

func (t *writeTracker) Write(p []byte) (int, error) {
	if !t.wrote {
		t.wrote = true
		if t.headers != nil {
			t.headers()
		}
	}
	return t.w.Write(p)
}

// MountPrefix is the URL path prefix under which Git Smart HTTP endpoints are
// served (for example /git/acme/app.git/info/refs).
const MountPrefix = "/git"

// HTTPOptions configures Cairn's Git Smart HTTP handler.
type HTTPOptions struct {
	Registry            oci.Registry
	Auth                *auth.BasicAuthenticator
	KeyStore            auth.KeyStore
	ExternalURL         string
	RequireSignedPushes bool
	Logger              *slog.Logger
	CompactionThreshold int
}

// HTTPHandler serves Git Smart HTTP (Protocol v1 and v2) requests mounted
// under /git/<repo>[.git]/{info/refs,git-upload-pack,git-receive-pack,bundle/<digest>}.
type HTTPHandler struct {
	service     *Service
	auth        *auth.BasicAuthenticator
	externalURL string
	logger      *slog.Logger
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
	svc := NewService(store)
	svc.KeyStore = opts.KeyStore
	svc.ExternalURL = strings.TrimRight(opts.ExternalURL, "/")
	svc.RequireSignedPushes = opts.RequireSignedPushes
	return &HTTPHandler{
		service:     svc,
		auth:        opts.Auth,
		externalURL: opts.ExternalURL,
		logger:      logger,
	}
}

// Store returns the underlying OCI-backed Git store.
func (h *HTTPHandler) Store() *Store { return h.service.Store }

// Service returns the transport-agnostic Git wire protocol service.
func (h *HTTPHandler) Service() *Service { return h.service }

// IsSmartHTTPPath reports whether path targets a Git Smart HTTP protocol
// endpoint (including bundle-uri downloads) under /git/. Browser requests to
// /git/<repo> and /git/<repo>/-/... return false so they fall through to
// Cairn's web UI.
func IsSmartHTTPPath(path string) bool {
	rest, ok := strings.CutPrefix(path, MountPrefix+"/")
	if !ok || rest == "" || strings.Contains(rest, "/-/") {
		return false
	}
	if strings.HasSuffix(rest, "/info/refs") ||
		strings.HasSuffix(rest, "/git-upload-pack") ||
		strings.HasSuffix(rest, "/git-receive-pack") {
		return true
	}
	_, _, isBundle := splitBundlePath(rest)
	return isBundle
}

func splitBundlePath(rest string) (rawRepo, rawDigest string, ok bool) {
	if strings.Contains(rest, "/-/") {
		return "", "", false
	}
	const marker = ".git/bundle/"
	idx := strings.LastIndex(rest, marker)
	if idx <= 0 {
		return "", "", false
	}
	rawRepo = rest[:idx+len(".git")]
	rawDigest = rest[idx+len(marker):]
	if !strings.HasPrefix(rawDigest, "sha256:") || strings.Contains(rawDigest, "/") {
		return "", "", false
	}
	return rawRepo, rawDigest, true
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, MountPrefix+"/")
	if !ok || rest == "" || strings.Contains(rest, "/-/") {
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
		if rawRepo, rawDigest, isBundle := splitBundlePath(rest); isBundle {
			h.handleBundleDownload(w, r, rawRepo, rawDigest)
			return
		}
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
	displayName, ociRepo, err := RepoForGit(rawRepo)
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
	limitedBody := &strictLimitReader{r: body, remaining: maxUploadPackReqBytes}

	baseURL := packages.ExternalBaseURL(r, h.externalURL)
	protoVer := parseGitProtocolVersion(r.Header.Get("Git-Protocol"))
	tracker := &writeTracker{
		w: w,
		headers: func() {
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
		},
	}

	uploadOpts := &UploadPackOptions{
		BundleURI: func(b BundleEntry) string {
			return fmt.Sprintf("%s/git/%s.git/bundle/%s", baseURL, displayName, b.Digest)
		},
	}
	if err := h.service.UploadPackWithOptions(r.Context(), ociRepo, protoVer, true, limitedBody, tracker, uploadOpts); err != nil {
		h.logger.Error("git upload-pack failed", "repo", ociRepo, "proto", protoVer, "error", err)
		if !tracker.wrote {
			if errors.Is(err, errRequestBodyTooLarge) {
				http.Error(w, "upload-pack request exceeds size limit", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid upload-pack request", http.StatusBadRequest)
			return
		}
		return
	}
	if !tracker.wrote {
		tracker.headers()
	}
}

func (h *HTTPHandler) handleBundleDownload(w http.ResponseWriter, r *http.Request, rawRepo, rawDigest string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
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

	digest := oci.Digest(rawDigest)
	if err := digest.Validate(); err != nil {
		http.NotFound(w, r)
		return
	}

	st, _, err := h.service.Store.LoadState(r.Context(), ociRepo)
	if err != nil {
		h.logger.Error("git bundle load state failed", "repo", ociRepo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if st == nil || st.Bundle == nil || st.Bundle.Digest != digest {
		http.NotFound(w, r)
		return
	}

	desc := oci.Descriptor{
		MediaType: MediaTypeBundle,
		Digest:    digest,
		Size:      st.Bundle.Size,
	}
	if rd, ok := h.service.Store.Registry().(ociserver.Redirecter); ok {
		if redirected, target, err := rd.Redirect(r, desc, ociRepo); err == nil && redirected && target != "" {
			w.Header().Set("Location", target)
			w.Header().Set("Cache-Control", "private, max-age=60")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
	}

	br, err := h.service.Store.Registry().GetBlob(r.Context(), ociRepo, digest)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer br.Close()

	w.Header().Set("Content-Type", "application/x-git-bundle")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	if st.Bundle.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(st.Bundle.Size, 10))
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, br)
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
	principal, ok := packages.Authorize(w, r, h.auth, ociRepo, auth.ActionPush, nil)
	if !ok {
		return
	}

	body, closeBody, err := maybeGunzip(r)
	if err != nil {
		http.Error(w, "invalid gzip request body", http.StatusBadRequest)
		return
	}
	defer closeBody()
	limitedBody := &strictLimitReader{r: body, remaining: maxPackBytes + (4 << 20)}

	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	baseURL := packages.ExternalBaseURL(r, h.externalURL)
	if err := h.service.ReceivePackWithBaseURL(r.Context(), ociRepo, displayName, baseURL, principal, limitedBody, w); err != nil {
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
