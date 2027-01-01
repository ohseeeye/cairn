// Package server provides the HTTP lifecycle for cairn.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
)

// Options configures optional HTTP server behavior.
type Options struct {
	// RequestMiddleware, when non-nil, wraps all application routes (/v2, /pkg,
	// /git, UI) while leaving /healthz and /readyz probes unauthenticated.
	RequestMiddleware func(http.Handler) http.Handler

	// Authorizer, when non-nil, supplies HTTP authentication and authorization
	// for built-in /v2 OCI routes via ociserver.WithAuthorizer.
	Authorizer ociserver.Authorizer

	// PackagesHandler, when non-nil, serves /pkg and /pkg/... routes for
	// composable non-OCI package ecosystems (for example Go, PyPI, npm).
	PackagesHandler http.Handler

	// GitHandler, when non-nil, serves Git Smart HTTP protocol routes under
	// /git/<repo>[.git]/{info/refs,git-upload-pack,git-receive-pack}.
	GitHandler http.Handler

	// UIHandler, when non-nil, serves remaining non-/v2, non-/pkg HTTP requests
	// (Cairn's unified forge web UI and OCI explorer).
	UIHandler http.Handler

	// ReadyCheck, when non-nil, is invoked by GET/HEAD /readyz to verify storage
	// readiness (for example a SQLite ping). Returning a non-nil error yields 503.
	ReadyCheck func(context.Context) error

	// DeleteBackend, when non-nil, is the underlying local registry used by
	// DELETE /v2/<repo>/_ohseeeye/repository (for example the unwrapped hosted
	// registry when backend is wrapped by pull-through upstream selectors).
	// If nil, the backend passed to RunWithOptions/Serve is used directly.
	DeleteBackend oci.Registry

	// OnDeleteRepository, when non-nil, is called after a repository is
	// removed via DELETE /v2/<repo>/_ohseeeye/repository so Cairn can clean up
	// associated metadata (labels, pull requests, CI runs).
	OnDeleteRepository func(ctx context.Context, repo string)
}

func ValidateTimeout(timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("shutdown-timeout must be positive")
	}
	return nil
}

func newHandler(backend oci.Registry, opts *Options) (http.Handler, error) {
	deleteBackend := backend
	var authorizer ociserver.Authorizer
	var onDeleteRepo func(context.Context, string)
	if opts != nil {
		authorizer = opts.Authorizer
		onDeleteRepo = opts.OnDeleteRepository
		if opts.DeleteBackend != nil {
			deleteBackend = opts.DeleteBackend
		}
	}
	if authorizer != nil {
		backend = ociserver.WithAuthorizer(backend, authorizer)
	}
	ociHandler, err := ociserver.New(backend, &ociserver.ServerConfig{Logger: slog.Default()})
	if err != nil {
		return nil, err
	}
	var pkgHandler, gitHandler, uiHandler http.Handler
	var readyCheck func(context.Context) error
	var reqMW func(http.Handler) http.Handler
	if opts != nil {
		pkgHandler = opts.PackagesHandler
		gitHandler = opts.GitHandler
		uiHandler = opts.UIHandler
		readyCheck = opts.ReadyCheck
		reqMW = opts.RequestMiddleware
	}
	var appHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2" || strings.HasPrefix(r.URL.Path, "/v2/") {
			if isBlockedV2StagingRequest(r) {
				http.NotFound(w, r)
				return
			}
			if repo, ok := parseOhSeeEyeDeleteRepoPath(r.URL.Path); ok {
				serveDeleteRepository(w, r, deleteBackend, authorizer, onDeleteRepo, repo)
				return
			}
			ociHandler.ServeHTTP(w, r)
			return
		}
		if pkgHandler != nil && (r.URL.Path == "/pkg" || strings.HasPrefix(r.URL.Path, "/pkg/")) {
			pkgHandler.ServeHTTP(w, r)
			return
		}
		if gitHandler != nil && gitpkg.IsSmartHTTPPath(r.URL.Path) {
			gitHandler.ServeHTTP(w, r)
			return
		}
		if uiHandler != nil {
			uiHandler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
	if reqMW != nil {
		appHandler = reqMW(appHandler)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			serveHealth(w, r, nil)
			return
		case "/readyz":
			serveHealth(w, r, readyCheck)
			return
		}
		appHandler.ServeHTTP(w, r)
	}), nil
}

func isBlockedV2StagingRequest(r *http.Request) bool {
	if storage.IsStagingRepo(r.URL.Query().Get("from")) {
		return true
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/v2/")
	if !ok || rest == "" {
		return false
	}
	return storage.IsStagingRepo(rest)
}

func parseOhSeeEyeDeleteRepoPath(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		return "", false
	}
	repo, ok := strings.CutSuffix(rest, "/_ohseeeye/repository")
	if !ok || repo == "" {
		return "", false
	}
	return repo, true
}

func serveDeleteRepository(
	w http.ResponseWriter,
	r *http.Request,
	backend oci.Registry,
	authorizer ociserver.Authorizer,
	onDelete func(context.Context, string),
	repo string,
) {
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		ociserver.WriteError(w, ociserver.ErrMethodNotAllowed("only DELETE is supported on _ohseeeye/repository"))
		return
	}
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		ociserver.WriteError(w, ociserver.ErrNameInvalid(repo))
		return
	}
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		ociserver.WriteError(w, ociserver.ErrDenied("repository cannot be deleted"))
		return
	}
	exec := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := storage.DeleteRepository(r.Context(), backend, repo); err != nil {
			switch {
			case errors.Is(err, oci.ErrNameUnknown):
				ociserver.WriteError(w, ociserver.ErrNameUnknown(repo))
			case errors.Is(err, oci.ErrNameInvalid):
				ociserver.WriteError(w, ociserver.ErrNameInvalid(repo))
			case errors.Is(err, oci.ErrDenied):
				ociserver.WriteError(w, ociserver.ErrDenied("repository cannot be deleted"))
			case errors.Is(err, oci.ErrUnauthorized):
				ociserver.WriteError(w, ociserver.ErrUnauthorized())
			default:
				slog.Error("delete repository failed", "repo", repo, "error", err)
				ociserver.WriteError(w, ociserver.ErrServerError())
			}
			return
		}
		if onDelete != nil {
			onDelete(r.Context(), repo)
		}
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.WriteHeader(http.StatusAccepted)
	})
	if authorizer != nil {
		authorizer.Authorize(w, r, repo, "", exec)
		return
	}
	exec.ServeHTTP(w, r)
}

func serveHealth(w http.ResponseWriter, r *http.Request, check func(context.Context) error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if check != nil {
		if err := check(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"status":"unready"}` + "\n"))
			}
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	}
}

// Run serves the OCI API until ctx is canceled or the listener fails. A nil
// result means all active requests have finished and storage can be closed.
// On a shutdown timeout it closes connections and returns an error; callers
// should exit the process without closing storage still in use by handlers.
func Run(ctx context.Context, addr string, backend oci.Registry, timeout time.Duration) error {
	return RunWithOptions(ctx, addr, backend, timeout, nil)
}

// RunWithOptions behaves like Run while applying optional server configuration.
func RunWithOptions(ctx context.Context, addr string, backend oci.Registry, timeout time.Duration, opts *Options) error {
	if err := ValidateTimeout(timeout); err != nil {
		return err
	}
	handler, err := newHandler(backend, opts)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	slog.Info("cairn listening", "address", listener.Addr().String())
	return serve(ctx, listener, handler, timeout)
}

// Serve serves the OCI API on an existing listener until ctx is canceled or
// the listener fails. It uses the same graceful draining lifecycle as Run.
func Serve(ctx context.Context, listener net.Listener, backend oci.Registry, timeout time.Duration, opts *Options) error {
	if err := ValidateTimeout(timeout); err != nil {
		return err
	}
	if listener == nil {
		return errors.New("listener must not be nil")
	}
	handler, err := newHandler(backend, opts)
	if err != nil {
		return err
	}
	if addr := listener.Addr(); addr != nil {
		slog.Info("cairn listening", "address", addr.String())
	}
	return serve(ctx, listener, handler, timeout)
}

func serve(ctx context.Context, listener net.Listener, handler http.Handler, timeout time.Duration) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// No whole-request timeout: large blob transfers may take a long time.
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		// A listener failure may leave active requests; close their connections.
		return errors.Join(err, srv.Close())
	case <-ctx.Done():
	}
	slog.Info("cairn shutting down", "timeout", timeout)
	shutdown, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return errors.Join(fmt.Errorf("shutdown: %w", err), srv.Close())
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
