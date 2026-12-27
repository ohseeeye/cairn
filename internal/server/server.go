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

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

// Options configures optional HTTP server behavior.
type Options struct {
	// Authorizer, when non-nil, supplies HTTP authentication and authorization
	// for built-in /v2 OCI routes via ociserver.WithAuthorizer.
	Authorizer ociserver.Authorizer

	// PackagesHandler, when non-nil, serves /pkg and /pkg/... routes for
	// composable non-OCI package ecosystems (for example Go, PyPI, npm).
	PackagesHandler http.Handler

	// UIHandler, when non-nil, serves remaining non-/v2, non-/pkg HTTP requests
	// (for example ociui).
	UIHandler http.Handler
}

func ValidateTimeout(timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("shutdown-timeout must be positive")
	}
	return nil
}

func newHandler(backend oci.Registry, opts *Options) (http.Handler, error) {
	if opts != nil && opts.Authorizer != nil {
		backend = ociserver.WithAuthorizer(backend, opts.Authorizer)
	}
	ociHandler, err := ociserver.New(backend, &ociserver.ServerConfig{Logger: slog.Default()})
	if err != nil {
		return nil, err
	}
	if opts == nil || (opts.UIHandler == nil && opts.PackagesHandler == nil) {
		return ociHandler, nil
	}
	pkgHandler := opts.PackagesHandler
	uiHandler := opts.UIHandler
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2" || strings.HasPrefix(r.URL.Path, "/v2/") {
			ociHandler.ServeHTTP(w, r)
			return
		}
		if pkgHandler != nil && (r.URL.Path == "/pkg" || strings.HasPrefix(r.URL.Path, "/pkg/")) {
			pkgHandler.ServeHTTP(w, r)
			return
		}
		if uiHandler != nil {
			uiHandler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}), nil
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
