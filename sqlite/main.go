package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocisqlite"
	"github.com/ohseeeye/oci/ociui"
	"github.com/ohseeeye/registry/internal/auth"
	"github.com/ohseeeye/registry/internal/config"
	"github.com/ohseeeye/registry/internal/server"
)

func main() {
	if err := run(); err != nil {
		slog.Error("registry stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		return auth.RunHashPassword(os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
	}
	addr := flag.String("listen", "127.0.0.1:5000", "HTTP listen address")
	dir := flag.String("data", "./data", "SQLite metadata and blob storage directory")
	configFile := flag.String("config", "", "optional YAML configuration file")
	timeout := flag.Duration("shutdown-timeout", 30*time.Second, "time to let active requests finish")
	uiEnabledFlag := flag.Bool("ui", true, "serve the embedded ociui web interface alongside /v2")
	uiManageFlag := flag.Bool("ui-allow-manage", true, "enable tag/manifest management actions in the web UI")
	flag.Parse()
	visited := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	if err := server.ValidateTimeout(*timeout); err != nil {
		return err
	}
	cfg, err := config.LoadWithAuth(*configFile)
	if err != nil {
		return err
	}
	uiEnabled, uiAllowManage, uiSessionTTL, err := cfg.UI.Resolve(*uiEnabledFlag, visited["ui"], *uiManageFlag, visited["ui-allow-manage"])
	if err != nil {
		return err
	}
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil {
		return err
	}
	backend, err := ocisqlite.New(*dir, nil)
	if err != nil {
		return err
	}
	backends := []*ocisqlite.Registry{backend}
	closeBackends := func() error {
		var err error
		for _, backend := range backends {
			err = errors.Join(err, backend.Close())
		}
		return err
	}
	registry, err := cfg.Wrap(backend, func(namespace string) (oci.Registry, error) {
		cache, err := ocisqlite.New(filepath.Join(*dir, "caches", namespace), &ocisqlite.Options{AllowSparseManifests: true})
		if err != nil {
			return nil, err
		}
		backends = append(backends, cache)
		return cache, nil
	})
	if err != nil {
		return errors.Join(err, closeBackends())
	}

	opts := &server.Options{}
	if authenticator != nil {
		opts.Authorizer = authenticator
	}
	if uiEnabled {
		opts.UIHandler = buildUIHandler(registry, uiAllowManage, uiSessionTTL, authenticator)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.RunWithOptions(ctx, *addr, registry, *timeout, opts); err != nil {
		// main exits on failure. In particular, do not close the SQLite pool
		// underneath handlers still unwinding after a forced shutdown.
		return err
	}
	return closeBackends()
}

func buildUIHandler(registry oci.Registry, allowManage bool, sessionTTL time.Duration, authenticator *auth.BasicAuthenticator) http.Handler {
	uiOpts := &ociui.Options{
		AllowManage: allowManage,
		SessionTTL:  sessionTTL,
	}
	if authenticator != nil {
		uiOpts.Authenticate = authenticator.VerifyCredentials
		uiOpts.ContextWithUser = func(ctx context.Context, username string) context.Context {
			return auth.WithPrincipal(ctx, auth.Principal{Username: username})
		}
	}
	return ociui.NewWithOptions(registry, uiOpts)
}
