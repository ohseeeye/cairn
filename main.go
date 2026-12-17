package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/server"
	"github.com/ohseeeye/cairn/internal/tailscale"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ocisqlite"
	"github.com/ohseeeye/oci/ociui"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		slog.Error("cairn stopped", "error", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "hash-password":
			return auth.RunHashPassword(args[1:], stdin, stdout, stderr)
		case "validate":
			return runValidate(args[1:], stdout, stderr)
		case "serve":
			return runServe(args[1:], stderr)
		}
	}
	return runServe(args, stderr)
}

func runValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFile := fs.String("config", "", "YAML configuration file to validate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *configFile == "" {
		return errors.New("validate requires -config <file>")
	}
	cfg, err := config.Load(*configFile)
	if err != nil {
		return err
	}
	storage := "sqlite"
	if cfg.Storage != nil {
		switch {
		case cfg.Storage.Memory != nil:
			storage = "memory"
		case cfg.Storage.S3 != nil:
			storage = "s3"
		}
	}
	listener := "http"
	if cfg.Server != nil && cfg.Server.Tailscale != nil {
		listener = "tailscale"
	}
	authMode := "none"
	if cfg.Auth != nil {
		if cfg.Auth.Basic != nil {
			authMode = "basic"
		} else if cfg.Auth.Tailscale != nil {
			authMode = "tailscale"
		}
	}
	_, err = fmt.Fprintf(stdout, "config valid (storage=%s, server=%s, auth=%s, ui=%t, upstreams=%d)\n",
		storage, listener, authMode, cfg.UI.IsEnabled(), len(cfg.Upstreams))
	return err
}

type serveFlags struct {
	configFile      string
	storage         string
	dataDir         string
	listen          string
	shutdownTimeout time.Duration
	uiEnabled       bool
	uiAllowManage   bool
}

type runtimeSettings struct {
	Storage         string // "sqlite", "memory", or "s3"
	DataDir         string
	S3              *config.ResolvedS3Config
	ShutdownTimeout time.Duration
	UIEnabled       bool
	UIAllowManage   bool
	UISessionTTL    time.Duration
	HTTPListen      string
	Tailscale       *tailscale.ServerOptions
	TailscaleCapKey string
	EnforceTSCaps   bool
}

func parseServeFlags(args []string, stderr io.Writer) (serveFlags, map[string]bool, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f serveFlags
	fs.StringVar(&f.configFile, "config", "", "optional YAML configuration file")
	fs.StringVar(&f.storage, "storage", "sqlite", "storage backend: sqlite, memory, or s3")
	fs.StringVar(&f.dataDir, "data", config.DefaultDataDir, "SQLite metadata and blob storage directory")
	fs.StringVar(&f.listen, "listen", config.DefaultHTTPListen, "listen address (host:port)")
	fs.DurationVar(&f.shutdownTimeout, "shutdown-timeout", config.DefaultShutdownTimeout, "time to let active requests finish")
	fs.BoolVar(&f.uiEnabled, "ui", true, "serve the embedded ociui web interface alongside /v2")
	fs.BoolVar(&f.uiAllowManage, "ui-allow-manage", true, "enable tag/manifest management actions in the web UI")
	if err := fs.Parse(args); err != nil {
		return serveFlags{}, nil, err
	}
	if fs.NArg() > 0 {
		return serveFlags{}, nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	visited := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		visited[fl.Name] = true
	})
	return f, visited, nil
}

func resolveRuntimeSettings(flags serveFlags, visited map[string]bool, cfg config.Config, getenv func(string) string) (runtimeSettings, error) {
	rt := runtimeSettings{
		Storage:         "sqlite",
		DataDir:         config.DefaultDataDir,
		ShutdownTimeout: config.DefaultShutdownTimeout,
	}

	if cfg.Storage != nil {
		switch {
		case cfg.Storage.Memory != nil:
			rt.Storage = "memory"
		case cfg.Storage.S3 != nil:
			rt.Storage = "s3"
		case cfg.Storage.SQLite != nil && cfg.Storage.SQLite.Dir != "":
			rt.DataDir = cfg.Storage.SQLite.Dir
		}
	}
	if visited["storage"] {
		switch flags.storage {
		case "sqlite", "memory", "s3":
			rt.Storage = flags.storage
		default:
			return runtimeSettings{}, fmt.Errorf("unsupported -storage %q (want sqlite, memory, or s3)", flags.storage)
		}
	}
	if visited["data"] {
		rt.DataDir = flags.dataDir
	}
	if rt.Storage == "sqlite" && strings.TrimSpace(rt.DataDir) == "" {
		return runtimeSettings{}, errors.New("sqlite data directory must not be empty")
	}
	if rt.Storage == "s3" {
		if cfg.Storage == nil || cfg.Storage.S3 == nil {
			return runtimeSettings{}, errors.New("storage s3 requires storage.s3 configuration in -config YAML")
		}
		resolvedS3, err := cfg.Storage.S3.Resolve(getenv)
		if err != nil {
			return runtimeSettings{}, err
		}
		rt.S3 = resolvedS3
	}

	if cfg.Server != nil {
		if d, err := cfg.Server.ParsedShutdownTimeout(); err != nil {
			return runtimeSettings{}, err
		} else if d > 0 {
			rt.ShutdownTimeout = d
		}
	}
	if visited["shutdown-timeout"] {
		rt.ShutdownTimeout = flags.shutdownTimeout
	}
	if err := server.ValidateTimeout(rt.ShutdownTimeout); err != nil {
		return runtimeSettings{}, err
	}

	var err error
	rt.UIEnabled, rt.UIAllowManage, rt.UISessionTTL, err = cfg.UI.Resolve(flags.uiEnabled, visited["ui"], flags.uiAllowManage, visited["ui-allow-manage"])
	if err != nil {
		return runtimeSettings{}, err
	}

	if cfg.Server != nil && cfg.Server.Tailscale != nil {
		tsCfg := cfg.Server.Tailscale
		tsOpts := &tailscale.ServerOptions{
			Hostname:   config.DefaultTailscaleHostname,
			ControlURL: tsCfg.ControlURL,
			Ephemeral:  tsCfg.Ephemeral,
			TLS:        true,
		}
		if rt.Storage == "sqlite" {
			tsOpts.StateDir = filepath.Join(rt.DataDir, "tsnet")
		} else {
			tsOpts.StateDir = "./tsnet"
		}
		if tsCfg.Hostname != "" {
			tsOpts.Hostname = tsCfg.Hostname
		}
		if tsCfg.StateDir != "" {
			tsOpts.StateDir = tsCfg.StateDir
		}
		if tsCfg.TLS != nil {
			tsOpts.TLS = *tsCfg.TLS
		}
		if tsCfg.Listen != "" {
			tsOpts.Listen = tsCfg.Listen
		}
		if visited["listen"] {
			tsOpts.Listen = flags.listen
		}
		if tsOpts.Listen == "" {
			if tsOpts.TLS {
				tsOpts.Listen = config.DefaultTailscaleListenTLS
			} else {
				tsOpts.Listen = config.DefaultTailscaleListenPlain
			}
		}
		if err := config.ValidateTailscaleHostname(tsOpts.Hostname); err != nil {
			return runtimeSettings{}, fmt.Errorf("server.tailscale: %w", err)
		}
		if strings.TrimSpace(tsOpts.StateDir) == "" {
			return runtimeSettings{}, errors.New("server.tailscale: state_dir must not be empty")
		}
		if err := config.ValidateListenAddress(tsOpts.Listen); err != nil {
			return runtimeSettings{}, fmt.Errorf("server.tailscale: %w", err)
		}
		if tsCfg.AuthKeyFile != "" {
			key, err := tailscale.ReadAuthKeyFile(tsCfg.AuthKeyFile)
			if err != nil {
				return runtimeSettings{}, err
			}
			tsOpts.AuthKey = key
		} else if getenv != nil {
			tsOpts.AuthKey = getenv("TS_AUTHKEY")
		}
		rt.Tailscale = tsOpts

		if cfg.Auth != nil && cfg.Auth.Tailscale != nil {
			rt.EnforceTSCaps = true
			rt.TailscaleCapKey = cfg.Auth.Tailscale.Capability
			if rt.TailscaleCapKey == "" {
				rt.TailscaleCapKey = config.DefaultTailscaleCapability
			}
		}
	} else {
		rt.HTTPListen = config.DefaultHTTPListen
		if cfg.Server != nil && cfg.Server.HTTP != nil && cfg.Server.HTTP.Listen != "" {
			rt.HTTPListen = cfg.Server.HTTP.Listen
		}
		if visited["listen"] {
			rt.HTTPListen = flags.listen
		}
		if err := config.ValidateListenAddress(rt.HTTPListen); err != nil {
			return runtimeSettings{}, fmt.Errorf("server.http: %w", err)
		}
	}

	return rt, nil
}

func runServe(args []string, stderr io.Writer) error {
	flags, visited, err := parseServeFlags(args, stderr)
	if err != nil {
		return err
	}
	cfg, err := config.Load(flags.configFile)
	if err != nil {
		return err
	}
	rt, err := resolveRuntimeSettings(flags, visited, cfg, os.Getenv)
	if err != nil {
		return err
	}

	basicAuth, err := cfg.BasicAuthenticator()
	if err != nil {
		return err
	}

	registry, closeBackends, err := openRegistry(rt, cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if rt.Tailscale != nil {
		node, err := tailscale.Start(ctx, *rt.Tailscale, slog.Default())
		if err != nil {
			return errors.Join(err, closeBackends())
		}

		srvOpts := &server.Options{}
		servedRegistry := registry

		if basicAuth != nil {
			srvOpts.Authorizer = basicAuth
			if rt.UIEnabled {
				srvOpts.UIHandler = buildBasicUIHandler(servedRegistry, rt.UIAllowManage, rt.UISessionTTL, basicAuth)
			}
		} else {
			tsAuth, err := tailscale.NewAuthorizer(node.LocalClient, rt.TailscaleCapKey, rt.EnforceTSCaps, slog.Default())
			if err != nil {
				return errors.Join(err, node.Close(), closeBackends())
			}
			servedRegistry = tsAuth.Wrap(registry)
			if rt.UIEnabled {
				uiHandler := ociui.NewWithOptions(servedRegistry, &ociui.Options{
					AllowManage: rt.UIAllowManage,
				})
				srvOpts.UIHandler = tsAuth.WrapUI(uiHandler)
			}
		}

		if err := server.Serve(ctx, node.Listener, servedRegistry, rt.ShutdownTimeout, srvOpts); err != nil {
			// main exits on failure. Do not close SQLite pools underneath handlers
			// still unwinding after a forced shutdown.
			return errors.Join(err, node.Close())
		}
		return errors.Join(node.Close(), closeBackends())
	}

	srvOpts := &server.Options{}
	if basicAuth != nil {
		srvOpts.Authorizer = basicAuth
	}
	if rt.UIEnabled {
		srvOpts.UIHandler = buildBasicUIHandler(registry, rt.UIAllowManage, rt.UISessionTTL, basicAuth)
	}

	if err := server.RunWithOptions(ctx, rt.HTTPListen, registry, rt.ShutdownTimeout, srvOpts); err != nil {
		// main exits on failure. In particular, do not close the SQLite pool
		// underneath handlers still unwinding after a forced shutdown.
		return err
	}
	return closeBackends()
}

func openRegistry(rt runtimeSettings, cfg config.Config) (oci.Registry, func() error, error) {
	switch rt.Storage {
	case "memory":
		registry, err := cfg.Wrap(ocimem.New(), func(string) (oci.Registry, error) {
			return ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}), nil
		})
		if err != nil {
			return nil, nil, err
		}
		return registry, func() error { return nil }, nil

	case "s3":
		bucket, err := rt.S3.OpenBucket()
		if err != nil {
			return nil, nil, err
		}
		backend, err := rt.S3.OpenRegistry(bucket, rt.S3.Prefix, false)
		if err != nil {
			return nil, nil, fmt.Errorf("storage.s3: %w", err)
		}
		registry, err := cfg.Wrap(backend, func(namespace string) (oci.Registry, error) {
			return rt.S3.OpenRegistry(bucket, rt.S3.CachePrefix(namespace), true)
		})
		if err != nil {
			return nil, nil, err
		}
		return registry, func() error { return nil }, nil
	}

	backend, err := ocisqlite.New(rt.DataDir, nil)
	if err != nil {
		return nil, nil, err
	}
	backends := []*ocisqlite.Registry{backend}
	closeBackends := func() error {
		var err error
		for _, b := range backends {
			err = errors.Join(err, b.Close())
		}
		return err
	}

	registry, err := cfg.Wrap(backend, func(namespace string) (oci.Registry, error) {
		cache, err := ocisqlite.New(filepath.Join(rt.DataDir, "caches", namespace), &ocisqlite.Options{AllowSparseManifests: true})
		if err != nil {
			return nil, err
		}
		backends = append(backends, cache)
		return cache, nil
	})
	if err != nil {
		return nil, nil, errors.Join(err, closeBackends())
	}
	return registry, closeBackends, nil
}

func buildBasicUIHandler(registry oci.Registry, allowManage bool, sessionTTL time.Duration, authenticator *auth.BasicAuthenticator) http.Handler {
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
