package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/server"
	"github.com/ohseeeye/cairn/internal/tailscale"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ocimiddleware"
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
	if cfg.Sync != nil {
		_, err = fmt.Fprintf(stdout, "config valid (storage=%s, server=%s, auth=%s, ui=%t, upstreams=%d, sync=%s)\n",
			storage, listener, authMode, cfg.UI.IsEnabled(), len(cfg.Upstreams), cfg.Sync.Role)
		return err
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

type syncRuntimeSettings struct {
	Role                string // "primary" or "edge"
	PrimaryListen       string
	PrimaryTLS          bool
	PrimaryCapKey       string
	EdgePrimaryTag      string
	EdgePrimaryHost     string
	EdgePrimaryPort     int
	EdgePrimaryTLS      bool
	EdgeTagTTL          time.Duration
	EdgeFallbackOnError bool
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
	TailscaleNode   *tailscale.NodeOptions
	TSClientListen  string
	TSClientTLS     bool
	TailscaleCapKey string
	EnforceTSCaps   bool
	Sync            *syncRuntimeSettings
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

	if cfg.Tailscale != nil {
		tsCfg := cfg.Tailscale
		nodeOpts := &tailscale.NodeOptions{
			Hostname:   config.DefaultTailscaleHostname,
			ControlURL: tsCfg.ControlURL,
			Ephemeral:  tsCfg.Ephemeral,
		}
		if rt.Storage == "sqlite" {
			nodeOpts.StateDir = filepath.Join(rt.DataDir, "tsnet")
		} else {
			nodeOpts.StateDir = "./tsnet"
		}
		if tsCfg.Hostname != "" {
			nodeOpts.Hostname = tsCfg.Hostname
		}
		if tsCfg.StateDir != "" {
			nodeOpts.StateDir = tsCfg.StateDir
		}
		if err := config.ValidateTailscaleHostname(nodeOpts.Hostname); err != nil {
			return runtimeSettings{}, fmt.Errorf("tailscale: %w", err)
		}
		if strings.TrimSpace(nodeOpts.StateDir) == "" {
			return runtimeSettings{}, errors.New("tailscale: state_dir must not be empty")
		}
		if tsCfg.AuthKeyFile != "" {
			key, err := tailscale.ReadAuthKeyFile(tsCfg.AuthKeyFile)
			if err != nil {
				return runtimeSettings{}, err
			}
			nodeOpts.AuthKey = key
		} else if getenv != nil {
			nodeOpts.AuthKey = getenv("TS_AUTHKEY")
		}
		rt.TailscaleNode = nodeOpts
	}

	if cfg.Server != nil && cfg.Server.Tailscale != nil {
		if rt.TailscaleNode == nil {
			return runtimeSettings{}, errors.New("server.tailscale requires top-level tailscale configuration")
		}
		tsSrv := cfg.Server.Tailscale
		rt.TSClientTLS = true
		if tsSrv.TLS != nil {
			rt.TSClientTLS = *tsSrv.TLS
		}
		rt.TSClientListen = tsSrv.Listen
		if visited["listen"] {
			rt.TSClientListen = flags.listen
		}
		if rt.TSClientListen == "" {
			if rt.TSClientTLS {
				rt.TSClientListen = config.DefaultTailscaleListenTLS
			} else {
				rt.TSClientListen = config.DefaultTailscaleListenPlain
			}
		}
		if err := config.ValidateListenAddress(rt.TSClientListen); err != nil {
			return runtimeSettings{}, fmt.Errorf("server.tailscale: %w", err)
		}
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

	if cfg.Sync != nil {
		if rt.TailscaleNode == nil {
			return runtimeSettings{}, errors.New("sync requires top-level tailscale configuration")
		}
		syncRT := &syncRuntimeSettings{Role: cfg.Sync.Role}
		switch cfg.Sync.Role {
		case "primary":
			syncRT.PrimaryListen, syncRT.PrimaryTLS, syncRT.PrimaryCapKey = cfg.Sync.ResolvedPrimaryListen()
			if rt.TSClientListen != "" {
				_, clientPort, err1 := net.SplitHostPort(rt.TSClientListen)
				_, syncPort, err2 := net.SplitHostPort(syncRT.PrimaryListen)
				if err1 == nil && err2 == nil && clientPort == syncPort {
					return runtimeSettings{}, fmt.Errorf("sync.tailscale.listen %q collides with server.tailscale.listen %q", syncRT.PrimaryListen, rt.TSClientListen)
				}
			}
		case "edge":
			if cfg.Sync.Primary == nil {
				return runtimeSettings{}, errors.New("sync: role edge requires sync.primary")
			}
			syncRT.EdgePrimaryTag, syncRT.EdgePrimaryHost, syncRT.EdgePrimaryPort = cfg.Sync.Primary.ResolvedPrimaryTarget()
			syncRT.EdgePrimaryTLS = cfg.Sync.Primary.TLS
			tagTTL, err := cfg.Sync.ParsedTagTTL()
			if err != nil {
				return runtimeSettings{}, fmt.Errorf("sync: %w", err)
			}
			syncRT.EdgeTagTTL = tagTTL
			syncRT.EdgeFallbackOnError = cfg.Sync.FallbackTagsOnError
			// Edge nodes are strictly read-only caches.
			rt.UIAllowManage = false
		default:
			return runtimeSettings{}, fmt.Errorf("sync: unsupported role %q", cfg.Sync.Role)
		}
		rt.Sync = syncRT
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var tsNode *tailscale.Node
	if rt.TailscaleNode != nil {
		tsNode, err = tailscale.Start(ctx, *rt.TailscaleNode, slog.Default())
		if err != nil {
			return err
		}
	}

	var coreRegistry oci.Registry
	var closeBackends func() error
	if rt.Sync != nil && rt.Sync.Role == "edge" {
		coreRegistry, closeBackends, err = openEdgeRegistry(rt, tsNode)
	} else {
		coreRegistry, closeBackends, err = openRegistry(rt, cfg)
	}
	if err != nil {
		return errors.Join(err, tsNode.Close())
	}

	// Build client-facing registry and server options.
	clientRegistry := coreRegistry
	clientOpts := &server.Options{}
	var clientListener net.Listener

	if rt.TSClientListen != "" {
		clientListener, err = tsNode.Listen(rt.TSClientListen, rt.TSClientTLS)
		if err != nil {
			return errors.Join(fmt.Errorf("tsnet client listen: %w", err), tsNode.Close(), closeBackends())
		}
		if basicAuth != nil {
			clientOpts.Authorizer = basicAuth
			if rt.UIEnabled {
				clientOpts.UIHandler = buildBasicUIHandler(clientRegistry, rt.UIAllowManage, rt.UISessionTTL, basicAuth)
			}
		} else {
			tsAuth, err := tailscale.NewAuthorizer(tsNode.LocalClient, rt.TailscaleCapKey, rt.EnforceTSCaps, slog.Default())
			if err != nil {
				return errors.Join(err, clientListener.Close(), tsNode.Close(), closeBackends())
			}
			clientRegistry = tsAuth.Wrap(coreRegistry)
			if rt.UIEnabled {
				uiHandler := ociui.NewWithOptions(clientRegistry, &ociui.Options{
					AllowManage: rt.UIAllowManage,
				})
				clientOpts.UIHandler = tsAuth.WrapUI(uiHandler)
			}
		}
	} else {
		if basicAuth != nil {
			clientOpts.Authorizer = basicAuth
		}
		if rt.UIEnabled {
			clientOpts.UIHandler = buildBasicUIHandler(clientRegistry, rt.UIAllowManage, rt.UISessionTTL, basicAuth)
		}
	}

	// Build Primary internal Tailscale sync listener when sync.role == primary.
	var syncListener net.Listener
	var syncRegistry oci.Registry
	if rt.Sync != nil && rt.Sync.Role == "primary" {
		syncAuth, err := tailscale.NewSyncAuthorizer(tsNode.LocalClient, rt.Sync.PrimaryCapKey, slog.Default())
		if err != nil {
			if clientListener != nil {
				_ = clientListener.Close()
			}
			return errors.Join(err, tsNode.Close(), closeBackends())
		}
		syncListener, err = tsNode.Listen(rt.Sync.PrimaryListen, rt.Sync.PrimaryTLS)
		if err != nil {
			if clientListener != nil {
				_ = clientListener.Close()
			}
			return errors.Join(fmt.Errorf("tsnet sync listen: %w", err), tsNode.Close(), closeBackends())
		}
		syncRegistry = syncAuth.Wrap(coreRegistry)
		slog.Info("cairn sync listener ready", "address", syncListener.Addr().String(), "tls", rt.Sync.PrimaryTLS, "capability", rt.Sync.PrimaryCapKey)
	}

	srvCtx, cancelSrvs := context.WithCancel(ctx)
	defer cancelSrvs()

	serveClient := func() error {
		if clientListener != nil {
			return server.Serve(srvCtx, clientListener, clientRegistry, rt.ShutdownTimeout, clientOpts)
		}
		return server.RunWithOptions(srvCtx, rt.HTTPListen, clientRegistry, rt.ShutdownTimeout, clientOpts)
	}

	var runErr error
	if syncListener == nil {
		runErr = serveClient()
	} else {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := serveClient(); err != nil {
				errs[0] = err
				cancelSrvs()
			}
		}()
		go func() {
			defer wg.Done()
			if err := server.Serve(srvCtx, syncListener, syncRegistry, rt.ShutdownTimeout, nil); err != nil {
				errs[1] = fmt.Errorf("sync server: %w", err)
				cancelSrvs()
			}
		}()
		wg.Wait()
		runErr = errors.Join(errs[0], errs[1])
	}

	if runErr != nil {
		// main exits on failure. Do not close SQLite pools underneath handlers
		// still unwinding after a forced shutdown.
		return errors.Join(runErr, tsNode.Close())
	}
	return errors.Join(tsNode.Close(), closeBackends())
}

func openStorageBackend(rt runtimeSettings, allowSparse bool) (oci.Registry, func() error, error) {
	switch rt.Storage {
	case "memory":
		return ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: allowSparse}), func() error { return nil }, nil

	case "s3":
		bucket, err := rt.S3.OpenBucket()
		if err != nil {
			return nil, nil, err
		}
		backend, err := rt.S3.OpenRegistry(bucket, rt.S3.Prefix, allowSparse)
		if err != nil {
			return nil, nil, fmt.Errorf("storage.s3: %w", err)
		}
		return backend, func() error { return nil }, nil
	}

	var opts *ocisqlite.Options
	if allowSparse {
		opts = &ocisqlite.Options{AllowSparseManifests: true}
	}
	backend, err := ocisqlite.New(rt.DataDir, opts)
	if err != nil {
		return nil, nil, err
	}
	return backend, backend.Close, nil
}

func openEdgeRegistry(rt runtimeSettings, tsNode *tailscale.Node) (oci.Registry, func() error, error) {
	cacheBackend, closeCache, err := openStorageBackend(rt, true)
	if err != nil {
		return nil, nil, err
	}

	var primary oci.Registry
	if rt.Sync.EdgePrimaryTag != "" {
		peerPool, err := tailscale.NewPeerPool(tsNode.LocalClient, tailscale.PeerPoolOptions{
			Tag:         rt.Sync.EdgePrimaryTag,
			Port:        rt.Sync.EdgePrimaryPort,
			TLS:         rt.Sync.EdgePrimaryTLS,
			DialContext: tsNode.DialContext,
			Logger:      slog.Default(),
		})
		if err != nil {
			return nil, nil, errors.Join(err, closeCache())
		}
		primary, err = ocimiddleware.Pool(peerPool.Peers, &ocimiddleware.PoolOptions{
			OnFailover: func(err error) {
				peerPool.Invalidate()
				slog.Warn("sync primary failover", "tag", rt.Sync.EdgePrimaryTag, "error", err)
			},
		})
		if err != nil {
			return nil, nil, errors.Join(err, closeCache())
		}
	} else {
		primary, err = tailscale.NewStaticPrimaryClient(rt.Sync.EdgePrimaryHost, rt.Sync.EdgePrimaryTLS, tsNode.DialContext)
		if err != nil {
			return nil, nil, errors.Join(err, closeCache())
		}
	}

	cached, err := ocimiddleware.Cache(primary, cacheBackend, &ocimiddleware.CacheOptions{
		TagTTL:              rt.Sync.EdgeTagTTL,
		FallbackTagsOnError: rt.Sync.EdgeFallbackOnError,
		OnError: func(err error) {
			slog.Warn("edge cache", "error", err)
		},
	})
	if err != nil {
		return nil, nil, errors.Join(err, closeCache())
	}
	return ocimiddleware.ReadOnly(cached), closeCache, nil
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
