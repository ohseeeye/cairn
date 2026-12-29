package main

import (
	"context"
	_ "embed"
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
	"sync"
	"syscall"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/mirror"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/apt"
	"github.com/ohseeeye/cairn/internal/packages/cargo"
	"github.com/ohseeeye/cairn/internal/packages/composer"
	"github.com/ohseeeye/cairn/internal/packages/generic"
	"github.com/ohseeeye/cairn/internal/packages/gomod"
	"github.com/ohseeeye/cairn/internal/packages/maven"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/packages/nuget"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/cairn/internal/packages/rubygems"
	"github.com/ohseeeye/cairn/internal/server"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

//go:embed assets/logo.svg
var cairnLogoSVG []byte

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
		case "generate-token":
			return auth.RunGenerateToken(args[1:], stdout, stderr)
		case "generate-apt-key":
			return apt.RunGenerateKey(args[1:], stdout, stderr)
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
	authMode := cfg.Auth.Mode()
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
	ExternalURL     string
	UIEnabled       bool
	UIAllowManage   bool
	UISessionTTL    time.Duration
	HTTPListen      string
	GCEnabled       bool
	GCInterval      time.Duration
	GCGracePeriod   time.Duration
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
		rt.ExternalURL = cfg.Server.ExternalURL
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

	var gcCfg *config.GCConfig
	if cfg.Storage != nil {
		gcCfg = cfg.Storage.GC
	}
	rt.GCEnabled = gcCfg.IsEnabled()
	rt.GCInterval, err = gcCfg.ParsedInterval()
	if err != nil {
		return runtimeSettings{}, fmt.Errorf("storage.gc: %w", err)
	}
	rt.GCGracePeriod, err = gcCfg.ParsedGracePeriod()
	if err != nil {
		return runtimeSettings{}, fmt.Errorf("storage.gc: %w", err)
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

	st, err := openRegistry(rt, cfg)
	if err != nil {
		return err
	}
	if basicAuth != nil && st.labels != nil {
		basicAuth.SetLabelLookup(st.labels.LookupLabels)
	}

	pkgRouter, err := buildPackageRouter(cfg, rt, st.registry, st.catalog, st.manifests, st.labels, st.newCache, basicAuth)
	if err != nil {
		return errors.Join(err, st.closeBackends())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var gcRunner *storage.GCRunner
	var mirrorRunner *mirror.OCIRunner
	var bgWG sync.WaitGroup
	if rt.GCEnabled && st.gc != nil {
		gcRunner = storage.NewGCRunner(st.gc, rt.GCInterval, storage.GCOptions{
			GracePeriod: rt.GCGracePeriod,
		}, slog.Default())
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			_ = gcRunner.Run(ctx)
		}()
	}
	ociMirrors, err := cfg.BuildOCIMirrors()
	if err != nil {
		stop()
		bgWG.Wait()
		return errors.Join(err, st.closeBackends())
	}
	if len(ociMirrors) > 0 {
		mirrorRunner = mirror.NewOCIRunner(st.localRaw, st.labels, ociMirrors, slog.Default())
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			_ = mirrorRunner.Run(ctx)
		}()
	}

	srvOpts := &server.Options{
		PackagesHandler: pkgRouter,
		ReadyCheck:      st.readyCheck,
	}
	var gitCfg *config.GitConfig
	if cfg.Packages != nil {
		gitCfg = cfg.Packages.Git
	}
	if gitCfg.IsEnabled() {
		srvOpts.GitHandler = gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
			Registry:    st.registry,
			Auth:        basicAuth,
			ExternalURL: rt.ExternalURL,
			Logger:      slog.Default(),
		})
	}
	if basicAuth != nil {
		srvOpts.Authorizer = basicAuth
	}
	if rt.UIEnabled {
		uiHandler, err := buildUIHandler(cfg, rt, st.registry, st.catalog, st.manifests, st.labels, basicAuth, gcRunner, mirrorRunner)
		if err != nil {
			stop()
			bgWG.Wait()
			return errors.Join(err, st.closeBackends())
		}
		srvOpts.UIHandler = uiHandler
	}

	if err := server.RunWithOptions(ctx, rt.HTTPListen, st.registry, rt.ShutdownTimeout, srvOpts); err != nil {
		// main exits on failure. In particular, do not close the SQLite pool
		// underneath handlers still unwinding after a forced shutdown.
		stop()
		return err
	}
	stop()
	bgWG.Wait()
	return st.closeBackends()
}

func buildPackageRouter(
	cfg config.Config,
	rt runtimeSettings,
	registry oci.Registry,
	catalog storage.CatalogSearch,
	manifests storage.ManifestSearch,
	labels *storage.CachedLabelStore,
	newCache config.CacheFactory,
	basicAuth *auth.BasicAuthenticator,
) (*packages.Router, error) {
	var modules []packages.Module
	var goCfg, npmCfg, pypiCfg, cargoCfg, nugetCfg, composerCfg, mavenCfg, rubygemsCfg *config.PackageEcosystemConfig
	var genericCfg *config.GenericConfig
	var aptCfg *config.APTConfig
	if cfg.Packages != nil {
		goCfg = cfg.Packages.Go
		npmCfg = cfg.Packages.NPM
		pypiCfg = cfg.Packages.PyPI
		cargoCfg = cfg.Packages.Cargo
		nugetCfg = cfg.Packages.NuGet
		composerCfg = cfg.Packages.Composer
		mavenCfg = cfg.Packages.Maven
		rubygemsCfg = cfg.Packages.RubyGems
		genericCfg = cfg.Packages.Generic
		aptCfg = cfg.Packages.APT
	}
	if goCfg.IsEnabled() {
		var goUpstreams []*packages.Upstream
		if goCfg != nil && len(goCfg.Upstreams) > 0 {
			var err error
			goUpstreams, err = packages.OpenUpstreams(gomod.ModuleName, goCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, gomod.NewWithOptions(&gomod.Options{Upstreams: goUpstreams}))
	}
	if npmCfg.IsEnabled() {
		var npmUpstreams []*packages.Upstream
		if npmCfg != nil && len(npmCfg.Upstreams) > 0 {
			var err error
			npmUpstreams, err = packages.OpenUpstreams(npm.ModuleName, npmCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, npm.NewWithOptions(&npm.Options{Upstreams: npmUpstreams}))
	}
	if pypiCfg.IsEnabled() {
		var pypiUpstreams []*packages.Upstream
		if pypiCfg != nil && len(pypiCfg.Upstreams) > 0 {
			var err error
			pypiUpstreams, err = packages.OpenUpstreams(pypi.ModuleName, pypiCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, pypi.NewWithOptions(&pypi.Options{Upstreams: pypiUpstreams}))
	}
	if cargoCfg.IsEnabled() {
		var cargoUpstreams []*packages.Upstream
		if cargoCfg != nil && len(cargoCfg.Upstreams) > 0 {
			var err error
			cargoUpstreams, err = packages.OpenUpstreams(cargo.ModuleName, cargoCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, cargo.NewWithOptions(&cargo.Options{Upstreams: cargoUpstreams}))
	}
	if nugetCfg.IsEnabled() {
		var nugetUpstreams []*packages.Upstream
		if nugetCfg != nil && len(nugetCfg.Upstreams) > 0 {
			var err error
			nugetUpstreams, err = packages.OpenUpstreams(nuget.ModuleName, nugetCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, nuget.NewWithOptions(&nuget.Options{Upstreams: nugetUpstreams}))
	}
	if composerCfg.IsEnabled() {
		var composerUpstreams []*packages.Upstream
		if composerCfg != nil && len(composerCfg.Upstreams) > 0 {
			var err error
			composerUpstreams, err = packages.OpenUpstreams(composer.ModuleName, composerCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, composer.NewWithOptions(&composer.Options{Upstreams: composerUpstreams}))
	}
	if mavenCfg.IsEnabled() {
		var mavenUpstreams []*packages.Upstream
		if mavenCfg != nil && len(mavenCfg.Upstreams) > 0 {
			var err error
			mavenUpstreams, err = packages.OpenUpstreams(maven.ModuleName, mavenCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, maven.NewWithOptions(&maven.Options{Upstreams: mavenUpstreams}))
	}
	if rubygemsCfg.IsEnabled() {
		var rubygemsUpstreams []*packages.Upstream
		if rubygemsCfg != nil && len(rubygemsCfg.Upstreams) > 0 {
			var err error
			rubygemsUpstreams, err = packages.OpenUpstreams(rubygems.ModuleName, rubygemsCfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, rubygems.NewWithOptions(&rubygems.Options{Upstreams: rubygemsUpstreams}))
	}
	if genericCfg.IsEnabled() {
		modules = append(modules, generic.New())
	}
	if aptCfg.IsEnabled() {
		aptSigner, err := resolveAPTSigner(aptCfg, rt)
		if err != nil {
			return nil, fmt.Errorf("packages.apt: %w", err)
		}
		aptOpts := &apt.Options{Signer: aptSigner}
		if aptCfg != nil {
			aptOpts.Origin = aptCfg.Origin
			aptOpts.Label = aptCfg.Label
		}
		modules = append(modules, apt.NewWithOptions(aptOpts))
	}
	return packages.NewRouter(packages.Deps{
		Registry:    registry,
		Catalog:     catalog,
		Manifests:   manifests,
		Labels:      labels,
		Auth:        basicAuth,
		ExternalURL: rt.ExternalURL,
		Logger:      slog.Default(),
	}, modules...)
}

func resolveAPTSigner(aptCfg *config.APTConfig, rt runtimeSettings) (*apt.Signer, error) {
	if aptCfg != nil && aptCfg.SigningKeyFile != "" {
		return apt.LoadSignerFromFile(aptCfg.SigningKeyFile)
	}
	if rt.Storage == "sqlite" && rt.DataDir != "" {
		return apt.LoadOrCreateSigner(filepath.Join(rt.DataDir, "apt-signing-key.asc"))
	}
	if rt.Storage == "s3" {
		slog.Warn("packages.apt.signing_key_file is unset with S3 storage; generating ephemeral per-instance APT signing key")
	}
	signer, _, err := apt.GenerateSigner("", "")
	return signer, err
}

type openedStorage struct {
	registry      oci.Registry
	localRaw      oci.Registry
	catalog       storage.CatalogSearch
	manifests     storage.ManifestSearch
	labels        *storage.CachedLabelStore
	gc            storage.GarbageCollector
	newCache      config.CacheFactory
	readyCheck    func(context.Context) error
	closeBackends func() error
}

func openRegistry(rt runtimeSettings, cfg config.Config) (openedStorage, error) {
	switch rt.Storage {
	case "memory":
		raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
		labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
		if err != nil {
			return openedStorage{}, err
		}
		hosted := storage.NewHostedRegistry(raw, labels)
		newCache := func(namespace string) (oci.Registry, error) {
			name, id := storage.ParseUpstreamCacheNamespace(namespace)
			return storage.NewCacheRegistry(raw, labels, name, id), nil
		}
		registry, err := cfg.Wrap(hosted, newCache)
		if err != nil {
			return openedStorage{}, err
		}
		return openedStorage{
			registry:      registry,
			localRaw:      raw,
			labels:        labels,
			newCache:      newCache,
			closeBackends: func() error { return nil },
		}, nil

	case "s3":
		bucket, err := rt.S3.OpenBucket()
		if err != nil {
			return openedStorage{}, err
		}
		rawHosted, err := rt.S3.OpenRegistry(bucket, rt.S3.Prefix, false)
		if err != nil {
			return openedStorage{}, fmt.Errorf("storage.s3: %w", err)
		}
		rawSparse, err := rt.S3.OpenRegistry(bucket, rt.S3.Prefix, true)
		if err != nil {
			return openedStorage{}, fmt.Errorf("storage.s3: %w", err)
		}
		labels := storage.NewLazyCachedLabelStore(storage.NewOCILabelStore(rawHosted), 5*time.Second)
		hosted := storage.NewHostedRegistry(rawHosted, labels)
		newCache := func(namespace string) (oci.Registry, error) {
			name, id := storage.ParseUpstreamCacheNamespace(namespace)
			return storage.NewCacheRegistry(rawSparse, labels, name, id), nil
		}
		registry, err := cfg.Wrap(hosted, newCache)
		if err != nil {
			return openedStorage{}, err
		}
		return openedStorage{
			registry:      registry,
			localRaw:      rawHosted,
			labels:        labels,
			newCache:      newCache,
			closeBackends: func() error { return nil },
		}, nil
	}

	backend, err := sqlite.New(rt.DataDir, nil)
	if err != nil {
		return openedStorage{}, err
	}
	labels, err := storage.NewCachedLabelStore(backend, 0)
	if err != nil {
		return openedStorage{}, errors.Join(err, backend.Close())
	}
	hosted := storage.NewHostedRegistry(backend, labels)
	sparse := backend.SparseView()
	newCache := func(namespace string) (oci.Registry, error) {
		name, id := storage.ParseUpstreamCacheNamespace(namespace)
		return storage.NewCacheRegistry(sparse, labels, name, id), nil
	}
	registry, err := cfg.Wrap(hosted, newCache)
	if err != nil {
		return openedStorage{}, errors.Join(err, backend.Close())
	}
	return openedStorage{
		registry:      registry,
		localRaw:      backend,
		catalog:       backend,
		manifests:     backend,
		labels:        labels,
		gc:            backend,
		newCache:      newCache,
		readyCheck:    backend.Ping,
		closeBackends: backend.Close,
	}, nil
}

func buildUIHandler(
	cfg config.Config,
	rt runtimeSettings,
	registry oci.Registry,
	catalog storage.CatalogSearch,
	manifests storage.ManifestSearch,
	labels *storage.CachedLabelStore,
	authenticator *auth.BasicAuthenticator,
	gcRunner *storage.GCRunner,
	mirrorRunner *mirror.OCIRunner,
) (http.Handler, error) {
	return ui.New(ui.Options{
		Registry:     registry,
		Catalog:      catalog,
		Manifests:    manifests,
		Labels:       labels,
		Auth:         authenticator,
		GCRunner:     gcRunner,
		MirrorRunner: mirrorRunner,
		AllowManage:  rt.UIAllowManage,
		SessionTTL:   rt.UISessionTTL,
		ExternalURL:  rt.ExternalURL,
		LogoSVG:      cairnLogoSVG,
		Status:       buildUIStatusInfo(cfg, rt, authenticator),
	})
}

func buildUIStatusInfo(cfg config.Config, rt runtimeSettings, authenticator *auth.BasicAuthenticator) ui.StatusInfo {
	authMode := cfg.Auth.Mode()
	anonPull := authenticator != nil && authenticator.AllowsAnonymousPull()

	var ociUpstreams []ui.UpstreamStatus
	for _, u := range cfg.Upstreams {
		ociUpstreams = append(ociUpstreams, ui.UpstreamStatus{
			Name:            u.Name,
			Target:          u.Host,
			Match:           append([]string(nil), u.Match...),
			FallbackOnError: u.FallbackTagsOnError,
		})
	}

	var goCfg, npmCfg, pypiCfg, cargoCfg, nugetCfg, composerCfg, mavenCfg, rubygemsCfg *config.PackageEcosystemConfig
	var genericCfg *config.GenericConfig
	var aptCfg *config.APTConfig
	var gitCfg *config.GitConfig
	if cfg.Packages != nil {
		goCfg = cfg.Packages.Go
		npmCfg = cfg.Packages.NPM
		pypiCfg = cfg.Packages.PyPI
		cargoCfg = cfg.Packages.Cargo
		nugetCfg = cfg.Packages.NuGet
		composerCfg = cfg.Packages.Composer
		mavenCfg = cfg.Packages.Maven
		rubygemsCfg = cfg.Packages.RubyGems
		genericCfg = cfg.Packages.Generic
		aptCfg = cfg.Packages.APT
		gitCfg = cfg.Packages.Git
	}

	toEco := func(name, display, mount string, ecoCfg *config.PackageEcosystemConfig) ui.EcosystemStatus {
		st := ui.EcosystemStatus{
			Name:        name,
			DisplayName: display,
			MountPath:   mount,
			Enabled:     ecoCfg.IsEnabled(),
		}
		if ecoCfg != nil {
			for _, u := range ecoCfg.Upstreams {
				st.Upstreams = append(st.Upstreams, ui.UpstreamStatus{
					Name:            u.Name,
					Target:          u.URL,
					Match:           u.EffectiveMatch(),
					Exclude:         append([]string(nil), u.Exclude...),
					IndexTTL:        u.IndexTTL,
					FallbackOnError: u.FallbackOnError,
				})
			}
		}
		return st
	}

	return ui.StatusInfo{
		Storage:       rt.Storage,
		AuthMode:      authMode,
		AnonymousPull: anonPull,
		AllowManage:   rt.UIAllowManage,
		ExternalURL:   rt.ExternalURL,
		OCIUpstreams:  ociUpstreams,
		Ecosystems: []ui.EcosystemStatus{
			{Name: "git", DisplayName: "Git", MountPath: "/git", Enabled: gitCfg.IsEnabled()},
			toEco("go", "Go", "/pkg/go", goCfg),
			toEco("npm", "npm", "/pkg/npm", npmCfg),
			toEco("pypi", "PyPI", "/pkg/pypi", pypiCfg),
			toEco("cargo", "Cargo", "/pkg/cargo", cargoCfg),
			toEco("nuget", "NuGet", "/pkg/nuget", nugetCfg),
			toEco("composer", "Composer", "/pkg/composer", composerCfg),
			toEco("maven", "Maven", "/pkg/maven", mavenCfg),
			toEco("rubygems", "RubyGems", "/pkg/rubygems", rubygemsCfg),
			{Name: "generic", DisplayName: "Generic", MountPath: "/pkg/generic", Enabled: genericCfg.IsEnabled()},
			{Name: "apt", DisplayName: "APT", MountPath: "/pkg/apt", Enabled: aptCfg.IsEnabled()},
		},
	}
}
