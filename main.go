package main

import (
	"context"
	_ "embed"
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
	"github.com/ohseeeye/cairn/internal/ci"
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
	"github.com/ohseeeye/cairn/internal/storage/postgres"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociserver"
	pail "github.com/ohseeeye/pail-go"
	"golang.org/x/crypto/ssh"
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
		case "version":
			return runVersion(args[1:], stdout, stderr)
		case "backup":
			return runBackup(args[1:], stdout, stderr)
		case "migrate":
			return runMigrate(args[1:], stdout, stderr)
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
		case cfg.Storage.Postgres != nil:
			storage = "postgres"
		}
	}
	listener := "http"
	authMode := cfg.Auth.Mode()
	_, err = fmt.Fprintf(stdout, "config valid (storage=%s, server=%s, auth=%s, ui=%t, upstreams=%d)\n",
		storage, listener, authMode, cfg.UI.IsEnabled(), len(cfg.Upstreams))
	return err
}

func runBackup(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFile := fs.String("config", "", "optional YAML configuration file to resolve SQLite data directory")
	dataDir := fs.String("data", config.DefaultDataDir, "SQLite data directory to back up")
	outDir := fs.String("out", "", "destination directory for the backup snapshot (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*outDir) == "" {
		return errors.New("backup requires -out <dir>")
	}
	visited := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		visited[fl.Name] = true
	})
	srcDir := *dataDir
	if *configFile != "" {
		cfg, err := config.Load(*configFile)
		if err != nil {
			return err
		}
		if cfg.Storage != nil && (cfg.Storage.Memory != nil || cfg.Storage.S3 != nil || cfg.Storage.Postgres != nil) {
			return errors.New("backup only supports the sqlite storage backend")
		}
		if !visited["data"] && cfg.Storage != nil && cfg.Storage.SQLite != nil && cfg.Storage.SQLite.Dir != "" {
			srcDir = cfg.Storage.SQLite.Dir
		}
	}
	stats, err := sqlite.Backup(context.Background(), srcDir, *outDir)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "backup complete: %s (db=%d bytes, blobs=%d files/%d bytes, keys=%d, duration=%s)\n",
		stats.OutputPath, stats.DBBytes, stats.BlobFiles, stats.BlobBytes, stats.KeyFiles, stats.Duration.Round(time.Millisecond))
	return err
}

func runMigrate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFile := fs.String("config", "", "YAML configuration file with storage.postgres configured (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *configFile == "" {
		return errors.New("migrate requires -config <file>")
	}
	cfg, err := config.Load(*configFile)
	if err != nil {
		return err
	}
	if cfg.Storage == nil || cfg.Storage.Postgres == nil {
		return errors.New("migrate requires storage.postgres configuration in -config YAML")
	}
	resolved, err := cfg.Storage.Postgres.Resolve(os.Getenv)
	if err != nil {
		return err
	}
	bucket, err := resolved.Blobs.OpenBucket()
	if err != nil {
		return err
	}
	autoMigrate := false
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	backend, err := postgres.New(ctx, resolved.DSN, bucket, &postgres.Options{
		Prefix:          resolved.Blobs.Prefix,
		PartSize:        resolved.Blobs.PartSize,
		Concurrency:     resolved.Blobs.Concurrency,
		RedirectTTL:     resolved.Blobs.RedirectTTL,
		MaxConns:        resolved.MaxConns,
		MinConns:        resolved.MinConns,
		MaxConnLifetime: resolved.MaxConnLifetime,
		MaxConnIdleTime: resolved.MaxConnIdleTime,
		AutoMigrate:     &autoMigrate,
	})
	if err != nil {
		return err
	}
	defer func() { _ = backend.Close() }()
	if err := backend.Migrate(ctx); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "postgres schema migrations complete")
	return err
}

type serveFlags struct {
	configFile      string
	storage         string
	dataDir         string
	listen          string
	sshListen       string
	shutdownTimeout time.Duration
	uiEnabled       bool
	uiAllowManage   bool
}

type runtimeSettings struct {
	Storage             string // "sqlite", "memory", "s3", or "postgres"
	DataDir             string
	SQLitePoolSize      int
	S3                  *config.ResolvedS3Config
	Postgres            *config.ResolvedPostgresConfig
	ShutdownTimeout     time.Duration
	ExternalURL         string
	UIEnabled           bool
	UIAllowManage       bool
	UISessionTTL        time.Duration
	UISessionSecretFile string
	HTTPListen          string
	SSHListen           string
	SSHHostKeyFile      string
	SSHExternalURL      string
	GCEnabled           bool
	GCInterval          time.Duration
	GCGracePeriod       time.Duration
}

func parseServeFlags(args []string, stderr io.Writer) (serveFlags, map[string]bool, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f serveFlags
	fs.StringVar(&f.configFile, "config", "", "optional YAML configuration file")
	fs.StringVar(&f.storage, "storage", "sqlite", "storage backend: sqlite, memory, s3, or postgres")
	fs.StringVar(&f.dataDir, "data", config.DefaultDataDir, "SQLite metadata and blob storage directory")
	fs.StringVar(&f.listen, "listen", config.DefaultHTTPListen, "listen address (host:port)")
	fs.StringVar(&f.sshListen, "ssh-listen", "", "optional Git SSH listen address (host:port, e.g. :2222)")
	fs.DurationVar(&f.shutdownTimeout, "shutdown-timeout", config.DefaultShutdownTimeout, "time to let active requests finish")
	fs.BoolVar(&f.uiEnabled, "ui", true, "serve Cairn's web UI alongside /v2")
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
		case cfg.Storage.Postgres != nil:
			rt.Storage = "postgres"
		case cfg.Storage.SQLite != nil:
			if cfg.Storage.SQLite.Dir != "" {
				rt.DataDir = cfg.Storage.SQLite.Dir
			}
			rt.SQLitePoolSize = cfg.Storage.SQLite.PoolSize
		}
	}
	if visited["storage"] {
		switch flags.storage {
		case "sqlite", "memory", "s3", "postgres":
			rt.Storage = flags.storage
		default:
			return runtimeSettings{}, fmt.Errorf("unsupported -storage %q (want sqlite, memory, s3, or postgres)", flags.storage)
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
	if rt.Storage == "postgres" {
		if cfg.Storage == nil || cfg.Storage.Postgres == nil {
			return runtimeSettings{}, errors.New("storage postgres requires storage.postgres configuration in -config YAML")
		}
		resolvedPG, err := cfg.Storage.Postgres.Resolve(getenv)
		if err != nil {
			return runtimeSettings{}, err
		}
		rt.Postgres = resolvedPG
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
	if cfg.UI != nil {
		rt.UISessionSecretFile = cfg.UI.SessionSecretFile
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

	if cfg.Server != nil && cfg.Server.SSH != nil {
		rt.SSHListen = cfg.Server.SSH.Listen
		rt.SSHHostKeyFile = cfg.Server.SSH.HostKeyFile
		rt.SSHExternalURL = cfg.Server.SSH.ExternalURL
	}
	if visited["ssh-listen"] {
		rt.SSHListen = flags.sshListen
	}
	if rt.SSHListen != "" {
		if err := config.ValidateListenAddress(rt.SSHListen); err != nil {
			return runtimeSettings{}, fmt.Errorf("server.ssh: %w", err)
		}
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

	requireNS := basicAuth != nil && basicAuth.RequiresNamespace()
	st, err := openRegistryWithNamespace(rt, cfg, requireNS)
	if err != nil {
		return err
	}
	if basicAuth != nil && st.labels != nil {
		basicAuth.SetLabelLookup(st.labels.LookupLabels)
	}

	var resolveSSHUser func(string) (auth.Principal, bool)
	if basicAuth != nil {
		resolveSSHUser = basicAuth.PrincipalForUser
	}
	keyCacheTTL := time.Duration(0)
	if rt.Storage == "s3" || rt.Storage == "postgres" {
		keyCacheTTL = 5 * time.Second
	}
	userKeyStore := auth.NewStorageKeyStore(st.userKeys, resolveSSHUser, keyCacheTTL)

	pkgRouter, err := buildPackageRouterWithRaw(cfg, rt, st.hosted, st.localRaw, st.catalog, st.manifests, st.labels, st.newCache, basicAuth)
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
		if st.labels != nil {
			gcRunner.SetAfterSweep(func(ctx context.Context, _ storage.GCStats) {
				_ = st.labels.Refresh(ctx)
			})
		}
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

	var ciMgr *ci.Manager
	if cfg.CI != nil && cfg.CI.Enabled {
		ciTimeout, err := cfg.CI.ParsedTimeout()
		if err != nil {
			stop()
			bgWG.Wait()
			return errors.Join(fmt.Errorf("ci: %w", err), st.closeBackends())
		}
		cairnURL := strings.TrimSpace(cfg.CI.CairnURL)
		if cairnURL == "" {
			cairnURL = strings.TrimSpace(rt.ExternalURL)
		}
		if cairnURL == "" {
			hostPort := rt.HTTPListen
			if strings.HasPrefix(hostPort, ":") {
				hostPort = "127.0.0.1" + hostPort
			} else if strings.HasPrefix(hostPort, "0.0.0.0:") {
				hostPort = "127.0.0.1:" + strings.TrimPrefix(hostPort, "0.0.0.0:")
			}
			cairnURL = "http://" + hostPort
		}
		var ociUps []ci.OCIUpstreamRule
		for _, u := range cfg.Upstreams {
			ociUps = append(ociUps, ci.OCIUpstreamRule{
				Name:  u.Name,
				Match: append([]string(nil), u.Match...),
			})
		}
		var goCfg, npmCfg, pypiCfg, cargoCfg, rubygemsCfg *config.PackageEcosystemConfig
		if cfg.Packages != nil {
			goCfg = cfg.Packages.Go
			npmCfg = cfg.Packages.NPM
			pypiCfg = cfg.Packages.PyPI
			cargoCfg = cfg.Packages.Cargo
			rubygemsCfg = cfg.Packages.RubyGems
		}
		gitStore := gitpkg.NewStore(st.hosted)
		exec := &ci.DockerExecutor{
			Runtime:  cfg.CI.EffectiveRuntime(),
			GitStore: gitStore,
			WorkRoot: cfg.CI.WorkDir,
			Network:  cfg.CI.Network,
			Cache: ci.CacheConfig{
				CairnURL:       cairnURL,
				OCIUpstreams:   ociUps,
				EnableGo:       goCfg.IsEnabled(),
				EnableNPM:      npmCfg.IsEnabled(),
				EnablePyPI:     pypiCfg.IsEnabled(),
				EnableCargo:    cargoCfg.IsEnabled(),
				EnableRubyGems: rubygemsCfg.IsEnabled(),
			},
		}
		ciMgr = ci.NewManager(ci.ManagerOptions{
			Store:       st.ciRuns,
			GitStore:    gitStore,
			Executor:    exec,
			Auth:        basicAuth,
			Concurrency: cfg.CI.EffectiveConcurrency(),
			Timeout:     ciTimeout,
			Logger:      slog.Default(),
		})
		ciMgr.Reconcile(ctx)
		slog.Info("cairn compose CI enabled", "runtime", cfg.CI.EffectiveRuntime(), "concurrency", cfg.CI.EffectiveConcurrency(), "cairn_url", cairnURL)
	}

	srvOpts := &server.Options{
		PackagesHandler: pkgRouter,
		ReadyCheck:      st.readyCheck,
		DeleteBackend:   st.hosted,
		OnDeleteRepository: func(delCtx context.Context, repo string) {
			cleanupCtx := context.WithoutCancel(delCtx)
			if st.labels != nil {
				_ = st.labels.DeleteRepoLabelsContext(cleanupCtx, repo)
			}
			if st.pullRequests != nil {
				_ = st.pullRequests.DeleteRepoPullRequests(cleanupCtx, repo)
			}
			if st.ciRuns != nil {
				_ = st.ciRuns.DeleteRepoCIRuns(cleanupCtx, repo)
			}
		},
	}
	var gitCfg *config.GitConfig
	if cfg.Packages != nil {
		gitCfg = cfg.Packages.Git
	}
	var gitStore *gitpkg.Store
	if gitCfg.IsEnabled() {
		requireSigned := gitCfg != nil && gitCfg.RequireSignedPushes
		gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
			Registry:            st.hosted,
			Auth:                basicAuth,
			KeyStore:            userKeyStore,
			ExternalURL:         rt.ExternalURL,
			RequireSignedPushes: requireSigned,
			Logger:              slog.Default(),
		})
		gitStore = gitHTTP.Store()
		if ciMgr != nil || st.pullRequests != nil {
			gitHTTP.Service().OnPush = func(pushCtx context.Context, ev gitpkg.PushEvent) {
				triggeredPR := false
				if st.pullRequests != nil {
					if branch, ok := strings.CutPrefix(ev.Ref, "refs/heads/"); ok {
						openPRs, err := st.pullRequests.ListPullRequests(pushCtx, ev.OCIRepo, storage.PRStateOpen)
						if err != nil {
							slog.Error("pr: failed to list open pull requests on push", "repo", ev.DisplayName, "error", err)
						} else {
							now := time.Now().UTC()
							for _, pr := range openPRs {
								if pr.SourceBranch == branch {
									pr.HeadSHA = ev.NewOID
									pr.UpdatedAt = now
									_ = st.pullRequests.UpdatePullRequest(pushCtx, pr)
									if ciMgr != nil {
										if _, err := ciMgr.TriggerPR(pushCtx, ev.OCIRepo, ev.DisplayName, pr.Number, pr.SourceBranch, pr.TargetBranch, ev.NewOID, ev.User); err != nil {
											slog.Error("ci: failed to trigger PR pipeline on push", "repo", ev.DisplayName, "pr", pr.Number, "error", err)
										}
										triggeredPR = true
									}
								} else if pr.TargetBranch == branch && pr.HeadSHA != "" {
									if merged, err := gitStore.IsAncestor(pushCtx, ev.OCIRepo, pr.HeadSHA, ev.NewOID); err == nil && merged {
										pr.State = storage.PRStateMerged
										pr.MergeSHA = ev.NewOID
										pr.MergedBy = ev.User
										pr.MergedAt = &now
										pr.UpdatedAt = now
										if err := st.pullRequests.UpdatePullRequest(pushCtx, pr); err != nil {
											slog.Error("pr: failed to auto-close merged pull request", "repo", ev.DisplayName, "pr", pr.Number, "error", err)
										} else {
											slog.Info("pr: auto-marked pull request merged on push", "repo", ev.DisplayName, "pr", pr.Number, "branch", branch)
										}
									}
								}
							}
						}
					}
				}
				if ciMgr != nil && !triggeredPR {
					if _, err := ciMgr.TriggerPush(pushCtx, ev.OCIRepo, ev.DisplayName, ev.Ref, ev.NewOID, ev.User); err != nil {
						slog.Error("ci: failed to trigger pipeline on push", "repo", ev.DisplayName, "ref", ev.Ref, "error", err)
					}
				}
			}
		}
		srvOpts.GitHandler = gitHTTP

		if rt.SSHListen != "" {
			hostKey, err := resolveSSHHostKey(rt)
			if err != nil {
				stop()
				bgWG.Wait()
				return errors.Join(fmt.Errorf("server.ssh: %w", err), st.closeBackends())
			}
			sshSrv, err := gitpkg.NewSSHServer(gitpkg.SSHOptions{
				Service:             gitHTTP.Service(),
				Auth:                basicAuth,
				KeyStore:            userKeyStore,
				HostKey:             hostKey,
				ExternalURL:         rt.ExternalURL,
				RequireSignedPushes: requireSigned,
				Logger:              slog.Default(),
			})
			if err != nil {
				stop()
				bgWG.Wait()
				return errors.Join(fmt.Errorf("server.ssh: %w", err), st.closeBackends())
			}
			sshLn, err := net.Listen("tcp", rt.SSHListen)
			if err != nil {
				stop()
				bgWG.Wait()
				return errors.Join(fmt.Errorf("server.ssh listen %s: %w", rt.SSHListen, err), st.closeBackends())
			}
			slog.Info("cairn git ssh listening", "address", sshLn.Addr().String())
			if basicAuth == nil {
				slog.Warn("server.ssh is running without auth configured; any SSH public key will be accepted")
			}
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				if err := sshSrv.Serve(ctx, sshLn, rt.ShutdownTimeout); err != nil {
					slog.Error("git ssh server exited with error", "error", err)
				}
			}()
		}
	}
	if basicAuth != nil {
		srvOpts.Authorizer = basicAuth
		if basicAuth.HasGateway() {
			srvOpts.RequestMiddleware = func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					req, ok := basicAuth.PrepareGatewayRequest(r)
					if !ok {
						if r.URL.Path == "/v2" || strings.HasPrefix(r.URL.Path, "/v2/") {
							ociserver.UnauthorizedError(basicAuth.Challenge()).ServeHTTP(w, r)
							return
						}
						http.Error(w, "unauthorized", http.StatusUnauthorized)
						return
					}
					next.ServeHTTP(w, req)
				})
			}
		}
	}
	if rt.UIEnabled {
		uiHandler, err := buildUIHandler(cfg, rt, st.hosted, st.catalog, st.manifests, st.labels, basicAuth, userKeyStore, st.pullRequests, st.ciRuns, ciMgr, gcRunner, mirrorRunner)
		if err != nil {
			stop()
			if ciMgr != nil {
				ciMgr.Close()
			}
			bgWG.Wait()
			return errors.Join(err, st.closeBackends())
		}
		srvOpts.UIHandler = uiHandler
	}

	if err := server.RunWithOptions(ctx, rt.HTTPListen, st.registry, rt.ShutdownTimeout, srvOpts); err != nil {
		// main exits on failure. In particular, do not close the SQLite pool
		// underneath handlers still unwinding after a forced shutdown.
		stop()
		if ciMgr != nil {
			ciMgr.Close()
		}
		if gitStore != nil {
			gitStore.Close()
		}
		return err
	}
	stop()
	if ciMgr != nil {
		ciMgr.Close()
	}
	bgWG.Wait()
	if gitStore != nil {
		gitStore.Close()
	}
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
	return buildPackageRouterWithRaw(cfg, rt, registry, registry, catalog, manifests, labels, newCache, basicAuth)
}

func buildPackageRouterWithRaw(
	cfg config.Config,
	rt runtimeSettings,
	registry oci.Registry,
	rawRegistry oci.Registry,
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
	ecoSpecs := []struct {
		name  string
		cfg   *config.PackageEcosystemConfig
		build func([]*packages.Upstream) packages.Module
	}{
		{gomod.ModuleName, goCfg, func(u []*packages.Upstream) packages.Module {
			return gomod.NewWithOptions(&gomod.Options{Upstreams: u})
		}},
		{npm.ModuleName, npmCfg, func(u []*packages.Upstream) packages.Module { return npm.NewWithOptions(&npm.Options{Upstreams: u}) }},
		{pypi.ModuleName, pypiCfg, func(u []*packages.Upstream) packages.Module { return pypi.NewWithOptions(&pypi.Options{Upstreams: u}) }},
		{cargo.ModuleName, cargoCfg, func(u []*packages.Upstream) packages.Module {
			return cargo.NewWithOptions(&cargo.Options{Upstreams: u})
		}},
		{nuget.ModuleName, nugetCfg, func(u []*packages.Upstream) packages.Module {
			return nuget.NewWithOptions(&nuget.Options{Upstreams: u})
		}},
		{composer.ModuleName, composerCfg, func(u []*packages.Upstream) packages.Module {
			return composer.NewWithOptions(&composer.Options{Upstreams: u})
		}},
		{maven.ModuleName, mavenCfg, func(u []*packages.Upstream) packages.Module {
			return maven.NewWithOptions(&maven.Options{Upstreams: u})
		}},
		{rubygems.ModuleName, rubygemsCfg, func(u []*packages.Upstream) packages.Module {
			return rubygems.NewWithOptions(&rubygems.Options{Upstreams: u})
		}},
	}
	for _, spec := range ecoSpecs {
		if !spec.cfg.IsEnabled() {
			continue
		}
		var upstreams []*packages.Upstream
		if spec.cfg != nil && len(spec.cfg.Upstreams) > 0 {
			var err error
			upstreams, err = packages.OpenUpstreams(spec.name, spec.cfg.Upstreams, newCache)
			if err != nil {
				return nil, err
			}
		}
		modules = append(modules, spec.build(upstreams))
	}
	if genericCfg.IsEnabled() {
		modules = append(modules, generic.New())
	}
	if aptCfg.IsEnabled() {
		aptSigner, err := resolveAPTSigner(aptCfg, rt)
		if err != nil {
			return nil, fmt.Errorf("packages.apt: %w", err)
		}
		aptOpts := &apt.Options{
			Signer:           aptSigner,
			NamespaceSigners: apt.NewNamespaceSignerStore(rawRegistry),
		}
		if aptCfg != nil {
			aptOpts.Origin = aptCfg.Origin
			aptOpts.Label = aptCfg.Label
			aptOpts.SharedKey = aptCfg.SharedKey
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
	if rt.Storage == "s3" || rt.Storage == "postgres" {
		slog.Warn("packages.apt.signing_key_file is unset with stateless storage; generating ephemeral per-instance APT signing key", "storage", rt.Storage)
	}
	signer, _, err := apt.GenerateSigner("", "")
	return signer, err
}

func resolveSSHHostKey(rt runtimeSettings) (ssh.Signer, error) {
	if rt.SSHHostKeyFile != "" {
		return gitpkg.LoadHostKeyFromFile(rt.SSHHostKeyFile)
	}
	if rt.Storage == "sqlite" && rt.DataDir != "" {
		return gitpkg.LoadOrCreateHostKey(filepath.Join(rt.DataDir, "ssh_host_ed25519_key"))
	}
	if rt.Storage == "s3" || rt.Storage == "postgres" {
		slog.Warn("server.ssh.host_key_file is unset with stateless storage; generating ephemeral per-instance SSH host key", "storage", rt.Storage)
	}
	signer, _, err := gitpkg.GenerateHostKey()
	return signer, err
}

type openedStorage struct {
	registry      oci.Registry
	hosted        oci.Registry
	localRaw      oci.Registry
	catalog       storage.CatalogSearch
	manifests     storage.ManifestSearch
	labels        *storage.CachedLabelStore
	userKeys      storage.UserKeyStore
	pullRequests  storage.PullRequestStore
	ciRuns        storage.CIStore
	gc            storage.GarbageCollector
	newCache      config.CacheFactory
	readyCheck    func(context.Context) error
	closeBackends func() error
}

func openRegistry(rt runtimeSettings, cfg config.Config) (openedStorage, error) {
	return openRegistryWithNamespace(rt, cfg, false)
}

func openRegistryWithNamespace(rt runtimeSettings, cfg config.Config, requireNamespace bool) (openedStorage, error) {
	switch rt.Storage {
	case "memory":
		raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
		labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
		if err != nil {
			return openedStorage{}, err
		}
		hosted := storage.NewNamespaceRegistry(storage.NewHostedRegistry(raw, labels), requireNamespace)
		newCache := func(namespace string) (oci.Registry, error) {
			name, id := storage.ParseUpstreamCacheNamespace(namespace)
			return storage.NewNamespaceRegistry(storage.NewCacheRegistry(raw, labels, name, id), requireNamespace), nil
		}
		registry, err := cfg.Wrap(hosted, newCache)
		if err != nil {
			return openedStorage{}, err
		}
		return openedStorage{
			registry:      registry,
			hosted:        hosted,
			localRaw:      raw,
			labels:        labels,
			userKeys:      storage.NewOCIUserKeyStore(raw),
			pullRequests:  storage.NewNamespacePullRequestStore(storage.NewOCIPullRequestStore(raw), requireNamespace),
			ciRuns:        storage.NewNamespaceCIStore(storage.NewOCICIStore(raw), requireNamespace),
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
		hosted := storage.NewNamespaceRegistry(storage.NewHostedRegistry(rawHosted, labels), requireNamespace)
		newCache := func(namespace string) (oci.Registry, error) {
			name, id := storage.ParseUpstreamCacheNamespace(namespace)
			return storage.NewNamespaceRegistry(storage.NewCacheRegistry(rawSparse, labels, name, id), requireNamespace), nil
		}
		registry, err := cfg.Wrap(hosted, newCache)
		if err != nil {
			return openedStorage{}, err
		}
		s3ReadyCheck := func(ctx context.Context) error {
			for _, err := range bucket.List(ctx, &pail.ListOptions{
				Prefix:   rt.S3.Prefix,
				Limit:    1,
				PageSize: 1,
			}) {
				if err != nil {
					return err
				}
				break
			}
			return nil
		}
		return openedStorage{
			registry:      registry,
			hosted:        hosted,
			localRaw:      rawHosted,
			labels:        labels,
			userKeys:      storage.NewOCIUserKeyStore(rawHosted),
			pullRequests:  storage.NewNamespacePullRequestStore(storage.NewOCIPullRequestStore(rawHosted), requireNamespace),
			ciRuns:        storage.NewNamespaceCIStore(storage.NewOCICIStore(rawHosted), requireNamespace),
			newCache:      newCache,
			readyCheck:    s3ReadyCheck,
			closeBackends: func() error { return nil },
		}, nil

	case "postgres":
		bucket, err := rt.Postgres.Blobs.OpenBucket()
		if err != nil {
			return openedStorage{}, err
		}
		autoMigrate := rt.Postgres.AutoMigrate
		openCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		backend, err := postgres.New(openCtx, rt.Postgres.DSN, bucket, &postgres.Options{
			Prefix:          rt.Postgres.Blobs.Prefix,
			PartSize:        rt.Postgres.Blobs.PartSize,
			Concurrency:     rt.Postgres.Blobs.Concurrency,
			RedirectTTL:     rt.Postgres.Blobs.RedirectTTL,
			MaxConns:        rt.Postgres.MaxConns,
			MinConns:        rt.Postgres.MinConns,
			MaxConnLifetime: rt.Postgres.MaxConnLifetime,
			MaxConnIdleTime: rt.Postgres.MaxConnIdleTime,
			AutoMigrate:     &autoMigrate,
		})
		if err != nil {
			return openedStorage{}, fmt.Errorf("storage.postgres: %w", err)
		}
		labels, err := storage.NewCachedLabelStore(backend, 5*time.Second)
		if err != nil {
			return openedStorage{}, errors.Join(err, backend.Close())
		}
		hosted := storage.NewNamespaceRegistry(storage.NewHostedRegistry(backend, labels), requireNamespace)
		sparse := backend.SparseView()
		newCache := func(namespace string) (oci.Registry, error) {
			name, id := storage.ParseUpstreamCacheNamespace(namespace)
			return storage.NewNamespaceRegistry(storage.NewCacheRegistry(sparse, labels, name, id), requireNamespace), nil
		}
		registry, err := cfg.Wrap(hosted, newCache)
		if err != nil {
			return openedStorage{}, errors.Join(err, backend.Close())
		}
		return openedStorage{
			registry:      registry,
			hosted:        hosted,
			localRaw:      backend,
			catalog:       storage.NewNamespaceCatalogSearch(backend, requireNamespace),
			manifests:     storage.NewNamespaceManifestSearch(backend, requireNamespace),
			labels:        labels,
			userKeys:      backend,
			pullRequests:  storage.NewNamespacePullRequestStore(backend, requireNamespace),
			ciRuns:        storage.NewNamespaceCIStore(backend, requireNamespace),
			gc:            backend,
			newCache:      newCache,
			readyCheck:    backend.Ping,
			closeBackends: backend.Close,
		}, nil
	}

	var sqliteOpts *sqlite.Options
	if rt.SQLitePoolSize > 0 {
		sqliteOpts = &sqlite.Options{PoolSize: rt.SQLitePoolSize}
	}
	backend, err := sqlite.New(rt.DataDir, sqliteOpts)
	if err != nil {
		return openedStorage{}, err
	}
	labels, err := storage.NewCachedLabelStore(backend, 0)
	if err != nil {
		return openedStorage{}, errors.Join(err, backend.Close())
	}
	hosted := storage.NewNamespaceRegistry(storage.NewHostedRegistry(backend, labels), requireNamespace)
	sparse := backend.SparseView()
	newCache := func(namespace string) (oci.Registry, error) {
		name, id := storage.ParseUpstreamCacheNamespace(namespace)
		return storage.NewNamespaceRegistry(storage.NewCacheRegistry(sparse, labels, name, id), requireNamespace), nil
	}
	registry, err := cfg.Wrap(hosted, newCache)
	if err != nil {
		return openedStorage{}, errors.Join(err, backend.Close())
	}
	return openedStorage{
		registry:      registry,
		hosted:        hosted,
		localRaw:      backend,
		catalog:       storage.NewNamespaceCatalogSearch(backend, requireNamespace),
		manifests:     storage.NewNamespaceManifestSearch(backend, requireNamespace),
		labels:        labels,
		userKeys:      backend,
		pullRequests:  storage.NewNamespacePullRequestStore(backend, requireNamespace),
		ciRuns:        storage.NewNamespaceCIStore(backend, requireNamespace),
		gc:            backend,
		newCache:      newCache,
		readyCheck:    backend.Ping,
		closeBackends: backend.Close,
	}, nil
}

func resolveUISessionSecret(rt runtimeSettings) ([]byte, error) {
	if rt.UISessionSecretFile != "" {
		return ui.LoadSessionSecretFromFile(rt.UISessionSecretFile)
	}
	if rt.Storage == "sqlite" && rt.DataDir != "" {
		return ui.LoadOrCreateSessionSecret(filepath.Join(rt.DataDir, "ui_session.key"))
	}
	if rt.Storage == "s3" || rt.Storage == "postgres" {
		slog.Warn("ui.session_secret_file is unset with stateless storage; generating ephemeral per-instance UI session secret", "storage", rt.Storage)
	}
	return nil, nil
}

func buildUIHandler(
	cfg config.Config,
	rt runtimeSettings,
	registry oci.Registry,
	catalog storage.CatalogSearch,
	manifests storage.ManifestSearch,
	labels *storage.CachedLabelStore,
	authenticator *auth.BasicAuthenticator,
	userKeys *auth.StorageKeyStore,
	pullRequests storage.PullRequestStore,
	ciRuns storage.CIStore,
	ciMgr *ci.Manager,
	gcRunner *storage.GCRunner,
	mirrorRunner *mirror.OCIRunner,
) (http.Handler, error) {
	sessionSecret, err := resolveUISessionSecret(rt)
	if err != nil {
		return nil, fmt.Errorf("ui.session_secret: %w", err)
	}
	var gitCfg *config.GitConfig
	if cfg.Packages != nil {
		gitCfg = cfg.Packages.Git
	}
	return ui.New(ui.Options{
		Registry:       registry,
		Catalog:        catalog,
		Manifests:      manifests,
		Labels:         labels,
		Auth:           authenticator,
		KeyStore:       userKeys,
		UserKeys:       userKeys,
		PullRequests:   pullRequests,
		CIStore:        ciRuns,
		CIManager:      ciMgr,
		GCRunner:       gcRunner,
		MirrorRunner:   mirrorRunner,
		AllowManage:    rt.UIAllowManage,
		GitEnabled:     gitCfg.IsEnabled(),
		SessionTTL:     rt.UISessionTTL,
		SessionSecret:  sessionSecret,
		ExternalURL:    rt.ExternalURL,
		SSHListen:      rt.SSHListen,
		SSHExternalURL: rt.SSHExternalURL,
		LogoSVG:        cairnLogoSVG,
		Status:         buildUIStatusInfo(cfg, rt, authenticator),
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

	ver := currentVersionInfo()
	return ui.StatusInfo{
		Version:             ver.Version,
		Commit:              ver.Commit,
		Storage:             rt.Storage,
		AuthMode:            authMode,
		AnonymousPull:       anonPull,
		AllowManage:         rt.UIAllowManage,
		ExternalURL:         rt.ExternalURL,
		SSHListen:           rt.SSHListen,
		SSHExternalURL:      rt.SSHExternalURL,
		RequireSignedPushes: gitCfg != nil && gitCfg.RequireSignedPushes,
		CIEnabled:           cfg.CI != nil && cfg.CI.Enabled,
		CIRuntime:           cfg.CI.EffectiveRuntime(),
		CIConcurrency:       cfg.CI.EffectiveConcurrency(),
		OCIUpstreams:        ociUpstreams,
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
