package ci

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
)

const (
	maxJobLogBytes        = 2 << 20 // 2 MiB per job
	defaultHealthWaitTime = 60 * time.Second
	logFlushInterval      = 1500 * time.Millisecond
	ciResourceLabel       = "cairn.ci=true"
)

// OCIUpstreamRule mirrors a configured OCI pull-through upstream's match globs
// so CI can transparently rewrite image refs through Cairn's cache.
type OCIUpstreamRule struct {
	Name  string
	Match []string
}

// CacheConfig describes which Cairn registries/proxies are enabled so CI can
// automatically configure BuildKit caches, image pull-through, and package
// proxies with zero Compose boilerplate.
type CacheConfig struct {
	CairnURL       string
	OCIUpstreams   []OCIUpstreamRule
	EnableGo       bool
	EnableNPM      bool
	EnablePyPI     bool
	EnableCargo    bool
	EnableRubyGems bool
}

// CairnHost returns the host[:port] component of CairnURL, or empty if unset.
func (c CacheConfig) CairnHost() string {
	u, err := url.Parse(strings.TrimSpace(c.CairnURL))
	if err != nil {
		return ""
	}
	return u.Host
}

// RewriteImageForCache rewrites an upstream container image ref (such as
// "golang:1.24" or "postgres:16-alpine") to pull through Cairn when a
// configured OCI pull-through upstream matches it.
func RewriteImageForCache(image, cairnHost string, upstreams []OCIUpstreamRule) string {
	image = strings.TrimSpace(image)
	cairnHost = strings.TrimSpace(cairnHost)
	if image == "" || cairnHost == "" || len(upstreams) == 0 {
		return image
	}
	if strings.HasPrefix(image, cairnHost+"/") {
		return image
	}

	// Split digest or tag suffix from repository path.
	repoPart := image
	suffix := ""
	if idx := strings.Index(image, "@"); idx >= 0 {
		repoPart = image[:idx]
		suffix = image[idx:]
	} else if slashIdx := strings.LastIndex(image, "/"); strings.LastIndex(image, ":") > slashIdx {
		colonIdx := strings.LastIndex(image, ":")
		repoPart = image[:colonIdx]
		suffix = image[colonIdx:]
	}

	// Normalize Docker Hub short names: "golang" -> "library/golang".
	parts := strings.Split(repoPart, "/")
	var candidateRepo string
	if len(parts) == 1 {
		candidateRepo = "library/" + parts[0]
	} else if !strings.ContainsAny(parts[0], ".:") && parts[0] != "localhost" {
		candidateRepo = repoPart
	} else {
		// Explicit registry host (e.g. ghcr.io/org/app or docker.io/library/alpine).
		if parts[0] == "docker.io" || parts[0] == "index.docker.io" || parts[0] == "registry-1.docker.io" {
			rest := strings.Join(parts[1:], "/")
			if !strings.Contains(rest, "/") {
				rest = "library/" + rest
			}
			candidateRepo = rest
		} else {
			candidateRepo = repoPart
		}
	}

	for _, up := range upstreams {
		for _, pat := range up.Match {
			if matchGlob(pat, candidateRepo) {
				return cairnHost + "/" + candidateRepo + suffix
			}
		}
	}
	return image
}

// PackageProxyEnv returns standard language package-manager environment
// variables pointing at Cairn's enabled package registries.
func PackageProxyEnv(cfg CacheConfig, pullToken string) map[string]string {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.CairnURL), "/")
	if baseURL == "" {
		return nil
	}
	authedURL := baseURL
	if pullToken != "" {
		if u, err := url.Parse(baseURL); err == nil {
			u.User = url.UserPassword("__token__", pullToken)
			authedURL = strings.TrimRight(u.String(), "/")
		}
	}

	env := make(map[string]string)
	if cfg.EnableGo {
		env["GOPROXY"] = authedURL + "/pkg/go,direct"
	}
	if cfg.EnableNPM {
		env["npm_config_registry"] = authedURL + "/pkg/npm"
	}
	if cfg.EnablePyPI {
		env["PIP_INDEX_URL"] = authedURL + "/pkg/pypi/simple/"
		env["UV_DEFAULT_INDEX"] = authedURL + "/pkg/pypi/simple/"
	}
	if cfg.EnableRubyGems {
		env["BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG"] = authedURL + "/pkg/rubygems"
	}
	if cfg.EnableCargo {
		env["CARGO_SOURCE_CRATES_IO_REPLACE_WITH"] = "cairn"
		env["CARGO_SOURCE_CAIRN_REGISTRY"] = "sparse+" + authedURL + "/pkg/cargo/"
	}
	return env
}

// PipelineRequest carries everything an [Executor] needs to run a CI pipeline.
type PipelineRequest struct {
	Run         storage.CIRun
	DisplayName string
	Compose     *ComposeFile
	Plan        *ExecutionPlan
	DefaultBr   string
	Timeout     time.Duration
	AutoVersion bool
}

// PipelineCallbacks bridges [Executor] progress back to [Manager] and [CIStore].
type PipelineCallbacks struct {
	UpdateJob func(ctx context.Context, job storage.CIJob) error
	AutoTag   func(ctx context.Context) (tag string, skipped bool, err error)
	MintToken func(name string, perms []auth.Permission, ttl time.Duration) (secret string, revoke func())
}

// Executor runs a parsed Compose CI pipeline. Abstracted as an interface so v1
// executes locally via Docker/Podman while future versions can delegate to a
// decoupled remote runner without changing storage, parser, or UI.
type Executor interface {
	RunPipeline(ctx context.Context, req *PipelineRequest, cb PipelineCallbacks) error
}

// DockerExecutor implements [Executor] using the local `docker` or `podman` CLI.
type DockerExecutor struct {
	Runtime    string // "docker" or "podman"
	GitStore   *git.Store
	WorkRoot   string
	Network    string // optional existing Docker network to attach for Cairn reachability
	Cache      CacheConfig
	HTTPClient *http.Client
}

var _ Executor = (*DockerExecutor)(nil)

func (e *DockerExecutor) runtimeBin() string {
	if strings.TrimSpace(e.Runtime) != "" {
		return strings.TrimSpace(e.Runtime)
	}
	return "docker"
}

// CleanupOrphans removes any leftover containers, networks, or volumes labeled
// with cairn.ci=true from a previous hard crash or interrupted run.
func (e *DockerExecutor) CleanupOrphans(ctx context.Context) error {
	bin := e.runtimeBin()
	listIDs := func(args ...string) []string {
		out, err := exec.CommandContext(ctx, bin, args...).Output()
		if err != nil {
			return nil
		}
		var ids []string
		for line := range strings.SplitSeq(string(out), "\n") {
			if id := strings.TrimSpace(line); id != "" {
				ids = append(ids, id)
			}
		}
		return ids
	}
	if cids := listIDs("ps", "-aq", "--filter", "label="+ciResourceLabel); len(cids) > 0 {
		_ = e.runCmdSilent(ctx, bin, append([]string{"rm", "-f"}, cids...)...)
	}
	if nids := listIDs("network", "ls", "-q", "--filter", "label="+ciResourceLabel); len(nids) > 0 {
		_ = e.runCmdSilent(ctx, bin, append([]string{"network", "rm"}, nids...)...)
	}
	if vids := listIDs("volume", "ls", "-q", "--filter", "label="+ciResourceLabel); len(vids) > 0 {
		_ = e.runCmdSilent(ctx, bin, append([]string{"volume", "rm", "-f"}, vids...)...)
	}
	return nil
}

// RunPipeline checks out the Git commit tree, boots required sidecars on an
// isolated bridge network, runs PreReleaseLevels, runs optional AutoTag, and
// runs PublishLevels with automatic Cairn caching and declarative publishing.
func (e *DockerExecutor) RunPipeline(ctx context.Context, req *PipelineRequest, cb PipelineCallbacks) error {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	workRoot := e.WorkRoot
	if workRoot != "" {
		if err := os.MkdirAll(workRoot, 0o755); err != nil {
			return fmt.Errorf("create work_dir: %w", err)
		}
	}
	workDir, err := os.MkdirTemp(workRoot, "cairn-ci-"+sanitizeContainerToken(req.Run.ID)+"-*")
	if err != nil {
		return fmt.Errorf("create checkout dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	_ = os.Chmod(workDir, 0o755)

	if err := CheckoutCommitTree(ctx, e.GitStore, req.Run.Repo, req.Run.CommitSHA, workDir); err != nil {
		return fmt.Errorf("checkout commit %s: %w", req.Run.CommitSHA, err)
	}

	// Create isolated per-run container network.
	runNet := "cairn-ci-" + sanitizeContainerToken(req.Run.ID)
	if len(runNet) > 48 {
		runNet = runNet[:48]
	}
	if err := e.runCmdSilent(ctx, e.runtimeBin(), "network", "create", "--label", ciResourceLabel, runNet); err != nil {
		return fmt.Errorf("create container network: %w", err)
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = e.runCmdSilent(cleanCtx, e.runtimeBin(), "network", "rm", runNet)
	}()

	// Pre-create and label any named volumes referenced by services so we can
	// deterministically remove them after the pipeline finishes.
	var runVolumes []string
	seenVols := make(map[string]bool)
	for _, jobName := range req.Plan.AllJobs {
		for _, vol := range req.Compose.Services[jobName].Volumes {
			if vol.Type == "bind" {
				continue
			}
			volName := "cairn-ci-" + sanitizeContainerToken(req.Run.ID) + "-" + sanitizeContainerToken(vol.Source)
			if seenVols[volName] {
				continue
			}
			seenVols[volName] = true
			if err := e.runCmdSilent(ctx, e.runtimeBin(), "volume", "create", "--label", ciResourceLabel, volName); err != nil {
				return fmt.Errorf("create container volume %q: %w", volName, err)
			}
			runVolumes = append(runVolumes, volName)
		}
	}
	defer func() {
		if len(runVolumes) == 0 {
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, volName := range runVolumes {
			_ = e.runCmdSilent(cleanCtx, e.runtimeBin(), "volume", "rm", "-f", volName)
		}
	}()

	// Mint a short-lived pull-only token for automatic Cairn cache access.
	var pullToken string
	var revokePull func()
	if cb.MintToken != nil && e.Cache.CairnURL != "" {
		cacheRepo := strings.ToLower(req.DisplayName) + "/ci-cache"
		pullToken, revokePull = cb.MintToken("ci-cache-"+req.Run.ID, []auth.Permission{
			{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
			{Match: []string{cacheRepo}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
		}, req.Timeout+5*time.Minute)
		defer revokePull()
	}

	// Start sidecars and ensure cleanup.
	var sidecarContainers []string
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, cid := range sidecarContainers {
			_ = e.runCmdSilent(cleanCtx, e.runtimeBin(), "rm", "-f", cid)
		}
	}()
	for _, scName := range req.Plan.Sidecars {
		svc := req.Compose.Services[scName]
		cid, err := e.startSidecar(ctx, req, scName, svc, workDir, runNet, pullToken)
		if err != nil {
			return fmt.Errorf("start sidecar %q: %w", scName, err)
		}
		sidecarContainers = append(sidecarContainers, cid)
		if svc.Healthcheck != nil && !svc.Healthcheck.Disable {
			if err := e.waitHealthy(ctx, cid, defaultHealthWaitTime); err != nil {
				return fmt.Errorf("sidecar %q failed healthcheck: %w", scName, err)
			}
		}
	}

	// Track release tag (initially from tag event, updated by AutoTag).
	releaseTag := req.Run.ReleaseTag
	if releaseTag == "" && req.Run.Event == storage.CIEventTag {
		releaseTag = req.Run.RefName
	}

	// Phase 1: run all non-publish DAG levels.
	preFailed, preErr := e.runLevels(ctx, req, req.Plan.PreReleaseLevels, workDir, runNet, releaseTag, pullToken, cb)
	if preFailed {
		e.markRemainingSkipped(ctx, req, req.Plan.PublishLevels, "Skipped because a prerequisite job failed.", cb)
		return preErr
	}

	// Phase 2: optional Auto-SemVer tagging before publish phase.
	releaseSkipped := false
	if req.AutoVersion && cb.AutoTag != nil {
		tag, skipped, err := cb.AutoTag(ctx)
		if err != nil {
			e.markRemainingSkipped(ctx, req, req.Plan.PublishLevels, fmt.Sprintf("Skipped: auto-versioning failed: %v", err), cb)
			return fmt.Errorf("auto-versioning: %w", err)
		}
		if skipped && tag == "" {
			releaseSkipped = true
		} else if tag != "" {
			releaseTag = tag
		}
	}

	// Phase 3: run publish DAG levels.
	if len(req.Plan.PublishLevels) > 0 {
		if releaseSkipped {
			e.markRemainingSkipped(ctx, req, req.Plan.PublishLevels, "Skipped: release skipped by commit directive.", cb)
			return nil
		}
		pubFailed, pubErr := e.runLevels(ctx, req, req.Plan.PublishLevels, workDir, runNet, releaseTag, pullToken, cb)
		if pubFailed {
			return pubErr
		}
	}
	return nil
}

func (e *DockerExecutor) runLevels(
	ctx context.Context,
	req *PipelineRequest,
	levels [][]string,
	workDir, runNet, releaseTag, pullToken string,
	cb PipelineCallbacks,
) (bool, error) {
	for li, level := range levels {
		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			firstErr error
			failed   bool
		)
		for _, jobName := range level {
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				if err := e.runSingleJob(ctx, req, name, workDir, runNet, releaseTag, pullToken, cb); err != nil {
					mu.Lock()
					if !failed {
						failed = true
						firstErr = err
					}
					mu.Unlock()
				}
			}(jobName)
		}
		wg.Wait()
		if failed {
			e.markRemainingSkipped(ctx, req, levels[li+1:], "Skipped because a prerequisite job failed.", cb)
			return true, firstErr
		}
	}
	return false, nil
}

func (e *DockerExecutor) markRemainingSkipped(ctx context.Context, req *PipelineRequest, levels [][]string, msg string, cb PipelineCallbacks) {
	now := time.Now().UTC()
	for _, lvl := range levels {
		for _, name := range lvl {
			_ = cb.UpdateJob(ctx, storage.CIJob{
				RunID:      req.Run.ID,
				Repo:       req.Run.Repo,
				RunNumber:  req.Run.Number,
				Name:       name,
				Status:     storage.CIStatusSkipped,
				Logs:       msg + "\n",
				FinishedAt: &now,
			})
		}
	}
}

func (e *DockerExecutor) runSingleJob(
	ctx context.Context,
	req *PipelineRequest,
	jobName string,
	workDir, runNet, releaseTag, pullToken string,
	cb PipelineCallbacks,
) error {
	svc := req.Compose.Services[jobName]
	startedAt := time.Now().UTC()
	job := storage.CIJob{
		RunID:     req.Run.ID,
		Repo:      req.Run.Repo,
		RunNumber: req.Run.Number,
		Name:      jobName,
		Status:    storage.CIStatusRunning,
		StartedAt: &startedAt,
	}
	_ = cb.UpdateJob(ctx, job)

	jobCtx := ctx
	var jobCancel context.CancelFunc
	if svc.XCairn.Timeout != "" {
		if d, err := time.ParseDuration(svc.XCairn.Timeout); err == nil && d > 0 {
			jobCtx, jobCancel = context.WithTimeout(ctx, d)
			defer jobCancel()
		}
	}

	var logBuf boundedBuffer
	logBuf.limit = maxJobLogBytes
	var secrets []string
	if pullToken != "" {
		secrets = append(secrets, pullToken)
	}

	useCache := req.Compose.EffectiveUseCache(svc)
	cairnHost := e.Cache.CairnHost()

	// Prepare temporary Docker config directory so Cairn registry auth never
	// modifies the host user's ~/.docker/config.json.
	dockerCfgDir, err := os.MkdirTemp("", "cairn-docker-cfg-*")
	if err != nil {
		return e.finishJobError(ctx, &job, &logBuf, secrets, 1, err, cb)
	}
	defer func() { _ = os.RemoveAll(dockerCfgDir) }()

	// Mint ephemeral push token if needed for declarative OCI/package publish or escape hatch.
	var pushToken string
	var revokePush func()
	if cb.MintToken != nil && (svc.XCairn.Publish != nil || strings.EqualFold(svc.XCairn.Token, "push")) {
		perms := pushPermissionsForJob(req.DisplayName, svc.XCairn.Publish)
		pushToken, revokePush = cb.MintToken(fmt.Sprintf("ci-%s-%s", req.Run.ID, jobName), perms, req.Timeout+5*time.Minute)
		defer revokePush()
		if pushToken != "" {
			secrets = append(secrets, pushToken)
		}
	}

	// Write docker auth config for Cairn host (using pushToken for OCI publish or pullToken for cache).
	if cairnHost != "" {
		regTok := pullToken
		if pushToken != "" && svc.XCairn.Publish != nil && svc.XCairn.Publish.Type == "oci" {
			regTok = pushToken
		}
		if regTok != "" {
			_ = writeDockerAuthConfig(dockerCfgDir, cairnHost, "__token__", regTok)
		}
	}

	// Periodically flush live logs to CIStore while the job executes so the UI
	// shows incremental progress rather than waiting until completion.
	stopLogFlush := startLiveLogFlusher(job, &logBuf, func() []string { return secrets }, cb.UpdateJob)

	// Case 1: Declarative OCI image build & push (no container run required unless command is set).
	if svc.XCairn.Publish != nil && svc.XCairn.Publish.Type == "oci" {
		artifacts, exitCode, pubErr := e.buildAndPublishOCI(jobCtx, req, jobName, svc, workDir, dockerCfgDir, releaseTag, useCache, &logBuf)
		stopLogFlush()
		if pubErr != nil {
			return e.finishJobError(ctx, &job, &logBuf, secrets, exitCode, pubErr, cb)
		}
		job.Artifacts = artifacts
		return e.finishJobOK(ctx, &job, &logBuf, secrets, cb)
	}

	// Determine image: either build from svc.Build or pull/rewrite svc.Image.
	imageRef := svc.Image
	if svc.Build != nil {
		localTag := fmt.Sprintf("cairn-ci-local/%s:%s-%s", sanitizeContainerToken(req.DisplayName), sanitizeContainerToken(req.Run.ID), sanitizeContainerToken(jobName))
		if exitCode, buildErr := e.buildImage(jobCtx, req, jobName, svc, workDir, dockerCfgDir, []string{localTag}, false, useCache, &logBuf); buildErr != nil {
			stopLogFlush()
			return e.finishJobError(ctx, &job, &logBuf, secrets, exitCode, buildErr, cb)
		}
		imageRef = localTag
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_ = e.runCmdSilent(cleanCtx, e.runtimeBin(), "rmi", "-f", localTag)
		}()
	} else if useCache {
		imageRef = RewriteImageForCache(imageRef, cairnHost, e.Cache.OCIUpstreams)
	}

	// Build container run command.
	cidName := fmt.Sprintf("cairn-ci-%s-%s", sanitizeContainerToken(req.Run.ID), sanitizeContainerToken(jobName))
	if len(cidName) > 60 {
		cidName = cidName[:60]
	}
	args := []string{
		"run", "--rm",
		"--name", cidName,
		"--label", ciResourceLabel,
		"--network", runNet,
		"--security-opt", "no-new-privileges:true",
	}

	// Environment variables: automatic Cairn package proxies + CI metadata + service env.
	envMap := make(map[string]string)
	if useCache {
		for k, v := range PackageProxyEnv(e.Cache, pullToken) {
			envMap[k] = v
		}
	}
	envMap["CI"] = "true"
	envMap["CAIRN_CI"] = "true"
	envMap["CAIRN_REPO"] = req.DisplayName
	envMap["CAIRN_REF"] = req.Run.Ref
	envMap["CAIRN_REF_NAME"] = req.Run.RefName
	envMap["CAIRN_SHA"] = req.Run.CommitSHA
	if len(req.Run.CommitSHA) >= 12 {
		envMap["CAIRN_SHORT_SHA"] = req.Run.CommitSHA[:12]
	}
	if releaseTag != "" {
		envMap["CAIRN_TAG"] = releaseTag
		envMap["CAIRN_VERSION"] = strings.TrimPrefix(releaseTag, "v")
	}
	if e.Cache.CairnURL != "" {
		envMap["CAIRN_URL"] = strings.TrimRight(e.Cache.CairnURL, "/")
	}
	// Escape hatch: inject ephemeral push token ONLY when explicitly requested
	// (and SelectJobs already blocked token: push on MR events).
	if strings.EqualFold(svc.XCairn.Token, "push") && pushToken != "" {
		envMap["CAIRN_TOKEN"] = pushToken
	}
	for k, v := range svc.Environment {
		envMap[k] = v
	}
	envKeys := make([]string, 0, len(envMap))
	for k := range envMap {
		envKeys = append(envKeys, k)
	}
	slices.Sort(envKeys)
	for _, k := range envKeys {
		args = append(args, "-e", k+"="+envMap[k])
	}

	// Mount workspace volumes (or default .:/workspace if none specified).
	hasBind := false
	for _, vol := range svc.Volumes {
		if vol.Type == "bind" {
			hasBind = true
			hostSrc := filepath.Join(workDir, filepath.FromSlash(vol.Source))
			mount := hostSrc + ":" + vol.Target
			if vol.ReadOnly {
				mount += ":ro"
			}
			args = append(args, "-v", mount)
		} else {
			volName := "cairn-ci-" + sanitizeContainerToken(req.Run.ID) + "-" + sanitizeContainerToken(vol.Source)
			mount := volName + ":" + vol.Target
			if vol.ReadOnly {
				mount += ":ro"
			}
			args = append(args, "-v", mount)
		}
	}
	if !hasBind {
		args = append(args, "-v", workDir+":/workspace")
	}
	if svc.WorkingDir != "" {
		args = append(args, "-w", svc.WorkingDir)
	} else if !hasBind {
		args = append(args, "-w", "/workspace")
	}
	if svc.User != "" {
		args = append(args, "--user", svc.User)
	}
	if svc.Entrypoint.IsSet() {
		if svc.Entrypoint.Shell != "" {
			args = append(args, "--entrypoint", svc.Entrypoint.Shell)
		} else if len(svc.Entrypoint.Args) > 0 {
			args = append(args, "--entrypoint", svc.Entrypoint.Args[0])
		}
	}

	args = append(args, imageRef)
	if svc.Command.Shell != "" {
		args = append(args, "sh", "-c", svc.Command.Shell)
	} else if len(svc.Command.Args) > 0 {
		args = append(args, svc.Command.Args...)
	}

	var runErr error
	if e.Network != "" && e.Network != runNet {
		// Create container on runNet, attach configured Cairn network, then run.
		createArgs := append([]string{"create"}, args[2:]...) // drop "run", "--rm"
		createCmd := exec.CommandContext(jobCtx, e.runtimeBin(), createArgs...)
		createCmd.Dir = workDir
		createCmd.Env = append(os.Environ(), "DOCKER_CONFIG="+dockerCfgDir)
		createCmd.Stdout = &logBuf
		createCmd.Stderr = &logBuf
		if err := createCmd.Run(); err != nil {
			runErr = err
		} else {
			defer func() {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = e.runCmdSilent(cleanCtx, e.runtimeBin(), "rm", "-f", cidName)
				cancel()
			}()
			_ = e.runCmdSilent(jobCtx, e.runtimeBin(), "network", "connect", e.Network, cidName)
			startCmd := exec.CommandContext(jobCtx, e.runtimeBin(), "start", "-a", cidName)
			startCmd.Dir = workDir
			startCmd.Env = append(os.Environ(), "DOCKER_CONFIG="+dockerCfgDir)
			startCmd.Stdout = &logBuf
			startCmd.Stderr = &logBuf
			runErr = startCmd.Run()
		}
	} else {
		cmd := exec.CommandContext(jobCtx, e.runtimeBin(), args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(), "DOCKER_CONFIG="+dockerCfgDir)
		cmd.Stdout = &logBuf
		cmd.Stderr = &logBuf
		runErr = cmd.Run()
	}
	if runErr != nil {
		stopLogFlush()
		// Force-remove container if context was canceled.
		if jobCtx.Err() != nil {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = e.runCmdSilent(cleanCtx, e.runtimeBin(), "rm", "-f", cidName)
			cancel()
		}
		exitCode := 1
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
		return e.finishJobError(ctx, &job, &logBuf, secrets, exitCode, runErr, cb)
	}

	// Case 2: Declarative package/artifact publishing after job exits 0.
	if svc.XCairn.Publish != nil && svc.XCairn.Publish.Type != "oci" {
		artFiles, err := CollectArtifactFiles(workDir, svc.XCairn.Artifacts)
		if err != nil {
			stopLogFlush()
			return e.finishJobError(ctx, &job, &logBuf, secrets, 1, fmt.Errorf("collect artifacts: %w", err), cb)
		}
		ver := releaseTag
		if ver == "" {
			ver = req.Run.RefName
		}
		_, _ = fmt.Fprintf(&logBuf, "\n--- Publishing %d artifact(s) to Cairn (%s) ---\n", len(artFiles), svc.XCairn.Publish.Type)
		arts, err := PublishArtifacts(jobCtx, e.HTTPClient, e.Cache.CairnURL, pushToken, req.DisplayName, ver, artFiles, *svc.XCairn.Publish)
		if err != nil {
			stopLogFlush()
			return e.finishJobError(ctx, &job, &logBuf, secrets, 1, err, cb)
		}
		for _, a := range arts {
			_, _ = fmt.Fprintf(&logBuf, "Published %s %s (%s)\n", a.Type, a.Name, a.Version)
		}
		job.Artifacts = arts
	}

	stopLogFlush()
	return e.finishJobOK(ctx, &job, &logBuf, secrets, cb)
}

func (e *DockerExecutor) buildAndPublishOCI(
	ctx context.Context,
	req *PipelineRequest,
	jobName string,
	svc ComposeService,
	workDir, dockerCfgDir, releaseTag string,
	useCache bool,
	logBuf io.Writer,
) ([]storage.PublishedArtifact, int, error) {
	cairnHost := e.Cache.CairnHost()
	if cairnHost == "" {
		return nil, 1, errors.New("ci.cairn_url is required for declarative OCI publishing")
	}
	pub := *svc.XCairn.Publish
	repo := strings.Trim(strings.TrimSpace(pub.Repo), "/")
	if repo == "" {
		repo = strings.ToLower(req.DisplayName)
	}
	tags := ComputeContainerTags(req.Run.Event, req.Run.RefName, req.Run.CommitSHA, releaseTag, pub)
	var fullRefs []string
	for _, t := range tags {
		fullRefs = append(fullRefs, fmt.Sprintf("%s/%s:%s", cairnHost, repo, t))
	}
	_, _ = fmt.Fprintf(logBuf, "--- Building and pushing OCI image %s (%s) ---\n", repo, strings.Join(tags, ", "))
	if exitCode, err := e.buildImage(ctx, req, jobName, svc, workDir, dockerCfgDir, fullRefs, true, useCache, logBuf); err != nil {
		return nil, exitCode, err
	}
	var artifacts []storage.PublishedArtifact
	for _, t := range tags {
		artifacts = append(artifacts, storage.PublishedArtifact{
			Type:    "oci",
			Name:    repo + ":" + t,
			Version: t,
			URL:     "/_oci/" + repo + "/tags/list",
		})
	}
	return artifacts, 0, nil
}

func (e *DockerExecutor) buildImage(
	ctx context.Context,
	req *PipelineRequest,
	jobName string,
	svc ComposeService,
	workDir, dockerCfgDir string,
	tags []string,
	push bool,
	useCache bool,
	logBuf io.Writer,
) (int, error) {
	ctxRel := "."
	if svc.Build != nil && svc.Build.Context != "" {
		ctxRel = svc.Build.Context
	}
	buildCtxDir := filepath.Join(workDir, filepath.FromSlash(ctxRel))

	var args []string
	useBuildx := e.runtimeBin() == "docker" && (push || (useCache && e.Cache.CairnHost() != "") || (svc.XCairn.Publish != nil && len(svc.XCairn.Publish.Platforms) > 0))
	if useBuildx {
		args = append(args, "buildx", "build")
		if push {
			args = append(args, "--push")
		} else {
			args = append(args, "--load")
		}
		if svc.XCairn.Publish != nil && len(svc.XCairn.Publish.Platforms) > 0 {
			args = append(args, "--platform", strings.Join(svc.XCairn.Publish.Platforms, ","))
		}
		if useCache && e.Cache.CairnHost() != "" {
			cacheRef := fmt.Sprintf("%s/%s/ci-cache:%s", e.Cache.CairnHost(), strings.ToLower(req.DisplayName), sanitizeContainerToken(jobName))
			args = append(args,
				"--cache-from", "type=registry,ref="+cacheRef,
				"--cache-to", "type=registry,ref="+cacheRef+",mode=max",
			)
		}
	} else {
		args = append(args, "build")
	}

	if svc.Build != nil && svc.Build.Dockerfile != "" {
		args = append(args, "-f", filepath.Join(workDir, filepath.FromSlash(svc.Build.Dockerfile)))
	}
	if svc.Build != nil && svc.Build.Target != "" {
		args = append(args, "--target", svc.Build.Target)
	}
	if svc.Build != nil {
		argKeys := make([]string, 0, len(svc.Build.Args))
		for k := range svc.Build.Args {
			argKeys = append(argKeys, k)
		}
		slices.Sort(argKeys)
		for _, k := range argKeys {
			args = append(args, "--build-arg", k+"="+svc.Build.Args[k])
		}
	}
	for _, t := range tags {
		args = append(args, "-t", t)
	}
	args = append(args, buildCtxDir)

	cmd := exec.CommandContext(ctx, e.runtimeBin(), args...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "DOCKER_CONFIG="+dockerCfgDir)
	cmd.Stdout = logBuf
	cmd.Stderr = logBuf
	if err := cmd.Run(); err != nil {
		exitCode := 1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
		return exitCode, err
	}

	// For podman (non-buildx), push each tag explicitly.
	if push && !useBuildx {
		for _, t := range tags {
			pCmd := exec.CommandContext(ctx, e.runtimeBin(), "push", t)
			pCmd.Env = append(os.Environ(), "DOCKER_CONFIG="+dockerCfgDir)
			pCmd.Stdout = logBuf
			pCmd.Stderr = logBuf
			if err := pCmd.Run(); err != nil {
				return 1, fmt.Errorf("push %s: %w", t, err)
			}
		}
	}
	return 0, nil
}

func (e *DockerExecutor) startSidecar(ctx context.Context, req *PipelineRequest, name string, svc ComposeService, workDir, runNet, pullToken string) (string, error) {
	cidName := fmt.Sprintf("cairn-ci-%s-sc-%s", sanitizeContainerToken(req.Run.ID), sanitizeContainerToken(name))
	if len(cidName) > 60 {
		cidName = cidName[:60]
	}
	img := svc.Image
	if req.Compose.EffectiveUseCache(svc) {
		img = RewriteImageForCache(img, e.Cache.CairnHost(), e.Cache.OCIUpstreams)
	}
	args := []string{
		"run", "-d",
		"--name", cidName,
		"--label", ciResourceLabel,
		"--network", runNet,
		"--network-alias", name,
		"--security-opt", "no-new-privileges:true",
	}
	envKeys := make([]string, 0, len(svc.Environment))
	for k := range svc.Environment {
		envKeys = append(envKeys, k)
	}
	slices.Sort(envKeys)
	for _, k := range envKeys {
		args = append(args, "-e", k+"="+svc.Environment[k])
	}
	if svc.Healthcheck != nil && !svc.Healthcheck.Disable && len(svc.Healthcheck.Test) > 0 {
		testCmd := strings.Join(svc.Healthcheck.Test, " ")
		if len(svc.Healthcheck.Test) >= 2 && (svc.Healthcheck.Test[0] == "CMD-SHELL" || svc.Healthcheck.Test[0] == "CMD") {
			testCmd = strings.Join(svc.Healthcheck.Test[1:], " ")
		}
		args = append(args, "--health-cmd", testCmd)
		if svc.Healthcheck.Interval != "" {
			args = append(args, "--health-interval", svc.Healthcheck.Interval)
		}
		if svc.Healthcheck.Timeout != "" {
			args = append(args, "--health-timeout", svc.Healthcheck.Timeout)
		}
		if svc.Healthcheck.Retries > 0 {
			args = append(args, "--health-retries", fmt.Sprintf("%d", svc.Healthcheck.Retries))
		}
	}
	args = append(args, img)
	if svc.Command.Shell != "" {
		args = append(args, "sh", "-c", svc.Command.Shell)
	} else if len(svc.Command.Args) > 0 {
		args = append(args, svc.Command.Args...)
	}

	_ = pullToken
	cmd := exec.CommandContext(ctx, e.runtimeBin(), args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return cidName, nil
}

func (e *DockerExecutor) waitHealthy(ctx context.Context, cid string, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cmd := exec.CommandContext(ctx, e.runtimeBin(), "inspect", "--format", "{{.State.Health.Status}}", cid)
		out, err := cmd.Output()
		if err == nil {
			status := strings.TrimSpace(string(out))
			if status == "healthy" {
				return nil
			}
			if status == "unhealthy" {
				return errors.New("container reported unhealthy")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
	return fmt.Errorf("timed out after %s waiting for healthy status", maxWait)
}

func (e *DockerExecutor) runCmdSilent(ctx context.Context, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e *DockerExecutor) finishJobOK(ctx context.Context, job *storage.CIJob, logBuf *boundedBuffer, secrets []string, cb PipelineCallbacks) error {
	now := time.Now().UTC()
	job.Status = storage.CIStatusPassed
	job.ExitCode = 0
	job.Logs = scrubSecrets(logBuf.String(), secrets...)
	job.FinishedAt = &now
	return cb.UpdateJob(ctx, *job)
}

func (e *DockerExecutor) finishJobError(ctx context.Context, job *storage.CIJob, logBuf *boundedBuffer, secrets []string, exitCode int, err error, cb PipelineCallbacks) error {
	now := time.Now().UTC()
	if ctx.Err() != nil {
		job.Status = storage.CIStatusCanceled
	} else {
		job.Status = storage.CIStatusFailed
	}
	job.ExitCode = exitCode
	rawLogs := logBuf.String()
	if err != nil && !strings.Contains(rawLogs, err.Error()) {
		if rawLogs != "" && !strings.HasSuffix(rawLogs, "\n") {
			rawLogs += "\n"
		}
		rawLogs += "ERROR: " + err.Error() + "\n"
	}
	job.Logs = scrubSecrets(rawLogs, secrets...)
	job.FinishedAt = &now
	_ = cb.UpdateJob(ctx, *job)
	return err
}

func pushPermissionsForJob(displayName string, pub *PublishConfig) []auth.Permission {
	repoLower := strings.ToLower(strings.Trim(displayName, "/"))
	if pub != nil {
		switch pub.Type {
		case "oci":
			target := strings.ToLower(strings.Trim(pub.Repo, "/"))
			if target == "" {
				target = repoLower
			}
			return []auth.Permission{
				{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
				{Match: []string{target, repoLower + "/ci-cache"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
			}
		case "generic":
			pkg := strings.ToLower(strings.Trim(pub.Package, "/"))
			if pkg == "" {
				pkg = repoLower
			}
			return []auth.Permission{
				{Match: []string{pkg + "/generic"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
			}
		case "apt":
			return []auth.Permission{
				{Match: []string{"**/apt"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
			}
		default:
			return []auth.Permission{
				{Match: []string{"**/" + pub.Type}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
			}
		}
	}
	// Escape-hatch `x-cairn.token: push`: allow pushing OCI images for this repo
	// and package ecosystems, while never granting push to Git repositories.
	return []auth.Permission{
		{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
		{Match: []string{
			repoLower,
			repoLower + "/ci-cache",
			"**/generic", "**/npm", "**/pypi", "**/nuget", "**/rubygems",
			"**/apt", "**/composer", "**/go", "**/cargo", "**/maven",
		}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush}},
	}
}

func writeDockerAuthConfig(dir, host, user, pass string) error {
	authStr := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	cfg := map[string]any{
		"auths": map[string]any{
			host: map[string]string{"auth": authStr},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600)
}

// CheckoutCommitTree extracts all files of commitSHA directly from git.Store
// into destDir without spawning a git subprocess.
func CheckoutCommitTree(ctx context.Context, store *git.Store, ociRepo, commitSHA, destDir string) error {
	st, _, err := store.LoadState(ctx, ociRepo)
	if err != nil {
		return err
	}
	if st == nil {
		return git.ErrRepoNotFound
	}
	objStore := store.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	commit, err := object.GetCommit(objStore, plumbing.NewHash(commitSHA))
	if err != nil {
		return fmt.Errorf("load commit %s: %w", commitSHA, err)
	}
	tree, err := commit.Tree()
	if err != nil {
		return fmt.Errorf("load tree for %s: %w", commitSHA, err)
	}

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}

	return tree.Files().ForEach(func(f *object.File) error {
		cleaned := path.Clean(strings.TrimPrefix(f.Name, "/"))
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || path.IsAbs(cleaned) {
			return fmt.Errorf("unsafe tree path %q", f.Name)
		}
		targetPath := filepath.Join(absDest, filepath.FromSlash(cleaned))
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return err
		}
		if f.Mode == filemode.Symlink {
			linkTarget, err := f.Contents()
			if err != nil {
				return err
			}
			// Only allow safe relative symlinks staying inside absDest.
			if filepath.IsAbs(linkTarget) {
				return nil
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(targetPath), linkTarget))
			rel, relErr := filepath.Rel(absDest, resolved)
			if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil
			}
			return os.Symlink(linkTarget, targetPath)
		}
		rc, err := f.Reader()
		if err != nil {
			return err
		}
		defer rc.Close()

		perm := os.FileMode(0o644)
		if f.Mode == filemode.Executable {
			perm = 0o755
		}
		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

func startLiveLogFlusher(
	baseJob storage.CIJob,
	logBuf *boundedBuffer,
	getSecrets func() []string,
	updateJob func(context.Context, storage.CIJob) error,
) func() {
	if updateJob == nil {
		return func() {}
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(logFlushInterval)
		defer ticker.Stop()
		lastLen := 0
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				cur := logBuf.String()
				if len(cur) == lastLen {
					continue
				}
				lastLen = len(cur)
				snap := baseJob
				snap.Logs = scrubSecrets(cur, getSecrets()...)
				_ = updateJob(context.Background(), snap)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-stopped
		})
	}
}

func scrubSecrets(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}

func sanitizeContainerToken(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "job"
	}
	return strings.ToLower(out)
}

type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		return b.buf.Write(p)
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		}
	} else {
		b.truncated = true
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	if b.truncated {
		s += "\n... [logs truncated at 2 MiB limit] ...\n"
	}
	return s
}
