package ci

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
)

// ManagerOptions configures a [Manager].
type ManagerOptions struct {
	Store       storage.CIStore
	GitStore    *git.Store
	Executor    Executor
	Auth        *auth.BasicAuthenticator
	Concurrency int
	Timeout     time.Duration
	Logger      *slog.Logger
}

// Manager orchestrates CI pipeline triggers, concurrency limits, cancellation,
// persistence, and auto-SemVer tagging.
type Manager struct {
	store    storage.CIStore
	gitStore *git.Store
	exec     Executor
	auth     *auth.BasicAuthenticator
	timeout  time.Duration
	logger   *slog.Logger

	sem chan struct{}

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup

	activeMu sync.Mutex
	active   map[string]activeRun // key: repo + "\x00" + number
}

type activeRun struct {
	repo   string
	ref    string
	event  string
	cancel context.CancelFunc
}

// NewManager creates a CI pipeline manager.
func NewManager(opts ManagerOptions) *Manager {
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 2
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		store:      opts.Store,
		gitStore:   opts.GitStore,
		exec:       opts.Executor,
		auth:       opts.Auth,
		timeout:    timeout,
		logger:     logger,
		sem:        make(chan struct{}, conc),
		baseCtx:    ctx,
		baseCancel: cancel,
		active:     make(map[string]activeRun),
	}
}

// Reconcile marks any queued/running CI runs left behind by a previous process
// as failed and cleans up any orphaned CI containers, networks, or volumes.
func (m *Manager) Reconcile(ctx context.Context) {
	if m == nil {
		return
	}
	if m.store != nil {
		if n, err := m.store.FailIncompleteCIRuns(ctx, "interrupted by server restart"); err != nil {
			m.logger.Warn("ci: failed to reconcile incomplete runs on startup", "error", err)
		} else if n > 0 {
			m.logger.Info("ci: marked interrupted runs as failed on startup", "count", n)
		}
	}
	type orphanCleaner interface {
		CleanupOrphans(context.Context) error
	}
	if cleaner, ok := m.exec.(orphanCleaner); ok {
		cleanCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := cleaner.CleanupOrphans(cleanCtx); err != nil {
			m.logger.Warn("ci: orphan container cleanup failed", "error", err)
		}
	}
}

// Close cancels all active runs and waits for background worker goroutines to exit.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.baseCancel()
	m.wg.Wait()
}

// Wait waits for all currently queued/running pipelines to finish without
// canceling them (useful in tests).
func (m *Manager) Wait() {
	if m == nil {
		return
	}
	m.wg.Wait()
}

// LoadComposeFromCommit reads and parses the first matching CI compose file
// (cairn.compose.yaml, .cairn/compose.yaml, compose.ci.yaml) from commitSHA.
// Returns (nil, "", nil) if the repository has no CI compose file at commitSHA.
func (m *Manager) LoadComposeFromCommit(ctx context.Context, ociRepo, commitSHA string) (*ComposeFile, string, error) {
	return LoadComposeFromCommit(ctx, m.gitStore, ociRepo, commitSHA)
}

// LoadComposeFromCommit reads and parses the CI compose file from commitSHA in
// gitStore. Returns (nil, "", nil) when no CI compose file exists.
func LoadComposeFromCommit(ctx context.Context, gitStore *git.Store, ociRepo, commitSHA string) (*ComposeFile, string, error) {
	st, _, err := gitStore.LoadState(ctx, ociRepo)
	if err != nil {
		return nil, "", err
	}
	if st == nil {
		return nil, "", nil
	}
	objStore := gitStore.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	commit, err := object.GetCommit(objStore, plumbing.NewHash(commitSHA))
	if err != nil {
		return nil, "", err
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, "", err
	}
	for _, candidate := range ComposeFileNames {
		f, err := tree.File(candidate)
		if err != nil {
			continue
		}
		raw, err := f.Contents()
		if err != nil {
			return nil, candidate, err
		}
		cf, err := ParseCompose([]byte(raw))
		if err != nil {
			return nil, candidate, fmt.Errorf("%s: %w", candidate, err)
		}
		return cf, candidate, nil
	}
	return nil, "", nil
}

// TriggerPush enqueues a CI pipeline for a Git branch or tag push when a
// Compose CI file exists and matches the event.
func (m *Manager) TriggerPush(ctx context.Context, ociRepo, displayName, fullRef, commitSHA, triggerUser string) (*storage.CIRun, error) {
	if m == nil || m.store == nil || m.gitStore == nil {
		return nil, nil
	}
	var event, refName string
	switch {
	case strings.HasPrefix(fullRef, "refs/tags/"):
		event = storage.CIEventTag
		refName = strings.TrimPrefix(fullRef, "refs/tags/")
	case strings.HasPrefix(fullRef, "refs/heads/"):
		event = storage.CIEventPush
		refName = strings.TrimPrefix(fullRef, "refs/heads/")
	default:
		return nil, nil
	}
	return m.enqueue(ctx, triggerRequest{
		OCIRepo:     ociRepo,
		DisplayName: displayName,
		Event:       event,
		Ref:         fullRef,
		RefName:     refName,
		CommitSHA:   commitSHA,
		TriggerUser: triggerUser,
	})
}

// TriggerPR enqueues a CI pipeline for a Pull Request (publish jobs and
// ephemeral push tokens are strictly blocked).
func (m *Manager) TriggerPR(ctx context.Context, ociRepo, displayName string, prNumber int, sourceBranch, targetBranch, commitSHA, triggerUser string) (*storage.CIRun, error) {
	if m == nil || m.store == nil || m.gitStore == nil {
		return nil, nil
	}
	return m.enqueue(ctx, triggerRequest{
		OCIRepo:      ociRepo,
		DisplayName:  displayName,
		Event:        storage.CIEventPR,
		Ref:          "refs/heads/" + strings.TrimPrefix(sourceBranch, "refs/heads/"),
		RefName:      strings.TrimPrefix(sourceBranch, "refs/heads/"),
		TargetBranch: strings.TrimPrefix(targetBranch, "refs/heads/"),
		PRNumber:     prNumber,
		CommitSHA:    commitSHA,
		TriggerUser:  triggerUser,
	})
}

// TriggerManual starts a manual CI run against ref (short branch/tag or full ref).
func (m *Manager) TriggerManual(ctx context.Context, ociRepo, displayName, ref, triggerUser string) (*storage.CIRun, error) {
	if m == nil || m.store == nil || m.gitStore == nil {
		return nil, errors.New("CI runner is not enabled")
	}
	st, _, err := m.gitStore.LoadState(ctx, ociRepo)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, git.ErrRepoNotFound
	}
	fullRef := strings.TrimSpace(ref)
	if fullRef == "" {
		fullRef = st.Head
	}
	if !strings.HasPrefix(fullRef, "refs/") {
		if _, ok := st.Refs["refs/heads/"+fullRef]; ok {
			fullRef = "refs/heads/" + fullRef
		} else if _, ok := st.Refs["refs/tags/"+fullRef]; ok {
			fullRef = "refs/tags/" + fullRef
		}
	}
	commitSHA := st.Refs[fullRef]
	if commitSHA == "" {
		return nil, fmt.Errorf("ref %q not found", ref)
	}
	refName := strings.TrimPrefix(strings.TrimPrefix(fullRef, "refs/heads/"), "refs/tags/")
	return m.enqueue(ctx, triggerRequest{
		OCIRepo:     ociRepo,
		DisplayName: displayName,
		Event:       storage.CIEventManual,
		Ref:         fullRef,
		RefName:     refName,
		CommitSHA:   commitSHA,
		TriggerUser: triggerUser,
	})
}

// CancelRun requests cancellation of an active run. Returns true if the run was
// active and signaled.
func (m *Manager) CancelRun(ociRepo string, number int) bool {
	if m == nil {
		return false
	}
	key := activeRunKey(ociRepo, number)
	m.activeMu.Lock()
	entry, ok := m.active[key]
	m.activeMu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
	return ok
}

func (m *Manager) cancelSuperseded(ociRepo, fullRef string) {
	if m == nil || fullRef == "" {
		return
	}
	var toCancel []context.CancelFunc
	m.activeMu.Lock()
	for _, entry := range m.active {
		if entry.repo == ociRepo && entry.ref == fullRef &&
			(entry.event == storage.CIEventPush || entry.event == storage.CIEventPR) &&
			entry.cancel != nil {
			toCancel = append(toCancel, entry.cancel)
		}
	}
	m.activeMu.Unlock()
	for _, fn := range toCancel {
		fn()
	}
}

// PreviewPRReleaseTag returns the predicted SemVer tag that merging sourceBranch
// into targetBranch will create if the repository enables `x-cairn.versioning: auto`.
func (m *Manager) PreviewPRReleaseTag(ctx context.Context, ociRepo, targetBranch, sourceBranch string) (string, bool) {
	if m == nil || m.gitStore == nil {
		return "", false
	}
	st, _, err := m.gitStore.LoadState(ctx, ociRepo)
	if err != nil || st == nil {
		return "", false
	}
	targetRef := "refs/heads/" + strings.TrimPrefix(targetBranch, "refs/heads/")
	sourceRef := "refs/heads/" + strings.TrimPrefix(sourceBranch, "refs/heads/")
	targetOID := st.Refs[targetRef]
	sourceOID := st.Refs[sourceRef]
	if sourceOID == "" {
		return "", false
	}

	cf, _, err := LoadComposeFromCommit(ctx, m.gitStore, ociRepo, sourceOID)
	if err != nil || cf == nil || cf.XCairn.Versioning.EffectiveMode() != "auto" {
		return "", false
	}
	defaultBr := strings.TrimPrefix(st.Head, "refs/heads/")
	if defaultBr == "" {
		defaultBr = "main"
	}
	autoBr := cf.XCairn.Versioning.Branch
	if autoBr == "" {
		autoBr = defaultBr
	}
	if strings.TrimPrefix(targetBranch, "refs/heads/") != autoBr {
		return "", false
	}
	dec, err := PreviewPRVersion(ctx, m.gitStore, ociRepo, targetOID, sourceOID, cf.XCairn.Versioning)
	if err != nil || dec == nil || dec.Skip || dec.NextTag == "" {
		return "", false
	}
	return dec.NextTag, true
}

type triggerRequest struct {
	OCIRepo      string
	DisplayName  string
	Event        string
	Ref          string
	RefName      string
	TargetBranch string
	PRNumber     int
	CommitSHA    string
	TriggerUser  string
}

func (m *Manager) enqueue(ctx context.Context, tr triggerRequest) (*storage.CIRun, error) {
	st, _, err := m.gitStore.LoadState(ctx, tr.OCIRepo)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, nil
	}
	defaultBr := strings.TrimPrefix(st.Head, "refs/heads/")
	if defaultBr == "" {
		defaultBr = "main"
	}
	displayName := tr.DisplayName
	if displayName == "" {
		displayName = st.Name
	}

	cf, filename, parseErr := LoadComposeFromCommit(ctx, m.gitStore, tr.OCIRepo, tr.CommitSHA)
	if parseErr != nil {
		// Persist a failed run so the user immediately sees why their compose file was rejected!
		now := time.Now().UTC()
		failedRun := storage.CIRun{
			ID:           newRunID(),
			Repo:         tr.OCIRepo,
			Event:        tr.Event,
			Ref:          tr.Ref,
			RefName:      tr.RefName,
			TargetBranch: tr.TargetBranch,
			PRNumber:     tr.PRNumber,
			CommitSHA:    tr.CommitSHA,
			TriggerUser:  tr.TriggerUser,
			Status:       storage.CIStatusFailed,
			Error:        parseErr.Error(),
			CreatedAt:    now,
			StartedAt:    &now,
			FinishedAt:   &now,
		}
		created, err := m.store.CreateCIRun(ctx, failedRun, []storage.CIJob{{
			RunID:      failedRun.ID,
			Repo:       tr.OCIRepo,
			Name:       "validate",
			Status:     storage.CIStatusFailed,
			ExitCode:   1,
			Logs:       fmt.Sprintf("Compose validation failed (%s):\n%s\n", filename, parseErr.Error()),
			StartedAt:  &now,
			FinishedAt: &now,
		}})
		if err != nil {
			return nil, err
		}
		return &created, nil
	}
	if cf == nil {
		if tr.Event == storage.CIEventManual {
			return nil, fmt.Errorf("no CI compose file found (expected %s)", strings.Join(ComposeFileNames, ", "))
		}
		return nil, nil
	}

	plan, err := cf.SelectJobs(tr.Event, tr.RefName, tr.TargetBranch, defaultBr)
	if err != nil {
		return nil, err
	}
	if len(plan.AllJobs) == 0 {
		if tr.Event == storage.CIEventManual {
			return nil, errors.New("no CI jobs matched this manual trigger")
		}
		return nil, nil
	}

	now := time.Now().UTC()
	runID := newRunID()
	run := storage.CIRun{
		ID:           runID,
		Repo:         tr.OCIRepo,
		Event:        tr.Event,
		Ref:          tr.Ref,
		RefName:      tr.RefName,
		TargetBranch: tr.TargetBranch,
		PRNumber:     tr.PRNumber,
		CommitSHA:    tr.CommitSHA,
		TriggerUser:  tr.TriggerUser,
		Status:       storage.CIStatusQueued,
		CreatedAt:    now,
	}
	if tr.Event == storage.CIEventTag {
		run.ReleaseTag = tr.RefName
	}

	jobs := make([]storage.CIJob, 0, len(plan.AllJobs))
	for _, name := range plan.AllJobs {
		jobs = append(jobs, storage.CIJob{
			RunID:  runID,
			Repo:   tr.OCIRepo,
			Name:   name,
			Status: storage.CIStatusQueued,
		})
	}

	created, err := m.store.CreateCIRun(ctx, run, jobs)
	if err != nil {
		return nil, err
	}

	autoBr := cf.XCairn.Versioning.Branch
	if autoBr == "" {
		autoBr = defaultBr
	}
	autoVersion := cf.XCairn.Versioning.EffectiveMode() == "auto" &&
		tr.Event == storage.CIEventPush &&
		tr.RefName == autoBr

	runTimeout := m.timeout
	if cf.XCairn.Timeout != "" {
		if d, err := time.ParseDuration(cf.XCairn.Timeout); err == nil && d > 0 {
			runTimeout = d
		}
	}

	req := &PipelineRequest{
		Run:         created,
		DisplayName: displayName,
		Compose:     cf,
		Plan:        plan,
		DefaultBr:   defaultBr,
		Timeout:     runTimeout,
		AutoVersion: autoVersion,
	}

	// Cancel any superseded in-progress push/PR runs for the same branch before
	// starting the new run.
	if tr.Event == storage.CIEventPush || tr.Event == storage.CIEventPR {
		m.cancelSuperseded(tr.OCIRepo, tr.Ref)
	}

	runCtx, runCancel := context.WithCancel(m.baseCtx)
	key := activeRunKey(created.Repo, created.Number)
	m.activeMu.Lock()
	m.active[key] = activeRun{
		repo:   created.Repo,
		ref:    created.Ref,
		event:  created.Event,
		cancel: runCancel,
	}
	m.activeMu.Unlock()

	m.wg.Add(1)
	go m.runAsync(req, runCtx, runCancel)
	return &created, nil
}

func (m *Manager) runAsync(req *PipelineRequest, runCtx context.Context, runCancel context.CancelFunc) {
	defer m.wg.Done()

	key := activeRunKey(req.Run.Repo, req.Run.Number)
	defer func() {
		runCancel()
		m.activeMu.Lock()
		delete(m.active, key)
		m.activeMu.Unlock()
	}()

	// Acquire bounded concurrency slot.
	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	case <-runCtx.Done():
		m.markCanceled(req.Run)
		return
	}

	started := time.Now().UTC()
	req.Run.Status = storage.CIStatusRunning
	req.Run.StartedAt = &started
	if err := m.store.UpdateCIRun(context.Background(), req.Run); err != nil {
		m.logger.Error("ci: failed to mark run running", "repo", req.Run.Repo, "run", req.Run.Number, "error", err)
	}

	var runErr error
	if m.exec == nil {
		runErr = errors.New("no CI executor configured")
	} else {
		cb := PipelineCallbacks{
			UpdateJob: func(_ context.Context, job storage.CIJob) error {
				return m.store.UpdateCIJob(context.Background(), job)
			},
			AutoTag: func(ctx context.Context) (string, bool, error) {
				dec, err := ComputeNextVersion(ctx, m.gitStore, req.Run.Repo, req.Run.CommitSHA, req.Compose.XCairn.Versioning)
				if err != nil {
					return "", false, err
				}
				if dec.Skip {
					return dec.NextTag, true, nil
				}
				if err := CreateAutoTag(ctx, m.gitStore, req.Run.Repo, req.DisplayName, dec.NextTag, req.Run.CommitSHA); err != nil {
					return "", false, err
				}
				req.Run.ReleaseTag = dec.NextTag
				_ = m.store.UpdateCIRun(context.Background(), req.Run)
				m.logger.Info("ci: created auto-semver tag", "repo", req.DisplayName, "tag", dec.NextTag, "commit", req.Run.CommitSHA)
				return dec.NextTag, false, nil
			},
		}
		if m.auth != nil {
			cb.MintToken = m.auth.MintEphemeralToken
		}
		runErr = m.exec.RunPipeline(runCtx, req, cb)
	}

	finished := time.Now().UTC()
	req.Run.FinishedAt = &finished
	switch {
	case runCtx.Err() != nil && errors.Is(runCtx.Err(), context.Canceled):
		req.Run.Status = storage.CIStatusCanceled
		req.Run.Error = "canceled"
	case runErr != nil:
		req.Run.Status = storage.CIStatusFailed
		req.Run.Error = runErr.Error()
	default:
		req.Run.Status = storage.CIStatusPassed
		req.Run.Error = ""
	}
	if err := m.store.UpdateCIRun(context.Background(), req.Run); err != nil {
		m.logger.Error("ci: failed to update final run state", "repo", req.Run.Repo, "run", req.Run.Number, "error", err)
	}
}

func (m *Manager) markCanceled(run storage.CIRun) {
	now := time.Now().UTC()
	run.Status = storage.CIStatusCanceled
	run.Error = "canceled"
	run.FinishedAt = &now
	_ = m.store.UpdateCIRun(context.Background(), run)
}

func activeRunKey(repo string, number int) string {
	return fmt.Sprintf("%s\x00%d", repo, number)
}

func newRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
