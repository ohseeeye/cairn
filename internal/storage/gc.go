package storage

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	// DefaultGCInterval is the default cadence between background GC sweeps.
	DefaultGCInterval = time.Hour
	// DefaultGCGracePeriod protects in-flight uploads and recently pushed
	// untagged manifests/blobs from premature collection.
	DefaultGCGracePeriod = time.Hour
)

// GCOptions configures one garbage-collection pass.
type GCOptions struct {
	// GracePeriod protects manifests, blobs, uploads, and empty repositories
	// created or modified within this window from being collected.
	// A zero GracePeriod sweeps all currently unreachable objects immediately.
	GracePeriod time.Duration

	// DryRun computes what would be reclaimed without deleting any metadata
	// or files on disk.
	DryRun bool
}

// GCStats reports what a single garbage-collection pass reclaimed (or would
// reclaim when DryRun is true).
type GCStats struct {
	ManifestsDeleted int
	BlobsDeleted     int
	UploadsDeleted   int
	ReposDeleted     int
	BytesFreed       int64
	Duration         time.Duration
	RunAt            time.Time
	DryRun           bool
	Err              string
}

// Reclaimed reports whether any orphaned objects were removed (or matched).
func (s GCStats) Reclaimed() bool {
	return s.ManifestsDeleted > 0 || s.BlobsDeleted > 0 || s.UploadsDeleted > 0 || s.ReposDeleted > 0
}

// GarbageCollector is optionally implemented by storage backends that can
// reclaim unreachable manifests, blobs, and abandoned upload sessions.
type GarbageCollector interface {
	GC(ctx context.Context, opts GCOptions) (GCStats, error)
}

// GCStatus summarizes background garbage-collection state for observability
// and the /status UI.
type GCStatus struct {
	Enabled     bool
	Supported   bool
	Interval    time.Duration
	GracePeriod time.Duration
	Runs        int64
	HasLast     bool
	Last        GCStats
}

// GCRunner periodically invokes a [GarbageCollector] in the background until
// its context is canceled.
type GCRunner struct {
	collector  GarbageCollector
	interval   time.Duration
	opts       GCOptions
	logger     *slog.Logger
	afterSweep func(context.Context, GCStats)

	mu      sync.RWMutex
	runs    int64
	hasLast bool
	last    GCStats
}

// SetAfterSweep registers a callback invoked after each successful non-dry-run
// GC sweep (for example, to refresh an in-memory label cache).
func (r *GCRunner) SetAfterSweep(fn func(context.Context, GCStats)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.afterSweep = fn
	r.mu.Unlock()
}

// NewGCRunner constructs a background GC runnable. Zero interval defaults to
// [DefaultGCInterval]; negative grace period is clamped to zero.
func NewGCRunner(collector GarbageCollector, interval time.Duration, opts GCOptions, logger *slog.Logger) *GCRunner {
	if interval <= 0 {
		interval = DefaultGCInterval
	}
	if opts.GracePeriod < 0 {
		opts.GracePeriod = 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &GCRunner{
		collector: collector,
		interval:  interval,
		opts:      opts,
		logger:    logger,
	}
}

// Run executes periodic GC sweeps until ctx is canceled. It waits for a short
// initial delay (min(interval, 1m)) before the first sweep so startup stays
// fast, then runs every interval thereafter.
func (r *GCRunner) Run(ctx context.Context) error {
	if r == nil || r.collector == nil {
		return nil
	}
	initialDelay := min(r.interval, time.Minute)
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return nil
	case <-timer.C:
		_, _ = r.RunOnce(ctx)
	}

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_, _ = r.RunOnce(ctx)
		}
	}
}

// RunOnce performs one garbage-collection pass immediately and records stats.
func (r *GCRunner) RunOnce(ctx context.Context) (GCStats, error) {
	if r == nil || r.collector == nil {
		return GCStats{}, nil
	}
	stats, err := r.collector.GC(ctx, r.opts)
	if stats.RunAt.IsZero() {
		stats.RunAt = time.Now().UTC()
	}
	if err != nil {
		stats.Err = err.Error()
		if ctx.Err() == nil {
			r.logger.WarnContext(ctx, "storage gc failed", "error", err, "duration", stats.Duration)
		}
	} else if stats.Reclaimed() {
		r.logger.InfoContext(ctx, "storage gc sweep complete",
			"manifests_deleted", stats.ManifestsDeleted,
			"blobs_deleted", stats.BlobsDeleted,
			"uploads_deleted", stats.UploadsDeleted,
			"repos_deleted", stats.ReposDeleted,
			"bytes_freed", stats.BytesFreed,
			"duration", stats.Duration,
		)
	} else {
		r.logger.DebugContext(ctx, "storage gc sweep clean", "duration", stats.Duration)
	}

	r.mu.Lock()
	r.runs++
	r.hasLast = true
	r.last = stats
	afterSweep := r.afterSweep
	r.mu.Unlock()

	if err == nil && !stats.DryRun && afterSweep != nil {
		afterSweep(ctx, stats)
	}
	return stats, err
}

// Status returns a snapshot of the runner's configuration and most recent pass.
func (r *GCRunner) Status() GCStatus {
	if r == nil {
		return GCStatus{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return GCStatus{
		Enabled:     true,
		Supported:   r.collector != nil,
		Interval:    r.interval,
		GracePeriod: r.opts.GracePeriod,
		Runs:        r.runs,
		HasLast:     r.hasLast,
		Last:        r.last,
	}
}
