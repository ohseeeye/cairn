// Package mirror implements proactive scheduled mirroring of upstream
// repositories into Cairn's local OCI storage.
package mirror

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocitransfer"
)

const (
	// DefaultMirrorInterval is the default sync cadence for OCI mirror targets.
	DefaultMirrorInterval = 6 * time.Hour
	// DefaultMirrorConcurrency is the default per-image concurrent blob transfer limit.
	DefaultMirrorConcurrency = 4
)

// OCIRepoSpec selects one upstream repository and its tag filters to mirror.
type OCIRepoSpec struct {
	Src         string
	Dst         string
	Tags        []string
	ExcludeTags []string
	Prune       bool
}

// OCITarget configures one upstream OCI registry to mirror periodically.
type OCITarget struct {
	Name             string
	Host             string
	Interval         time.Duration
	Concurrency      int
	IncludeReferrers bool
	Source           oci.Registry
	Repos            []OCIRepoSpec
}

// TargetStatus summarizes the configuration and latest sync pass for one mirror target.
type TargetStatus struct {
	Name        string
	Host        string
	Interval    time.Duration
	RepoCount   int
	Runs        int64
	HasLast     bool
	LastRun     time.Time
	Duration    time.Duration
	TagsSynced  int
	TagsSkipped int
	TagsPruned  int
	Errors      []string
}

// OCIRunner periodically synchronizes configured upstream OCI repositories into
// Cairn's local storage. Mirrored repositories are labeled origin=mirrored and
// upstream=<target.Name> so clients can pull them directly without pull-through
// caching while protecting them from accidental local pushes.
type OCIRunner struct {
	dest         oci.Registry
	labels       *storage.CachedLabelStore
	targets      []OCITarget
	logger       *slog.Logger
	initialDelay time.Duration

	mu     sync.RWMutex
	status map[string]*TargetStatus
}

// NewOCIRunner constructs an OCI mirror runnable.
func NewOCIRunner(dest oci.Registry, labels *storage.CachedLabelStore, targets []OCITarget, logger *slog.Logger) *OCIRunner {
	if logger == nil {
		logger = slog.Default()
	}
	copied := make([]OCITarget, len(targets))
	statusMap := make(map[string]*TargetStatus, len(targets))
	for i, t := range targets {
		if t.Interval <= 0 {
			t.Interval = DefaultMirrorInterval
		}
		if t.Concurrency <= 0 {
			t.Concurrency = DefaultMirrorConcurrency
		}
		copied[i] = t
		statusMap[t.Name] = &TargetStatus{
			Name:      t.Name,
			Host:      t.Host,
			Interval:  t.Interval,
			RepoCount: len(t.Repos),
		}
	}
	return &OCIRunner{
		dest:         dest,
		labels:       labels,
		targets:      copied,
		logger:       logger,
		initialDelay: 5 * time.Second,
		status:       statusMap,
	}
}

// Run starts one periodic sync loop per configured target and blocks until ctx
// is canceled and all active sync passes exit cleanly.
func (r *OCIRunner) Run(ctx context.Context) error {
	if r == nil || len(r.targets) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	for _, target := range r.targets {
		wg.Add(1)
		go func(t OCITarget) {
			defer wg.Done()
			r.runTarget(ctx, t)
		}(target)
	}
	wg.Wait()
	return nil
}

func (r *OCIRunner) runTarget(ctx context.Context, t OCITarget) {
	delay := min(t.Interval, r.initialDelay)
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		r.syncTarget(ctx, t)
	}

	ticker := time.NewTicker(t.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.syncTarget(ctx, t)
		}
	}
}

// SyncAll runs one immediate sync pass across every configured target.
func (r *OCIRunner) SyncAll(ctx context.Context) []TargetStatus {
	if r == nil {
		return nil
	}
	out := make([]TargetStatus, 0, len(r.targets))
	for _, t := range r.targets {
		out = append(out, r.syncTarget(ctx, t))
	}
	return out
}

// Status returns an ordered snapshot of all configured mirror targets.
func (r *OCIRunner) Status() []TargetStatus {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TargetStatus, 0, len(r.targets))
	for _, t := range r.targets {
		st := r.status[t.Name]
		if st == nil {
			continue
		}
		cp := *st
		cp.Errors = append([]string(nil), st.Errors...)
		out = append(out, cp)
	}
	return out
}

func (r *OCIRunner) syncTarget(ctx context.Context, t OCITarget) TargetStatus {
	start := time.Now()
	var (
		synced  int
		skipped int
		pruned  int
		errs    []string
	)

	for _, spec := range t.Repos {
		if ctx.Err() != nil {
			break
		}
		dst := spec.Dst
		if dst == "" {
			dst = spec.Src
		}
		if err := r.checkDestinationSafe(ctx, dst, t.Name); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", dst, err))
			continue
		}

		tags, err := resolveDesiredTags(ctx, t.Source, spec)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: list tags: %v", spec.Src, err))
			continue
		}

		desiredSet := make(map[string]bool, len(tags))
		repoHadSuccess := false
		repoHadErr := false
		for _, tag := range tags {
			if ctx.Err() != nil {
				break
			}
			desiredSet[tag] = true
			srcDesc, err := t.Source.ResolveTag(ctx, spec.Src, tag)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s:%s: resolve upstream: %v", spec.Src, tag, err))
				repoHadErr = true
				continue
			}
			if localDesc, err := r.dest.ResolveTag(ctx, dst, tag); err == nil && localDesc.Digest == srcDesc.Digest {
				skipped++
				repoHadSuccess = true
				continue
			}

			_, err = ocitransfer.Copy(ctx, t.Source, spec.Src, tag, r.dest, dst, &ocitransfer.CopyOptions{
				Tags:             []string{tag},
				Concurrency:      t.Concurrency,
				IncludeReferrers: t.IncludeReferrers,
			})
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s:%s -> %s: %v", spec.Src, tag, dst, err))
				repoHadErr = true
				continue
			}
			synced++
			repoHadSuccess = true
		}

		if repoHadSuccess {
			r.stampMirrored(ctx, dst, t.Name)
		}

		// Optional pruning: remove local mirrored tags that no longer match upstream.
		// Only prune when tag resolution and copies succeeded with zero errors for this repo.
		if spec.Prune && ctx.Err() == nil && !repoHadErr {
			localTags, err := oci.All(r.dest.Tags(ctx, dst, nil))
			if err == nil {
				for _, lt := range localTags {
					if desiredSet[lt] {
						continue
					}
					if err := r.dest.DeleteTag(ctx, dst, lt); err != nil {
						errs = append(errs, fmt.Sprintf("%s:%s: prune: %v", dst, lt, err))
						continue
					}
					pruned++
				}
			}
		}
	}

	dur := time.Since(start)
	r.mu.Lock()
	st := r.status[t.Name]
	st.Runs++
	st.HasLast = true
	st.LastRun = start.UTC()
	st.Duration = dur
	st.TagsSynced = synced
	st.TagsSkipped = skipped
	st.TagsPruned = pruned
	st.Errors = errs
	snap := *st
	snap.Errors = append([]string(nil), st.Errors...)
	r.mu.Unlock()

	if len(errs) > 0 && ctx.Err() == nil {
		r.logger.WarnContext(ctx, "oci mirror sync completed with errors",
			"mirror", t.Name, "host", t.Host,
			"synced", synced, "skipped", skipped, "pruned", pruned,
			"errors", len(errs), "first_error", errs[0], "duration", dur)
	} else if synced > 0 || pruned > 0 {
		r.logger.InfoContext(ctx, "oci mirror sync complete",
			"mirror", t.Name, "host", t.Host,
			"synced", synced, "skipped", skipped, "pruned", pruned, "duration", dur)
	} else {
		r.logger.DebugContext(ctx, "oci mirror up to date",
			"mirror", t.Name, "host", t.Host, "skipped", skipped, "duration", dur)
	}
	return snap
}

func (r *OCIRunner) checkDestinationSafe(ctx context.Context, dst, mirrorName string) error {
	if storage.IsInternalRepo(dst) || storage.IsStagingRepo(dst) {
		return errors.New("cannot mirror into reserved repository")
	}
	if r.labels == nil {
		return nil
	}
	lbls := r.labels.LookupLabels(dst)
	if lbls[storage.LabelOrigin] == storage.OriginMirrored {
		if up := lbls[storage.LabelUpstream]; up != "" && up != mirrorName {
			return fmt.Errorf("destination already mirrored by %q", up)
		}
		return nil
	}
	if lbls[storage.LabelOrigin] == storage.OriginCached {
		// Allow taking over a previously pull-through cached repo.
		return nil
	}
	// If destination already has tags without origin=mirrored/cached, refuse to overwrite hosted repo.
	for _, err := range r.dest.Tags(ctx, dst, &oci.TagsParameters{Limit: 1}) {
		if err == nil {
			return errors.New("destination already exists as a hosted repository")
		}
	}
	return nil
}

func (r *OCIRunner) stampMirrored(ctx context.Context, dst, mirrorName string) {
	if r.labels == nil {
		return
	}
	_ = r.labels.SetLabels(context.WithoutCancel(ctx), dst, map[string]string{
		storage.LabelOrigin:   storage.OriginMirrored,
		storage.LabelUpstream: mirrorName,
	})
}

func hasGlobMeta(pattern string) bool {
	return strings.ContainsAny(pattern, "*?[")
}

func resolveDesiredTags(ctx context.Context, source oci.Registry, spec OCIRepoSpec) ([]string, error) {
	// Fast path: when explicit literal tags are given with no globs and no excludes,
	// skip upstream Tags() listing completely (avoids huge paginated Docker Hub listings).
	if len(spec.Tags) > 0 && len(spec.ExcludeTags) == 0 {
		allLiteral := true
		for _, t := range spec.Tags {
			if hasGlobMeta(t) {
				allLiteral = false
				break
			}
		}
		if allLiteral {
			out := slices.Clone(spec.Tags)
			slices.Sort(out)
			return slices.Compact(out), nil
		}
	}

	allTags, err := oci.All(source.Tags(ctx, spec.Src, nil))
	if err != nil {
		return nil, err
	}
	var matched []string
	for _, tag := range allTags {
		if len(spec.Tags) > 0 && !matchesAnyTagGlob(spec.Tags, tag) {
			continue
		}
		if len(spec.ExcludeTags) > 0 && matchesAnyTagGlob(spec.ExcludeTags, tag) {
			continue
		}
		matched = append(matched, tag)
	}
	slices.Sort(matched)
	return slices.Compact(matched), nil
}

func matchesAnyTagGlob(patterns []string, tag string) bool {
	for _, p := range patterns {
		if ok, err := path.Match(p, tag); err == nil && ok {
			return true
		}
	}
	return false
}
