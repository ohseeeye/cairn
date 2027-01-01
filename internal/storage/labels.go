package storage

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"
)

// Reserved system label keys managed by Cairn's upstream cache layer.
const (
	LabelOrigin     = "origin"
	LabelUpstream   = "upstream"
	LabelUpstreamID = "upstream_id"
	LabelVisibility = "visibility"

	OriginCached   = "cached"
	OriginMirrored = "mirrored"
	OriginHosted   = "hosted"

	// InternalRepoPrefix marks Cairn-owned metadata repositories (such as
	// cairn-internal/labels on S3/memory backends) that must not be exposed
	// via /v2, /pkg, /git, or user catalogs.
	InternalRepoPrefix = "cairn-internal/"

	// StagingRepoPrefix marks temporary upload staging repositories (such as
	// cairn-staging/uploads) used internally by /pkg handlers. Staging repos are
	// writable by internal package handlers on HostedRegistry, but hidden from
	// /v2 HTTP callers, catalogs, and UI views.
	StagingRepoPrefix = "cairn-staging/"
)

// IsInternalRepo reports whether repo is a reserved Cairn internal metadata
// repository (either bare or under a tenant namespace prefix ns/<ns>/).
func IsInternalRepo(repo string) bool {
	_, bare, _ := StripAnyNamespace(repo)
	return bare == "cairn-internal" || strings.HasPrefix(bare, InternalRepoPrefix)
}

// IsStagingRepo reports whether repo is a reserved Cairn upload staging
// repository (either bare or under a tenant namespace prefix ns/<ns>/).
func IsStagingRepo(repo string) bool {
	_, bare, _ := StripAnyNamespace(repo)
	return bare == "cairn-staging" || strings.HasPrefix(bare, StagingRepoPrefix)
}

// IsSystemLabelKey reports whether key is managed automatically by Cairn and
// should not be mutated via user/admin label forms.
func IsSystemLabelKey(key string) bool {
	switch key {
	case LabelOrigin, LabelUpstream, LabelUpstreamID:
		return true
	default:
		return false
	}
}

// ValidateLabelKey checks that key is a valid lowercase label key
// ([a-z0-9][a-z0-9._-]{0,62}).
func ValidateLabelKey(key string) error {
	if len(key) == 0 || len(key) > 63 {
		return fmt.Errorf("label key %q must be 1..63 characters", key)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return fmt.Errorf("label key %q must start with [a-z0-9]", key)
			}
			continue
		}
		if !alnum && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("label key %q contains invalid character %q", key, c)
		}
	}
	return nil
}

// ValidateLabelValue checks that val is a non-empty safe label value
// (1..128 ASCII chars from [A-Za-z0-9._:@/-]).
func ValidateLabelValue(val string) error {
	if len(val) == 0 || len(val) > 128 {
		return fmt.Errorf("label value %q must be 1..128 characters", val)
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '@' || c == '/' || c == '-'
		if !ok {
			return fmt.Errorf("label value %q contains invalid character %q", val, c)
		}
	}
	return nil
}

// LabelStore persists repository-level key/value labels (both system labels
// such as origin=cached / upstream=<name> and admin labels such as
// visibility=public or project=<name>).
type LabelStore interface {
	GetLabels(ctx context.Context, repo string) (map[string]string, error)
	AllLabels(ctx context.Context) (map[string]map[string]string, error)
	SetLabels(ctx context.Context, repo string, labels map[string]string) error
	DeleteLabel(ctx context.Context, repo, key string) error
	DeleteRepoLabels(ctx context.Context, repo string) error
}

const labelRefreshErrorBackoff = 5 * time.Second

// CachedLabelStore wraps a [LabelStore] with a thread-safe in-memory snapshot
// so hot-path permission checks (LookupLabels) run in O(1) without hitting
// SQLite or S3 on every HTTP request.
type CachedLabelStore struct {
	store LabelStore
	ttl   time.Duration
	now   func() time.Time

	refreshMu sync.Mutex

	mu        sync.RWMutex
	snapshot  map[string]map[string]string
	loadedAt  time.Time
	lastErrAt time.Time
	loaded    bool
}

// NewCachedLabelStore constructs a CachedLabelStore backed by store and
// immediately loads the initial snapshot. When ttl > 0 (for example on
// multi-node S3), snapshots are periodically refreshed; ttl <= 0 refreshes only
// on initial load and local writes.
func NewCachedLabelStore(store LabelStore, ttl time.Duration) (*CachedLabelStore, error) {
	if store == nil {
		return nil, errors.New("storage: nil LabelStore")
	}
	c := &CachedLabelStore{
		store: store,
		ttl:   ttl,
		now:   time.Now,
	}
	if err := c.Refresh(context.Background()); err != nil {
		return nil, err
	}
	return c, nil
}

// NewLazyCachedLabelStore constructs a CachedLabelStore that defers its first
// backing-store read until the first lookup (suitable for remote S3 backends so
// startup does not require immediate network I/O).
func NewLazyCachedLabelStore(store LabelStore, ttl time.Duration) *CachedLabelStore {
	return &CachedLabelStore{
		store: store,
		ttl:   ttl,
		now:   time.Now,
	}
}

// Refresh reloads the full label snapshot from the backing store.
func (c *CachedLabelStore) Refresh(ctx context.Context) error {
	all, err := c.store.AllLabels(ctx)
	if err != nil {
		return err
	}
	copied := make(map[string]map[string]string, len(all))
	for repo, kv := range all {
		if len(kv) > 0 {
			copied[repo] = maps.Clone(kv)
		}
	}
	c.mu.Lock()
	c.snapshot = copied
	c.loadedAt = c.now()
	c.lastErrAt = time.Time{}
	c.loaded = true
	c.mu.Unlock()
	return nil
}

func (c *CachedLabelStore) maybeRefresh() {
	if c.ttl <= 0 {
		return
	}
	now := c.now()
	c.mu.RLock()
	loaded := c.loaded
	stale := !loaded || now.Sub(c.loadedAt) >= c.ttl
	inBackoff := !c.lastErrAt.IsZero() && now.Sub(c.lastErrAt) < labelRefreshErrorBackoff
	c.mu.RUnlock()
	if !stale || inBackoff {
		return
	}

	if loaded {
		// Already have a snapshot: do not block concurrent requests if a
		// refresh is already in flight.
		if !c.refreshMu.TryLock() {
			return
		}
	} else {
		c.refreshMu.Lock()
	}
	defer c.refreshMu.Unlock()

	// Re-check staleness and backoff after acquiring refreshMu so concurrent
	// callers share a single backing-store probe.
	now = c.now()
	c.mu.RLock()
	stale = !c.loaded || now.Sub(c.loadedAt) >= c.ttl
	inBackoff = !c.lastErrAt.IsZero() && now.Sub(c.lastErrAt) < labelRefreshErrorBackoff
	c.mu.RUnlock()
	if !stale || inBackoff {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := c.Refresh(ctx)
	cancel()
	if err != nil {
		c.mu.Lock()
		c.lastErrAt = c.now()
		c.mu.Unlock()
	}
}

// LookupLabels returns a cloned copy of the labels for repo from memory.
// Safe for synchronous use on every authorization check.
func (c *CachedLabelStore) LookupLabels(repo string) map[string]string {
	if c == nil {
		return nil
	}
	c.maybeRefresh()
	c.mu.RLock()
	kv := c.snapshot[repo]
	var out map[string]string
	if len(kv) > 0 {
		out = maps.Clone(kv)
	}
	c.mu.RUnlock()
	return out
}

// IsCached reports whether repo is currently labeled origin=cached.
func (c *CachedLabelStore) IsCached(repo string) bool {
	if c == nil {
		return false
	}
	c.maybeRefresh()
	c.mu.RLock()
	cached := c.snapshot[repo][LabelOrigin] == OriginCached
	c.mu.RUnlock()
	return cached
}

// IsMirrored reports whether repo is currently labeled origin=mirrored.
func (c *CachedLabelStore) IsMirrored(repo string) bool {
	if c == nil {
		return false
	}
	c.maybeRefresh()
	c.mu.RLock()
	mirrored := c.snapshot[repo][LabelOrigin] == OriginMirrored
	c.mu.RUnlock()
	return mirrored
}

// GetLabels implements [LabelStore].
func (c *CachedLabelStore) GetLabels(_ context.Context, repo string) (map[string]string, error) {
	return c.LookupLabels(repo), nil
}

// AllLabels implements [LabelStore], returning a cloned snapshot.
func (c *CachedLabelStore) AllLabels(_ context.Context) (map[string]map[string]string, error) {
	c.maybeRefresh()
	c.mu.RLock()
	out := make(map[string]map[string]string, len(c.snapshot))
	for repo, kv := range c.snapshot {
		if len(kv) > 0 {
			out[repo] = maps.Clone(kv)
		}
	}
	c.mu.RUnlock()
	return out, nil
}

// SetLabel validates and sets a single label on repo.
func (c *CachedLabelStore) SetLabel(ctx context.Context, repo, key, value string) error {
	return c.SetLabels(ctx, repo, map[string]string{key: value})
}

// SetLabels validates and merges labels onto repo, updating the in-memory snapshot.
func (c *CachedLabelStore) SetLabels(ctx context.Context, repo string, labels map[string]string) error {
	if len(labels) == 0 {
		return nil
	}
	for k, v := range labels {
		if err := ValidateLabelKey(k); err != nil {
			return err
		}
		if err := ValidateLabelValue(v); err != nil {
			return err
		}
	}
	if err := c.store.SetLabels(ctx, repo, labels); err != nil {
		return err
	}
	c.mu.Lock()
	if c.snapshot == nil {
		c.snapshot = make(map[string]map[string]string)
	}
	cur := c.snapshot[repo]
	if cur == nil {
		cur = make(map[string]string, len(labels))
		c.snapshot[repo] = cur
	}
	maps.Copy(cur, labels)
	c.loadedAt = c.now()
	c.loaded = true
	c.mu.Unlock()
	return nil
}

// DeleteLabel removes key from repo's labels.
func (c *CachedLabelStore) DeleteLabel(ctx context.Context, repo, key string) error {
	if err := c.store.DeleteLabel(ctx, repo, key); err != nil {
		return err
	}
	c.mu.Lock()
	if cur := c.snapshot[repo]; cur != nil {
		delete(cur, key)
		if len(cur) == 0 {
			delete(c.snapshot, repo)
		}
	}
	c.loadedAt = c.now()
	c.mu.Unlock()
	return nil
}

// DeleteRepoLabels removes all labels associated with repo.
func (c *CachedLabelStore) DeleteRepoLabels(ctx context.Context, repo string) error {
	if err := c.store.DeleteRepoLabels(ctx, repo); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.snapshot, repo)
	c.loadedAt = c.now()
	c.mu.Unlock()
	return nil
}

// LookupLabelsContext scopes repo to the namespace on ctx before looking up labels.
func (c *CachedLabelStore) LookupLabelsContext(ctx context.Context, repo string) map[string]string {
	return c.LookupLabels(ScopeRepo(NamespaceFromContext(ctx), repo))
}

// IsCachedContext reports whether repo (scoped to ctx's namespace) is labeled origin=cached.
func (c *CachedLabelStore) IsCachedContext(ctx context.Context, repo string) bool {
	return c.IsCached(ScopeRepo(NamespaceFromContext(ctx), repo))
}

// IsMirroredContext reports whether repo (scoped to ctx's namespace) is labeled origin=mirrored.
func (c *CachedLabelStore) IsMirroredContext(ctx context.Context, repo string) bool {
	return c.IsMirrored(ScopeRepo(NamespaceFromContext(ctx), repo))
}

// SetLabelContext validates and sets a single label on repo scoped to ctx's namespace.
func (c *CachedLabelStore) SetLabelContext(ctx context.Context, repo, key, value string) error {
	return c.SetLabel(ctx, ScopeRepo(NamespaceFromContext(ctx), repo), key, value)
}

// SetLabelsContext validates and merges labels onto repo scoped to ctx's namespace.
func (c *CachedLabelStore) SetLabelsContext(ctx context.Context, repo string, labels map[string]string) error {
	return c.SetLabels(ctx, ScopeRepo(NamespaceFromContext(ctx), repo), labels)
}

// DeleteLabelContext removes key from repo scoped to ctx's namespace.
func (c *CachedLabelStore) DeleteLabelContext(ctx context.Context, repo, key string) error {
	return c.DeleteLabel(ctx, ScopeRepo(NamespaceFromContext(ctx), repo), key)
}

// DeleteRepoLabelsContext removes all labels for repo scoped to ctx's namespace.
func (c *CachedLabelStore) DeleteRepoLabelsContext(ctx context.Context, repo string) error {
	return c.DeleteRepoLabels(ctx, ScopeRepo(NamespaceFromContext(ctx), repo))
}

// ClearCachedLabels strips system cache labels (origin, upstream, upstream_id)
// when a repository is explicitly promoted/pushed as a hosted repository.
func (c *CachedLabelStore) ClearCachedLabels(ctx context.Context, repo string) error {
	if c == nil || !c.IsCached(repo) {
		return nil
	}
	for _, k := range []string{LabelOrigin, LabelUpstream, LabelUpstreamID} {
		if err := c.DeleteLabel(ctx, repo, k); err != nil {
			return err
		}
	}
	return nil
}
