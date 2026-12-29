package storage

import (
	"context"
	"io"
	"iter"
	"net/http"
	"strings"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

// NewCacheRegistry wraps a sparse-enabled view of the unified OCI backend for
// a single upstream pull-through cache. It:
//   - Refuses to read from or overwrite any repository that already exists as a
//     hosted repository (not labeled origin=cached).
//   - Isolates upstream identity changes (upstreamID) so switching private
//     upstream credentials never serves stale cached entries from another account.
//   - Stamps origin=cached, upstream=<name>, upstream_id=<id> on cached writes.
//   - Preserves ociserver.Redirecter when sparse implements it (e.g. ocis3).
func NewCacheRegistry(sparse oci.Registry, labels *CachedLabelStore, upstreamName, upstreamID string) oci.Registry {
	base := &cacheRegistry{
		Registry:     sparse,
		labels:       labels,
		upstreamName: upstreamName,
		upstreamID:   upstreamID,
	}
	if rd, ok := sparse.(ociserver.Redirecter); ok {
		return &cacheRedirectRegistry{cacheRegistry: base, redirecter: rd}
	}
	return base
}

type cacheRedirectRegistry struct {
	*cacheRegistry
	redirecter ociserver.Redirecter
}

func (c *cacheRedirectRegistry) Redirect(r *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	if IsInternalRepo(repo) {
		return false, "", nil
	}
	return c.redirecter.Redirect(r, desc, repo)
}

// ParseUpstreamCacheNamespace extracts the logical upstream name and identity
// hash from Cairn's cache namespace format (e.g. "dockerhub-<sha256>" or
// "pkg-npm-npmjs-<sha256>").
func ParseUpstreamCacheNamespace(namespace string) (name, id string) {
	if i := strings.LastIndexByte(namespace, '-'); i > 0 && len(namespace)-i-1 >= 16 {
		prefix := namespace[:i]
		hash := namespace[i+1:]
		if len(hash) > 16 {
			hash = hash[:16]
		}
		// Strip "pkg-<ecosystem>-" prefix (e.g. "pkg-npm-npmjs" -> "npmjs").
		if rest, ok := strings.CutPrefix(prefix, "pkg-"); ok {
			if _, afterEco, ok := strings.Cut(rest, "-"); ok && afterEco != "" {
				prefix = afterEco
			}
		}
		return prefix, hash
	}
	return namespace, ""
}

type cacheRegistry struct {
	oci.Registry
	labels       *CachedLabelStore
	upstreamName string
	upstreamID   string
}

func (c *cacheRegistry) hasAnyTag(ctx context.Context, repo string) bool {
	for _, err := range c.Registry.Tags(ctx, repo, &oci.TagsParameters{Limit: 1}) {
		return err == nil
	}
	return false
}

func (c *cacheRegistry) canReadCached(ctx context.Context, repo string) bool {
	if IsInternalRepo(repo) {
		return false
	}
	if c.labels == nil {
		return true
	}
	lbls := c.labels.LookupLabels(repo)
	if lbls[LabelOrigin] != OriginCached {
		// If the repo already has content in unified storage without origin=cached,
		// it is a hosted repository and must not be treated as an upstream cache hit.
		if c.hasAnyTag(ctx, repo) {
			return false
		}
		return true
	}
	if c.upstreamID != "" && lbls[LabelUpstreamID] != "" && lbls[LabelUpstreamID] != c.upstreamID {
		return false
	}
	return true
}

func (c *cacheRegistry) canWriteCached(ctx context.Context, repo string) bool {
	if IsInternalRepo(repo) {
		return false
	}
	if c.labels == nil {
		return true
	}
	lbls := c.labels.LookupLabels(repo)
	if lbls[LabelOrigin] != OriginCached && c.hasAnyTag(ctx, repo) {
		return false
	}
	return true
}

func (c *cacheRegistry) stampCached(ctx context.Context, repo string) {
	if c.labels == nil {
		return
	}
	lbls := map[string]string{
		LabelOrigin: OriginCached,
	}
	if c.upstreamName != "" {
		lbls[LabelUpstream] = c.upstreamName
	}
	if c.upstreamID != "" {
		lbls[LabelUpstreamID] = c.upstreamID
	}
	_ = c.labels.SetLabels(context.WithoutCancel(ctx), repo, lbls)
}

func (c *cacheRegistry) GetTag(ctx context.Context, repo, tag string) (oci.BlobReader, error) {
	if !c.canReadCached(ctx, repo) {
		return nil, oci.ErrNameUnknown
	}
	return c.Registry.GetTag(ctx, repo, tag)
}

func (c *cacheRegistry) ResolveTag(ctx context.Context, repo, tag string) (oci.Descriptor, error) {
	if !c.canReadCached(ctx, repo) {
		return oci.Descriptor{}, oci.ErrNameUnknown
	}
	return c.Registry.ResolveTag(ctx, repo, tag)
}

func (c *cacheRegistry) GetManifest(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	if !c.canReadCached(ctx, repo) {
		return nil, oci.ErrNameUnknown
	}
	return c.Registry.GetManifest(ctx, repo, digest)
}

func (c *cacheRegistry) ResolveManifest(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	if !c.canReadCached(ctx, repo) {
		return oci.Descriptor{}, oci.ErrNameUnknown
	}
	return c.Registry.ResolveManifest(ctx, repo, digest)
}

func (c *cacheRegistry) GetBlob(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	if !c.canReadCached(ctx, repo) {
		return nil, oci.ErrNameUnknown
	}
	return c.Registry.GetBlob(ctx, repo, digest)
}

func (c *cacheRegistry) GetBlobRange(ctx context.Context, repo string, digest oci.Digest, offset0, offset1 int64) (oci.BlobReader, error) {
	if !c.canReadCached(ctx, repo) {
		return nil, oci.ErrNameUnknown
	}
	return c.Registry.GetBlobRange(ctx, repo, digest, offset0, offset1)
}

func (c *cacheRegistry) ResolveBlob(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	if !c.canReadCached(ctx, repo) {
		return oci.Descriptor{}, oci.ErrNameUnknown
	}
	return c.Registry.ResolveBlob(ctx, repo, digest)
}

func (c *cacheRegistry) PushBlob(ctx context.Context, repo string, desc oci.Descriptor, r io.Reader) (oci.Descriptor, error) {
	if !c.canWriteCached(ctx, repo) {
		return oci.Descriptor{}, oci.ErrDenied
	}
	return c.Registry.PushBlob(ctx, repo, desc, r)
}

func (c *cacheRegistry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	if !c.canWriteCached(ctx, repo) {
		return nil, oci.ErrDenied
	}
	return c.Registry.PushBlobChunked(ctx, repo, chunkSize)
}

func (c *cacheRegistry) PushManifest(ctx context.Context, repo string, contents []byte, mediaType string, params *oci.PushManifestParameters) (oci.TaggedDescriptor, error) {
	if !c.canWriteCached(ctx, repo) {
		return oci.TaggedDescriptor{}, oci.ErrDenied
	}
	td, err := c.Registry.PushManifest(ctx, repo, contents, mediaType, params)
	if err != nil {
		return oci.TaggedDescriptor{}, err
	}
	c.stampCached(ctx, repo)
	return td, nil
}

func (c *cacheRegistry) Tags(ctx context.Context, repo string, params *oci.TagsParameters) iter.Seq2[string, error] {
	if !c.canReadCached(ctx, repo) {
		return func(func(string, error) bool) {}
	}
	return c.Registry.Tags(ctx, repo, params)
}

// NewHostedRegistry wraps the strict hosted backend so that:
//   - Reserved _cairn/* metadata repositories are completely invisible/inaccessible
//     to external /v2, /pkg, and /git callers.
//   - Pushing a manifest into a previously cached repo clears its system cache
//     labels (promoting it cleanly to a hosted repository).
//   - Preserves ociserver.Redirecter when base implements it (e.g. ocis3).
func NewHostedRegistry(base oci.Registry, labels *CachedLabelStore) oci.Registry {
	hr := &hostedRegistry{Registry: base, labels: labels}
	if rd, ok := base.(ociserver.Redirecter); ok {
		return &hostedRedirectRegistry{hostedRegistry: hr, redirecter: rd}
	}
	return hr
}

type hostedRedirectRegistry struct {
	*hostedRegistry
	redirecter ociserver.Redirecter
}

func (h *hostedRedirectRegistry) Redirect(r *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	if IsInternalRepo(repo) {
		return false, "", nil
	}
	return h.redirecter.Redirect(r, desc, repo)
}

type hostedRegistry struct {
	oci.Registry
	labels *CachedLabelStore
}

func (h *hostedRegistry) GetBlob(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	if IsInternalRepo(repo) {
		return nil, oci.ErrNameUnknown
	}
	return h.Registry.GetBlob(ctx, repo, digest)
}

func (h *hostedRegistry) GetBlobRange(ctx context.Context, repo string, digest oci.Digest, offset0, offset1 int64) (oci.BlobReader, error) {
	if IsInternalRepo(repo) {
		return nil, oci.ErrNameUnknown
	}
	return h.Registry.GetBlobRange(ctx, repo, digest, offset0, offset1)
}

func (h *hostedRegistry) GetManifest(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	if IsInternalRepo(repo) {
		return nil, oci.ErrNameUnknown
	}
	return h.Registry.GetManifest(ctx, repo, digest)
}

func (h *hostedRegistry) GetTag(ctx context.Context, repo, tag string) (oci.BlobReader, error) {
	if IsInternalRepo(repo) {
		return nil, oci.ErrNameUnknown
	}
	return h.Registry.GetTag(ctx, repo, tag)
}

func (h *hostedRegistry) ResolveBlob(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	if IsInternalRepo(repo) {
		return oci.Descriptor{}, oci.ErrNameUnknown
	}
	return h.Registry.ResolveBlob(ctx, repo, digest)
}

func (h *hostedRegistry) ResolveManifest(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	if IsInternalRepo(repo) {
		return oci.Descriptor{}, oci.ErrNameUnknown
	}
	return h.Registry.ResolveManifest(ctx, repo, digest)
}

func (h *hostedRegistry) ResolveTag(ctx context.Context, repo, tag string) (oci.Descriptor, error) {
	if IsInternalRepo(repo) {
		return oci.Descriptor{}, oci.ErrNameUnknown
	}
	return h.Registry.ResolveTag(ctx, repo, tag)
}

func (h *hostedRegistry) isWriteProtected(repo string) bool {
	return IsInternalRepo(repo) || (h.labels != nil && h.labels.IsMirrored(repo))
}

func (h *hostedRegistry) PushBlob(ctx context.Context, repo string, desc oci.Descriptor, r io.Reader) (oci.Descriptor, error) {
	if h.isWriteProtected(repo) {
		return oci.Descriptor{}, oci.ErrDenied
	}
	return h.Registry.PushBlob(ctx, repo, desc, r)
}

func (h *hostedRegistry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	if h.isWriteProtected(repo) {
		return nil, oci.ErrDenied
	}
	return h.Registry.PushBlobChunked(ctx, repo, chunkSize)
}

func (h *hostedRegistry) PushManifest(ctx context.Context, repo string, contents []byte, mediaType string, params *oci.PushManifestParameters) (oci.TaggedDescriptor, error) {
	if h.isWriteProtected(repo) {
		return oci.TaggedDescriptor{}, oci.ErrDenied
	}
	td, err := h.Registry.PushManifest(ctx, repo, contents, mediaType, params)
	if err != nil {
		return oci.TaggedDescriptor{}, err
	}
	if h.labels != nil {
		_ = h.labels.ClearCachedLabels(context.WithoutCancel(ctx), repo)
	}
	return td, nil
}

func (h *hostedRegistry) DeleteBlob(ctx context.Context, repo string, digest oci.Digest) error {
	if h.isWriteProtected(repo) {
		return oci.ErrDenied
	}
	return h.Registry.DeleteBlob(ctx, repo, digest)
}

func (h *hostedRegistry) DeleteManifest(ctx context.Context, repo string, digest oci.Digest) error {
	if h.isWriteProtected(repo) {
		return oci.ErrDenied
	}
	return h.Registry.DeleteManifest(ctx, repo, digest)
}

func (h *hostedRegistry) DeleteTag(ctx context.Context, repo, name string) error {
	if h.isWriteProtected(repo) {
		return oci.ErrDenied
	}
	return h.Registry.DeleteTag(ctx, repo, name)
}

func (h *hostedRegistry) Repositories(ctx context.Context, startAfter string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		for name, err := range h.Registry.Repositories(ctx, startAfter) {
			if err != nil {
				yield("", err)
				return
			}
			if IsInternalRepo(name) {
				continue
			}
			if !yield(name, nil) {
				return
			}
		}
	}
}
