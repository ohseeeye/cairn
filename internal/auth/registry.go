package auth

import (
	"context"
	"io"
	"iter"
	"net/http"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

// NamespaceRegistry wraps reg so every OCI operation is transparently scoped
// under "ns/<namespace>/" based on the tenant namespace attached to ctx.
// When requireNamespace is true, calls without a namespace fail closed.
func NamespaceRegistry(reg oci.Registry, requireNamespace bool) oci.Registry {
	return storage.NewNamespaceRegistry(reg, requireNamespace)
}

// ScopeRegistry wraps reg so every operation enforces the repository
// permissions of the [Principal] attached to ctx (falling back to configured
// anonymous permissions when no principal is on ctx). Optional [oci.TagHistory]
// and [ociserver.Redirecter] capabilities on reg are preserved.
func (a *BasicAuthenticator) ScopeRegistry(reg oci.Registry) oci.Registry {
	if a == nil || reg == nil {
		return reg
	}
	base := &scopedRegistry{
		Registry: reg,
		auth:     a,
	}
	history, hasHistory := oci.As[oci.TagHistory](reg)
	redirecter, hasRedirecter := oci.As[ociserver.Redirecter](reg)
	switch {
	case hasHistory && hasRedirecter:
		return &scopedFullRegistry{scopedRegistry: base, history: history, redirecter: redirecter}
	case hasHistory:
		return &scopedHistoryRegistry{scopedRegistry: base, history: history}
	case hasRedirecter:
		return &scopedRedirectRegistry{scopedRegistry: base, redirecter: redirecter}
	default:
		return base
	}
}

type scopedRegistry struct {
	oci.Registry
	auth *BasicAuthenticator
}

var (
	_ oci.Registry              = (*scopedRegistry)(nil)
	_ storage.RepositoryCreator = (*scopedRegistry)(nil)
	_ storage.RepositoryDeleter = (*scopedRegistry)(nil)
)

func (s *scopedRegistry) principal(ctx context.Context) (Principal, bool) {
	if p, ok := PrincipalFromContext(ctx); ok {
		return p, true
	}
	if s.auth.anonymous != nil {
		return s.auth.attachLabels(*s.auth.anonymous), true
	}
	return Principal{}, false
}

func (s *scopedRegistry) check(ctx context.Context, repo string, action Action) error {
	p, ok := s.principal(ctx)
	if !ok {
		return oci.ErrUnauthorized
	}
	if p.Can(repo, action) {
		return nil
	}
	if p.Anonymous {
		return oci.ErrUnauthorized
	}
	return oci.ErrDenied
}

func (s *scopedRegistry) Repositories(ctx context.Context, startAfter string) iter.Seq2[string, error] {
	p, ok := s.principal(ctx)
	if !ok {
		return oci.ErrorSeq[string](oci.ErrUnauthorized)
	}
	if !p.HasAnyAction(ActionPull) {
		if p.Anonymous {
			return oci.ErrorSeq[string](oci.ErrUnauthorized)
		}
		return func(func(string, error) bool) {}
	}
	return func(yield func(string, error) bool) {
		for repo, err := range s.Registry.Repositories(ctx, startAfter) {
			if err != nil {
				yield("", err)
				return
			}
			if !p.Can(repo, ActionPull) {
				continue
			}
			if !yield(repo, nil) {
				return
			}
		}
	}
}

func (s *scopedRegistry) Tags(ctx context.Context, repo string, params *oci.TagsParameters) iter.Seq2[string, error] {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.ErrorSeq[string](err)
	}
	return s.Registry.Tags(ctx, repo, params)
}

func (s *scopedRegistry) Referrers(ctx context.Context, repo string, digest oci.Digest, params *oci.ReferrersParameters) iter.Seq2[oci.Descriptor, error] {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.ErrorSeq[oci.Descriptor](err)
	}
	return s.Registry.Referrers(ctx, repo, digest, params)
}

func (s *scopedRegistry) ResolveBlob(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.Descriptor{}, err
	}
	return s.Registry.ResolveBlob(ctx, repo, digest)
}

func (s *scopedRegistry) ResolveManifest(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.Descriptor{}, err
	}
	return s.Registry.ResolveManifest(ctx, repo, digest)
}

func (s *scopedRegistry) ResolveTag(ctx context.Context, repo, tag string) (oci.Descriptor, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.Descriptor{}, err
	}
	return s.Registry.ResolveTag(ctx, repo, tag)
}

func (s *scopedRegistry) GetBlob(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return nil, err
	}
	return s.Registry.GetBlob(ctx, repo, digest)
}

func (s *scopedRegistry) GetBlobRange(ctx context.Context, repo string, digest oci.Digest, offset0, offset1 int64) (oci.BlobReader, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return nil, err
	}
	return s.Registry.GetBlobRange(ctx, repo, digest, offset0, offset1)
}

func (s *scopedRegistry) GetManifest(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return nil, err
	}
	return s.Registry.GetManifest(ctx, repo, digest)
}

func (s *scopedRegistry) GetTag(ctx context.Context, repo, tag string) (oci.BlobReader, error) {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return nil, err
	}
	return s.Registry.GetTag(ctx, repo, tag)
}

func (s *scopedRegistry) PushBlob(ctx context.Context, repo string, desc oci.Descriptor, r io.Reader) (oci.Descriptor, error) {
	if err := s.check(ctx, repo, ActionPush); err != nil {
		return oci.Descriptor{}, err
	}
	return s.Registry.PushBlob(ctx, repo, desc, r)
}

func (s *scopedRegistry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	if err := s.check(ctx, repo, ActionPush); err != nil {
		return nil, err
	}
	return s.Registry.PushBlobChunked(ctx, repo, chunkSize)
}

func (s *scopedRegistry) PushBlobChunkedResume(ctx context.Context, repo, id string, offset int64, chunkSize int) (oci.BlobWriter, error) {
	if err := s.check(ctx, repo, ActionPush); err != nil {
		return nil, err
	}
	return s.Registry.PushBlobChunkedResume(ctx, repo, id, offset, chunkSize)
}

func (s *scopedRegistry) MountBlob(ctx context.Context, fromRepo, toRepo string, digest oci.Digest) (oci.Descriptor, error) {
	if err := s.check(ctx, fromRepo, ActionPull); err != nil {
		return oci.Descriptor{}, err
	}
	if err := s.check(ctx, toRepo, ActionPush); err != nil {
		return oci.Descriptor{}, err
	}
	return s.Registry.MountBlob(ctx, fromRepo, toRepo, digest)
}

func (s *scopedRegistry) PushManifest(ctx context.Context, repo string, data []byte, mediaType string, params *oci.PushManifestParameters) (oci.TaggedDescriptor, error) {
	if err := s.check(ctx, repo, ActionPush); err != nil {
		return oci.TaggedDescriptor{}, err
	}
	return s.Registry.PushManifest(ctx, repo, data, mediaType, params)
}

func (s *scopedRegistry) DeleteBlob(ctx context.Context, repo string, digest oci.Digest) error {
	if err := s.check(ctx, repo, ActionDelete); err != nil {
		return err
	}
	return s.Registry.DeleteBlob(ctx, repo, digest)
}

func (s *scopedRegistry) DeleteManifest(ctx context.Context, repo string, digest oci.Digest) error {
	if err := s.check(ctx, repo, ActionDelete); err != nil {
		return err
	}
	return s.Registry.DeleteManifest(ctx, repo, digest)
}

func (s *scopedRegistry) DeleteTag(ctx context.Context, repo, tag string) error {
	if err := s.check(ctx, repo, ActionDelete); err != nil {
		return err
	}
	return s.Registry.DeleteTag(ctx, repo, tag)
}

func (s *scopedRegistry) CreateRepository(ctx context.Context, repo string) error {
	if err := s.check(ctx, repo, ActionPush); err != nil {
		return err
	}
	return storage.CreateRepository(ctx, s.Registry, repo)
}

func (s *scopedRegistry) DeleteRepository(ctx context.Context, repo string) error {
	if err := s.check(ctx, repo, ActionDelete); err != nil {
		return err
	}
	return storage.DeleteRepository(ctx, s.Registry, repo)
}

type scopedHistoryRegistry struct {
	*scopedRegistry
	history oci.TagHistory
}

func (s *scopedHistoryRegistry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.ErrorSeq[oci.Descriptor](err)
	}
	return s.history.TagHistory(ctx, repo, tag, params)
}

type scopedRedirectRegistry struct {
	*scopedRegistry
	redirecter ociserver.Redirecter
}

func (s *scopedRedirectRegistry) Redirect(req *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	if req != nil {
		if err := s.check(req.Context(), repo, ActionPull); err != nil {
			return false, "", err
		}
	}
	return s.redirecter.Redirect(req, desc, repo)
}

type scopedFullRegistry struct {
	*scopedRegistry
	history    oci.TagHistory
	redirecter ociserver.Redirecter
}

func (s *scopedFullRegistry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	if err := s.check(ctx, repo, ActionPull); err != nil {
		return oci.ErrorSeq[oci.Descriptor](err)
	}
	return s.history.TagHistory(ctx, repo, tag, params)
}

func (s *scopedFullRegistry) Redirect(req *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	if req != nil {
		if err := s.check(req.Context(), repo, ActionPull); err != nil {
			return false, "", err
		}
	}
	return s.redirecter.Redirect(req, desc, repo)
}
