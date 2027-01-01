package storage

import (
	"context"
	"fmt"
	"io"
	"iter"
	"net/http"
	"regexp"
	"strings"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

const namespaceRootPrefix = "ns/"

// NamespacePattern enforces valid tenant namespace names: lowercase alphanumeric,
// starting with an alphanumeric character, 1..63 characters.
var NamespacePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidateNamespace checks whether ns is a valid tenant namespace identifier.
func ValidateNamespace(ns string) error {
	if !NamespacePattern.MatchString(ns) {
		return fmt.Errorf("invalid namespace %q: must match %s", ns, NamespacePattern.String())
	}
	return nil
}

type namespaceContextKey struct{}
type trustedProxyContextKey struct{}

// WithNamespace attaches a tenant namespace to ctx. Passing "" returns ctx unchanged.
func WithNamespace(ctx context.Context, ns string) context.Context {
	if ns == "" {
		return ctx
	}
	return context.WithValue(ctx, namespaceContextKey{}, ns)
}

// NamespaceFromContext returns the tenant namespace attached to ctx, or "" in
// single-tenant / on-prem mode.
func NamespaceFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ns, _ := ctx.Value(namespaceContextKey{}).(string)
	return ns
}

// WithTrustedProxy marks ctx as originating from a cryptographically verified
// gateway/proxy so ExternalBaseURL honors X-Forwarded-Proto and X-Forwarded-Host.
func WithTrustedProxy(ctx context.Context) context.Context {
	return context.WithValue(ctx, trustedProxyContextKey{}, true)
}

// IsTrustedProxyContext reports whether ctx was marked by [WithTrustedProxy].
func IsTrustedProxyContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(trustedProxyContextKey{}).(bool)
	return v
}

// NamespacePrefix returns "ns/<ns>/" when ns is non-empty, or "" otherwise.
func NamespacePrefix(ns string) string {
	if ns == "" {
		return ""
	}
	return namespaceRootPrefix + ns + "/"
}

// ScopeRepo transparently prepends "ns/<ns>/" to repo when ns is non-empty.
func ScopeRepo(ns, repo string) string {
	if ns == "" {
		return repo
	}
	return NamespacePrefix(ns) + repo
}

// StripNamespace removes the "ns/<ns>/" prefix from repo when ns is non-empty.
// When ns is empty, it returns (repo, true).
func StripNamespace(ns, repo string) (string, bool) {
	if ns == "" {
		return repo, true
	}
	return strings.CutPrefix(repo, NamespacePrefix(ns))
}

// StripAnyNamespace strips a leading "ns/<valid-ns>/" prefix from repo if present.
func StripAnyNamespace(repo string) (ns, bare string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(repo, namespaceRootPrefix)
	if !hasPrefix {
		return "", repo, false
	}
	candidateNS, remainder, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || remainder == "" || !NamespacePattern.MatchString(candidateNS) {
		return "", repo, false
	}
	return candidateNS, remainder, true
}

// NewNamespaceRegistry wraps reg so every OCI operation is transparently
// scoped to "ns/<namespace>/" based on [NamespaceFromContext]. When no
// namespace is attached to ctx:
//   - If requireNamespace is false (default / on-prem), calls pass through untouched.
//   - If requireNamespace is true (multi-tenant gateway mode), calls fail closed
//     with [oci.ErrUnauthorized].
//
// Optional [oci.TagHistory], [ociserver.Redirecter], [RepositoryCreator],
// [RepositoryDeleter], [EmptyRepoPruner], [CatalogSearch], and [ManifestSearch]
// capabilities on reg are preserved.
func NewNamespaceRegistry(reg oci.Registry, requireNamespace bool) oci.Registry {
	if reg == nil {
		return nil
	}
	base := &namespaceRegistry{
		Registry:         reg,
		requireNamespace: requireNamespace,
	}
	history, hasHistory := oci.As[oci.TagHistory](reg)
	redirecter, hasRedirecter := oci.As[ociserver.Redirecter](reg)
	switch {
	case hasHistory && hasRedirecter:
		return &namespaceFullRegistry{namespaceRegistry: base, history: history, redirecter: redirecter}
	case hasHistory:
		return &namespaceHistoryRegistry{namespaceRegistry: base, history: history}
	case hasRedirecter:
		return &namespaceRedirectRegistry{namespaceRegistry: base, redirecter: redirecter}
	default:
		return base
	}
}

type namespaceRegistry struct {
	oci.Registry
	requireNamespace bool
}

var (
	_ oci.Registry      = (*namespaceRegistry)(nil)
	_ RepositoryCreator = (*namespaceRegistry)(nil)
	_ RepositoryDeleter = (*namespaceRegistry)(nil)
	_ EmptyRepoPruner   = (*namespaceRegistry)(nil)
)

func (n *namespaceRegistry) resolveNS(ctx context.Context) (string, error) {
	ns := NamespaceFromContext(ctx)
	if ns == "" {
		if n.requireNamespace {
			return "", oci.ErrUnauthorized
		}
		return "", nil
	}
	if err := ValidateNamespace(ns); err != nil {
		return "", oci.ErrUnauthorized
	}
	return ns, nil
}

func (n *namespaceRegistry) Repositories(ctx context.Context, startAfter string) iter.Seq2[string, error] {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.ErrorSeq[string](err)
	}
	if ns == "" {
		return n.Registry.Repositories(ctx, startAfter)
	}
	prefix := NamespacePrefix(ns)
	underlyingStart := prefix + startAfter
	return func(yield func(string, error) bool) {
		for name, err := range n.Registry.Repositories(ctx, underlyingStart) {
			if err != nil {
				yield("", err)
				return
			}
			bare, ok := strings.CutPrefix(name, prefix)
			if !ok {
				// Repositories are returned in lexical order; once past prefix, stop.
				return
			}
			if !yield(bare, nil) {
				return
			}
		}
	}
}

func (n *namespaceRegistry) Tags(ctx context.Context, repo string, params *oci.TagsParameters) iter.Seq2[string, error] {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.ErrorSeq[string](err)
	}
	return n.Registry.Tags(ctx, ScopeRepo(ns, repo), params)
}

func (n *namespaceRegistry) Referrers(ctx context.Context, repo string, digest oci.Digest, params *oci.ReferrersParameters) iter.Seq2[oci.Descriptor, error] {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.ErrorSeq[oci.Descriptor](err)
	}
	return n.Registry.Referrers(ctx, ScopeRepo(ns, repo), digest, params)
}

func (n *namespaceRegistry) ResolveBlob(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.Descriptor{}, err
	}
	return n.Registry.ResolveBlob(ctx, ScopeRepo(ns, repo), digest)
}

func (n *namespaceRegistry) ResolveManifest(ctx context.Context, repo string, digest oci.Digest) (oci.Descriptor, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.Descriptor{}, err
	}
	return n.Registry.ResolveManifest(ctx, ScopeRepo(ns, repo), digest)
}

func (n *namespaceRegistry) ResolveTag(ctx context.Context, repo, tag string) (oci.Descriptor, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.Descriptor{}, err
	}
	return n.Registry.ResolveTag(ctx, ScopeRepo(ns, repo), tag)
}

func (n *namespaceRegistry) GetBlob(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return nil, err
	}
	return n.Registry.GetBlob(ctx, ScopeRepo(ns, repo), digest)
}

func (n *namespaceRegistry) GetBlobRange(ctx context.Context, repo string, digest oci.Digest, offset0, offset1 int64) (oci.BlobReader, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return nil, err
	}
	return n.Registry.GetBlobRange(ctx, ScopeRepo(ns, repo), digest, offset0, offset1)
}

func (n *namespaceRegistry) GetManifest(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return nil, err
	}
	return n.Registry.GetManifest(ctx, ScopeRepo(ns, repo), digest)
}

func (n *namespaceRegistry) GetTag(ctx context.Context, repo, tag string) (oci.BlobReader, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return nil, err
	}
	return n.Registry.GetTag(ctx, ScopeRepo(ns, repo), tag)
}

func (n *namespaceRegistry) PushBlob(ctx context.Context, repo string, desc oci.Descriptor, r io.Reader) (oci.Descriptor, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.Descriptor{}, err
	}
	return n.Registry.PushBlob(ctx, ScopeRepo(ns, repo), desc, r)
}

func (n *namespaceRegistry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return nil, err
	}
	return n.Registry.PushBlobChunked(ctx, ScopeRepo(ns, repo), chunkSize)
}

func (n *namespaceRegistry) PushBlobChunkedResume(ctx context.Context, repo, id string, offset int64, chunkSize int) (oci.BlobWriter, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return nil, err
	}
	return n.Registry.PushBlobChunkedResume(ctx, ScopeRepo(ns, repo), id, offset, chunkSize)
}

// MountBlob scopes both fromRepo and toRepo to the caller's namespace, blocking
// cross-tenant blob-mount existence oracles.
func (n *namespaceRegistry) MountBlob(ctx context.Context, fromRepo, toRepo string, digest oci.Digest) (oci.Descriptor, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.Descriptor{}, err
	}
	return n.Registry.MountBlob(ctx, ScopeRepo(ns, fromRepo), ScopeRepo(ns, toRepo), digest)
}

func (n *namespaceRegistry) PushManifest(ctx context.Context, repo string, data []byte, mediaType string, params *oci.PushManifestParameters) (oci.TaggedDescriptor, error) {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.TaggedDescriptor{}, err
	}
	return n.Registry.PushManifest(ctx, ScopeRepo(ns, repo), data, mediaType, params)
}

func (n *namespaceRegistry) DeleteBlob(ctx context.Context, repo string, digest oci.Digest) error {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return err
	}
	return n.Registry.DeleteBlob(ctx, ScopeRepo(ns, repo), digest)
}

func (n *namespaceRegistry) DeleteManifest(ctx context.Context, repo string, digest oci.Digest) error {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return err
	}
	return n.Registry.DeleteManifest(ctx, ScopeRepo(ns, repo), digest)
}

func (n *namespaceRegistry) DeleteTag(ctx context.Context, repo, tag string) error {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return err
	}
	return n.Registry.DeleteTag(ctx, ScopeRepo(ns, repo), tag)
}

func (n *namespaceRegistry) CreateRepository(ctx context.Context, repo string) error {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return err
	}
	return CreateRepository(ctx, n.Registry, ScopeRepo(ns, repo))
}

func (n *namespaceRegistry) DeleteRepository(ctx context.Context, repo string) error {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return err
	}
	return DeleteRepository(ctx, n.Registry, ScopeRepo(ns, repo))
}

func (n *namespaceRegistry) PruneEmptyRepository(ctx context.Context, repo string) error {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return err
	}
	if pruner, ok := oci.As[EmptyRepoPruner](n.Registry); ok {
		return pruner.PruneEmptyRepository(ctx, ScopeRepo(ns, repo))
	}
	return nil
}

type namespaceHistoryRegistry struct {
	*namespaceRegistry
	history oci.TagHistory
}

func (n *namespaceHistoryRegistry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.ErrorSeq[oci.Descriptor](err)
	}
	return n.history.TagHistory(ctx, ScopeRepo(ns, repo), tag, params)
}

type namespaceRedirectRegistry struct {
	*namespaceRegistry
	redirecter ociserver.Redirecter
}

func (n *namespaceRedirectRegistry) Redirect(req *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	var ctx context.Context
	if req != nil {
		ctx = req.Context()
	}
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return false, "", err
	}
	return n.redirecter.Redirect(req, desc, ScopeRepo(ns, repo))
}

type namespaceFullRegistry struct {
	*namespaceRegistry
	history    oci.TagHistory
	redirecter ociserver.Redirecter
}

func (n *namespaceFullRegistry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return oci.ErrorSeq[oci.Descriptor](err)
	}
	return n.history.TagHistory(ctx, ScopeRepo(ns, repo), tag, params)
}

func (n *namespaceFullRegistry) Redirect(req *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	var ctx context.Context
	if req != nil {
		ctx = req.Context()
	}
	ns, err := n.resolveNS(ctx)
	if err != nil {
		return false, "", err
	}
	return n.redirecter.Redirect(req, desc, ScopeRepo(ns, repo))
}

// NewNamespaceCatalogSearch wraps cs so Catalog queries are scoped strictly to
// "ns/<namespace>/" and returned RepositorySummary names have the prefix stripped.
func NewNamespaceCatalogSearch(cs CatalogSearch, requireNamespace bool) CatalogSearch {
	if cs == nil {
		return nil
	}
	return &namespaceCatalogSearch{inner: cs, requireNamespace: requireNamespace}
}

type namespaceCatalogSearch struct {
	inner            CatalogSearch
	requireNamespace bool
}

var catalogQueryAnnotationKeys = []string{
	"org.opencontainers.image.title",
	"org.opencontainers.image.description",
	"org.ohseeeye.npm.package",
	"org.ohseeeye.go.module",
	"org.ohseeeye.cargo.crate",
	"org.ohseeeye.nuget.id",
	"org.ohseeeye.composer.package",
	"org.ohseeeye.maven.group_id",
	"org.ohseeeye.maven.artifact_id",
	"org.ohseeeye.rubygems.gem",
	"org.ohseeeye.generic.package",
	"org.ohseeeye.apt.package",
	"org.ohseeeye.git.repo",
}

func matchStrippedCatalogQuery(summary RepositorySummary, queryLower string) bool {
	if strings.Contains(strings.ToLower(summary.Name), queryLower) {
		return true
	}
	for _, k := range catalogQueryAnnotationKeys {
		if v := summary.Annotations[k]; v != "" && strings.Contains(strings.ToLower(v), queryLower) {
			return true
		}
	}
	return false
}

func (n *namespaceCatalogSearch) Catalog(ctx context.Context, params *CatalogParameters) iter.Seq2[RepositorySummary, error] {
	ns := NamespaceFromContext(ctx)
	if ns == "" {
		if n.requireNamespace {
			return oci.ErrorSeq[RepositorySummary](oci.ErrUnauthorized)
		}
		return n.inner.Catalog(ctx, params)
	}
	if err := ValidateNamespace(ns); err != nil {
		return oci.ErrorSeq[RepositorySummary](oci.ErrUnauthorized)
	}

	prefix := NamespacePrefix(ns)
	var p CatalogParameters
	if params != nil {
		p = *params
	}

	queryLower := strings.ToLower(p.Query)
	limit := p.Limit

	scoped := p
	scoped.Prefix = prefix + p.Prefix
	if p.StartAfter != "" {
		scoped.StartAfter = prefix + p.StartAfter
	}
	// Apply Query matching after stripping ns/<namespace>/ so searching for "ns"
	// or the tenant's own namespace name does not falsely match every repository.
	if queryLower != "" {
		scoped.Query = ""
		scoped.Limit = 0
	}

	return func(yield func(RepositorySummary, error) bool) {
		count := 0
		for sum, err := range n.inner.Catalog(ctx, &scoped) {
			if err != nil {
				yield(RepositorySummary{}, err)
				return
			}
			bare, ok := strings.CutPrefix(sum.Name, prefix)
			if !ok {
				continue
			}
			sum.Name = bare
			if queryLower != "" && !matchStrippedCatalogQuery(sum, queryLower) {
				continue
			}
			if !yield(sum, nil) {
				return
			}
			count++
			if limit > 0 && count >= limit {
				return
			}
		}
	}
}

// NewNamespaceManifestSearch wraps ms so Manifests queries scope repo to "ns/<namespace>/".
func NewNamespaceManifestSearch(ms ManifestSearch, requireNamespace bool) ManifestSearch {
	if ms == nil {
		return nil
	}
	return &namespaceManifestSearch{inner: ms, requireNamespace: requireNamespace}
}

type namespaceManifestSearch struct {
	inner            ManifestSearch
	requireNamespace bool
}

func (n *namespaceManifestSearch) Manifests(ctx context.Context, repo string, params *ManifestSearchParameters) iter.Seq2[oci.Descriptor, error] {
	ns := NamespaceFromContext(ctx)
	if ns == "" {
		if n.requireNamespace {
			return oci.ErrorSeq[oci.Descriptor](oci.ErrUnauthorized)
		}
		return n.inner.Manifests(ctx, repo, params)
	}
	if err := ValidateNamespace(ns); err != nil {
		return oci.ErrorSeq[oci.Descriptor](oci.ErrUnauthorized)
	}
	return n.inner.Manifests(ctx, ScopeRepo(ns, repo), params)
}

// NewNamespacePullRequestStore wraps inner so all PullRequest and PRComment
// repository keys are transparently prefixed with "ns/<namespace>/" on writes
// and stripped on reads.
func NewNamespacePullRequestStore(inner PullRequestStore, requireNamespace bool) PullRequestStore {
	if inner == nil {
		return nil
	}
	return &namespacePullRequestStore{inner: inner, requireNamespace: requireNamespace}
}

type namespacePullRequestStore struct {
	inner            PullRequestStore
	requireNamespace bool
}

func (n *namespacePullRequestStore) ns(ctx context.Context) (string, error) {
	ns := NamespaceFromContext(ctx)
	if ns == "" {
		if n.requireNamespace {
			return "", oci.ErrUnauthorized
		}
		return "", nil
	}
	if err := ValidateNamespace(ns); err != nil {
		return "", oci.ErrUnauthorized
	}
	return ns, nil
}

func (n *namespacePullRequestStore) ListPullRequests(ctx context.Context, repo, state string) ([]PullRequest, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return nil, err
	}
	prs, err := n.inner.ListPullRequests(ctx, ScopeRepo(ns, repo), state)
	if err != nil {
		return nil, err
	}
	if ns != "" {
		for i := range prs {
			if bare, ok := StripNamespace(ns, prs[i].Repo); ok {
				prs[i].Repo = bare
			}
		}
	}
	return prs, nil
}

func (n *namespacePullRequestStore) GetPullRequest(ctx context.Context, repo string, number int) (*PullRequest, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return nil, err
	}
	pr, err := n.inner.GetPullRequest(ctx, ScopeRepo(ns, repo), number)
	if err != nil || pr == nil {
		return pr, err
	}
	if ns != "" {
		if bare, ok := StripNamespace(ns, pr.Repo); ok {
			pr.Repo = bare
		}
	}
	return pr, nil
}

func (n *namespacePullRequestStore) CreatePullRequest(ctx context.Context, pr PullRequest) (PullRequest, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return PullRequest{}, err
	}
	pr.Repo = ScopeRepo(ns, pr.Repo)
	created, err := n.inner.CreatePullRequest(ctx, pr)
	if err != nil {
		return PullRequest{}, err
	}
	if ns != "" {
		if bare, ok := StripNamespace(ns, created.Repo); ok {
			created.Repo = bare
		}
	}
	return created, nil
}

func (n *namespacePullRequestStore) UpdatePullRequest(ctx context.Context, pr PullRequest) error {
	ns, err := n.ns(ctx)
	if err != nil {
		return err
	}
	pr.Repo = ScopeRepo(ns, pr.Repo)
	return n.inner.UpdatePullRequest(ctx, pr)
}

func (n *namespacePullRequestStore) ListPRComments(ctx context.Context, repo string, number int) ([]PRComment, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return nil, err
	}
	comments, err := n.inner.ListPRComments(ctx, ScopeRepo(ns, repo), number)
	if err != nil {
		return nil, err
	}
	if ns != "" {
		for i := range comments {
			if bare, ok := StripNamespace(ns, comments[i].Repo); ok {
				comments[i].Repo = bare
			}
		}
	}
	return comments, nil
}

func (n *namespacePullRequestStore) AddPRComment(ctx context.Context, comment PRComment) (PRComment, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return PRComment{}, err
	}
	comment.Repo = ScopeRepo(ns, comment.Repo)
	added, err := n.inner.AddPRComment(ctx, comment)
	if err != nil {
		return PRComment{}, err
	}
	if ns != "" {
		if bare, ok := StripNamespace(ns, added.Repo); ok {
			added.Repo = bare
		}
	}
	return added, nil
}

func (n *namespacePullRequestStore) DeleteRepoPullRequests(ctx context.Context, repo string) error {
	ns, err := n.ns(ctx)
	if err != nil {
		return err
	}
	return n.inner.DeleteRepoPullRequests(ctx, ScopeRepo(ns, repo))
}

// NewNamespaceCIStore wraps inner so all CI run and job repository keys are
// transparently prefixed with "ns/<namespace>/" on writes and stripped on reads.
func NewNamespaceCIStore(inner CIStore, requireNamespace bool) CIStore {
	if inner == nil {
		return nil
	}
	return &namespaceCIStore{inner: inner, requireNamespace: requireNamespace}
}

type namespaceCIStore struct {
	inner            CIStore
	requireNamespace bool
}

func (n *namespaceCIStore) ns(ctx context.Context) (string, error) {
	ns := NamespaceFromContext(ctx)
	if ns == "" {
		if n.requireNamespace {
			return "", oci.ErrUnauthorized
		}
		return "", nil
	}
	if err := ValidateNamespace(ns); err != nil {
		return "", oci.ErrUnauthorized
	}
	return ns, nil
}

func (n *namespaceCIStore) CreateCIRun(ctx context.Context, run CIRun, jobs []CIJob) (CIRun, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return CIRun{}, err
	}
	run.Repo = ScopeRepo(ns, run.Repo)
	scopedJobs := make([]CIJob, len(jobs))
	for i, j := range jobs {
		j.Repo = ScopeRepo(ns, j.Repo)
		scopedJobs[i] = j
	}
	created, err := n.inner.CreateCIRun(ctx, run, scopedJobs)
	if err != nil {
		return CIRun{}, err
	}
	if ns != "" {
		if bare, ok := StripNamespace(ns, created.Repo); ok {
			created.Repo = bare
		}
	}
	return created, nil
}

func (n *namespaceCIStore) UpdateCIRun(ctx context.Context, run CIRun) error {
	ns, err := n.ns(ctx)
	if err != nil {
		return err
	}
	run.Repo = ScopeRepo(ns, run.Repo)
	return n.inner.UpdateCIRun(ctx, run)
}

func (n *namespaceCIStore) UpdateCIJob(ctx context.Context, job CIJob) error {
	ns, err := n.ns(ctx)
	if err != nil {
		return err
	}
	job.Repo = ScopeRepo(ns, job.Repo)
	return n.inner.UpdateCIJob(ctx, job)
}

func (n *namespaceCIStore) ListCIRuns(ctx context.Context, repo string, limit int) ([]CIRun, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return nil, err
	}
	runs, err := n.inner.ListCIRuns(ctx, ScopeRepo(ns, repo), limit)
	if err != nil {
		return nil, err
	}
	if ns != "" {
		for i := range runs {
			if bare, ok := StripNamespace(ns, runs[i].Repo); ok {
				runs[i].Repo = bare
			}
		}
	}
	return runs, nil
}

func (n *namespaceCIStore) GetCIRun(ctx context.Context, repo string, number int) (*CIRun, []CIJob, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return nil, nil, err
	}
	run, jobs, err := n.inner.GetCIRun(ctx, ScopeRepo(ns, repo), number)
	if err != nil {
		return nil, nil, err
	}
	if ns != "" {
		if run != nil {
			if bare, ok := StripNamespace(ns, run.Repo); ok {
				run.Repo = bare
			}
		}
		for i := range jobs {
			if bare, ok := StripNamespace(ns, jobs[i].Repo); ok {
				jobs[i].Repo = bare
			}
		}
	}
	return run, jobs, nil
}

func (n *namespaceCIStore) LatestCIRunForCommit(ctx context.Context, repo, commitSHA string) (*CIRun, error) {
	ns, err := n.ns(ctx)
	if err != nil {
		return nil, err
	}
	run, err := n.inner.LatestCIRunForCommit(ctx, ScopeRepo(ns, repo), commitSHA)
	if err != nil || run == nil {
		return run, err
	}
	if ns != "" {
		if bare, ok := StripNamespace(ns, run.Repo); ok {
			run.Repo = bare
		}
	}
	return run, nil
}

func (n *namespaceCIStore) DeleteRepoCIRuns(ctx context.Context, repo string) error {
	ns, err := n.ns(ctx)
	if err != nil {
		return err
	}
	return n.inner.DeleteRepoCIRuns(ctx, ScopeRepo(ns, repo))
}

func (n *namespaceCIStore) FailIncompleteCIRuns(ctx context.Context, reason string) (int, error) {
	return n.inner.FailIncompleteCIRuns(ctx, reason)
}
