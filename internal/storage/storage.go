// Package storage defines Cairn's internal registry storage and discovery
// interfaces shared across database backends (SQLite today, Postgres later).
package storage

import (
	"context"
	"errors"
	"iter"
	"time"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// MediaTypeCatalogV1 is the vendor media type for structured /v2/_catalog responses.
	MediaTypeCatalogV1 = "application/vnd.ohseeeye.catalog.v1+json"

	// ManifestTimestampAnnotation is the RFC 3339 creation time of a manifest
	// returned by [ManifestSearch].
	ManifestTimestampAnnotation = "org.ohseeeye.distribution.manifest.timestamp"

	// ManifestTagsAnnotation is a JSON-encoded sorted string array of active tags
	// pointing to a manifest returned by [ManifestSearch].
	ManifestTagsAnnotation = "org.ohseeeye.distribution.manifest.tags"
)

// EmptyRepoPruner is optionally implemented by storage backends (such as SQLite)
// that can remove an empty repository record once temporary staged blobs are deleted.
type EmptyRepoPruner interface {
	PruneEmptyRepository(ctx context.Context, repo string) error
}

// ErrRepoExists is returned by [RepositoryCreator.CreateRepository] when a
// repository already exists in storage.
var ErrRepoExists = errors.New("repository already exists")

// RepositoryCreator is optionally implemented by storage backends (such as
// SQLite) that can pre-create an empty repository record before any manifests
// or tags are pushed (for example to configure visibility or access-control
// labels up front).
type RepositoryCreator interface {
	CreateRepository(ctx context.Context, repo string) error
}

// CreateRepository pre-creates an empty repository record in reg when supported.
func CreateRepository(ctx context.Context, reg oci.Registry, repo string) error {
	if reg == nil {
		return oci.ErrUnsupported
	}
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return oci.ErrNameInvalid
	}
	if IsInternalRepo(repo) || IsStagingRepo(repo) {
		return oci.ErrDenied
	}
	c, ok := oci.As[RepositoryCreator](reg)
	if !ok {
		return oci.ErrUnsupported
	}
	return c.CreateRepository(ctx, repo)
}

// RepositoryDeleter is optionally implemented by storage backends (such as
// SQLite) that support atomic removal of an entire OCI repository, including
// all of its tags, manifests, and repository-scoped blob links. Shared
// content-addressed blobs remain on disk until reclaimed by garbage collection.
type RepositoryDeleter interface {
	DeleteRepository(ctx context.Context, repo string) error
}

// DeleteRepository removes an entire OCI repository from reg. If reg (or a
// wrapped layer) implements [RepositoryDeleter], it performs an atomic
// repository deletion. Otherwise it falls back to deleting all tags (including
// internal metadata tags such as _index and _refs), best-effort deleting their
// manifests, and pruning the empty repository when supported.
func DeleteRepository(ctx context.Context, reg oci.Registry, repo string) error {
	if reg == nil {
		return oci.ErrNameUnknown
	}
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return oci.ErrNameInvalid
	}
	if IsInternalRepo(repo) || IsStagingRepo(repo) {
		return oci.ErrDenied
	}
	if d, ok := oci.As[RepositoryDeleter](reg); ok {
		return d.DeleteRepository(ctx, repo)
	}

	var tags []string
	for tag, err := range reg.Tags(ctx, repo, nil) {
		if err != nil {
			return err
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		found := false
		for name, err := range reg.Repositories(ctx, "") {
			if err != nil {
				return err
			}
			if name == repo {
				found = true
				break
			}
		}
		if !found {
			return oci.ErrNameUnknown
		}
	}

	var digests []oci.Digest
	seenDigests := make(map[oci.Digest]bool, len(tags))
	for _, tag := range tags {
		if desc, err := reg.ResolveTag(ctx, repo, tag); err == nil && desc.Digest != "" && !seenDigests[desc.Digest] {
			seenDigests[desc.Digest] = true
			digests = append(digests, desc.Digest)
		}
		if err := reg.DeleteTag(ctx, repo, tag); err != nil && !errors.Is(err, oci.ErrManifestUnknown) && !errors.Is(err, oci.ErrNameUnknown) {
			return err
		}
	}
	for _, dig := range digests {
		_ = reg.DeleteManifest(ctx, repo, dig)
	}
	if pruner, ok := oci.As[EmptyRepoPruner](reg); ok {
		_ = pruner.PruneEmptyRepository(ctx, repo)
	}
	return nil
}

// CatalogSearch provides filtered repository catalog queries returning
// structured repository summaries.
type CatalogSearch interface {
	// Catalog returns matching repositories in lexical name order.
	Catalog(ctx context.Context, params *CatalogParameters) iter.Seq2[RepositorySummary, error]
}

// CatalogParameters holds optional filters for [CatalogSearch.Catalog].
type CatalogParameters struct {
	// StartAfter starts lexical iteration strictly after this repository name.
	StartAfter string
	// Limit is the maximum number of repositories to return. Zero means unlimited.
	Limit int
	// Prefix restricts results to repositories whose name starts with Prefix.
	Prefix string
	// Query performs a case-insensitive substring match against repository name
	// and summary title/description annotations.
	Query string
	// ArtifactTypes restricts results to repositories containing at least one
	// active (tagged) manifest matching any of these artifact types.
	ArtifactTypes []string
	// Annotations restricts results to repositories containing at least one
	// active (tagged) manifest matching all key/value pairs. An empty value
	// checks key existence.
	Annotations map[string]string
}

// RepositorySummary describes a repository returned by [CatalogSearch.Catalog].
type RepositorySummary struct {
	Name          string            `json:"name"`
	ArtifactTypes []string          `json:"artifactTypes,omitempty"`
	TagCount      int               `json:"tagCount,omitempty"`
	UpdatedAt     time.Time         `json:"updatedAt,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// ManifestSearch provides within-repository manifest listing and filtering.
type ManifestSearch interface {
	// Manifests returns matching manifests in repo ordered newest first
	// (created_at descending, digest ascending). Unknown repositories yield an
	// empty iterator.
	Manifests(ctx context.Context, repo string, params *ManifestSearchParameters) iter.Seq2[oci.Descriptor, error]
}

// ManifestCursor identifies the last manifest returned in a previous
// [ManifestSearch.Manifests] page for keyset pagination.
type ManifestCursor struct {
	Timestamp time.Time
	Digest    oci.Digest
}

// ManifestSearchParameters holds optional filters for [ManifestSearch.Manifests].
type ManifestSearchParameters struct {
	// Limit is the maximum number of manifests to return. Nil leaves the limit
	// unspecified; a pointer to zero requests an empty result (capability check).
	// Negative values are invalid.
	Limit *int
	// Tagged filters by tag state: true for tagged manifests only, false for
	// untagged manifests only, nil for all manifests.
	Tagged *bool
	// TagPrefix restricts results to manifests with at least one active tag
	// starting with TagPrefix (implies tagged).
	TagPrefix string
	// ArtifactTypes restricts results to manifests whose artifactType (or
	// config mediaType fallback) matches any of these values.
	ArtifactTypes []string
	// MediaTypes restricts results to manifests whose top-level mediaType
	// matches any of these values.
	MediaTypes []string
	// Annotations restricts results to manifests matching all key/value pairs.
	// An empty value checks key existence.
	Annotations map[string]string
	// Before selects manifests strictly older than this time. Zero is unset.
	Before time.Time
	// Since selects manifests strictly newer than this time. Zero is unset.
	Since time.Time
	// Cursor resumes pagination strictly after the given (Timestamp, Digest)
	// in (created_at DESC, digest ASC) order.
	Cursor *ManifestCursor
}
