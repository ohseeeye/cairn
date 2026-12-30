// Package storage defines Cairn's internal registry storage and discovery
// interfaces shared across database backends (SQLite today, Postgres later).
package storage

import (
	"context"
	"iter"
	"time"

	"github.com/ohseeeye/oci"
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
