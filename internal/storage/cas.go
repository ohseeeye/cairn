package storage

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"strconv"
	"sync"

	"github.com/ohseeeye/oci"
)

// ManifestTagCreator is an optional interface implemented by backends (such as
// SQLite) that support atomic create-if-absent manifest tag creation inside a
// write transaction.
type ManifestTagCreator interface {
	CreateManifestIfAbsent(ctx context.Context, repo string, data []byte, mediaType, tag string) (oci.TaggedDescriptor, error)
}

var casCreateLocks [64]sync.Mutex

func casCreateLock(repo, tag string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(repo))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(tag))
	return &casCreateLocks[h.Sum32()%uint32(len(casCreateLocks))]
}

// PushManifestCAS performs an optimistic compare-and-swap manifest push for
// repo:tag.
//
// When prevDigest is non-empty, it enforces OCI If-Match against prevDigest.
// When prevDigest is empty (initial tag creation), it enforces create-if-absent
// atomically via [ManifestTagCreator] when implemented by reg, or via an
// in-process striped lock + ResolveTag check otherwise. A conflict returns an
// error wrapping [oci.ErrManifestInvalid].
func PushManifestCAS(
	ctx context.Context,
	reg oci.Registry,
	repo string,
	data []byte,
	mediaType string,
	tag string,
	prevDigest oci.Digest,
) (oci.TaggedDescriptor, error) {
	if prevDigest != "" {
		return reg.PushManifest(ctx, repo, data, mediaType, &oci.PushManifestParameters{
			Tags:    []string{tag},
			IfMatch: strconv.Quote(prevDigest.String()),
		})
	}
	if creator, ok := reg.(ManifestTagCreator); ok {
		return creator.CreateManifestIfAbsent(ctx, repo, data, mediaType, tag)
	}
	mu := casCreateLock(repo, tag)
	mu.Lock()
	defer mu.Unlock()
	if _, err := reg.ResolveTag(ctx, repo, tag); err == nil {
		return oci.TaggedDescriptor{}, fmt.Errorf("%w: tag %q already exists", oci.ErrManifestInvalid, tag)
	} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
		return oci.TaggedDescriptor{}, err
	}
	return reg.PushManifest(ctx, repo, data, mediaType, &oci.PushManifestParameters{
		Tags: []string{tag},
	})
}

// ReadAllBounded reads all bytes from r up to limit bytes. If r contains more
// than limit bytes, it returns an explicit size-limit error instead of silently
// truncating the payload.
func ReadAllBounded(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("payload exceeds maximum allowed size of %d bytes", limit)
	}
	return raw, nil
}
