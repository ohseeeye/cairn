package storage

import (
	"context"
	"fmt"
	"io"
	"strconv"

	"github.com/ohseeeye/oci"
)

// PushManifestCAS performs an optimistic compare-and-swap manifest push for
// repo:tag using OCI conditional headers.
//
// When prevDigest is non-empty, it sets IfMatch to the quoted digest.
// When prevDigest is empty (initial tag creation), it sets IfNoneMatch to "*"
// so supporting backends (SQLite, ocimem, ocis3) create the tag atomically only
// if absent. A condition mismatch returns [oci.ErrPreconditionFailed].
func PushManifestCAS(
	ctx context.Context,
	reg oci.Registry,
	repo string,
	data []byte,
	mediaType string,
	tag string,
	prevDigest oci.Digest,
) (oci.TaggedDescriptor, error) {
	params := &oci.PushManifestParameters{
		Tags: []string{tag},
	}
	if prevDigest != "" {
		params.IfMatch = strconv.Quote(prevDigest.String())
	} else {
		params.IfNoneMatch = "*"
	}
	return reg.PushManifest(ctx, repo, data, mediaType, params)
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
