package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	pail "github.com/ohseeeye/pail-go"
)

func (r *Registry) blobKey(digest oci.Digest) (string, error) {
	if err := digest.Validate(); err != nil {
		return "", fmt.Errorf("%w: %w", oci.ErrDigestInvalid, err)
	}
	return r.prefix + "blobs/" + digest.Algorithm().String() + "/" + digest.Encoded(), nil
}

func (r *Registry) uploadChunkPrefix(session string) string {
	return r.prefix + "uploads/" + session + "/"
}

func (r *Registry) uploadChunkKey(session, chunkID string) string {
	return r.uploadChunkPrefix(session) + chunkID
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

type contextReadCloser struct {
	io.ReadCloser
	ctx context.Context
}

func (r *contextReadCloser) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.ReadCloser.Read(p)
}

type blobReader struct {
	io.ReadCloser
	desc oci.Descriptor
}

func (r *blobReader) Descriptor() oci.Descriptor { return r.desc }

// writeBlob streams content to the content-addressed object key, verifying size
// and digest before committing. When dw is nil, digest verification is skipped
// (used only when re-assembling verified chunked upload data).
// It reports existed=true when the object already existed in the bucket.
func (r *Registry) writeBlob(ctx context.Context, desc oci.Descriptor, content io.Reader, dw *ocidigest.Writer) (oci.Descriptor, bool, error) {
	if desc.Size < 0 {
		return oci.Descriptor{}, false, oci.ErrSizeInvalid
	}
	key, err := r.blobKey(desc.Digest)
	if err != nil {
		return oci.Descriptor{}, false, err
	}
	w, err := r.bucket.OpenWriter(ctx, key, &pail.WriterOptions{
		ContentType: "application/octet-stream",
		IfNoneMatch: "*",
		PartSize:    r.partSize,
		Concurrency: r.concurrency,
	})
	if err != nil {
		return oci.Descriptor{}, false, err
	}
	defer func() { _ = w.Cancel() }()

	var dst io.Writer = w
	if dw != nil {
		dst = io.MultiWriter(w, dw)
	}
	source := contextReader{ctx: ctx, reader: content}
	buf := make([]byte, 256*1024)
	written, err := io.CopyBuffer(dst, io.LimitReader(source, desc.Size), buf)
	if err != nil {
		return oci.Descriptor{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return oci.Descriptor{}, false, err
	}
	if written != desc.Size {
		return oci.Descriptor{}, false, oci.ErrSizeInvalid
	}
	var extra [1]byte
	if n, probeErr := source.Read(extra[:]); n > 0 {
		return oci.Descriptor{}, false, oci.ErrSizeInvalid
	} else if probeErr != nil && !errors.Is(probeErr, io.EOF) {
		return oci.Descriptor{}, false, probeErr
	}
	if dw != nil {
		got, err := dw.Digest()
		if err != nil {
			return oci.Descriptor{}, false, err
		}
		if got != desc.Digest {
			return oci.Descriptor{}, false, oci.ErrDigestInvalid
		}
	}
	existed := false
	if _, err := w.Commit(); conflict(err) {
		existed = true
		info, headErr := r.bucket.Stat(ctx, key)
		if headErr != nil {
			return oci.Descriptor{}, false, headErr
		}
		if info.Size != desc.Size {
			return oci.Descriptor{}, false, oci.ErrSizeInvalid
		}
	} else if err != nil {
		return oci.Descriptor{}, false, err
	}
	return oci.Descriptor{Digest: desc.Digest, Size: desc.Size, MediaType: "application/octet-stream"}, existed, nil
}

// writeBlobBytes publishes an in-memory payload (such as a manifest) to the
// content-addressed object key with If-None-Match: *.
func (r *Registry) writeBlobBytes(ctx context.Context, desc oci.Descriptor, data []byte) (bool, error) {
	if int64(len(data)) != desc.Size {
		return false, oci.ErrSizeInvalid
	}
	key, err := r.blobKey(desc.Digest)
	if err != nil {
		return false, err
	}
	_, err = r.bucket.PutBytes(ctx, key, data, &pail.PutOptions{
		ContentType: "application/octet-stream",
		IfNoneMatch: "*",
	})
	if conflict(err) {
		info, headErr := r.bucket.Stat(ctx, key)
		if headErr != nil {
			return false, headErr
		}
		if info.Size != desc.Size {
			return false, oci.ErrSizeInvalid
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func (r *Registry) openBlob(ctx context.Context, desc oci.Descriptor, start, end int64) (oci.BlobReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if end < 0 || end > desc.Size {
		end = desc.Size
	}
	if start < 0 || start > end {
		return nil, oci.ErrRangeInvalid
	}
	if start == end {
		return &blobReader{ReadCloser: io.NopCloser(bytes.NewReader(nil)), desc: desc}, nil
	}
	key, err := r.blobKey(desc.Digest)
	if err != nil {
		return nil, err
	}
	var reader pail.ObjectReader
	if start == 0 && end == desc.Size {
		reader, err = r.bucket.Get(ctx, key, nil)
	} else {
		reader, err = r.bucket.GetRange(ctx, key, start, end, nil)
	}
	if err != nil {
		if missing(err) {
			return nil, oci.ErrBlobUnknown
		}
		return nil, err
	}
	return &blobReader{ReadCloser: &contextReadCloser{ReadCloser: reader, ctx: ctx}, desc: desc}, nil
}

// Redirect generates a presigned GET URL for a blob download when RedirectTTL
// is positive. It satisfies [ociserver.Redirecter].
//
// Callers authorize the request and verify repository blob membership before
// calling Redirect (as ociserver, packages, and git handlers do). When
// RedirectTTL is zero or the configured bucket authorizer does not implement
// presigning, Redirect returns (false, "", nil) so the caller streams the blob.
func (r *Registry) Redirect(req *http.Request, desc oci.Descriptor, _ string) (bool, string, error) {
	if r.redirectTTL <= 0 {
		return false, "", nil
	}
	key, err := r.blobKey(desc.Digest)
	if err != nil {
		return false, "", err
	}
	ctx := context.Background()
	if req != nil {
		ctx = req.Context()
	}
	signedURL, err := r.bucket.PresignGet(ctx, key, r.redirectTTL, nil)
	if errors.Is(err, pail.ErrUnsupported) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, signedURL, nil
}

func newUploadID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf[:])
}

func validUploadID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16 && hex.EncodeToString(b) == id
}
