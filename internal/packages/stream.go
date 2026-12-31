package packages

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"sync"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

const (
	// StagingRepo is the internal OCI repository used to stage uploads whose
	// target repository cannot be determined until after streaming (for example
	// Go module zips and NuGet .nupkg archives). Blobs are promoted via zero-copy
	// MountBlob and removed from StagingRepo immediately afterward.
	StagingRepo = "cairn-staging/uploads"

	streamChunkSize = 1 << 20   // 1 MiB chunk buffer for backends without io.ReaderFrom
	tailCacheSize   = 256 << 10 // 256 KiB tail cache for ZIP central directories
)

var (
	// ErrStreamTooLarge indicates that a streamed upload exceeded MaxBytes.
	ErrStreamTooLarge = errors.New("upload exceeds maximum size")
	// ErrStreamEmpty indicates that a streamed upload contained zero bytes when
	// RejectEmpty was set.
	ErrStreamEmpty = errors.New("upload is empty")
	// ErrDigestMismatch indicates that a streamed upload did not match an
	// expected digest.
	ErrDigestMismatch = errors.New("digest mismatch")
)

// StreamOptions configures [StreamBlob].
type StreamOptions struct {
	MaxBytes       int64
	MediaType      string
	RejectEmpty    bool
	ComputeSHA1    bool
	ComputeSHA512  bool
	ComputeMD5     bool
	ExpectedSHA256 string
	ExpectedSHA1   string
	ExpectedMD5    string
}

// StreamedBlob describes a blob streamed directly into an [oci.Registry] via
// PushBlobChunked without buffering the payload in RAM or /tmp.
type StreamedBlob struct {
	Descriptor oci.Descriptor
	Size       int64
	SHA256     string
	SHA1       string
	SHA512     []byte
	MD5        string
}

// StreamBlob streams r directly into reg's blob store for repo using
// PushBlobChunked, computing SHA-256 (plus optional SHA-1/SHA-512/MD5) on the
// fly. On size limit overflow, digest mismatch, or I/O error, the chunked
// upload is canceled without committing.
func StreamBlob(ctx context.Context, reg oci.Registry, repo string, r io.Reader, opts StreamOptions) (StreamedBlob, error) {
	bw, err := reg.PushBlobChunked(ctx, repo, 0)
	if err != nil {
		return StreamedBlob{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = bw.Cancel()
		}
	}()

	sha256H := sha256.New()
	writers := []io.Writer{sha256H}
	var sha1H, sha512H, md5H hash.Hash
	if opts.ComputeSHA1 || opts.ExpectedSHA1 != "" {
		sha1H = sha1.New()
		writers = append(writers, sha1H)
	}
	if opts.ComputeSHA512 {
		sha512H = sha512.New()
		writers = append(writers, sha512H)
	}
	if opts.ComputeMD5 || opts.ExpectedMD5 != "" {
		md5H = md5.New()
		writers = append(writers, md5H)
	}

	var src io.Reader = r
	if opts.MaxBytes > 0 {
		src = io.LimitReader(src, opts.MaxBytes+1)
	}
	hashMW := io.MultiWriter(writers...)
	src = io.TeeReader(src, hashMW)

	var n int64
	if rf, ok := bw.(io.ReaderFrom); ok {
		// Preserves ocis3's full part-sized (e.g. 8 MiB) zero-copy Compose chunks.
		n, err = rf.ReadFrom(src)
	} else {
		buf := bufio.NewWriterSize(bw, streamChunkSize)
		n, err = io.Copy(buf, src)
		if err == nil {
			err = buf.Flush()
		}
	}
	if err != nil {
		return StreamedBlob{}, err
	}
	if opts.MaxBytes > 0 && n > opts.MaxBytes {
		return StreamedBlob{}, ErrStreamTooLarge
	}
	if opts.RejectEmpty && n == 0 {
		return StreamedBlob{}, ErrStreamEmpty
	}

	sha256Hex := hex.EncodeToString(sha256H.Sum(nil))
	if want := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256)); want != "" && want != sha256Hex {
		return StreamedBlob{}, fmt.Errorf("%w: sha256 got %s, want %s", ErrDigestMismatch, sha256Hex, want)
	}
	var sha1Hex string
	if sha1H != nil {
		sha1Hex = hex.EncodeToString(sha1H.Sum(nil))
		if want := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA1)); want != "" && want != sha1Hex {
			return StreamedBlob{}, fmt.Errorf("%w: sha1 got %s, want %s", ErrDigestMismatch, sha1Hex, want)
		}
	}
	var md5Hex string
	if md5H != nil {
		md5Hex = hex.EncodeToString(md5H.Sum(nil))
		if want := strings.ToLower(strings.TrimSpace(opts.ExpectedMD5)); want != "" && want != md5Hex {
			return StreamedBlob{}, fmt.Errorf("%w: md5 got %s, want %s", ErrDigestMismatch, md5Hex, want)
		}
	}

	digest := oci.Digest("sha256:" + sha256Hex)
	desc, err := bw.Commit(digest)
	if err != nil {
		return StreamedBlob{}, err
	}
	committed = true
	desc.MediaType = opts.MediaType
	desc.Digest = digest
	desc.Size = n

	out := StreamedBlob{
		Descriptor: desc,
		Size:       n,
		SHA256:     sha256Hex,
		SHA1:       sha1Hex,
		MD5:        md5Hex,
	}
	if sha512H != nil {
		out.SHA512 = sha512H.Sum(nil)
	}
	return out, nil
}

// PromoteStagedBlob links a blob from [StagingRepo] into targetRepo via
// zero-copy MountBlob. Call [CleanupStagedBlob] in a defer to remove the
// temporary staging membership afterward.
func PromoteStagedBlob(ctx context.Context, reg oci.Registry, staged oci.Descriptor, targetRepo, mediaType string) (oci.Descriptor, error) {
	desc, err := reg.MountBlob(ctx, StagingRepo, targetRepo, staged.Digest)
	if err != nil {
		return oci.Descriptor{}, err
	}
	desc.Digest = staged.Digest
	if desc.Size == 0 {
		desc.Size = staged.Size
	}
	desc.MediaType = mediaType
	return desc, nil
}

// CleanupStagedBlob removes a blob's temporary membership from [StagingRepo]
// and prunes the empty staging repository when supported by the backend.
func CleanupStagedBlob(ctx context.Context, reg oci.Registry, digest oci.Digest) {
	cleanCtx := context.WithoutCancel(ctx)
	if digest != "" {
		_ = reg.DeleteBlob(cleanCtx, StagingRepo, digest)
	}
	if pruner, ok := oci.As[storage.EmptyRepoPruner](reg); ok {
		_ = pruner.PruneEmptyRepository(cleanCtx, StagingRepo)
	}
}

// BlobReaderAt adapts an [oci.Registry] blob's GetBlobRange into an
// [io.ReaderAt] so callers (such as archive/zip.NewReader) can inspect archive
// metadata directly from SQLite or S3 without copying the blob to /tmp.
// The tail of the blob (up to 64 KiB) is cached on first access near EOF so
// ZIP central directory reads avoid repeated small range requests.
type BlobReaderAt struct {
	ctx    context.Context
	reg    oci.Registry
	repo   string
	digest oci.Digest
	size   int64

	tailMu    sync.Mutex
	tailStart int64
	tailData  []byte
}

// NewBlobReaderAt creates an [io.ReaderAt] backed by reg.GetBlobRange.
func NewBlobReaderAt(ctx context.Context, reg oci.Registry, repo string, digest oci.Digest, size int64) *BlobReaderAt {
	return &BlobReaderAt{
		ctx:    ctx,
		reg:    reg,
		repo:   repo,
		digest: digest,
		size:   size,
	}
}

// ReadAt implements [io.ReaderAt].
func (b *BlobReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= b.size {
		return 0, io.EOF
	}

	end := off + int64(len(p))
	wantEOF := false
	if end > b.size {
		end = b.size
		wantEOF = true
	}

	// Serve small reads within the tail window from a cached range fetch.
	tailWindowStart := max(int64(0), b.size-tailCacheSize)
	if off >= tailWindowStart {
		if data, start, err := b.loadTail(tailWindowStart); err == nil {
			relStart := off - start
			relEnd := end - start
			if relStart >= 0 && relEnd <= int64(len(data)) {
				n := copy(p, data[relStart:relEnd])
				if wantEOF {
					return n, io.EOF
				}
				return n, nil
			}
		}
	}

	br, err := b.reg.GetBlobRange(b.ctx, b.repo, b.digest, off, end)
	if err != nil {
		return 0, err
	}
	defer br.Close()

	need := int(end - off)
	n, err := io.ReadFull(br, p[:need])
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return n, io.EOF
		}
		return n, err
	}
	if wantEOF {
		return n, io.EOF
	}
	return n, nil
}

func (b *BlobReaderAt) loadTail(windowStart int64) ([]byte, int64, error) {
	b.tailMu.Lock()
	defer b.tailMu.Unlock()
	if b.tailData != nil {
		return b.tailData, b.tailStart, nil
	}
	br, err := b.reg.GetBlobRange(b.ctx, b.repo, b.digest, windowStart, b.size)
	if err != nil {
		return nil, 0, err
	}
	defer br.Close()
	data, err := io.ReadAll(br)
	if err != nil {
		return nil, 0, err
	}
	b.tailStart = windowStart
	b.tailData = data
	return b.tailData, b.tailStart, nil
}
