package git

import (
	"context"
	"errors"
	"io"
	"sync"

	billy "github.com/go-git/go-billy/v5"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

const blobReadAheadSize = 64 << 10 // 64 KiB read-ahead window per pack handle

// ociBlobFile adapts a content-addressed OCI blob into a read-only, seekable
// billy.File backed by GetBlobRange with a 64 KiB read-ahead window so
// packfile.Scanner and packfile.Packfile can read objects directly from SQLite
// or S3 without temporary files on disk.
type ociBlobFile struct {
	name string
	ra   *packages.BlobReaderAt
	size int64

	mu       sync.Mutex
	pos      int64
	winStart int64
	winData  []byte
}

var _ billy.File = (*ociBlobFile)(nil)

func newOCIBlobFile(ctx context.Context, reg oci.Registry, ociRepo string, digest oci.Digest, size int64) *ociBlobFile {
	return &ociBlobFile{
		name: digest.String(),
		ra:   packages.NewBlobReaderAt(ctx, reg, ociRepo, digest, size),
		size: size,
	}
}

func (f *ociBlobFile) Name() string { return f.name }

func (f *ociBlobFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	off := f.pos
	f.mu.Unlock()

	n, err := f.ReadAt(p, off)

	f.mu.Lock()
	f.pos += int64(n)
	f.mu.Unlock()
	return n, err
}

func (f *ociBlobFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("git: negative blob read offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= f.size {
		return 0, io.EOF
	}

	end := off + int64(len(p))
	wantEOF := false
	if end > f.size {
		end = f.size
		wantEOF = true
	}
	need := int(end - off)

	// Large reads bypass the small sliding window.
	if need >= blobReadAheadSize {
		n, err := f.ra.ReadAt(p[:need], off)
		if err == nil && wantEOF {
			return n, io.EOF
		}
		return n, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// Serve from sliding read-ahead window if covered.
	if f.winData != nil && off >= f.winStart && end <= f.winStart+int64(len(f.winData)) {
		rel := off - f.winStart
		n := copy(p[:need], f.winData[rel:rel+int64(need)])
		if wantEOF {
			return n, io.EOF
		}
		return n, nil
	}

	// Refill window starting at off.
	winLen := min(int64(blobReadAheadSize), f.size-off)
	buf := make([]byte, winLen)
	nRead, err := f.ra.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	f.winStart = off
	f.winData = buf[:nRead]

	n := copy(p[:need], f.winData)
	if n < need || wantEOF {
		return n, io.EOF
	}
	return n, nil
}

func (f *ociBlobFile) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = f.pos + offset
	case io.SeekEnd:
		next = f.size + offset
	default:
		return 0, errors.New("git: invalid seek whence")
	}
	if next < 0 {
		return 0, errors.New("git: negative seek position")
	}
	f.pos = next
	return next, nil
}

func (f *ociBlobFile) Write(_ []byte) (int, error) { return 0, errors.New("git: read-only blob file") }
func (f *ociBlobFile) Close() error                { return nil }
func (f *ociBlobFile) Lock() error                 { return nil }
func (f *ociBlobFile) Unlock() error               { return nil }
func (f *ociBlobFile) Truncate(_ int64) error      { return errors.New("git: read-only blob file") }
