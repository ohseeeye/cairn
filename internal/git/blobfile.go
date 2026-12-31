package git

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"sync"

	billy "github.com/go-git/go-billy/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/idxfile"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

const blobReadAheadSize = 1 << 20 // 1 MiB read-ahead window per pack handle

// ociBlobFS implements a read-only billy.Filesystem over an ObjectStore's OCI
// pack blobs so go-git's packfile.Packfile can return lazy FSObject handles
// that stream objects > largeObjectThreshold directly on demand instead of
// materializing every object in RAM.
type ociBlobFS struct {
	ctx     context.Context
	reg     oci.Registry
	ociRepo string
	sizes   map[string]int64
}

var _ billy.Filesystem = (*ociBlobFS)(nil)

func newOCIBlobFS(ctx context.Context, reg oci.Registry, ociRepo string, packs []PackEntry) *ociBlobFS {
	sizes := make(map[string]int64, len(packs))
	for _, p := range packs {
		sizes[p.PackDigest.String()] = p.PackSize
	}
	return &ociBlobFS{
		ctx:     ctx,
		reg:     reg,
		ociRepo: ociRepo,
		sizes:   sizes,
	}
}

func (fs *ociBlobFS) Open(filename string) (billy.File, error) {
	sz, ok := fs.sizes[filename]
	if !ok {
		return nil, os.ErrNotExist
	}
	return newOCIBlobFile(fs.ctx, fs.reg, fs.ociRepo, oci.Digest(filename), sz), nil
}

func (fs *ociBlobFS) OpenFile(filename string, flag int, _ os.FileMode) (billy.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return nil, os.ErrPermission
	}
	return fs.Open(filename)
}

func (fs *ociBlobFS) Create(_ string) (billy.File, error)       { return nil, os.ErrPermission }
func (fs *ociBlobFS) Stat(_ string) (os.FileInfo, error)        { return nil, billy.ErrNotSupported }
func (fs *ociBlobFS) Rename(_, _ string) error                  { return os.ErrPermission }
func (fs *ociBlobFS) Remove(_ string) error                     { return os.ErrPermission }
func (fs *ociBlobFS) Join(elem ...string) string                { return path.Join(elem...) }
func (fs *ociBlobFS) TempFile(_, _ string) (billy.File, error)  { return nil, os.ErrPermission }
func (fs *ociBlobFS) ReadDir(_ string) ([]os.FileInfo, error)   { return nil, billy.ErrNotSupported }
func (fs *ociBlobFS) MkdirAll(_ string, _ os.FileMode) error    { return os.ErrPermission }
func (fs *ociBlobFS) Lstat(_ string) (os.FileInfo, error)       { return nil, billy.ErrNotSupported }
func (fs *ociBlobFS) Symlink(_, _ string) error                 { return os.ErrPermission }
func (fs *ociBlobFS) Readlink(_ string) (string, error)         { return "", billy.ErrNotSupported }
func (fs *ociBlobFS) Chroot(_ string) (billy.Filesystem, error) { return nil, billy.ErrNotSupported }
func (fs *ociBlobFS) Root() string                              { return "/" }
func (fs *ociBlobFS) Capabilities() billy.Capability            { return billy.ReadCapability }

// lockedIndex wraps an idxfile.MemoryIndex with a mutex because go-git's
// MemoryIndex lazily mutates internal offset/hash maps during read operations,
// which would otherwise race when shared with lazy FSObject readers.
type lockedIndex struct {
	mu  sync.Mutex
	idx *idxfile.MemoryIndex
}

var _ idxfile.Index = (*lockedIndex)(nil)

func (l *lockedIndex) Contains(h plumbing.Hash) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.idx.Contains(h)
}

func (l *lockedIndex) FindOffset(h plumbing.Hash) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.idx.FindOffset(h)
}

func (l *lockedIndex) FindCRC32(h plumbing.Hash) (uint32, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.idx.FindCRC32(h)
}

func (l *lockedIndex) FindHash(o int64) (plumbing.Hash, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.idx.FindHash(o)
}

func (l *lockedIndex) Count() (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.idx.Count()
}

func (l *lockedIndex) Entries() (idxfile.EntryIter, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.snapshotEntries(false)
}

func (l *lockedIndex) EntriesByOffset() (idxfile.EntryIter, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.snapshotEntries(true)
}

func (l *lockedIndex) snapshotEntries(byOffset bool) (idxfile.EntryIter, error) {
	var (
		it  idxfile.EntryIter
		err error
	)
	if byOffset {
		it, err = l.idx.EntriesByOffset()
	} else {
		it, err = l.idx.Entries()
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = it.Close() }()
	var entries []*idxfile.Entry
	for {
		e, err := it.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		cp := *e
		entries = append(entries, &cp)
	}
	return &sliceEntryIter{entries: entries}, nil
}

type sliceEntryIter struct {
	entries []*idxfile.Entry
	pos     int
}

func (s *sliceEntryIter) Next() (*idxfile.Entry, error) {
	if s.pos >= len(s.entries) {
		return nil, io.EOF
	}
	e := s.entries[s.pos]
	s.pos++
	return e, nil
}

func (s *sliceEntryIter) Close() error {
	s.entries = nil
	return nil
}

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
