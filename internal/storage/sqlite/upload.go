package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ohseeeye/oci"
	"zombiezen.com/go/sqlite"
)

// PushBlobChunked starts a persistent upload in repo.
func (r *Registry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	return r.PushBlobChunkedResume(ctx, repo, "", 0, chunkSize)
}

// PushBlobChunkedResume resumes a repository-scoped upload. An offset of -1
// selects the last committed offset. Unknown sessions are never created here.
func (r *Registry) PushBlobChunkedResume(ctx context.Context, repo, id string, offset int64, chunkSize int) (oci.BlobWriter, error) {
	if offset < -1 {
		return nil, oci.ErrRangeInvalid
	}
	if chunkSize <= 0 {
		chunkSize = 8 * 1024
	}
	create := id == ""
	if create {
		id = newUploadID()
	} else if !validUploadID(id) {
		return nil, oci.ErrBlobUploadUnknown
	}
	path := filepath.Join(r.dir, "uploads", id)
	var size int64
	createdFile := false
	err := r.withConn(ctx, true, func(conn *sqlite.Conn) error {
		repoID, err := repository(conn, repo, create)
		if err != nil {
			return err
		}
		if create {
			if offset > 0 {
				return oci.ErrRangeInvalid
			}
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
			if err != nil {
				return err
			}
			createdFile = true
			if err := f.Close(); err != nil {
				return err
			}
			if err := syncDir(filepath.Dir(path)); err != nil {
				return err
			}
			now := time.Now().UnixNano()
			return execute(conn, `INSERT INTO upload(session,repository_id,created_at,last_upload_at) VALUES (?,?,?,?)`, id, repoID, now, now)
		}
		size, err = uploadSize(conn, repoID, id)
		if err != nil {
			return err
		}
		if offset >= 0 && offset != size {
			return oci.ErrRangeInvalid
		}
		f, err := openUpload(path, size)
		if err != nil {
			return err
		}
		return f.Close()
	})
	if err != nil {
		if createdFile {
			_ = os.Remove(path)
		}
		return nil, err
	}
	return &blobWriter{registry: r, ctx: ctx, repo: repo, id: id, path: path, size: size, chunkSize: chunkSize}, nil
}

func uploadSize(conn *sqlite.Conn, repo int64, id string) (int64, error) {
	size := int64(-1)
	err := rows(conn, "SELECT size FROM upload WHERE repository_id=? AND session=?", func(s *sqlite.Stmt) error { size = s.ColumnInt64(0); return nil }, repo, id)
	if err != nil {
		return 0, err
	}
	if size < 0 {
		return 0, oci.ErrBlobUploadUnknown
	}
	return size, nil
}

// The caller holds an IMMEDIATE transaction, serializing upload file changes
// across registry instances and processes. Extra bytes are an interrupted write;
// only bytes whose offset committed in SQLite belong to the upload.
func openUpload(path string, size int64) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600) // #nosec G703 -- validated upload ID
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Size() < size {
		err = fmt.Errorf("upload file shorter than committed offset")
	}
	if err == nil && info.Size() > size {
		err = f.Truncate(size)
		if err == nil {
			err = f.Sync()
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

const uploadFlushThreshold = 1 << 20 // 1 MiB write buffer before fsync + SQLite offset commit

type blobWriter struct {
	mu               sync.Mutex
	registry         *Registry
	ctx              context.Context
	repo, id, path   string
	file             *os.File
	buf              []byte
	size             int64 // committed offset in SQLite
	chunkSize        int
	closed, finished bool
}

func (w *blobWriter) Size() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed && !w.finished && len(w.buf) > 0 {
		_ = w.flushLocked()
	}
	return w.size + int64(len(w.buf))
}
func (w *blobWriter) ChunkSize() int { return w.chunkSize }
func (w *blobWriter) ID() string     { return w.id }

func (w *blobWriter) closeFileLocked() error {
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *blobWriter) flushSliceLocked(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	err := w.registry.withConn(w.ctx, true, func(conn *sqlite.Conn) error {
		repo, err := repository(conn, w.repo, false)
		if err != nil {
			return err
		}
		size, err := uploadSize(conn, repo, w.id)
		if err != nil {
			return err
		}
		if size != w.size {
			return oci.ErrRangeInvalid
		}
		if w.file == nil {
			f, err := openUpload(w.path, size)
			if err != nil {
				return err
			}
			w.file = f
		}
		n, err := w.file.WriteAt(data, size)
		if err != nil {
			return err
		}
		if err := w.file.Sync(); err != nil {
			return err
		}
		return execute(conn, "UPDATE upload SET size=?,last_upload_at=? WHERE session=?", size+int64(n), time.Now().UnixNano(), w.id)
	})
	if err != nil {
		return err
	}
	w.size += int64(len(data))
	return nil
}

func (w *blobWriter) flushLocked() error {
	if len(w.buf) == 0 {
		return nil
	}
	if err := w.flushSliceLocked(w.buf); err != nil {
		return err
	}
	w.buf = w.buf[:0]
	return nil
}

func (w *blobWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.finished {
		return 0, fmt.Errorf("upload closed")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(w.buf) == 0 && len(p) >= uploadFlushThreshold {
		if err := w.flushSliceLocked(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	prevLen := len(w.buf)
	w.buf = append(w.buf, p...)
	if len(w.buf) >= uploadFlushThreshold {
		if err := w.flushLocked(); err != nil {
			w.buf = w.buf[:prevLen]
			return 0, err
		}
	}
	return len(p), nil
}

func (w *blobWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var flushErr error
	if !w.closed && !w.finished && len(w.buf) > 0 {
		flushErr = w.flushLocked()
	}
	closeErr := w.closeFileLocked()
	w.closed = true
	return errors.Join(flushErr, closeErr)
}

func (w *blobWriter) Commit(digest oci.Digest) (oci.Descriptor, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return oci.Descriptor{}, oci.ErrBlobUploadUnknown
	}
	if len(w.buf) > 0 {
		if err := w.flushLocked(); err != nil {
			_ = w.closeFileLocked()
			w.closed = true
			return oci.Descriptor{}, err
		}
	}
	_ = w.closeFileLocked()
	w.closed = true
	w.registry.gcMu.RLock()
	defer w.registry.gcMu.RUnlock()
	var desc oci.Descriptor
	err := w.registry.withConn(w.ctx, true, func(conn *sqlite.Conn) error {
		repo, err := repository(conn, w.repo, false)
		if err != nil {
			return err
		}
		size, err := uploadSize(conn, repo, w.id)
		if err != nil {
			return err
		}
		if size != w.size {
			return oci.ErrRangeInvalid
		}
		f, err := openUpload(w.path, size)
		if err != nil {
			return err
		}
		defer f.Close()
		desc, err = writeBlob(w.ctx, w.registry.dir, oci.Descriptor{Digest: digest, Size: size}, f)
		if err != nil {
			return err
		}
		if err := addBlob(conn, repo, desc); err != nil {
			return err
		}
		return execute(conn, "DELETE FROM upload WHERE session=?", w.id)
	})
	if err != nil {
		return oci.Descriptor{}, err
	}
	w.finished = true
	// Failure to remove a now-unreferenced staging file does not undo a commit.
	_ = os.Remove(w.path)
	return desc, nil
}

func (w *blobWriter) Cancel() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return nil
	}
	w.buf = nil
	_ = w.closeFileLocked()
	w.closed = true
	// Cleanup still works after the upload's request context has been canceled.
	err := w.registry.withConn(context.WithoutCancel(w.ctx), true, func(conn *sqlite.Conn) error {
		repo, err := repository(conn, w.repo, false)
		if err != nil {
			return err
		}
		_, err = uploadSize(conn, repo, w.id)
		if errors.Is(err, oci.ErrBlobUploadUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		return execute(conn, "DELETE FROM upload WHERE repository_id=? AND session=?", repo, w.id)
	})
	if err != nil {
		return err
	}
	w.finished = true
	if err := os.Remove(w.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
