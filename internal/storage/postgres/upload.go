package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	pail "github.com/ohseeeye/pail-go"
)

type uploadChunk struct {
	Key  string `json:"key"`
	Size int64  `json:"size"`
	ETag string `json:"etag"`
}

type uploadState struct {
	Status      string
	Size        int64
	Digest      oci.Digest
	DigestState ocidigest.State
	Chunks      []uploadChunk
}

func (s uploadState) digester() (*ocidigest.Writer, error) {
	dw, err := ocidigest.NewWriterFromState(nil, s.DigestState)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid upload digest state: %w", oci.ErrBlobUploadInvalid, err)
	}
	algs := dw.Algorithms()
	if len(algs) != 2 || !slices.Contains(algs, ocidigest.SHA256) || !slices.Contains(algs, ocidigest.SHA512) {
		return nil, fmt.Errorf("%w: upload must track SHA-256 and SHA-512", oci.ErrBlobUploadInvalid)
	}
	if s.Size < 0 || dw.Size() != s.Size || len(s.Chunks) > 10000 {
		return nil, fmt.Errorf("%w: upload digest offset mismatch", oci.ErrBlobUploadInvalid)
	}
	var size int64
	for _, chunk := range s.Chunks {
		if chunk.Size <= 0 || chunk.Size > s.Size-size || chunk.ETag == "" {
			return nil, fmt.Errorf("%w: invalid upload chunk record", oci.ErrBlobUploadInvalid)
		}
		size += chunk.Size
	}
	if size != s.Size {
		return nil, fmt.Errorf("%w: upload chunk offset mismatch", oci.ErrBlobUploadInvalid)
	}
	return dw, nil
}

func loadUploadState(ctx context.Context, tx pgx.Tx, repoID int64, session string, forUpdate bool) (uploadState, error) {
	query := "SELECT status, size, digest, digest_state, chunks FROM upload WHERE repository_id = $1 AND session = $2"
	if forUpdate {
		query += " FOR UPDATE"
	}
	var (
		status    string
		size      int64
		digestStr string
		rawDigest []byte
		rawChunks []byte
	)
	err := tx.QueryRow(ctx, query, repoID, session).Scan(&status, &size, &digestStr, &rawDigest, &rawChunks)
	if errors.Is(err, pgx.ErrNoRows) {
		return uploadState{}, oci.ErrBlobUploadUnknown
	}
	if err != nil {
		return uploadState{}, err
	}
	var state uploadState
	state.Status = status
	state.Size = size
	state.Digest = oci.Digest(digestStr)
	if err := json.Unmarshal(rawDigest, &state.DigestState); err != nil {
		return uploadState{}, fmt.Errorf("%w: decode upload digest state: %w", oci.ErrBlobUploadInvalid, err)
	}
	if len(rawChunks) > 0 {
		if err := json.Unmarshal(rawChunks, &state.Chunks); err != nil {
			return uploadState{}, fmt.Errorf("%w: decode upload chunks: %w", oci.ErrBlobUploadInvalid, err)
		}
	}
	return state, nil
}

// PushBlobChunked starts a stateless resumable upload in repo whose chunk
// objects live in the configured bucket and whose session metadata lives in
// PostgreSQL.
func (r *Registry) PushBlobChunked(ctx context.Context, repo string, chunkSize int) (oci.BlobWriter, error) {
	return r.PushBlobChunkedResume(ctx, repo, "", 0, chunkSize)
}

// PushBlobChunkedResume resumes a repository-scoped upload. An offset of -1
// selects the last committed offset. Unknown sessions are never created here.
func (r *Registry) PushBlobChunkedResume(ctx context.Context, repo, id string, offset int64, chunkSize int) (oci.BlobWriter, error) {
	if offset < -1 {
		return nil, oci.ErrRangeInvalid
	}
	if chunkSize <= 0 || chunkSize > r.partSize {
		chunkSize = r.partSize
	}
	create := id == ""
	if create {
		if offset > 0 {
			return nil, oci.ErrRangeInvalid
		}
		id = newUploadID()
	} else if !validUploadID(id) {
		return nil, oci.ErrBlobUploadUnknown
	}

	var state uploadState
	err := r.withTx(ctx, create, func(tx pgx.Tx) error {
		repoID, err := repository(ctx, tx, repo, create)
		if err != nil {
			return err
		}
		if create {
			dw, err := ocidigest.NewWriter(nil, ocidigest.SHA256, ocidigest.SHA512)
			if err != nil {
				return err
			}
			ds, err := dw.State()
			if err != nil {
				return err
			}
			rawDS, err := json.Marshal(ds)
			if err != nil {
				return err
			}
			now := time.Now().UnixNano()
			if _, err := tx.Exec(ctx,
				`INSERT INTO upload(session, repository_id, status, size, digest, digest_state, chunks, created_at, last_upload_at)
				 VALUES ($1, $2, 'active', 0, '', $3, '[]'::jsonb, $4, $4)`,
				id, repoID, rawDS, now); err != nil {
				return err
			}
			state = uploadState{Status: "active", DigestState: ds}
			return nil
		}
		state, err = loadUploadState(ctx, tx, repoID, id, false)
		if err != nil {
			return err
		}
		if state.Status != "active" && state.Status != "committing" {
			return oci.ErrBlobUploadUnknown
		}
		if offset >= 0 && offset != state.Size {
			return oci.ErrRangeInvalid
		}
		if _, err := state.digester(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &blobWriter{
		registry:  r,
		ctx:       ctx,
		repo:      repo,
		id:        id,
		state:     state,
		chunkSize: chunkSize,
	}, nil
}

type blobWriter struct {
	mu        sync.Mutex
	registry  *Registry
	ctx       context.Context
	repo, id  string
	state     uploadState
	chunkSize int
	closed    bool
}

func (w *blobWriter) Size() int64    { w.mu.Lock(); defer w.mu.Unlock(); return w.state.Size }
func (w *blobWriter) ChunkSize() int { return w.chunkSize }
func (w *blobWriter) ID() string     { return w.id }

func (w *blobWriter) commitChunksLocked(newChunks []uploadChunk, newSize int64, newDigestState ocidigest.State) error {
	rawDS, err := json.Marshal(newDigestState)
	if err != nil {
		return err
	}
	rawChunks, err := json.Marshal(newChunks)
	if err != nil {
		return err
	}
	expectedSize := w.state.Size
	now := time.Now().UnixNano()
	err = w.registry.withTx(w.ctx, true, func(tx pgx.Tx) error {
		repoID, err := repository(w.ctx, tx, w.repo, false)
		if err != nil {
			return err
		}
		current, err := loadUploadState(w.ctx, tx, repoID, w.id, true)
		if err != nil {
			return err
		}
		if current.Status != "active" {
			return oci.ErrRangeInvalid
		}
		if current.Size != expectedSize {
			return oci.ErrRangeInvalid
		}
		_, err = tx.Exec(w.ctx,
			`UPDATE upload SET size = $1, digest_state = $2, chunks = $3, last_upload_at = $4
			 WHERE repository_id = $5 AND session = $6`,
			newSize, rawDS, rawChunks, now, repoID, w.id)
		return err
	})
	if err != nil {
		return err
	}
	w.state.Chunks = newChunks
	w.state.Size = newSize
	w.state.DigestState = newDigestState
	return nil
}

func (w *blobWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.state.Status != "active" {
		return 0, fmt.Errorf("upload is not writable")
	}
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	dw, err := w.state.digester()
	if err != nil {
		return 0, err
	}
	chunks := slices.Clone(w.state.Chunks)
	nextSize := w.state.Size
	written := 0
	for len(p) > 0 {
		if len(chunks) >= 10000 {
			return 0, fmt.Errorf("upload exceeds chunk capacity")
		}
		n := min(len(p), w.chunkSize)
		key := w.registry.uploadChunkKey(w.id, newUploadID())
		info, err := w.registry.bucket.PutBytes(w.ctx, key, p[:n], &pail.PutOptions{
			ContentType: "application/octet-stream",
			IfNoneMatch: "*",
		})
		if err != nil {
			return 0, err
		}
		if info.ETag == "" {
			return 0, fmt.Errorf("object store did not return a chunk ETag")
		}
		if _, err := dw.Write(p[:n]); err != nil {
			return 0, err
		}
		chunks = append(chunks, uploadChunk{Key: key, Size: int64(n), ETag: info.ETag})
		nextSize += int64(n)
		written += n
		p = p[n:]
	}
	ds, err := dw.State()
	if err != nil {
		return 0, err
	}
	if err := w.commitChunksLocked(chunks, nextSize, ds); err != nil {
		return 0, err
	}
	return written, nil
}

// ReadFrom streams r in chunkSize-bounded chunks so io.Copy (including
// ociserver's HTTP upload handlers) stages full part-sized chunks suitable for
// server-side Compose assembly.
func (w *blobWriter) ReadFrom(r io.Reader) (int64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.state.Status != "active" {
		return 0, fmt.Errorf("upload is not writable")
	}
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	dw, err := w.state.digester()
	if err != nil {
		return 0, err
	}
	source := contextReader{ctx: w.ctx, reader: r}
	var buf []byte
	var total int64
	for {
		chunk, readErr := readChunk(source, w.chunkSize, &buf)
		if len(chunk) > 0 {
			if len(w.state.Chunks) >= 10000 {
				return total, fmt.Errorf("upload exceeds chunk capacity")
			}
			key := w.registry.uploadChunkKey(w.id, newUploadID())
			info, err := w.registry.bucket.PutBytes(w.ctx, key, chunk, &pail.PutOptions{
				ContentType: "application/octet-stream",
				IfNoneMatch: "*",
			})
			if err != nil {
				return total, err
			}
			if info.ETag == "" {
				return total, fmt.Errorf("object store did not return a chunk ETag")
			}
			if _, err := dw.Write(chunk); err != nil {
				return total, err
			}
			ds, err := dw.State()
			if err != nil {
				return total, err
			}
			chunks := append(slices.Clone(w.state.Chunks), uploadChunk{Key: key, Size: int64(len(chunk)), ETag: info.ETag})
			if err := w.commitChunksLocked(chunks, w.state.Size+int64(len(chunk)), ds); err != nil {
				return total, err
			}
			total += int64(len(chunk))
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}

func readChunk(r io.Reader, maxSize int, reuse *[]byte) ([]byte, error) {
	if cap(*reuse) >= maxSize {
		buf := (*reuse)[:maxSize]
		n, err := io.ReadFull(r, buf)
		if err == io.ErrUnexpectedEOF {
			return buf[:n], io.EOF
		}
		return buf[:n], err
	}
	buf := *reuse
	if cap(buf) == 0 {
		buf = make([]byte, 0, min(maxSize, 64*1024))
	} else {
		buf = buf[:0]
	}
	for len(buf) < maxSize {
		if len(buf) == cap(buf) {
			nextCap := min(cap(buf)*2, maxSize)
			grown := make([]byte, len(buf), nextCap)
			copy(grown, buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			*reuse = buf
			return buf, err
		}
	}
	*reuse = buf
	return buf, nil
}

func (w *blobWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *blobWriter) Commit(digest oci.Digest) (oci.Descriptor, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := digest.Validate(); err != nil {
		return oci.Descriptor{}, oci.ErrDigestInvalid
	}
	if err := w.ctx.Err(); err != nil {
		return oci.Descriptor{}, err
	}

	// Step 1: Verify digest against committed session state and transition to
	// 'committing' under row lock so concurrent writes/cancels cannot mutate chunks.
	var current uploadState
	err := w.registry.withTx(w.ctx, true, func(tx pgx.Tx) error {
		repoID, err := repository(w.ctx, tx, w.repo, false)
		if err != nil {
			return err
		}
		current, err = loadUploadState(w.ctx, tx, repoID, w.id, true)
		if err != nil {
			return err
		}
		if current.Status == "complete" {
			if digest != current.Digest {
				return oci.ErrDigestInvalid
			}
			return nil
		}
		if current.Status != "active" && current.Status != "committing" {
			return oci.ErrBlobUploadUnknown
		}
		if current.Size != w.state.Size {
			return oci.ErrRangeInvalid
		}
		dw, err := current.digester()
		if err != nil {
			return err
		}
		actual, err := dw.DigestFor(digest.Algorithm())
		if err != nil {
			return fmt.Errorf("%w: upload digest algorithm is not tracked", oci.ErrDigestInvalid)
		}
		if actual != digest {
			return oci.ErrDigestInvalid
		}
		if current.Status == "active" {
			if _, err := tx.Exec(w.ctx,
				"UPDATE upload SET status = 'committing', digest = $1, last_upload_at = $2 WHERE repository_id = $3 AND session = $4",
				digest.String(), time.Now().UnixNano(), repoID, w.id); err != nil {
				return err
			}
			current.Status = "committing"
			current.Digest = digest
		} else if current.Digest != digest {
			return oci.ErrDigestInvalid
		}
		return nil
	})
	if err != nil {
		return oci.Descriptor{}, err
	}
	w.state = current
	if current.Status == "complete" {
		w.closed = true
		return oci.Descriptor{Digest: digest, Size: current.Size, MediaType: "application/octet-stream"}, nil
	}

	// Step 2: Assemble chunks into the content-addressed blob object in GCS/S3.
	desc, existed, err := w.assembleBlobLocked(digest)
	if err != nil {
		if errors.Is(err, oci.ErrSizeInvalid) {
			_ = w.registry.withTx(context.WithoutCancel(w.ctx), true, func(tx pgx.Tx) error {
				repoID, repoErr := repository(context.WithoutCancel(w.ctx), tx, w.repo, false)
				if repoErr != nil {
					return repoErr
				}
				_, resetErr := tx.Exec(context.WithoutCancel(w.ctx),
					"UPDATE upload SET status = 'active', digest = '' WHERE repository_id = $1 AND session = $2 AND status = 'committing'",
					repoID, w.id)
				return resetErr
			})
			w.state.Status = "active"
			w.state.Digest = ""
		}
		return oci.Descriptor{}, err
	}

	// Step 3: Commit blob membership in PostgreSQL and delete upload row.
	err = w.registry.withTx(w.ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(w.ctx, "SELECT pg_advisory_xact_lock_shared($1)", advisoryLockGC); err != nil {
			return err
		}
		repoID, err := repository(w.ctx, tx, w.repo, false)
		if err != nil {
			return err
		}
		inserted, err := addBlob(w.ctx, tx, repoID, desc)
		if err != nil {
			return err
		}
		if existed && inserted {
			key, err := w.registry.blobKey(desc.Digest)
			if err != nil {
				return err
			}
			if _, statErr := w.registry.bucket.Stat(w.ctx, key); missing(statErr) {
				if _, _, reErr := w.assembleBlobLocked(digest); reErr != nil {
					return reErr
				}
			} else if statErr != nil {
				return statErr
			}
		}
		_, err = tx.Exec(w.ctx, "DELETE FROM upload WHERE repository_id = $1 AND session = $2", repoID, w.id)
		return err
	})
	if err != nil {
		return oci.Descriptor{}, err
	}
	w.state.Status = "complete"
	w.closed = true
	w.cleanupChunks(context.WithoutCancel(w.ctx), current.Chunks)
	return desc, nil
}

func (w *blobWriter) validateChunkRecord(chunk uploadChunk) error {
	prefix := w.registry.uploadChunkPrefix(w.id)
	if len(chunk.Key) <= len(prefix) || chunk.Key[:len(prefix)] != prefix || !validUploadID(chunk.Key[len(prefix):]) || chunk.Size <= 0 || chunk.ETag == "" {
		return fmt.Errorf("invalid upload chunk")
	}
	return nil
}

func canComposeChunks(chunks []uploadChunk) bool {
	if len(chunks) == 0 || len(chunks) > 10000 {
		return false
	}
	if len(chunks) == 1 {
		return chunks[0].Size <= pail.MaxSingleCopySize
	}
	partSize := chunks[0].Size
	if partSize < pail.MinPartSize || partSize > pail.MaxSingleCopySize {
		return false
	}
	for _, chunk := range chunks[1 : len(chunks)-1] {
		if chunk.Size != partSize {
			return false
		}
	}
	return chunks[len(chunks)-1].Size <= pail.MaxSingleCopySize
}

func (w *blobWriter) assembleBlobLocked(digest oci.Digest) (oci.Descriptor, bool, error) {
	desc := oci.Descriptor{Digest: digest, Size: w.state.Size, MediaType: "application/octet-stream"}
	if canComposeChunks(w.state.Chunks) {
		return w.composeBlobLocked(desc)
	}
	reader := &chunkReader{
		registry: w.registry,
		ctx:      w.ctx,
		chunks:   slices.Clone(w.state.Chunks),
		prefix:   w.registry.uploadChunkPrefix(w.id),
	}
	defer func() { _ = reader.Close() }()
	return w.registry.writeBlob(w.ctx, desc, reader, nil)
}

func (w *blobWriter) composeBlobLocked(desc oci.Descriptor) (oci.Descriptor, bool, error) {
	key, err := w.registry.blobKey(desc.Digest)
	if err != nil {
		return oci.Descriptor{}, false, err
	}
	sources := make([]pail.ComposeSource, len(w.state.Chunks))
	for i, chunk := range w.state.Chunks {
		if err := w.validateChunkRecord(chunk); err != nil {
			return oci.Descriptor{}, false, err
		}
		sources[i] = pail.ComposeSource{Key: chunk.Key, IfMatch: chunk.ETag}
	}
	existed := false
	_, err = w.registry.bucket.Compose(w.ctx, key, sources, &pail.ComposeOptions{
		ContentType: "application/octet-stream",
		IfNoneMatch: "*",
		Concurrency: w.registry.concurrency,
	})
	if conflict(err) {
		existed = true
		info, headErr := w.registry.bucket.Stat(w.ctx, key)
		if headErr != nil {
			if missing(headErr) {
				// Destination does not exist, so precondition failure came from
				// a source chunk ETag mismatch.
				return oci.Descriptor{}, false, err
			}
			return oci.Descriptor{}, false, headErr
		}
		if info.Size != desc.Size {
			return oci.Descriptor{}, false, oci.ErrSizeInvalid
		}
	} else if err != nil {
		return oci.Descriptor{}, false, err
	}
	return desc, existed, nil
}

func (w *blobWriter) cleanupChunks(ctx context.Context, chunks []uploadChunk) {
	if len(chunks) == 0 {
		return
	}
	keys := make([]string, len(chunks))
	for i, c := range chunks {
		keys[i] = c.Key
	}
	_, _ = w.registry.bucket.DeleteMany(ctx, keys, &pail.DeleteOptions{
		FallbackSingleDelete: true,
		Concurrency:          w.registry.concurrency,
	})
}

func (w *blobWriter) Cancel() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Status == "complete" || w.state.Status == "canceled" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), 30*time.Second)
	defer cancel()

	var chunks []uploadChunk
	err := w.registry.withTx(ctx, true, func(tx pgx.Tx) error {
		repoID, err := repository(ctx, tx, w.repo, false)
		if errors.Is(err, oci.ErrNameUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		current, err := loadUploadState(ctx, tx, repoID, w.id, true)
		if errors.Is(err, oci.ErrBlobUploadUnknown) {
			return nil
		}
		if err != nil {
			return err
		}
		if current.Status == "complete" || current.Status == "canceled" {
			return nil
		}
		if current.Status == "committing" {
			return fmt.Errorf("%w: upload commit in progress", oci.ErrDenied)
		}
		chunks = current.Chunks
		_, err = tx.Exec(ctx, "DELETE FROM upload WHERE repository_id = $1 AND session = $2", repoID, w.id)
		return err
	})
	if err != nil {
		return err
	}
	w.state.Status = "canceled"
	w.closed = true
	w.cleanupChunks(ctx, chunks)
	return nil
}

type chunkReader struct {
	registry  *Registry
	ctx       context.Context
	chunks    []uploadChunk
	prefix    string
	body      io.ReadCloser
	remaining int64
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	for {
		if c.body == nil {
			if len(c.chunks) == 0 {
				return 0, io.EOF
			}
			chunk := c.chunks[0]
			c.chunks = c.chunks[1:]
			if len(chunk.Key) <= len(c.prefix) || chunk.Key[:len(c.prefix)] != c.prefix || !validUploadID(chunk.Key[len(c.prefix):]) || chunk.Size <= 0 || chunk.ETag == "" {
				return 0, fmt.Errorf("invalid upload chunk")
			}
			reader, err := c.registry.bucket.Get(c.ctx, chunk.Key, &pail.GetOptions{IfMatch: chunk.ETag})
			if err != nil {
				return 0, err
			}
			c.body = reader
			c.remaining = chunk.Size
			if reader.Info().Size != chunk.Size {
				_ = c.Close()
				return 0, fmt.Errorf("upload chunk size mismatch")
			}
		}
		n, err := c.body.Read(p)
		c.remaining -= int64(n)
		if c.remaining < 0 {
			_ = c.Close()
			return n, fmt.Errorf("upload chunk grew")
		}
		if err == io.EOF {
			_ = c.Close()
			if c.remaining != 0 {
				return n, io.ErrUnexpectedEOF
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *chunkReader) Close() error {
	if c.body == nil {
		return nil
	}
	err := c.body.Close()
	c.body = nil
	return err
}
