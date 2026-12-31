package packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

// ServeBlobOptions controls response headers for [ServeBlob].
type ServeBlobOptions struct {
	ContentType          string
	CacheControl         string
	ETag                 string
	Filename             string // optional; sets Content-Disposition attachment when Attachment is true
	Attachment           bool
	SkipRedirect         bool
	RedirectCacheControl string
}

// ServeBlob serves a single OCI blob to an HTTP client, honoring presigned S3
// redirects when reg implements [ociserver.Redirecter]. Returns (false, nil)
// when the blob or repository does not exist.
func ServeBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, opts ServeBlobOptions) (bool, error) {
	if opts.ETag != "" {
		w.Header().Set("ETag", strconv.Quote(opts.ETag))
	}
	if !opts.SkipRedirect {
		if rd, ok := oci.As[ociserver.Redirecter](reg); ok {
			if redirected, target, err := rd.Redirect(r, desc, repo); err == nil && redirected && target != "" {
				if opts.RedirectCacheControl != "" {
					w.Header().Set("Cache-Control", opts.RedirectCacheControl)
				} else if opts.CacheControl != "" {
					w.Header().Set("Cache-Control", opts.CacheControl)
				}
				http.Redirect(w, r, target, http.StatusTemporaryRedirect)
				return true, nil
			}
		}
	}
	br, err := reg.GetBlob(r.Context(), repo, desc.Digest)
	if err != nil {
		if errors.Is(err, oci.ErrBlobUnknown) || errors.Is(err, oci.ErrNameUnknown) {
			return false, nil
		}
		return false, err
	}
	defer br.Close()

	ct := opts.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if opts.Attachment && opts.Filename != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", opts.Filename))
	}
	if opts.CacheControl != "" {
		w.Header().Set("Cache-Control", opts.CacheControl)
	}
	if size := br.Descriptor().Size; size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	} else if desc.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true, nil
	}
	_, _ = io.Copy(w, br)
	return true, nil
}

const (
	defaultUpstreamIdleTimeout  = 30 * time.Second
	defaultUpstreamFetchCeiling = 2 * time.Minute
)

var errUpstreamIdleTimeout = errors.New("upstream response body stalled (idle timeout)")

func upstreamIdleTimeout(u *Upstream) time.Duration {
	if u != nil && u.IdleTimeout > 0 {
		return u.IdleTimeout
	}
	return defaultUpstreamIdleTimeout
}

type idleTimeoutReader struct {
	ctx     context.Context
	r       io.Reader
	body    io.Closer
	timeout time.Duration
	cancel  context.CancelCauseFunc
	mu      sync.Mutex
	timer   *time.Timer
	closed  bool
}

func newIdleTimeoutReader(ctx context.Context, body io.ReadCloser, timeout time.Duration, cancel context.CancelCauseFunc) *idleTimeoutReader {
	ir := &idleTimeoutReader{
		ctx:     ctx,
		r:       body,
		body:    body,
		timeout: timeout,
		cancel:  cancel,
	}
	ir.timer = time.AfterFunc(timeout, func() {
		ir.mu.Lock()
		closed := ir.closed
		ir.mu.Unlock()
		if closed {
			return
		}
		cancel(errUpstreamIdleTimeout)
		_ = body.Close()
	})
	return ir
}

func (ir *idleTimeoutReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.mu.Lock()
		if !ir.closed {
			ir.timer.Reset(ir.timeout)
		}
		ir.mu.Unlock()
	}
	if err != nil && errors.Is(context.Cause(ir.ctx), errUpstreamIdleTimeout) {
		return n, errUpstreamIdleTimeout
	}
	return n, err
}

func (ir *idleTimeoutReader) Close() error {
	ir.mu.Lock()
	if !ir.closed {
		ir.closed = true
		ir.timer.Stop()
	}
	ir.mu.Unlock()
	return ir.body.Close()
}

// FetchUpstreamBytes performs a bounded GET request against an upstream
// package registry, mapping 404/410 to [ErrUpstreamNotFound] and other non-200
// statuses to [*UpstreamStatusError].
func FetchUpstreamBytes(ctx context.Context, u *Upstream, targetURL string, maxBytes int64, accept string) ([]byte, error) {
	if err := ValidateUpstreamDownloadURL(targetURL); err != nil {
		return nil, err
	}
	fetchCtx, fetchCancel := context.WithTimeout(ctx, defaultUpstreamFetchCeiling)
	defer fetchCancel()
	reqCtx, cancel := context.WithCancelCause(fetchCtx)
	defer cancel(nil)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := newIdleTimeoutReader(reqCtx, resp.Body, upstreamIdleTimeout(u), cancel)
	defer func() { _ = body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("upstream response from %s exceeds %d bytes", targetURL, maxBytes)
	}
	return data, nil
}

// StreamUpstreamBlob performs a GET request to targetURL via u.Client and
// streams the response directly into u.Cache under repo using [StreamBlob].
func StreamUpstreamBlob(ctx context.Context, u *Upstream, targetURL, repo string, opts StreamOptions) (StreamedBlob, error) {
	if err := ValidateUpstreamDownloadURL(targetURL); err != nil {
		return StreamedBlob{}, err
	}
	reqCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return StreamedBlob{}, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return StreamedBlob{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := newIdleTimeoutReader(reqCtx, resp.Body, upstreamIdleTimeout(u), cancel)
	defer func() { _ = body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return StreamedBlob{}, ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return StreamedBlob{}, &UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}
	return StreamBlob(reqCtx, u.Cache, repo, body, opts)
}

// WriteUpstreamError translates an upstream fetch error into 404 or 502 (with
// structured warning log) using writeErr (or http.Error when nil).
func WriteUpstreamError(
	w http.ResponseWriter,
	r *http.Request,
	logger *slog.Logger,
	ecosystem, upstreamName, kind, subject string,
	err error,
	writeErr func(http.ResponseWriter, int, string),
) {
	if errors.Is(err, ErrUpstreamNotFound) {
		if writeErr != nil {
			writeErr(w, http.StatusNotFound, "not found")
		} else {
			http.NotFound(w, r)
		}
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if logger != nil {
		logger.WarnContext(r.Context(), ecosystem+": upstream fetch failed",
			"upstream", upstreamName, "kind", kind, "subject", subject, "error", err)
	}
	if writeErr != nil {
		writeErr(w, http.StatusBadGateway, "upstream registry error")
	} else {
		http.Error(w, "upstream registry error", http.StatusBadGateway)
	}
}

// WriteBytes writes raw bytes with Content-Type, optional Cache-Control,
// Content-Length, and HEAD handling.
func WriteBytes(w http.ResponseWriter, r *http.Request, contentType, cacheControl string, body []byte) {
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	if cacheControl != "" {
		w.Header().Set("Cache-Control", cacheControl)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

// WriteText writes a UTF-8 plain-text response with Content-Length and HEAD handling.
func WriteText(w http.ResponseWriter, r *http.Request, body, cacheControl string) {
	WriteBytes(w, r, "text/plain; charset=utf-8", cacheControl, []byte(body))
}

// WriteJSON marshals v as JSON and writes it with Content-Length and HEAD handling.
func WriteJSON(w http.ResponseWriter, r *http.Request, v any, cacheControl string) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	WriteBytes(w, r, "application/json; charset=utf-8", cacheControl, b)
}
