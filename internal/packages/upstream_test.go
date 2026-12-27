package packages

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

func TestUpstreamMatchesAndExcludes(t *testing.T) {
	u := &Upstream{
		Name:    "golang",
		Match:   []string{"**"},
		Exclude: []string{"example.com/private/**"},
	}
	if !u.Matches("github.com/ohseeeye/oci") {
		t.Fatal("expected public module to match")
	}
	if u.Matches("example.com/private/lib") {
		t.Fatal("expected excluded module not to match")
	}
}

func TestOpenUpstreamsAuthHeaders(t *testing.T) {
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(passFile, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("tok-123\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotBasicUser, gotBasicPass, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok {
			gotBasicUser, gotBasicPass = u, p
		}
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	upstreams, err := OpenUpstreams("go", []config.PackageUpstream{
		{Name: "basic", URL: srv.URL + "/", Username: "reader", PasswordFile: passFile},
		{Name: "bearer", URL: srv.URL, TokenFile: tokenFile},
	}, func(string) (oci.Registry, error) {
		return ocimem.New(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(upstreams) != 2 || upstreams[0].URL != srv.URL {
		t.Fatalf("unexpected upstreams: %+v", upstreams)
	}

	resp, err := upstreams[0].Client.Get(upstreams[0].URL + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotBasicUser != "reader" || gotBasicPass != "s3cr3t" {
		t.Fatalf("basic auth = (%q, %q); want (reader, s3cr3t)", gotBasicUser, gotBasicPass)
	}

	resp, err = upstreams[1].Client.Get(upstreams[1].URL + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("bearer auth = %q; want Bearer tok-123", gotAuth)
	}

	// Credentials must not leak to a different host (for example a CDN or presigned S3 URL).
	var otherAuth string
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer otherSrv.Close()
	resp, err = upstreams[1].Client.Get(otherSrv.URL + "/file.whl")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if otherAuth != "" {
		t.Fatalf("credentials leaked to another host: Authorization=%q", otherAuth)
	}
}

func TestTTLCacheAndFallbackOnError(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cache := &TTLCache[string, string]{now: func() time.Time { return now }}

	var calls atomic.Int32
	fetch := func(val string, err error) func(context.Context) (string, error) {
		return func(context.Context) (string, error) {
			calls.Add(1)
			return val, err
		}
	}

	// Initial fill.
	v, err := cache.GetOrFetch(t.Context(), "k", 5*time.Minute, true, fetch("v1", nil))
	if err != nil || v != "v1" || calls.Load() != 1 {
		t.Fatalf("initial = (%q, %v, calls=%d)", v, err, calls.Load())
	}

	// Within TTL hits cache without calling fetch.
	now = now.Add(4 * time.Minute)
	v, err = cache.GetOrFetch(t.Context(), "k", 5*time.Minute, true, fetch("v2", nil))
	if err != nil || v != "v1" || calls.Load() != 1 {
		t.Fatalf("ttl hit = (%q, %v, calls=%d)", v, err, calls.Load())
	}

	// Expired + network error falls back to stale value.
	now = now.Add(2 * time.Minute)
	v, err = cache.GetOrFetch(t.Context(), "k", 5*time.Minute, true, fetch("", io.ErrUnexpectedEOF))
	if err != nil || v != "v1" || calls.Load() != 2 {
		t.Fatalf("fallback = (%q, %v, calls=%d)", v, err, calls.Load())
	}

	// Expired + HTTP 500 does NOT trigger fallback.
	_, err = cache.GetOrFetch(t.Context(), "k", 5*time.Minute, true, fetch("", &UpstreamStatusError{StatusCode: 500, URL: "https://x"}))
	if err == nil {
		t.Fatal("expected HTTP 500 not to fall back")
	}

	// Expired + 404 invalidates stale entry so a subsequent network error fails instead of reviving it.
	_, err = cache.GetOrFetch(t.Context(), "k", 5*time.Minute, true, fetch("", ErrUpstreamNotFound))
	if !errors.Is(err, ErrUpstreamNotFound) {
		t.Fatalf("got %v; want ErrUpstreamNotFound", err)
	}
	_, err = cache.GetOrFetch(t.Context(), "k", 5*time.Minute, true, fetch("", io.ErrUnexpectedEOF))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("after 404 invalidation got %v; want ErrUnexpectedEOF", err)
	}
}

func TestSingleflightDeduplicatesConcurrentCallers(t *testing.T) {
	var sf Singleflight[string, string]
	var calls atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{})

	var wg sync.WaitGroup
	results := make([]string, 8)
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			val, err := sf.Do(t.Context(), "same-key", func(context.Context) (string, error) {
				if calls.Add(1) == 1 {
					close(started)
				}
				<-release
				return "ok", nil
			})
			if err != nil {
				t.Errorf("caller %d err: %v", idx, err)
				return
			}
			results[idx] = val
		}(i)
	}
	<-started
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("singleflight calls = %d; want 1", calls.Load())
	}
	for i, got := range results {
		if got != "ok" {
			t.Fatalf("results[%d] = %q; want ok", i, got)
		}
	}
}
