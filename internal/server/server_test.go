package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	cairnui "github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"golang.org/x/crypto/bcrypt"
)

func TestGracefulShutdownDrainsRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			t.Error("active request canceled during graceful shutdown")
		}
		_, _ = io.WriteString(w, "finished")
	})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, listener, handler, 5*time.Second) }()
	client := &http.Client{Timeout: 5 * time.Second}
	response := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://" + listener.Addr().String())
		if err == nil {
			defer resp.Body.Close()
			var body []byte
			body, err = io.ReadAll(resp.Body)
			if err == nil && string(body) != "finished" {
				err = errors.New("response did not complete")
			}
		}
		response <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("server returned before active request finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
	if err := <-response; err != nil {
		t.Fatal(err)
	}
}

func TestShutdownTimeoutClosesConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	finished := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(finished)
	})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, listener, handler, 20*time.Millisecond) }()
	client := &http.Client{Timeout: 5 * time.Second}
	response := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://" + listener.Addr().String())
		if resp != nil {
			resp.Body.Close()
		}
		response <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v; want shutdown deadline error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not enforce shutdown timeout")
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("request connection was not closed")
	}
	if err := <-response; err == nil {
		t.Fatal("client unexpectedly completed its request")
	}
}

func TestRunRejectsInvalidTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Second} {
		if err := Run(context.Background(), "127.0.0.1:0", ocimem.New(), timeout); err == nil {
			t.Fatalf("accepted timeout %v", timeout)
		}
	}
}

func TestRunReportsListenFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := Run(context.Background(), listener.Addr().String(), ocimem.New(), time.Second); err == nil {
		t.Fatal("expected an error for an occupied address")
	}
}

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

type dummyAddr string

func (a dummyAddr) Network() string { return "pipe" }
func (a dummyAddr) String() string  { return string(a) }

func (l *pipeListener) Addr() net.Addr { return dummyAddr("pipe:443") }

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	}
}

func TestServeRejectsInvalidInputs(t *testing.T) {
	if err := Serve(context.Background(), newPipeListener(), ocimem.New(), 0, nil); err == nil {
		t.Fatal("expected error for non-positive timeout")
	}
	if err := Serve(context.Background(), nil, ocimem.New(), time.Second, nil); err == nil {
		t.Fatal("expected error for nil listener")
	}
}

func TestServeAppliesAuthorizer(t *testing.T) {
	listener := newPipeListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	authCalled := make(chan struct{}, 1)
	opts := &Options{
		Authorizer: ociserver.AuthorizerFunc(func(w http.ResponseWriter, r *http.Request, _, _ string, next http.Handler) {
			select {
			case authCalled <- struct{}{}:
			default:
			}
			if r.Header.Get("X-Allow") != "yes" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		}),
	}

	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, listener, ocimem.New(), 5*time.Second, opts)
	}()

	client := &http.Client{
		Transport: &http.Transport{DialContext: listener.DialContext},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get("http://registry/v2/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got status %d; want 403", resp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, "http://registry/v2/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Allow", "yes")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got status %d; want 200", resp.StatusCode)
	}

	select {
	case <-authCalled:
	default:
		t.Fatal("authorizer was not invoked")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not shut down")
	}
}

func TestNewHandlerWithAuthorizer(t *testing.T) {
	authFn := ociserver.AuthorizerFunc(func(w http.ResponseWriter, r *http.Request, repo, reference string, next http.Handler) {
		w.Header().Set("X-Auth-Checked", "true")
		w.Header().Set("X-Auth-Repo", repo)
		w.Header().Set("X-Auth-Ref", reference)
		next.ServeHTTP(w, r)
	})
	h, err := newHandler(ocimem.New(), &Options{Authorizer: authFn})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/team/app/manifests/latest", nil))
	if rec.Header().Get("X-Auth-Checked") != "true" || rec.Header().Get("X-Auth-Repo") != "team/app" || rec.Header().Get("X-Auth-Ref") != "latest" {
		t.Fatalf("unexpected headers: checked=%q repo=%q ref=%q", rec.Header().Get("X-Auth-Checked"), rec.Header().Get("X-Auth-Repo"), rec.Header().Get("X-Auth-Ref"))
	}
}

func TestHandlerAuthorizer(t *testing.T) {
	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("my-registry", []auth.User{
		{Username: "alice", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}

	handler, err := newHandler(ocimem.New(), &Options{Authorizer: authenticator})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated /v2/ is rejected with OCI UNAUTHORIZED challenge.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ without auth: got %d; want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="my-registry"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}

	// Authenticated /v2/ and /v2/_catalog succeed.
	for _, target := range []string{"/v2/", "/v2/_catalog"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.SetBasicAuth("alice", "s3cr3t")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s with auth: got %d; want 200", target, rec.Code)
		}
	}

	// Unauthenticated OCI routes (including /v2/_catalog and tag history) are rejected.
	for _, target := range []string{"/v2/_catalog", "/v2/app/tags/list", "/v2/app/_oci/tag-history/latest"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without auth: got %d; want 401", target, rec.Code)
		}
	}

	// Authenticated OCI route passes through to the registry handler.
	req := httptest.NewRequest(http.MethodGet, "/v2/app/tags/list", nil)
	req.SetBasicAuth("alice", "s3cr3t")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("GET /v2/app/tags/list with auth returned 401")
	}

	// Nil Options leaves /v2/ unauthenticated.
	openHandler, err := newHandler(ocimem.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	openHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v2/ without authorizer: got %d; want 200", rec.Code)
	}
}

func TestHandlerUIRoutingAndAuth(t *testing.T) {
	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("my-registry", []auth.User{
		{Username: "alice", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}

	backend := ocimem.New()
	ui, err := cairnui.New(cairnui.Options{
		Registry: backend,
		Auth:     authenticator,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(backend, &Options{
		Authorizer: authenticator,
		UIHandler:  ui,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated UI root redirects to /_login instead of exposing catalog.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_login") {
		t.Fatalf("GET / without session: code=%d location=%q; want 303 /_login", rec.Code, rec.Header().Get("Location"))
	}

	// Login page renders cleanly.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_login", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_login: code=%d; want 200", rec.Code)
	}

	// /v2/... routes remain strictly owned by ociserver (401 Basic, never /_login).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ without auth: code=%d; want 401", rec.Code)
	}

	// Unknown /v2/... path must not fall through to ociui.
	req := httptest.NewRequest(http.MethodGet, "/v2/does-not-exist", nil)
	req.SetBasicAuth("alice", "s3cr3t")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /v2/does-not-exist: code=%d; want 404", rec.Code)
	}

	// Without UIHandler (UI disabled), GET / returns 404.
	noUIHandler, err := newHandler(ocimem.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	noUIHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET / with UI disabled: code=%d; want 404", rec.Code)
	}
}

func TestHandlerPackagesRoutingCoexistsWithV2AndUI(t *testing.T) {
	backend := ocimem.New()
	pkgHit := false
	pkgHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pkgHit = true
		_, _ = io.WriteString(w, "pkg:"+r.URL.Path)
	})
	uiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ui:"+r.URL.Path)
	})

	handler, err := newHandler(backend, &Options{
		PackagesHandler: pkgHandler,
		UIHandler:       uiHandler,
	})
	if err != nil {
		t.Fatal(err)
	}

	// /v2/ hits ociserver.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "{}" {
		t.Fatalf("GET /v2/ = %d %q", rec.Code, rec.Body.String())
	}

	// /pkg/go/... hits PackagesHandler.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/go/example.com/acme/lib/@v/list", nil))
	if !pkgHit || rec.Code != http.StatusOK || rec.Body.String() != "pkg:/pkg/go/example.com/acme/lib/@v/list" {
		t.Fatalf("GET /pkg/go/... = %d %q (pkgHit=%t)", rec.Code, rec.Body.String(), pkgHit)
	}

	// OCI repo view for the same package (/_oci/<module>/go/tags/list) hits UIHandler with zero collision.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_oci/example.com/acme/lib/go/tags/list", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ui:/_oci/example.com/acme/lib/go/tags/list" {
		t.Fatalf("GET /_oci/example.com/acme/lib/go/tags/list = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHealthzAndReadyzEndpoints(t *testing.T) {
	var readyErr error
	handler, err := newHandler(ocimem.New(), &Options{
		ReadyCheck: func(context.Context) error { return readyErr },
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "{\"status\":\"ok\"}\n" {
			t.Fatalf("GET %s = %d %q", path, rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, path, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Fatalf("HEAD %s = %d len=%d", path, rec.Code, rec.Body.Len())
		}
	}

	readyErr = errors.New("db unavailable")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unready GET /readyz = %d; want 503", rec.Code)
	}
	// /healthz remains 200 (liveness) even when /readyz is 503.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz during unready = %d; want 200", rec.Code)
	}
}

func TestStagingRepoBlockedOnV2(t *testing.T) {
	openHandler, err := newHandler(ocimem.New(), nil)
	if err != nil {
		t.Fatal(err)
	}

	const dummyDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "/v2/cairn-staging/uploads/tags/list"},
		{http.MethodGet, "/v2/cairn-staging/uploads/blobs/" + dummyDigest},
		{http.MethodPost, "/v2/acme/app/blobs/uploads/?mount=" + dummyDigest + "&from=cairn-staging/uploads"},
	} {
		rec := httptest.NewRecorder()
		openHandler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("open mode %s %s = %d; want 404", tc.method, tc.target, rec.Code)
		}
	}

	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("my-registry", []auth.User{
		{Username: "admin", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}
	authHandler, err := newHandler(ocimem.New(), &Options{Authorizer: authenticator})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "/v2/cairn-staging/uploads/tags/list"},
		{http.MethodPost, "/v2/acme/app/blobs/uploads/?mount=" + dummyDigest + "&from=cairn-staging/uploads"},
	} {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		req.SetBasicAuth("admin", "s3cr3t")
		rec := httptest.NewRecorder()
		authHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
			t.Errorf("auth mode %s %s = %d; want 404 or 403", tc.method, tc.target, rec.Code)
		}
	}
}

func TestDeleteRepositoryOCIExtension(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	ctx := context.Background()
	cfgBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	cfgDesc, err := reg.PushBlob(ctx, "acme/app", oci.Descriptor{
		MediaType: oci.MediaTypeImageConfig,
		Digest:    ocidigest.FromBytes(cfgBytes),
		Size:      int64(len(cfgBytes)),
	}, bytes.NewReader(cfgBytes))
	if err != nil {
		t.Fatal(err)
	}
	cfgDesc.MediaType = oci.MediaTypeImageConfig
	manifestBytes, err := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.PushManifest(ctx, "acme/app", manifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{"v1"},
	}); err != nil {
		t.Fatal(err)
	}

	adminHash, err := auth.HashBcrypt("admin-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	readerHash, err := auth.HashBcrypt("reader-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "test",
		Users: []auth.User{
			{Username: "admin", PasswordHash: adminHash},
			{
				Username:     "reader",
				PasswordHash: readerHash,
				Permissions:  []auth.Permission{{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var deletedRepos []string
	h, err := newHandler(reg, &Options{
		Authorizer: authenticator,
		OnDeleteRepository: func(_ context.Context, repo string) {
			deletedRepos = append(deletedRepos, repo)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Non-DELETE returns 405 Method Not Allowed.
	req := httptest.NewRequest(http.MethodGet, "/v2/acme/app/_ohseeeye/repository", nil)
	req.SetBasicAuth("admin", "admin-pass")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodDelete {
		t.Fatalf("GET _ohseeeye/repository = %d (Allow=%q); want 405 DELETE", rec.Code, rec.Header().Get("Allow"))
	}

	// Unauthenticated DELETE returns 401 Unauthorized.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v2/acme/app/_ohseeeye/repository", nil))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauth DELETE = %d; want 401 with challenge", rec.Code)
	}

	// Pull-only user DELETE returns 403 Forbidden.
	req = httptest.NewRequest(http.MethodDelete, "/v2/acme/app/_ohseeeye/repository", nil)
	req.SetBasicAuth("reader", "reader-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("pull-only DELETE = %d; want 403", rec.Code)
	}

	// Internal repository is denied.
	req = httptest.NewRequest(http.MethodDelete, "/v2/cairn-internal/labels/_ohseeeye/repository", nil)
	req.SetBasicAuth("admin", "admin-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("internal repo DELETE = %d; want 403", rec.Code)
	}

	// Invalid repository name returns 400.
	req = httptest.NewRequest(http.MethodDelete, "/v2/BAD_REPO/_ohseeeye/repository", nil)
	req.SetBasicAuth("admin", "admin-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid repo DELETE = %d; want 400", rec.Code)
	}

	// Missing repository returns 404 NAME_UNKNOWN.
	req = httptest.NewRequest(http.MethodDelete, "/v2/acme/does-not-exist/_ohseeeye/repository", nil)
	req.SetBasicAuth("admin", "admin-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "NAME_UNKNOWN") {
		t.Fatalf("missing repo DELETE = %d %s; want 404 NAME_UNKNOWN", rec.Code, rec.Body.String())
	}

	// Admin DELETE removes existing repository and triggers OnDeleteRepository.
	req = httptest.NewRequest(http.MethodDelete, "/v2/acme/app/_ohseeeye/repository", nil)
	req.SetBasicAuth("admin", "admin-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("admin DELETE = %d %s; want 202", rec.Code, rec.Body.String())
	}
	if len(deletedRepos) != 1 || deletedRepos[0] != "acme/app" {
		t.Fatalf("OnDeleteRepository calls = %v; want [acme/app]", deletedRepos)
	}

	// Subsequent tag list returns 404.
	req = httptest.NewRequest(http.MethodGet, "/v2/acme/app/tags/list", nil)
	req.SetBasicAuth("admin", "admin-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tags/list after delete = %d; want 404", rec.Code)
	}
}
