package tailscale

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ocimiddleware"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/ociui"
	"github.com/ohseeeye/registry/internal/config"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type mockWhoIsClient struct {
	fn func(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

func (m mockWhoIsClient) WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	return m.fn(ctx, remoteAddr)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func peerWhoIs(login, node string, capKey string, rawRules ...string) *apitype.WhoIsResponse {
	who := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:       42,
			StableID: "node-stable-42",
			Name:     node + ".example.ts.net.",
			Tags:     []string{"tag:dev"},
		},
		UserProfile: &tailcfg.UserProfile{
			LoginName:   login,
			DisplayName: "Display " + login,
		},
	}
	if capKey != "" && len(rawRules) > 0 {
		msgs := make([]tailcfg.RawMessage, len(rawRules))
		for i, r := range rawRules {
			msgs[i] = tailcfg.RawMessage(r)
		}
		who.CapMap = tailcfg.PeerCapMap{
			tailcfg.PeerCapability(capKey): msgs,
		}
	}
	return who
}

func assertDeniedResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d; want 403 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q; want application/json", got)
	}
	var body struct {
		Errors []ociserver.OCIError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal error body %q: %v", rec.Body.String(), err)
	}
	if len(body.Errors) != 1 || body.Errors[0].Code != "DENIED" {
		t.Fatalf("unexpected error payload: %+v", body.Errors)
	}
}

func TestNewAuthorizerValidation(t *testing.T) {
	client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return nil, nil
	}}
	if _, err := NewAuthorizer(nil, "", false, testLogger()); err == nil {
		t.Fatal("expected error for nil WhoIs client")
	}
	if _, err := NewAuthorizer(client, "invalid-cap", true, testLogger()); err == nil {
		t.Fatal("expected error for invalid capability key")
	}
	auth, err := NewAuthorizer(client, "", true, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if auth.capKey != tailcfg.PeerCapability(config.DefaultTailscaleCapability) {
		t.Fatalf("default capKey = %q; want %q", auth.capKey, config.DefaultTailscaleCapability)
	}
}

func TestAuthorizerOpenMode(t *testing.T) {
	t.Run("allows valid peer and attaches identity", func(t *testing.T) {
		var gotRemote string
		client := mockWhoIsClient{fn: func(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
			gotRemote = remoteAddr
			return peerWhoIs("alice@example.com", "laptop", ""), nil
		}}
		auth, err := NewAuthorizer(client, "", false, testLogger())
		if err != nil {
			t.Fatal(err)
		}

		var gotPeer PeerIdentity
		var hasPeer bool
		backend := &oci.Funcs{
			ResolveTag_: func(ctx context.Context, repo, tag string) (oci.Descriptor, error) {
				gotPeer, hasPeer = PeerIdentityFromContext(ctx)
				return oci.Descriptor{}, oci.ErrManifestUnknown
			},
		}
		srv, err := ociserver.New(auth.Wrap(backend), &ociserver.ServerConfig{Logger: testLogger()})
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodHead, "/v2/team/app/manifests/latest", nil)
		req.RemoteAddr = "100.64.0.10:54321"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d; want 404 (passed auth into backend)", rec.Code)
		}
		if gotRemote != "100.64.0.10:54321" {
			t.Fatalf("WhoIs remoteAddr = %q; want 100.64.0.10:54321", gotRemote)
		}
		if !hasPeer {
			t.Fatal("PeerIdentity missing from request context")
		}
		if gotPeer.LoginName != "alice@example.com" || gotPeer.DisplayName != "Display alice@example.com" || gotPeer.NodeName != "laptop.example.ts.net" || gotPeer.NodeID != "node-stable-42" {
			t.Fatalf("unexpected peer identity: %+v", gotPeer)
		}
	})

	t.Run("rejects whois error", func(t *testing.T) {
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return nil, errors.New("peer not found")
		}}
		auth, err := NewAuthorizer(client, "", false, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ociserver.New(auth.Wrap(ocimem.New()), &ociserver.ServerConfig{Logger: testLogger()})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
		assertDeniedResponse(t, rec)
	})

	t.Run("rejects nil whois response", func(t *testing.T) {
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return nil, nil
		}}
		auth, err := NewAuthorizer(client, "", false, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ociserver.New(auth.Wrap(ocimem.New()), &ociserver.ServerConfig{Logger: testLogger()})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
		assertDeniedResponse(t, rec)
	})
}

func TestAuthorizerCapabilityRules(t *testing.T) {
	capKey := config.DefaultTailscaleCapability

	check := func(t *testing.T, who *apitype.WhoIsResponse, customCapKey string, repo string, access ocimiddleware.AccessKind) error {
		t.Helper()
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return who, nil
		}}
		auth, err := NewAuthorizer(client, customCapKey, true, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		var ctx context.Context
		auth.Authorize(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v2/_catalog", nil), "", "", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			ctx = r.Context()
		}))
		if ctx == nil {
			t.Fatal("Authorize did not invoke next")
		}
		return auth.checkAccess(ctx, repo, access)
	}

	tests := []struct {
		name      string
		who       *apitype.WhoIsResponse
		capKey    string
		repo      string
		access    ocimiddleware.AccessKind
		wantAllow bool
	}{
		{"no capabilities denies read", peerWhoIs("a@e", "n1", ""), "", "team/app", ocimiddleware.AccessRead, false},
		{"wrong cap key denies", peerWhoIs("a@e", "n1", "other.example/cap/registry", `{"role":"admin"}`), "", "team/app", ocimiddleware.AccessRead, false},
		{"custom cap key allows", peerWhoIs("a@e", "n1", "corp.example/cap/oci", `{"role":"reader"}`), "corp.example/cap/oci", "library/alpine", ocimiddleware.AccessRead, true},

		// Roles
		{"reader allows read", peerWhoIs("r@e", "n1", capKey, `{"role":"reader"}`), "", "team/app", ocimiddleware.AccessRead, true},
		{"reader allows repo list", peerWhoIs("r@e", "n1", capKey, `{"role":"reader"}`), "", "team/app", ocimiddleware.AccessList, true},
		{"reader allows catalog", peerWhoIs("r@e", "n1", capKey, `{"role":"reader"}`), "", "*", ocimiddleware.AccessList, true},
		{"reader denies write", peerWhoIs("r@e", "n1", capKey, `{"role":"reader"}`), "", "team/app", ocimiddleware.AccessWrite, false},
		{"reader denies delete", peerWhoIs("r@e", "n1", capKey, `{"role":"reader"}`), "", "team/app", ocimiddleware.AccessDelete, false},

		{"writer allows write", peerWhoIs("w@e", "n1", capKey, `{"role":"writer"}`), "", "team/app", ocimiddleware.AccessWrite, true},
		{"writer denies delete", peerWhoIs("w@e", "n1", capKey, `{"role":"writer"}`), "", "team/app", ocimiddleware.AccessDelete, false},

		{"admin allows delete", peerWhoIs("a@e", "n1", capKey, `{"role":"admin"}`), "", "team/app", ocimiddleware.AccessDelete, true},

		// Scoped repository globs
		{"scoped subtree allows nested", peerWhoIs("d@e", "n1", capKey, `{"repos":["team/**","library/*"],"actions":["pull","push"]}`), "", "team/sub/app", ocimiddleware.AccessWrite, true},
		{"scoped single star allows one segment", peerWhoIs("d@e", "n1", capKey, `{"repos":["library/*"],"actions":["pull"]}`), "", "library/alpine", ocimiddleware.AccessRead, true},
		{"scoped single star denies nested", peerWhoIs("d@e", "n1", capKey, `{"repos":["library/*"],"actions":["pull"]}`), "", "library/nested/alpine", ocimiddleware.AccessRead, false},
		{"scoped denies unrelated repo", peerWhoIs("d@e", "n1", capKey, `{"repos":["team/**"],"actions":["pull","push"]}`), "", "other/app", ocimiddleware.AccessRead, false},
		{"actions without catalog denies catalog", peerWhoIs("d@e", "n1", capKey, `{"repos":["**"],"actions":["pull","push"]}`), "", "*", ocimiddleware.AccessList, false},
		{"role and actions union", peerWhoIs("d@e", "n1", capKey, `{"repos":["team/**"],"role":"reader","actions":["delete"]}`), "", "team/app", ocimiddleware.AccessDelete, true},
		{"explicit empty repos denies repo action", peerWhoIs("d@e", "n1", capKey, `{"repos":[],"actions":["pull"]}`), "", "team/app", ocimiddleware.AccessRead, false},
		{"explicit empty repos allows catalog", peerWhoIs("d@e", "n1", capKey, `{"repos":[],"actions":["catalog"]}`), "", "*", ocimiddleware.AccessList, true},

		// Invalid rules fail closed; valid sibling rules still apply
		{"invalid JSON fails closed", peerWhoIs("b@e", "n1", capKey, `{not-json`), "", "team/app", ocimiddleware.AccessRead, false},
		{"unknown role fails closed", peerWhoIs("b@e", "n1", capKey, `{"role":"superuser"}`), "", "team/app", ocimiddleware.AccessRead, false},
		{"unknown action fails closed", peerWhoIs("b@e", "n1", capKey, `{"actions":["destroy"]}`), "", "team/app", ocimiddleware.AccessRead, false},
		{"unknown field fails closed", peerWhoIs("b@e", "n1", capKey, `{"role":"admin","extra":true}`), "", "team/app", ocimiddleware.AccessRead, false},
		{"invalid repo glob fails closed", peerWhoIs("b@e", "n1", capKey, `{"repos":["team/**/bad"],"actions":["pull"]}`), "", "team/app", ocimiddleware.AccessRead, false},
		{"valid rule alongside invalid rule succeeds", peerWhoIs("m@e", "n1", capKey, `{"role":"bogus"}`, `{"repos":["team/**"],"actions":["pull"]}`), "", "team/app", ocimiddleware.AccessRead, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := check(t, tt.who, tt.capKey, tt.repo, tt.access)
			if tt.wantAllow {
				if err != nil {
					t.Fatalf("expected allow, got %v", err)
				}
			} else {
				if !errors.Is(err, oci.ErrDenied) {
					t.Fatalf("expected oci.ErrDenied, got %v", err)
				}
			}
		})
	}

	// Direct Go call without Tailscale context fails closed when enforcement is enabled.
	t.Run("missing context fails closed", func(t *testing.T) {
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return nil, nil
		}}
		auth, err := NewAuthorizer(client, capKey, true, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		wrapped := auth.Wrap(ocimem.New())
		if _, err := wrapped.ResolveTag(context.Background(), "team/app", "v1"); !errors.Is(err, oci.ErrDenied) {
			t.Fatalf("expected oci.ErrDenied without auth context, got %v", err)
		}
	})
}

func TestDiscoveryEndpointEnforcement(t *testing.T) {
	capKey := config.DefaultTailscaleCapability

	run := func(t *testing.T, who *apitype.WhoIsResponse, method string) *httptest.ResponseRecorder {
		t.Helper()
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return who, nil
		}}
		auth, err := NewAuthorizer(client, capKey, true, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ociserver.New(auth.Wrap(ocimem.New()), &ociserver.ServerConfig{Logger: testLogger()})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(method, "/v2/", nil))
		return rec
	}

	assertDeniedResponse(t, run(t, peerWhoIs("a@e", "n1", ""), http.MethodGet))
	assertDeniedResponse(t, run(t, peerWhoIs("a@e", "n1", capKey, `{"repos":[],"actions":["pull"]}`), http.MethodGet))
	assertDeniedResponse(t, run(t, peerWhoIs("a@e", "n1", capKey, `{"role":"admin"}`), http.MethodPost))

	if rec := run(t, peerWhoIs("a@e", "n1", capKey, `{"role":"reader"}`), http.MethodGet); rec.Code != http.StatusOK {
		t.Fatalf("GET /v2/ status = %d; want 200", rec.Code)
	}
	if rec := run(t, peerWhoIs("a@e", "n1", capKey, `{"role":"reader"}`), http.MethodHead); rec.Code != http.StatusOK {
		t.Fatalf("HEAD /v2/ status = %d; want 200", rec.Code)
	}
}

func TestOCIServerIntegration(t *testing.T) {
	capKey := config.DefaultTailscaleCapability

	peers := map[string]*apitype.WhoIsResponse{
		"100.64.0.1:1000": peerWhoIs("admin@example.com", "admin-box", capKey, `{"role":"admin"}`),
		"100.64.0.2:1000": peerWhoIs("writer@example.com", "writer-box", capKey, `{"repos":["team/**"],"role":"writer"}`),
		"100.64.0.3:1000": peerWhoIs("reader@example.com", "reader-box", capKey, `{"repos":["team/**"],"role":"reader"}`),
		"100.64.0.4:1000": peerWhoIs("outsider@example.com", "other-box", ""),
		"100.64.0.5:1000": peerWhoIs("nocat@example.com", "nocat-box", capKey, `{"repos":["**"],"actions":["pull"]}`),
	}

	client := mockWhoIsClient{fn: func(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
		who, ok := peers[remoteAddr]
		if !ok {
			return nil, errors.New("unknown peer")
		}
		return who, nil
	}}

	auth, err := NewAuthorizer(client, capKey, true, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	mem := ocimem.New()
	// Seed a separate repository outside team/** to verify isolation and catalog filtering.
	secretManifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	if _, err := mem.PushManifest(context.Background(), "other/secret", secretManifest, oci.MediaTypeImageIndex, &oci.PushManifestParameters{Tags: []string{"v1"}}); err != nil {
		t.Fatal(err)
	}

	srv, err := ociserver.New(auth.Wrap(mem), &ociserver.ServerConfig{
		Logger: testLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(peerAddr, method, target string, body []byte, contentType string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.RemoteAddr = peerAddr
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Outsider with no grants is denied on /v2/
	assertDeniedResponse(t, doReq("100.64.0.4:1000", http.MethodGet, "/v2/", nil, ""))

	// Unknown remote address (WhoIs error) is denied on /v2/
	assertDeniedResponse(t, doReq("192.0.2.1:9999", http.MethodGet, "/v2/", nil, ""))

	// Writer discovers /v2/
	if rec := doReq("100.64.0.2:1000", http.MethodGet, "/v2/", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("writer /v2/ status = %d; want 200", rec.Code)
	}

	// Writer cannot push outside team/**
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodPost, "/v2/other/app/blobs/uploads/", nil, ""))

	// Writer uploads a config blob to team/app
	configBlob := []byte(`{"architecture":"amd64","os":"linux"}`)
	configSum := sha256.Sum256(configBlob)
	configDigest := "sha256:" + hex.EncodeToString(configSum[:])

	rec := doReq("100.64.0.2:1000", http.MethodPost, "/v2/team/app/blobs/uploads/", nil, "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start upload status = %d; want 202 (body=%s)", rec.Code, rec.Body.String())
	}
	uploadLoc := rec.Header().Get("Location")
	if uploadLoc == "" {
		t.Fatal("missing upload Location header")
	}

	// Reader cannot inspect writer's upload session
	assertDeniedResponse(t, doReq("100.64.0.3:1000", http.MethodGet, uploadLoc, nil, ""))

	// Writer completes upload
	sep := "?"
	if strings.Contains(uploadLoc, "?") {
		sep = "&"
	}
	rec = doReq("100.64.0.2:1000", http.MethodPut, uploadLoc+sep+"digest="+configDigest, configBlob, "application/octet-stream")
	if rec.Code != http.StatusCreated {
		t.Fatalf("finish upload status = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Writer pushes a manifest to team/app:v1
	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest,
			"size":      len(configBlob),
		},
		"layers": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestSum := sha256.Sum256(manifestBytes)
	manifestDigest := "sha256:" + hex.EncodeToString(manifestSum[:])

	rec = doReq("100.64.0.2:1000", http.MethodPut, "/v2/team/app/manifests/v1", manifestBytes, "application/vnd.oci.image.manifest.v1+json")
	if rec.Code != http.StatusCreated {
		t.Fatalf("put manifest status = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Reader can pull the manifest, blob, tags list, and tag history on team/app
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/manifests/v1", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get manifest status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/blobs/"+configDigest, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get blob status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/tags/list", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get tags status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/_oci/tag-history/v1", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get tag history status = %d; want 200", rec.Code)
	}

	// /v2/_catalog filters repositories per caller's pull grants
	getCatalog := func(peerAddr string) []string {
		rec := doReq(peerAddr, http.MethodGet, "/v2/_catalog", nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s /v2/_catalog status = %d; want 200 (body=%s)", peerAddr, rec.Code, rec.Body.String())
		}
		var body struct {
			Repositories []string `json:"repositories"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Repositories
	}
	if repos := getCatalog("100.64.0.3:1000"); !slices.Equal(repos, []string{"team/app"}) {
		t.Fatalf("reader catalog = %v; want [team/app]", repos)
	}
	if repos := getCatalog("100.64.0.1:1000"); !slices.Equal(repos, []string{"other/secret", "team/app"}) {
		t.Fatalf("admin catalog = %v; want [other/secret team/app]", repos)
	}
	assertDeniedResponse(t, doReq("100.64.0.4:1000", http.MethodGet, "/v2/_catalog", nil, ""))
	assertDeniedResponse(t, doReq("100.64.0.5:1000", http.MethodGet, "/v2/_catalog", nil, ""))

	// Writer can cross-repo mount from team/app to team/copy (has pull+push on team/**)
	rec = doReq("100.64.0.2:1000", http.MethodPost, "/v2/team/copy/blobs/uploads/?mount="+configDigest+"&from=team/app", nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("writer cross-repo mount status = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Writer cannot cross-repo mount from other/secret (lacks pull on other/secret)
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodPost, "/v2/team/copy/blobs/uploads/?mount="+configDigest+"&from=other/secret", nil, ""))

	// Writer cannot delete manifest or blob (gets 403 DENIED, not 405)
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodDelete, "/v2/team/app/manifests/"+manifestDigest, nil, ""))
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodDelete, "/v2/team/app/blobs/"+configDigest, nil, ""))

	// Admin can delete manifest
	if rec := doReq("100.64.0.1:1000", http.MethodDelete, "/v2/team/app/manifests/"+manifestDigest, nil, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("admin delete manifest status = %d; want 202 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestTailscaleUICapabilityEnforcement(t *testing.T) {
	capKey := config.DefaultTailscaleCapability

	peers := map[string]*apitype.WhoIsResponse{
		"100.64.0.1:1000": peerWhoIs("admin@example.com", "admin-box", capKey, `{"role":"admin"}`),
		"100.64.0.3:1000": peerWhoIs("reader@example.com", "reader-box", capKey, `{"repos":["team/**"],"role":"reader"}`),
		"100.64.0.4:1000": peerWhoIs("outsider@example.com", "other-box", ""),
	}

	client := mockWhoIsClient{fn: func(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
		who, ok := peers[remoteAddr]
		if !ok {
			return nil, errors.New("unknown peer")
		}
		return who, nil
	}}

	auth, err := NewAuthorizer(client, capKey, true, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	mem := ocimem.New()
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	for _, repo := range []string{"team/app", "other/secret"} {
		if _, err := mem.PushManifest(context.Background(), repo, manifest, oci.MediaTypeImageIndex, &oci.PushManifestParameters{Tags: []string{"v1"}}); err != nil {
			t.Fatal(err)
		}
	}

	secured := auth.Wrap(mem)
	uiHandler := auth.WrapUI(ociui.New(secured))

	doUI := func(peerAddr, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = peerAddr
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, req)
		return rec
	}

	// Outsider and unknown peer are denied on UI routes.
	if rec := doUI("100.64.0.4:1000", "/"); rec.Code != http.StatusForbidden {
		t.Fatalf("outsider GET /: status = %d; want 403", rec.Code)
	}
	if rec := doUI("192.0.2.1:9999", "/"); rec.Code != http.StatusForbidden {
		t.Fatalf("unknown peer GET /: status = %d; want 403", rec.Code)
	}

	// Reader sees only team/app in the UI catalog, never other/secret.
	rec := doUI("100.64.0.3:1000", "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET /: status = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "team/app") {
		t.Fatalf("reader catalog missing team/app")
	}
	if strings.Contains(rec.Body.String(), "other/secret") {
		t.Fatalf("reader catalog leaked other/secret")
	}

	// Admin sees both repositories in the UI catalog.
	rec = doUI("100.64.0.1:1000", "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /: status = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "team/app") || !strings.Contains(rec.Body.String(), "other/secret") {
		t.Fatalf("admin catalog missing expected repositories")
	}
}
