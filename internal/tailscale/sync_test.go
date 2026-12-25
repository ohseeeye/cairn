package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociclient"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ocimiddleware"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

type fakeStatusClient struct {
	mu     sync.Mutex
	status *ipnstate.Status
	err    error
	calls  atomic.Int64
}

func (f *fakeStatusClient) Status(context.Context) (*ipnstate.Status, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.status, nil
}

func makePeer(id tailcfg.StableNodeID, dns string, ips []string, tags []string, online bool) *ipnstate.PeerStatus {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, s := range ips {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	var tagSlice *views.Slice[string]
	if len(tags) > 0 {
		v := views.SliceOf(tags)
		tagSlice = &v
	}
	return &ipnstate.PeerStatus{
		ID:           id,
		DNSName:      dns,
		TailscaleIPs: addrs,
		Tags:         tagSlice,
		Online:       online,
	}
}

func TestSyncAuthorizer(t *testing.T) {
	backend := ocimem.New()
	blobData := []byte("layer bytes")
	blobDesc := oci.Descriptor{Digest: ocidigest.FromBytes(blobData), Size: int64(len(blobData)), MediaType: "application/octet-stream"}
	if _, err := backend.PushBlob(t.Context(), "team/app", blobDesc, strings.NewReader(string(blobData))); err != nil {
		t.Fatal(err)
	}

	responses := map[string]*apitype.WhoIsResponse{
		"100.64.0.10:1234": peerWhoIs("", "edge-eu", config.DefaultSyncCapability, `{"role":"edge"}`),
		"100.64.0.11:1234": peerWhoIs("", "wrong-role", config.DefaultSyncCapability, `{"role":"reader"}`),
		"100.64.0.12:1234": peerWhoIs("", "unknown-field", config.DefaultSyncCapability, `{"role":"edge","extra":true}`),
		"100.64.0.13:1234": peerWhoIs("", "no-cap", config.DefaultSyncCapability),
	}
	whoIs := mockWhoIsClient{fn: func(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
		resp, ok := responses[remoteAddr]
		if !ok {
			return nil, errors.New("unknown peer")
		}
		return resp, nil
	}}

	auth, err := NewSyncAuthorizer(whoIs, "", testLogger())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := ociserver.New(auth.Wrap(backend), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Authorized edge peer can GET and HEAD blobs.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/v2/team/app/blobs/"+blobDesc.Digest.String(), nil)
		req.RemoteAddr = "100.64.0.10:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s authorized edge: status = %d; want 200", method, rec.Code)
		}
	}

	// Authorized edge peer cannot write or delete (strictly read-only).
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		path := "/v2/team/app/blobs/uploads/"
		if method == http.MethodDelete {
			path = "/v2/team/app/blobs/" + blobDesc.Digest.String()
		}
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "100.64.0.10:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Fatalf("%s on sync listener: status = %d; want 401/403", method, rec.Code)
		}
	}

	// Unauthorized / invalid-grant / unknown peers are denied fail-closed.
	for _, remoteAddr := range []string{"100.64.0.11:1234", "100.64.0.12:1234", "100.64.0.13:1234", "100.64.0.99:1234"} {
		req := httptest.NewRequest(http.MethodGet, "/v2/team/app/blobs/"+blobDesc.Digest.String(), nil)
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("peer %s: status = %d; want 403", remoteAddr, rec.Code)
		}
	}
}

func TestPeerPoolDiscoveryCachingAndPruning(t *testing.T) {
	k1, k2, k3, k4 := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
	st := &fakeStatusClient{
		status: &ipnstate.Status{
			Self: makePeer("self-id", "edge.ts.net.", []string{"100.64.0.1"}, []string{"tag:cairn-primary"}, true),
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				k1: makePeer("self-id", "edge.ts.net.", []string{"100.64.0.1"}, []string{"tag:cairn-primary"}, true),
				k2: makePeer("p1", "p1.ts.net.", []string{"fd7a:115c::2", "100.64.0.2"}, []string{"tag:cairn-primary"}, true),
				k3: makePeer("p2", "p2.ts.net.", []string{"100.64.0.3"}, []string{"tag:cairn-edge"}, true),
				k4: makePeer("p3", "p3.ts.net.", []string{"100.64.0.4"}, []string{"tag:cairn-primary"}, false),
			},
		},
	}

	var created []string
	pool, err := NewPeerPool(st, PeerPoolOptions{
		Tag:             "tag:cairn-primary",
		Port:            9090,
		RefreshInterval: time.Hour,
		ClientFactory: func(host string) (oci.Registry, error) {
			created = append(created, host)
			return ocimem.New(), nil
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}

	peers, err := pool.Peers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || len(created) != 1 || created[0] != "100.64.0.2:9090" {
		t.Fatalf("unexpected initial discovery: peers=%d created=%v", len(peers), created)
	}

	// Second call hits refresh cache without querying Status again.
	peers2, err := pool.Peers(t.Context())
	if err != nil || len(peers2) != 1 || peers2[0] != peers[0] || st.calls.Load() != 1 {
		t.Fatalf("expected cached peer reuse: calls=%d", st.calls.Load())
	}

	// Bring p3 online, invalidate, and verify p1 is reused while p3 is added.
	st.mu.Lock()
	st.status.Peer[k4].Online = true
	st.mu.Unlock()
	pool.Invalidate()

	peers3, err := pool.Peers(t.Context())
	if err != nil || len(peers3) != 2 || len(created) != 2 || created[1] != "100.64.0.4:9090" {
		t.Fatalf("unexpected updated discovery: peers=%d created=%v", len(peers3), created)
	}

	// TLS mode prefers MagicDNS name over IP.
	tlsHosts := discoverTaggedHosts(st.status, "tag:cairn-primary", 9443, true)
	if len(tlsHosts) != 2 || tlsHosts[0] != "p1.ts.net:9443" || tlsHosts[1] != "p3.ts.net:9443" {
		t.Fatalf("unexpected TLS hosts: %v", tlsHosts)
	}
}

func TestPrimaryAndEdgeIntegrationFailoverAndFallback(t *testing.T) {
	sharedPrimary := ocimem.New()
	blobBytes := []byte("shared primary blob")
	blobDesc := oci.Descriptor{Digest: ocidigest.FromBytes(blobBytes), Size: int64(len(blobBytes)), MediaType: "application/octet-stream"}
	if _, err := sharedPrimary.PushBlob(t.Context(), "team/app", blobDesc, strings.NewReader(string(blobBytes))); err != nil {
		t.Fatal(err)
	}
	pushTag := func(marker string) oci.Descriptor {
		data, err := json.Marshal(oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageIndex,
			Annotations:   map[string]string{"marker": marker},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := sharedPrimary.PushManifest(t.Context(), "team/app", data, oci.MediaTypeImageIndex, &oci.PushManifestParameters{Tags: []string{"latest"}})
		if err != nil {
			t.Fatal(err)
		}
		return got.Descriptor
	}
	v1 := pushTag("v1")

	allowAllWhoIs := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return peerWhoIs("", "edge", config.DefaultSyncCapability, `{"role":"edge"}`), nil
	}}

	startSyncPrimary := func() (*httptest.Server, string) {
		syncAuth, err := NewSyncAuthorizer(allowAllWhoIs, "", testLogger())
		if err != nil {
			t.Fatal(err)
		}
		h, err := ociserver.New(syncAuth.Wrap(sharedPrimary), nil)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv, strings.TrimPrefix(srv.URL, "http://")
	}

	srv1, addr1 := startSyncPrimary()
	srv2, addr2 := startSyncPrimary()

	hostMap := map[string]string{
		"100.64.0.10:9090": addr1,
		"100.64.0.11:9090": addr2,
	}
	k1, k2 := key.NewNode().Public(), key.NewNode().Public()
	st := &fakeStatusClient{
		status: &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				k1: makePeer("p1", "p1.ts.net.", []string{"100.64.0.10"}, []string{"tag:cairn-primary"}, true),
				k2: makePeer("p2", "p2.ts.net.", []string{"100.64.0.11"}, []string{"tag:cairn-primary"}, true),
			},
		},
	}

	peerPool, err := NewPeerPool(st, PeerPoolOptions{
		Tag:             "tag:cairn-primary",
		Port:            9090,
		RefreshInterval: time.Hour,
		ClientFactory: func(host string) (oci.Registry, error) {
			return ociclient.New(hostMap[host], &ociclient.Options{Insecure: true})
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	primaryPool, err := ocimiddleware.Pool(peerPool.Peers, &ocimiddleware.PoolOptions{
		OnFailover: func(error) { peerPool.Invalidate() },
	})
	if err != nil {
		t.Fatal(err)
	}
	regionalCache := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	cached, err := ocimiddleware.Cache(primaryPool, regionalCache, &ocimiddleware.CacheOptions{
		TagTTL:              25 * time.Millisecond,
		FallbackTagsOnError: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edge := ocimiddleware.ReadOnly(cached)

	// Initial pull populates regional cache; writes to edge are rejected.
	got, err := edge.ResolveTag(t.Context(), "team/app", "latest")
	if err != nil || got.Digest != v1.Digest {
		t.Fatalf("initial ResolveTag = %v, %v; want %s", got.Digest, err, v1.Digest)
	}
	br, err := edge.GetBlob(t.Context(), "team/app", blobDesc.Digest)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(br)
	_ = br.Close()
	if err != nil || string(body) != string(blobBytes) {
		t.Fatalf("edge GetBlob = %q, %v", string(body), err)
	}
	if err := edge.DeleteTag(t.Context(), "team/app", "latest"); !errors.Is(err, oci.ErrUnsupported) {
		t.Fatalf("edge DeleteTag = %v; want ErrUnsupported", err)
	}

	// Primary 1 dies; tag updates on Primary; after TagTTL expiry edge fails over to Primary 2.
	srv1.Close()
	v2 := pushTag("v2")
	time.Sleep(30 * time.Millisecond)
	got, err = edge.ResolveTag(t.Context(), "team/app", "latest")
	if err != nil || got.Digest != v2.Digest {
		t.Fatalf("failover ResolveTag = %v, %v; want %s", got.Digest, err, v2.Digest)
	}

	// All primaries go offline; after TagTTL expiry edge falls back to v2 from regional cache.
	srv2.Close()
	st.mu.Lock()
	st.status.Peer[k1].Online = false
	st.status.Peer[k2].Online = false
	st.mu.Unlock()
	peerPool.Invalidate()
	time.Sleep(30 * time.Millisecond)
	got, err = edge.ResolveTag(t.Context(), "team/app", "latest")
	if err != nil || got.Digest != v2.Digest {
		t.Fatalf("fallback ResolveTag = %v, %v; want %s", got.Digest, err, v2.Digest)
	}
}
