package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociclient"
	"github.com/ohseeeye/oci/ocimiddleware"
	"github.com/ohseeeye/oci/ociserver"
	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

const defaultPeerRefreshInterval = 2 * time.Second

// StatusClient queries the Tailscale netmap status. *local.Client satisfies
// this interface.
type StatusClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
}

var _ StatusClient = (*local.Client)(nil)

// SyncCapabilityRule describes one entry under the Tailscale sync capability
// grant (default ohseeeye.dev/cap/cairn-sync).
type SyncCapabilityRule struct {
	Role string `json:"role"`
}

// SyncAuthorizer enforces fail-closed WhoIs authorization on Primary's internal
// Tailscale sync listener. Only peers carrying a valid edge sync grant are
// permitted to read from the sync endpoint.
type SyncAuthorizer struct {
	client WhoIsClient
	capKey tailcfg.PeerCapability
	logger *slog.Logger
}

var _ ociserver.Authorizer = (*SyncAuthorizer)(nil)

// NewSyncAuthorizer constructs a fail-closed WhoIs authorizer for Primary's
// internal sync listener. If capKey is empty, it defaults to
// config.DefaultSyncCapability.
func NewSyncAuthorizer(client WhoIsClient, capKey string, logger *slog.Logger) (*SyncAuthorizer, error) {
	if client == nil {
		return nil, errors.New("whois client must not be nil")
	}
	if capKey == "" {
		capKey = config.DefaultSyncCapability
	}
	if err := config.ValidateTailscaleCapability(capKey); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &SyncAuthorizer{
		client: client,
		capKey: tailcfg.PeerCapability(capKey),
		logger: logger,
	}, nil
}

// Wrap secures backend as a read-only registry gated by this SyncAuthorizer.
func (a *SyncAuthorizer) Wrap(backend oci.Registry) oci.Registry {
	return ociserver.WithAuthorizer(ocimiddleware.ReadOnly(backend), a)
}

// Authorize implements ociserver.Authorizer, verifying the caller via Tailscale
// WhoIs and requiring an edge grant under the configured sync capability.
func (a *SyncAuthorizer) Authorize(w http.ResponseWriter, r *http.Request, _, _ string, next http.Handler) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		ociserver.DeniedError("").ServeHTTP(w, r)
		return
	}
	who, err := a.client.WhoIs(r.Context(), r.RemoteAddr)
	if err != nil || who == nil {
		a.logger.WarnContext(r.Context(), "tailscale sync whois failed", "remote_addr", r.RemoteAddr, "error", err)
		ociserver.DeniedError("").ServeHTTP(w, r)
		return
	}
	peer := peerIdentityFromWhoIs(who)
	if !a.allowsEdge(r.Context(), peer, who.CapMap[a.capKey]) {
		a.logger.WarnContext(r.Context(), "tailscale sync request denied: insufficient capability",
			"peer", peer.LoginName, "node", peer.NodeName, "path", r.URL.Path, "capability", string(a.capKey))
		ociserver.DeniedError("").ServeHTTP(w, r)
		return
	}
	next.ServeHTTP(w, r.WithContext(WithPeerIdentity(r.Context(), peer)))
}

func (a *SyncAuthorizer) allowsEdge(ctx context.Context, peer PeerIdentity, rawRules []tailcfg.RawMessage) bool {
	for i, raw := range rawRules {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		var rule SyncCapabilityRule
		if err := dec.Decode(&rule); err != nil {
			a.logger.WarnContext(ctx, "ignoring invalid tailscale sync capability rule",
				"peer", peer.LoginName, "node", peer.NodeName, "capability", string(a.capKey), "index", i, "error", err)
			continue
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			a.logger.WarnContext(ctx, "ignoring tailscale sync capability rule with trailing data",
				"peer", peer.LoginName, "node", peer.NodeName, "capability", string(a.capKey), "index", i)
			continue
		}
		if rule.Role == "edge" {
			return true
		}
	}
	return false
}

// PeerPoolOptions configures Tailscale tag-based Primary peer discovery.
type PeerPoolOptions struct {
	Tag             string
	Port            int
	TLS             bool
	DialContext     func(ctx context.Context, network, addr string) (net.Conn, error)
	ClientFactory   func(host string) (oci.Registry, error)
	RefreshInterval time.Duration
	Logger          *slog.Logger
}

// PeerPool discovers online Tailscale peers matching an ACL tag and maintains
// cached ociclient.Registry instances dialed over the shared tsnet node.
type PeerPool struct {
	status          StatusClient
	tag             string
	port            int
	useTLS          bool
	newClient       func(host string) (oci.Registry, error)
	refreshInterval time.Duration
	logger          *slog.Logger

	mu        sync.Mutex
	clients   map[string]oci.Registry
	cached    []oci.Registry
	refreshed time.Time
}

// NewPeerPool constructs a PeerPool backed by status.
func NewPeerPool(status StatusClient, opts PeerPoolOptions) (*PeerPool, error) {
	if status == nil {
		return nil, errors.New("status client must not be nil")
	}
	if err := config.ValidateTailscaleTag(opts.Tag); err != nil {
		return nil, err
	}
	port := opts.Port
	if port == 0 {
		port = config.DefaultSyncPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	factory := opts.ClientFactory
	if factory == nil {
		if opts.DialContext == nil {
			return nil, errors.New("dial context or client factory must be provided")
		}
		transport := newPeerTransport(opts.DialContext)
		factory = func(host string) (oci.Registry, error) {
			return ociclient.New(host, &ociclient.Options{
				Insecure:  !opts.TLS,
				Transport: transport,
			})
		}
	}
	interval := opts.RefreshInterval
	if interval <= 0 {
		interval = defaultPeerRefreshInterval
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &PeerPool{
		status:          status,
		tag:             opts.Tag,
		port:            port,
		useTLS:          opts.TLS,
		newClient:       factory,
		refreshInterval: interval,
		logger:          logger,
		clients:         make(map[string]oci.Registry),
	}, nil
}

// Invalidate clears the cached refresh timestamp so the next Peers call queries
// the Tailscale netmap immediately (for example after a peer failover).
func (p *PeerPool) Invalidate() {
	p.mu.Lock()
	p.refreshed = time.Time{}
	p.mu.Unlock()
}

// Peers implements ocimiddleware.PeerProvider, returning cached ociclient
// instances for all currently online peers matching the configured Tailscale tag.
func (p *PeerPool) Peers(ctx context.Context) ([]oci.Registry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if !p.refreshed.IsZero() && time.Since(p.refreshed) < p.refreshInterval && len(p.cached) > 0 {
		res := p.cached
		p.mu.Unlock()
		return res, nil
	}
	p.mu.Unlock()

	st, err := p.status.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("query tailscale status: %w", err)
	}
	hosts := discoverTaggedHosts(st, p.tag, p.port, p.useTLS)

	p.mu.Lock()
	defer p.mu.Unlock()
	active := make(map[string]bool, len(hosts))
	peers := make([]oci.Registry, 0, len(hosts))
	for _, host := range hosts {
		active[host] = true
		client, ok := p.clients[host]
		if !ok {
			client, err = p.newClient(host)
			if err != nil {
				p.logger.WarnContext(ctx, "failed to create client for tailscale peer", "host", host, "error", err)
				continue
			}
			p.clients[host] = client
		}
		peers = append(peers, client)
	}
	for host := range p.clients {
		if !active[host] {
			delete(p.clients, host)
		}
	}
	p.cached = peers
	p.refreshed = time.Now()
	return peers, nil
}

// NewStaticPrimaryClient creates an ociclient.Registry targeting a single
// tailnet host over dialContext.
func NewStaticPrimaryClient(host string, useTLS bool, dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) (oci.Registry, error) {
	if dialContext == nil {
		return nil, errors.New("dial context must not be nil")
	}
	return ociclient.New(host, &ociclient.Options{
		Insecure:  !useTLS,
		Transport: newPeerTransport(dialContext),
	})
}

func newPeerTransport(dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		DialContext:           dialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func discoverTaggedHosts(st *ipnstate.Status, tag string, port int, useTLS bool) []string {
	if st == nil || len(st.Peer) == 0 {
		return nil
	}
	var selfID tailcfg.StableNodeID
	if st.Self != nil {
		selfID = st.Self.ID
	}
	portStr := strconv.Itoa(port)
	var hosts []string
	for _, peer := range st.Peer {
		if peer == nil || !peer.Online {
			continue
		}
		if selfID != "" && peer.ID == selfID {
			continue
		}
		if !peerHasTag(peer, tag) {
			continue
		}
		addr := peerDialAddress(peer, useTLS)
		if addr == "" {
			continue
		}
		hosts = append(hosts, net.JoinHostPort(addr, portStr))
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

func peerHasTag(peer *ipnstate.PeerStatus, want string) bool {
	if peer.Tags == nil {
		return false
	}
	for i := range peer.Tags.Len() {
		if peer.Tags.At(i) == want {
			return true
		}
	}
	return false
}

func peerDialAddress(peer *ipnstate.PeerStatus, useTLS bool) string {
	dnsName := strings.TrimSuffix(peer.DNSName, ".")
	if useTLS && dnsName != "" {
		return dnsName
	}
	for _, ip := range peer.TailscaleIPs {
		if ip.Is4() {
			return ip.String()
		}
	}
	if len(peer.TailscaleIPs) > 0 {
		return peer.TailscaleIPs[0].String()
	}
	return dnsName
}
