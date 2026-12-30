package packages

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/oci"
)

// ErrUpstreamNotFound indicates an authoritative 404 or 410 response from an
// upstream package registry.
var ErrUpstreamNotFound = errors.New("upstream package not found")

// ErrUpstreamSSRFBlocked indicates an upstream URL or resolved IP address was
// rejected by the SSRF network guard.
var ErrUpstreamSSRFBlocked = errors.New("upstream address blocked by SSRF policy")

// UpstreamStatusError records an unexpected HTTP status returned by an upstream
// package registry.
type UpstreamStatusError struct {
	StatusCode int
	URL        string
}

func (e *UpstreamStatusError) Error() string {
	return fmt.Sprintf("upstream %s returned HTTP %d", e.URL, e.StatusCode)
}

// IsNetworkError reports whether err represents a retryable transport/network
// failure eligible for stale-index fallback (matching ocimiddleware.Cache:
// connection/DNS/timeout/unexpected-EOF errors qualify; HTTP status errors,
// TLS certificate verification failures, and caller cancellations do not).
func IsNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUpstreamNotFound) || errors.Is(err, ErrUpstreamSSRFBlocked) || errors.Is(err, context.Canceled) {
		return false
	}
	var statusErr *UpstreamStatusError
	if errors.As(err, &statusErr) {
		return false
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		sysRoots    x509.SystemRootsError
		recordErr   tls.RecordHeaderError
	)
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &sysRoots) || errors.As(err, &recordErr) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errUpstreamIdleTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return IsNetworkError(urlErr.Err)
	}
	return false
}

// Upstream represents one resolved pull-through cache upstream for a package
// ecosystem.
type Upstream struct {
	Name            string
	URL             string // trimmed of trailing '/'
	Match           []string
	Exclude         []string
	IndexTTL        time.Duration
	FallbackOnError bool
	IdleTimeout     time.Duration // optional per-read idle timeout; defaults to 30s
	Client          *http.Client
	Cache           oci.Registry
}

// Matches reports whether name is routed to this upstream (matches at least one
// pattern in Match and none in Exclude).
func (u *Upstream) Matches(name string) bool {
	if u == nil {
		return false
	}
	for _, pat := range u.Exclude {
		if config.MatchRepository(pat, name) {
			return false
		}
	}
	if len(u.Match) == 0 {
		return true
	}
	for _, pat := range u.Match {
		if config.MatchRepository(pat, name) {
			return true
		}
	}
	return false
}

// MatchUpstream returns the first upstream matching name, or nil if none match.
func MatchUpstream(upstreams []*Upstream, name string) *Upstream {
	for _, u := range upstreams {
		if u.Matches(name) {
			return u
		}
	}
	return nil
}

// MatchUpstreamFold matches name case-insensitively against upstreams (for
// ecosystems such as NuGet where patterns like "MyCorp.*" match "mycorp.*").
func MatchUpstreamFold(upstreams []*Upstream, name string) *Upstream {
	lower := strings.ToLower(name)
	for _, u := range upstreams {
		if u == nil {
			continue
		}
		excluded := false
		for _, pat := range u.Exclude {
			if config.MatchRepository(strings.ToLower(pat), lower) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		if len(u.Match) == 0 {
			return u
		}
		for _, pat := range u.Match {
			if config.MatchRepository(strings.ToLower(pat), lower) {
				return u
			}
		}
	}
	return nil
}

type authTransport struct {
	base     http.RoundTripper
	host     string
	username string
	password string
	token    string
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if t.host == "" || strings.EqualFold(clone.URL.Host, t.host) {
		if t.token != "" {
			clone.Header.Set("Authorization", "Bearer "+t.token)
		} else if t.username != "" {
			clone.SetBasicAuth(t.username, t.password)
		}
	}
	return t.base.RoundTrip(clone)
}

// OpenUpstreams resolves configured PackageUpstreams for an ecosystem into
// runtime [Upstream] values with dedicated OCI cache backends opened via
// newCache.
func OpenUpstreams(ecosystem string, cfgs []config.PackageUpstream, newCache config.CacheFactory) ([]*Upstream, error) {
	if len(cfgs) == 0 {
		return nil, nil
	}
	if newCache == nil {
		return nil, fmt.Errorf("packages.%s: cache factory must not be nil", ecosystem)
	}
	out := make([]*Upstream, 0, len(cfgs))
	for _, u := range cfgs {
		ttl, err := u.ParsedIndexTTL()
		if err != nil {
			return nil, fmt.Errorf("packages.%s upstream %s: %w", ecosystem, u.Name, err)
		}
		var password, token string
		if u.PasswordFile != "" {
			password, err = config.ReadSecretFile(u.PasswordFile)
			if err != nil {
				return nil, fmt.Errorf("packages.%s upstream %s: read password_file: %w", ecosystem, u.Name, err)
			}
		}
		if u.TokenFile != "" {
			token, err = config.ReadSecretFile(u.TokenFile)
			if err != nil {
				return nil, fmt.Errorf("packages.%s upstream %s: read token_file: %w", ecosystem, u.Name, err)
			}
		}
		cache, err := newCache(u.CacheNamespace(ecosystem))
		if err != nil {
			return nil, fmt.Errorf("packages.%s upstream %s: open cache: %w", ecosystem, u.Name, err)
		}
		baseTransport := NewSafeUpstreamTransport(u.AllowPrivateNetworks || upstreamURLAllowsPrivate(u.URL))
		var rt http.RoundTripper = baseTransport
		if password != "" || token != "" {
			var host string
			if parsed, err := url.Parse(u.URL); err == nil {
				host = parsed.Host
			}
			rt = &authTransport{
				base:     baseTransport,
				host:     host,
				username: u.Username,
				password: password,
				token:    token,
			}
		}
		out = append(out, &Upstream{
			Name:            u.Name,
			URL:             strings.TrimRight(u.URL, "/"),
			Match:           u.EffectiveMatch(),
			Exclude:         append([]string(nil), u.Exclude...),
			IndexTTL:        ttl,
			FallbackOnError: u.FallbackOnError,
			Client: &http.Client{
				Transport:     rt,
				CheckRedirect: upstreamCheckRedirect,
			},
			Cache: cache,
		})
	}
	return out, nil
}

// ValidateUpstreamDownloadURL verifies that rawURL is an absolute http or https
// URL with a non-empty hostname and no ASCII control characters.
func ValidateUpstreamDownloadURL(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("%w: empty upstream URL", ErrUpstreamSSRFBlocked)
	}
	for i := range len(rawURL) {
		if rawURL[i] < 0x20 || rawURL[i] == 0x7f {
			return fmt.Errorf("%w: upstream URL contains control character", ErrUpstreamSSRFBlocked)
		}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: invalid upstream URL: %v", ErrUpstreamSSRFBlocked, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrUpstreamSSRFBlocked, parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return fmt.Errorf("%w: upstream URL missing hostname", ErrUpstreamSSRFBlocked)
	}
	return nil
}

func upstreamCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return ValidateUpstreamDownloadURL(req.URL.String())
}

// NewSafeUpstreamTransport returns an *http.Transport whose DialContext
// validates every resolved IP address against SSRF policies and dials the
// verified IP literal directly to prevent DNS rebinding.
func NewSafeUpstreamTransport(allowPrivate bool) *http.Transport {
	baseTransport := http.DefaultTransport.(*http.Transport).Clone()
	// Disable ambient HTTP(S)_PROXY forwarding so target host IP validation
	// in DialContext cannot be bypassed via a local/internal proxy.
	baseTransport.Proxy = nil
	baseTransport.ResponseHeaderTimeout = 30 * time.Second
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	baseTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip.Unmap()}
		} else {
			resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(resolved) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			addrs = make([]netip.Addr, 0, len(resolved))
			for _, ip := range resolved {
				addrs = append(addrs, ip.Unmap())
			}
		}
		for _, ip := range addrs {
			if isBlockedUpstreamIP(ip, allowPrivate) {
				return nil, fmt.Errorf("%w: %s resolved to blocked IP %s", ErrUpstreamSSRFBlocked, host, ip)
			}
		}
		var lastErr error
		for _, ip := range addrs {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	return baseTransport
}

func isBlockedUpstreamIP(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if !allowPrivate && (ip.IsLoopback() || ip.IsPrivate()) {
		return true
	}
	return false
}

// upstreamURLAllowsPrivate reports whether the configured upstream base URL
// explicitly targets a loopback or private address (for example internal
// corporate registries or local test servers). Link-local/IMDS addresses are
// never treated as allowed.
func upstreamURLAllowsPrivate(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if isBlockedUpstreamIP(ip, true) {
			return false
		}
		return ip.IsLoopback() || ip.IsPrivate()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	hasPrivate := false
	for _, ip := range addrs {
		ip = ip.Unmap()
		if isBlockedUpstreamIP(ip, true) {
			return false
		}
		if ip.IsLoopback() || ip.IsPrivate() {
			hasPrivate = true
		}
	}
	return hasPrivate
}

// Singleflight deduplicates concurrent work for the same key. Each caller can
// cancel its own context independently without aborting sibling waiters.
type Singleflight[K comparable, V any] struct {
	mu    sync.Mutex
	calls map[K]*sfCall[V]
}

type sfCall[V any] struct {
	done chan struct{}
	val  V
	err  error
}

// Do runs fn at most once concurrently for key and returns its result to all
// concurrent waiters.
func (g *Singleflight[K, V]) Do(ctx context.Context, key K, fn func(context.Context) (V, error)) (V, error) {
	if err := ctx.Err(); err != nil {
		var zero V
		return zero, err
	}
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[K]*sfCall[V])
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.val, c.err
		case <-ctx.Done():
			var zero V
			return zero, ctx.Err()
		}
	}
	c := &sfCall[V]{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.calls, key)
			g.mu.Unlock()
			close(c.done)
		}()
		c.val, c.err = fn(context.WithoutCancel(ctx))
	}()

	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		var zero V
		return zero, ctx.Err()
	}
}

// TTLCache caches mutable upstream index values in memory with singleflight
// revalidation and optional stale fallback on upstream network errors.
type TTLCache[K comparable, V any] struct {
	mu      sync.RWMutex
	entries map[K]ttlEntry[V]
	sf      Singleflight[K, V]
	now     func() time.Time
}

type ttlEntry[V any] struct {
	val       V
	expiresAt time.Time
}

// GetOrFetch returns a fresh cached value when ttl > 0 and unexpired; otherwise
// it invokes fetch (deduplicated via Singleflight). On [ErrUpstreamNotFound],
// any previously saved entry is invalidated. On transport/network errors when
// fallbackOnError is true, a previously saved stale entry is returned.
func (c *TTLCache[K, V]) GetOrFetch(
	ctx context.Context,
	key K,
	ttl time.Duration,
	fallbackOnError bool,
	fetch func(context.Context) (V, error),
) (V, error) {
	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}

	c.mu.RLock()
	entry, hasEntry := c.entries[key]
	c.mu.RUnlock()

	if hasEntry && ttl > 0 && nowFn().Before(entry.expiresAt) {
		return entry.val, nil
	}

	val, err := c.sf.Do(ctx, key, func(fetchCtx context.Context) (V, error) {
		fresh, err := fetch(fetchCtx)
		if err == nil {
			if ttl > 0 || fallbackOnError {
				c.mu.Lock()
				if c.entries == nil {
					c.entries = make(map[K]ttlEntry[V])
				}
				c.entries[key] = ttlEntry[V]{val: fresh, expiresAt: nowFn().Add(ttl)}
				c.mu.Unlock()
			}
			return fresh, nil
		}
		if errors.Is(err, ErrUpstreamNotFound) {
			c.mu.Lock()
			delete(c.entries, key)
			c.mu.Unlock()
			var zero V
			return zero, err
		}
		if fallbackOnError && IsNetworkError(err) {
			c.mu.RLock()
			stale, ok := c.entries[key]
			c.mu.RUnlock()
			if ok {
				return stale.val, nil
			}
		}
		var zero V
		return zero, err
	})
	return val, err
}
