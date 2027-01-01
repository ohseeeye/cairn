package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociauth"
	"golang.org/x/crypto/bcrypt"
)

const (
	defaultRealm        = "cairn"
	credCacheTTL        = 60 * time.Second
	credCacheMaxEntries = 4096
)

type credCacheEntry struct {
	principal Principal
	expiresAt time.Time
}

type credCache struct {
	mu      sync.Mutex
	entries map[[32]byte]credCacheEntry
}

func credCacheKey(kind, username, secret string) [32]byte {
	return sha256.Sum256([]byte(kind + "\x00" + username + "\x00" + secret))
}

func (c *credCache) get(key [32]byte) (Principal, bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		return Principal{}, false
	}
	entry, ok := c.entries[key]
	if !ok {
		return Principal{}, false
	}
	if !now.Before(entry.expiresAt) {
		delete(c.entries, key)
		return Principal{}, false
	}
	return entry.principal, true
}

func (c *credCache) put(key [32]byte, p Principal) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[[32]byte]credCacheEntry)
	}
	if len(c.entries) >= credCacheMaxEntries {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= credCacheMaxEntries {
			// Evict one arbitrary entry to maintain strict upper bound.
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = credCacheEntry{
		principal: p,
		expiresAt: now.Add(credCacheTTL),
	}
}

// Principal identifies an authenticated (or anonymous) caller attached to a
// request context along with its effective repository permissions.
type Principal struct {
	Namespace   string
	UserID      string
	Username    string
	TokenName   string
	Tagged      bool
	Tags        []string
	Anonymous   bool
	ViaProxy    bool
	FullAccess  bool
	Permissions []Permission
	labelLookup func(repo string) map[string]string
}

// KeyOwner returns the stable per-namespace owner identifier for user SSH/GPG
// keys: immutable UserID (e.g. "ts:56317844550325451") when present, falling
// back to Username in single-tenant / on-prem mode.
func (p Principal) KeyOwner() string {
	if p.UserID != "" {
		return p.UserID
	}
	return p.Username
}

type principalContextKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext returns the Principal stored on ctx, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

// User pairs a username with a supported password hash string and optional
// repository permissions. Omitting Permissions grants full access.
type User struct {
	Username     string
	PasswordHash string
	Permissions  []Permission
}

// Token pairs a logical token name with a token hash string and optional
// repository permissions. Omitting Permissions grants full access.
type Token struct {
	Name        string
	TokenHash   string
	Permissions []Permission
}

// ProxyUser pairs an identity value delivered by a trusted reverse proxy
// header (for example "alice@example.com") with optional repository
// permissions. Omitting Permissions grants full access.
type ProxyUser struct {
	Username    string
	Permissions []Permission
}

// ProxyAuthOptions configures trusted reverse-proxy header authentication.
// Identity headers are honored only when the immediate peer IP in
// r.RemoteAddr matches one of TrustedCIDRs.
type ProxyAuthOptions struct {
	UserHeader         string
	TrustedCIDRs       []netip.Prefix
	Users              []ProxyUser
	DefaultPermissions []Permission
}

// AuthenticatorOptions configures [NewAuthenticator].
type AuthenticatorOptions struct {
	Realm                string
	Users                []User
	Tokens               []Token
	Proxy                *ProxyAuthOptions
	Gateway              *GatewayAuthOptions
	AnonymousPermissions []Permission
	LabelLookup          func(repo string) map[string]string
}

// ValidateHeaderName checks that name is a non-empty RFC 9110 HTTP header
// field name (token characters only).
func ValidateHeaderName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("header name must not be empty")
	}
	for i := 0; i < len(name); i++ {
		if !isHTTPTokenChar(name[i]) {
			return fmt.Errorf("invalid header name %q", name)
		}
	}
	return nil
}

func isHTTPTokenChar(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// ParseTrustedCIDR parses either a CIDR prefix (for example "127.0.0.1/32" or
// "10.0.0.0/8") or a single IP address (converted to a /32 or /128 prefix).
func ParseTrustedCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, errors.New("trusted CIDR must not be empty")
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid trusted CIDR %q: %w", raw, err)
		}
		return normalizePrefix(p), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid trusted IP or CIDR %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// ValidateUsername checks that username is non-empty and contains no ':',
// whitespace, or control characters.
func ValidateUsername(username string) error {
	if username == "" {
		return errors.New("username must not be empty")
	}
	for _, r := range username {
		if r == ':' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid username %q: must not contain ':', whitespace, or control characters", username)
		}
	}
	return nil
}

// ValidateRealm checks that realm is safe for a quoted WWW-Authenticate header
// parameter. An empty realm is allowed and defaults to "cairn".
func ValidateRealm(realm string) error {
	if realm == "" {
		return nil
	}
	_, err := ociauth.BasicChallenge(realm)
	return err
}

type compiledUser struct {
	username    string
	verifier    Verifier
	fullAccess  bool
	permissions []Permission
}

type compiledToken struct {
	name        string
	verifier    Verifier
	fullAccess  bool
	permissions []Permission
}

type compiledProxyUser struct {
	username    string
	fullAccess  bool
	permissions []Permission
}

type compiledProxy struct {
	header       string
	trustedCIDRs []netip.Prefix
	users        map[string]compiledProxyUser
	defaultPerms []Permission
}

type ephemeralToken struct {
	name        string
	fullAccess  bool
	permissions []Permission
	expiresAt   time.Time
}

// BasicAuthenticator verifies HTTP Basic users, API tokens, and optional
// trusted reverse-proxy identity headers against a static configuration and
// enforces repository-scoped permissions across /v2, /git, /pkg, and the UI.
// It implements ociserver.Authorizer.
type BasicAuthenticator struct {
	challenge   string
	users       map[string]compiledUser
	tokens      []compiledToken
	proxy       *compiledProxy
	gateway     *compiledGateway
	anonymous   *Principal
	dummy       Verifier
	labelLookup func(repo string) map[string]string
	credCache   credCache

	ephemeralMu     sync.RWMutex
	ephemeralTokens map[[32]byte]ephemeralToken
}

var _ ociserver.Authorizer = (*BasicAuthenticator)(nil)

// NewBasicAuthenticator validates realm and users and builds an authenticator
// where every user has full repository access.
func NewBasicAuthenticator(realm string, users []User) (*BasicAuthenticator, error) {
	if len(users) == 0 {
		return nil, errors.New("at least one user is required")
	}
	return NewAuthenticator(AuthenticatorOptions{
		Realm: realm,
		Users: users,
	})
}

// NewAuthenticator builds a unified authenticator supporting HTTP Basic users,
// API tokens, optional anonymous permissions, and per-principal repository
// scoping.
func NewAuthenticator(opts AuthenticatorOptions) (*BasicAuthenticator, error) {
	realm := opts.Realm
	if realm == "" {
		realm = defaultRealm
	}
	challenge, err := ociauth.BasicChallenge(realm)
	if err != nil {
		return nil, err
	}
	if len(opts.Users) == 0 && len(opts.Tokens) == 0 && opts.Proxy == nil && opts.Gateway == nil {
		return nil, errors.New("at least one of users, tokens, proxy, or gateway auth is required")
	}

	users := make(map[string]compiledUser, len(opts.Users))
	for _, u := range opts.Users {
		if err := ValidateUsername(u.Username); err != nil {
			return nil, err
		}
		if _, exists := users[u.Username]; exists {
			return nil, fmt.Errorf("duplicate username %q", u.Username)
		}
		v, err := ParseHash(u.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		if err := ValidatePermissions(u.Permissions); err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		users[u.Username] = compiledUser{
			username:    u.Username,
			verifier:    v,
			fullAccess:  len(u.Permissions) == 0,
			permissions: clonePermissions(u.Permissions),
		}
	}

	seenTokens := make(map[string]bool, len(opts.Tokens))
	tokens := make([]compiledToken, 0, len(opts.Tokens))
	for _, t := range opts.Tokens {
		if err := ValidateUsername(t.Name); err != nil {
			return nil, fmt.Errorf("token name %q: %w", t.Name, err)
		}
		if seenTokens[t.Name] {
			return nil, fmt.Errorf("duplicate token name %q", t.Name)
		}
		seenTokens[t.Name] = true
		v, err := ParseTokenHash(t.TokenHash)
		if err != nil {
			return nil, fmt.Errorf("token %q: %w", t.Name, err)
		}
		if err := ValidatePermissions(t.Permissions); err != nil {
			return nil, fmt.Errorf("token %q: %w", t.Name, err)
		}
		tokens = append(tokens, compiledToken{
			name:        t.Name,
			verifier:    v,
			fullAccess:  len(t.Permissions) == 0,
			permissions: clonePermissions(t.Permissions),
		})
	}

	var proxy *compiledProxy
	if opts.Proxy != nil {
		if err := ValidateHeaderName(opts.Proxy.UserHeader); err != nil {
			return nil, fmt.Errorf("proxy user_header: %w", err)
		}
		if len(opts.Proxy.TrustedCIDRs) == 0 {
			return nil, errors.New("proxy trusted_cidrs must not be empty")
		}
		cidrs := make([]netip.Prefix, 0, len(opts.Proxy.TrustedCIDRs))
		for i, p := range opts.Proxy.TrustedCIDRs {
			if !p.IsValid() {
				return nil, fmt.Errorf("proxy trusted_cidrs[%d]: invalid CIDR prefix", i)
			}
			cidrs = append(cidrs, normalizePrefix(p))
		}
		if len(opts.Proxy.Users) == 0 && len(opts.Proxy.DefaultPermissions) == 0 {
			return nil, errors.New("proxy: at least one of users or default_permissions is required")
		}
		proxyUsers := make(map[string]compiledProxyUser, len(opts.Proxy.Users))
		for _, u := range opts.Proxy.Users {
			if err := ValidateUsername(u.Username); err != nil {
				return nil, fmt.Errorf("proxy user %q: %w", u.Username, err)
			}
			if _, exists := proxyUsers[u.Username]; exists {
				return nil, fmt.Errorf("proxy: duplicate username %q", u.Username)
			}
			if err := ValidatePermissions(u.Permissions); err != nil {
				return nil, fmt.Errorf("proxy user %q: %w", u.Username, err)
			}
			proxyUsers[u.Username] = compiledProxyUser{
				username:    u.Username,
				fullAccess:  len(u.Permissions) == 0,
				permissions: clonePermissions(u.Permissions),
			}
		}
		if err := ValidatePermissions(opts.Proxy.DefaultPermissions); err != nil {
			return nil, fmt.Errorf("proxy default_permissions: %w", err)
		}
		proxy = &compiledProxy{
			header:       http.CanonicalHeaderKey(strings.TrimSpace(opts.Proxy.UserHeader)),
			trustedCIDRs: cidrs,
			users:        proxyUsers,
			defaultPerms: clonePermissions(opts.Proxy.DefaultPermissions),
		}
	}

	gateway, err := compileGateway(opts.Gateway)
	if err != nil {
		return nil, err
	}

	var anon *Principal
	if len(opts.AnonymousPermissions) > 0 {
		if err := ValidatePermissions(opts.AnonymousPermissions); err != nil {
			return nil, fmt.Errorf("anonymous: %w", err)
		}
		anon = &Principal{
			Anonymous:   true,
			FullAccess:  false,
			Permissions: clonePermissions(opts.AnonymousPermissions),
		}
	}

	dummyHash, err := HashBcrypt("dummy-password", bcrypt.MinCost)
	if err != nil {
		return nil, fmt.Errorf("initialize dummy verifier: %w", err)
	}
	dummy, err := ParseHash(dummyHash)
	if err != nil {
		return nil, fmt.Errorf("parse dummy verifier: %w", err)
	}

	return &BasicAuthenticator{
		challenge:   challenge,
		users:       users,
		tokens:      tokens,
		proxy:       proxy,
		gateway:     gateway,
		anonymous:   anon,
		dummy:       dummy,
		labelLookup: opts.LabelLookup,
	}, nil
}

// PrincipalForUser resolves a username across configured Basic users, Proxy
// users, and Proxy default_permissions (used by storage-backed SSH key auth).
func (a *BasicAuthenticator) PrincipalForUser(username string) (Principal, bool) {
	if a == nil || username == "" {
		return Principal{}, false
	}
	if u, ok := a.users[username]; ok {
		return a.attachLabels(Principal{
			Username:    u.username,
			FullAccess:  u.fullAccess,
			Permissions: u.permissions,
		}), true
	}
	if a.proxy != nil {
		if u, ok := a.proxy.users[username]; ok {
			return a.attachLabels(Principal{
				Username:    u.username,
				FullAccess:  u.fullAccess,
				Permissions: u.permissions,
			}), true
		}
		if len(a.proxy.defaultPerms) > 0 {
			return a.attachLabels(Principal{
				Username:    username,
				FullAccess:  false,
				Permissions: a.proxy.defaultPerms,
			}), true
		}
	}
	return Principal{}, false
}

// AllowsAnonymousAction reports whether anonymous callers are granted action on repo.
func (a *BasicAuthenticator) AllowsAnonymousAction(repo string, action Action) bool {
	if a == nil || a.anonymous == nil {
		return false
	}
	return a.attachLabels(*a.anonymous).Can(repo, action)
}

// SetLabelLookup wires a live repository label resolver (such as
// storage.CachedLabelStore.LookupLabels) used to evaluate label-based
// permission rules. Must be called before serving HTTP requests.
func (a *BasicAuthenticator) SetLabelLookup(fn func(repo string) map[string]string) {
	a.labelLookup = fn
}

func (a *BasicAuthenticator) attachLabels(p Principal) Principal {
	p.labelLookup = a.labelLookup
	return p
}

func clonePermissions(in []Permission) []Permission {
	if len(in) == 0 {
		return nil
	}
	out := make([]Permission, len(in))
	for i, p := range in {
		out[i] = Permission{
			Match:   append([]string(nil), p.Match...),
			Labels:  maps.Clone(p.Labels),
			Actions: append([]Action(nil), p.Actions...),
		}
	}
	return out
}

// Challenge returns the formatted WWW-Authenticate challenge header value.
func (a *BasicAuthenticator) Challenge() string {
	return a.challenge
}

// AllowsAnonymousPull reports whether anonymous callers are granted pull access
// to at least one repository pattern.
func (a *BasicAuthenticator) AllowsAnonymousPull() bool {
	return a.anonymous != nil && a.anonymous.HasAnyAction(ActionPull)
}

// VerifyCredentials validates username and password against the configured user
// set (or API tokens when username is "__token__"). It returns nil on success
// and oci.ErrUnauthorized on failure.
func (a *BasicAuthenticator) VerifyCredentials(_ context.Context, username, password string) error {
	if _, ok := a.authenticateBasic(username, password); !ok {
		return oci.ErrUnauthorized
	}
	return nil
}

// VerifyUserCredentials validates username and password strictly against
// configured Basic users (excluding "__token__"), suitable for ociui login
// where the session stores a username resolved via [PrincipalForUsername].
func (a *BasicAuthenticator) VerifyUserCredentials(_ context.Context, username, password string) error {
	if len(password) > maxPasswordBytes {
		return oci.ErrUnauthorized
	}
	cacheKey := credCacheKey("user", username, password)
	if _, ok := a.credCache.get(cacheKey); ok {
		return nil
	}
	u, exists := a.users[username]
	if !exists {
		_ = a.dummy.Verify(password)
		return oci.ErrUnauthorized
	}
	if !u.verifier.Verify(password) {
		return oci.ErrUnauthorized
	}
	a.credCache.put(cacheKey, Principal{
		Username:    u.username,
		FullAccess:  u.fullAccess,
		Permissions: u.permissions,
	})
	return nil
}

// PrincipalForUsername returns the compiled [Principal] (with its configured
// repository permissions) for a Basic user, or the anonymous principal when
// username is empty and anonymous permissions are configured.
func (a *BasicAuthenticator) PrincipalForUsername(username string) (Principal, bool) {
	if username == "" {
		if a.anonymous != nil {
			return a.attachLabels(*a.anonymous), true
		}
		return Principal{}, false
	}
	u, exists := a.users[username]
	if !exists {
		return Principal{}, false
	}
	return a.attachLabels(Principal{
		Username:    u.username,
		FullAccess:  u.fullAccess,
		Permissions: u.permissions,
	}), true
}

// PrincipalForTokenName returns the compiled [Principal] (with its configured
// repository permissions) for a named API token.
func (a *BasicAuthenticator) PrincipalForTokenName(name string) (Principal, bool) {
	if name == "" {
		return Principal{}, false
	}
	for _, t := range a.tokens {
		if t.name == name {
			return a.attachLabels(Principal{
				TokenName:   t.name,
				FullAccess:  t.fullAccess,
				Permissions: t.permissions,
			}), true
		}
	}
	return Principal{}, false
}

// HasUsers reports whether at least one Basic user is configured.
func (a *BasicAuthenticator) HasUsers() bool {
	return len(a.users) > 0
}

// HasTokens reports whether at least one API token is configured.
func (a *BasicAuthenticator) HasTokens() bool {
	return len(a.tokens) > 0
}

// HasProxy reports whether trusted reverse-proxy authentication is configured.
func (a *BasicAuthenticator) HasProxy() bool {
	return a.proxy != nil
}

// IsTrustedProxy reports whether r originated from a loopback peer, a CIDR
// listed in auth.proxy.trusted_cidrs / auth.gateway.trusted_cidrs, or carries
// a cryptographically verified gateway JWT.
func (a *BasicAuthenticator) IsTrustedProxy(r *http.Request) bool {
	if r == nil {
		return false
	}
	if storage.IsTrustedProxyContext(r.Context()) {
		return true
	}
	if _, ok := verifiedGatewayPrincipalFromContext(r.Context()); ok {
		return true
	}
	remoteIP, ok := parseRemoteIP(r.RemoteAddr)
	if !ok {
		return false
	}
	if remoteIP.IsLoopback() {
		return true
	}
	if a != nil && a.proxy != nil && a.proxy.trusts(remoteIP) {
		return true
	}
	if a != nil && a.gateway != nil && len(a.gateway.trustedCIDRs) > 0 && a.gateway.trustsIP(remoteIP) {
		return true
	}
	return false
}

// MintEphemeralToken creates a short-lived, memory-only API token scoped to
// perms (or full access when perms is empty) that is accepted by Bearer, raw
// Cargo token, X-NuGet-ApiKey, and Basic (__token__:<secret>) authentication.
// Ephemeral tokens bypass the credential cache so calling revoke() invalidates
// the token immediately.
func (a *BasicAuthenticator) MintEphemeralToken(name string, perms []Permission, ttl time.Duration) (secret string, revoke func()) {
	if a == nil {
		return "", func() {}
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	secret = "cairn_ci_" + hex.EncodeToString(raw[:])
	key := sha256.Sum256([]byte(secret))
	now := time.Now()
	tok := ephemeralToken{
		name:        name,
		fullAccess:  len(perms) == 0,
		permissions: clonePermissions(perms),
		expiresAt:   now.Add(ttl),
	}

	a.ephemeralMu.Lock()
	if a.ephemeralTokens == nil {
		a.ephemeralTokens = make(map[[32]byte]ephemeralToken)
	}
	for k, v := range a.ephemeralTokens {
		if !now.Before(v.expiresAt) {
			delete(a.ephemeralTokens, k)
		}
	}
	a.ephemeralTokens[key] = tok
	a.ephemeralMu.Unlock()

	var once sync.Once
	return secret, func() {
		once.Do(func() {
			a.ephemeralMu.Lock()
			delete(a.ephemeralTokens, key)
			a.ephemeralMu.Unlock()
		})
	}
}

func (a *BasicAuthenticator) authenticateEphemeralToken(secret string) (Principal, bool) {
	if secret == "" || len(secret) > maxPasswordBytes {
		return Principal{}, false
	}
	key := sha256.Sum256([]byte(secret))
	now := time.Now()
	a.ephemeralMu.RLock()
	tok, ok := a.ephemeralTokens[key]
	a.ephemeralMu.RUnlock()
	if !ok {
		return Principal{}, false
	}
	if !now.Before(tok.expiresAt) {
		a.ephemeralMu.Lock()
		delete(a.ephemeralTokens, key)
		a.ephemeralMu.Unlock()
		return Principal{}, false
	}
	return a.attachLabels(Principal{
		TokenName:   tok.name,
		FullAccess:  tok.fullAccess,
		Permissions: tok.permissions,
	}), true
}

func (a *BasicAuthenticator) authenticateBasic(username, password string) (Principal, bool) {
	if len(password) > maxPasswordBytes {
		return Principal{}, false
	}
	if username == "__token__" {
		if p, ok := a.authenticateToken(password); ok {
			return p, true
		}
	}
	cacheKey := credCacheKey("basic", username, password)
	if cached, ok := a.credCache.get(cacheKey); ok {
		return a.attachLabels(cached), true
	}
	u, exists := a.users[username]
	if !exists {
		_ = a.dummy.Verify(password)
		return Principal{}, false
	}
	if !u.verifier.Verify(password) {
		return Principal{}, false
	}
	p := Principal{
		Username:    u.username,
		FullAccess:  u.fullAccess,
		Permissions: u.permissions,
	}
	a.credCache.put(cacheKey, p)
	return a.attachLabels(p), true
}

func (a *BasicAuthenticator) authenticateToken(secret string) (Principal, bool) {
	if secret == "" || len(secret) > maxPasswordBytes {
		return Principal{}, false
	}
	if p, ok := a.authenticateEphemeralToken(secret); ok {
		return p, true
	}
	if len(a.tokens) == 0 {
		return Principal{}, false
	}
	cacheKey := credCacheKey("token", "", secret)
	if cached, ok := a.credCache.get(cacheKey); ok {
		return a.attachLabels(cached), true
	}
	for _, t := range a.tokens {
		if t.verifier.Verify(secret) {
			p := Principal{
				TokenName:   t.name,
				FullAccess:  t.fullAccess,
				Permissions: t.permissions,
			}
			a.credCache.put(cacheKey, p)
			return a.attachLabels(p), true
		}
	}
	return Principal{}, false
}

func (a *BasicAuthenticator) authenticateProxy(r *http.Request) (Principal, bool) {
	if a.proxy == nil {
		return Principal{}, false
	}
	remoteIP, ok := parseRemoteIP(r.RemoteAddr)
	if !ok || !a.proxy.trusts(remoteIP) {
		return Principal{}, false
	}
	vals := r.Header.Values(a.proxy.header)
	if len(vals) != 1 {
		return Principal{}, false
	}
	hdrUser := strings.TrimSpace(vals[0])
	if hdrUser == "" || ValidateUsername(hdrUser) != nil {
		return Principal{}, false
	}
	if u, exists := a.proxy.users[hdrUser]; exists {
		return a.attachLabels(Principal{
			Username:    u.username,
			ViaProxy:    true,
			FullAccess:  u.fullAccess,
			Permissions: u.permissions,
		}), true
	}
	if len(a.proxy.defaultPerms) > 0 {
		return a.attachLabels(Principal{
			Username:    hdrUser,
			ViaProxy:    true,
			FullAccess:  false,
			Permissions: a.proxy.defaultPerms,
		}), true
	}
	return Principal{}, false
}

func (p *compiledProxy) trusts(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, prefix := range p.trustedCIDRs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func parseRemoteIP(remoteAddr string) (netip.Addr, bool) {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap(), true
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(remoteAddr, "]"), "[")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

// AuthenticateRequest resolves the caller's [Principal] in strict precedence:
//  1. Verified gateway Ed25519 JWT (mandatory when auth.gateway.require_namespace is true)
//  2. Explicit credentials (Authorization Basic/Bearer/Cargo token or X-NuGet-ApiKey)
//  3. Trusted reverse-proxy identity header (only when RemoteAddr matches trusted_cidrs)
//  4. Configured anonymous permissions
//
// Invalid explicit or gateway credentials are never downgraded.
func (a *BasicAuthenticator) AuthenticateRequest(r *http.Request) (Principal, bool) {
	if p, ok := verifiedGatewayPrincipalFromContext(r.Context()); ok {
		return a.attachLabels(p), true
	}
	if a.gateway != nil {
		p, present, ok := a.authenticateGateway(r)
		if ok {
			return p, true
		}
		if present || a.gateway.requireNamespace {
			return Principal{}, false
		}
	}

	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	apiKey := strings.TrimSpace(r.Header.Get("X-NuGet-ApiKey"))

	if authHdr != "" {
		scheme, rest, hasSpace := strings.Cut(authHdr, " ")
		if hasSpace {
			rest = strings.TrimSpace(rest)
			switch strings.ToLower(scheme) {
			case "basic":
				raw, err := base64.StdEncoding.DecodeString(rest)
				if err != nil {
					return Principal{}, false
				}
				user, pass, ok := strings.Cut(string(raw), ":")
				if !ok {
					return Principal{}, false
				}
				return a.authenticateBasic(user, pass)
			case "bearer":
				return a.authenticateToken(rest)
			default:
				return Principal{}, false
			}
		}
		// Raw Authorization: <token> header (used by Cargo sparse registries).
		return a.authenticateToken(scheme)
	}

	if apiKey != "" {
		return a.authenticateToken(apiKey)
	}

	if p, ok := a.authenticateProxy(r); ok {
		return p, true
	}

	if a.anonymous != nil {
		return a.attachLabels(*a.anonymous), true
	}
	return Principal{}, false
}

// AuthorizeAction authenticates r and checks whether the resolved principal is
// permitted to perform action on repo. It returns:
//   - (principal, http.StatusOK) when allowed
//   - (Principal{}, http.StatusUnauthorized) when unauthenticated or when an
//     anonymous caller lacks permission (so clients prompt/send credentials)
//   - (principal, http.StatusForbidden) when an authenticated caller lacks
//     permission for (repo, action)
func (a *BasicAuthenticator) AuthorizeAction(r *http.Request, repo string, action Action) (Principal, int) {
	p, ok := a.AuthenticateRequest(r)
	if !ok {
		return Principal{}, http.StatusUnauthorized
	}
	if p.Can(repo, action) {
		return p, http.StatusOK
	}
	if p.Anonymous {
		return Principal{}, http.StatusUnauthorized
	}
	return p, http.StatusForbidden
}

// AuthorizeList authenticates r for a catalog or search endpoint where individual
// repositories will be filtered by p.Can(repo, ActionPull).
func (a *BasicAuthenticator) AuthorizeList(r *http.Request) (Principal, int) {
	p, ok := a.AuthenticateRequest(r)
	if !ok {
		return Principal{}, http.StatusUnauthorized
	}
	if p.HasAnyAction(ActionPull) {
		return p, http.StatusOK
	}
	if p.Anonymous {
		return Principal{}, http.StatusUnauthorized
	}
	return p, http.StatusForbidden
}

func actionForOCIMethod(method string) Action {
	switch method {
	case http.MethodGet, http.MethodHead:
		return ActionPull
	case http.MethodDelete:
		return ActionDelete
	default:
		return ActionPush
	}
}

// Authorize implements ociserver.Authorizer, verifying credentials (Basic or
// Bearer/API token) and enforcing per-repository pull/push/delete permissions.
func (a *BasicAuthenticator) Authorize(w http.ResponseWriter, r *http.Request, repo, _ string, next http.Handler) {
	if storage.IsStagingRepo(repo) || storage.IsStagingRepo(r.URL.Query().Get("from")) {
		ociserver.DeniedError("insufficient permissions").ServeHTTP(w, r)
		return
	}
	var (
		p      Principal
		status int
	)
	if repo == "" {
		// Base /v2/ ping or /v2/_catalog.
		p, status = a.AuthorizeList(r)
	} else {
		p, status = a.AuthorizeAction(r, repo, actionForOCIMethod(r.Method))
	}
	switch status {
	case http.StatusOK:
		ctx := WithPrincipal(r.Context(), p)
		if p.Namespace != "" {
			ctx = storage.WithNamespace(ctx, p.Namespace)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	case http.StatusForbidden:
		ociserver.DeniedError("insufficient permissions").ServeHTTP(w, r)
	default:
		ociserver.UnauthorizedError(a.challenge).ServeHTTP(w, r)
	}
}

// Middleware wraps an http.Handler requiring authentication (or anonymous pull).
func (a *BasicAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Authorize(w, r, "", "", next)
	})
}
