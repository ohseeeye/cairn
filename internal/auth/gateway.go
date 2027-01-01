package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
)

const (
	DefaultGatewayHeader    = "X-Cairn-Gateway-Auth"
	DefaultGatewayIssuer    = "cairn-gateway"
	DefaultGatewayAudience  = "cairn"
	DefaultGatewayClockSkew = 10 * time.Second
)

// GatewayAuthOptions configures cryptographic Ed25519 JWT authentication for
// multi-tenant requests forwarded by cairn-gateway.
type GatewayAuthOptions struct {
	Header           string
	PublicKey        ed25519.PublicKey
	PublicKeys       map[string]ed25519.PublicKey
	Issuer           string
	Audience         string
	TrustedCIDRs     []netip.Prefix
	RequireNamespace bool
	ClockSkew        time.Duration
	Now              func() time.Time
}

type compiledGateway struct {
	header           string
	defaultKey       ed25519.PublicKey
	keysByID         map[string]ed25519.PublicKey
	issuer           string
	audience         string
	trustedCIDRs     []netip.Prefix
	requireNamespace bool
	clockSkew        time.Duration
	now              func() time.Time
}

type gatewayJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

type gatewayPermissionRule struct {
	Match   []string          `json:"match"`
	Labels  map[string]string `json:"labels,omitempty"`
	Actions []string          `json:"actions"`
}

type gatewayJWTClaims struct {
	Issuer    string                  `json:"iss"`
	Audience  string                  `json:"aud"`
	IssuedAt  int64                   `json:"iat"`
	ExpiresAt int64                   `json:"exp"`
	Namespace string                  `json:"ns"`
	Subject   string                  `json:"sub"`
	Login     string                  `json:"login"`
	Tagged    bool                    `json:"tagged"`
	Tags      []string                `json:"tags"`
	Perms     []gatewayPermissionRule `json:"perms"`
}

type verifiedGatewayKey struct{}

func withVerifiedGatewayPrincipal(ctx context.Context, p Principal) context.Context {
	ctx = context.WithValue(ctx, verifiedGatewayKey{}, p)
	ctx = WithPrincipal(ctx, p)
	ctx = storage.WithNamespace(ctx, p.Namespace)
	ctx = storage.WithTrustedProxy(ctx)
	return ctx
}

func verifiedGatewayPrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(verifiedGatewayKey{}).(Principal)
	return p, ok
}

// ParseEd25519PublicKey parses an Ed25519 public key from PKIX PEM
// ("-----BEGIN PUBLIC KEY-----") or raw 32-byte base64.
func ParseEd25519PublicKey(data []byte) (ed25519.PublicKey, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Ed25519 public key")
	}
	if bytes.Contains(trimmed, []byte("-----BEGIN")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("invalid PEM block")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("expected Ed25519 public key, got %T", parsed)
		}
		return pub, nil
	}

	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		raw, err = enc.DecodeString(string(trimmed))
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("decode base64 Ed25519 public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("unexpected Ed25519 public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func compileGateway(opts *GatewayAuthOptions) (*compiledGateway, error) {
	if opts == nil {
		return nil, nil
	}
	hdr := strings.TrimSpace(opts.Header)
	if hdr == "" {
		hdr = DefaultGatewayHeader
	}
	if err := ValidateHeaderName(hdr); err != nil {
		return nil, fmt.Errorf("gateway header: %w", err)
	}
	if len(opts.PublicKey) == 0 && len(opts.PublicKeys) == 0 {
		return nil, errors.New("gateway: at least one Ed25519 public key is required")
	}
	var defaultKey ed25519.PublicKey
	if len(opts.PublicKey) > 0 {
		if len(opts.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("gateway: invalid Ed25519 public key length %d", len(opts.PublicKey))
		}
		defaultKey = append(ed25519.PublicKey(nil), opts.PublicKey...)
	}
	var keysByID map[string]ed25519.PublicKey
	if len(opts.PublicKeys) > 0 {
		keysByID = make(map[string]ed25519.PublicKey, len(opts.PublicKeys))
		for kid, k := range opts.PublicKeys {
			kid = strings.TrimSpace(kid)
			if kid == "" {
				return nil, errors.New("gateway: public_keys key ID must not be empty")
			}
			if len(k) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("gateway: public_keys[%q]: invalid Ed25519 public key length %d", kid, len(k))
			}
			keysByID[kid] = append(ed25519.PublicKey(nil), k...)
		}
	}

	issuer := strings.TrimSpace(opts.Issuer)
	if issuer == "" {
		issuer = DefaultGatewayIssuer
	}
	audience := strings.TrimSpace(opts.Audience)
	if audience == "" {
		audience = DefaultGatewayAudience
	}

	var cidrs []netip.Prefix
	for i, p := range opts.TrustedCIDRs {
		if !p.IsValid() {
			return nil, fmt.Errorf("gateway trusted_cidrs[%d]: invalid CIDR prefix", i)
		}
		cidrs = append(cidrs, normalizePrefix(p))
	}

	clockSkew := opts.ClockSkew
	if clockSkew == 0 {
		clockSkew = DefaultGatewayClockSkew
	}
	if clockSkew < 0 {
		return nil, errors.New("gateway clock_skew must not be negative")
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &compiledGateway{
		header:           http.CanonicalHeaderKey(hdr),
		defaultKey:       defaultKey,
		keysByID:         keysByID,
		issuer:           issuer,
		audience:         audience,
		trustedCIDRs:     cidrs,
		requireNamespace: opts.RequireNamespace,
		clockSkew:        clockSkew,
		now:              nowFn,
	}, nil
}

func (g *compiledGateway) trustsIP(ip netip.Addr) bool {
	if len(g.trustedCIDRs) == 0 {
		return true
	}
	ip = ip.Unmap()
	for _, prefix := range g.trustedCIDRs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *compiledGateway) candidateKeys(kid string) []ed25519.PublicKey {
	if kid != "" {
		if k, ok := g.keysByID[kid]; ok {
			return []ed25519.PublicKey{k}
		}
		if len(g.defaultKey) > 0 {
			return []ed25519.PublicKey{g.defaultKey}
		}
		return nil
	}
	var out []ed25519.PublicKey
	if len(g.defaultKey) > 0 {
		out = append(out, g.defaultKey)
	}
	for _, k := range g.keysByID {
		out = append(out, k)
	}
	return out
}

func (g *compiledGateway) verifyToken(token string) (Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Principal{}, errors.New("invalid JWT format")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Principal{}, fmt.Errorf("decode JWT header: %w", err)
	}
	var hdr gatewayJWTHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return Principal{}, fmt.Errorf("unmarshal JWT header: %w", err)
	}
	if hdr.Alg != "EdDSA" {
		return Principal{}, fmt.Errorf("unsupported JWT alg %q", hdr.Alg)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Principal{}, errors.New("invalid JWT signature encoding")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	verified := false
	for _, pub := range g.candidateKeys(hdr.Kid) {
		if ed25519.Verify(pub, signingInput, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return Principal{}, errors.New("invalid JWT signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims gatewayJWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Principal{}, fmt.Errorf("unmarshal JWT claims: %w", err)
	}

	if claims.Issuer != g.issuer {
		return Principal{}, fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}
	if claims.Audience != g.audience {
		return Principal{}, fmt.Errorf("unexpected audience %q", claims.Audience)
	}

	nowUnix := g.now().UTC().Unix()
	skewSec := int64(g.clockSkew.Seconds())
	if claims.ExpiresAt <= 0 || claims.ExpiresAt+skewSec < nowUnix {
		return Principal{}, errors.New("JWT expired")
	}
	if claims.IssuedAt <= 0 || claims.IssuedAt-skewSec > nowUnix {
		return Principal{}, errors.New("JWT issued in the future")
	}

	if err := storage.ValidateNamespace(claims.Namespace); err != nil {
		return Principal{}, fmt.Errorf("invalid namespace: %w", err)
	}
	sub := strings.TrimSpace(claims.Subject)
	if sub == "" {
		return Principal{}, errors.New("missing JWT subject")
	}
	if len(claims.Perms) == 0 {
		return Principal{}, errors.New("missing JWT permissions")
	}

	perms := make([]Permission, len(claims.Perms))
	for i, rule := range claims.Perms {
		acts := make([]Action, len(rule.Actions))
		for j, act := range rule.Actions {
			acts[j] = Action(act)
		}
		perms[i] = Permission{
			Match:   slices.Clone(rule.Match),
			Labels:  maps.Clone(rule.Labels),
			Actions: acts,
		}
	}
	if err := ValidatePermissions(perms); err != nil {
		return Principal{}, fmt.Errorf("invalid JWT permissions: %w", err)
	}

	username := strings.TrimSpace(claims.Login)
	if username == "" {
		username = sub
	}

	return Principal{
		Namespace:   claims.Namespace,
		UserID:      sub,
		Username:    username,
		Tagged:      claims.Tagged,
		Tags:        slices.Clone(claims.Tags),
		ViaProxy:    true,
		FullAccess:  false, // Tenants must never receive global FullAccess.
		Permissions: perms,
	}, nil
}

// authenticateGateway validates the signed X-Cairn-Gateway-Auth JWT on r.
// Returns (principal, headerPresent, ok).
func (a *BasicAuthenticator) authenticateGateway(r *http.Request) (Principal, bool, bool) {
	if a == nil || a.gateway == nil || r == nil {
		return Principal{}, false, false
	}
	vals := r.Header.Values(a.gateway.header)
	if len(vals) == 0 {
		return Principal{}, false, false
	}
	if len(vals) != 1 {
		return Principal{}, true, false
	}
	if len(a.gateway.trustedCIDRs) > 0 {
		ip, ok := parseRemoteIP(r.RemoteAddr)
		if !ok || !a.gateway.trustsIP(ip) {
			return Principal{}, true, false
		}
	}
	token := strings.TrimSpace(vals[0])
	if token == "" {
		return Principal{}, true, false
	}
	p, err := a.gateway.verifyToken(token)
	if err != nil {
		return Principal{}, true, false
	}
	return a.attachLabels(p), true, true
}

// PrepareGatewayRequest verifies the gateway JWT on r (if auth.gateway is
// configured) and attaches the verified Principal, tenant namespace, and
// trusted-proxy marker to r.Context(). Returns (enrichedReq, ok):
//   - When auth.gateway is not configured, returns (r, true).
//   - When a valid gateway JWT is present, returns (enrichedReq, true).
//   - When a gateway JWT is present but invalid, or missing while
//     require_namespace is true, returns (r, false).
func (a *BasicAuthenticator) PrepareGatewayRequest(r *http.Request) (*http.Request, bool) {
	if a == nil || a.gateway == nil {
		return r, true
	}
	if _, already := verifiedGatewayPrincipalFromContext(r.Context()); already {
		return r, true
	}
	p, present, ok := a.authenticateGateway(r)
	if ok {
		return r.WithContext(withVerifiedGatewayPrincipal(r.Context(), p)), true
	}
	if present || a.gateway.requireNamespace {
		return r, false
	}
	return r, true
}

// HasGateway reports whether Ed25519 gateway JWT authentication is configured.
func (a *BasicAuthenticator) HasGateway() bool {
	return a != nil && a.gateway != nil
}

// RequiresNamespace reports whether every request must carry a validated
// tenant namespace (true when auth.gateway.require_namespace is enabled).
func (a *BasicAuthenticator) RequiresNamespace() bool {
	return a != nil && a.gateway != nil && a.gateway.requireNamespace
}
