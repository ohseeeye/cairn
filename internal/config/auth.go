package config

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/oci/ociserver"
)

// AuthConfig configures optional authentication and repository-scoped
// authorization for /v2, /git, /pkg/*, and the web UI. Omitting auth leaves
// the registry open to anyone who can reach its listener.
type AuthConfig struct {
	Basic     *BasicAuthConfig     `yaml:"basic"`
	Tokens    []TokenConfig        `yaml:"tokens"`
	Proxy     *ProxyAuthConfig     `yaml:"proxy"`
	Gateway   *GatewayAuthConfig   `yaml:"gateway"`
	Anonymous *AnonymousAuthConfig `yaml:"anonymous"`
}

// Mode returns a concise summary of the configured authentication methods
// (for example "none", "basic", "gateway", or "basic+proxy+tokens").
func (cfg *AuthConfig) Mode() string {
	if cfg == nil {
		return "none"
	}
	var parts []string
	if cfg.Gateway != nil {
		parts = append(parts, "gateway")
	}
	if cfg.Basic != nil {
		parts = append(parts, "basic")
	}
	if cfg.Proxy != nil {
		parts = append(parts, "proxy")
	}
	if len(cfg.Tokens) > 0 {
		parts = append(parts, "tokens")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "+")
}

type BasicAuthConfig struct {
	Realm        string       `yaml:"realm"`
	HtpasswdFile string       `yaml:"htpasswd_file"`
	Users        []UserConfig `yaml:"users"`
}

type UserConfig struct {
	Username     string             `yaml:"username"`
	PasswordHash string             `yaml:"password_hash"`
	Permissions  []PermissionConfig `yaml:"permissions"`
}

type TokenConfig struct {
	Name        string             `yaml:"name"`
	TokenHash   string             `yaml:"token_hash"`
	Permissions []PermissionConfig `yaml:"permissions"`
}

type ProxyAuthConfig struct {
	UserHeader         string             `yaml:"user_header"`
	TrustedCIDRs       []string           `yaml:"trusted_cidrs"`
	Users              []ProxyUserConfig  `yaml:"users"`
	DefaultPermissions []PermissionConfig `yaml:"default_permissions"`
}

type ProxyUserConfig struct {
	Username    string             `yaml:"username"`
	Permissions []PermissionConfig `yaml:"permissions"`
}

// GatewayAuthConfig configures cryptographic Ed25519 JWT authentication for
// multi-tenant requests forwarded by cairn-gateway.
type GatewayAuthConfig struct {
	Header           string            `yaml:"header"`
	PublicKey        string            `yaml:"public_key"`
	PublicKeyFile    string            `yaml:"public_key_file"`
	PublicKeys       map[string]string `yaml:"public_keys"`
	PublicKeyFiles   map[string]string `yaml:"public_key_files"`
	Issuer           string            `yaml:"issuer"`
	Audience         string            `yaml:"audience"`
	TrustedCIDRs     []string          `yaml:"trusted_cidrs"`
	RequireNamespace *bool             `yaml:"require_namespace"`
	ClockSkew        string            `yaml:"clock_skew"`
}

// RequireNamespaceEnabled returns true unless explicitly set to false.
func (g *GatewayAuthConfig) RequireNamespaceEnabled() bool {
	if g == nil || g.RequireNamespace == nil {
		return true
	}
	return *g.RequireNamespace
}

type AnonymousAuthConfig struct {
	Permissions []PermissionConfig `yaml:"permissions"`
}

type PermissionConfig struct {
	Match   []string          `yaml:"match"`
	Labels  map[string]string `yaml:"labels"`
	Actions []string          `yaml:"actions"`
}

func (p PermissionConfig) toAuth() auth.Permission {
	acts := make([]auth.Action, len(p.Actions))
	for i, a := range p.Actions {
		acts[i] = auth.Action(a)
	}
	return auth.Permission{
		Match:   append([]string(nil), p.Match...),
		Labels:  maps.Clone(p.Labels),
		Actions: acts,
	}
}

func toAuthPermissions(in []PermissionConfig) []auth.Permission {
	if len(in) == 0 {
		return nil
	}
	out := make([]auth.Permission, len(in))
	for i, p := range in {
		out[i] = p.toAuth()
	}
	return out
}

func validateAuth(cfg *AuthConfig) error {
	if cfg.Basic == nil && len(cfg.Tokens) == 0 && cfg.Proxy == nil && cfg.Gateway == nil {
		return errors.New("auth: configure basic, tokens, proxy, and/or gateway")
	}
	if cfg.Gateway != nil {
		if err := validateGatewayAuth(cfg.Gateway); err != nil {
			return err
		}
	}
	if cfg.Basic != nil {
		if err := validateBasicAuth(cfg.Basic); err != nil {
			return err
		}
	}
	if cfg.Proxy != nil {
		if err := validateProxyAuth(cfg.Proxy); err != nil {
			return err
		}
	}
	seenTokens := make(map[string]bool, len(cfg.Tokens))
	for i, t := range cfg.Tokens {
		label := fmt.Sprintf("auth.tokens[%d]", i)
		if err := auth.ValidateUsername(t.Name); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if seenTokens[t.Name] {
			return fmt.Errorf("%s: duplicate token name %q", label, t.Name)
		}
		seenTokens[t.Name] = true
		if _, err := auth.ParseTokenHash(t.TokenHash); err != nil {
			return fmt.Errorf("%s: token %q: %w", label, t.Name, err)
		}
		if err := auth.ValidatePermissions(toAuthPermissions(t.Permissions)); err != nil {
			return fmt.Errorf("%s: token %q: %w", label, t.Name, err)
		}
	}
	if cfg.Anonymous != nil {
		if len(cfg.Anonymous.Permissions) == 0 {
			return errors.New("auth.anonymous: permissions must not be empty")
		}
		if err := auth.ValidatePermissions(toAuthPermissions(cfg.Anonymous.Permissions)); err != nil {
			return fmt.Errorf("auth.anonymous: %w", err)
		}
	}
	return nil
}

func validateBasicAuth(cfg *BasicAuthConfig) error {
	if err := auth.ValidateRealm(cfg.Realm); err != nil {
		return fmt.Errorf("auth.basic: %w", err)
	}
	if cfg.HtpasswdFile == "" && len(cfg.Users) == 0 {
		return errors.New("auth.basic: at least one of htpasswd_file or users must be configured")
	}
	seen := make(map[string]bool, len(cfg.Users))
	for i, u := range cfg.Users {
		label := fmt.Sprintf("auth.basic.users[%d]", i)
		if err := auth.ValidateUsername(u.Username); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if seen[u.Username] {
			return fmt.Errorf("%s: duplicate username %q", label, u.Username)
		}
		seen[u.Username] = true
		if _, err := auth.ParseHash(u.PasswordHash); err != nil {
			return fmt.Errorf("%s: user %q: %w", label, u.Username, err)
		}
		if err := auth.ValidatePermissions(toAuthPermissions(u.Permissions)); err != nil {
			return fmt.Errorf("%s: user %q: %w", label, u.Username, err)
		}
	}
	return nil
}

func validateProxyAuth(cfg *ProxyAuthConfig) error {
	if err := auth.ValidateHeaderName(cfg.UserHeader); err != nil {
		return fmt.Errorf("auth.proxy.user_header: %w", err)
	}
	if len(cfg.TrustedCIDRs) == 0 {
		return errors.New("auth.proxy: trusted_cidrs must not be empty")
	}
	for i, raw := range cfg.TrustedCIDRs {
		if _, err := auth.ParseTrustedCIDR(raw); err != nil {
			return fmt.Errorf("auth.proxy.trusted_cidrs[%d]: %w", i, err)
		}
	}
	if len(cfg.Users) == 0 && len(cfg.DefaultPermissions) == 0 {
		return errors.New("auth.proxy: at least one of users or default_permissions must be configured")
	}
	seen := make(map[string]bool, len(cfg.Users))
	for i, u := range cfg.Users {
		label := fmt.Sprintf("auth.proxy.users[%d]", i)
		if err := auth.ValidateUsername(u.Username); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if seen[u.Username] {
			return fmt.Errorf("%s: duplicate username %q", label, u.Username)
		}
		seen[u.Username] = true
		if err := auth.ValidatePermissions(toAuthPermissions(u.Permissions)); err != nil {
			return fmt.Errorf("%s: user %q: %w", label, u.Username, err)
		}
	}
	if err := auth.ValidatePermissions(toAuthPermissions(cfg.DefaultPermissions)); err != nil {
		return fmt.Errorf("auth.proxy.default_permissions: %w", err)
	}
	return nil
}

func validateGatewayAuth(cfg *GatewayAuthConfig) error {
	if cfg.Header != "" {
		if err := auth.ValidateHeaderName(cfg.Header); err != nil {
			return fmt.Errorf("auth.gateway.header: %w", err)
		}
	}
	if cfg.PublicKey != "" && cfg.PublicKeyFile != "" {
		return errors.New("auth.gateway: specify at most one of public_key or public_key_file")
	}
	hasAnyKey := cfg.PublicKey != "" || cfg.PublicKeyFile != "" || len(cfg.PublicKeys) > 0 || len(cfg.PublicKeyFiles) > 0
	if !hasAnyKey {
		return errors.New("auth.gateway: configure public_key, public_key_file, public_keys, or public_key_files")
	}
	if cfg.PublicKey != "" {
		if _, err := auth.ParseEd25519PublicKey([]byte(cfg.PublicKey)); err != nil {
			return fmt.Errorf("auth.gateway.public_key: %w", err)
		}
	}
	for kid, raw := range cfg.PublicKeys {
		if strings.TrimSpace(kid) == "" {
			return errors.New("auth.gateway.public_keys: key ID must not be empty")
		}
		if _, err := auth.ParseEd25519PublicKey([]byte(raw)); err != nil {
			return fmt.Errorf("auth.gateway.public_keys[%q]: %w", kid, err)
		}
		if _, dup := cfg.PublicKeyFiles[kid]; dup {
			return fmt.Errorf("auth.gateway: key ID %q configured in both public_keys and public_key_files", kid)
		}
	}
	for kid, path := range cfg.PublicKeyFiles {
		if strings.TrimSpace(kid) == "" {
			return errors.New("auth.gateway.public_key_files: key ID must not be empty")
		}
		if strings.TrimSpace(path) == "" {
			return fmt.Errorf("auth.gateway.public_key_files[%q]: path must not be empty", kid)
		}
	}
	for i, raw := range cfg.TrustedCIDRs {
		if _, err := auth.ParseTrustedCIDR(raw); err != nil {
			return fmt.Errorf("auth.gateway.trusted_cidrs[%d]: %w", i, err)
		}
	}
	if cfg.ClockSkew != "" {
		d, err := time.ParseDuration(cfg.ClockSkew)
		if err != nil {
			return fmt.Errorf("auth.gateway.clock_skew: %w", err)
		}
		if d < 0 {
			return errors.New("auth.gateway.clock_skew must not be negative")
		}
	}
	return nil
}

func buildGatewayAuthOptions(cfg *GatewayAuthConfig) (*auth.GatewayAuthOptions, error) {
	if cfg == nil {
		return nil, nil
	}
	var defaultKey ed25519.PublicKey
	if cfg.PublicKey != "" {
		k, err := auth.ParseEd25519PublicKey([]byte(cfg.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("auth.gateway.public_key: %w", err)
		}
		defaultKey = k
	} else if cfg.PublicKeyFile != "" {
		data, err := os.ReadFile(cfg.PublicKeyFile)
		if err != nil {
			return nil, fmt.Errorf("auth.gateway.public_key_file: %w", err)
		}
		k, err := auth.ParseEd25519PublicKey(data)
		if err != nil {
			return nil, fmt.Errorf("auth.gateway.public_key_file: %w", err)
		}
		defaultKey = k
	}

	var keysByID map[string]ed25519.PublicKey
	if len(cfg.PublicKeys) > 0 || len(cfg.PublicKeyFiles) > 0 {
		keysByID = make(map[string]ed25519.PublicKey, len(cfg.PublicKeys)+len(cfg.PublicKeyFiles))
		for kid, raw := range cfg.PublicKeys {
			k, err := auth.ParseEd25519PublicKey([]byte(raw))
			if err != nil {
				return nil, fmt.Errorf("auth.gateway.public_keys[%q]: %w", kid, err)
			}
			keysByID[strings.TrimSpace(kid)] = k
		}
		for kid, path := range cfg.PublicKeyFiles {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("auth.gateway.public_key_files[%q]: %w", kid, err)
			}
			k, err := auth.ParseEd25519PublicKey(data)
			if err != nil {
				return nil, fmt.Errorf("auth.gateway.public_key_files[%q]: %w", kid, err)
			}
			keysByID[strings.TrimSpace(kid)] = k
		}
	}

	var cidrs []netip.Prefix
	for _, raw := range cfg.TrustedCIDRs {
		p, err := auth.ParseTrustedCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("auth.gateway: %w", err)
		}
		cidrs = append(cidrs, p)
	}

	var skew time.Duration
	if cfg.ClockSkew != "" {
		d, err := time.ParseDuration(cfg.ClockSkew)
		if err != nil {
			return nil, fmt.Errorf("auth.gateway.clock_skew: %w", err)
		}
		skew = d
	}

	return &auth.GatewayAuthOptions{
		Header:           cfg.Header,
		PublicKey:        defaultKey,
		PublicKeys:       keysByID,
		Issuer:           cfg.Issuer,
		Audience:         cfg.Audience,
		TrustedCIDRs:     cidrs,
		RequireNamespace: cfg.RequireNamespaceEnabled(),
		ClockSkew:        skew,
	}, nil
}

// BasicAuthenticator builds the configured unified authenticator, or returns
// (nil, nil) when auth is not configured.
func (cfg Config) BasicAuthenticator() (*auth.BasicAuthenticator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Auth == nil || (cfg.Auth.Basic == nil && len(cfg.Auth.Tokens) == 0 && cfg.Auth.Proxy == nil && cfg.Auth.Gateway == nil) {
		return nil, nil
	}
	var (
		realm string
		users []auth.User
	)
	if cfg.Auth.Basic != nil {
		realm = cfg.Auth.Basic.Realm
		if cfg.Auth.Basic.HtpasswdFile != "" {
			fileUsers, err := auth.LoadHtpasswdFile(cfg.Auth.Basic.HtpasswdFile)
			if err != nil {
				return nil, fmt.Errorf("auth.basic: %w", err)
			}
			users = append(users, fileUsers...)
		}
		for _, u := range cfg.Auth.Basic.Users {
			users = append(users, auth.User{
				Username:     u.Username,
				PasswordHash: u.PasswordHash,
				Permissions:  toAuthPermissions(u.Permissions),
			})
		}
	}
	tokens := make([]auth.Token, 0, len(cfg.Auth.Tokens))
	for _, t := range cfg.Auth.Tokens {
		tokens = append(tokens, auth.Token{
			Name:        t.Name,
			TokenHash:   t.TokenHash,
			Permissions: toAuthPermissions(t.Permissions),
		})
	}
	var proxyOpts *auth.ProxyAuthOptions
	if cfg.Auth.Proxy != nil {
		cidrs := make([]netip.Prefix, 0, len(cfg.Auth.Proxy.TrustedCIDRs))
		for _, raw := range cfg.Auth.Proxy.TrustedCIDRs {
			p, err := auth.ParseTrustedCIDR(raw)
			if err != nil {
				return nil, fmt.Errorf("auth.proxy: %w", err)
			}
			cidrs = append(cidrs, p)
		}
		proxyUsers := make([]auth.ProxyUser, 0, len(cfg.Auth.Proxy.Users))
		for _, u := range cfg.Auth.Proxy.Users {
			proxyUsers = append(proxyUsers, auth.ProxyUser{
				Username:    u.Username,
				Permissions: toAuthPermissions(u.Permissions),
			})
		}
		proxyOpts = &auth.ProxyAuthOptions{
			UserHeader:         cfg.Auth.Proxy.UserHeader,
			TrustedCIDRs:       cidrs,
			Users:              proxyUsers,
			DefaultPermissions: toAuthPermissions(cfg.Auth.Proxy.DefaultPermissions),
		}
	}
	gatewayOpts, err := buildGatewayAuthOptions(cfg.Auth.Gateway)
	if err != nil {
		return nil, err
	}
	var anonPerms []auth.Permission
	if cfg.Auth.Anonymous != nil {
		anonPerms = toAuthPermissions(cfg.Auth.Anonymous.Permissions)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm:                realm,
		Users:                users,
		Tokens:               tokens,
		Proxy:                proxyOpts,
		Gateway:              gatewayOpts,
		AnonymousPermissions: anonPerms,
	})
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return authenticator, nil
}

// Authorizer builds the configured OCI authorizer, or returns (nil, nil) when
// authentication is not configured.
func (cfg Config) Authorizer() (ociserver.Authorizer, error) {
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil || authenticator == nil {
		return nil, err
	}
	return authenticator, nil
}
