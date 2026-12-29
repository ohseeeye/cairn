package config

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"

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
	Anonymous *AnonymousAuthConfig `yaml:"anonymous"`
}

// Mode returns a concise summary of the configured authentication methods
// (for example "none", "basic", "proxy+tokens", or "basic+proxy+tokens").
func (cfg *AuthConfig) Mode() string {
	if cfg == nil {
		return "none"
	}
	var parts []string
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
	if cfg.Basic == nil && len(cfg.Tokens) == 0 && cfg.Proxy == nil {
		return errors.New("auth: configure basic, tokens, and/or proxy")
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

// BasicAuthenticator builds the configured unified authenticator, or returns
// (nil, nil) when auth is not configured.
func (cfg Config) BasicAuthenticator() (*auth.BasicAuthenticator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Auth == nil || (cfg.Auth.Basic == nil && len(cfg.Auth.Tokens) == 0 && cfg.Auth.Proxy == nil) {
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
	var anonPerms []auth.Permission
	if cfg.Auth.Anonymous != nil {
		anonPerms = toAuthPermissions(cfg.Auth.Anonymous.Permissions)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm:                realm,
		Users:                users,
		Tokens:               tokens,
		Proxy:                proxyOpts,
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
