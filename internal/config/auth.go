package config

import (
	"errors"
	"fmt"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/oci/ociserver"
)

// AuthConfig configures optional authentication for /v2 and the web UI.
// Omitting auth leaves the registry open to anyone who can reach its listener.
type AuthConfig struct {
	Basic *BasicAuthConfig `yaml:"basic"`
}

type BasicAuthConfig struct {
	Realm        string       `yaml:"realm"`
	HtpasswdFile string       `yaml:"htpasswd_file"`
	Users        []UserConfig `yaml:"users"`
}

type UserConfig struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
}

func validateAuth(cfg *AuthConfig) error {
	if cfg.Basic == nil {
		return errors.New("auth: configure basic")
	}
	return validateBasicAuth(cfg.Basic)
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
	}
	return nil
}

// BasicAuthenticator builds the configured BasicAuthenticator, or returns
// (nil, nil) when Basic authentication is not configured.
func (cfg Config) BasicAuthenticator() (*auth.BasicAuthenticator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Auth == nil || cfg.Auth.Basic == nil {
		return nil, nil
	}
	var users []auth.User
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
		})
	}
	authenticator, err := auth.NewBasicAuthenticator(cfg.Auth.Basic.Realm, users)
	if err != nil {
		return nil, fmt.Errorf("auth.basic: %w", err)
	}
	return authenticator, nil
}

// Authorizer builds the configured HTTP Basic OCI authorizer, or returns
// (nil, nil) when Basic authentication is not configured.
func (cfg Config) Authorizer() (ociserver.Authorizer, error) {
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil || authenticator == nil {
		return nil, err
	}
	return authenticator, nil
}
