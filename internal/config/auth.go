package config

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/registry/internal/auth"
)

// AuthFileConfig extends the shared Config with the optional HTTP Basic Auth
// section supported by the sqlite and mem binaries.
type AuthFileConfig struct {
	Config `yaml:",inline"`
	Auth   *AuthConfig `yaml:"auth"`
}

type AuthConfig struct {
	Realm string           `yaml:"realm"`
	Basic *BasicAuthConfig `yaml:"basic"`
}

type BasicAuthConfig struct {
	HtpasswdFile string       `yaml:"htpasswd_file"`
	Users        []UserConfig `yaml:"users"`
}

type UserConfig struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
}

// LoadWithAuth decodes a YAML configuration file containing the shared base
// sections plus the optional auth section. Relative password and htpasswd paths
// are resolved against the YAML file, not the working directory.
func LoadWithAuth(filename string) (AuthFileConfig, error) {
	cfg := AuthFileConfig{Config: Config{Version: 1}}
	if filename == "" {
		return cfg, nil
	}
	if err := DecodeFile(filename, &cfg); err != nil {
		return AuthFileConfig{}, err
	}
	if err := cfg.Validate(); err != nil {
		return AuthFileConfig{}, err
	}
	baseDir := filepath.Dir(filename)
	cfg.ResolvePaths(baseDir)
	if cfg.Auth != nil && cfg.Auth.Basic != nil && cfg.Auth.Basic.HtpasswdFile != "" && !filepath.IsAbs(cfg.Auth.Basic.HtpasswdFile) {
		cfg.Auth.Basic.HtpasswdFile = filepath.Join(baseDir, cfg.Auth.Basic.HtpasswdFile)
	}
	return cfg, nil
}

func (cfg AuthFileConfig) Validate() error {
	if err := cfg.Config.Validate(); err != nil {
		return err
	}
	if cfg.Auth != nil {
		if err := validateAuth(cfg.Auth); err != nil {
			return err
		}
	}
	return nil
}

func validateAuth(cfg *AuthConfig) error {
	if err := auth.ValidateRealm(cfg.Realm); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if cfg.Basic == nil {
		return errors.New("auth: basic must be configured")
	}
	if cfg.Basic.HtpasswdFile == "" && len(cfg.Basic.Users) == 0 {
		return errors.New("auth.basic: at least one of htpasswd_file or users must be configured")
	}
	seen := make(map[string]bool, len(cfg.Basic.Users))
	for i, u := range cfg.Basic.Users {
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
// (nil, nil) when authentication is not configured.
func (cfg AuthFileConfig) BasicAuthenticator() (*auth.BasicAuthenticator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Auth == nil {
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
	authenticator, err := auth.NewBasicAuthenticator(cfg.Auth.Realm, users)
	if err != nil {
		return nil, fmt.Errorf("auth.basic: %w", err)
	}
	return authenticator, nil
}

// Authorizer builds the configured OCI HTTP authorizer, or returns (nil, nil)
// when authentication is not configured.
func (cfg AuthFileConfig) Authorizer() (ociserver.Authorizer, error) {
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil || authenticator == nil {
		return nil, err
	}
	return authenticator, nil
}
