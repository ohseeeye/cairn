package config

import (
	"errors"
	"fmt"
	"time"
)

// UIConfig configures the embedded ociui web browser.
type UIConfig struct {
	// Enabled controls whether the web UI is served alongside /v2.
	// Nil defaults to true.
	Enabled *bool `yaml:"enabled"`
	// AllowManage enables tag/manifest management actions under /_manage.
	// Nil defaults to true; set false for read-only browsing.
	AllowManage *bool `yaml:"allow_manage"`
	// SessionTTL sets the browser login session lifetime when UI login is enabled
	// (Go duration string such as "24h"). Empty uses ociui's default (24h).
	SessionTTL string `yaml:"session_ttl"`
	// SessionSecretFile is an optional path to a file containing the HMAC key
	// used to sign browser session cookies (recommended for multi-replica S3).
	SessionSecretFile string `yaml:"session_secret_file"`
}

// IsEnabled reports whether the web UI is enabled (default true).
func (u *UIConfig) IsEnabled() bool {
	if u == nil || u.Enabled == nil {
		return true
	}
	return *u.Enabled
}

// IsAllowManage reports whether UI management actions are enabled (default true).
func (u *UIConfig) IsAllowManage() bool {
	if u == nil || u.AllowManage == nil {
		return true
	}
	return *u.AllowManage
}

// ParsedSessionTTL returns the parsed session TTL duration, or 0 when unset.
func (u *UIConfig) ParsedSessionTTL() (time.Duration, error) {
	if u == nil || u.SessionTTL == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(u.SessionTTL)
	if err != nil {
		return 0, fmt.Errorf("invalid session_ttl %q: %w", u.SessionTTL, err)
	}
	if d <= 0 {
		return 0, errors.New("session_ttl must be positive")
	}
	return d, nil
}

// Validate checks UI configuration fields.
func (u *UIConfig) Validate() error {
	if u == nil {
		return nil
	}
	_, err := u.ParsedSessionTTL()
	return err
}

// Resolve merges explicit CLI overrides onto YAML/default UI settings.
func (u *UIConfig) Resolve(enabledFlag, enabledSet, allowManageFlag, allowManageSet bool) (enabled, allowManage bool, sessionTTL time.Duration, err error) {
	enabled = u.IsEnabled()
	allowManage = u.IsAllowManage()
	if enabledSet {
		enabled = enabledFlag
	}
	if allowManageSet {
		allowManage = allowManageFlag
	}
	sessionTTL, err = u.ParsedSessionTTL()
	return enabled, allowManage, sessionTTL, err
}
