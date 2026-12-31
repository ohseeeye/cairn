package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultCIConcurrency = 2
	DefaultCITimeout     = 15 * time.Minute
	DefaultCIRuntime     = "docker"
)

// CIConfig configures Cairn's optional Compose-native CI runner (cairn.compose.yaml).
// Disabled by default (opt-in via ci.enabled: true).
type CIConfig struct {
	Enabled        bool   `yaml:"enabled"`
	CairnURL       string `yaml:"cairn_url"`       // optional URL reachable from CI containers (e.g. http://cairn:5000)
	Concurrency    int    `yaml:"concurrency"`     // max concurrent runs (default 2)
	DefaultTimeout string `yaml:"default_timeout"` // per-run timeout (default 15m)
	Runtime        string `yaml:"runtime"`         // "docker" (default) or "podman"
	WorkDir        string `yaml:"work_dir"`        // optional temp checkout root
	Network        string `yaml:"network"`         // optional Docker network to attach CI containers to (for Cairn URL reachability)
}

// EffectiveConcurrency returns the configured concurrency or [DefaultCIConcurrency].
func (c *CIConfig) EffectiveConcurrency() int {
	if c == nil || c.Concurrency <= 0 {
		return DefaultCIConcurrency
	}
	return c.Concurrency
}

// EffectiveRuntime returns the configured container CLI ("docker" or "podman").
func (c *CIConfig) EffectiveRuntime() string {
	if c == nil || strings.TrimSpace(c.Runtime) == "" {
		return DefaultCIRuntime
	}
	return strings.TrimSpace(c.Runtime)
}

// ParsedTimeout returns the configured default_timeout or [DefaultCITimeout].
func (c *CIConfig) ParsedTimeout() (time.Duration, error) {
	if c == nil || strings.TrimSpace(c.DefaultTimeout) == "" {
		return DefaultCITimeout, nil
	}
	d, err := time.ParseDuration(c.DefaultTimeout)
	if err != nil {
		return 0, fmt.Errorf("invalid default_timeout %q: %w", c.DefaultTimeout, err)
	}
	if d <= 0 {
		return 0, errors.New("default_timeout must be positive")
	}
	return d, nil
}

func (c *CIConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.Concurrency < 0 || c.Concurrency > 64 {
		return fmt.Errorf("concurrency %d must be between 0 and 64", c.Concurrency)
	}
	if _, err := c.ParsedTimeout(); err != nil {
		return err
	}
	rt := c.EffectiveRuntime()
	if rt != "docker" && rt != "podman" {
		return fmt.Errorf("unsupported runtime %q (want docker or podman)", rt)
	}
	if c.CairnURL != "" {
		if err := validateUpstreamURL(c.CairnURL); err != nil {
			return fmt.Errorf("cairn_url: %w", err)
		}
	}
	return nil
}
