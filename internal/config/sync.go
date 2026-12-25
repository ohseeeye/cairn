package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultSyncListen     = ":9090"
	DefaultSyncPort       = 9090
	DefaultSyncCapability = "ohseeeye.dev/cap/cairn-sync"
)

var validTailscaleTag = regexp.MustCompile(`^tag:[a-zA-Z0-9][a-zA-Z0-9-]*$`)

// SyncConfig configures Primary/Edge distributed caching over the shared
// Tailscale backplane.
type SyncConfig struct {
	Role                string               `yaml:"role"`
	Tailscale           *SyncTailscaleConfig `yaml:"tailscale"`
	Primary             *SyncPrimaryConfig   `yaml:"primary"`
	TagTTL              string               `yaml:"tag_ttl"`
	FallbackTagsOnError bool                 `yaml:"fallback_tags_on_error"`
}

// SyncTailscaleConfig configures Primary's internal tsnet sync listener and
// WhoIs capability enforcement.
type SyncTailscaleConfig struct {
	Listen     string `yaml:"listen"`
	TLS        *bool  `yaml:"tls"`
	Capability string `yaml:"capability"`
}

// SyncPrimaryConfig identifies the Primary peer(s) an Edge pulls from over the
// shared tsnet node. Exactly one of Tag or Host must be set.
type SyncPrimaryConfig struct {
	Tag  string `yaml:"tag"`
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	TLS  bool   `yaml:"tls"`
}

// ParsedTagTTL returns the parsed sync.tag_ttl duration, or 0 when unset.
func (s *SyncConfig) ParsedTagTTL() (time.Duration, error) {
	if s == nil {
		return 0, nil
	}
	return parseNonNegativeDuration("tag_ttl", s.TagTTL)
}

// ResolvedPrimaryListen returns the effective listen address, TLS flag, and
// sync capability key for a primary sync configuration.
func (s SyncConfig) ResolvedPrimaryListen() (listen string, useTLS bool, capKey string) {
	listen = DefaultSyncListen
	capKey = DefaultSyncCapability
	if s.Tailscale != nil {
		if s.Tailscale.Listen != "" {
			listen = s.Tailscale.Listen
		}
		if s.Tailscale.TLS != nil {
			useTLS = *s.Tailscale.TLS
		}
		if s.Tailscale.Capability != "" {
			capKey = s.Tailscale.Capability
		}
	}
	return listen, useTLS, capKey
}

// ResolvedPrimaryTarget returns the effective port (for tag discovery) or
// normalized host:port (for static host configuration).
func (p SyncPrimaryConfig) ResolvedPrimaryTarget() (tag string, host string, port int) {
	port = p.Port
	if port == 0 {
		port = DefaultSyncPort
	}
	if p.Tag != "" {
		return p.Tag, "", port
	}
	if _, _, err := net.SplitHostPort(p.Host); err == nil {
		return "", p.Host, 0
	}
	return "", net.JoinHostPort(p.Host, strconv.Itoa(port)), port
}

// Validate checks sync configuration fields and cross-field constraints.
func (s SyncConfig) Validate(srv *ServerConfig, upstreamCount int) error {
	switch s.Role {
	case "primary":
		if s.Primary != nil || s.TagTTL != "" || s.FallbackTagsOnError {
			return errors.New("role primary cannot set primary, tag_ttl, or fallback_tags_on_error")
		}
		if s.Tailscale != nil {
			if s.Tailscale.Listen != "" {
				if err := ValidateListenAddress(s.Tailscale.Listen); err != nil {
					return fmt.Errorf("tailscale: %w", err)
				}
			}
			if s.Tailscale.Capability != "" {
				if err := ValidateTailscaleCapability(s.Tailscale.Capability); err != nil {
					return fmt.Errorf("tailscale: %w", err)
				}
			}
		}
		if srv != nil && srv.Tailscale != nil {
			clientListen := srv.Tailscale.Listen
			if clientListen == "" {
				if srv.Tailscale.TLS != nil && !*srv.Tailscale.TLS {
					clientListen = DefaultTailscaleListenPlain
				} else {
					clientListen = DefaultTailscaleListenTLS
				}
			}
			syncListen, _, _ := s.ResolvedPrimaryListen()
			if clientPort, err1 := portOf(clientListen); err1 == nil {
				if syncPort, err2 := portOf(syncListen); err2 == nil && clientPort == syncPort {
					return fmt.Errorf("tailscale.listen %q collides with server.tailscale.listen %q", syncListen, clientListen)
				}
			}
		}
		return nil

	case "edge":
		if s.Tailscale != nil {
			return errors.New("role edge cannot set sync.tailscale")
		}
		if upstreamCount > 0 {
			return errors.New("role edge cannot be combined with upstreams")
		}
		if s.Primary == nil {
			return errors.New("role edge requires sync.primary")
		}
		if err := s.Primary.Validate(); err != nil {
			return fmt.Errorf("primary: %w", err)
		}
		if _, err := s.ParsedTagTTL(); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("role must be \"primary\" or \"edge\" (got %q)", s.Role)
	}
}

// Validate checks sync.primary target settings.
func (p SyncPrimaryConfig) Validate() error {
	if (p.Tag == "") == (p.Host == "") {
		return errors.New("configure exactly one of tag or host")
	}
	if p.Port < 0 || p.Port > 65535 {
		return fmt.Errorf("invalid port %d (must be 1-65535)", p.Port)
	}
	if p.Tag != "" {
		if err := ValidateTailscaleTag(p.Tag); err != nil {
			return err
		}
		return nil
	}
	parsed, err := url.Parse("https://" + p.Host)
	if err != nil || p.Host == "" || strings.TrimSpace(p.Host) != p.Host || parsed.Host != p.Host || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("invalid host %q: must be a hostname or host:port without scheme or path", p.Host)
	}
	if _, _, splitErr := net.SplitHostPort(p.Host); splitErr == nil && p.Port != 0 {
		return errors.New("do not set port when host already includes a port")
	}
	return nil
}

// ValidateTailscaleTag validates a Tailscale ACL tag (for example tag:cairn-primary).
func ValidateTailscaleTag(tag string) error {
	if !validTailscaleTag.MatchString(tag) {
		return fmt.Errorf("invalid tag %q: must match tag:<name>", tag)
	}
	return nil
}

func portOf(addr string) (string, error) {
	_, port, err := net.SplitHostPort(addr)
	return port, err
}
