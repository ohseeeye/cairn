// Package config loads and validates the unified registry YAML configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultDataDir              = "./data"
	DefaultHTTPListen           = "127.0.0.1:5000"
	DefaultShutdownTimeout      = 30 * time.Second
	DefaultTailscaleHostname    = "cairn"
	DefaultTailscaleListenTLS   = ":443"
	DefaultTailscaleListenPlain = ":80"
	DefaultTailscaleCapability  = "ohseeeye.dev/cap/cairn"
)

// Config holds the full configuration for the unified registry binary.
type Config struct {
	Version   int              `yaml:"version"`
	Tailscale *TailscaleConfig `yaml:"tailscale"`
	Storage   *StorageConfig   `yaml:"storage"`
	Server    *ServerConfig    `yaml:"server"`
	Auth      *AuthConfig      `yaml:"auth"`
	UI        *UIConfig        `yaml:"ui"`
	Upstreams []Upstream       `yaml:"upstreams"`
	Sync      *SyncConfig      `yaml:"sync"`
}

// TailscaleConfig configures the shared tsnet node joined by this cairn
// process. Required whenever server.tailscale, auth.tailscale, or sync is
// configured.
type TailscaleConfig struct {
	Hostname    string `yaml:"hostname"`
	StateDir    string `yaml:"state_dir"`
	AuthKeyFile string `yaml:"auth_key_file"`
	ControlURL  string `yaml:"control_url"`
	Ephemeral   bool   `yaml:"ephemeral"`
}

// StorageConfig selects the registry storage backend. At most one of SQLite,
// Memory, or S3 may be configured; omitting storage defaults to SQLite in ./data.
type StorageConfig struct {
	SQLite *SQLiteStorageConfig `yaml:"sqlite"`
	Memory *MemoryStorageConfig `yaml:"memory"`
	S3     *S3StorageConfig     `yaml:"s3"`
}

type SQLiteStorageConfig struct {
	Dir string `yaml:"dir"`
}

type MemoryStorageConfig struct{}

// ServerConfig selects the network listener and shutdown behavior. At most one
// of HTTP or Tailscale may be configured; omitting server defaults to HTTP on
// 127.0.0.1:5000.
type ServerConfig struct {
	ShutdownTimeout string                 `yaml:"shutdown_timeout"`
	HTTP            *HTTPServerConfig      `yaml:"http"`
	Tailscale       *TailscaleServerConfig `yaml:"tailscale"`
}

type HTTPServerConfig struct {
	Listen string `yaml:"listen"`
}

type TailscaleServerConfig struct {
	TLS    *bool  `yaml:"tls"`
	Listen string `yaml:"listen"`
}

type Upstream struct {
	Name                string   `yaml:"name"`
	Match               []string `yaml:"match"`
	Host                string   `yaml:"host"`
	Username            string   `yaml:"username"`
	PasswordFile        string   `yaml:"password_file"`
	Insecure            bool     `yaml:"insecure"`
	CacheTags           bool     `yaml:"cache_tags"`
	TagTTL              string   `yaml:"tag_ttl"`
	FallbackTagsOnError bool     `yaml:"fallback_tags_on_error"`
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// Load returns a default local-only configuration when filename is empty.
// Relative secret file paths (password_file, htpasswd_file, auth_key_file,
// secret_access_key_file, session_token_file) are resolved against the YAML
// file's directory, not the working directory.
func Load(filename string) (Config, error) {
	cfg := Config{Version: 1}
	if filename == "" {
		return cfg, nil
	}
	f, err := os.Open(filename)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config must contain exactly one YAML document")
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	baseDir := filepath.Dir(filename)
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		if u.PasswordFile != "" && !filepath.IsAbs(u.PasswordFile) {
			u.PasswordFile = filepath.Join(baseDir, u.PasswordFile)
		}
	}
	if cfg.Auth != nil && cfg.Auth.Basic != nil && cfg.Auth.Basic.HtpasswdFile != "" && !filepath.IsAbs(cfg.Auth.Basic.HtpasswdFile) {
		cfg.Auth.Basic.HtpasswdFile = filepath.Join(baseDir, cfg.Auth.Basic.HtpasswdFile)
	}
	if cfg.Tailscale != nil && cfg.Tailscale.AuthKeyFile != "" && !filepath.IsAbs(cfg.Tailscale.AuthKeyFile) {
		cfg.Tailscale.AuthKeyFile = filepath.Join(baseDir, cfg.Tailscale.AuthKeyFile)
	}
	if cfg.Storage != nil && cfg.Storage.S3 != nil && cfg.Storage.S3.Auth != nil && cfg.Storage.S3.Auth.Static != nil {
		st := cfg.Storage.S3.Auth.Static
		if st.SecretAccessKeyFile != "" && !filepath.IsAbs(st.SecretAccessKeyFile) {
			st.SecretAccessKeyFile = filepath.Join(baseDir, st.SecretAccessKeyFile)
		}
		if st.SessionTokenFile != "" && !filepath.IsAbs(st.SessionTokenFile) {
			st.SessionTokenFile = filepath.Join(baseDir, st.SessionTokenFile)
		}
	}
	return cfg, nil
}

// ParsedShutdownTimeout returns the parsed shutdown timeout, or 0 when unset.
func (s *ServerConfig) ParsedShutdownTimeout() (time.Duration, error) {
	if s == nil || s.ShutdownTimeout == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s.ShutdownTimeout)
	if err != nil {
		return 0, fmt.Errorf("invalid shutdown_timeout %q: %w", s.ShutdownTimeout, err)
	}
	if d <= 0 {
		return 0, errors.New("shutdown_timeout must be positive")
	}
	return d, nil
}

func (cfg Config) Validate() error {
	if cfg.Version != 1 {
		return fmt.Errorf("unsupported config version %d (want 1)", cfg.Version)
	}
	if cfg.Tailscale != nil {
		if err := cfg.Tailscale.Validate(); err != nil {
			return fmt.Errorf("tailscale: %w", err)
		}
	}
	if cfg.Storage != nil {
		if err := cfg.Storage.Validate(); err != nil {
			return fmt.Errorf("storage: %w", err)
		}
	}
	if cfg.Server != nil {
		if err := cfg.Server.Validate(); err != nil {
			return fmt.Errorf("server: %w", err)
		}
	}
	hasTailscaleServer := cfg.Server != nil && cfg.Server.Tailscale != nil
	if hasTailscaleServer && cfg.Tailscale == nil {
		return errors.New("server.tailscale requires top-level tailscale configuration")
	}
	if cfg.Auth != nil {
		if err := validateAuth(cfg.Auth, hasTailscaleServer); err != nil {
			return err
		}
	}
	if cfg.UI != nil {
		if err := cfg.UI.Validate(); err != nil {
			return fmt.Errorf("ui: %w", err)
		}
	}
	if cfg.Sync != nil {
		if cfg.Tailscale == nil {
			return errors.New("sync requires top-level tailscale configuration")
		}
		if err := cfg.Sync.Validate(cfg.Server, len(cfg.Upstreams)); err != nil {
			return fmt.Errorf("sync: %w", err)
		}
	}
	if cfg.Tailscale != nil && !hasTailscaleServer && cfg.Sync == nil {
		return errors.New("tailscale: configured without server.tailscale or sync")
	}
	names := make(map[string]bool)
	for i, u := range cfg.Upstreams {
		label := fmt.Sprintf("upstreams[%d]", i)
		if !validName.MatchString(u.Name) || names[u.Name] {
			return fmt.Errorf("%s: name must be unique and match %s", label, validName)
		}
		names[u.Name] = true
		parsed, err := url.Parse("https://" + u.Host)
		if err != nil || u.Host == "" || strings.TrimSpace(u.Host) != u.Host || parsed.Host != u.Host || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("%s: host must be a hostname or host:port, without a scheme or path", label)
		}
		if (u.Username == "") != (u.PasswordFile == "") {
			return fmt.Errorf("%s: username and password_file must be provided together", label)
		}
		if _, err := u.ParsedTagTTL(); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if len(u.Match) == 0 {
			return fmt.Errorf("%s: match must contain at least one repository glob", label)
		}
		for _, pattern := range u.Match {
			if err := ValidateRepositoryPattern(pattern); err != nil {
				return fmt.Errorf("%s: invalid repository glob %q: %w", label, pattern, err)
			}
		}
	}
	return nil
}

func (s StorageConfig) Validate() error {
	configured := 0
	if s.SQLite != nil {
		configured++
	}
	if s.Memory != nil {
		configured++
	}
	if s.S3 != nil {
		configured++
	}
	if configured > 1 {
		return errors.New("configure at most one of sqlite, memory, or s3")
	}
	if s.SQLite != nil && s.SQLite.Dir != "" && strings.TrimSpace(s.SQLite.Dir) == "" {
		return errors.New("sqlite.dir must not be whitespace")
	}
	if s.S3 != nil {
		if err := s.S3.Validate(); err != nil {
			return fmt.Errorf("s3: %w", err)
		}
	}
	return nil
}

func (s ServerConfig) Validate() error {
	if _, err := s.ParsedShutdownTimeout(); err != nil {
		return err
	}
	if s.HTTP != nil && s.Tailscale != nil {
		return errors.New("configure at most one of http or tailscale")
	}
	if s.HTTP != nil && s.HTTP.Listen != "" {
		if err := ValidateListenAddress(s.HTTP.Listen); err != nil {
			return fmt.Errorf("http: %w", err)
		}
	}
	if s.Tailscale != nil {
		if err := s.Tailscale.Validate(); err != nil {
			return fmt.Errorf("tailscale: %w", err)
		}
	}
	return nil
}

// Validate checks optional top-level Tailscale node configuration fields.
func (ts TailscaleConfig) Validate() error {
	if ts.Hostname != "" {
		if err := ValidateTailscaleHostname(ts.Hostname); err != nil {
			return err
		}
	}
	if ts.StateDir != "" && strings.TrimSpace(ts.StateDir) == "" {
		return errors.New("state_dir must not be whitespace")
	}
	if ts.ControlURL != "" {
		if err := ValidateTailscaleControlURL(ts.ControlURL); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks optional Tailscale client listener configuration fields.
func (ts TailscaleServerConfig) Validate() error {
	if ts.Listen != "" {
		if err := ValidateListenAddress(ts.Listen); err != nil {
			return err
		}
	}
	return nil
}

// ParsedTagTTL returns the parsed upstream tag_ttl duration, or 0 when unset.
func (u Upstream) ParsedTagTTL() (time.Duration, error) {
	return parseNonNegativeDuration("tag_ttl", u.TagTTL)
}

func parseNonNegativeDuration(field, raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("%s must not be negative", field)
	}
	return d, nil
}

// ValidateTailscaleHostname validates a Tailscale node hostname.
func ValidateTailscaleHostname(hostname string) error {
	if hostname == "" || strings.TrimSpace(hostname) != hostname || strings.ContainsAny(hostname, " \t\r\n/") {
		return fmt.Errorf("invalid hostname %q", hostname)
	}
	return nil
}

// ValidateTailscaleControlURL validates an optional Tailscale coordination server URL.
func ValidateTailscaleControlURL(raw string) error {
	if strings.TrimSpace(raw) != raw {
		return fmt.Errorf("invalid control_url %q: leading or trailing whitespace", raw)
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return fmt.Errorf("invalid control_url %q: must be an http or https URL with a host", raw)
	}
	return nil
}

// ValidateListenAddress validates a host:port listen address (for example 127.0.0.1:5000 or :443).
func ValidateListenAddress(listen string) error {
	if strings.TrimSpace(listen) != listen {
		return fmt.Errorf("invalid listen address %q", listen)
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return fmt.Errorf("invalid listen address %q: must be host:port (for example :5000)", listen)
	}
	return nil
}

// ValidateTailscaleCapability validates a Tailscale peer capability name of the
// form <domain>/cap/<name> (for example ohseeeye.dev/cap/cairn).
func ValidateTailscaleCapability(capKey string) error {
	if capKey == "" || strings.TrimSpace(capKey) != capKey || strings.ContainsAny(capKey, " \t\r\n") || strings.Contains(capKey, "://") {
		return fmt.Errorf("invalid capability %q: must have format <domain>/cap/<name>", capKey)
	}
	domain, name, ok := strings.Cut(capKey, "/cap/")
	if !ok || domain == "" || name == "" {
		return fmt.Errorf("invalid capability %q: must have format <domain>/cap/<name>", capKey)
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") || strings.Contains(domain, "/") {
		return fmt.Errorf("invalid capability %q: domain must contain a dot", capKey)
	}
	parsed, err := url.Parse("https://" + domain)
	if err != nil || parsed.Host != domain || parsed.Hostname() != domain || parsed.Port() != "" {
		return fmt.Errorf("invalid capability %q: invalid domain %q", capKey, domain)
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//") {
		return fmt.Errorf("invalid capability %q: invalid capability path %q", capKey, name)
	}
	return nil
}
