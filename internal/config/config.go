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

	"github.com/ohseeeye/cairn/internal/storage"
	"gopkg.in/yaml.v3"
)

const (
	DefaultDataDir         = "./data"
	DefaultHTTPListen      = "127.0.0.1:5000"
	DefaultShutdownTimeout = 30 * time.Second
)

// Config holds the full configuration for the unified registry binary.
type Config struct {
	Version   int             `yaml:"version"`
	Storage   *StorageConfig  `yaml:"storage"`
	Server    *ServerConfig   `yaml:"server"`
	Auth      *AuthConfig     `yaml:"auth"`
	UI        *UIConfig       `yaml:"ui"`
	Upstreams []Upstream      `yaml:"upstreams"`
	Mirrors   *MirrorsConfig  `yaml:"mirrors"`
	Packages  *PackagesConfig `yaml:"packages"`
	CI        *CIConfig       `yaml:"ci"`
}

// StorageConfig selects the registry storage backend. At most one of SQLite,
// Memory, S3, or Postgres may be configured; omitting storage defaults to
// SQLite in ./data.
type StorageConfig struct {
	SQLite   *SQLiteStorageConfig   `yaml:"sqlite"`
	Memory   *MemoryStorageConfig   `yaml:"memory"`
	S3       *S3StorageConfig       `yaml:"s3"`
	Postgres *PostgresStorageConfig `yaml:"postgres"`
	GC       *GCConfig              `yaml:"gc"`
}

// GCConfig configures background garbage collection for backends that implement
// [storage.GarbageCollector]. Enabled by default (interval 1h, grace_period 1h).
type GCConfig struct {
	Enabled     *bool  `yaml:"enabled"`
	Interval    string `yaml:"interval"`
	GracePeriod string `yaml:"grace_period"`
}

// IsEnabled reports whether background garbage collection is enabled (default true).
func (g *GCConfig) IsEnabled() bool {
	if g == nil || g.Enabled == nil {
		return true
	}
	return *g.Enabled
}

// ParsedInterval returns the configured GC interval, defaulting to [storage.DefaultGCInterval].
func (g *GCConfig) ParsedInterval() (time.Duration, error) {
	if g == nil || g.Interval == "" {
		return storage.DefaultGCInterval, nil
	}
	d, err := time.ParseDuration(g.Interval)
	if err != nil {
		return 0, fmt.Errorf("invalid interval %q: %w", g.Interval, err)
	}
	if d <= 0 {
		return 0, errors.New("interval must be positive")
	}
	return d, nil
}

// ParsedGracePeriod returns the configured GC grace period, defaulting to [storage.DefaultGCGracePeriod].
func (g *GCConfig) ParsedGracePeriod() (time.Duration, error) {
	if g == nil || g.GracePeriod == "" {
		return storage.DefaultGCGracePeriod, nil
	}
	d, err := time.ParseDuration(g.GracePeriod)
	if err != nil {
		return 0, fmt.Errorf("invalid grace_period %q: %w", g.GracePeriod, err)
	}
	if d < 0 {
		return 0, errors.New("grace_period must not be negative")
	}
	return d, nil
}

func (g *GCConfig) Validate() error {
	if g == nil {
		return nil
	}
	if _, err := g.ParsedInterval(); err != nil {
		return err
	}
	if _, err := g.ParsedGracePeriod(); err != nil {
		return err
	}
	return nil
}

type SQLiteStorageConfig struct {
	Dir      string `yaml:"dir"`
	PoolSize int    `yaml:"pool_size"`
}

type MemoryStorageConfig struct{}

// ServerConfig configures the HTTP/SSH listeners and shutdown behavior.
// Omitting server defaults to HTTP on 127.0.0.1:5000 (SSH disabled).
type ServerConfig struct {
	ShutdownTimeout string            `yaml:"shutdown_timeout"`
	ExternalURL     string            `yaml:"external_url"`
	HTTP            *HTTPServerConfig `yaml:"http"`
	SSH             *SSHServerConfig  `yaml:"ssh"`
}

type HTTPServerConfig struct {
	Listen string `yaml:"listen"`
}

// SSHServerConfig configures Cairn's optional embedded Git SSH server.
type SSHServerConfig struct {
	Listen      string `yaml:"listen"`
	HostKeyFile string `yaml:"host_key_file"`
	ExternalURL string `yaml:"external_url"`
}

type Upstream struct {
	Name                string   `yaml:"name"`
	Match               []string `yaml:"match"`
	Host                string   `yaml:"host"`
	Username            string   `yaml:"username"`
	PasswordFile        string   `yaml:"password_file"`
	Insecure            bool     `yaml:"insecure"`
	CacheTags           bool     `yaml:"cache_tags"`
	FallbackTagsOnError bool     `yaml:"fallback_tags_on_error"`
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// Load returns a default local-only configuration when filename is empty.
// Relative secret file paths (password_file, htpasswd_file,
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
	if cfg.Auth != nil && cfg.Auth.Gateway != nil {
		if cfg.Auth.Gateway.PublicKeyFile != "" && !filepath.IsAbs(cfg.Auth.Gateway.PublicKeyFile) {
			cfg.Auth.Gateway.PublicKeyFile = filepath.Join(baseDir, cfg.Auth.Gateway.PublicKeyFile)
		}
		for kid, p := range cfg.Auth.Gateway.PublicKeyFiles {
			if p != "" && !filepath.IsAbs(p) {
				cfg.Auth.Gateway.PublicKeyFiles[kid] = filepath.Join(baseDir, p)
			}
		}
	}
	if cfg.Server != nil && cfg.Server.SSH != nil && cfg.Server.SSH.HostKeyFile != "" && !filepath.IsAbs(cfg.Server.SSH.HostKeyFile) {
		cfg.Server.SSH.HostKeyFile = filepath.Join(baseDir, cfg.Server.SSH.HostKeyFile)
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
	if cfg.Storage != nil && cfg.Storage.Postgres != nil {
		pg := cfg.Storage.Postgres
		if pg.DSNFile != "" && !filepath.IsAbs(pg.DSNFile) {
			pg.DSNFile = filepath.Join(baseDir, pg.DSNFile)
		}
		if pg.Blobs != nil && pg.Blobs.Auth != nil && pg.Blobs.Auth.Static != nil {
			st := pg.Blobs.Auth.Static
			if st.SecretAccessKeyFile != "" && !filepath.IsAbs(st.SecretAccessKeyFile) {
				st.SecretAccessKeyFile = filepath.Join(baseDir, st.SecretAccessKeyFile)
			}
			if st.SessionTokenFile != "" && !filepath.IsAbs(st.SessionTokenFile) {
				st.SessionTokenFile = filepath.Join(baseDir, st.SessionTokenFile)
			}
		}
	}
	cfg.Packages.resolvePaths(baseDir)
	cfg.Mirrors.resolvePaths(baseDir)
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
	if cfg.Auth != nil {
		if err := validateAuth(cfg.Auth); err != nil {
			return err
		}
	}
	if cfg.UI != nil {
		if err := cfg.UI.Validate(); err != nil {
			return fmt.Errorf("ui: %w", err)
		}
	}
	if cfg.Packages != nil {
		if err := cfg.Packages.Validate(); err != nil {
			return fmt.Errorf("packages: %w", err)
		}
	}
	if cfg.Mirrors != nil {
		if err := cfg.Mirrors.Validate(); err != nil {
			return fmt.Errorf("mirrors: %w", err)
		}
	}
	if cfg.CI != nil {
		if err := cfg.CI.Validate(); err != nil {
			return fmt.Errorf("ci: %w", err)
		}
		if cfg.CI.Enabled && cfg.Auth != nil && cfg.Auth.Gateway != nil {
			return errors.New("ci: compose CI cannot be enabled together with multi-tenant auth.gateway")
		}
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
	if s.Postgres != nil {
		configured++
	}
	if configured > 1 {
		return errors.New("configure at most one of sqlite, memory, s3, or postgres")
	}
	if s.SQLite != nil && s.SQLite.Dir != "" && strings.TrimSpace(s.SQLite.Dir) == "" {
		return errors.New("sqlite.dir must not be whitespace")
	}
	if s.SQLite != nil && s.SQLite.PoolSize < 0 {
		return errors.New("sqlite.pool_size must not be negative")
	}
	if s.S3 != nil {
		if err := s.S3.Validate(); err != nil {
			return fmt.Errorf("s3: %w", err)
		}
	}
	if s.Postgres != nil {
		if err := s.Postgres.Validate(); err != nil {
			return fmt.Errorf("postgres: %w", err)
		}
	}
	if s.GC != nil {
		if err := s.GC.Validate(); err != nil {
			return fmt.Errorf("gc: %w", err)
		}
	}
	return nil
}

func (s ServerConfig) Validate() error {
	if _, err := s.ParsedShutdownTimeout(); err != nil {
		return err
	}
	if s.ExternalURL != "" {
		if err := validateUpstreamURL(s.ExternalURL); err != nil {
			return fmt.Errorf("external_url: %w", err)
		}
	}
	if s.HTTP != nil && s.HTTP.Listen != "" {
		if err := ValidateListenAddress(s.HTTP.Listen); err != nil {
			return fmt.Errorf("http: %w", err)
		}
	}
	if s.SSH != nil {
		if s.SSH.Listen != "" {
			if err := ValidateListenAddress(s.SSH.Listen); err != nil {
				return fmt.Errorf("ssh: %w", err)
			}
		}
		if s.SSH.ExternalURL != "" && strings.TrimSpace(s.SSH.ExternalURL) != s.SSH.ExternalURL {
			return fmt.Errorf("ssh.external_url must not have leading or trailing whitespace")
		}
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
