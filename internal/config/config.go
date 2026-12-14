// Package config loads the optional registry routing configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds configuration shared across all registry binaries.
// Binaries that accept additional top-level YAML sections embed Config with
// `yaml:",inline"` and decode through DecodeFile so unsupported sections fail
// closed at startup.
type Config struct {
	Version   int        `yaml:"version"`
	UI        *UIConfig  `yaml:"ui"`
	Upstreams []Upstream `yaml:"upstreams"`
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

// DecodeFile decodes a single-document YAML configuration file into dst with
// strict unknown-field checking. When filename is empty, DecodeFile is a no-op.
func DecodeFile(filename string, dst any) error {
	if filename == "" {
		return nil
	}
	f, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)
	if err := decoder.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("config must contain exactly one YAML document")
	}
	return nil
}

// ResolvePaths resolves relative file paths in Config against baseDir.
func (cfg *Config) ResolvePaths(baseDir string) {
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		if u.PasswordFile != "" && !filepath.IsAbs(u.PasswordFile) {
			u.PasswordFile = filepath.Join(baseDir, u.PasswordFile)
		}
	}
}

// Load returns a local-only configuration when filename is empty. Relative
// password paths are resolved against the YAML file, not the working directory.
func Load(filename string) (Config, error) {
	cfg := Config{Version: 1}
	if filename == "" {
		return cfg, nil
	}
	if err := DecodeFile(filename, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	cfg.ResolvePaths(filepath.Dir(filename))
	return cfg, nil
}

func (cfg Config) Validate() error {
	if cfg.Version != 1 {
		return fmt.Errorf("unsupported config version %d (want 1)", cfg.Version)
	}
	if cfg.UI != nil {
		if err := cfg.UI.Validate(); err != nil {
			return fmt.Errorf("ui: %w", err)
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
