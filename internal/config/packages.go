package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PackagesConfig configures Cairn's composable non-OCI package ecosystems
// mounted under /pkg/<ecosystem> and Git hosting under /git/.
type PackagesConfig struct {
	Go       *PackageEcosystemConfig `yaml:"go"`
	NPM      *PackageEcosystemConfig `yaml:"npm"`
	PyPI     *PackageEcosystemConfig `yaml:"pypi"`
	Cargo    *PackageEcosystemConfig `yaml:"cargo"`
	NuGet    *PackageEcosystemConfig `yaml:"nuget"`
	Composer *PackageEcosystemConfig `yaml:"composer"`
	Maven    *PackageEcosystemConfig `yaml:"maven"`
	RubyGems *PackageEcosystemConfig `yaml:"rubygems"`
	Generic  *GenericConfig          `yaml:"generic"`
	APT      *APTConfig              `yaml:"apt"`
	Git      *GitConfig              `yaml:"git"`
}

// APTConfig configures Debian/Ubuntu APT repository hosting under /pkg/apt.
type APTConfig struct {
	Enabled        *bool  `yaml:"enabled"`
	SigningKeyFile string `yaml:"signing_key_file"`
	Origin         string `yaml:"origin"`
	Label          string `yaml:"label"`
}

// IsEnabled reports whether APT hosting is enabled (defaults to true).
func (a *APTConfig) IsEnabled() bool {
	if a == nil || a.Enabled == nil {
		return true
	}
	return *a.Enabled
}

// GitConfig configures OCI-backed Git Smart HTTP hosting under /git/.
type GitConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// IsEnabled reports whether Git hosting is enabled (defaults to true).
func (g *GitConfig) IsEnabled() bool {
	if g == nil || g.Enabled == nil {
		return true
	}
	return *g.Enabled
}

// GenericConfig configures generic binary/release artifact hosting under /pkg/generic.
type GenericConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// IsEnabled reports whether Generic package hosting is enabled (defaults to true).
func (g *GenericConfig) IsEnabled() bool {
	if g == nil || g.Enabled == nil {
		return true
	}
	return *g.Enabled
}

// PackageEcosystemConfig configures one package ecosystem (such as go, pypi,
// npm, cargo, or nuget).
type PackageEcosystemConfig struct {
	Enabled   *bool             `yaml:"enabled"`
	Upstreams []PackageUpstream `yaml:"upstreams"`
}

// IsEnabled reports whether this ecosystem is enabled (defaults to true).
func (e *PackageEcosystemConfig) IsEnabled() bool {
	if e == nil || e.Enabled == nil {
		return true
	}
	return *e.Enabled
}

// PackageUpstream configures a read-through pull-through cache upstream for a
// package ecosystem.
type PackageUpstream struct {
	Name            string   `yaml:"name"`
	URL             string   `yaml:"url"`
	Match           []string `yaml:"match"`
	Exclude         []string `yaml:"exclude"`
	Username        string   `yaml:"username"`
	PasswordFile    string   `yaml:"password_file"`
	TokenFile       string   `yaml:"token_file"`
	IndexTTL        string   `yaml:"index_ttl"`
	FallbackOnError bool     `yaml:"fallback_on_error"`
}

// EffectiveMatch returns Match when non-empty, or ["**"] by default.
func (u PackageUpstream) EffectiveMatch() []string {
	if len(u.Match) == 0 {
		return []string{"**"}
	}
	return append([]string(nil), u.Match...)
}

// ParsedIndexTTL returns the parsed index_ttl duration, or 0 when unset.
func (u PackageUpstream) ParsedIndexTTL() (time.Duration, error) {
	if u.IndexTTL == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(u.IndexTTL)
	if err != nil {
		return 0, fmt.Errorf("invalid index_ttl %q: %w", u.IndexTTL, err)
	}
	if d < 0 {
		return 0, errors.New("index_ttl must not be negative")
	}
	return d, nil
}

// CacheNamespace returns a deterministic cache storage namespace scoped to the
// ecosystem, upstream name, URL, and username so auth domains never share cache
// state while password/token rotations preserve cached artifacts.
func (u PackageUpstream) CacheNamespace(ecosystem string) string {
	normURL := strings.TrimRight(u.URL, "/")
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s", ecosystem, normURL, u.Username)))
	return fmt.Sprintf("pkg-%s-%s-%x", ecosystem, u.Name, sum[:8])
}

// ReadSecretFile reads a secret file, trimming a single trailing newline while
// preserving spaces and rejecting empty files.
func ReadSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	val := string(data)
	if strings.HasSuffix(val, "\n") {
		val = strings.TrimSuffix(strings.TrimSuffix(val, "\n"), "\r")
	}
	if val == "" {
		return "", errors.New("secret file is empty")
	}
	return val, nil
}

func (p *PackagesConfig) resolvePaths(baseDir string) {
	if p == nil {
		return
	}
	p.Go.resolvePaths(baseDir)
	p.NPM.resolvePaths(baseDir)
	p.PyPI.resolvePaths(baseDir)
	p.Cargo.resolvePaths(baseDir)
	p.NuGet.resolvePaths(baseDir)
	p.Composer.resolvePaths(baseDir)
	p.Maven.resolvePaths(baseDir)
	p.RubyGems.resolvePaths(baseDir)
	if p.APT != nil && p.APT.SigningKeyFile != "" && !filepath.IsAbs(p.APT.SigningKeyFile) {
		p.APT.SigningKeyFile = filepath.Join(baseDir, p.APT.SigningKeyFile)
	}
}

func (e *PackageEcosystemConfig) resolvePaths(baseDir string) {
	if e == nil {
		return
	}
	for i := range e.Upstreams {
		u := &e.Upstreams[i]
		if u.PasswordFile != "" && !filepath.IsAbs(u.PasswordFile) {
			u.PasswordFile = filepath.Join(baseDir, u.PasswordFile)
		}
		if u.TokenFile != "" && !filepath.IsAbs(u.TokenFile) {
			u.TokenFile = filepath.Join(baseDir, u.TokenFile)
		}
	}
}

// Validate checks all configured package ecosystems.
func (p PackagesConfig) Validate() error {
	if p.Go != nil {
		if err := p.Go.Validate(); err != nil {
			return fmt.Errorf("go: %w", err)
		}
	}
	if p.NPM != nil {
		if err := p.NPM.Validate(); err != nil {
			return fmt.Errorf("npm: %w", err)
		}
	}
	if p.PyPI != nil {
		if err := p.PyPI.Validate(); err != nil {
			return fmt.Errorf("pypi: %w", err)
		}
	}
	if p.Cargo != nil {
		if err := p.Cargo.Validate(); err != nil {
			return fmt.Errorf("cargo: %w", err)
		}
	}
	if p.NuGet != nil {
		if err := p.NuGet.Validate(); err != nil {
			return fmt.Errorf("nuget: %w", err)
		}
	}
	if p.Composer != nil {
		if err := p.Composer.Validate(); err != nil {
			return fmt.Errorf("composer: %w", err)
		}
	}
	if p.Maven != nil {
		if err := p.Maven.Validate(); err != nil {
			return fmt.Errorf("maven: %w", err)
		}
	}
	if p.RubyGems != nil {
		if err := p.RubyGems.Validate(); err != nil {
			return fmt.Errorf("rubygems: %w", err)
		}
	}
	if p.APT != nil && p.APT.SigningKeyFile != "" && strings.TrimSpace(p.APT.SigningKeyFile) == "" {
		return errors.New("apt: signing_key_file must not be whitespace")
	}
	return nil
}

// Validate checks one ecosystem's upstream definitions.
func (e PackageEcosystemConfig) Validate() error {
	names := make(map[string]bool, len(e.Upstreams))
	for i, u := range e.Upstreams {
		label := fmt.Sprintf("upstreams[%d]", i)
		if !validName.MatchString(u.Name) || names[u.Name] {
			return fmt.Errorf("%s: name must be unique and match %s", label, validName)
		}
		names[u.Name] = true
		if err := validateUpstreamURL(u.URL); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if (u.Username == "") != (u.PasswordFile == "") {
			return fmt.Errorf("%s: username and password_file must be provided together", label)
		}
		if u.TokenFile != "" && (u.Username != "" || u.PasswordFile != "") {
			return fmt.Errorf("%s: token_file cannot be combined with username/password_file", label)
		}
		for _, pattern := range u.Match {
			if err := ValidateRepositoryPattern(pattern); err != nil {
				return fmt.Errorf("%s: invalid match glob %q: %w", label, pattern, err)
			}
		}
		for _, pattern := range u.Exclude {
			if err := ValidateRepositoryPattern(pattern); err != nil {
				return fmt.Errorf("%s: invalid exclude glob %q: %w", label, pattern, err)
			}
		}
		if _, err := u.ParsedIndexTTL(); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
	}
	return nil
}

func validateUpstreamURL(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("url must be a non-empty http or https URL without surrounding whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("invalid url %q: must be an http or https URL with a host and no credentials, query, or fragment", raw)
	}
	return nil
}
