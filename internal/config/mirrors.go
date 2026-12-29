package config

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/mirror"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci/ociclient"
	"github.com/ohseeeye/oci/pkg/ociauth"
	"github.com/ohseeeye/oci/pkg/ociref"
)

// MirrorsConfig configures proactive scheduled mirroring into local storage
// (independent of lazy pull-through upstreams).
type MirrorsConfig struct {
	OCI []OCIMirrorConfig `yaml:"oci"`
}

// OCIMirrorConfig defines one upstream OCI registry to mirror periodically.
type OCIMirrorConfig struct {
	Name             string               `yaml:"name"`
	Host             string               `yaml:"host"`
	Username         string               `yaml:"username"`
	PasswordFile     string               `yaml:"password_file"`
	Insecure         bool                 `yaml:"insecure"`
	Interval         string               `yaml:"interval"`
	Concurrency      int                  `yaml:"concurrency"`
	IncludeReferrers bool                 `yaml:"include_referrers"`
	Repos            []OCIMirrorRepoEntry `yaml:"repos"`
}

// OCIMirrorRepoEntry selects one repository and optional tag filters to mirror.
type OCIMirrorRepoEntry struct {
	Src         string   `yaml:"src"`
	Dst         string   `yaml:"dst"`
	Tags        []string `yaml:"tags"`
	ExcludeTags []string `yaml:"exclude_tags"`
	Prune       bool     `yaml:"prune"`
}

// EffectiveDst returns Dst when set, or Src otherwise.
func (r OCIMirrorRepoEntry) EffectiveDst() string {
	if r.Dst != "" {
		return r.Dst
	}
	return r.Src
}

// ParsedInterval returns the configured sync interval, defaulting to [mirror.DefaultMirrorInterval].
func (m OCIMirrorConfig) ParsedInterval() (time.Duration, error) {
	if m.Interval == "" {
		return mirror.DefaultMirrorInterval, nil
	}
	d, err := time.ParseDuration(m.Interval)
	if err != nil {
		return 0, fmt.Errorf("invalid interval %q: %w", m.Interval, err)
	}
	if d <= 0 {
		return 0, errors.New("interval must be positive")
	}
	return d, nil
}

func (m *MirrorsConfig) resolvePaths(baseDir string) {
	if m == nil {
		return
	}
	for i := range m.OCI {
		if m.OCI[i].PasswordFile != "" && !filepath.IsAbs(m.OCI[i].PasswordFile) {
			m.OCI[i].PasswordFile = filepath.Join(baseDir, m.OCI[i].PasswordFile)
		}
	}
}

// Validate checks all configured mirror definitions.
func (m MirrorsConfig) Validate() error {
	names := make(map[string]bool, len(m.OCI))
	dstOwners := make(map[string]string)
	for i, target := range m.OCI {
		label := fmt.Sprintf("oci[%d]", i)
		if !validName.MatchString(target.Name) || names[target.Name] {
			return fmt.Errorf("%s: name must be unique and match %s", label, validName)
		}
		names[target.Name] = true
		parsed, err := url.Parse("https://" + target.Host)
		if err != nil || target.Host == "" || strings.TrimSpace(target.Host) != target.Host || parsed.Host != target.Host || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("%s: host must be a hostname or host:port, without a scheme or path", label)
		}
		if (target.Username == "") != (target.PasswordFile == "") {
			return fmt.Errorf("%s: username and password_file must be provided together", label)
		}
		if _, err := target.ParsedInterval(); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if target.Concurrency < 0 || target.Concurrency > 32 {
			return fmt.Errorf("%s: concurrency must be between 0 and 32", label)
		}
		if len(target.Repos) == 0 {
			return fmt.Errorf("%s: repos must contain at least one repository", label)
		}
		for j, r := range target.Repos {
			rLabel := fmt.Sprintf("%s.repos[%d]", label, j)
			if !ociref.IsValidRepository(r.Src) || len(r.Src) > 255 {
				return fmt.Errorf("%s: invalid src repository %q", rLabel, r.Src)
			}
			dst := r.EffectiveDst()
			if !ociref.IsValidRepository(dst) || len(dst) > 255 || storage.IsInternalRepo(dst) {
				return fmt.Errorf("%s: invalid dst repository %q", rLabel, dst)
			}
			if prev, dup := dstOwners[dst]; dup {
				return fmt.Errorf("%s: duplicate destination repository %q (already targeted by %q)", rLabel, dst, prev)
			}
			dstOwners[dst] = target.Name
			for _, pat := range r.Tags {
				if pat == "" {
					return fmt.Errorf("%s: tag pattern must not be empty", rLabel)
				}
				if _, err := path.Match(pat, "v1.0.0"); err != nil {
					return fmt.Errorf("%s: invalid tag glob %q: %w", rLabel, pat, err)
				}
			}
			for _, pat := range r.ExcludeTags {
				if pat == "" {
					return fmt.Errorf("%s: exclude_tags pattern must not be empty", rLabel)
				}
				if _, err := path.Match(pat, "v1.0.0"); err != nil {
					return fmt.Errorf("%s: invalid exclude_tags glob %q: %w", rLabel, pat, err)
				}
			}
		}
	}
	return nil
}

// BuildOCIMirrors constructs live [mirror.OCITarget] instances with configured
// [ociclient.Registry] sources (reading password files if present).
func (cfg Config) BuildOCIMirrors() ([]mirror.OCITarget, error) {
	if cfg.Mirrors == nil || len(cfg.Mirrors.OCI) == 0 {
		return nil, nil
	}
	targets := make([]mirror.OCITarget, 0, len(cfg.Mirrors.OCI))
	for _, m := range cfg.Mirrors.OCI {
		var credentials ociauth.Config
		if m.PasswordFile != "" {
			password, err := ReadSecretFile(m.PasswordFile)
			if err != nil {
				return nil, fmt.Errorf("mirror %s: read password file: %w", m.Name, err)
			}
			credentials = hostCredentials{
				host:  m.Host,
				entry: ociauth.ConfigEntry{Username: m.Username, Password: password},
			}
		}
		client, err := ociclient.New(m.Host, &ociclient.Options{
			Insecure: m.Insecure,
			Transport: ociauth.NewStdTransport(ociauth.StdTransportParams{
				Config: credentials,
			}),
		})
		if err != nil {
			return nil, fmt.Errorf("mirror %s: %w", m.Name, err)
		}
		interval, err := m.ParsedInterval()
		if err != nil {
			return nil, fmt.Errorf("mirror %s: %w", m.Name, err)
		}
		repos := make([]mirror.OCIRepoSpec, 0, len(m.Repos))
		for _, r := range m.Repos {
			repos = append(repos, mirror.OCIRepoSpec{
				Src:         r.Src,
				Dst:         r.EffectiveDst(),
				Tags:        append([]string(nil), r.Tags...),
				ExcludeTags: append([]string(nil), r.ExcludeTags...),
				Prune:       r.Prune,
			})
		}
		targets = append(targets, mirror.OCITarget{
			Name:             m.Name,
			Host:             m.Host,
			Interval:         interval,
			Concurrency:      m.Concurrency,
			IncludeReferrers: m.IncludeReferrers,
			Source:           client,
			Repos:            repos,
		})
	}
	return targets, nil
}
