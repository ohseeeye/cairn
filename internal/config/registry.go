package config

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"strings"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociclient"
	"github.com/ohseeeye/oci/ocimiddleware"
	"github.com/ohseeeye/oci/pkg/ociauth"
)

// CacheFactory creates a dedicated sparse-capable backend for each upstream.
// The caller owns the returned backends and closes them after requests drain.
type CacheFactory func(namespace string) (oci.Registry, error)

type hostCredentials struct {
	host  string
	entry ociauth.ConfigEntry
}

func (c hostCredentials) EntryForRegistry(host string) (ociauth.ConfigEntry, error) {
	if host == c.host {
		return c.entry, nil
	}
	return ociauth.ConfigEntry{}, nil
}

func openOCIClient(label, host, username, passwordFile string, insecure bool) (oci.Registry, error) {
	var credentials ociauth.Config
	if passwordFile != "" {
		password, err := ReadSecretFile(passwordFile)
		if err != nil {
			if strings.Contains(err.Error(), "secret file is empty") {
				return nil, fmt.Errorf("%s: password file is empty", label)
			}
			return nil, fmt.Errorf("%s: read password file: %w", label, err)
		}
		credentials = hostCredentials{host: host, entry: ociauth.ConfigEntry{Username: username, Password: password}}
	}
	client, err := ociclient.New(host, &ociclient.Options{
		Insecure: insecure,
		Transport: ociauth.NewStdTransport(ociauth.StdTransportParams{
			Config: credentials,
		}),
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	return client, nil
}

// Wrap routes repositories to the first matching upstream's read-only cache,
// falling back to the writable local registry. With no upstreams it returns
// local unchanged, preserving its optional capabilities.
func (cfg Config) Wrap(local oci.Registry, newCache CacheFactory) (oci.Registry, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.Upstreams) == 0 {
		return local, nil
	}
	type route struct {
		patterns []string
		registry oci.Registry
	}
	routes := make([]route, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		client, err := openOCIClient("upstream "+u.Name, u.Host, u.Username, u.PasswordFile, u.Insecure)
		if err != nil {
			return nil, err
		}
		// Host/account changes must not reuse another authorization domain's
		// cached content. Password rotations keep the existing cache.
		identity := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%t", u.Host, u.Username, u.Insecure)))
		cache, err := newCache(fmt.Sprintf("%s-%x", u.Name, identity))
		if err != nil {
			return nil, fmt.Errorf("upstream %s: open cache: %w", u.Name, err)
		}
		cached, err := ocimiddleware.Cache(client, cache, &ocimiddleware.CacheOptions{
			CacheTags:           u.CacheTags,
			FallbackTagsOnError: u.FallbackTagsOnError,
			OnError: func(err error) {
				slog.Warn("upstream cache", "upstream", u.Name, "error", err)
			},
		})
		if err != nil {
			return nil, fmt.Errorf("upstream %s: configure cache: %w", u.Name, err)
		}
		routes = append(routes, route{patterns: append([]string(nil), u.Match...), registry: ocimiddleware.ReadOnly(cached)})
	}
	mirrored := make(map[string]bool)
	if cfg.Mirrors != nil {
		for _, m := range cfg.Mirrors.OCI {
			for _, r := range m.Repos {
				mirrored[r.EffectiveDst()] = true
			}
		}
	}
	return ocimiddleware.Selector(func(repo string) oci.Registry {
		if mirrored[repo] {
			return local
		}
		for _, route := range routes {
			for _, pattern := range route.patterns {
				if MatchRepository(pattern, repo) {
					return route.registry
				}
			}
		}
		return local
	}), nil
}
