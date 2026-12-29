package config

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPackagesConfigLoadAndDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cairn.yaml")
	writeFile(t, cfgPath, `version: 1
packages:
  go:
    upstreams:
      - name: corp
        url: https://goproxy.corp.internal/proxy
        match: ["git.corp.internal/**"]
        username: reader
        password_file: secrets/corp-pass
        index_ttl: 2m
      - name: golang
        url: https://proxy.golang.org
        exclude: ["example.com/private/**"]
        token_file: secrets/proxy-token
        index_ttl: 5m
        fallback_on_error: true
  npm:
    upstreams:
      - name: npmjs
        url: https://registry.npmjs.org
        exclude: ["@mycorp/**"]
        index_ttl: 5m
        fallback_on_error: true
  pypi:
    upstreams:
      - name: pypi
        url: https://pypi.org/simple
        exclude: ["mycorp-*"]
        index_ttl: 5m
        fallback_on_error: true
  cargo:
    upstreams:
      - name: cratesio
        url: https://index.crates.io
        exclude: ["mycorp-*"]
        index_ttl: 5m
        fallback_on_error: true
  nuget:
    upstreams:
      - name: nugetorg
        url: https://api.nuget.org/v3/index.json
        exclude: ["MyCorp.*"]
        index_ttl: 5m
        fallback_on_error: true
`)

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Packages == nil || cfg.Packages.Go == nil || cfg.Packages.NPM == nil || cfg.Packages.PyPI == nil || cfg.Packages.Cargo == nil || cfg.Packages.NuGet == nil {
		t.Fatal("expected go, npm, pypi, cargo, and nuget packages config")
	}
	if !cfg.Packages.NPM.IsEnabled() || len(cfg.Packages.NPM.Upstreams) != 1 || cfg.Packages.NPM.Upstreams[0].Name != "npmjs" {
		t.Fatalf("unexpected packages.npm config: %+v", cfg.Packages.NPM)
	}
	if !cfg.Packages.PyPI.IsEnabled() || len(cfg.Packages.PyPI.Upstreams) != 1 || cfg.Packages.PyPI.Upstreams[0].Name != "pypi" {
		t.Fatalf("unexpected packages.pypi config: %+v", cfg.Packages.PyPI)
	}
	if !cfg.Packages.Cargo.IsEnabled() || len(cfg.Packages.Cargo.Upstreams) != 1 || cfg.Packages.Cargo.Upstreams[0].Name != "cratesio" {
		t.Fatalf("unexpected packages.cargo config: %+v", cfg.Packages.Cargo)
	}
	if !cfg.Packages.NuGet.IsEnabled() || len(cfg.Packages.NuGet.Upstreams) != 1 || cfg.Packages.NuGet.Upstreams[0].Name != "nugetorg" {
		t.Fatalf("unexpected packages.nuget config: %+v", cfg.Packages.NuGet)
	}
	if !cfg.Packages.Go.IsEnabled() {
		t.Fatal("expected packages.go to default to enabled=true")
	}
	if len(cfg.Packages.Go.Upstreams) != 2 {
		t.Fatalf("len(upstreams) = %d; want 2", len(cfg.Packages.Go.Upstreams))
	}

	u0 := cfg.Packages.Go.Upstreams[0]
	if u0.PasswordFile != filepath.Join(dir, "secrets", "corp-pass") {
		t.Fatalf("password_file = %q", u0.PasswordFile)
	}
	ttl0, err := u0.ParsedIndexTTL()
	if err != nil || ttl0 != 2*time.Minute {
		t.Fatalf("index_ttl = %v, %v; want 2m", ttl0, err)
	}

	u1 := cfg.Packages.Go.Upstreams[1]
	if u1.TokenFile != filepath.Join(dir, "secrets", "proxy-token") {
		t.Fatalf("token_file = %q", u1.TokenFile)
	}
	if !slices.Equal(u1.EffectiveMatch(), []string{"**"}) {
		t.Fatalf("EffectiveMatch = %v; want [**]", u1.EffectiveMatch())
	}
	if !u1.FallbackOnError {
		t.Fatal("expected fallback_on_error=true")
	}
	if ns := u1.CacheNamespace("go"); ns == "" || ns == u0.CacheNamespace("go") {
		t.Fatalf("unexpected cache namespaces: %q vs %q", ns, u0.CacheNamespace("go"))
	}
}

func TestPackagesConfigValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{"duplicate upstream names", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example}\n      - {name: a, url: https://b.example}\n"},
		{"invalid upstream name", "packages:\n  go:\n    upstreams:\n      - {name: ../bad, url: https://a.example}\n"},
		{"missing url", "packages:\n  go:\n    upstreams:\n      - {name: a}\n"},
		{"bad url scheme", "packages:\n  go:\n    upstreams:\n      - {name: a, url: ftp://a.example}\n"},
		{"url with credentials", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://user:pass@a.example}\n"},
		{"url with query", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example?x=1}\n"},
		{"username without password_file", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example, username: reader}\n"},
		{"token and username conflict", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example, username: reader, password_file: p, token_file: t}\n"},
		{"invalid match glob", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example, match: ['[']}\n"},
		{"invalid exclude glob", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example, exclude: ['team/**/bad']}\n"},
		{"invalid index_ttl", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example, index_ttl: nope}\n"},
		{"negative index_ttl", "packages:\n  go:\n    upstreams:\n      - {name: a, url: https://a.example, index_ttl: -1s}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "cairn.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatalf("Load accepted invalid packages config %q", tt.name)
			}
		})
	}
}
