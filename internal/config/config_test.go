package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/pkg/ociauth"
)

func writeFile(t *testing.T, filename, contents string) {
	t.Helper()
	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialsStayScopedToUpstream(t *testing.T) {
	credentials := hostCredentials{host: "registry.example", entry: ociauth.ConfigEntry{Username: "reader", Password: "secret"}}
	entry, err := credentials.EntryForRegistry("registry.example")
	if err != nil || entry.Username != "reader" || entry.Password != "secret" {
		t.Fatal("upstream credentials missing")
	}
	entry, err = credentials.EntryForRegistry("other.example")
	if err != nil || entry != (ociauth.ConfigEntry{}) {
		t.Fatal("credentials leaked to another registry host")
	}
}

func TestLoadDefaults(t *testing.T) {
	for _, input := range []string{"", "# empty\n", "{}", "version: 1\nupstreams: []"} {
		filename := filepath.Join(t.TempDir(), "registry.yaml")
		writeFile(t, filename, input)
		cfg, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		local := ocimem.New()
		registry, err := cfg.Wrap(local, nil)
		if err != nil || registry != local {
			t.Fatalf("empty config changed the local registry: %v", err)
		}
	}
	cfg, err := Load("")
	if err != nil || cfg.Version != 1 || len(cfg.Upstreams) != 0 {
		t.Fatalf("no-config defaults: %+v, %v", cfg, err)
	}
}

func TestLoadValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"version", "version: 2"},
		{"unknown field", "upstreems: []"},
		{"multiple documents", "version: 1\n---\nversion: 1"},
		{"duplicate key", "version: 1\nversion: 1"},
		{"both storage drivers", "storage:\n  sqlite: {}\n  memory: {}"},
		{"sqlite and s3 storage", "storage:\n  sqlite: {}\n  s3:\n    bucket: reg"},
		{"memory and s3 storage", "storage:\n  memory: {}\n  s3:\n    bucket: reg"},
		{"whitespace sqlite dir", "storage:\n  sqlite:\n    dir: '   '"},
		{"both server listeners", "server:\n  http: {}\n  tailscale: {}"},
		{"invalid shutdown timeout", "server:\n  shutdown_timeout: nope"},
		{"non-positive shutdown timeout", "server:\n  shutdown_timeout: 0s"},
		{"invalid http listen", "server:\n  http:\n    listen: '5000'"},
		{"invalid http listen whitespace", "server:\n  http:\n    listen: ' 127.0.0.1:5000'"},
		{"missing name", "upstreams: [{host: example.com, match: ['**']}]"},
		{"bad name", "upstreams: [{name: ../escape, host: example.com, match: ['**']}]"},
		{"duplicate names", "upstreams: [{name: same, host: a.example, match: ['a/**']}, {name: same, host: b.example, match: ['b/**']}]"},
		{"missing host", "upstreams: [{name: test, match: ['**']}]"},
		{"URL host", "upstreams: [{name: test, host: 'https://example.com', match: ['**']}]"},
		{"host path", "upstreams: [{name: test, host: example.com/team, match: ['**']}]"},
		{"host credentials", "upstreams: [{name: test, host: 'user:pass@example.com', match: ['**']}]"},
		{"host query", "upstreams: [{name: test, host: 'example.com?x=y', match: ['**']}]"},
		{"missing matches", "upstreams: [{name: test, host: example.com}]"},
		{"bad glob", "upstreams: [{name: test, host: example.com, match: ['[']}]"},
		{"embedded globstar", "upstreams: [{name: test, host: example.com, match: ['team/**/image']}]"},
		{"brace alternatives", "upstreams: [{name: test, host: example.com, match: ['{team,library}/**']}]"},
		{"username only", "upstreams: [{name: test, host: example.com, match: ['**'], username: reader}]"},
		{"password file only", "upstreams: [{name: test, host: example.com, match: ['**'], password_file: secret}]"},
		{"inline password", "upstreams: [{name: test, host: example.com, match: ['**'], password: secret}]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "registry.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}

func TestRelativePasswordFileAndFailures(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "registry.yaml")
	writeFile(t, filename, "upstreams: [{name: test, host: example.com, match: ['**'], username: reader, password_file: secret}]")
	cfg, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams[0].PasswordFile != filepath.Join(dir, "secret") {
		t.Fatal("password path was not resolved relative to config")
	}
	for _, contents := range []string{"", "\n"} {
		writeFile(t, filepath.Join(dir, "secret"), contents)
		_, err := cfg.Wrap(ocimem.New(), nil)
		if err == nil || !strings.Contains(err.Error(), "password file is empty") {
			t.Fatalf("empty secret: %v", err)
		}
	}
	cfg.Upstreams[0].PasswordFile = filepath.Join(dir, "missing")
	if _, err := cfg.Wrap(ocimem.New(), nil); err == nil {
		t.Fatal("accepted missing secret file")
	}
}

func TestLoadStorageAndServerSections(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "tailscale.yaml")
	writeFile(t, filename, `
version: 1
storage:
  memory: {}
server:
  shutdown_timeout: 45s
  tailscale:
    hostname: oci-reg
    state_dir: /data/tsnet
    auth_key_file: secrets/ts-authkey
    control_url: https://headscale.example.com
    ephemeral: true
    tls: false
    listen: ":8080"
auth:
  tailscale:
    capability: example.com/cap/registry
`)
	cfg, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage == nil || cfg.Storage.Memory == nil || cfg.Storage.SQLite != nil {
		t.Fatalf("unexpected storage: %+v", cfg.Storage)
	}
	timeout, err := cfg.Server.ParsedShutdownTimeout()
	if err != nil || timeout != 45*time.Second {
		t.Fatalf("shutdown_timeout = %v, %v; want 45s", timeout, err)
	}
	if cfg.Server == nil || cfg.Server.Tailscale == nil {
		t.Fatal("expected server.tailscale config")
	}
	ts := cfg.Server.Tailscale
	if ts.Hostname != "oci-reg" || ts.StateDir != "/data/tsnet" || ts.ControlURL != "https://headscale.example.com" || !ts.Ephemeral || ts.TLS == nil || *ts.TLS || ts.Listen != ":8080" {
		t.Fatalf("unexpected tailscale server config: %+v", ts)
	}
	wantKeyFile := filepath.Join(dir, "secrets", "ts-authkey")
	if ts.AuthKeyFile != wantKeyFile {
		t.Fatalf("auth_key_file = %q; want %q", ts.AuthKeyFile, wantKeyFile)
	}
	if cfg.Auth == nil || cfg.Auth.Tailscale == nil || cfg.Auth.Tailscale.Capability != "example.com/cap/registry" {
		t.Fatalf("unexpected auth config: %+v", cfg.Auth)
	}
}

func TestTailscaleConfigValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"unknown tailscale server field", "server:\n  tailscale:\n    bogus: true"},
		{"invalid control url scheme", "server:\n  tailscale:\n    control_url: ftp://headscale.example.com"},
		{"invalid control url no host", "server:\n  tailscale:\n    control_url: https://"},
		{"invalid control url bare host", "server:\n  tailscale:\n    control_url: headscale.example.com"},
		{"invalid listen no port", "server:\n  tailscale:\n    listen: '443'"},
		{"invalid listen empty port", "server:\n  tailscale:\n    listen: '127.0.0.1:'"},
		{"invalid hostname slash", "server:\n  tailscale:\n    hostname: bad/name"},
		{"tailscale auth without tailscale server", "auth:\n  tailscale: {}"},
		{"tailscale auth with http server", "server:\n  http:\n    listen: ':5000'\nauth:\n  tailscale: {}"},
		{"invalid capability no cap", "server:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: ohseeeye.dev/cairn"},
		{"invalid capability no dot", "server:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: localhost/cap/cairn"},
		{"invalid capability scheme", "server:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: https://ohseeeye.dev/cap/cairn"},
		{"invalid capability empty name", "server:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: ohseeeye.dev/cap/"},
		{"invalid capability trailing slash", "server:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: ohseeeye.dev/cap/cairn/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "tailscale.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatal("accepted invalid tailscale configuration")
			}
		})
	}
}
