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
		{"negative upstream tag ttl", "upstreams: [{name: test, host: example.com, match: ['**'], tag_ttl: '-5s'}]"},
		{"invalid upstream tag ttl", "upstreams: [{name: test, host: example.com, match: ['**'], tag_ttl: 'soon'}]"},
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
tailscale:
  hostname: oci-reg
  state_dir: /data/tsnet
  auth_key_file: secrets/ts-authkey
  control_url: https://headscale.example.com
  ephemeral: true
storage:
  memory: {}
server:
  shutdown_timeout: 45s
  tailscale:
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
	if cfg.Tailscale == nil || cfg.Server == nil || cfg.Server.Tailscale == nil {
		t.Fatal("expected tailscale and server.tailscale config")
	}
	ts := cfg.Tailscale
	tsSrv := cfg.Server.Tailscale
	if ts.Hostname != "oci-reg" || ts.StateDir != "/data/tsnet" || ts.ControlURL != "https://headscale.example.com" || !ts.Ephemeral {
		t.Fatalf("unexpected tailscale node config: %+v", ts)
	}
	if tsSrv.TLS == nil || *tsSrv.TLS || tsSrv.Listen != ":8080" {
		t.Fatalf("unexpected tailscale server config: %+v", tsSrv)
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
		{"tailscale without consumer", "tailscale:\n  hostname: cairn"},
		{"server.tailscale without top-level tailscale", "server:\n  tailscale: {}"},
		{"unknown tailscale field", "tailscale:\n  bogus: true\nserver:\n  tailscale: {}"},
		{"unknown server.tailscale field", "tailscale: {}\nserver:\n  tailscale:\n    hostname: old-location"},
		{"invalid control url scheme", "tailscale:\n  control_url: ftp://headscale.example.com\nserver:\n  tailscale: {}"},
		{"invalid control url no host", "tailscale:\n  control_url: https://\nserver:\n  tailscale: {}"},
		{"invalid control url bare host", "tailscale:\n  control_url: headscale.example.com\nserver:\n  tailscale: {}"},
		{"whitespace state_dir", "tailscale:\n  state_dir: '   '\nserver:\n  tailscale: {}"},
		{"invalid listen no port", "tailscale: {}\nserver:\n  tailscale:\n    listen: '443'"},
		{"invalid listen empty port", "tailscale: {}\nserver:\n  tailscale:\n    listen: '127.0.0.1:'"},
		{"invalid hostname slash", "tailscale:\n  hostname: bad/name\nserver:\n  tailscale: {}"},
		{"tailscale auth without tailscale server", "auth:\n  tailscale: {}"},
		{"tailscale auth with http server", "tailscale: {}\nserver:\n  http:\n    listen: ':5000'\nauth:\n  tailscale: {}\nsync:\n  role: primary"},
		{"invalid capability no cap", "tailscale: {}\nserver:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: ohseeeye.dev/cairn"},
		{"invalid capability no dot", "tailscale: {}\nserver:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: localhost/cap/cairn"},
		{"invalid capability scheme", "tailscale: {}\nserver:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: https://ohseeeye.dev/cap/cairn"},
		{"invalid capability empty name", "tailscale: {}\nserver:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: ohseeeye.dev/cap/"},
		{"invalid capability trailing slash", "tailscale: {}\nserver:\n  tailscale: {}\nauth:\n  tailscale:\n    capability: ohseeeye.dev/cap/cairn/"},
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

func TestLoadSyncConfigs(t *testing.T) {
	t.Run("primary with http client server", func(t *testing.T) {
		filename := filepath.Join(t.TempDir(), "primary.yaml")
		writeFile(t, filename, `
version: 1
tailscale:
  hostname: cairn-us-east
server:
  http:
    listen: 0.0.0.0:5000
sync:
  role: primary
  tailscale:
    listen: ":9091"
    capability: example.com/cap/sync
`)
		cfg, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		listen, useTLS, capKey := cfg.Sync.ResolvedPrimaryListen()
		if listen != ":9091" || useTLS || capKey != "example.com/cap/sync" {
			t.Fatalf("unexpected primary sync settings: listen=%q tls=%t cap=%q", listen, useTLS, capKey)
		}
	})

	t.Run("primary with tailscale client server", func(t *testing.T) {
		filename := filepath.Join(t.TempDir(), "primary-ts.yaml")
		writeFile(t, filename, `
version: 1
tailscale:
  hostname: cairn-us-east
server:
  tailscale: {}
auth:
  tailscale: {}
sync:
  role: primary
`)
		cfg, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		listen, useTLS, capKey := cfg.Sync.ResolvedPrimaryListen()
		if listen != DefaultSyncListen || useTLS || capKey != DefaultSyncCapability {
			t.Fatalf("unexpected default primary sync settings: listen=%q tls=%t cap=%q", listen, useTLS, capKey)
		}
	})

	t.Run("edge with tag discovery", func(t *testing.T) {
		filename := filepath.Join(t.TempDir(), "edge.yaml")
		writeFile(t, filename, `
version: 1
tailscale:
  hostname: cairn-eu-west
  ephemeral: true
server:
  http:
    listen: 0.0.0.0:5000
sync:
  role: edge
  primary:
    tag: tag:cairn-primary
    port: 9095
  tag_ttl: 30s
  fallback_tags_on_error: true
`)
		cfg, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		tag, host, port := cfg.Sync.Primary.ResolvedPrimaryTarget()
		ttl, err := cfg.Sync.ParsedTagTTL()
		if err != nil || tag != "tag:cairn-primary" || host != "" || port != 9095 || ttl != 30*time.Second || !cfg.Sync.FallbackTagsOnError {
			t.Fatalf("unexpected edge sync settings: tag=%q host=%q port=%d ttl=%v err=%v", tag, host, port, ttl, err)
		}
	})

	t.Run("edge with static host", func(t *testing.T) {
		filename := filepath.Join(t.TempDir(), "edge-host.yaml")
		writeFile(t, filename, `
version: 1
tailscale:
  hostname: cairn-eu-west
sync:
  role: edge
  primary:
    host: cairn-primary.tailnet.ts.net
`)
		cfg, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		tag, host, port := cfg.Sync.Primary.ResolvedPrimaryTarget()
		if tag != "" || host != "cairn-primary.tailnet.ts.net:9090" || port != DefaultSyncPort {
			t.Fatalf("unexpected static primary target: tag=%q host=%q port=%d", tag, host, port)
		}
	})
}

func TestSyncConfigValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"sync without tailscale", "sync:\n  role: primary"},
		{"invalid role", "tailscale: {}\nsync:\n  role: peer"},
		{"primary with edge fields", "tailscale: {}\nsync:\n  role: primary\n  tag_ttl: 10s"},
		{"primary with primary target", "tailscale: {}\nsync:\n  role: primary\n  primary:\n    tag: tag:cairn-primary"},
		{"primary invalid listen", "tailscale: {}\nsync:\n  role: primary\n  tailscale:\n    listen: '9090'"},
		{"primary invalid capability", "tailscale: {}\nsync:\n  role: primary\n  tailscale:\n    capability: bad"},
		{"primary port collision with server.tailscale", "tailscale: {}\nserver:\n  tailscale:\n    listen: ':9090'\nsync:\n  role: primary"},
		{"edge without primary", "tailscale: {}\nsync:\n  role: edge"},
		{"edge with sync.tailscale", "tailscale: {}\nsync:\n  role: edge\n  tailscale: {}\n  primary:\n    tag: tag:cairn-primary"},
		{"edge with upstreams", "tailscale: {}\nupstreams: [{name: dh, host: registry-1.docker.io, match: ['**']}]\nsync:\n  role: edge\n  primary:\n    tag: tag:cairn-primary"},
		{"edge with both tag and host", "tailscale: {}\nsync:\n  role: edge\n  primary:\n    tag: tag:cairn-primary\n    host: primary.ts.net"},
		{"edge with neither tag nor host", "tailscale: {}\nsync:\n  role: edge\n  primary: {}"},
		{"edge invalid tag", "tailscale: {}\nsync:\n  role: edge\n  primary:\n    tag: cairn-primary"},
		{"edge invalid host scheme", "tailscale: {}\nsync:\n  role: edge\n  primary:\n    host: http://primary.ts.net"},
		{"edge host with port and explicit port", "tailscale: {}\nsync:\n  role: edge\n  primary:\n    host: primary.ts.net:9090\n    port: 9090"},
		{"edge invalid port", "tailscale: {}\nsync:\n  role: edge\n  primary:\n    tag: tag:cairn-primary\n    port: 70000"},
		{"edge negative tag_ttl", "tailscale: {}\nsync:\n  role: edge\n  primary:\n    tag: tag:cairn-primary\n  tag_ttl: -5s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "sync.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatal("accepted invalid sync configuration")
			}
		})
	}
}
