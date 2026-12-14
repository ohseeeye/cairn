package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/registry/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func parseTestFlags(t *testing.T, args ...string) (cliFlags, map[string]bool) {
	t.Helper()
	fs := flag.NewFlagSet("registry-tailscale", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	flags, visited, err := parseFlags(fs, args)
	if err != nil {
		t.Fatalf("parseFlags(%v): %v", args, err)
	}
	return flags, visited
}

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveSettingsDefaults(t *testing.T) {
	flags, visited := parseTestFlags(t, "-data", "/var/lib/registry")
	got, err := resolveSettings(flags, visited, nil, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "registry" ||
		got.StateDir != filepath.Join("/var/lib/registry", "tsnet") ||
		got.AuthKey != "" ||
		got.ControlURL != "" ||
		got.Ephemeral ||
		!got.TLS ||
		got.Listen != ":443" ||
		got.Capability != DefaultTailscaleCapability ||
		got.EnforceCapabilities {
		t.Fatalf("unexpected defaults: %+v", got)
	}
}

func TestResolveSettingsYAMLOverridesDefaults(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authkey")
	if err := os.WriteFile(keyPath, []byte("tskey-auth-from-yaml\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	flags, visited := parseTestFlags(t)
	tsCfg := &TailscaleConfig{
		Hostname:            "corp-reg",
		StateDir:            "/data/custom-tsnet",
		AuthKeyFile:         keyPath,
		ControlURL:          "https://headscale.example.com",
		Ephemeral:           true,
		TLS:                 boolPtr(false),
		Capability:          "corp.example/cap/oci",
		EnforceCapabilities: true,
	}

	got, err := resolveSettings(flags, visited, tsCfg, envMap(map[string]string{
		"TS_AUTHKEY": "tskey-auth-from-env",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "corp-reg" ||
		got.StateDir != "/data/custom-tsnet" ||
		got.AuthKey != "tskey-auth-from-yaml" ||
		got.ControlURL != "https://headscale.example.com" ||
		!got.Ephemeral ||
		got.TLS ||
		got.Listen != ":80" ||
		got.Capability != "corp.example/cap/oci" ||
		!got.EnforceCapabilities {
		t.Fatalf("unexpected YAML-resolved settings: %+v", got)
	}
}

func TestResolveSettingsCLIOverridesYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	yamlKeyPath := filepath.Join(dir, "yaml-key")
	cliKeyPath := filepath.Join(dir, "cli-key")
	if err := os.WriteFile(yamlKeyPath, []byte("tskey-from-yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliKeyPath, []byte("tskey-from-cli\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tsCfg := &TailscaleConfig{
		Hostname:            "yaml-host",
		StateDir:            "/yaml/state",
		AuthKeyFile:         yamlKeyPath,
		ControlURL:          "https://yaml.example.com",
		Ephemeral:           true,
		TLS:                 boolPtr(false),
		Listen:              ":5000",
		Capability:          "yaml.example/cap/reg",
		EnforceCapabilities: true,
	}

	flags, visited := parseTestFlags(t,
		"-hostname", "cli-host",
		"-ts-state-dir", "/cli/state",
		"-ts-authkey-file", cliKeyPath,
		"-ts-control-url", "https://cli.example.com",
		"-ts-ephemeral=false",
		"-tls=true",
		"-listen", ":8443",
		"-ts-capability", "cli.example/cap/reg",
		"-ts-enforce-capabilities=false",
	)

	got, err := resolveSettings(flags, visited, tsCfg, envMap(map[string]string{
		"TS_AUTHKEY": "tskey-from-env",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "cli-host" ||
		got.StateDir != "/cli/state" ||
		got.AuthKey != "tskey-from-cli" ||
		got.ControlURL != "https://cli.example.com" ||
		got.Ephemeral ||
		!got.TLS ||
		got.Listen != ":8443" ||
		got.Capability != "cli.example/cap/reg" ||
		got.EnforceCapabilities {
		t.Fatalf("unexpected CLI-overridden settings: %+v", got)
	}
}

func TestResolveSettingsAuthKeyPrecedenceAndErrors(t *testing.T) {
	t.Run("env fallback when no file configured", func(t *testing.T) {
		flags, visited := parseTestFlags(t)
		got, err := resolveSettings(flags, visited, nil, envMap(map[string]string{
			"TS_AUTHKEY": "tskey-auth-env-123",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got.AuthKey != "tskey-auth-env-123" {
			t.Fatalf("AuthKey = %q; want tskey-auth-env-123", got.AuthKey)
		}
	})

	t.Run("explicit empty CLI authkey-file overrides YAML and falls back to env", func(t *testing.T) {
		flags, visited := parseTestFlags(t, "-ts-authkey-file", "")
		tsCfg := &TailscaleConfig{AuthKeyFile: "/nonexistent/yaml-key"}
		got, err := resolveSettings(flags, visited, tsCfg, envMap(map[string]string{
			"TS_AUTHKEY": "tskey-auth-env-override",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got.AuthKey != "tskey-auth-env-override" {
			t.Fatalf("AuthKey = %q; want tskey-auth-env-override", got.AuthKey)
		}
	})

	t.Run("missing auth key file fails", func(t *testing.T) {
		flags, visited := parseTestFlags(t, "-ts-authkey-file", filepath.Join(t.TempDir(), "missing"))
		if _, err := resolveSettings(flags, visited, nil, envMap(nil)); err == nil {
			t.Fatal("expected error for missing auth key file")
		}
	})

	t.Run("empty auth key file fails", func(t *testing.T) {
		for _, contents := range []string{"", "\n", "\r\n", "   \n"} {
			path := filepath.Join(t.TempDir(), "authkey")
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			flags, visited := parseTestFlags(t, "-ts-authkey-file", path)
			_, err := resolveSettings(flags, visited, nil, envMap(nil))
			if err == nil || !strings.Contains(err.Error(), "auth key file is empty") {
				t.Fatalf("contents %q: got err=%v; want empty auth key file error", contents, err)
			}
		}
	})
}

func TestResolveSettingsListenDefaultFollowsTLSFlag(t *testing.T) {
	flags, visited := parseTestFlags(t, "-tls=false")
	got, err := resolveSettings(flags, visited, nil, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.TLS || got.Listen != ":80" {
		t.Fatalf("got tls=%t listen=%q; want false and :80", got.TLS, got.Listen)
	}
}

func TestResolveSettingsRejectsInvalidFlags(t *testing.T) {
	cases := [][]string{
		{"-hostname", ""},
		{"-hostname", "bad/name"},
		{"-ts-state-dir", ""},
		{"-ts-capability", "not-a-capability"},
		{"-ts-control-url", "not-a-url"},
		{"-listen", "443"},
	}
	for _, args := range cases {
		flags, visited := parseTestFlags(t, args...)
		if _, err := resolveSettings(flags, visited, nil, envMap(nil)); err == nil {
			t.Errorf("accepted invalid flags %v", args)
		}
	}
}

func TestLoadTailscaleConfig(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "tailscale.yaml")
	if err := os.WriteFile(filename, []byte(`
version: 1
upstreams:
  - name: mirror
    host: registry.example
    match: ["mirror/**"]
    username: puller
    password_file: secrets/upstream-pass
tailscale:
  hostname: oci-reg
  state_dir: /data/tsnet
  auth_key_file: secrets/ts-authkey
  control_url: https://headscale.example.com
  ephemeral: true
  tls: false
  listen: ":8080"
  capability: example.com/cap/registry
  enforce_capabilities: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(filename)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tailscale == nil {
		t.Fatal("expected tailscale config")
	}
	ts := cfg.Tailscale
	if ts.Hostname != "oci-reg" || ts.StateDir != "/data/tsnet" || ts.ControlURL != "https://headscale.example.com" || !ts.Ephemeral || ts.TLS == nil || *ts.TLS || ts.Listen != ":8080" || ts.Capability != "example.com/cap/registry" || !ts.EnforceCapabilities {
		t.Fatalf("unexpected tailscale config: %+v", ts)
	}
	wantKeyFile := filepath.Join(dir, "secrets", "ts-authkey")
	if ts.AuthKeyFile != wantKeyFile {
		t.Fatalf("auth_key_file = %q; want %q", ts.AuthKeyFile, wantKeyFile)
	}
	wantUpstreamPass := filepath.Join(dir, "secrets", "upstream-pass")
	if len(cfg.Upstreams) != 1 || cfg.Upstreams[0].PasswordFile != wantUpstreamPass {
		t.Fatalf("upstreams = %+v; want password_file %q", cfg.Upstreams, wantUpstreamPass)
	}

	emptyCfg, err := loadConfig("")
	if err != nil || emptyCfg.Version != 1 || emptyCfg.Tailscale != nil {
		t.Fatalf("empty loadConfig: %+v, %v", emptyCfg, err)
	}
}

func TestTailscaleConfigValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"unknown tailscale field", "tailscale:\n  bogus: true"},
		{"unsupported auth section", "version: 1\nauth:\n  basic:\n    htpasswd_file: htpasswd\n"},
		{"invalid capability no cap", "tailscale:\n  capability: ohseeeye.dev/registry"},
		{"invalid capability no dot", "tailscale:\n  capability: localhost/cap/registry"},
		{"invalid capability scheme", "tailscale:\n  capability: https://ohseeeye.dev/cap/registry"},
		{"invalid capability empty name", "tailscale:\n  capability: ohseeeye.dev/cap/"},
		{"invalid capability trailing slash", "tailscale:\n  capability: ohseeeye.dev/cap/registry/"},
		{"invalid control url scheme", "tailscale:\n  control_url: ftp://headscale.example.com"},
		{"invalid control url no host", "tailscale:\n  control_url: https://"},
		{"invalid control url bare host", "tailscale:\n  control_url: headscale.example.com"},
		{"invalid listen no port", "tailscale:\n  listen: '443'"},
		{"invalid listen empty port", "tailscale:\n  listen: '127.0.0.1:'"},
		{"invalid hostname slash", "tailscale:\n  hostname: bad/name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "tailscale.yaml")
			if err := os.WriteFile(filename, []byte(tt.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(filename); err == nil {
				t.Fatal("accepted invalid tailscale configuration")
			}
		})
	}
}

func TestBaseLoadRejectsTailscaleSection(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "tailscale.yaml")
	if err := os.WriteFile(filename, []byte("version: 1\ntailscale:\n  hostname: oci-reg\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(filename); err == nil {
		t.Fatal("base config.Load accepted tailscale section")
	}
}
