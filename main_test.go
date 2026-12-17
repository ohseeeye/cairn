package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

func boolPtr(v bool) *bool { return &v }

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveRuntimeSettingsDefaults(t *testing.T) {
	flags, visited, err := parseServeFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolveRuntimeSettings(flags, visited, config.Config{Version: 1}, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage != "sqlite" ||
		got.DataDir != config.DefaultDataDir ||
		got.HTTPListen != config.DefaultHTTPListen ||
		got.ShutdownTimeout != config.DefaultShutdownTimeout ||
		!got.UIEnabled ||
		!got.UIAllowManage ||
		got.Tailscale != nil ||
		got.EnforceTSCaps {
		t.Fatalf("unexpected defaults: %+v", got)
	}
}

func TestResolveRuntimeSettingsYAMLAndCLIOverrides(t *testing.T) {
	cfg := config.Config{
		Version: 1,
		Storage: &config.StorageConfig{
			SQLite: &config.SQLiteStorageConfig{Dir: "/yaml/data"},
		},
		Server: &config.ServerConfig{
			ShutdownTimeout: "45s",
			HTTP:            &config.HTTPServerConfig{Listen: "0.0.0.0:6000"},
		},
		UI: &config.UIConfig{
			Enabled:     boolPtr(false),
			AllowManage: boolPtr(false),
			SessionTTL:  "12h",
		},
	}

	// YAML takes effect when CLI flags are not set.
	flags, visited, err := parseServeFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolveRuntimeSettings(flags, visited, cfg, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage != "sqlite" || got.DataDir != "/yaml/data" || got.HTTPListen != "0.0.0.0:6000" || got.ShutdownTimeout != 45*time.Second || got.UIEnabled || got.UIAllowManage || got.UISessionTTL != 12*time.Hour {
		t.Fatalf("unexpected YAML settings: %+v", got)
	}

	// Explicit CLI flags override YAML.
	flags, visited, err = parseServeFlags([]string{
		"-storage", "memory",
		"-listen", "127.0.0.1:9000",
		"-shutdown-timeout", "10s",
		"-ui=true",
		"-ui-allow-manage=true",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got, err = resolveRuntimeSettings(flags, visited, cfg, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage != "memory" || got.HTTPListen != "127.0.0.1:9000" || got.ShutdownTimeout != 10*time.Second || !got.UIEnabled || !got.UIAllowManage {
		t.Fatalf("unexpected CLI-overridden settings: %+v", got)
	}
}

func TestResolveRuntimeSettingsTailscale(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authkey")
	if err := os.WriteFile(keyPath, []byte("tskey-from-file\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("sqlite default state dir and capability enforcement", func(t *testing.T) {
		cfg := config.Config{
			Version: 1,
			Storage: &config.StorageConfig{
				SQLite: &config.SQLiteStorageConfig{Dir: "/var/lib/registry"},
			},
			Server: &config.ServerConfig{
				Tailscale: &config.TailscaleServerConfig{
					Hostname:    "corp-reg",
					AuthKeyFile: keyPath,
					ControlURL:  "https://headscale.example.com",
					Ephemeral:   true,
				},
			},
			Auth: &config.AuthConfig{
				Tailscale: &config.TailscaleAuthConfig{},
			},
		}
		flags, visited, err := parseServeFlags(nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		got, err := resolveRuntimeSettings(flags, visited, cfg, envMap(map[string]string{
			"TS_AUTHKEY": "tskey-from-env",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got.Tailscale == nil {
			t.Fatal("expected Tailscale options")
		}
		ts := got.Tailscale
		if ts.Hostname != "corp-reg" ||
			ts.StateDir != filepath.Join("/var/lib/registry", "tsnet") ||
			ts.AuthKey != "tskey-from-file" ||
			ts.ControlURL != "https://headscale.example.com" ||
			!ts.Ephemeral ||
			!ts.TLS ||
			ts.Listen != ":443" {
			t.Fatalf("unexpected tailscale options: %+v", ts)
		}
		if !got.EnforceTSCaps || got.TailscaleCapKey != config.DefaultTailscaleCapability {
			t.Fatalf("unexpected tailscale auth settings: enforce=%t cap=%q", got.EnforceTSCaps, got.TailscaleCapKey)
		}
	})

	t.Run("memory storage defaults tsnet state dir and plain HTTP port", func(t *testing.T) {
		cfg := config.Config{
			Version: 1,
			Storage: &config.StorageConfig{Memory: &config.MemoryStorageConfig{}},
			Server: &config.ServerConfig{
				Tailscale: &config.TailscaleServerConfig{
					TLS: boolPtr(false),
				},
			},
		}
		flags, visited, err := parseServeFlags(nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		got, err := resolveRuntimeSettings(flags, visited, cfg, envMap(map[string]string{
			"TS_AUTHKEY": "tskey-from-env",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got.Tailscale == nil {
			t.Fatal("expected Tailscale options")
		}
		if got.Tailscale.StateDir != "./tsnet" || got.Tailscale.Listen != ":80" || got.Tailscale.TLS || got.Tailscale.AuthKey != "tskey-from-env" || got.EnforceTSCaps {
			t.Fatalf("unexpected memory+tailscale options: %+v (enforce=%t)", got.Tailscale, got.EnforceTSCaps)
		}
	})

	t.Run("CLI -listen overrides tailscale listen", func(t *testing.T) {
		cfg := config.Config{
			Version: 1,
			Server: &config.ServerConfig{
				Tailscale: &config.TailscaleServerConfig{Listen: ":443"},
			},
		}
		flags, visited, err := parseServeFlags([]string{"-listen", ":8443"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		got, err := resolveRuntimeSettings(flags, visited, cfg, envMap(nil))
		if err != nil {
			t.Fatal(err)
		}
		if got.Tailscale.Listen != ":8443" {
			t.Fatalf("listen = %q; want :8443", got.Tailscale.Listen)
		}
	})

	t.Run("empty auth key file fails", func(t *testing.T) {
		emptyKey := filepath.Join(dir, "empty")
		if err := os.WriteFile(emptyKey, []byte("  \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := config.Config{
			Version: 1,
			Server: &config.ServerConfig{
				Tailscale: &config.TailscaleServerConfig{AuthKeyFile: emptyKey},
			},
		}
		flags, visited, err := parseServeFlags(nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resolveRuntimeSettings(flags, visited, cfg, envMap(nil)); err == nil || !strings.Contains(err.Error(), "auth key file is empty") {
			t.Fatalf("got %v; want empty auth key file error", err)
		}
	})
}

func TestResolveRuntimeSettingsValidationErrors(t *testing.T) {
	cases := [][]string{
		{"-storage", "s3"},
		{"-storage", "bogus"},
		{"-data", ""},
		{"-listen", "5000"},
		{"-shutdown-timeout", "0s"},
	}
	for _, args := range cases {
		flags, visited, err := parseServeFlags(args, io.Discard)
		if err != nil {
			t.Fatalf("parseServeFlags(%v): %v", args, err)
		}
		if _, err := resolveRuntimeSettings(flags, visited, config.Config{Version: 1}, envMap(nil)); err == nil {
			t.Errorf("accepted invalid flags %v", args)
		}
	}
}

func TestResolveRuntimeSettingsS3(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "s3-secret")
	if err := os.WriteFile(secretFile, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		Version: 1,
		Storage: &config.StorageConfig{
			S3: &config.S3StorageConfig{
				Bucket:      "cairn-blobs",
				Endpoint:    "http://127.0.0.1:9000",
				Region:      "us-east-1",
				Prefix:      "registry",
				PathStyle:   true,
				PartSize:    "8MiB",
				Concurrency: 4,
				RedirectTTL: "5m",
				Auth: &config.S3AuthConfig{
					Static: &config.S3StaticAuthConfig{
						AccessKeyID:         "minioadmin",
						SecretAccessKeyFile: secretFile,
					},
				},
			},
		},
		Upstreams: []config.Upstream{
			{
				Name:  "dockerhub",
				Match: []string{"library/**"},
				Host:  "registry-1.docker.io",
			},
		},
	}

	flags, visited, err := parseServeFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolveRuntimeSettings(flags, visited, cfg, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage != "s3" || got.S3 == nil {
		t.Fatalf("unexpected S3 runtime settings: %+v", got)
	}
	if got.S3.Bucket != "cairn-blobs" || got.S3.Prefix != "registry" || got.S3.RedirectTTL != 5*time.Minute {
		t.Fatalf("unexpected resolved S3 options: %+v", got.S3)
	}

	reg, closeBackends, err := openRegistry(got, cfg)
	if err != nil {
		t.Fatalf("openRegistry(s3): %v", err)
	}
	if reg == nil {
		t.Fatal("expected non-nil registry")
	}
	rd, ok := reg.(ociserver.Redirecter)
	if !ok {
		t.Fatal("expected wrapped S3 registry with upstreams to implement ociserver.Redirecter")
	}
	const emptySHA256 = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	redirected, target, err := rd.Redirect(nil, oci.Descriptor{Digest: emptySHA256}, "team/app")
	if err != nil {
		t.Fatalf("Redirect(team/app): %v", err)
	}
	if !redirected || !strings.Contains(target, "/cairn-blobs/registry/v1/blobs/sha256/") || !strings.Contains(target, "X-Amz-Signature=") {
		t.Fatalf("unexpected local redirect: ok=%t target=%q", redirected, target)
	}
	if err := closeBackends(); err != nil {
		t.Fatalf("closeBackends: %v", err)
	}

	// CLI -storage memory overrides S3 YAML without requiring S3 secrets.
	flags, visited, err = parseServeFlags([]string{"-storage", "memory"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got, err = resolveRuntimeSettings(flags, visited, cfg, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage != "memory" || got.S3 != nil {
		t.Fatalf("expected CLI override to memory, got: %+v", got)
	}
}

func TestValidateSubcommand(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.yaml")
	if err := os.WriteFile(validPath, []byte(`version: 1
storage:
  memory: {}
server:
  tailscale:
    hostname: reg
auth:
  tailscale: {}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"validate", "-config", validPath}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "storage=memory, server=tailscale, auth=tailscale") {
		t.Fatalf("unexpected validate output: %q", stdout.String())
	}

	s3Path := filepath.Join(dir, "s3.yaml")
	if err := os.WriteFile(s3Path, []byte(`version: 1
storage:
  s3:
    bucket: cairn-registry
    region: us-east-1
`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run([]string{"validate", "-config", s3Path}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("validate s3 failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "storage=s3, server=http, auth=none") {
		t.Fatalf("unexpected validate s3 output: %q", stdout.String())
	}

	invalidPath := filepath.Join(dir, "invalid.yaml")
	if err := os.WriteFile(invalidPath, []byte("version: 1\nauth:\n  tailscale: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"validate", "-config", invalidPath}, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Fatal("validate accepted invalid config")
	}
	if err := run([]string{"validate"}, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Fatal("validate succeeded without -config")
	}
}

func TestHashPasswordSubcommandDispatches(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"hash-password", "-algo", "bcrypt", "-cost", "4"}, strings.NewReader("s3cr3t\n"), &stdout, &stderr); err != nil {
		t.Fatalf("hash-password failed: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(stdout.String()), "$2") {
		t.Fatalf("unexpected hash output: %q", stdout.String())
	}
}
