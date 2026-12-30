package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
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
		!got.UIAllowManage {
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
			ExternalURL:     "https://cairn.example.com",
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
	if got.Storage != "sqlite" || got.DataDir != "/yaml/data" || got.HTTPListen != "0.0.0.0:6000" || got.ShutdownTimeout != 45*time.Second || got.ExternalURL != "https://cairn.example.com" || got.UIEnabled || got.UIAllowManage || got.UISessionTTL != 12*time.Hour {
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

	st, err := openRegistry(got, cfg)
	if err != nil {
		t.Fatalf("openRegistry(s3): %v", err)
	}
	if st.registry == nil {
		t.Fatal("expected non-nil registry")
	}
	rd, ok := st.registry.(ociserver.Redirecter)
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
	if err := st.closeBackends(); err != nil {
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
  http:
    listen: 127.0.0.1:5000
auth:
  basic:
    htpasswd_file: htpasswd
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"validate", "-config", validPath}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "storage=memory, server=http, auth=basic") {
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
	if err := os.WriteFile(invalidPath, []byte("version: 1\nauth: {}\n"), 0o600); err != nil {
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

	stdout.Reset()
	if err := run([]string{"generate-token"}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("generate-token failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "token:      cairn_") || !strings.Contains(stdout.String(), "token_hash: $sha256$") {
		t.Fatalf("unexpected generate-token output: %q", stdout.String())
	}
}

func TestBuildPackageRouterRegistersAllDefaultEcosystems(t *testing.T) {
	rt := runtimeSettings{
		Storage:     "sqlite",
		DataDir:     t.TempDir(),
		ExternalURL: "https://cairn.example.com",
	}
	cfg := config.Config{Version: 1}
	st, err := openRegistry(rt, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.closeBackends() }()
	if st.readyCheck == nil || st.readyCheck(t.Context()) != nil {
		t.Fatalf("expected working SQLite readyCheck")
	}
	if st.gc == nil {
		t.Fatalf("expected SQLite backend to implement storage.GarbageCollector")
	}

	router, err := buildPackageRouter(cfg, rt, st.registry, st.catalog, st.manifests, st.labels, st.newCache, nil)
	if err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		path   string
		status int
		substr string
	}{
		{"/pkg/go/example.com/missing/@v/list", http.StatusNotFound, ""},
		{"/pkg/npm/-/v1/search", http.StatusOK, `"objects"`},
		{"/pkg/pypi/simple/", http.StatusOK, "Simple Index"},
		{"/pkg/cargo/index/config.json", http.StatusOK, "https://cairn.example.com/pkg/cargo/api/v1/crates/{crate}/{version}/download"},
		{"/pkg/nuget/v3/index.json", http.StatusOK, "https://cairn.example.com/pkg/nuget/v3-flatcontainer/"},
		{"/pkg/composer/packages.json", http.StatusOK, `"/pkg/composer/p2/%package%.json"`},
		{"/pkg/maven/", http.StatusOK, "Cairn Maven 2 repository"},
		{"/pkg/rubygems/", http.StatusOK, "Cairn RubyGems repository"},
		{"/pkg/generic/", http.StatusOK, "Cairn Generic Package repository"},
		{"/pkg/apt/key.gpg", http.StatusOK, "BEGIN PGP PUBLIC KEY BLOCK"},
	}
	for _, tc := range checks {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000"+tc.path, nil))
		if rec.Code != tc.status {
			t.Errorf("GET %s = %d; want %d (body=%q)", tc.path, rec.Code, tc.status, rec.Body.String())
		}
		if tc.substr != "" && !strings.Contains(rec.Body.String(), tc.substr) {
			t.Errorf("GET %s body missing %q: %s", tc.path, tc.substr, rec.Body.String())
		}
	}

	keyStore := auth.NewStorageKeyStore(st.userKeys, nil, 0)
	uiHandler, err := buildUIHandler(cfg, rt, st.registry, st.catalog, st.manifests, st.labels, nil, keyStore, st.mergeRequests, nil, nil)
	if err != nil {
		t.Fatalf("buildUIHandler: %v", err)
	}
	for _, p := range []string{"/", "/status", "/favicon.svg", "/_oci", "/keys"} {
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000"+p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("UI GET %s = %d; want 200", p, rec.Code)
		}
	}
}
