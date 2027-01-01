package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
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
		{"-storage", "postgres"},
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

	pgPath := filepath.Join(dir, "postgres.yaml")
	if err := os.WriteFile(pgPath, []byte(`version: 1
storage:
  postgres:
    dsn_env: DATABASE_URL
    blobs:
      bucket: cairn-blobs
      redirect_ttl: 5m
      auth:
        gcs: {}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run([]string{"validate", "-config", pgPath}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("validate postgres failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "storage=postgres, server=http, auth=none") {
		t.Fatalf("unexpected validate postgres output: %q", stdout.String())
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

	router, err := buildPackageRouter(cfg, rt, st.hosted, st.catalog, st.manifests, st.labels, st.newCache, nil)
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
	uiHandler, err := buildUIHandler(cfg, rt, st.hosted, st.catalog, st.manifests, st.labels, nil, keyStore, st.pullRequests, st.ciRuns, nil, nil, nil)
	if err != nil {
		t.Fatalf("buildUIHandler: %v", err)
	}
	for _, p := range []string{"/", "/status", "/favicon.svg", "/_oci", "/profile"} {
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000"+p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("UI GET %s = %d; want 200", p, rec.Code)
		}
	}
}

func buildTestNupkg(t *testing.T, id, version string) []byte {
	t.Helper()
	nuspec := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>%s</id>
    <version>%s</version>
    <authors>Acme</authors>
    <description>Test package</description>
  </metadata>
</package>`, id, version)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(id + ".nuspec")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(nuspec)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCatchAllOCIUpstreamDoesNotHijackHostedPackagesGitOrUI(t *testing.T) {
	rt := runtimeSettings{
		Storage:       "sqlite",
		DataDir:       t.TempDir(),
		ExternalURL:   "https://cairn.example.com",
		UIEnabled:     true,
		UIAllowManage: true,
	}
	cfg := config.Config{
		Version: 1,
		Upstreams: []config.Upstream{
			{
				Name:  "catchall",
				Match: []string{"**"},
				Host:  "127.0.0.1:1", // Unreachable: any accidental upstream call fails immediately.
			},
		},
	}

	st, err := openRegistry(rt, cfg)
	if err != nil {
		t.Fatalf("openRegistry: %v", err)
	}
	defer func() { _ = st.closeBackends() }()

	if st.hosted == nil || st.registry == nil {
		t.Fatal("expected non-nil st.hosted and st.registry")
	}

	// 1. Hosted package staged upload (NuGet stages via cairn-staging/uploads -> MountBlob -> CleanupStagedBlob)
	// must work on st.hosted without touching the catch-all OCI upstream.
	pkgRouter, err := buildPackageRouter(cfg, rt, st.hosted, st.catalog, st.manifests, st.labels, st.newCache, nil)
	if err != nil {
		t.Fatalf("buildPackageRouter: %v", err)
	}
	nupkg := buildTestNupkg(t, "Acme.Sdk", "1.0.0")
	putRec := httptest.NewRecorder()
	putReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:5000/pkg/nuget/api/v2/package", bytes.NewReader(nupkg))
	pkgRouter.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT NuGet package = %d %q; want 201", putRec.Code, putRec.Body.String())
	}
	getRec := httptest.NewRecorder()
	pkgRouter.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/nuget/v3-flatcontainer/acme.sdk/1.0.0/acme.sdk.1.0.0.nupkg", nil))
	if getRec.Code != http.StatusOK || !bytes.Equal(getRec.Body.Bytes(), nupkg) {
		t.Fatalf("GET NuGet package = %d len=%d; want 200 len=%d", getRec.Code, getRec.Body.Len(), len(nupkg))
	}

	// 2. Git Smart HTTP handler wired to st.hosted must advertise refs without hitting the OCI upstream.
	gitHandler := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:    st.hosted,
		ExternalURL: rt.ExternalURL,
	})
	gitRec := httptest.NewRecorder()
	gitHandler.ServeHTTP(gitRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/git/acme/demo.git/info/refs?service=git-receive-pack", nil))
	if gitRec.Code != http.StatusOK {
		t.Fatalf("GET git info/refs = %d %q; want 200", gitRec.Code, gitRec.Body.String())
	}

	// 3. UI Git repo creation wired to st.hosted must succeed without hitting the OCI upstream.
	keyStore := auth.NewStorageKeyStore(st.userKeys, nil, 0)
	uiHandler, err := buildUIHandler(cfg, rt, st.hosted, st.catalog, st.manifests, st.labels, nil, keyStore, st.pullRequests, st.ciRuns, nil, nil, nil)
	if err != nil {
		t.Fatalf("buildUIHandler: %v", err)
	}
	form := url.Values{
		"name":           {"acme/ui-demo"},
		"default_branch": {"main"},
	}
	uiCreateRec := httptest.NewRecorder()
	uiCreateReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:5000/git/-/new", strings.NewReader(form.Encode()))
	uiCreateReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	uiHandler.ServeHTTP(uiCreateRec, uiCreateReq)
	if uiCreateRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /git/-/new = %d %q; want 303", uiCreateRec.Code, uiCreateRec.Body.String())
	}

	// 4. Verify cairn-staging/uploads is absent from Repositories and Catalog.
	for repo, err := range st.hosted.Repositories(t.Context(), "") {
		if err != nil {
			t.Fatal(err)
		}
		if storage.IsStagingRepo(repo) {
			t.Fatalf("st.hosted.Repositories leaked staging repo %q", repo)
		}
	}
	for summary, err := range st.catalog.Catalog(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if storage.IsStagingRepo(summary.Name) {
			t.Fatalf("st.catalog.Catalog leaked staging repo %q", summary.Name)
		}
	}
}

func TestVersionAndBackupSubcommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"version"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("run(version): %v", err)
	}
	if !strings.HasPrefix(stdout.String(), "cairn ") {
		t.Fatalf("version stdout = %q; want prefix 'cairn '", stdout.String())
	}

	dataDir := t.TempDir()
	reg, err := sqlite.New(dataDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	outDir := filepath.Join(t.TempDir(), "backup-out")
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"backup", "-data", dataDir, "-out", outDir}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("run(backup): %v (stderr=%q)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "backup complete:") {
		t.Fatalf("backup stdout = %q; want backup complete", stdout.String())
	}
	if _, err := os.Stat(filepath.Join(outDir, "metadata.db")); err != nil {
		t.Fatalf("backup missing metadata.db: %v", err)
	}
}
