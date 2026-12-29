package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func TestAuthorizerDisabledWhenOmitted(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := cfg.Authorizer()
	if err != nil {
		t.Fatal(err)
	}
	if authorizer != nil {
		t.Fatal("expected nil authorizer when auth is omitted")
	}
}

func TestAuthConfigInlineAndHtpasswdMerged(t *testing.T) {
	dir := t.TempDir()
	aliceHash, err := auth.HashArgon2id("alice-secret")
	if err != nil {
		t.Fatal(err)
	}
	bobHash, err := auth.HashBcrypt("bob-secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	htpasswdPath := filepath.Join(dir, "secrets", "htpasswd")
	if err := os.MkdirAll(filepath.Dir(htpasswdPath), 0755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, htpasswdPath, "# users\nbob:"+bobHash+"\n")

	cfgPath := filepath.Join(dir, "registry.yaml")
	writeFile(t, cfgPath, fmt.Sprintf(`version: 1
auth:
  basic:
    realm: team-registry
    htpasswd_file: secrets/htpasswd
    users:
      - username: alice
        password_hash: %q
`, aliceHash))

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.Basic.HtpasswdFile != htpasswdPath {
		t.Fatalf("htpasswd_file = %q; want %q", cfg.Auth.Basic.HtpasswdFile, htpasswdPath)
	}

	authorizer, err := cfg.Authorizer()
	if err != nil {
		t.Fatal(err)
	}
	if authorizer == nil {
		t.Fatal("expected non-nil authorizer")
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.PrincipalFromContext(r.Context())
		if !ok {
			t.Error("missing principal")
		}
		_, _ = w.Write([]byte(p.Username))
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorizer.Authorize(w, r, "", "", next)
	})

	// Unauthenticated request fails with custom realm.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("got status %d; want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="team-registry"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}

	// Both inline (alice) and htpasswd (bob) authenticate.
	for _, tc := range []struct{ user, pass string }{
		{"alice", "alice-secret"},
		{"bob", "bob-secret"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth(tc.user, tc.pass)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != tc.user {
			t.Fatalf("user %s: status=%d body=%q", tc.user, rec.Code, rec.Body.String())
		}
	}
}

func TestAuthConfigValidationErrors(t *testing.T) {
	validHash, err := auth.HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		yaml string
	}{
		{"empty auth", "version: 1\nauth: {}\n"},
		{"empty basic", "version: 1\nauth:\n  basic: {}\n"},
		{"unknown auth mode", "version: 1\nauth:\n  tailscale: {}\n"},
		{"invalid realm quote", "version: 1\nauth:\n  basic:\n    realm: 'bad\"realm'\n    htpasswd_file: htpasswd\n"},
		{"invalid realm newline", "version: 1\nauth:\n  basic:\n    realm: \"bad\\nrealm\"\n    htpasswd_file: htpasswd\n"},
		{"empty inline username", fmt.Sprintf("version: 1\nauth:\n  basic:\n    users:\n      - username: \"\"\n        password_hash: %q\n", validHash)},
		{"bad inline username", fmt.Sprintf("version: 1\nauth:\n  basic:\n    users:\n      - username: \"a:b\"\n        password_hash: %q\n", validHash)},
		{"duplicate inline username", fmt.Sprintf("version: 1\nauth:\n  basic:\n    users:\n      - username: alice\n        password_hash: %q\n      - username: alice\n        password_hash: %q\n", validHash, validHash)},
		{"plaintext inline password hash", "version: 1\nauth:\n  basic:\n    users:\n      - username: alice\n        password_hash: plaintext\n"},
		{"unknown field password", "version: 1\nauth:\n  basic:\n    users:\n      - username: alice\n        password: secret\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "registry.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatalf("Load accepted invalid auth config %q", tt.name)
			}
		})
	}
}

func TestAuthorizerFailureModes(t *testing.T) {
	validHash, err := auth.HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("duplicate across htpasswd and inline", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "htpasswd"), "alice:"+validHash+"\n")
		cfgPath := filepath.Join(dir, "registry.yaml")
		writeFile(t, cfgPath, fmt.Sprintf(`version: 1
auth:
  basic:
    htpasswd_file: htpasswd
    users:
      - username: alice
        password_hash: %q
`, validHash))
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Authorizer(); err == nil {
			t.Fatal("accepted duplicate user across htpasswd_file and inline users")
		}
	})

	t.Run("empty htpasswd file fails closed", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "htpasswd"), "# only comments\n\n")
		cfgPath := filepath.Join(dir, "registry.yaml")
		writeFile(t, cfgPath, "version: 1\nauth:\n  basic:\n    htpasswd_file: htpasswd\n")
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Authorizer(); err == nil {
			t.Fatal("accepted htpasswd file with zero users")
		}
	})

	t.Run("missing htpasswd file fails", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "registry.yaml")
		writeFile(t, cfgPath, "version: 1\nauth:\n  basic:\n    htpasswd_file: missing\n")
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Authorizer(); err == nil {
			t.Fatal("accepted missing htpasswd file")
		}
	})
}

func TestAuthTokensAndScopedPermissionsYAML(t *testing.T) {
	dir := t.TempDir()
	tok, tokHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "cairn.yaml")
	writeFile(t, cfgPath, fmt.Sprintf(`version: 1
auth:
  tokens:
    - name: release-bot
      token_hash: %q
      permissions:
        - match: ["acme/**", "**/cargo"]
          actions: ["pull", "push"]
  anonymous:
    permissions:
      - match: ["public/**"]
        actions: ["pull"]
`, tokHash))

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/pkg/cargo/api/v1/crates/new", nil)
	req.Header.Set("Authorization", tok)
	if p, status := authenticator.AuthorizeAction(req, "hello/cargo", auth.ActionPush); status != http.StatusOK || p.TokenName != "release-bot" {
		t.Fatalf("token cargo push = (%+v, %d); want 200 release-bot", p, status)
	}
	if _, status := authenticator.AuthorizeAction(req, "other/npm", auth.ActionPush); status != http.StatusForbidden {
		t.Fatalf("token other/npm push = %d; want 403", status)
	}
}

func TestAuthProxyYAMLAndMode(t *testing.T) {
	dir := t.TempDir()
	tok, tokHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "cairn.yaml")
	writeFile(t, cfgPath, fmt.Sprintf(`version: 1
auth:
  proxy:
    user_header: Tailscale-User-Login
    trusted_cidrs:
      - "127.0.0.1/32"
      - "::1"
    users:
      - username: alice@example.com
      - username: bob@example.com
        permissions:
          - match: ["acme/**"]
            actions: ["pull", "push"]
    default_permissions:
      - match: ["public/**"]
        actions: ["pull"]
  tokens:
    - name: ci-bot
      token_hash: %q
      permissions:
        - match: ["ci/**"]
          actions: ["pull", "push"]
`, tokHash))

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Auth.Mode(); got != "proxy+tokens" {
		t.Fatalf("Auth.Mode() = %q; want proxy+tokens", got)
	}
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Tailscale-User-Login", "bob@example.com")
	if p, status := authenticator.AuthorizeAction(req, "acme/app", auth.ActionPush); status != http.StatusOK || p.Username != "bob@example.com" {
		t.Fatalf("bob proxy push = (%+v, %d); want 200", p, status)
	}
	if _, status := authenticator.AuthorizeAction(req, "other/app", auth.ActionPull); status != http.StatusForbidden {
		t.Fatalf("bob proxy pull other/app = %d; want 403", status)
	}

	// Explicit token overrides proxy header.
	req.Header.Set("Authorization", "Bearer "+tok)
	if p, status := authenticator.AuthorizeAction(req, "ci/app", auth.ActionPush); status != http.StatusOK || p.TokenName != "ci-bot" {
		t.Fatalf("token override = (%+v, %d); want 200 ci-bot", p, status)
	}

	// Example tailscale-compose cairn.yaml validates cleanly.
	exampleCfg, err := Load(filepath.Join("..", "..", "examples", "tailscale-compose", "cairn.yaml"))
	if err != nil {
		t.Fatalf("load examples/tailscale-compose/cairn.yaml: %v", err)
	}
	if got := exampleCfg.Auth.Mode(); got != "proxy" {
		t.Fatalf("example Auth.Mode() = %q; want proxy", got)
	}
	if _, err := exampleCfg.BasicAuthenticator(); err != nil {
		t.Fatalf("example BasicAuthenticator: %v", err)
	}
}

func TestAuthProxyValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{"empty proxy", "version: 1\nauth:\n  proxy: {}\n"},
		{"missing trusted_cidrs", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    users:\n      - username: alice\n"},
		{"invalid cidr", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    trusted_cidrs: [\"not-an-ip\"]\n    users:\n      - username: alice\n"},
		{"invalid header", "version: 1\nauth:\n  proxy:\n    user_header: \"Bad Header\"\n    trusted_cidrs: [\"127.0.0.1/32\"]\n    users:\n      - username: alice\n"},
		{"no users or defaults", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    trusted_cidrs: [\"127.0.0.1/32\"]\n"},
		{"duplicate proxy user", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    trusted_cidrs: [\"127.0.0.1/32\"]\n    users:\n      - username: alice\n      - username: alice\n"},
		{"invalid default action", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    trusted_cidrs: [\"127.0.0.1/32\"]\n    default_permissions:\n      - match: [\"**\"]\n        actions: [\"admin\"]\n"},
		{"empty permission selector", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    trusted_cidrs: [\"127.0.0.1/32\"]\n    default_permissions:\n      - actions: [\"pull\"]\n"},
		{"invalid label key in permission", "version: 1\nauth:\n  proxy:\n    user_header: Remote-User\n    trusted_cidrs: [\"127.0.0.1/32\"]\n    default_permissions:\n      - labels: { BadKey: public }\n        actions: [\"pull\"]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "cairn.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatalf("Load accepted invalid proxy auth config %q", tt.name)
			}
		})
	}
}

func TestAuthLabelPermissionsYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cairn.yaml")
	writeFile(t, cfgPath, `version: 1
auth:
  proxy:
    user_header: Tailscale-User-Login
    trusted_cidrs: ["127.0.0.1/32"]
    users:
      - username: alice@example.com
  anonymous:
    permissions:
      - labels:
          visibility: public
        actions: ["pull"]
`)
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.BasicAuthenticator()
	if err != nil {
		t.Fatal(err)
	}
	a.SetLabelLookup(func(repo string) map[string]string {
		if repo == "public-demo/app" {
			return map[string]string{"visibility": "public"}
		}
		return nil
	})
	req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	if _, status := a.AuthorizeAction(req, "public-demo/app", auth.ActionPull); status != http.StatusOK {
		t.Fatalf("anon label-based pull = %d; want 200", status)
	}
	if _, status := a.AuthorizeAction(req, "private-demo/app", auth.ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("anon private pull = %d; want 401", status)
	}
}

func TestSSHServerAndUserKeysConfigYAML(t *testing.T) {
	pubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " alice@laptop"

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "alice.pub"), pubLine+"\n")
	cfgPath := filepath.Join(dir, "cairn.yaml")
	writeFile(t, cfgPath, `version: 1
server:
  ssh:
    listen: ":2222"
    host_key_file: "host.pem"
    external_url: "ssh://git@cairn.tail4581.ts.net:2222"
packages:
  git:
    require_signed_pushes: true
auth:
  proxy:
    user_header: Tailscale-User-Login
    trusted_cidrs: ["127.0.0.1/32"]
    users:
      - username: alice@example.com
        ssh_keys:
          - "alice.pub"
`)

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server == nil || cfg.Server.SSH == nil || cfg.Server.SSH.Listen != ":2222" {
		t.Fatalf("unexpected server.ssh config: %+v", cfg.Server)
	}
	if cfg.Server.SSH.HostKeyFile != filepath.Join(dir, "host.pem") {
		t.Fatalf("HostKeyFile = %q; want relative path resolved", cfg.Server.SSH.HostKeyFile)
	}
	if cfg.Packages == nil || cfg.Packages.Git == nil || !cfg.Packages.Git.RequireSignedPushes {
		t.Fatalf("expected packages.git.require_signed_pushes=true")
	}

	a, err := cfg.BasicAuthenticator()
	if err != nil {
		t.Fatalf("BasicAuthenticator: %v", err)
	}
	p, ok := a.AuthenticateSSHKey(t.Context(), pub)
	if !ok || p.Username != "alice@example.com" || !p.FullAccess {
		t.Fatalf("AuthenticateSSHKey = (%+v, %v); want alice@example.com full access", p, ok)
	}
	owner, ok := a.LookupSSHSigner(t.Context(), pub)
	if !ok || owner != "alice@example.com" {
		t.Fatalf("LookupSSHSigner = (%q, %v); want alice@example.com", owner, ok)
	}
}
