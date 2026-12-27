package config

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	"golang.org/x/crypto/bcrypt"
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
