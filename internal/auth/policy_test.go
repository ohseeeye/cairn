package auth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestPermissionPatternMatching(t *testing.T) {
	tests := []struct {
		pattern string
		repo    string
		want    bool
	}{
		{"**", "anything/at/all", true},
		{"acme/**", "acme/app", true},
		{"acme/**", "acme/sdk/npm", true},
		{"acme/**", "other/sdk/npm", false},
		{"**/cargo", "acme-hello/cargo", true},
		{"**/cargo", "nested/acme/cargo", true},
		{"**/cargo", "acme-hello/nuget", false},
		{"**/npm", "lodash/npm", true},
		{"**/npm", "acme/sdk/npm", true},
		{"acme-*/pypi", "acme-sdk/pypi", true},
		{"acme-*/pypi", "other-sdk/pypi", false},
	}
	for _, tt := range tests {
		if err := ValidatePermissionPattern(tt.pattern); err != nil {
			t.Fatalf("ValidatePermissionPattern(%q): %v", tt.pattern, err)
		}
		if got := MatchPermissionPattern(tt.pattern, tt.repo); got != tt.want {
			t.Errorf("MatchPermissionPattern(%q, %q) = %t; want %t", tt.pattern, tt.repo, got, tt.want)
		}
	}

	for _, bad := range []string{"", "a/**/b", "{a,b}/**", "/leading", "**/"} {
		if err := ValidatePermissionPattern(bad); err == nil {
			t.Errorf("ValidatePermissionPattern(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestScopedAuthenticatorBasicTokensAndAnonymous(t *testing.T) {
	userHash, err := HashBcrypt("user-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	rwToken, rwHash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	roToken, roHash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}

	a, err := NewAuthenticator(AuthenticatorOptions{
		Realm: "cairn",
		Users: []User{
			{
				Username:     "admin",
				PasswordHash: userHash,
				// Omitted permissions = full access.
			},
			{
				Username:     "reader",
				PasswordHash: userHash,
				Permissions:  []Permission{{Match: []string{"**"}, Actions: []Action{ActionPull}}},
			},
		},
		Tokens: []Token{
			{
				Name:      "release-bot",
				TokenHash: rwHash,
				Permissions: []Permission{
					{Match: []string{"acme/**", "**/cargo", "**/nuget"}, Actions: []Action{ActionPull, ActionPush}},
				},
			},
			{
				Name:        "ci-reader",
				TokenHash:   roHash,
				Permissions: []Permission{{Match: []string{"**"}, Actions: []Action{ActionPull}}},
			},
		},
		AnonymousPermissions: []Permission{
			{Match: []string{"public/**"}, Actions: []Action{ActionPull}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !a.AllowsAnonymousPull() {
		t.Fatal("expected AllowsAnonymousPull=true")
	}

	// Anonymous can pull public/**, gets 401 (not 403) for private pull or public push.
	req := httptest.NewRequest(http.MethodGet, "/v2/public/app/manifests/latest", nil)
	if p, status := a.AuthorizeAction(req, "public/app", ActionPull); status != http.StatusOK || !p.Anonymous {
		t.Fatalf("anonymous public pull = (%+v, %d); want 200 anonymous", p, status)
	}
	if _, status := a.AuthorizeAction(req, "acme/app", ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("anonymous private pull = %d; want 401", status)
	}
	if _, status := a.AuthorizeAction(req, "public/app", ActionPush); status != http.StatusUnauthorized {
		t.Fatalf("anonymous public push = %d; want 401", status)
	}

	// Bad credentials must never downgrade to anonymous.
	badReq := httptest.NewRequest(http.MethodGet, "/v2/public/app/manifests/latest", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	if _, status := a.AuthorizeAction(badReq, "public/app", ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("bad bearer token on public repo = %d; want 401", status)
	}

	// Bearer token (npm / Docker / uv) honors scoped permissions.
	bearerReq := httptest.NewRequest(http.MethodPut, "/pkg/npm/@acme/sdk", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+rwToken)
	if p, status := a.AuthorizeAction(bearerReq, "acme/sdk/npm", ActionPush); status != http.StatusOK || p.TokenName != "release-bot" {
		t.Fatalf("bearer acme push = (%+v, %d); want 200 release-bot", p, status)
	}
	if _, status := a.AuthorizeAction(bearerReq, "other/sdk/npm", ActionPush); status != http.StatusForbidden {
		t.Fatalf("bearer other push = %d; want 403", status)
	}
	if _, status := a.AuthorizeAction(bearerReq, "acme/sdk/npm", ActionDelete); status != http.StatusForbidden {
		t.Fatalf("bearer acme delete = %d; want 403", status)
	}

	// Raw Cargo Authorization: <token> header works.
	cargoReq := httptest.NewRequest(http.MethodPut, "/pkg/cargo/api/v1/crates/new", nil)
	cargoReq.Header.Set("Authorization", rwToken)
	if _, status := a.AuthorizeAction(cargoReq, "hello/cargo", ActionPush); status != http.StatusOK {
		t.Fatalf("cargo raw token push = %d; want 200", status)
	}

	// NuGet X-NuGet-ApiKey header works.
	nugetReq := httptest.NewRequest(http.MethodPut, "/pkg/nuget/api/v2/package", nil)
	nugetReq.Header.Set("X-NuGet-ApiKey", rwToken)
	if _, status := a.AuthorizeAction(nugetReq, "acme.hello/nuget", ActionPush); status != http.StatusOK {
		t.Fatalf("nuget api-key push = %d; want 200", status)
	}

	// PyPI Basic __token__:<token> works.
	pypiReq := httptest.NewRequest(http.MethodPost, "/pkg/pypi/", nil)
	pypiReq.SetBasicAuth("__token__", roToken)
	if _, status := a.AuthorizeAction(pypiReq, "acme-py/pypi", ActionPull); status != http.StatusOK {
		t.Fatalf("pypi __token__ pull = %d; want 200", status)
	}
	if _, status := a.AuthorizeAction(pypiReq, "acme-py/pypi", ActionPush); status != http.StatusForbidden {
		t.Fatalf("pypi read-only __token__ push = %d; want 403", status)
	}

	// OCI Authorizer enforces 403 Denied for read-only Basic user attempting PUT.
	ociReq := httptest.NewRequest(http.MethodPut, "/v2/acme/app/manifests/latest", nil)
	ociReq.SetBasicAuth("reader", "user-pass")
	rec := httptest.NewRecorder()
	called := false
	a.Authorize(rec, ociReq, "acme/app", "latest", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	if called || rec.Code != http.StatusForbidden {
		t.Fatalf("OCI read-only PUT = %d called=%t; want 403 false", rec.Code, called)
	}

	// Admin user (omitted permissions) has full access everywhere.
	adminReq := httptest.NewRequest(http.MethodDelete, "/v2/any/repo/manifests/sha256:abc", nil)
	adminReq.SetBasicAuth("admin", "user-pass")
	rec = httptest.NewRecorder()
	a.Authorize(rec, adminReq, "any/repo", "sha256:abc", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	}))
	if !called || rec.Code != http.StatusAccepted {
		t.Fatalf("OCI admin DELETE = %d called=%t; want 202 true", rec.Code, called)
	}
}

func TestRunGenerateTokenCLI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := RunGenerateToken(nil, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "token:      cairn_") || !strings.Contains(out, "token_hash: $sha256$") {
		t.Fatalf("unexpected generate-token output:\n%s", out)
	}
}
