package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ohseeeye/oci/ociserver"
	"golang.org/x/crypto/bcrypt"
)

func TestPrincipalContext(t *testing.T) {
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("found principal in empty context")
	}
	ctx := WithPrincipal(context.Background(), Principal{Username: "alice"})
	p, ok := PrincipalFromContext(ctx)
	if !ok || p.Username != "alice" {
		t.Fatalf("got (%+v, %v); want (alice, true)", p, ok)
	}
}

func TestNewBasicAuthenticatorValidation(t *testing.T) {
	validHash, err := HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewBasicAuthenticator("", nil); err == nil {
		t.Fatal("accepted empty users")
	}
	for _, badRealm := range []string{`my"realm`, `my\realm`, "my\rrealm", "my\nrealm", "my\x00realm", "my\trealm", "my\x7frealm"} {
		if _, err := NewBasicAuthenticator(badRealm, []User{{Username: "alice", PasswordHash: validHash}}); err == nil {
			t.Fatalf("accepted invalid realm %q", badRealm)
		}
	}
	for _, badUser := range []string{"", "al ice", "al:ice", "al\tice", "al\nice"} {
		if _, err := NewBasicAuthenticator("registry", []User{{Username: badUser, PasswordHash: validHash}}); err == nil {
			t.Fatalf("accepted invalid username %q", badUser)
		}
	}
	if _, err := NewBasicAuthenticator("registry", []User{
		{Username: "alice", PasswordHash: validHash},
		{Username: "alice", PasswordHash: validHash},
	}); err == nil {
		t.Fatal("accepted duplicate username")
	}
	if _, err := NewBasicAuthenticator("registry", []User{
		{Username: "alice", PasswordHash: "plaintext"},
	}); err == nil {
		t.Fatal("accepted invalid password hash")
	}
}

func TestBasicAuthenticatorMiddleware(t *testing.T) {
	bcryptHash, err := HashBcrypt("bob: secret pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	argonHash, err := HashArgon2id("alice-secret")
	if err != nil {
		t.Fatal(err)
	}

	authenticator, err := NewBasicAuthenticator("", []User{
		{Username: "alice", PasswordHash: argonHash},
		{Username: "bob", PasswordHash: bcryptHash},
	})
	if err != nil {
		t.Fatal(err)
	}

	nextCalled := false
	var gotPrincipal Principal
	var hasPrincipal bool
	handler := authenticator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		gotPrincipal, hasPrincipal = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	checkUnauthorized := func(t *testing.T, req *http.Request, wantRealm string) {
		t.Helper()
		nextCalled = false
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if nextCalled {
			t.Fatal("next handler was called for unauthorized request")
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got status %d; want 401", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Fatalf("Content-Type = %q; want application/json", got)
		}
		wantChallenge := `Basic realm="` + wantRealm + `"`
		if got := rec.Header().Get("WWW-Authenticate"); got != wantChallenge {
			t.Fatalf("WWW-Authenticate = %q; want %q", got, wantChallenge)
		}
		var body struct {
			Errors []ociserver.OCIError `json:"errors"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal error body %q: %v", rec.Body.String(), err)
		}
		if len(body.Errors) != 1 || body.Errors[0].Code != "UNAUTHORIZED" {
			t.Fatalf("unexpected error payload: %+v", body.Errors)
		}
	}

	t.Run("missing credentials", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		checkUnauthorized(t, req, "cairn")
	})

	t.Run("malformed authorization header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.Header.Set("Authorization", "Bearer some-token")
		checkUnauthorized(t, req, "cairn")
	})

	t.Run("unknown user", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth("charlie", "whatever")
		checkUnauthorized(t, req, "cairn")
	})

	t.Run("wrong password", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth("alice", "wrong")
		checkUnauthorized(t, req, "cairn")
	})

	t.Run("valid argon2id", func(t *testing.T) {
		nextCalled = false
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth("alice", "alice-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if !nextCalled || rec.Code != http.StatusOK {
			t.Fatalf("got status %d (called=%v); want 200", rec.Code, nextCalled)
		}
		if !hasPrincipal || gotPrincipal.Username != "alice" {
			t.Fatalf("principal = (%+v, %v); want alice", gotPrincipal, hasPrincipal)
		}
	})

	t.Run("valid bcrypt with colon and spaces", func(t *testing.T) {
		nextCalled = false
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth("bob", "bob: secret pass")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if !nextCalled || rec.Code != http.StatusOK {
			t.Fatalf("got status %d (called=%v); want 200", rec.Code, nextCalled)
		}
		if !hasPrincipal || gotPrincipal.Username != "bob" {
			t.Fatalf("principal = (%+v, %v); want bob", gotPrincipal, hasPrincipal)
		}
	})

	t.Run("custom realm", func(t *testing.T) {
		customAuth, err := NewBasicAuthenticator("Private Registry", []User{
			{Username: "bob", PasswordHash: bcryptHash},
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		customAuth.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)
		if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="Private Registry"` {
			t.Fatalf("WWW-Authenticate = %q", got)
		}
	})

	t.Run("concurrent verification", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
				req.SetBasicAuth("bob", "bob: secret pass")
				rec := httptest.NewRecorder()
				authenticator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					p, ok := PrincipalFromContext(r.Context())
					if !ok || p.Username != "bob" {
						t.Errorf("unexpected principal (%+v, %v)", p, ok)
					}
					w.WriteHeader(http.StatusOK)
				})).ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("got status %d; want 200", rec.Code)
				}
			}()
		}
		wg.Wait()
	})
}

func TestProxyAuthenticator(t *testing.T) {
	loopbackV4, err := ParseTrustedCIDR("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	loopbackV6, err := ParseTrustedCIDR("::1")
	if err != nil {
		t.Fatal(err)
	}
	proxyNet, err := ParseTrustedCIDR("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("validation errors", func(t *testing.T) {
		cases := []struct {
			name string
			opts ProxyAuthOptions
		}{
			{"empty header", ProxyAuthOptions{TrustedCIDRs: []netip.Prefix{loopbackV4}, Users: []ProxyUser{{Username: "alice"}}}},
			{"invalid header", ProxyAuthOptions{UserHeader: "Bad Header", TrustedCIDRs: []netip.Prefix{loopbackV4}, Users: []ProxyUser{{Username: "alice"}}}},
			{"empty cidrs", ProxyAuthOptions{UserHeader: "Remote-User", Users: []ProxyUser{{Username: "alice"}}}},
			{"invalid prefix", ProxyAuthOptions{UserHeader: "Remote-User", TrustedCIDRs: []netip.Prefix{{}}, Users: []ProxyUser{{Username: "alice"}}}},
			{"no users or defaults", ProxyAuthOptions{UserHeader: "Remote-User", TrustedCIDRs: []netip.Prefix{loopbackV4}}},
			{"duplicate user", ProxyAuthOptions{UserHeader: "Remote-User", TrustedCIDRs: []netip.Prefix{loopbackV4}, Users: []ProxyUser{{Username: "alice"}, {Username: "alice"}}}},
			{"invalid user", ProxyAuthOptions{UserHeader: "Remote-User", TrustedCIDRs: []netip.Prefix{loopbackV4}, Users: []ProxyUser{{Username: "bad user"}}}},
			{"invalid user perm", ProxyAuthOptions{UserHeader: "Remote-User", TrustedCIDRs: []netip.Prefix{loopbackV4}, Users: []ProxyUser{{Username: "alice", Permissions: []Permission{{Match: []string{"**"}, Actions: []Action{"admin"}}}}}}},
			{"invalid default perm", ProxyAuthOptions{UserHeader: "Remote-User", TrustedCIDRs: []netip.Prefix{loopbackV4}, DefaultPermissions: []Permission{{Match: []string{"**"}, Actions: []Action{"bogus"}}}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := NewAuthenticator(AuthenticatorOptions{Proxy: &tc.opts}); err == nil {
					t.Fatalf("accepted invalid proxy options %q", tc.name)
				}
			})
		}
	})

	tok, tokHash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthenticator(AuthenticatorOptions{
		Tokens: []Token{
			{
				Name:      "ci-bot",
				TokenHash: tokHash,
				Permissions: []Permission{
					{Match: []string{"ci/**"}, Actions: []Action{ActionPull, ActionPush}},
				},
			},
		},
		Proxy: &ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{loopbackV4, loopbackV6, proxyNet},
			Users: []ProxyUser{
				{Username: "alice@example.com"}, // full access
				{
					Username: "bob@example.com",
					Permissions: []Permission{
						{Match: []string{"acme/**"}, Actions: []Action{ActionPull, ActionPush}},
						{Match: []string{"**"}, Actions: []Action{ActionPull}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	makeReq := func(remoteAddr, proxyUser string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.RemoteAddr = remoteAddr
		if proxyUser != "" {
			req.Header.Set("Tailscale-User-Login", proxyUser)
		}
		return req
	}

	// Trusted IPv4, IPv4-mapped IPv6, IPv6, and CIDR peers honor header.
	for _, addr := range []string{"127.0.0.1:54321", "[::ffff:127.0.0.1]:54321", "[::1]:54321", "10.20.30.40:8080"} {
		p, status := a.AuthorizeAction(makeReq(addr, "alice@example.com"), "any/repo", ActionDelete)
		if status != http.StatusOK || p.Username != "alice@example.com" || !p.ViaProxy || !p.FullAccess {
			t.Fatalf("addr %s: got (%+v, %d); want 200 full-access proxy alice", addr, p, status)
		}
	}

	// Scoped proxy user bob@example.com.
	if p, status := a.AuthorizeAction(makeReq("127.0.0.1:1234", "bob@example.com"), "acme/app", ActionPush); status != http.StatusOK || p.Username != "bob@example.com" || !p.ViaProxy {
		t.Fatalf("bob push acme/app = (%+v, %d); want 200", p, status)
	}
	if _, status := a.AuthorizeAction(makeReq("127.0.0.1:1234", "bob@example.com"), "acme/app", ActionDelete); status != http.StatusForbidden {
		t.Fatalf("bob delete acme/app = %d; want 403", status)
	}
	if _, status := a.AuthorizeAction(makeReq("127.0.0.1:1234", "bob@example.com"), "other/app", ActionPull); status != http.StatusOK {
		t.Fatalf("bob pull other/app = %d; want 200", status)
	}
	if _, status := a.AuthorizeAction(makeReq("127.0.0.1:1234", "bob@example.com"), "other/app", ActionPush); status != http.StatusForbidden {
		t.Fatalf("bob push other/app = %d; want 403", status)
	}

	// Untrusted IP spoofing header is rejected.
	if _, status := a.AuthorizeAction(makeReq("198.51.100.10:1234", "alice@example.com"), "acme/app", ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("untrusted spoof = %d; want 401", status)
	}

	// Duplicate identity headers from trusted IP are rejected.
	dupReq := makeReq("127.0.0.1:1234", "alice@example.com")
	dupReq.Header.Add("Tailscale-User-Login", "bob@example.com")
	if _, status := a.AuthorizeAction(dupReq, "acme/app", ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("duplicate proxy header = %d; want 401", status)
	}

	// Unlisted proxy user (e.g. tagged-devices) denied when default_permissions is omitted.
	if _, status := a.AuthorizeAction(makeReq("127.0.0.1:1234", "tagged-devices"), "acme/app", ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("unlisted proxy user = %d; want 401", status)
	}

	// Explicit credentials take strict precedence over proxy header.
	tokReq := makeReq("127.0.0.1:1234", "alice@example.com")
	tokReq.Header.Set("Authorization", "Bearer "+tok)
	if p, status := a.AuthorizeAction(tokReq, "ci/app", ActionPush); status != http.StatusOK || p.TokenName != "ci-bot" || p.ViaProxy {
		t.Fatalf("explicit token over proxy = (%+v, %d); want 200 ci-bot (ViaProxy=false)", p, status)
	}
	if _, status := a.AuthorizeAction(tokReq, "acme/app", ActionPush); status != http.StatusForbidden {
		t.Fatalf("explicit token over proxy acme/app = %d; want 403 (must not use alice)", status)
	}

	// Invalid explicit credentials NEVER fall back to proxy header.
	for _, tc := range []struct {
		name string
		hdr  string
		val  string
	}{
		{"bad bearer", "Authorization", "Bearer cairn_invalid"},
		{"bad basic", "Authorization", "Basic dXNlcjp3cm9uZw=="},
		{"bad nuget key", "X-NuGet-ApiKey", "cairn_invalid"},
	} {
		req := makeReq("127.0.0.1:1234", "alice@example.com")
		req.Header.Set(tc.hdr, tc.val)
		if _, status := a.AuthorizeAction(req, "acme/app", ActionPull); status != http.StatusUnauthorized {
			t.Fatalf("%s fell back to proxy header: status=%d; want 401", tc.name, status)
		}
	}

	// default_permissions grants scoped access to unlisted proxy users.
	withDefault, err := NewAuthenticator(AuthenticatorOptions{
		Proxy: &ProxyAuthOptions{
			UserHeader:   "Remote-User",
			TrustedCIDRs: []netip.Prefix{loopbackV4},
			DefaultPermissions: []Permission{
				{Match: []string{"public/**"}, Actions: []Action{ActionPull}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defReq := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	defReq.RemoteAddr = "127.0.0.1:9999"
	defReq.Header.Set("Remote-User", "carol@example.com")
	if p, status := withDefault.AuthorizeAction(defReq, "public/app", ActionPull); status != http.StatusOK || p.Username != "carol@example.com" || !p.ViaProxy {
		t.Fatalf("default_permissions pull public/app = (%+v, %d); want 200 carol", p, status)
	}
	if _, status := withDefault.AuthorizeAction(defReq, "acme/app", ActionPull); status != http.StatusForbidden {
		t.Fatalf("default_permissions pull acme/app = %d; want 403", status)
	}
}

func TestLabelBasedPermissionsABAC(t *testing.T) {
	labelsMap := map[string]map[string]string{
		"acme/public-lib":    {"visibility": "public", "project": "cairn"},
		"acme/private-app":   {"project": "cairn"},
		"other/private-repo": {"project": "other"},
	}
	tok, tokHash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthenticator(AuthenticatorOptions{
		Tokens: []Token{
			{
				Name:      "cairn-dev",
				TokenHash: tokHash,
				Permissions: []Permission{
					{Labels: map[string]string{"project": "cairn"}, Actions: []Action{ActionPull, ActionPush}},
					{Match: []string{"sandbox/**"}, Labels: map[string]string{"env": "dev"}, Actions: []Action{ActionDelete}},
				},
			},
		},
		AnonymousPermissions: []Permission{
			{Labels: map[string]string{"visibility": "public"}, Actions: []Action{ActionPull}},
		},
		LabelLookup: func(repo string) map[string]string {
			return labelsMap[repo]
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	anonReq := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	if _, status := a.AuthorizeAction(anonReq, "acme/public-lib", ActionPull); status != http.StatusOK {
		t.Fatalf("anon pull visibility=public = %d; want 200", status)
	}
	if _, status := a.AuthorizeAction(anonReq, "acme/private-app", ActionPull); status != http.StatusUnauthorized {
		t.Fatalf("anon pull private = %d; want 401", status)
	}
	// Dynamically flip private repo to public -> immediate effect.
	labelsMap["acme/private-app"]["visibility"] = "public"
	if _, status := a.AuthorizeAction(anonReq, "acme/private-app", ActionPull); status != http.StatusOK {
		t.Fatalf("anon pull newly-public = %d; want 200", status)
	}

	// Token with project=cairn accesses all cairn repos but not project=other.
	tokReq := httptest.NewRequest(http.MethodPut, "/v2/", nil)
	tokReq.Header.Set("Authorization", "Bearer "+tok)
	if _, status := a.AuthorizeAction(tokReq, "acme/private-app", ActionPush); status != http.StatusOK {
		t.Fatalf("token push project=cairn = %d; want 200", status)
	}
	if _, status := a.AuthorizeAction(tokReq, "other/private-repo", ActionPull); status != http.StatusForbidden {
		t.Fatalf("token pull project=other = %d; want 403", status)
	}

	// Combined Match + Labels requires BOTH (AND semantics).
	labelsMap["sandbox/test"] = map[string]string{"env": "prod"}
	if _, status := a.AuthorizeAction(tokReq, "sandbox/test", ActionDelete); status != http.StatusForbidden {
		t.Fatalf("match without matching label = %d; want 403", status)
	}
	labelsMap["sandbox/test"]["env"] = "dev"
	if _, status := a.AuthorizeAction(tokReq, "sandbox/test", ActionDelete); status != http.StatusOK {
		t.Fatalf("match + label both match = %d; want 200", status)
	}

	// Reserved cairn-internal/* repos are always denied.
	if (Principal{FullAccess: true}).Can("cairn-internal/labels", ActionPull) {
		t.Fatal("FullAccess principal allowed on cairn-internal/labels")
	}
}

type countingVerifier struct {
	inner Verifier
	calls atomic.Int32
}

func (c *countingVerifier) Verify(password string) bool {
	c.calls.Add(1)
	return c.inner.Verify(password)
}

func TestArgon2idParallelAuthCacheAndLengthGuard(t *testing.T) {
	hash, err := HashArgon2id("hunter2-argon2")
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewBasicAuthenticator("cairn", []User{
		{Username: "alice", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wrap alice's verifier so we can assert cache hits after initial verification.
	cv := &countingVerifier{inner: a.users["alice"].verifier}
	u := a.users["alice"]
	u.verifier = cv
	a.users["alice"] = u

	// Oversized password (>1024 bytes) is rejected immediately without invoking verifier.
	hugeReq := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	hugeReq.SetBasicAuth("alice", strings.Repeat("A", maxPasswordBytes+1))
	if _, ok := a.AuthenticateRequest(hugeReq); ok {
		t.Fatal("expected oversized password to be rejected")
	}
	if cv.calls.Load() != 0 {
		t.Fatalf("oversized password invoked verifier %d times; want 0", cv.calls.Load())
	}

	// Warm once so cache is populated, then fire 64 parallel requests under -race.
	warmReq := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	warmReq.SetBasicAuth("alice", "hunter2-argon2")
	if p, ok := a.AuthenticateRequest(warmReq); !ok || p.Username != "alice" {
		t.Fatalf("initial argon2id auth failed: (%+v, %v)", p, ok)
	}
	if cv.calls.Load() != 1 {
		t.Fatalf("initial verify calls = %d; want 1", cv.calls.Load())
	}

	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
			req.SetBasicAuth("alice", "hunter2-argon2")
			p, ok := a.AuthenticateRequest(req)
			if !ok || p.Username != "alice" {
				t.Errorf("parallel auth failed: (%+v, %v)", p, ok)
			}
		}()
	}
	wg.Wait()
	if cv.calls.Load() != 1 {
		t.Fatalf("expected 64 parallel cached requests to call Argon2id verifier only once, got %d", cv.calls.Load())
	}

	// Wrong password must NOT hit cache and must fail.
	badReq := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	badReq.SetBasicAuth("alice", "wrong-pass")
	if _, ok := a.AuthenticateRequest(badReq); ok {
		t.Fatal("wrong password succeeded")
	}
}
