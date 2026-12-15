package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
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
		checkUnauthorized(t, req, "registry")
	})

	t.Run("malformed authorization header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.Header.Set("Authorization", "Bearer some-token")
		checkUnauthorized(t, req, "registry")
	})

	t.Run("unknown user", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth("charlie", "whatever")
		checkUnauthorized(t, req, "registry")
	})

	t.Run("wrong password", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
		req.SetBasicAuth("alice", "wrong")
		checkUnauthorized(t, req, "registry")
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
