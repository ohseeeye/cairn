package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"unicode"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociauth"
	"golang.org/x/crypto/bcrypt"
)

const defaultRealm = "cairn"

// Principal identifies an authenticated caller attached to a request context.
type Principal struct {
	Username string
}

type principalContextKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext returns the Principal stored on ctx, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

// User pairs a username with a supported password hash string.
type User struct {
	Username     string
	PasswordHash string
}

// ValidateUsername checks that username is non-empty and contains no ':',
// whitespace, or control characters.
func ValidateUsername(username string) error {
	if username == "" {
		return errors.New("username must not be empty")
	}
	for _, r := range username {
		if r == ':' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid username %q: must not contain ':', whitespace, or control characters", username)
		}
	}
	return nil
}

// ValidateRealm checks that realm is safe for a quoted WWW-Authenticate header
// parameter. An empty realm is allowed and defaults to "cairn".
func ValidateRealm(realm string) error {
	if realm == "" {
		return nil
	}
	_, err := ociauth.BasicChallenge(realm)
	return err
}

// BasicAuthenticator verifies HTTP Basic credentials against a static user set.
// It implements ociserver.Authorizer.
type BasicAuthenticator struct {
	challenge string
	users     map[string]Verifier
	dummy     Verifier
}

var _ ociserver.Authorizer = (*BasicAuthenticator)(nil)

// NewBasicAuthenticator validates realm and users and precomputes a dummy hash
// used when verifying unknown usernames.
func NewBasicAuthenticator(realm string, users []User) (*BasicAuthenticator, error) {
	if realm == "" {
		realm = defaultRealm
	}
	challenge, err := ociauth.BasicChallenge(realm)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, errors.New("at least one user is required")
	}
	verifiers := make(map[string]Verifier, len(users))
	for _, u := range users {
		if err := ValidateUsername(u.Username); err != nil {
			return nil, err
		}
		if _, exists := verifiers[u.Username]; exists {
			return nil, fmt.Errorf("duplicate username %q", u.Username)
		}
		v, err := ParseHash(u.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		verifiers[u.Username] = v
	}
	dummyHash, err := HashBcrypt("dummy-password", bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("initialize dummy verifier: %w", err)
	}
	dummy, err := ParseHash(dummyHash)
	if err != nil {
		return nil, fmt.Errorf("parse dummy verifier: %w", err)
	}
	return &BasicAuthenticator{
		challenge: challenge,
		users:     verifiers,
		dummy:     dummy,
	}, nil
}

// Challenge returns the formatted WWW-Authenticate Basic challenge header value.
func (a *BasicAuthenticator) Challenge() string {
	return a.challenge
}

// VerifyCredentials validates username and password against the configured user
// set. It returns nil on success and oci.ErrUnauthorized on failure, and can be
// passed directly to ociui.Options.Authenticate.
func (a *BasicAuthenticator) VerifyCredentials(_ context.Context, username, password string) error {
	verifier, exists := a.users[username]
	if !exists {
		_ = a.dummy.Verify(password)
		return oci.ErrUnauthorized
	}
	if !verifier.Verify(password) {
		return oci.ErrUnauthorized
	}
	return nil
}

// Authorize implements ociserver.Authorizer, verifying HTTP Basic credentials
// and attaching the authenticated Principal to the request context on success.
func (a *BasicAuthenticator) Authorize(w http.ResponseWriter, r *http.Request, _, _ string, next http.Handler) {
	creds, err := ociauth.ParseRequestAuthorization(r)
	if err != nil || creds.Scheme != ociauth.SchemeBasic {
		ociserver.UnauthorizedError(a.challenge).ServeHTTP(w, r)
		return
	}
	if err := a.VerifyCredentials(r.Context(), creds.Username, creds.Password); err != nil {
		ociserver.UnauthorizedError(a.challenge).ServeHTTP(w, r)
		return
	}
	ctx := WithPrincipal(r.Context(), Principal{Username: creds.Username})
	next.ServeHTTP(w, r.WithContext(ctx))
}

// Middleware wraps an http.Handler with HTTP Basic authentication.
func (a *BasicAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Authorize(w, r, "", "", next)
	})
}
