package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociauth"
	"golang.org/x/crypto/bcrypt"
)

const defaultRealm = "cairn"

// Principal identifies an authenticated (or anonymous) caller attached to a
// request context along with its effective repository permissions.
type Principal struct {
	Username    string
	TokenName   string
	Anonymous   bool
	FullAccess  bool
	Permissions []Permission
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

// User pairs a username with a supported password hash string and optional
// repository permissions. Omitting Permissions grants full access.
type User struct {
	Username     string
	PasswordHash string
	Permissions  []Permission
}

// Token pairs a logical token name with a token hash string and optional
// repository permissions. Omitting Permissions grants full access.
type Token struct {
	Name        string
	TokenHash   string
	Permissions []Permission
}

// AuthenticatorOptions configures [NewAuthenticator].
type AuthenticatorOptions struct {
	Realm                string
	Users                []User
	Tokens               []Token
	AnonymousPermissions []Permission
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

type compiledUser struct {
	username    string
	verifier    Verifier
	fullAccess  bool
	permissions []Permission
}

type compiledToken struct {
	name        string
	verifier    Verifier
	fullAccess  bool
	permissions []Permission
}

// BasicAuthenticator verifies HTTP Basic users and API tokens against a static
// configuration and enforces repository-scoped permissions across /v2 and /pkg.
// It implements ociserver.Authorizer.
type BasicAuthenticator struct {
	challenge string
	users     map[string]compiledUser
	tokens    []compiledToken
	anonymous *Principal
	dummy     Verifier
}

var _ ociserver.Authorizer = (*BasicAuthenticator)(nil)

// NewBasicAuthenticator validates realm and users and builds an authenticator
// where every user has full repository access.
func NewBasicAuthenticator(realm string, users []User) (*BasicAuthenticator, error) {
	if len(users) == 0 {
		return nil, errors.New("at least one user is required")
	}
	return NewAuthenticator(AuthenticatorOptions{
		Realm: realm,
		Users: users,
	})
}

// NewAuthenticator builds a unified authenticator supporting HTTP Basic users,
// API tokens, optional anonymous permissions, and per-principal repository
// scoping.
func NewAuthenticator(opts AuthenticatorOptions) (*BasicAuthenticator, error) {
	realm := opts.Realm
	if realm == "" {
		realm = defaultRealm
	}
	challenge, err := ociauth.BasicChallenge(realm)
	if err != nil {
		return nil, err
	}
	if len(opts.Users) == 0 && len(opts.Tokens) == 0 {
		return nil, errors.New("at least one user or token is required")
	}

	users := make(map[string]compiledUser, len(opts.Users))
	for _, u := range opts.Users {
		if err := ValidateUsername(u.Username); err != nil {
			return nil, err
		}
		if _, exists := users[u.Username]; exists {
			return nil, fmt.Errorf("duplicate username %q", u.Username)
		}
		v, err := ParseHash(u.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		if err := ValidatePermissions(u.Permissions); err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		users[u.Username] = compiledUser{
			username:    u.Username,
			verifier:    v,
			fullAccess:  len(u.Permissions) == 0,
			permissions: clonePermissions(u.Permissions),
		}
	}

	seenTokens := make(map[string]bool, len(opts.Tokens))
	tokens := make([]compiledToken, 0, len(opts.Tokens))
	for _, t := range opts.Tokens {
		if err := ValidateUsername(t.Name); err != nil {
			return nil, fmt.Errorf("token name %q: %w", t.Name, err)
		}
		if seenTokens[t.Name] {
			return nil, fmt.Errorf("duplicate token name %q", t.Name)
		}
		seenTokens[t.Name] = true
		v, err := ParseTokenHash(t.TokenHash)
		if err != nil {
			return nil, fmt.Errorf("token %q: %w", t.Name, err)
		}
		if err := ValidatePermissions(t.Permissions); err != nil {
			return nil, fmt.Errorf("token %q: %w", t.Name, err)
		}
		tokens = append(tokens, compiledToken{
			name:        t.Name,
			verifier:    v,
			fullAccess:  len(t.Permissions) == 0,
			permissions: clonePermissions(t.Permissions),
		})
	}

	var anon *Principal
	if len(opts.AnonymousPermissions) > 0 {
		if err := ValidatePermissions(opts.AnonymousPermissions); err != nil {
			return nil, fmt.Errorf("anonymous: %w", err)
		}
		anon = &Principal{
			Anonymous:   true,
			FullAccess:  false,
			Permissions: clonePermissions(opts.AnonymousPermissions),
		}
	}

	dummyHash, err := HashBcrypt("dummy-password", bcrypt.MinCost)
	if err != nil {
		return nil, fmt.Errorf("initialize dummy verifier: %w", err)
	}
	dummy, err := ParseHash(dummyHash)
	if err != nil {
		return nil, fmt.Errorf("parse dummy verifier: %w", err)
	}

	return &BasicAuthenticator{
		challenge: challenge,
		users:     users,
		tokens:    tokens,
		anonymous: anon,
		dummy:     dummy,
	}, nil
}

func clonePermissions(in []Permission) []Permission {
	if len(in) == 0 {
		return nil
	}
	out := make([]Permission, len(in))
	for i, p := range in {
		out[i] = Permission{
			Match:   append([]string(nil), p.Match...),
			Actions: append([]Action(nil), p.Actions...),
		}
	}
	return out
}

// Challenge returns the formatted WWW-Authenticate challenge header value.
func (a *BasicAuthenticator) Challenge() string {
	return a.challenge
}

// AllowsAnonymousPull reports whether anonymous callers are granted pull access
// to at least one repository pattern.
func (a *BasicAuthenticator) AllowsAnonymousPull() bool {
	return a.anonymous != nil && a.anonymous.HasAnyAction(ActionPull)
}

// VerifyCredentials validates username and password against the configured user
// set (or API tokens when username is "__token__"). It returns nil on success
// and oci.ErrUnauthorized on failure.
func (a *BasicAuthenticator) VerifyCredentials(_ context.Context, username, password string) error {
	if _, ok := a.authenticateBasic(username, password); !ok {
		return oci.ErrUnauthorized
	}
	return nil
}

// VerifyUserCredentials validates username and password strictly against
// configured Basic users (excluding "__token__"), suitable for ociui login
// where the session stores a username resolved via [PrincipalForUsername].
func (a *BasicAuthenticator) VerifyUserCredentials(_ context.Context, username, password string) error {
	u, exists := a.users[username]
	if !exists {
		_ = a.dummy.Verify(password)
		return oci.ErrUnauthorized
	}
	if !u.verifier.Verify(password) {
		return oci.ErrUnauthorized
	}
	return nil
}

// PrincipalForUsername returns the compiled [Principal] (with its configured
// repository permissions) for a Basic user, or the anonymous principal when
// username is empty and anonymous permissions are configured.
func (a *BasicAuthenticator) PrincipalForUsername(username string) (Principal, bool) {
	if username == "" {
		if a.anonymous != nil {
			return *a.anonymous, true
		}
		return Principal{}, false
	}
	u, exists := a.users[username]
	if !exists {
		return Principal{}, false
	}
	return Principal{
		Username:    u.username,
		FullAccess:  u.fullAccess,
		Permissions: u.permissions,
	}, true
}

// PrincipalForTokenName returns the compiled [Principal] (with its configured
// repository permissions) for a named API token.
func (a *BasicAuthenticator) PrincipalForTokenName(name string) (Principal, bool) {
	if name == "" {
		return Principal{}, false
	}
	for _, t := range a.tokens {
		if t.name == name {
			return Principal{
				TokenName:   t.name,
				FullAccess:  t.fullAccess,
				Permissions: t.permissions,
			}, true
		}
	}
	return Principal{}, false
}

// HasUsers reports whether at least one Basic user is configured.
func (a *BasicAuthenticator) HasUsers() bool {
	return len(a.users) > 0
}

func (a *BasicAuthenticator) authenticateBasic(username, password string) (Principal, bool) {
	if username == "__token__" && len(a.tokens) > 0 {
		if p, ok := a.authenticateToken(password); ok {
			return p, true
		}
	}
	u, exists := a.users[username]
	if !exists {
		_ = a.dummy.Verify(password)
		return Principal{}, false
	}
	if !u.verifier.Verify(password) {
		return Principal{}, false
	}
	return Principal{
		Username:    u.username,
		FullAccess:  u.fullAccess,
		Permissions: u.permissions,
	}, true
}

func (a *BasicAuthenticator) authenticateToken(secret string) (Principal, bool) {
	if secret == "" || len(a.tokens) == 0 {
		return Principal{}, false
	}
	for _, t := range a.tokens {
		if t.verifier.Verify(secret) {
			return Principal{
				TokenName:   t.name,
				FullAccess:  t.fullAccess,
				Permissions: t.permissions,
			}, true
		}
	}
	return Principal{}, false
}

// AuthenticateRequest resolves the caller's [Principal] from HTTP Basic auth,
// Bearer token, raw Cargo Authorization token, X-NuGet-ApiKey header, or
// configured anonymous permissions. Invalid credentials are never downgraded to
// anonymous.
func (a *BasicAuthenticator) AuthenticateRequest(r *http.Request) (Principal, bool) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	apiKey := strings.TrimSpace(r.Header.Get("X-NuGet-ApiKey"))

	if authHdr != "" {
		scheme, rest, hasSpace := strings.Cut(authHdr, " ")
		if hasSpace {
			rest = strings.TrimSpace(rest)
			switch strings.ToLower(scheme) {
			case "basic":
				raw, err := base64.StdEncoding.DecodeString(rest)
				if err != nil {
					return Principal{}, false
				}
				user, pass, ok := strings.Cut(string(raw), ":")
				if !ok {
					return Principal{}, false
				}
				return a.authenticateBasic(user, pass)
			case "bearer":
				return a.authenticateToken(rest)
			default:
				return Principal{}, false
			}
		}
		// Raw Authorization: <token> header (used by Cargo sparse registries).
		return a.authenticateToken(scheme)
	}

	if apiKey != "" {
		return a.authenticateToken(apiKey)
	}

	if a.anonymous != nil {
		return *a.anonymous, true
	}
	return Principal{}, false
}

// AuthorizeAction authenticates r and checks whether the resolved principal is
// permitted to perform action on repo. It returns:
//   - (principal, http.StatusOK) when allowed
//   - (Principal{}, http.StatusUnauthorized) when unauthenticated or when an
//     anonymous caller lacks permission (so clients prompt/send credentials)
//   - (principal, http.StatusForbidden) when an authenticated caller lacks
//     permission for (repo, action)
func (a *BasicAuthenticator) AuthorizeAction(r *http.Request, repo string, action Action) (Principal, int) {
	p, ok := a.AuthenticateRequest(r)
	if !ok {
		return Principal{}, http.StatusUnauthorized
	}
	if p.Can(repo, action) {
		return p, http.StatusOK
	}
	if p.Anonymous {
		return Principal{}, http.StatusUnauthorized
	}
	return p, http.StatusForbidden
}

// AuthorizeList authenticates r for a catalog or search endpoint where individual
// repositories will be filtered by p.Can(repo, ActionPull).
func (a *BasicAuthenticator) AuthorizeList(r *http.Request) (Principal, int) {
	p, ok := a.AuthenticateRequest(r)
	if !ok {
		return Principal{}, http.StatusUnauthorized
	}
	if p.HasAnyAction(ActionPull) {
		return p, http.StatusOK
	}
	if p.Anonymous {
		return Principal{}, http.StatusUnauthorized
	}
	return p, http.StatusForbidden
}

func actionForOCIMethod(method string) Action {
	switch method {
	case http.MethodGet, http.MethodHead:
		return ActionPull
	case http.MethodDelete:
		return ActionDelete
	default:
		return ActionPush
	}
}

// Authorize implements ociserver.Authorizer, verifying credentials (Basic or
// Bearer/API token) and enforcing per-repository pull/push/delete permissions.
func (a *BasicAuthenticator) Authorize(w http.ResponseWriter, r *http.Request, repo, _ string, next http.Handler) {
	var (
		p      Principal
		status int
	)
	if repo == "" {
		// Base /v2/ ping or /v2/_catalog.
		p, status = a.AuthorizeList(r)
	} else {
		p, status = a.AuthorizeAction(r, repo, actionForOCIMethod(r.Method))
	}
	switch status {
	case http.StatusOK:
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	case http.StatusForbidden:
		ociserver.DeniedError("insufficient permissions").ServeHTTP(w, r)
	default:
		ociserver.UnauthorizedError(a.challenge).ServeHTTP(w, r)
	}
}

// Middleware wraps an http.Handler requiring authentication (or anonymous pull).
func (a *BasicAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Authorize(w, r, "", "", next)
	})
}
