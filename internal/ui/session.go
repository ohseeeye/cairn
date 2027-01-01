package ui

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
)

const (
	sessionCookieName = "cairn_session"
	defaultSessionTTL = 24 * time.Hour
)

type sessionPayload struct {
	Username  string `json:"u,omitempty"`
	TokenName string `json:"t,omitempty"`
	ExpiresAt int64  `json:"e"`
}

type sessionManager struct {
	secret      []byte
	ttl         time.Duration
	externalURL string
	trustProxy  func(*http.Request) bool
	now         func() time.Time
}

func newSessionManager(ttl time.Duration, secret []byte, externalURL string, trustProxy func(*http.Request) bool) (*sessionManager, error) {
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	var key []byte
	if len(secret) > 0 {
		key = append([]byte(nil), secret...)
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	}
	return &sessionManager{
		secret:      key,
		ttl:         ttl,
		externalURL: externalURL,
		trustProxy:  trustProxy,
		now:         time.Now,
	}, nil
}

// LoadSessionSecretFromFile reads a UI session signing secret from path. Raw
// 32-byte keys are used directly; arbitrary non-empty passphrase files (>= 16
// bytes after trimming surrounding whitespace) are hashed with SHA-256 to a
// 32-byte HMAC key.
func LoadSessionSecretFromFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ui session secret %q: %w", path, err)
	}
	if len(raw) == 32 {
		return raw, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 16 {
		return nil, fmt.Errorf("ui session secret %q must be at least 16 bytes", path)
	}
	sum := sha256.Sum256(trimmed)
	return sum[:], nil
}

// LoadOrCreateSessionSecret loads an existing 32-byte UI session key from path
// or atomically creates and persists a fresh 32-byte key (mode 0600).
func LoadOrCreateSessionSecret(path string) ([]byte, error) {
	if key, err := LoadSessionSecretFromFile(path); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate ui session secret: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create ui session secret dir: %w", err)
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, key, 0o600); err != nil {
		return nil, fmt.Errorf("write ui session secret: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("persist ui session secret: %w", err)
	}
	return key, nil
}

func firstForwardedProto(r *http.Request) string {
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		return ""
	}
	first, _, _ := strings.Cut(proto, ",")
	return strings.ToLower(strings.TrimSpace(first))
}

func (m *sessionManager) isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m.externalURL)), "https://") {
		return true
	}
	if m.trustProxy != nil && m.trustProxy(r) && firstForwardedProto(r) == "https" {
		return true
	}
	return false
}

func (m *sessionManager) sign(payload sessionPayload) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig, nil
}

func (m *sessionManager) verify(cookieVal string) (sessionPayload, bool) {
	body, sigStr, ok := strings.Cut(cookieVal, ".")
	if !ok || body == "" || sigStr == "" {
		return sessionPayload{}, false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return sessionPayload{}, false
	}
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(body))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return sessionPayload{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return sessionPayload{}, false
	}
	var p sessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return sessionPayload{}, false
	}
	if p.ExpiresAt <= m.now().Unix() {
		return sessionPayload{}, false
	}
	if p.Username == "" && p.TokenName == "" {
		return sessionPayload{}, false
	}
	return p, true
}

func (m *sessionManager) setCookie(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	payload := sessionPayload{
		Username:  p.Username,
		TokenName: p.TokenName,
		ExpiresAt: m.now().Add(m.ttl).Unix(),
	}
	val, err := m.sign(payload)
	if err != nil {
		return err
	}
	secure := m.isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
	return nil
}

func (m *sessionManager) clearCookie(w http.ResponseWriter, r *http.Request) {
	secure := m.isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (m *sessionManager) resolvePrincipal(r *http.Request, a *auth.BasicAuthenticator) (auth.Principal, bool) {
	if a == nil {
		return auth.Principal{FullAccess: true}, true
	}
	// When multi-tenant gateway auth is active, always authenticate via the
	// gateway JWT so tenant boundaries are enforced per-request and never
	// bypassed by a stale browser session cookie.
	if a.HasGateway() {
		if p, ok := a.AuthenticateRequest(r); ok {
			return p, true
		}
		if a.RequiresNamespace() {
			return auth.Principal{}, false
		}
	}
	// 1. Check signed browser session cookie first.
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if payload, ok := m.verify(c.Value); ok {
			if payload.Username != "" {
				if p, ok := a.PrincipalForUsername(payload.Username); ok {
					return p, true
				}
			}
			if payload.TokenName != "" {
				if p, ok := a.PrincipalForTokenName(payload.TokenName); ok {
					return p, true
				}
			}
		}
	}
	// 2. Allow Authorization header (Basic / Bearer) or configured anonymous access.
	if p, ok := a.AuthenticateRequest(r); ok {
		return p, true
	}
	return auth.Principal{}, false
}

func safeNextURL(raw string) string {
	if raw == "" {
		return "/"
	}
	for i := range len(raw) {
		c := raw[i]
		if c == '\\' || c <= 0x20 || c == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return "/"
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	if u.Path == "/_login" || strings.HasPrefix(u.Path, "/_login/") {
		return "/"
	}
	return u.RequestURI()
}

var errInvalidCredentials = errors.New("invalid username or password")
