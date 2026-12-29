package ui

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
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
	secret []byte
	ttl    time.Duration
	now    func() time.Time
}

func newSessionManager(ttl time.Duration) (*sessionManager, error) {
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return &sessionManager{
		secret: secret,
		ttl:    ttl,
		now:    time.Now,
	}, nil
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
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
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
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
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
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\r\n") {
		return "/"
	}
	if raw == "/_login" || strings.HasPrefix(raw, "/_login?") {
		return "/"
	}
	return raw
}

var errInvalidCredentials = errors.New("invalid username or password")
