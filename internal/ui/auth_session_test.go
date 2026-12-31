package ui_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/ui"
	"golang.org/x/crypto/bcrypt"
)

func TestForgeUIAuthSessionsAndScoping(t *testing.T) {
	reg := seedTestRegistry(t)
	aliceHash, err := auth.HashBcrypt("alice-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	bobHash, err := auth.HashBcrypt("bob-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	ciToken, ciTokenHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}

	// Strict authenticator (no anonymous pull).
	strictAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{Username: "alice", PasswordHash: aliceHash},
			{
				Username:     "bob",
				PasswordHash: bobHash,
				Permissions: []auth.Permission{
					{Match: []string{"public/**", "acme/sdk/npm"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
		},
		Tokens: []auth.Token{
			{
				Name:      "ci-cargo",
				TokenHash: ciTokenHash,
				Permissions: []auth.Permission{
					{Match: []string{"acme-rs/cargo"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Auth:        strictAuth,
		SessionTTL:  time.Hour,
		ExternalURL: "https://cairn.example.com",
		LogoSVG:     []byte(`<svg/>`),
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	// Unauthenticated GET / redirects to /_login.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_login?next=%2F" {
		t.Fatalf("unauth GET / = %d loc=%q; want 303 /_login?next=%%2F", rec.Code, rec.Header().Get("Location"))
	}

	// Logo stays accessible without auth.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/favicon.svg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth GET /favicon.svg = %d; want 200", rec.Code)
	}

	// Bad credentials return 401 with proper HTML & no-store headers.
	badForm := url.Values{"username": {"bob"}, "password": {"wrong"}, "next": {"/"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(badForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d; want 401", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("bad login headers: Content-Type=%q Cache-Control=%q", rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"))
	}

	// Cross-origin POST /_login is rejected by CSRF protection.
	evilReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(badForm))
	evilReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	evilReq.Header.Set("Origin", "https://evil.example")
	evilReq.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, evilReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login = %d; want 403", rec.Code)
	}

	// Sign in as scoped user bob.
	bobForm := url.Values{"username": {"bob"}, "password": {"bob-pass"}, "next": {"/"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(bobForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("bob login = %d loc=%q; want 303 /", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "cairn_session" {
		t.Fatalf("expected cairn_session cookie, got %+v", cookies)
	}
	bobCookie := cookies[0]

	// Bob sees public/app and @acme/sdk, but NOT acme/app or acme-rs.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob GET / = %d; want 200", rec.Code)
	}
	bobCatalog := rec.Body.String()
	if !strings.Contains(bobCatalog, "public/app") || !strings.Contains(bobCatalog, "@acme/sdk") {
		t.Errorf("bob catalog missing permitted repos")
	}
	if strings.Contains(bobCatalog, "acme/app") || strings.Contains(bobCatalog, "acme-rs") {
		t.Errorf("bob catalog leaked restricted repos")
	}

	// Bob is forbidden from restricted package detail page and ociui tag list.
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/cargo/acme-rs/cargo", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("bob GET restricted package = %d; want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/acme/app/tags/list", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "v1") || (rec.Code == http.StatusOK && !strings.Contains(strings.ToLower(rec.Body.String()), "denied")) {
		t.Errorf("bob GET restricted ociui repo leaked tag or missed denial: status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_oci/public/app/tags/list", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "latest") {
		t.Errorf("bob GET permitted ociui repo = %d (missing latest tag)", rec.Code)
	}

	// Sign out clears session cookie.
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_logout", nil)
	req.AddCookie(bobCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /_logout = %d; want 303", rec.Code)
	}
	logoutCookies := rec.Result().Cookies()
	if len(logoutCookies) == 0 || logoutCookies[0].MaxAge >= 0 {
		t.Errorf("expected expired cookie on logout, got %+v", logoutCookies)
	}

	// Sign in with API token (blank username + token in password field).
	tokForm := url.Values{"username": {""}, "password": {ciToken}, "next": {"/"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(tokForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("token login = %d; want 303", rec.Code)
	}
	tokCookie := rec.Result().Cookies()[0]

	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	req.AddCookie(tokCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token GET / = %d; want 200", rec.Code)
	}
	tokBody := rec.Body.String()
	if !strings.Contains(tokBody, "token:ci-cargo") || !strings.Contains(tokBody, "acme-rs") || strings.Contains(tokBody, "public/app") {
		t.Errorf("token session scoping mismatch")
	}

	// Anonymous pull allows browsing public/** while redirecting private package views to /_login.
	anonAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{{Username: "alice", PasswordHash: aliceHash}},
		AnonymousPermissions: []auth.Permission{
			{Match: []string{"public/**"}, Actions: []auth.Action{auth.ActionPull}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	anonUI, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Auth:        anonAuth,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	anonUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("anon GET / = %d; want 200", rec.Code)
	}
	anonBody := rec.Body.String()
	if !strings.Contains(anonBody, "public/app") || strings.Contains(anonBody, "acme/app") || !strings.Contains(anonBody, "Sign in") {
		t.Errorf("anon GET / content mismatch")
	}

	rec = httptest.NewRecorder()
	anonUI.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/acme/sdk/npm", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_login?next=") {
		t.Errorf("anon GET private package = %d loc=%q; want 303 /_login", rec.Code, rec.Header().Get("Location"))
	}
}

func TestForgeUIProxyAuth(t *testing.T) {
	reg := seedTestRegistry(t)
	proxyAuth, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{Username: "alice@example.com"},
				{
					Username: "bob@example.com",
					Permissions: []auth.Permission{
						{Match: []string{"public/**"}, Actions: []auth.Action{auth.ActionPull}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Auth:        proxyAuth,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted peer spoofing header redirects to /_login.
	spoofReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	spoofReq.RemoteAddr = "203.0.113.5:1234"
	spoofReq.Header.Set("Tailscale-User-Login", "alice@example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, spoofReq)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_login?next=%2F" {
		t.Fatalf("spoofed GET / = %d loc=%q; want 303 /_login?next=%%2F", rec.Code, rec.Header().Get("Location"))
	}

	// Proxy-only /_login explains reverse-proxy auth instead of showing a password form.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/_login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "reverse proxy") || strings.Contains(rec.Body.String(), `name="password"`) {
		t.Fatalf("proxy-only /_login unexpected response: status=%d", rec.Code)
	}

	// Trusted scoped proxy user bob@example.com signs in automatically without a Sign out button.
	bobReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	bobReq.RemoteAddr = "127.0.0.1:4242"
	bobReq.Header.Set("Tailscale-User-Login", "bob@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bobReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob proxy GET / = %d; want 200", rec.Code)
	}
	bobBody := rec.Body.String()
	if !strings.Contains(bobBody, "bob@example.com") || strings.Contains(bobBody, "Sign out") {
		t.Errorf("bob proxy header UI mismatch (want user pill without Sign out)")
	}
	if !strings.Contains(bobBody, "public/app") || strings.Contains(bobBody, "acme/app") || strings.Contains(bobBody, "@acme/sdk") {
		t.Errorf("bob proxy catalog scoping mismatch")
	}

	// Bob gets 403 on restricted package detail.
	bobPkgReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/acme/sdk/npm", nil)
	bobPkgReq.RemoteAddr = "127.0.0.1:4242"
	bobPkgReq.Header.Set("Tailscale-User-Login", "bob@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bobPkgReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("bob proxy restricted package = %d; want 403", rec.Code)
	}

	// Trusted full-access proxy user alice@example.com sees everything.
	aliceReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/", nil)
	aliceReq.RemoteAddr = "127.0.0.1:4242"
	aliceReq.Header.Set("Tailscale-User-Login", "alice@example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, aliceReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice proxy GET / = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "alice@example.com") || !strings.Contains(rec.Body.String(), "acme/app") || !strings.Contains(rec.Body.String(), "public/app") {
		t.Errorf("alice proxy catalog missing expected repos")
	}
}

func TestUISecurityHeadersRedirectsStatusAndManageGuards(t *testing.T) {
	reg := seedTestRegistry(t)
	ctx := t.Context()

	// Seed an npm tarball containing index.html to test /-/raw/ MIME hardening.
	var tgzBuf bytes.Buffer
	gw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gw)
	htmlBytes := []byte("<html><script>alert(1)</script></html>")
	_ = tw.WriteHeader(&tar.Header{Name: "package/index.html", Mode: 0o644, Size: int64(len(htmlBytes))})
	_, _ = tw.Write(htmlBytes)
	_ = tw.Close()
	_ = gw.Close()
	npmRouter, err := packages.NewRouter(packages.Deps{Registry: reg, Catalog: reg, Manifests: reg}, npm.New())
	if err != nil {
		t.Fatal(err)
	}
	pubBody, _ := json.Marshal(map[string]any{
		"name": "xsspkg",
		"versions": map[string]any{
			"1.0.0": map[string]any{"name": "xsspkg", "version": "1.0.0"},
		},
		"_attachments": map[string]any{
			"xsspkg-1.0.0.tgz": map[string]any{"data": base64.StdEncoding.EncodeToString(tgzBuf.Bytes())},
		},
	})
	pubRec := httptest.NewRecorder()
	npmRouter.ServeHTTP(pubRec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/npm/xsspkg", bytes.NewReader(pubBody)))
	if pubRec.Code != http.StatusCreated && pubRec.Code != http.StatusOK {
		t.Fatalf("publish xsspkg = %d %s", pubRec.Code, pubRec.Body.String())
	}

	// Mark a cached repo in labels.
	labels, err := storage.NewCachedLabelStore(reg, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(ctx, "acme/app", storage.LabelOrigin, storage.OriginCached); err != nil {
		t.Fatal(err)
	}

	adminHash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	readerHash, _ := bcrypt.GenerateFromPassword([]byte("readpass"), bcrypt.MinCost)
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Users: []auth.User{
			{Username: "admin", PasswordHash: string(adminHash)},
			{
				Username:     "reader",
				PasswordHash: string(readerHash),
				Permissions:  []auth.Permission{{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
		AnonymousPermissions: []auth.Permission{
			{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	secretFile := filepath.Join(t.TempDir(), "ui_session.key")
	secret, err := ui.LoadOrCreateSessionSecret(secretFile)
	if err != nil {
		t.Fatalf("LoadOrCreateSessionSecret: %v", err)
	}
	secret2, err := ui.LoadOrCreateSessionSecret(secretFile)
	if err != nil || !bytes.Equal(secret, secret2) {
		t.Fatalf("persisted session secret mismatch: err=%v", err)
	}

	h, err := ui.New(ui.Options{
		Registry:      reg,
		Catalog:       reg,
		Manifests:     reg,
		Labels:        labels,
		Auth:          authenticator,
		AllowManage:   true,
		GitEnabled:    false,
		SessionSecret: secret,
		Status: ui.StatusInfo{
			OCIUpstreams: []ui.UpstreamStatus{
				{Name: "dockerhub", Target: "https://internal-secret-upstream.corp", Exclude: []string{"internal/**"}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. HTML pages emit security headers and hide + New Git Repo when GitEnabled=false.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://cairn.internal/", nil)
	req.RemoteAddr = "203.0.113.99:4444" // untrusted peer
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Referrer-Policy") != "same-origin" ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), "evil.example") {
		t.Fatalf("untrusted X-Forwarded-Host poisoned rendered BaseURL")
	}
	if strings.Contains(rec.Body.String(), "/git/-/new") {
		t.Fatalf("expected + New Git Repo to be hidden when GitEnabled=false")
	}

	// POST /git/-/new returns 404 when GitEnabled=false.
	newGitReq := httptest.NewRequest(http.MethodPost, "http://cairn.internal/git/-/new", strings.NewReader("name=acme/new"))
	newGitReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	newGitReq.SetBasicAuth("admin", "adminpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newGitReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST /git/-/new when GitEnabled=false = %d; want 404", rec.Code)
	}

	// 2. safeNextURL rejects open redirect payloads via /_login submit.
	for _, badNext := range []string{`/\evil.example`, "/\t/evil.example", "//evil.example", "https://evil.example", "/_login?next=/"} {
		form := url.Values{"username": {"admin"}, "password": {"adminpass"}, "next": {badNext}}.Encode()
		loginReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_login", strings.NewReader(form))
		loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, loginReq)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
			t.Fatalf("login next=%q redirected to %d %q; want 303 /", badNext, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 3. /packages/npm/.../-/raw/.../index.html is forced to text/plain; charset=utf-8.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/npm/xsspkg/npm/-/raw/1.0.0/index.html", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET raw index.html = %d; want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("raw index.html Content-Type = %q; want text/plain; charset=utf-8", ct)
	}

	// 4. POST /_manage/<pkg>/delete-tag with tag=_index returns 400; mutating cached repo returns 403.
	delIndexReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/xsspkg/npm/delete-tag", strings.NewReader("tag=_index"))
	delIndexReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	delIndexReq.SetBasicAuth("admin", "adminpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delIndexReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("delete-tag _index = %d; want 400", rec.Code)
	}

	cachedMutReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/_manage/acme/app/delete-tag", strings.NewReader("tag=v1"))
	cachedMutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cachedMutReq.SetBasicAuth("admin", "adminpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, cachedMutReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delete-tag on cached repo = %d; want 403", rec.Code)
	}

	// 5. Anonymous GET /status redirects to /_login; non-FullAccess reader gets redacted upstream targets.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/status", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_login") {
		t.Fatalf("anon GET /status = %d loc=%q; want 303 /_login", rec.Code, rec.Header().Get("Location"))
	}
	readerStatusReq := httptest.NewRequest(http.MethodGet, "https://cairn.example.com/status", nil)
	readerStatusReq.SetBasicAuth("reader", "readpass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, readerStatusReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET /status = %d; want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "internal-secret-upstream.corp") || strings.Contains(rec.Body.String(), "internal/**") {
		t.Fatalf("non-FullAccess /status leaked upstream target or exclude pattern")
	}
}
