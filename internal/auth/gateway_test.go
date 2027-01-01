package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci/ocimem"
	"golang.org/x/crypto/ssh"
)

func signTestGatewayJWT(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr := map[string]string{"alg": "EdDSA", "typ": "JWT"}
	if kid != "" {
		hdr["kid"] = kid
	}
	hdrB, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	payB, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	in := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	sig := ed25519.Sign(priv, []byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestGatewayAuth_VerifyAndRotationAndSecurityInvariants(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Test PEM and base64 key parsing.
	pkixDER, err := x509.MarshalPKIXPublicKey(pub1)
	if err != nil {
		t.Fatal(err)
	}
	pub1PEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})
	parsedPEM, err := ParseEd25519PublicKey(pub1PEM)
	if err != nil || !parsedPEM.Equal(pub1) {
		t.Fatalf("ParseEd25519PublicKey PEM failed: %v", err)
	}
	parsedB64, err := ParseEd25519PublicKey([]byte(base64.StdEncoding.EncodeToString(pub2)))
	if err != nil || !parsedB64.Equal(pub2) {
		t.Fatalf("ParseEd25519PublicKey base64 failed: %v", err)
	}

	fixedNow := time.Unix(1735660810, 0).UTC()
	cidr, err := ParseTrustedCIDR("172.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}

	a, err := NewAuthenticator(AuthenticatorOptions{
		Gateway: &GatewayAuthOptions{
			PublicKey:        pub1,
			PublicKeys:       map[string]ed25519.PublicKey{"v1": pub1, "v2": pub2},
			TrustedCIDRs:     []netip.Prefix{cidr},
			RequireNamespace: true,
			ClockSkew:        10 * time.Second,
			Now:              func() time.Time { return fixedNow },
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	validClaims := map[string]any{
		"iss":    "cairn-gateway",
		"aud":    "cairn",
		"iat":    fixedNow.Add(-5 * time.Second).Unix(),
		"exp":    fixedNow.Add(25 * time.Second).Unix(),
		"ns":     "acme",
		"sub":    "ts:56317844550325451",
		"login":  "alice@acme.com",
		"tagged": false,
		"tags":   []string{},
		"perms":  []map[string]any{{"match": []string{"**"}, "actions": []string{"pull", "push"}}},
	}

	// Valid JWT signed with rotated key v2 succeeds.
	tokV2 := signTestGatewayJWT(t, priv2, "v2", validClaims)
	req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	req.RemoteAddr = "172.20.0.5:44321"
	req.Header.Set(DefaultGatewayHeader, tokV2)

	enriched, ok := a.PrepareGatewayRequest(req)
	if !ok {
		t.Fatal("PrepareGatewayRequest rejected valid v2 JWT")
	}
	if storage.NamespaceFromContext(enriched.Context()) != "acme" {
		t.Errorf("namespace = %q, want acme", storage.NamespaceFromContext(enriched.Context()))
	}
	if !storage.IsTrustedProxyContext(enriched.Context()) {
		t.Error("expected trusted proxy context to be set")
	}
	p, ok := a.AuthenticateRequest(enriched)
	if !ok {
		t.Fatal("AuthenticateRequest failed on prepared gateway request")
	}
	if p.FullAccess {
		t.Fatal("gateway principal must NEVER have FullAccess=true")
	}
	if !p.ViaProxy || p.Namespace != "acme" || p.UserID != "ts:56317844550325451" || p.Username != "alice@acme.com" {
		t.Errorf("unexpected principal: %+v", p)
	}
	if p.KeyOwner() != "ts:56317844550325451" {
		t.Errorf("KeyOwner = %q", p.KeyOwner())
	}
	if !p.Can("app", ActionPush) || p.Can("app", ActionDelete) {
		t.Errorf("unexpected permissions on principal: %+v", p.Permissions)
	}

	// Untrusted source IP rejected when trusted_cidrs is configured.
	reqBadIP := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	reqBadIP.RemoteAddr = "10.0.0.9:1234"
	reqBadIP.Header.Set(DefaultGatewayHeader, tokV2)
	if _, ok := a.PrepareGatewayRequest(reqBadIP); ok {
		t.Fatal("expected untrusted IP to be rejected")
	}

	// Expired JWT rejected.
	expiredClaims := map[string]any{
		"iss":   "cairn-gateway",
		"aud":   "cairn",
		"iat":   fixedNow.Add(-60 * time.Second).Unix(),
		"exp":   fixedNow.Add(-20 * time.Second).Unix(),
		"ns":    "acme",
		"sub":   "ts:1",
		"login": "alice@acme.com",
		"perms": []map[string]any{{"match": []string{"**"}, "actions": []string{"pull"}}},
	}
	reqExp := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	reqExp.RemoteAddr = "172.20.0.5:44321"
	reqExp.Header.Set(DefaultGatewayHeader, signTestGatewayJWT(t, priv1, "v1", expiredClaims))
	if _, ok := a.PrepareGatewayRequest(reqExp); ok {
		t.Fatal("expected expired JWT to be rejected")
	}

	// Missing gateway header fails closed when RequireNamespace=true.
	reqMissing := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	reqMissing.RemoteAddr = "172.20.0.5:44321"
	if _, ok := a.PrepareGatewayRequest(reqMissing); ok {
		t.Fatal("expected missing gateway header to be rejected when require_namespace=true")
	}
}

func TestStorageKeyStore_NamespaceIsolation(t *testing.T) {
	raw := ocimem.New()
	ks := NewStorageKeyStore(storage.NewOCIUserKeyStore(raw), func(string) (Principal, bool) {
		return Principal{}, false // SaaS users are not listed in static YAML
	}, 0)

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	authLine := string(ssh.MarshalAuthorizedKey(sshPub))

	ctxAcme := WithPrincipal(storage.WithNamespace(context.Background(), "acme"), Principal{
		Namespace: "acme",
		UserID:    "ts:1001",
		Username:  "alice@acme.com",
	})
	ctxBeta := WithPrincipal(storage.WithNamespace(context.Background(), "beta"), Principal{
		Namespace: "beta",
		UserID:    "ts:2002",
		Username:  "bob@beta.com",
	})

	if _, err := ks.AddSSHKey(ctxAcme, "ts:1001", "laptop", authLine); err != nil {
		t.Fatalf("AddSSHKey(acme): %v", err)
	}
	if owner, ok := ks.LookupSSHSigner(ctxAcme, sshPub); !ok || owner != "alice@acme.com" {
		t.Fatalf("LookupSSHSigner(acme) = (%q, %v), want (alice@acme.com, true)", owner, ok)
	}
	if owner, ok := ks.LookupSSHSigner(ctxBeta, sshPub); ok {
		t.Fatalf("LookupSSHSigner(beta) leaked acme key: owner=%q", owner)
	}
}
