package config_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/config"
)

func TestGatewayAuthConfig_LoadAndCIRestriction(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	dir := t.TempDir()
	pubPath := filepath.Join(dir, "gateway-public.pem")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	validYAML := `version: 1
server:
  external_url: ""
  http:
    listen: ":8080"
storage:
  sqlite:
    dir: ` + filepath.Join(dir, "data") + `
auth:
  gateway:
    header: X-Cairn-Gateway-Auth
    public_key_file: gateway-public.pem
    issuer: cairn-gateway
    audience: cairn
    require_namespace: true
`
	cfgPath := filepath.Join(dir, "cairn.yaml")
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if cfg.Auth.Mode() != "gateway" {
		t.Errorf("Auth.Mode() = %q, want gateway", cfg.Auth.Mode())
	}
	a, err := cfg.BasicAuthenticator()
	if err != nil || a == nil || !a.HasGateway() || !a.RequiresNamespace() {
		t.Fatalf("BasicAuthenticator() = (%v, %v), want gateway authenticator", a, err)
	}

	// Enabling compose CI together with multi-tenant auth.gateway must be rejected.
	ciYAML := validYAML + "\nci:\n  enabled: true\n"
	ciPath := filepath.Join(dir, "cairn-ci.yaml")
	if err := os.WriteFile(ciPath, []byte(ciYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(ciPath); err == nil || !strings.Contains(err.Error(), "auth.gateway") {
		t.Fatalf("expected error when ci.enabled + auth.gateway are combined, got %v", err)
	}
}
