package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"golang.org/x/crypto/ssh"
)

// OwnedPGPKey pairs an OpenPGP public key entity with its owning Cairn username.
type OwnedPGPKey struct {
	Owner  string
	Entity *openpgp.Entity
}

// KeyStore resolves SSH public keys (for Git SSH authentication and SSHSIG
// commit/tag verification) and OpenPGP public keys (for GPG commit/tag
// verification). Implemented by [BasicAuthenticator] for static YAML config
// and designed to be swappable with a database-backed store later.
type KeyStore interface {
	// AuthenticateSSHKey maps a presented SSH public key to a Cairn Principal.
	AuthenticateSSHKey(ctx context.Context, pub ssh.PublicKey) (Principal, bool)
	// LookupSSHSigner returns the username associated with pub, if trusted.
	LookupSSHSigner(ctx context.Context, pub ssh.PublicKey) (string, bool)
	// PGPKeyRing returns all trusted OpenPGP public keys and their owners.
	PGPKeyRing(ctx context.Context) []OwnedPGPKey
}

// ParseAuthorizedKeys parses either an inline OpenSSH authorized_keys line
// (e.g. "ssh-ed25519 AAAA... comment") or a file containing one or more
// authorized_keys lines.
func ParseAuthorizedKeys(raw string) ([]ssh.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("ssh key entry must not be empty")
	}

	var data []byte
	if looksLikeInlineSSHKey(trimmed) {
		data = []byte(trimmed)
	} else {
		var err error
		data, err = os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("read ssh key file %q: %w", trimmed, err)
		}
	}

	var keys []ssh.PublicKey
	rest := data
	for len(bytes.TrimSpace(rest)) > 0 {
		pub, _, _, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return nil, fmt.Errorf("parse ssh public key: %w", err)
		}
		keys = append(keys, pub)
		rest = next
	}
	if len(keys) == 0 {
		return nil, errors.New("no ssh public keys found")
	}
	return keys, nil
}

func looksLikeInlineSSHKey(s string) bool {
	if strings.ContainsAny(s, " \t") {
		return true
	}
	for _, prefix := range []string{"ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// ParsePGPKeys parses either an inline ASCII-armored OpenPGP public key block
// or a file containing ASCII-armored or binary OpenPGP public keys.
func ParsePGPKeys(raw string) (openpgp.EntityList, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("gpg key entry must not be empty")
	}

	var data []byte
	if strings.Contains(trimmed, "-----BEGIN PGP") {
		data = []byte(trimmed)
	} else {
		var err error
		data, err = os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("read gpg key file %q: %w", trimmed, err)
		}
	}

	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("parse armored gpg key: %w", err)
		}
		if len(el) == 0 {
			return nil, errors.New("no gpg public keys found")
		}
		return el, nil
	}
	el, err := openpgp.ReadKeyRing(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse gpg keyring: %w", err)
	}
	if len(el) == 0 {
		return nil, errors.New("no gpg public keys found")
	}
	return el, nil
}

// IsInlineKeyEntry reports whether an ssh_keys or gpg_keys YAML entry is
// inline key material rather than a file path.
func IsInlineKeyEntry(raw string, isPGP bool) bool {
	trimmed := strings.TrimSpace(raw)
	if isPGP {
		return strings.Contains(trimmed, "-----BEGIN PGP")
	}
	return looksLikeInlineSSHKey(trimmed)
}
