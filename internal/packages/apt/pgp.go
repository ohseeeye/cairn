package apt

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const (
	defaultKeyName  = "Cairn APT Repository"
	defaultKeyEmail = "apt@cairn.local"
	defaultRSABits  = 3072
)

// Signer signs Debian APT Release metadata (InRelease clearsign and Release.gpg
// detached signature) and exports the corresponding ASCII-armored public key.
type Signer struct {
	entity      *openpgp.Entity
	publicArmor []byte
	fingerprint string
}

// GenerateSigner generates a fresh OpenPGP v4 RSA-3072 signing keypair and
// returns both the Signer and its ASCII-armored private key block.
func GenerateSigner(name, email string) (*Signer, []byte, error) {
	return generateSignerWithBits(name, email, defaultRSABits)
}

func generateSignerWithBits(name, email string, bits int) (*Signer, []byte, error) {
	if strings.TrimSpace(name) == "" {
		name = defaultKeyName
	}
	if strings.TrimSpace(email) == "" {
		email = defaultKeyEmail
	}
	cfg := &packet.Config{
		Algorithm:   packet.PubKeyAlgoRSA,
		RSABits:     bits,
		DefaultHash: crypto.SHA256,
	}
	entity, err := openpgp.NewEntity(name, "", email, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("generate apt signing key: %w", err)
	}
	privArmor, err := armorPrivateKey(entity)
	if err != nil {
		return nil, nil, err
	}
	signer, err := newSignerFromEntity(entity)
	if err != nil {
		return nil, nil, err
	}
	return signer, privArmor, nil
}

// LoadSignerFromBytes loads an unencrypted ASCII-armored (or binary) OpenPGP
// private key for signing APT Release files.
func LoadSignerFromBytes(data []byte) (*Signer, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("apt signing key is empty")
	}
	var (
		keyring openpgp.EntityList
		err     error
	)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP")) {
		keyring, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(trimmed))
	} else {
		keyring, err = openpgp.ReadKeyRing(bytes.NewReader(trimmed))
	}
	if err != nil {
		return nil, fmt.Errorf("parse apt signing key: %w", err)
	}
	for _, e := range keyring {
		priv, err := resolveSigningPrivateKey(e, time.Now())
		if err != nil {
			continue
		}
		if priv.Encrypted {
			return nil, errors.New("apt signing key must not be passphrase-encrypted")
		}
		return newSignerFromEntity(e)
	}
	return nil, errors.New("apt signing key does not contain a private key")
}

// resolveSigningPrivateKey selects the active signing private key for entity,
// matching OpenPGP signing-subkey preference (preferring a valid [S] subkey
// when present, e.g. when the primary key is certify-only [C]).
func resolveSigningPrivateKey(entity *openpgp.Entity, now time.Time) (*packet.PrivateKey, error) {
	if entity == nil {
		return nil, errors.New("nil openpgp entity")
	}
	if sk, ok := entity.SigningKey(now); ok && sk.PrivateKey != nil {
		return sk.PrivateKey, nil
	}
	if entity.PrivateKey != nil {
		return entity.PrivateKey, nil
	}
	return nil, errors.New("openpgp entity has no private signing key")
}

// LoadSignerFromFile reads an OpenPGP private key from path.
func LoadSignerFromFile(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read apt signing key %q: %w", path, err)
	}
	return LoadSignerFromBytes(data)
}

// LoadOrCreateSigner loads an existing PGP signing key from keyPath if present,
// or generates and persists a new key at keyPath (mode 0600) for zero-config
// single-node persistence.
func LoadOrCreateSigner(keyPath string) (*Signer, error) {
	data, err := os.ReadFile(keyPath)
	if err == nil {
		return LoadSignerFromBytes(data)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read apt signing key %q: %w", keyPath, err)
	}
	signer, privArmor, err := GenerateSigner(defaultKeyName, defaultKeyEmail)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return nil, fmt.Errorf("create apt key directory: %w", err)
	}
	// Write atomically so concurrent startups or crashes never leave a truncated key.
	tmpPath := keyPath + ".tmp"
	if err := os.WriteFile(tmpPath, privArmor, 0o600); err != nil {
		return nil, fmt.Errorf("write apt signing key: %w", err)
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("persist apt signing key: %w", err)
	}
	return signer, nil
}

func newSignerFromEntity(entity *openpgp.Entity) (*Signer, error) {
	pubArmor, err := armorPublicKey(entity)
	if err != nil {
		return nil, err
	}
	return &Signer{
		entity:      entity,
		publicArmor: pubArmor,
		fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint)),
	}, nil
}

func armorPrivateKey(entity *openpgp.Entity) ([]byte, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.SerializePrivate(w, nil); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func armorPublicKey(entity *openpgp.Entity) ([]byte, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.Serialize(w); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// PublicKeyArmor returns the ASCII-armored PGP public key served at /pkg/apt/key.gpg.
func (s *Signer) PublicKeyArmor() []byte {
	return append([]byte(nil), s.publicArmor...)
}

// Fingerprint returns the uppercase hex fingerprint of the signing key.
func (s *Signer) Fingerprint() string {
	return s.fingerprint
}

// SignRelease signs a Debian Release file, producing both InRelease
// (clearsigned) and Release.gpg (detached ASCII-armored signature) using SHA-256.
func (s *Signer) SignRelease(release []byte) (inRelease []byte, releaseGPG []byte, err error) {
	now := time.Now()
	cfg := &packet.Config{
		DefaultHash: crypto.SHA256,
		Time:        func() time.Time { return now },
	}
	privKey, err := resolveSigningPrivateKey(s.entity, now)
	if err != nil {
		return nil, nil, fmt.Errorf("select signing key: %w", err)
	}

	var clearBuf bytes.Buffer
	cw, err := clearsign.Encode(&clearBuf, privKey, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("clearsign Release: %w", err)
	}
	if _, err := cw.Write(release); err != nil {
		_ = cw.Close()
		return nil, nil, fmt.Errorf("write clearsign body: %w", err)
	}
	if err := cw.Close(); err != nil {
		return nil, nil, fmt.Errorf("close clearsign: %w", err)
	}
	if !bytes.HasSuffix(clearBuf.Bytes(), []byte("\n")) {
		clearBuf.WriteByte('\n')
	}

	var detachBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&detachBuf, s.entity, bytes.NewReader(release), cfg); err != nil {
		return nil, nil, fmt.Errorf("detach-sign Release: %w", err)
	}
	if !bytes.HasSuffix(detachBuf.Bytes(), []byte("\n")) {
		detachBuf.WriteByte('\n')
	}
	return clearBuf.Bytes(), detachBuf.Bytes(), nil
}

// RunGenerateKey implements the "cairn generate-apt-key" CLI subcommand.
func RunGenerateKey(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("generate-apt-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", defaultKeyName, "PGP key identity name")
	email := fs.String("email", defaultKeyEmail, "PGP key identity email")
	outFile := fs.String("out", "", "optional file path to write the private key (mode 0600)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected arguments")
	}
	signer, privArmor, err := GenerateSigner(*name, *email)
	if err != nil {
		return err
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, privArmor, 0o600); err != nil {
			return fmt.Errorf("write %q: %w", *outFile, err)
		}
		_, err = fmt.Fprintf(stdout, "wrote APT signing key to %s (fingerprint: %s)\n", *outFile, signer.Fingerprint())
		return err
	}
	_, _ = fmt.Fprintf(stderr, "fingerprint: %s\n", signer.Fingerprint())
	_, err = stdout.Write(privArmor)
	return err
}
