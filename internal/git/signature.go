package git

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	"golang.org/x/crypto/ssh"
)

// SignatureStatus classifies the verification result of a Git commit or tag signature.
type SignatureStatus string

const (
	SigStatusNone       SignatureStatus = ""
	SigStatusVerified   SignatureStatus = "verified"
	SigStatusUnverified SignatureStatus = "unverified"
	SigStatusInvalid    SignatureStatus = "invalid"
)

// SignatureInfo describes the outcome of verifying a Git commit or tag signature.
type SignatureInfo struct {
	Status SignatureStatus
	Format string // "ssh" or "gpg"
	Signer string // matched Cairn username when Status == SigStatusVerified
	KeyID  string // SSH SHA256 fingerprint or PGP key ID
	Reason string // human-readable detail when unverified or invalid
}

// VerifyCommitSignature verifies the embedded SSHSIG or OpenPGP signature on c
// against keyStore (if non-nil). Unsigned commits return Status == SigStatusNone.
func VerifyCommitSignature(ctx context.Context, c *object.Commit, keyStore auth.KeyStore) SignatureInfo {
	if c == nil || strings.TrimSpace(c.PGPSignature) == "" {
		return SignatureInfo{Status: SigStatusNone}
	}
	payload, err := encodeCommitWithoutSignature(c)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to encode commit payload"}
	}
	return verifyDetachedSignature(ctx, payload, c.PGPSignature, keyStore)
}

// VerifyTagSignature verifies the embedded SSHSIG or OpenPGP signature on an
// annotated Git tag against keyStore (if non-nil).
func VerifyTagSignature(ctx context.Context, tag *object.Tag, keyStore auth.KeyStore) SignatureInfo {
	if tag == nil || strings.TrimSpace(tag.PGPSignature) == "" {
		return SignatureInfo{Status: SigStatusNone}
	}
	payload, err := encodeTagWithoutSignature(tag)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to encode tag payload"}
	}
	return verifyDetachedSignature(ctx, payload, tag.PGPSignature, keyStore)
}

func encodeCommitWithoutSignature(c *object.Commit) ([]byte, error) {
	enc := &plumbing.MemoryObject{}
	if err := c.EncodeWithoutSignature(enc); err != nil {
		return nil, err
	}
	r, err := enc.Reader()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func encodeTagWithoutSignature(tag *object.Tag) ([]byte, error) {
	enc := &plumbing.MemoryObject{}
	if err := tag.EncodeWithoutSignature(enc); err != nil {
		return nil, err
	}
	r, err := enc.Reader()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func verifyDetachedSignature(ctx context.Context, payload []byte, armor string, keyStore auth.KeyStore) SignatureInfo {
	trimmed := strings.TrimSpace(armor)
	switch {
	case strings.Contains(trimmed, "-----BEGIN SSH SIGNATURE-----"):
		return verifySSHSig(ctx, payload, trimmed, keyStore)
	case strings.Contains(trimmed, "-----BEGIN PGP SIGNATURE-----"):
		return verifyPGPSig(ctx, payload, trimmed, keyStore)
	default:
		return SignatureInfo{Status: SigStatusInvalid, Reason: "unsupported signature format"}
	}
}

const (
	sshSigMagic     = "SSHSIG"
	sshSigNamespace = "git"
)

type sshSigBlob struct {
	Version       uint32
	PublicKey     []byte
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Signature     []byte
}

type sshSigMessage struct {
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Hash          []byte
}

// verifySSHSig implements OpenSSH PROTOCOL.sshsig verification in pure Go.
func verifySSHSig(ctx context.Context, payload []byte, armor string, keyStore auth.KeyStore) SignatureInfo {
	block, _ := pem.Decode([]byte(armor))
	if block == nil || block.Type != "SSH SIGNATURE" {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", Reason: "malformed SSH signature armor"}
	}
	if len(block.Bytes) < len(sshSigMagic) || string(block.Bytes[:len(sshSigMagic)]) != sshSigMagic {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", Reason: "invalid SSHSIG magic preamble"}
	}
	var blob sshSigBlob
	if err := ssh.Unmarshal(block.Bytes[len(sshSigMagic):], &blob); err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", Reason: "malformed SSHSIG blob"}
	}
	if blob.Version != 1 {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", Reason: fmt.Sprintf("unsupported SSHSIG version %d", blob.Version)}
	}
	if blob.Namespace != sshSigNamespace {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", Reason: fmt.Sprintf("unexpected SSHSIG namespace %q", blob.Namespace)}
	}

	pubKey, err := ssh.ParsePublicKey(blob.PublicKey)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", Reason: "invalid SSH public key"}
	}
	fp := ssh.FingerprintSHA256(pubKey)

	var sig ssh.Signature
	if err := ssh.Unmarshal(blob.Signature, &sig); err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", KeyID: fp, Reason: "malformed SSH signature"}
	}

	var digest []byte
	switch blob.HashAlgorithm {
	case "sha256":
		sum := sha256.Sum256(payload)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(payload)
		digest = sum[:]
	default:
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", KeyID: fp, Reason: fmt.Sprintf("unsupported hash %q", blob.HashAlgorithm)}
	}

	msg := make([]byte, 0, len(sshSigMagic)+128)
	msg = append(msg, sshSigMagic...)
	msg = append(msg, ssh.Marshal(sshSigMessage{
		Namespace:     blob.Namespace,
		Reserved:      blob.Reserved,
		HashAlgorithm: blob.HashAlgorithm,
		Hash:          digest,
	})...)

	if err := pubKey.Verify(msg, &sig); err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Format: "ssh", KeyID: fp, Reason: "cryptographic verification failed"}
	}

	if keyStore != nil {
		if owner, ok := keyStore.LookupSSHSigner(ctx, pubKey); ok {
			return SignatureInfo{
				Status: SigStatusVerified,
				Format: "ssh",
				Signer: owner,
				KeyID:  fp,
			}
		}
	}
	return SignatureInfo{
		Status: SigStatusUnverified,
		Format: "ssh",
		KeyID:  fp,
		Reason: "signing SSH key is not registered to any Cairn user",
	}
}

func verifyPGPSig(ctx context.Context, payload []byte, armor string, keyStore auth.KeyStore) SignatureInfo {
	if keyStore == nil {
		return SignatureInfo{
			Status: SigStatusUnverified,
			Format: "gpg",
			Reason: "no trusted GPG keys configured",
		}
	}
	owned := keyStore.PGPKeyRing(ctx)
	if len(owned) == 0 {
		return SignatureInfo{
			Status: SigStatusUnverified,
			Format: "gpg",
			Reason: "no trusted GPG keys configured",
		}
	}
	keyring := make(openpgp.EntityList, 0, len(owned))
	ownersByKeyID := make(map[uint64]string, len(owned))
	for _, k := range owned {
		if k.Entity == nil {
			continue
		}
		keyring = append(keyring, k.Entity)
		ownersByKeyID[k.Entity.PrimaryKey.KeyId] = k.Owner
	}

	signer, err := openpgp.CheckArmoredDetachedSignature(keyring, bytes.NewReader(payload), strings.NewReader(armor), nil)
	if err != nil {
		if errors.Is(err, pgperrors.ErrUnknownIssuer) {
			return SignatureInfo{
				Status: SigStatusUnverified,
				Format: "gpg",
				Reason: "signing GPG key is not registered to any Cairn user",
			}
		}
		return SignatureInfo{
			Status: SigStatusInvalid,
			Format: "gpg",
			Reason: err.Error(),
		}
	}
	keyID := signer.PrimaryKey.KeyIdShortString()
	return SignatureInfo{
		Status: SigStatusVerified,
		Format: "gpg",
		Signer: ownersByKeyID[signer.PrimaryKey.KeyId],
		KeyID:  keyID,
	}
}
