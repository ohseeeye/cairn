package git

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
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

// VerifyCommitObjectSignature verifies the embedded SSHSIG or OpenPGP signature
// on the raw Git commit object h stored in store without re-encoding through
// go-git's lossy struct representation (preserving extra headers such as
// change-id, mergetag, and exact timezone offsets).
func VerifyCommitObjectSignature(ctx context.Context, store storer.EncodedObjectStorer, h plumbing.Hash, keyStore auth.KeyStore) SignatureInfo {
	if store == nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "nil object store"}
	}
	encObj, err := store.EncodedObject(plumbing.CommitObject, h)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to load raw commit object"}
	}
	raw, err := readEncodedObjectBytes(encObj)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to read raw commit object"}
	}
	payload, armor, hasSig := stripRawCommitSignature(raw)
	if !hasSig {
		return SignatureInfo{Status: SigStatusNone}
	}
	var sigTime time.Time
	if c, err := object.DecodeCommit(store, encObj); err == nil && c != nil {
		sigTime = c.Committer.When
	}
	return verifyDetachedSignature(ctx, payload, armor, sigTime, keyStore)
}

// VerifyTagObjectSignature verifies the embedded SSHSIG or OpenPGP signature
// on the raw Git annotated tag object h stored in store without lossy
// re-encoding.
func VerifyTagObjectSignature(ctx context.Context, store storer.EncodedObjectStorer, h plumbing.Hash, keyStore auth.KeyStore) SignatureInfo {
	if store == nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "nil object store"}
	}
	encObj, err := store.EncodedObject(plumbing.TagObject, h)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to load raw tag object"}
	}
	raw, err := readEncodedObjectBytes(encObj)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to read raw tag object"}
	}
	payload, armor, hasSig := stripRawTagSignature(raw)
	if !hasSig {
		return SignatureInfo{Status: SigStatusNone}
	}
	var sigTime time.Time
	if tag, err := object.DecodeTag(store, encObj); err == nil && tag != nil {
		sigTime = tag.Tagger.When
	}
	return verifyDetachedSignature(ctx, payload, armor, sigTime, keyStore)
}

// VerifyCommitSignature verifies the embedded SSHSIG or OpenPGP signature on c
// against keyStore (if non-nil). Prefer [VerifyCommitObjectSignature] when the
// raw object store is available so custom headers are preserved verbatim.
func VerifyCommitSignature(ctx context.Context, c *object.Commit, keyStore auth.KeyStore) SignatureInfo {
	if c == nil || strings.TrimSpace(c.PGPSignature) == "" {
		return SignatureInfo{Status: SigStatusNone}
	}
	payload, err := encodeCommitWithoutSignature(c)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to encode commit payload"}
	}
	return verifyDetachedSignature(ctx, payload, c.PGPSignature, c.Committer.When, keyStore)
}

// VerifyTagSignature verifies the embedded SSHSIG or OpenPGP signature on an
// annotated Git tag against keyStore (if non-nil). Prefer
// [VerifyTagObjectSignature] when the raw object store is available.
func VerifyTagSignature(ctx context.Context, tag *object.Tag, keyStore auth.KeyStore) SignatureInfo {
	if tag == nil || strings.TrimSpace(tag.PGPSignature) == "" {
		return SignatureInfo{Status: SigStatusNone}
	}
	payload, err := encodeTagWithoutSignature(tag)
	if err != nil {
		return SignatureInfo{Status: SigStatusInvalid, Reason: "failed to encode tag payload"}
	}
	return verifyDetachedSignature(ctx, payload, tag.PGPSignature, tag.Tagger.When, keyStore)
}

func readEncodedObjectBytes(obj plumbing.EncodedObject) ([]byte, error) {
	r, err := obj.Reader()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// stripRawCommitSignature removes gpgsig / gpgsig-sha256 header lines and their
// space-indented continuations from the header section of a raw Git commit
// object while leaving all other bytes untouched.
func stripRawCommitSignature(raw []byte) (payload []byte, armor string, hasSig bool) {
	headerEnd := bytes.Index(raw, []byte("\n\n"))
	var header, body []byte
	if headerEnd >= 0 {
		header = raw[:headerEnd+1] // includes the trailing '\n' of the last header line
		body = raw[headerEnd+1:]   // begins with the blank separator '\n' + commit message
	} else {
		header = raw
	}

	var out bytes.Buffer
	out.Grow(len(raw))
	var sigBuf strings.Builder
	inSig := false

	pos := 0
	for pos < len(header) {
		nl := bytes.IndexByte(header[pos:], '\n')
		var line []byte
		if nl >= 0 {
			line = header[pos : pos+nl+1]
			pos += nl + 1
		} else {
			line = header[pos:]
			pos = len(header)
		}

		if inSig {
			if len(line) > 0 && line[0] == ' ' {
				sigBuf.Write(line[1:])
				continue
			}
			inSig = false
		}

		if bytes.HasPrefix(line, []byte("gpgsig ")) {
			hasSig = true
			inSig = true
			sigBuf.Reset()
			sigBuf.Write(line[len("gpgsig "):])
			continue
		}
		if bytes.HasPrefix(line, []byte("gpgsig-sha256 ")) {
			hasSig = true
			inSig = true
			sigBuf.Reset()
			sigBuf.Write(line[len("gpgsig-sha256 "):])
			continue
		}
		out.Write(line)
	}
	out.Write(body)
	return out.Bytes(), sigBuf.String(), hasSig
}

// stripRawTagSignature separates a trailing ASCII-armored PGP or SSH signature
// from a raw Git annotated tag object without altering any header or message
// bytes.
func stripRawTagSignature(raw []byte) (payload []byte, armor string, hasSig bool) {
	headerEnd := bytes.Index(raw, []byte("\n\n"))
	if headerEnd < 0 {
		return raw, "", false
	}
	msgStart := headerEnd + 2
	msg := raw[msgStart:]
	markers := [][]byte{
		[]byte("-----BEGIN PGP SIGNATURE-----"),
		[]byte("-----BEGIN SSH SIGNATURE-----"),
	}
	bestIdx := -1
	for _, marker := range markers {
		idx := bytes.LastIndex(msg, marker)
		if idx < 0 {
			continue
		}
		// Must start at the beginning of the message or immediately after a newline.
		if idx > 0 && msg[idx-1] != '\n' {
			continue
		}
		if idx > bestIdx {
			bestIdx = idx
		}
	}
	if bestIdx < 0 {
		return raw, "", false
	}
	splitPos := msgStart + bestIdx
	return raw[:splitPos], string(raw[splitPos:]), true
}

func encodeCommitWithoutSignature(c *object.Commit) ([]byte, error) {
	enc := &plumbing.MemoryObject{}
	if err := c.EncodeWithoutSignature(enc); err != nil {
		return nil, err
	}
	return readEncodedObjectBytes(enc)
}

func encodeTagWithoutSignature(tag *object.Tag) ([]byte, error) {
	enc := &plumbing.MemoryObject{}
	if err := tag.EncodeWithoutSignature(enc); err != nil {
		return nil, err
	}
	return readEncodedObjectBytes(enc)
}

func verifyDetachedSignature(ctx context.Context, payload []byte, armor string, sigTime time.Time, keyStore auth.KeyStore) SignatureInfo {
	trimmed := strings.TrimSpace(armor)
	switch {
	case strings.Contains(trimmed, "-----BEGIN SSH SIGNATURE-----"):
		return verifySSHSig(ctx, payload, trimmed, keyStore)
	case strings.Contains(trimmed, "-----BEGIN PGP SIGNATURE-----"):
		return verifyPGPSig(ctx, payload, trimmed, sigTime, keyStore)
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
	if _, isCert := pubKey.(*ssh.Certificate); isCert {
		return SignatureInfo{
			Status: SigStatusInvalid,
			Format: "ssh",
			KeyID:  fp,
			Reason: "SSH certificates are not supported; register the raw public key",
		}
	}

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

func verifyPGPSig(ctx context.Context, payload []byte, armor string, sigTime time.Time, keyStore auth.KeyStore) SignatureInfo {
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
	ownersByEntity := make(map[*openpgp.Entity]string, len(owned))
	for _, k := range owned {
		if k.Entity == nil {
			continue
		}
		keyring = append(keyring, k.Entity)
		ownersByEntity[k.Entity] = k.Owner
	}

	var cfg *packet.Config
	if !sigTime.IsZero() {
		t := sigTime
		cfg = &packet.Config{Time: func() time.Time { return t }}
	}
	signer, err := openpgp.CheckArmoredDetachedSignature(keyring, bytes.NewReader(payload), strings.NewReader(armor), cfg)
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
	keyID := strings.ToUpper(hex.EncodeToString(signer.PrimaryKey.Fingerprint))
	return SignatureInfo{
		Status: SigStatusVerified,
		Format: "gpg",
		Signer: ownersByEntity[signer],
		KeyID:  keyID,
	}
}
