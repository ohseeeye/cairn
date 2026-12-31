package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ohseeeye/cairn/internal/storage"
	"golang.org/x/crypto/ssh"
)

// OwnedPGPKey pairs an OpenPGP public key entity with its owning Cairn username.
type OwnedPGPKey struct {
	Owner  string
	Entity *openpgp.Entity
}

// KeyStore resolves SSH public keys (for Git SSH authentication and SSHSIG
// commit/tag verification) and OpenPGP public keys (for GPG commit/tag
// verification).
type KeyStore interface {
	// AuthenticateSSHKey maps a presented SSH public key to a Cairn Principal.
	AuthenticateSSHKey(ctx context.Context, pub ssh.PublicKey) (Principal, bool)
	// LookupSSHSigner returns the username associated with pub, if trusted.
	LookupSSHSigner(ctx context.Context, pub ssh.PublicKey) (string, bool)
	// PGPKeyRing returns all trusted OpenPGP public keys and their owners.
	PGPKeyRing(ctx context.Context) []OwnedPGPKey
	// ResolveSignerPrincipal resolves username to an active, permission-scoped
	// Principal (returning false if the user has been removed from auth config).
	ResolveSignerPrincipal(username string) (Principal, bool)
}

// ParseSingleSSHKey parses a single OpenSSH authorized_keys line and returns
// the public key, SHA-256 fingerprint, optional comment, and normalized text.
func ParseSingleSSHKey(raw string) (pub ssh.PublicKey, fingerprint, comment, normalized string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", "", "", errors.New("SSH public key must not be empty")
	}
	pub, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return nil, "", "", "", fmt.Errorf("invalid SSH public key: %w", err)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, "", "", "", errors.New("paste a single SSH public key line")
	}
	fp := ssh.FingerprintSHA256(pub)
	norm := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return pub, fp, strings.TrimSpace(comment), norm, nil
}

// ParseSinglePGPKey parses a single ASCII-armored OpenPGP public key block and
// returns the entity and uppercase hex primary key fingerprint.
func ParseSinglePGPKey(raw string) (entity *openpgp.Entity, fingerprint, normalized string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", "", errors.New("GPG public key must not be empty")
	}
	if !strings.Contains(trimmed, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return nil, "", "", errors.New("GPG public key must be ASCII-armored (gpg --armor --export)")
	}
	el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(trimmed))
	if err != nil {
		return nil, "", "", fmt.Errorf("invalid GPG public key: %w", err)
	}
	if len(el) != 1 {
		return nil, "", "", fmt.Errorf("expected 1 GPG public key block, got %d", len(el))
	}
	fp := strings.ToUpper(hex.EncodeToString(el[0].PrimaryKey.Fingerprint))
	return el[0], fp, trimmed + "\n", nil
}

// StorageKeyStore implements [KeyStore] on top of Cairn's persistent
// [storage.UserKeyStore] (SQLite user_keys or internal OCI manifest on S3),
// keeping user key management cleanly separated from static YAML config.
type StorageKeyStore struct {
	store       storage.UserKeyStore
	resolveUser func(username string) (Principal, bool)
	ttl         time.Duration

	mu        sync.RWMutex
	sshOwner  map[string]string // SSH SHA256 fingerprint -> username
	pgpKeys   []OwnedPGPKey
	loadedAt  time.Time
	lastErrAt time.Time
	loaded    bool
	refreshMu sync.Mutex
}

const keyRefreshErrorBackoff = 5 * time.Second

var _ KeyStore = (*StorageKeyStore)(nil)

// NewStorageKeyStore creates a StorageKeyStore backed by store. When
// resolveUser is nil (open mode without auth), any stored SSH key resolves to a
// full-access Principal with its owner's username.
func NewStorageKeyStore(store storage.UserKeyStore, resolveUser func(username string) (Principal, bool), ttl time.Duration) *StorageKeyStore {
	if resolveUser == nil {
		resolveUser = func(username string) (Principal, bool) {
			return Principal{Username: username, FullAccess: true}, true
		}
	}
	return &StorageKeyStore{
		store:       store,
		resolveUser: resolveUser,
		ttl:         ttl,
	}
}

func (s *StorageKeyStore) refresh(ctx context.Context) error {
	keys, err := s.store.ListUserKeys(ctx, "")
	if err != nil {
		return err
	}
	sshOwner := make(map[string]string)
	var pgpKeys []OwnedPGPKey
	for _, k := range keys {
		switch k.Kind {
		case storage.UserKeyKindSSH:
			if k.Fingerprint != "" && k.Username != "" {
				sshOwner[k.Fingerprint] = k.Username
			}
		case storage.UserKeyKindGPG:
			if ent, _, _, err := ParseSinglePGPKey(k.PublicKey); err == nil {
				pgpKeys = append(pgpKeys, OwnedPGPKey{Owner: k.Username, Entity: ent})
			}
		}
	}
	s.mu.Lock()
	s.sshOwner = sshOwner
	s.pgpKeys = pgpKeys
	s.loadedAt = time.Now()
	s.lastErrAt = time.Time{}
	s.loaded = true
	s.mu.Unlock()
	return nil
}

func (s *StorageKeyStore) ensureLoaded(ctx context.Context) {
	now := time.Now()
	s.mu.RLock()
	loaded := s.loaded
	need := !loaded || (s.ttl > 0 && now.Sub(s.loadedAt) >= s.ttl)
	inBackoff := !s.lastErrAt.IsZero() && now.Sub(s.lastErrAt) < keyRefreshErrorBackoff
	s.mu.RUnlock()
	if !need || inBackoff {
		return
	}

	if loaded {
		if !s.refreshMu.TryLock() {
			return
		}
	} else {
		s.refreshMu.Lock()
	}
	defer s.refreshMu.Unlock()

	now = time.Now()
	s.mu.RLock()
	need = !s.loaded || (s.ttl > 0 && now.Sub(s.loadedAt) >= s.ttl)
	inBackoff = !s.lastErrAt.IsZero() && now.Sub(s.lastErrAt) < keyRefreshErrorBackoff
	s.mu.RUnlock()
	if !need || inBackoff {
		return
	}

	refreshCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	err := s.refresh(refreshCtx)
	cancel()
	if err != nil {
		s.mu.Lock()
		s.lastErrAt = time.Now()
		s.mu.Unlock()
	}
}

// AuthenticateSSHKey resolves pub via persistent storage and maps its owning
// username to a live repository-scoped Principal.
func (s *StorageKeyStore) AuthenticateSSHKey(ctx context.Context, pub ssh.PublicKey) (Principal, bool) {
	if s == nil || pub == nil {
		return Principal{}, false
	}
	owner, ok := s.LookupSSHSigner(ctx, pub)
	if !ok {
		return Principal{}, false
	}
	return s.resolveUser(owner)
}

// LookupSSHSigner returns the username owning pub, if registered in storage
// and still belonging to an active user in auth configuration.
func (s *StorageKeyStore) LookupSSHSigner(ctx context.Context, pub ssh.PublicKey) (string, bool) {
	if s == nil || pub == nil {
		return "", false
	}
	s.ensureLoaded(ctx)
	fp := ssh.FingerprintSHA256(pub)
	s.mu.RLock()
	owner, ok := s.sshOwner[fp]
	s.mu.RUnlock()
	if !ok {
		return "", false
	}
	if _, active := s.resolveUser(owner); !active {
		return "", false
	}
	return owner, true
}

// PGPKeyRing returns all stored trusted OpenPGP public keys whose owners are
// still active users in auth configuration.
func (s *StorageKeyStore) PGPKeyRing(ctx context.Context) []OwnedPGPKey {
	if s == nil {
		return nil
	}
	s.ensureLoaded(ctx)
	s.mu.RLock()
	raw := make([]OwnedPGPKey, len(s.pgpKeys))
	copy(raw, s.pgpKeys)
	s.mu.RUnlock()
	if len(raw) == 0 {
		return nil
	}
	out := make([]OwnedPGPKey, 0, len(raw))
	for _, k := range raw {
		if _, active := s.resolveUser(k.Owner); !active {
			continue
		}
		out = append(out, k)
	}
	return out
}

// ResolveSignerPrincipal maps username to its active Principal.
func (s *StorageKeyStore) ResolveSignerPrincipal(username string) (Principal, bool) {
	if s == nil || username == "" {
		return Principal{}, false
	}
	return s.resolveUser(username)
}

// ListKeys returns keys owned by username (or all keys when username is "").
func (s *StorageKeyStore) ListKeys(ctx context.Context, username string) ([]storage.UserKey, error) {
	return s.store.ListUserKeys(ctx, username)
}

// AddSSHKey validates rawPubKey, persists it under username, and updates the cache.
func (s *StorageKeyStore) AddSSHKey(ctx context.Context, username, name, rawPubKey string) (storage.UserKey, error) {
	if err := ValidateUsername(username); err != nil {
		return storage.UserKey{}, err
	}
	_, fp, comment, norm, err := ParseSingleSSHKey(rawPubKey)
	if err != nil {
		return storage.UserKey{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = comment
	}
	if name == "" {
		name = "SSH key"
	}
	if len(name) > 100 {
		return storage.UserKey{}, errors.New("key name must be at most 100 characters")
	}
	id, err := newKeyID()
	if err != nil {
		return storage.UserKey{}, err
	}
	added, err := s.store.AddUserKey(ctx, storage.UserKey{
		ID:          id,
		Username:    username,
		Kind:        storage.UserKeyKindSSH,
		Name:        name,
		Fingerprint: fp,
		PublicKey:   norm,
		CreatedAt:   time.Now().UTC(),
	})
	if err != nil {
		return storage.UserKey{}, err
	}
	_ = s.refresh(ctx)
	return added, nil
}

// AddGPGKey validates an ASCII-armored OpenPGP public key, persists it under
// username, and updates the cache.
func (s *StorageKeyStore) AddGPGKey(ctx context.Context, username, name, rawArmored string) (storage.UserKey, error) {
	if err := ValidateUsername(username); err != nil {
		return storage.UserKey{}, err
	}
	ent, fp, norm, err := ParseSinglePGPKey(rawArmored)
	if err != nil {
		return storage.UserKey{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		for idName := range ent.Identities {
			name = idName
			break
		}
	}
	if name == "" {
		name = "GPG key " + ent.PrimaryKey.KeyIdShortString()
	}
	if len(name) > 100 {
		name = name[:100]
	}
	id, err := newKeyID()
	if err != nil {
		return storage.UserKey{}, err
	}
	added, err := s.store.AddUserKey(ctx, storage.UserKey{
		ID:          id,
		Username:    username,
		Kind:        storage.UserKeyKindGPG,
		Name:        name,
		Fingerprint: fp,
		PublicKey:   norm,
		CreatedAt:   time.Now().UTC(),
	})
	if err != nil {
		return storage.UserKey{}, err
	}
	_ = s.refresh(ctx)
	return added, nil
}

// DeleteKey removes key id owned by username (or any owner if username is "")
// and refreshes the in-memory cache.
func (s *StorageKeyStore) DeleteKey(ctx context.Context, username, id string) error {
	if err := s.store.DeleteUserKey(ctx, username, id); err != nil {
		return err
	}
	_ = s.refresh(ctx)
	return nil
}

func newKeyID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
