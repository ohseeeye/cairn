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
	"unicode"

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

type nsKeyCache struct {
	mu        sync.RWMutex
	sshOwner  map[string]string // SSH SHA256 fingerprint -> display username
	pgpKeys   []OwnedPGPKey
	loadedAt  time.Time
	lastErrAt time.Time
	loaded    bool
	refreshMu sync.Mutex
}

// StorageKeyStore implements [KeyStore] on top of Cairn's persistent
// [storage.UserKeyStore] (SQLite user_keys or internal OCI manifest on S3),
// keeping user key management cleanly separated from static YAML config and
// isolated per tenant namespace.
type StorageKeyStore struct {
	store       storage.UserKeyStore
	resolveUser func(username string) (Principal, bool)
	ttl         time.Duration

	cachesMu sync.RWMutex
	caches   map[string]*nsKeyCache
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
		caches:      make(map[string]*nsKeyCache),
	}
}

func (s *StorageKeyStore) cacheFor(ns string) *nsKeyCache {
	s.cachesMu.RLock()
	c := s.caches[ns]
	s.cachesMu.RUnlock()
	if c != nil {
		return c
	}
	s.cachesMu.Lock()
	defer s.cachesMu.Unlock()
	if c = s.caches[ns]; c != nil {
		return c
	}
	c = &nsKeyCache{}
	s.caches[ns] = c
	return c
}

func (s *StorageKeyStore) refresh(ctx context.Context) error {
	ns := storage.NamespaceFromContext(ctx)
	c := s.cacheFor(ns)
	keys, err := s.store.ListUserKeys(ctx, "")
	if err != nil {
		return err
	}
	sshOwner := make(map[string]string)
	var pgpKeys []OwnedPGPKey
	for _, k := range keys {
		owner := k.Username
		if owner == "" {
			owner = k.UserID
		}
		switch k.Kind {
		case storage.UserKeyKindSSH:
			if k.Fingerprint != "" && owner != "" {
				sshOwner[k.Fingerprint] = owner
			}
		case storage.UserKeyKindGPG:
			if ent, _, _, err := ParseSinglePGPKey(k.PublicKey); err == nil {
				pgpKeys = append(pgpKeys, OwnedPGPKey{Owner: owner, Entity: ent})
			}
		}
	}
	c.mu.Lock()
	c.sshOwner = sshOwner
	c.pgpKeys = pgpKeys
	c.loadedAt = time.Now()
	c.lastErrAt = time.Time{}
	c.loaded = true
	c.mu.Unlock()
	return nil
}

func (s *StorageKeyStore) ensureLoaded(ctx context.Context) *nsKeyCache {
	ns := storage.NamespaceFromContext(ctx)
	c := s.cacheFor(ns)
	now := time.Now()
	c.mu.RLock()
	loaded := c.loaded
	need := !loaded || (s.ttl > 0 && now.Sub(c.loadedAt) >= s.ttl)
	inBackoff := !c.lastErrAt.IsZero() && now.Sub(c.lastErrAt) < keyRefreshErrorBackoff
	c.mu.RUnlock()
	if !need || inBackoff {
		return c
	}

	if loaded {
		if !c.refreshMu.TryLock() {
			return c
		}
	} else {
		c.refreshMu.Lock()
	}
	defer c.refreshMu.Unlock()

	now = time.Now()
	c.mu.RLock()
	need = !c.loaded || (s.ttl > 0 && now.Sub(c.loadedAt) >= s.ttl)
	inBackoff = !c.lastErrAt.IsZero() && now.Sub(c.lastErrAt) < keyRefreshErrorBackoff
	c.mu.RUnlock()
	if !need || inBackoff {
		return c
	}

	refreshCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	err := s.refresh(refreshCtx)
	cancel()
	if err != nil {
		c.mu.Lock()
		c.lastErrAt = time.Now()
		c.mu.Unlock()
	}
	return c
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
// within ctx's namespace (and still active in single-tenant auth config).
func (s *StorageKeyStore) LookupSSHSigner(ctx context.Context, pub ssh.PublicKey) (string, bool) {
	if s == nil || pub == nil {
		return "", false
	}
	c := s.ensureLoaded(ctx)
	fp := ssh.FingerprintSHA256(pub)
	c.mu.RLock()
	owner, ok := c.sshOwner[fp]
	c.mu.RUnlock()
	if !ok {
		return "", false
	}
	if storage.NamespaceFromContext(ctx) == "" {
		if _, active := s.resolveUser(owner); !active {
			return "", false
		}
	}
	return owner, true
}

// PGPKeyRing returns all stored trusted OpenPGP public keys in ctx's namespace.
func (s *StorageKeyStore) PGPKeyRing(ctx context.Context) []OwnedPGPKey {
	if s == nil {
		return nil
	}
	c := s.ensureLoaded(ctx)
	c.mu.RLock()
	raw := make([]OwnedPGPKey, len(c.pgpKeys))
	copy(raw, c.pgpKeys)
	c.mu.RUnlock()
	if len(raw) == 0 {
		return nil
	}
	if storage.NamespaceFromContext(ctx) != "" {
		return raw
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

// ListKeys returns keys owned by owner within ctx's namespace (or all keys in
// that namespace when owner is "").
func (s *StorageKeyStore) ListKeys(ctx context.Context, owner string) ([]storage.UserKey, error) {
	return s.store.ListUserKeys(ctx, owner)
}

func validateKeyOwner(owner string) error {
	if owner == "" {
		return errors.New("key owner must not be empty")
	}
	for _, r := range owner {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid key owner %q", owner)
		}
	}
	return nil
}

func keyDisplayUsername(ctx context.Context, owner string) string {
	if p, ok := PrincipalFromContext(ctx); ok && p.Username != "" {
		return p.Username
	}
	return owner
}

// AddSSHKey validates rawPubKey, persists it under (namespace, owner), and updates the cache.
func (s *StorageKeyStore) AddSSHKey(ctx context.Context, owner, name, rawPubKey string) (storage.UserKey, error) {
	if storage.NamespaceFromContext(ctx) == "" {
		if err := ValidateUsername(owner); err != nil {
			return storage.UserKey{}, err
		}
	} else if err := validateKeyOwner(owner); err != nil {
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
		Namespace:   storage.NamespaceFromContext(ctx),
		UserID:      owner,
		Username:    keyDisplayUsername(ctx, owner),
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
// (namespace, owner), and updates the cache.
func (s *StorageKeyStore) AddGPGKey(ctx context.Context, owner, name, rawArmored string) (storage.UserKey, error) {
	if storage.NamespaceFromContext(ctx) == "" {
		if err := ValidateUsername(owner); err != nil {
			return storage.UserKey{}, err
		}
	} else if err := validateKeyOwner(owner); err != nil {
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
		Namespace:   storage.NamespaceFromContext(ctx),
		UserID:      owner,
		Username:    keyDisplayUsername(ctx, owner),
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

// DeleteKey removes key id owned by owner within ctx's namespace (or any owner
// within that namespace if owner is "") and refreshes the in-memory cache.
func (s *StorageKeyStore) DeleteKey(ctx context.Context, owner, id string) error {
	if err := s.store.DeleteUserKey(ctx, owner, id); err != nil {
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
