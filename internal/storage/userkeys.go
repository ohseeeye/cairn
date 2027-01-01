package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ohseeeye/oci"
)

const (
	UserKeyKindSSH = "ssh"
	UserKeyKindGPG = "gpg"

	ociUserKeysRepo         = "cairn-internal/user-keys"
	ociUserKeysTag          = "_index"
	ociUserKeysArtifactType = "application/vnd.ohseeeye.cairn.user-keys.v1"
	ociUserKeysConfigType   = "application/vnd.ohseeeye.cairn.user-keys.v1+json"
	ociUserKeysCASRetries   = 10
)

var (
	// ErrDuplicateUserKey is returned when a key with the same kind and
	// fingerprint is already registered.
	ErrDuplicateUserKey = errors.New("key is already registered")
	// ErrUserKeyNotFound is returned when deleting a key that does not exist
	// (or does not belong to the caller).
	ErrUserKeyNotFound = errors.New("key not found")
)

// UserKey represents a single user-owned SSH or OpenPGP public key stored in
// Cairn's forge storage, scoped by (Namespace, UserID).
type UserKey struct {
	ID          string    `json:"id"`
	Namespace   string    `json:"namespace,omitempty"`
	UserID      string    `json:"user_id,omitempty"`
	Username    string    `json:"username"`
	Kind        string    `json:"kind"`        // "ssh" or "gpg"
	Name        string    `json:"name"`        // human label, e.g. "Framework laptop"
	Fingerprint string    `json:"fingerprint"` // SSH SHA256:... or GPG primary key fingerprint hex
	PublicKey   string    `json:"public_key"`  // normalized OpenSSH line or ASCII-armored PGP block
	CreatedAt   time.Time `json:"created_at"`
}

// EffectiveOwner returns the stable owner identifier (UserID if set, else Username).
func (k UserKey) EffectiveOwner() string {
	if k.UserID != "" {
		return k.UserID
	}
	return k.Username
}

// UserKeyStore persists user SSH and OpenPGP public keys outside static YAML
// configuration (backed by SQLite user_keys or an internal CAS OCI manifest on
// S3/memory backends).
type UserKeyStore interface {
	// ListUserKeys returns keys for username (or all keys when username is ""),
	// ordered newest-first.
	ListUserKeys(ctx context.Context, username string) ([]UserKey, error)
	// AddUserKey persists key, returning [ErrDuplicateUserKey] if (Kind, Fingerprint)
	// is already registered.
	AddUserKey(ctx context.Context, key UserKey) (UserKey, error)
	// DeleteUserKey removes key id owned by username (or any owner if username is "").
	DeleteUserKey(ctx context.Context, username, id string) error
}

type ociUserKeysDoc struct {
	Version int       `json:"version"`
	Keys    []UserKey `json:"keys"`
}

// OCIUserKeyStore implements [UserKeyStore] on top of any [oci.Registry]
// (such as ocis3 or ocimem) by storing user keys inside cairn-internal/user-keys:_index
// updated atomically via CAS (IfMatch).
type OCIUserKeyStore struct {
	reg oci.Registry
	mu  sync.Mutex
}

var _ UserKeyStore = (*OCIUserKeyStore)(nil)

// NewOCIUserKeyStore creates a [UserKeyStore] persisted in reg at cairn-internal/user-keys:_index.
func NewOCIUserKeyStore(reg oci.Registry) *OCIUserKeyStore {
	return &OCIUserKeyStore{reg: reg}
}

func (s *OCIUserKeyStore) repoForContext(ctx context.Context) string {
	return ScopeRepo(NamespaceFromContext(ctx), ociUserKeysRepo)
}

func (s *OCIUserKeyStore) load(ctx context.Context) ([]UserKey, oci.Digest, error) {
	repo := s.repoForContext(ctx)
	mr, err := s.reg.GetTag(ctx, repo, ociUserKeysTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := ReadAllBounded(mr, 4<<20)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Config == nil {
		return nil, "", fmt.Errorf("corrupt %s manifest", repo)
	}
	br, err := s.reg.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := ReadAllBounded(br, 16<<20)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var doc ociUserKeysDoc
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		return nil, "", fmt.Errorf("decode %s config: %w", repo, err)
	}
	return doc.Keys, desc.Digest, nil
}

func (s *OCIUserKeyStore) mutate(ctx context.Context, fn func(keys []UserKey) ([]UserKey, bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	repo := s.repoForContext(ctx)
	var lastErr error
	for range ociUserKeysCASRetries {
		keys, prevDigest, err := s.load(ctx)
		if err != nil {
			return err
		}
		next, changed, err := fn(keys)
		if err != nil {
			return err
		}
		if !changed {
			return nil
		}
		cfgBytes, err := json.Marshal(ociUserKeysDoc{Version: 1, Keys: next})
		if err != nil {
			return err
		}
		cfgSum := sha256.Sum256(cfgBytes)
		cfgDesc := oci.Descriptor{
			MediaType: ociUserKeysConfigType,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := s.reg.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ociUserKeysArtifactType,
			Config:        &cfgDesc,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if _, err := PushManifestCAS(ctx, s.reg, repo, mBytes, oci.MediaTypeImageManifest, ociUserKeysTag, prevDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("concurrent user key update failed after %d retries: %w", ociUserKeysCASRetries, lastErr)
}

func (s *OCIUserKeyStore) ListUserKeys(ctx context.Context, owner string) ([]UserKey, error) {
	keys, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []UserKey
	for _, k := range keys {
		if owner != "" && k.EffectiveOwner() != owner && k.Username != owner {
			continue
		}
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b UserKey) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return bytes.Compare([]byte(a.ID), []byte(b.ID))
	})
	return out, nil
}

func (s *OCIUserKeyStore) AddUserKey(ctx context.Context, key UserKey) (UserKey, error) {
	if key.Namespace == "" {
		key.Namespace = NamespaceFromContext(ctx)
	}
	if key.UserID == "" {
		key.UserID = key.Username
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	err := s.mutate(ctx, func(keys []UserKey) ([]UserKey, bool, error) {
		for _, cur := range keys {
			if cur.Kind == key.Kind && cur.Fingerprint == key.Fingerprint {
				return nil, false, ErrDuplicateUserKey
			}
		}
		return append(keys, key), true, nil
	})
	if err != nil {
		return UserKey{}, err
	}
	return key, nil
}

func (s *OCIUserKeyStore) DeleteUserKey(ctx context.Context, owner, id string) error {
	return s.mutate(ctx, func(keys []UserKey) ([]UserKey, bool, error) {
		next := make([]UserKey, 0, len(keys))
		deleted := false
		for _, cur := range keys {
			if cur.ID == id && (owner == "" || cur.EffectiveOwner() == owner || cur.Username == owner) {
				deleted = true
				continue
			}
			next = append(next, cur)
		}
		if !deleted {
			return nil, false, ErrUserKeyNotFound
		}
		return next, true, nil
	})
}
