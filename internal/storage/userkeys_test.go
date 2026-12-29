package storage_test

import (
	"errors"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci/ocimem"
)

func testUserKeyStoreContract(t *testing.T, ks storage.UserKeyStore) {
	t.Helper()
	ctx := t.Context()

	k1, err := ks.AddUserKey(ctx, storage.UserKey{
		ID:          "k1",
		Username:    "alice",
		Kind:        storage.UserKeyKindSSH,
		Name:        "laptop",
		Fingerprint: "SHA256:aaa",
		PublicKey:   "ssh-ed25519 AAAA",
	})
	if err != nil || k1.ID != "k1" {
		t.Fatalf("AddUserKey(k1) = (%+v, %v)", k1, err)
	}

	// Duplicate (kind, fingerprint) must fail even for a different user.
	if _, err := ks.AddUserKey(ctx, storage.UserKey{
		ID:          "k2",
		Username:    "bob",
		Kind:        storage.UserKeyKindSSH,
		Name:        "stolen",
		Fingerprint: "SHA256:aaa",
		PublicKey:   "ssh-ed25519 AAAA",
	}); !errors.Is(err, storage.ErrDuplicateUserKey) {
		t.Fatalf("duplicate AddUserKey = %v; want ErrDuplicateUserKey", err)
	}

	// Second key for bob.
	if _, err := ks.AddUserKey(ctx, storage.UserKey{
		ID:          "k3",
		Username:    "bob",
		Kind:        storage.UserKeyKindGPG,
		Name:        "bob-gpg",
		Fingerprint: "DEADBEEF",
		PublicKey:   "-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
	}); err != nil {
		t.Fatalf("AddUserKey(k3): %v", err)
	}

	all, err := ks.ListUserKeys(ctx, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("ListUserKeys(all) = (%d, %v); want 2", len(all), err)
	}
	aliceOnly, err := ks.ListUserKeys(ctx, "alice")
	if err != nil || len(aliceOnly) != 1 || aliceOnly[0].ID != "k1" {
		t.Fatalf("ListUserKeys(alice) = (%+v, %v); want [k1]", aliceOnly, err)
	}

	// Bob cannot delete Alice's key.
	if err := ks.DeleteUserKey(ctx, "bob", "k1"); !errors.Is(err, storage.ErrUserKeyNotFound) {
		t.Fatalf("cross-user DeleteUserKey = %v; want ErrUserKeyNotFound", err)
	}
	// Alice can delete her own key.
	if err := ks.DeleteUserKey(ctx, "alice", "k1"); err != nil {
		t.Fatalf("DeleteUserKey(alice, k1): %v", err)
	}
	aliceOnly, err = ks.ListUserKeys(ctx, "alice")
	if err != nil || len(aliceOnly) != 0 {
		t.Fatalf("ListUserKeys(alice) after delete = (%+v, %v); want empty", aliceOnly, err)
	}
}

func TestUserKeyStoreSQLiteAndOCI(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		reg, err := sqlite.New(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reg.Close() }()
		testUserKeyStoreContract(t, reg)
	})
	t.Run("oci_manifest", func(t *testing.T) {
		mem := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
		testUserKeyStoreContract(t, storage.NewOCIUserKeyStore(mem))
	})
}
