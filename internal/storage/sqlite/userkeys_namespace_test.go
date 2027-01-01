package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
)

func TestSQLiteUserKeys_NamespaceIsolation(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	ctxAcme := storage.WithNamespace(context.Background(), "acme")
	ctxBeta := storage.WithNamespace(context.Background(), "beta")

	kAcme := storage.UserKey{
		ID:          "key-acme",
		UserID:      "ts:111",
		Username:    "alice@acme.com",
		Kind:        storage.UserKeyKindSSH,
		Name:        "work",
		Fingerprint: "SHA256:same-fingerprint",
		PublicKey:   "ssh-ed25519 AAAA",
	}
	if _, err := reg.AddUserKey(ctxAcme, kAcme); err != nil {
		t.Fatalf("AddUserKey(acme): %v", err)
	}
	// Duplicate within same namespace fails.
	if _, err := reg.AddUserKey(ctxAcme, storage.UserKey{
		ID:          "key-acme-2",
		UserID:      "ts:112",
		Username:    "other@acme.com",
		Kind:        storage.UserKeyKindSSH,
		Name:        "dup",
		Fingerprint: "SHA256:same-fingerprint",
		PublicKey:   "ssh-ed25519 AAAA",
	}); !errors.Is(err, storage.ErrDuplicateUserKey) {
		t.Fatalf("duplicate key in acme = %v, want ErrDuplicateUserKey", err)
	}

	// Identical fingerprint in a different namespace succeeds.
	kBeta := storage.UserKey{
		ID:          "key-beta",
		UserID:      "ts:222",
		Username:    "alice@beta.com",
		Kind:        storage.UserKeyKindSSH,
		Name:        "work",
		Fingerprint: "SHA256:same-fingerprint",
		PublicKey:   "ssh-ed25519 AAAA",
	}
	if _, err := reg.AddUserKey(ctxBeta, kBeta); err != nil {
		t.Fatalf("AddUserKey(beta): %v", err)
	}

	// Deleting acme's key ID from beta's context must fail with ErrUserKeyNotFound.
	if err := reg.DeleteUserKey(ctxBeta, "", "key-acme"); !errors.Is(err, storage.ErrUserKeyNotFound) {
		t.Fatalf("cross-namespace delete = %v, want ErrUserKeyNotFound", err)
	}

	// ListUserKeys returns strictly namespace-scoped keys.
	acmeList, err := reg.ListUserKeys(ctxAcme, "ts:111")
	if err != nil || len(acmeList) != 1 || acmeList[0].ID != "key-acme" || acmeList[0].Namespace != "acme" {
		t.Fatalf("acmeList = %+v, err=%v", acmeList, err)
	}
	betaList, err := reg.ListUserKeys(ctxBeta, "ts:222")
	if err != nil || len(betaList) != 1 || betaList[0].ID != "key-beta" || betaList[0].Namespace != "beta" {
		t.Fatalf("betaList = %+v, err=%v", betaList, err)
	}
}
