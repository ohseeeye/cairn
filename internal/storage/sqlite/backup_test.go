package sqlite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

func TestOnlineBackupAndRestore(t *testing.T) {
	srcDir := t.TempDir()
	r, err := New(srcDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	ctx := t.Context()
	payload := []byte("hello cairn backup world")
	sum := sha256.Sum256(payload)
	desc := oci.Descriptor{
		MediaType: "application/octet-stream",
		Digest:    oci.Digest("sha256:" + hex.EncodeToString(sum[:])),
		Size:      int64(len(payload)),
	}
	if _, err := r.PushBlob(ctx, "acme/app", desc, bytes.NewReader(payload)); err != nil {
		t.Fatalf("PushBlob: %v", err)
	}
	if _, err := r.CreatePullRequest(ctx, storage.PullRequest{
		Repo: "acme/app/git", Title: "Backup PR", Author: "alice", SourceBranch: "feat", TargetBranch: "main",
	}); err != nil {
		t.Fatalf("CreatePullRequest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "ui_session.key"), []byte("super-secret-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run Backup while the source SQLite pool is still open and active.
	dstDir := filepath.Join(t.TempDir(), "snap")
	stats, err := Backup(ctx, srcDir, dstDir)
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if stats.DBBytes == 0 || stats.BlobFiles < 1 || stats.KeyFiles != 1 {
		t.Fatalf("unexpected backup stats: %+v", stats)
	}

	// Reject backing up into an existing backup directory.
	if _, err := Backup(ctx, srcDir, dstDir); err == nil {
		t.Fatal("expected Backup to refuse overwriting existing destination metadata.db")
	}

	// Open the restored directory as a fresh Registry and verify blob + PR + key file.
	restored, err := New(dstDir, nil)
	if err != nil {
		t.Fatalf("open restored registry: %v", err)
	}
	defer func() { _ = restored.Close() }()

	br, err := restored.GetBlob(ctx, "acme/app", desc.Digest)
	if err != nil {
		t.Fatalf("restored GetBlob: %v", err)
	}
	gotBlob, err := io.ReadAll(br)
	_ = br.Close()
	if err != nil || !bytes.Equal(gotBlob, payload) {
		t.Fatalf("restored blob = (%q, %v); want %q", gotBlob, err, payload)
	}
	pr, err := restored.GetPullRequest(ctx, "acme/app/git", 1)
	if err != nil || pr.Title != "Backup PR" {
		t.Fatalf("restored PR = (%+v, %v); want Backup PR", pr, err)
	}
	keyRaw, err := os.ReadFile(filepath.Join(dstDir, "ui_session.key"))
	if err != nil || string(keyRaw) != "super-secret-key" {
		t.Fatalf("restored ui_session.key = (%q, %v)", keyRaw, err)
	}
}
