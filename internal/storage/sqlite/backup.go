package sqlite

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// BackupStats summarizes an online SQLite + blob backup created by [Backup].
type BackupStats struct {
	DBBytes    int64
	BlobFiles  int
	BlobBytes  int64
	KeyFiles   int
	Duration   time.Duration
	OutputPath string
}

var statefulDataFiles = []string{
	"apt-signing-key.asc",
	"ssh_host_ed25519_key",
	"ui_session.key",
}

// Backup creates a point-in-time consistent online backup of a SQLite Cairn
// data directory (metadata.db, content-addressed blobs/, and optional local
// signing/session key files) into dstDir. It is safe to run while a Cairn
// server is actively serving traffic against srcDir.
func Backup(ctx context.Context, srcDir, dstDir string) (BackupStats, error) {
	start := time.Now()
	if strings.TrimSpace(srcDir) == "" {
		return BackupStats{}, errors.New("source data directory must not be empty")
	}
	if strings.TrimSpace(dstDir) == "" {
		return BackupStats{}, errors.New("destination backup directory must not be empty")
	}
	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return BackupStats{}, err
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return BackupStats{}, err
	}
	if absSrc == absDst {
		return BackupStats{}, errors.New("destination backup directory must differ from source data directory")
	}
	if rel, relErr := filepath.Rel(absSrc, absDst); relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return BackupStats{}, errors.New("destination backup directory must not be inside source data directory")
	}

	srcDB := filepath.Join(absSrc, "metadata.db")
	if _, err := os.Stat(srcDB); err != nil {
		return BackupStats{}, fmt.Errorf("source metadata.db: %w", err)
	}

	dstDB := filepath.Join(absDst, "metadata.db")
	if _, err := os.Stat(dstDB); err == nil {
		return BackupStats{}, fmt.Errorf("destination %q already contains metadata.db; choose a new directory", absDst)
	} else if !errors.Is(err, os.ErrNotExist) {
		return BackupStats{}, err
	}

	if err := os.MkdirAll(filepath.Join(absDst, "blobs"), 0o700); err != nil {
		return BackupStats{}, fmt.Errorf("create destination directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(absDst, "uploads"), 0o700); err != nil {
		return BackupStats{}, fmt.Errorf("create destination uploads directory: %w", err)
	}

	// 1. Copy immutable content-addressed blobs first, then snapshot metadata.db
	// via VACUUM INTO, then copy any newly arrived blobs referenced by the DB
	// snapshot. Because blobs are immutable by digest and written before DB
	// commit, this guarantees every blob referenced by metadata.db exists in the
	// backup without locking out writers!
	stats := BackupStats{OutputPath: absDst}
	copiedBlobs := make(map[string]bool)
	copyMissingBlobs := func() error {
		srcBlobs := filepath.Join(absSrc, "blobs")
		if _, err := os.Stat(srcBlobs); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return filepath.WalkDir(srcBlobs, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				if errors.Is(walkErr, os.ErrNotExist) {
					return nil
				}
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(srcBlobs, p)
			if err != nil {
				return err
			}
			if copiedBlobs[rel] {
				return nil
			}
			dstPath := filepath.Join(absDst, "blobs", rel)
			n, err := copyFileAtomic(p, dstPath, 0o600)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return err
			}
			copiedBlobs[rel] = true
			stats.BlobFiles++
			stats.BlobBytes += n
			return nil
		})
	}

	if err := copyMissingBlobs(); err != nil {
		return stats, fmt.Errorf("copy blobs (pre-snapshot): %w", err)
	}

	// 2. Consistent online SQLite snapshot via VACUUM INTO.
	conn, err := sqlite.OpenConn(srcDB, sqlite.OpenReadWrite|sqlite.OpenWAL)
	if err != nil {
		return stats, fmt.Errorf("open source metadata.db: %w", err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetInterrupt(ctx.Done())
	if err := execute(conn, "PRAGMA busy_timeout=10000"); err != nil {
		return stats, err
	}
	if err := sqlitex.ExecuteTransient(conn, "VACUUM INTO ?", &sqlitex.ExecOptions{
		Args: []any{dstDB},
	}); err != nil {
		return stats, fmt.Errorf("snapshot metadata.db via VACUUM INTO: %w", err)
	}
	_ = os.Chmod(dstDB, 0o600)
	if fi, err := os.Stat(dstDB); err == nil {
		stats.DBBytes = fi.Size()
	}

	// 3. Catch any blobs committed concurrently before VACUUM INTO completed.
	if err := copyMissingBlobs(); err != nil {
		return stats, fmt.Errorf("copy blobs (post-snapshot): %w", err)
	}

	// 4. Copy optional local key files (APT signing key, SSH host key, UI session key).
	for _, name := range statefulDataFiles {
		srcKey := filepath.Join(absSrc, name)
		if _, err := os.Stat(srcKey); err != nil {
			continue
		}
		if _, err := copyFileAtomic(srcKey, filepath.Join(absDst, name), 0o600); err != nil {
			return stats, fmt.Errorf("copy %s: %w", name, err)
		}
		stats.KeyFiles++
	}

	stats.Duration = time.Since(start)
	return stats, nil
}

func copyFileAtomic(src, dst string, perm os.FileMode) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer func() { _ = in.Close() }()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return 0, closeErr
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return n, nil
}
