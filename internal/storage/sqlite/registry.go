// Package sqlite implements Cairn's SQLite-backed OCI registry and Forge
// storage layer, with shared digest-addressed blob files on disk.
package sqlite

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

//go:embed schema.sql
var schema string

// Keep parent foreign keys while allowing child content to arrive or be evicted
// independently. Strict registries still validate children in their transaction.
const sparseMigration = `
CREATE TABLE manifest_blob_v2 (
 repository_id INTEGER NOT NULL, manifest TEXT NOT NULL, blob_digest TEXT NOT NULL,
 PRIMARY KEY(repository_id,manifest,blob_digest),
 FOREIGN KEY(repository_id,manifest) REFERENCES manifests(repository_id,digest) ON DELETE CASCADE
);
INSERT INTO manifest_blob_v2 SELECT * FROM manifest_blob;
DROP TABLE manifest_blob;
ALTER TABLE manifest_blob_v2 RENAME TO manifest_blob;
CREATE INDEX manifest_blob_digest ON manifest_blob(repository_id,blob_digest);
CREATE TABLE manifest_manifest_v2 (
 repository_id INTEGER NOT NULL, manifest TEXT NOT NULL, child_digest TEXT NOT NULL,
 PRIMARY KEY(repository_id,manifest,child_digest),
 FOREIGN KEY(repository_id,manifest) REFERENCES manifests(repository_id,digest) ON DELETE CASCADE
);
INSERT INTO manifest_manifest_v2 SELECT * FROM manifest_manifest;
DROP TABLE manifest_manifest;
ALTER TABLE manifest_manifest_v2 RENAME TO manifest_manifest;
CREATE INDEX manifest_manifest_child ON manifest_manifest(repository_id,child_digest);
PRAGMA user_version=2;
`

const discoveryIndexMigration = `
CREATE INDEX IF NOT EXISTS manifests_artifact_type ON manifests(artifact_type, repository_id);
CREATE INDEX IF NOT EXISTS manifests_repo_created ON manifests(repository_id, created_at DESC, digest ASC);
CREATE INDEX IF NOT EXISTS manifest_annotations_kv ON manifest_annotations(annotation_key, annotation_value, repository_id);
CREATE INDEX IF NOT EXISTS tag_repo_created ON tag(repository_id, created_at DESC);
PRAGMA user_version=3;
`

const labelsMigration = `
CREATE TABLE IF NOT EXISTS repo_labels (
    repo TEXT NOT NULL,
    label_key TEXT NOT NULL,
    label_value TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (repo, label_key)
);
CREATE INDEX IF NOT EXISTS repo_labels_kv ON repo_labels(label_key, label_value, repo);
PRAGMA user_version=4;
`

const userKeysMigration = `
CREATE TABLE IF NOT EXISTS user_keys (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ssh', 'gpg')),
    name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(kind, fingerprint)
);
CREATE INDEX IF NOT EXISTS user_keys_username ON user_keys(username, created_at DESC);
PRAGMA user_version=5;
`

const mergeRequestsMigration = `
CREATE TABLE IF NOT EXISTS merge_requests (
    repo TEXT NOT NULL,
    number INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    author TEXT NOT NULL,
    source_branch TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'merged', 'closed')),
    base_sha TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    merge_sha TEXT NOT NULL DEFAULT '',
    merge_method TEXT NOT NULL DEFAULT '',
    merged_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    merged_at INTEGER,
    closed_at INTEGER,
    PRIMARY KEY (repo, number)
);
CREATE INDEX IF NOT EXISTS merge_requests_repo_state ON merge_requests(repo, state, number DESC);
CREATE TABLE IF NOT EXISTS mr_comments (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    mr_number INTEGER NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (repo, mr_number) REFERENCES merge_requests(repo, number) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS mr_comments_mr ON mr_comments(repo, mr_number, created_at ASC);
PRAGMA user_version=6;
`

const ciMigration = `
CREATE TABLE IF NOT EXISTS ci_runs (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    number INTEGER NOT NULL,
    event TEXT NOT NULL,
    ref TEXT NOT NULL,
    ref_name TEXT NOT NULL,
    target_branch TEXT NOT NULL DEFAULT '',
    mr_number INTEGER NOT NULL DEFAULT 0,
    commit_sha TEXT NOT NULL,
    trigger_user TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    release_tag TEXT NOT NULL DEFAULT '',
    error_msg TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    finished_at INTEGER,
    UNIQUE(repo, number)
);
CREATE INDEX IF NOT EXISTS ci_runs_repo_num ON ci_runs(repo, number DESC);
CREATE INDEX IF NOT EXISTS ci_runs_commit ON ci_runs(repo, commit_sha, number DESC);
CREATE TABLE IF NOT EXISTS ci_jobs (
    run_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    run_number INTEGER NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 0,
    logs TEXT NOT NULL DEFAULT '',
    artifacts_json TEXT NOT NULL DEFAULT '',
    started_at INTEGER,
    finished_at INTEGER,
    PRIMARY KEY (repo, run_number, name),
    FOREIGN KEY (repo, run_number) REFERENCES ci_runs(repo, number) ON DELETE CASCADE
);
PRAGMA user_version=7;
`

const inlineMRCommentsMigration = `
ALTER TABLE mr_comments ADD COLUMN file_path TEXT NOT NULL DEFAULT '';
ALTER TABLE mr_comments ADD COLUMN line INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mr_comments ADD COLUMN side TEXT NOT NULL DEFAULT '';
PRAGMA user_version=8;
`

// Options configures a registry's SQLite connection pool.
type Options struct {
	// AllowSparseManifests permits missing children and independent eviction.
	// Manifest structure and descriptors are still validated. Default false.
	AllowSparseManifests bool
	// PoolSize defaults to eight when zero. Negative values are invalid.
	PoolSize int
}

// Registry implements [oci.OhSeeEye], [storage.CatalogSearch], and
// [storage.ManifestSearch]. Close releases its database connections. Blob
// readers own their file handles.
type Registry struct {
	*oci.Funcs
	dir                  string
	pool                 *sqlitex.Pool
	gcMu                 *sync.RWMutex
	allowSparseManifests bool
}

var (
	_ oci.OhSeeEye              = (*Registry)(nil)
	_ storage.CatalogSearch     = (*Registry)(nil)
	_ storage.ManifestSearch    = (*Registry)(nil)
	_ storage.LabelStore        = (*Registry)(nil)
	_ storage.UserKeyStore      = (*Registry)(nil)
	_ storage.MergeRequestStore = (*Registry)(nil)
	_ storage.CIStore           = (*Registry)(nil)
	_ storage.GarbageCollector  = (*Registry)(nil)
	_ storage.RepositoryCreator = (*Registry)(nil)
	_ storage.RepositoryDeleter = (*Registry)(nil)
)

// SparseView returns a lightweight handle sharing this Registry's SQLite pool
// and blob directory with AllowSparseManifests enabled (for upstream pull-through
// caches sharing combined storage without SQLite lock contention).
func (r *Registry) SparseView() *Registry {
	cp := *r
	cp.allowSparseManifests = true
	return &cp
}

// New opens or creates a registry rooted at dir. The directory contains
// metadata.db, blobs/<algorithm>/<digest>, and uploads/<session>.
// Multiple Registry instances may share a directory on a local filesystem.
func New(dir string, opts *Options) (*Registry, error) {
	if dir == "" {
		return nil, fmt.Errorf("directory must not be empty")
	}
	size := 8
	if opts != nil {
		if opts.PoolSize < 0 {
			return nil, fmt.Errorf("pool size must not be negative")
		}
		if opts.PoolSize > 0 {
			size = opts.PoolSize
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{"blobs", "uploads"} {
		if err := os.MkdirAll(filepath.Join(abs, sub), 0o700); err != nil {
			return nil, err
		}
	}
	// Create with private permissions before SQLite opens the file.
	path := filepath.Join(abs, "metadata.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	pool, err := sqlitex.NewPool(path, sqlitex.PoolOptions{
		Flags:    sqlite.OpenReadWrite | sqlite.OpenCreate | sqlite.OpenWAL,
		PoolSize: size,
		PrepareConn: func(conn *sqlite.Conn) error {
			if err := execute(conn, "PRAGMA foreign_keys=ON"); err != nil {
				return err
			}
			if err := execute(conn, "PRAGMA busy_timeout=5000"); err != nil {
				return err
			}
			return execute(conn, "PRAGMA synchronous=FULL")
		},
	})
	if err != nil {
		return nil, err
	}
	r := &Registry{dir: abs, pool: pool, gcMu: &sync.RWMutex{}}
	if opts != nil {
		r.allowSparseManifests = opts.AllowSparseManifests
	}
	err = r.withConn(context.Background(), true, func(conn *sqlite.Conn) error {
		version, err := integer(conn, "PRAGMA user_version")
		if err != nil {
			return err
		}
		switch version {
		case 0:
			return sqlitex.ExecuteScript(conn, schema, nil)
		case 1:
			if err := sqlitex.ExecuteScript(conn, sparseMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, discoveryIndexMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, labelsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, userKeysMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, mergeRequestsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, ciMigration, nil); err != nil {
				return err
			}
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 2:
			if err := sqlitex.ExecuteScript(conn, discoveryIndexMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, labelsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, userKeysMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, mergeRequestsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, ciMigration, nil); err != nil {
				return err
			}
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 3:
			if err := sqlitex.ExecuteScript(conn, labelsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, userKeysMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, mergeRequestsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, ciMigration, nil); err != nil {
				return err
			}
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 4:
			if err := sqlitex.ExecuteScript(conn, userKeysMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, mergeRequestsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, ciMigration, nil); err != nil {
				return err
			}
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 5:
			if err := sqlitex.ExecuteScript(conn, mergeRequestsMigration, nil); err != nil {
				return err
			}
			if err := sqlitex.ExecuteScript(conn, ciMigration, nil); err != nil {
				return err
			}
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 6:
			if err := sqlitex.ExecuteScript(conn, ciMigration, nil); err != nil {
				return err
			}
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 7:
			return sqlitex.ExecuteScript(conn, inlineMRCommentsMigration, nil)
		case 8:
			return nil
		default:
			return fmt.Errorf("unsupported metadata schema version %d", version)
		}
	})
	if err != nil {
		_ = pool.Close()
		return nil, err
	}
	return r, nil
}

// Close releases the registry's SQLite connections. It must not run while
// registry operations are in progress; close upload writers first.
func (r *Registry) Close() error { return r.pool.Close() }

func (r *Registry) withConn(ctx context.Context, write bool, fn func(*sqlite.Conn) error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := r.pool.Take(ctx)
	if err != nil {
		return err
	}
	defer r.pool.Put(conn)
	if write {
		end, beginErr := sqlitex.ImmediateTransaction(conn)
		if beginErr != nil {
			return beginErr
		}
		defer end(&err)
	} else {
		defer sqlitex.Transaction(conn)(&err)
	}
	err = fn(conn)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func execute(conn *sqlite.Conn, query string, args ...any) error {
	return sqlitex.Execute(conn, query, &sqlitex.ExecOptions{Args: args})
}

func rows(conn *sqlite.Conn, query string, fn func(*sqlite.Stmt) error, args ...any) error {
	return sqlitex.Execute(conn, query, &sqlitex.ExecOptions{Args: args, ResultFunc: fn})
}

func integer(conn *sqlite.Conn, query string, args ...any) (int64, error) {
	var n int64
	err := rows(conn, query, func(s *sqlite.Stmt) error { n = s.ColumnInt64(0); return nil }, args...)
	return n, err
}

func repository(conn *sqlite.Conn, name string, create bool) (int64, error) {
	if !ociref.IsValidRepository(name) || len(name) > 255 {
		return 0, oci.ErrNameInvalid
	}
	if create {
		if err := execute(conn, "INSERT INTO repository(name,created_at) VALUES (?,?) ON CONFLICT(name) DO NOTHING", name, time.Now().UnixNano()); err != nil {
			return 0, err
		}
	}
	id, err := integer(conn, "SELECT id FROM repository WHERE name=?", name)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		return 0, oci.ErrNameUnknown
	}
	return id, nil
}

func addBlob(conn *sqlite.Conn, repo int64, desc oci.Descriptor) error {
	now := time.Now().UnixNano()
	if err := execute(conn, "INSERT INTO blobs(digest,size,created_at) VALUES (?,?,?) ON CONFLICT(digest) DO NOTHING", desc.Digest.String(), desc.Size, now); err != nil {
		return err
	}
	size, err := integer(conn, "SELECT size FROM blobs WHERE digest=?", desc.Digest.String())
	if err != nil {
		return err
	}
	if size != desc.Size {
		return oci.ErrSizeInvalid
	}
	if err := execute(conn, "INSERT INTO repository_blob(repository_id,digest,created_at) VALUES (?,?,?) ON CONFLICT DO NOTHING", repo, desc.Digest.String(), now); err != nil {
		return err
	}
	return nil
}

// Ping verifies that the SQLite connection pool can execute a lightweight
// read query (used by /readyz readiness probes).
func (r *Registry) Ping(ctx context.Context) error {
	return r.withConn(ctx, false, func(conn *sqlite.Conn) error {
		_, err := integer(conn, "SELECT 1")
		return err
	})
}
