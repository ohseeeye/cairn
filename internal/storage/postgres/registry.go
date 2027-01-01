// Package postgres implements Cairn's PostgreSQL metadata and discovery backend
// paired with S3-compatible object storage (GCS XML API, Cloudflare R2, AWS S3)
// via pail-go for content-addressed blob storage and presigned GET redirects.
package postgres

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
	pail "github.com/ohseeeye/pail-go"
)

//go:embed schema.sql
var schemaV1 string

const (
	currentSchemaVersion = 1

	// Fixed 64-bit PostgreSQL advisory lock keys used to serialize schema
	// migrations and online garbage-collection sweeps across stateless replicas.
	advisoryLockMigration int64 = 0x636169726e000001
	advisoryLockGC        int64 = 0x636169726e000002

	defaultMaxConns       = 16
	maxInlineManifestSize = 4 << 20 // 4 MiB OCI manifest size ceiling
)

// objectClient is the subset of *pail.Bucket used by the Postgres backend.
// Defining it as an interface keeps unit tests fast without a live S3 server.
type objectClient interface {
	Stat(ctx context.Context, key string) (pail.ObjectInfo, error)
	Get(ctx context.Context, key string, opts *pail.GetOptions) (pail.ObjectReader, error)
	GetRange(ctx context.Context, key string, offset0, offset1 int64, opts *pail.GetOptions) (pail.ObjectReader, error)
	PutBytes(ctx context.Context, key string, data []byte, opts *pail.PutOptions) (pail.ObjectInfo, error)
	OpenWriter(ctx context.Context, key string, opts *pail.WriterOptions) (pail.ObjectWriter, error)
	Compose(ctx context.Context, dstKey string, sources []pail.ComposeSource, opts *pail.ComposeOptions) (pail.ObjectInfo, error)
	Delete(ctx context.Context, key string) error
	DeleteMany(ctx context.Context, keys []string, opts *pail.DeleteOptions) ([]pail.DeleteError, error)
	List(ctx context.Context, opts *pail.ListOptions) iter.Seq2[pail.ListEntry, error]
	PresignGet(ctx context.Context, key string, expires time.Duration, opts *pail.PresignOptions) (string, error)
}

var _ objectClient = (*pail.Bucket)(nil)

// Options configures a PostgreSQL + object-store Registry.
type Options struct {
	// Prefix is an optional bucket-relative key prefix (without leading or
	// trailing slashes). Blobs live under <prefix>/blobs/<alg>/<encoded> and
	// upload chunks under <prefix>/uploads/<session>/<chunk>.
	Prefix string

	// PartSize controls multipart upload chunk sizes (5 MiB to 64 MiB).
	// Defaults to pail.DefaultPartSize (8 MiB) when zero.
	PartSize int

	// Concurrency controls parallel multipart part uploads and deletion batches.
	// Zero or 1 runs sequentially.
	Concurrency int

	// RedirectTTL enables presigned GET redirects via [ociserver.Redirecter]
	// when positive. Zero disables redirects and streams blobs through Cairn.
	RedirectTTL time.Duration

	// AllowSparseManifests permits missing children and independent eviction.
	// Manifest structure and descriptors are still validated. Default false.
	AllowSparseManifests bool

	// MaxConns sets pgxpool's maximum pool size (default 16 when zero).
	MaxConns int32
	// MinConns sets pgxpool's minimum idle connections (default 0).
	MinConns int32
	// MaxConnLifetime sets maximum connection reuse lifetime.
	MaxConnLifetime time.Duration
	// MaxConnIdleTime sets maximum idle time before closing a connection.
	MaxConnIdleTime time.Duration

	// AutoMigrate controls whether embedded schema migrations are applied
	// automatically during [New] / [NewWithPool]. Defaults to true when nil.
	AutoMigrate *bool
}

// Registry implements [oci.OhSeeEye], [ociserver.Redirecter],
// [storage.CatalogSearch], [storage.ManifestSearch], and all Cairn forge
// metadata stores on PostgreSQL + pail-go object storage.
type Registry struct {
	*oci.Funcs
	pool                 *pgxpool.Pool
	bucket               objectClient
	prefix               string
	partSize             int
	concurrency          int
	redirectTTL          time.Duration
	allowSparseManifests bool
}

var (
	_ oci.OhSeeEye              = (*Registry)(nil)
	_ ociserver.Redirecter      = (*Registry)(nil)
	_ storage.CatalogSearch     = (*Registry)(nil)
	_ storage.ManifestSearch    = (*Registry)(nil)
	_ storage.LabelStore        = (*Registry)(nil)
	_ storage.UserKeyStore      = (*Registry)(nil)
	_ storage.PullRequestStore  = (*Registry)(nil)
	_ storage.CIStore           = (*Registry)(nil)
	_ storage.GarbageCollector  = (*Registry)(nil)
	_ storage.RepositoryCreator = (*Registry)(nil)
	_ storage.RepositoryDeleter = (*Registry)(nil)
	_ storage.EmptyRepoPruner   = (*Registry)(nil)
)

// New connects to PostgreSQL using dsn, pairs it with bucket for blob storage,
// and optionally runs embedded schema migrations (enabled by default).
func New(ctx context.Context, dsn string, bucket *pail.Bucket, opts *Options) (*Registry, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("postgres dsn must not be empty")
	}
	if bucket == nil {
		return nil, errors.New("blob bucket must not be nil")
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	maxConns := int32(defaultMaxConns)
	if opts != nil {
		if opts.MaxConns < 0 {
			return nil, errors.New("max_conns must not be negative")
		}
		if opts.MinConns < 0 {
			return nil, errors.New("min_conns must not be negative")
		}
		if opts.MaxConns > 0 {
			maxConns = opts.MaxConns
		}
		if opts.MinConns > 0 {
			if opts.MinConns > maxConns {
				return nil, fmt.Errorf("min_conns (%d) must not exceed max_conns (%d)", opts.MinConns, maxConns)
			}
			poolCfg.MinConns = opts.MinConns
		}
		if opts.MaxConnLifetime > 0 {
			poolCfg.MaxConnLifetime = opts.MaxConnLifetime
		}
		if opts.MaxConnIdleTime > 0 {
			poolCfg.MaxConnIdleTime = opts.MaxConnIdleTime
		}
	}
	poolCfg.MaxConns = maxConns

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("open postgres pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	reg, err := newWithClient(ctx, pool, bucket, opts)
	if err != nil {
		pool.Close()
		return nil, err
	}
	return reg, nil
}

// NewWithPool constructs a Registry using an existing pgxpool.Pool and pail.Bucket.
func NewWithPool(ctx context.Context, pool *pgxpool.Pool, bucket *pail.Bucket, opts *Options) (*Registry, error) {
	if bucket == nil {
		return nil, errors.New("blob bucket must not be nil")
	}
	return newWithClient(ctx, pool, bucket, opts)
}

func newWithClient(ctx context.Context, pool *pgxpool.Pool, bucket objectClient, opts *Options) (*Registry, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if bucket == nil {
		return nil, errors.New("blob client must not be nil")
	}
	var o Options
	if opts != nil {
		o = *opts
	}
	prefix := strings.Trim(o.Prefix, "/")
	if strings.ContainsAny(prefix, "\\\x00") {
		return nil, fmt.Errorf("invalid object prefix %q", o.Prefix)
	}
	for _, component := range strings.Split(prefix, "/") {
		if component == "." || component == ".." {
			return nil, fmt.Errorf("invalid object prefix %q", o.Prefix)
		}
	}
	if prefix != "" {
		prefix += "/"
	}
	partSize := o.PartSize
	if partSize == 0 {
		partSize = pail.DefaultPartSize
	}
	if partSize < pail.MinPartSize || partSize > 64*1024*1024 {
		return nil, errors.New("part size must be between 5 MiB and 64 MiB")
	}
	if o.Concurrency < 0 {
		return nil, errors.New("concurrency must not be negative")
	}
	if o.RedirectTTL < 0 {
		return nil, errors.New("redirect TTL must not be negative")
	}

	r := &Registry{
		pool:                 pool,
		bucket:               bucket,
		prefix:               prefix,
		partSize:             partSize,
		concurrency:          o.Concurrency,
		redirectTTL:          o.RedirectTTL,
		allowSparseManifests: o.AllowSparseManifests,
	}

	autoMigrate := o.AutoMigrate == nil || *o.AutoMigrate
	if autoMigrate {
		if err := r.Migrate(ctx); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Migrate applies any pending embedded schema migrations inside an
// advisory-locked transaction so concurrent Cloud Run cold starts serialize
// safely.
func (r *Registry) Migrate(ctx context.Context) error {
	return r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", advisoryLockMigration); err != nil {
			return fmt.Errorf("acquire migration lock: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at BIGINT NOT NULL
		)`); err != nil {
			return fmt.Errorf("create schema_migrations: %w", err)
		}
		var version int
		if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version); err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		switch version {
		case 0:
			if _, err := tx.Exec(ctx, schemaV1); err != nil {
				return fmt.Errorf("apply schema v1: %w", err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version, applied_at) VALUES ($1, $2)", currentSchemaVersion, time.Now().UnixNano()); err != nil {
				return fmt.Errorf("record schema v1: %w", err)
			}
			return nil
		case currentSchemaVersion:
			return nil
		default:
			return fmt.Errorf("unsupported metadata schema version %d (expected %d)", version, currentSchemaVersion)
		}
	})
}

// SparseView returns a lightweight handle sharing this Registry's Postgres pool
// and blob bucket with AllowSparseManifests enabled (for upstream pull-through
// caches).
func (r *Registry) SparseView() *Registry {
	cp := *r
	cp.allowSparseManifests = true
	return &cp
}

// Close releases the underlying pgxpool.Pool.
func (r *Registry) Close() error {
	if r.pool != nil {
		r.pool.Close()
	}
	return nil
}

// Ping verifies PostgreSQL connectivity for /readyz readiness probes.
func (r *Registry) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

func (r *Registry) withTx(ctx context.Context, write bool, fn func(pgx.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	opts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	if write {
		opts.AccessMode = pgx.ReadWrite
	}
	tx, err := r.pool.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()
	if err := fn(tx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

func repository(ctx context.Context, tx pgx.Tx, name string, create bool) (int64, error) {
	if !ociref.IsValidRepository(name) || len(name) > 255 {
		return 0, oci.ErrNameInvalid
	}
	if create {
		if _, err := tx.Exec(ctx, "INSERT INTO repository(name, created_at) VALUES ($1, $2) ON CONFLICT(name) DO NOTHING", name, time.Now().UnixNano()); err != nil {
			return 0, err
		}
	}
	var id int64
	err := tx.QueryRow(ctx, "SELECT id FROM repository WHERE name = $1", name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, oci.ErrNameUnknown
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}

// addBlob records content-addressed blob metadata and repository membership.
// It returns inserted=true if the global blobs row was newly inserted in this
// transaction.
func addBlob(ctx context.Context, tx pgx.Tx, repoID int64, desc oci.Descriptor) (inserted bool, err error) {
	now := time.Now().UnixNano()
	tag, err := tx.Exec(ctx,
		`INSERT INTO blobs(digest, size, created_at) VALUES ($1, $2, $3)
		 ON CONFLICT(digest) DO NOTHING`,
		desc.Digest.String(), desc.Size, now)
	if err != nil {
		return false, err
	}
	inserted = tag.RowsAffected() > 0

	var size int64
	if err := tx.QueryRow(ctx, "SELECT size FROM blobs WHERE digest = $1", desc.Digest.String()).Scan(&size); err != nil {
		return false, err
	}
	if size != desc.Size {
		return false, oci.ErrSizeInvalid
	}
	if !inserted {
		// Refresh created_at on re-push so online GC respects the grace window.
		if _, err := tx.Exec(ctx, "UPDATE blobs SET created_at = GREATEST(created_at, $1) WHERE digest = $2", now, desc.Digest.String()); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO repository_blob(repository_id, digest, created_at) VALUES ($1, $2, $3)
		 ON CONFLICT(repository_id, digest) DO UPDATE SET created_at = GREATEST(repository_blob.created_at, EXCLUDED.created_at)`,
		repoID, desc.Digest.String(), now); err != nil {
		return false, err
	}
	return inserted, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func missing(err error) bool {
	return errors.Is(err, pail.ErrNotFound)
}

func conflict(err error) bool {
	return errors.Is(err, pail.ErrPreconditionFailed)
}
