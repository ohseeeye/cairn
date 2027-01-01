package config

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// PostgresStorageConfig configures the PostgreSQL metadata + S3/GCS/R2 blob
// storage backend (for stateless cloud deployments such as Google Cloud Run).
type PostgresStorageConfig struct {
	// Configure exactly one of DSN, DSNFile, or DSNEnv.
	DSN     string `yaml:"dsn"`
	DSNFile string `yaml:"dsn_file"`
	DSNEnv  string `yaml:"dsn_env"`

	MaxConns        int    `yaml:"max_conns"`
	MinConns        int    `yaml:"min_conns"`
	MaxConnLifetime string `yaml:"max_conn_lifetime"`
	MaxConnIdleTime string `yaml:"max_conn_idle_time"`

	// AutoMigrate controls whether embedded schema migrations run automatically
	// on startup (default true). Set false when running migrations out-of-band
	// (for example via `cairn migrate -config ...` in a Cloud Run Job).
	AutoMigrate *bool `yaml:"auto_migrate"`

	// Blobs configures the S3-compatible object store (GCS XML API, Cloudflare
	// R2, AWS S3) used via pail-go for content-addressed blobs, upload chunks,
	// and presigned GET redirects.
	Blobs *S3StorageConfig `yaml:"blobs"`
}

// ResolvedPostgresConfig holds validated runtime PostgreSQL + blob storage options.
type ResolvedPostgresConfig struct {
	DSN             string
	MaxConns        int32
	MinConns        int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
	AutoMigrate     bool
	Blobs           *ResolvedS3Config
}

// IsAutoMigrateEnabled reports whether automatic startup schema migration is
// enabled (default true).
func (p *PostgresStorageConfig) IsAutoMigrateEnabled() bool {
	if p == nil || p.AutoMigrate == nil {
		return true
	}
	return *p.AutoMigrate
}

// ParsedMaxConnLifetime parses max_conn_lifetime, returning 0 when unset.
func (p PostgresStorageConfig) ParsedMaxConnLifetime() (time.Duration, error) {
	if p.MaxConnLifetime == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(p.MaxConnLifetime)
	if err != nil {
		return 0, fmt.Errorf("invalid max_conn_lifetime %q: %w", p.MaxConnLifetime, err)
	}
	if d <= 0 {
		return 0, errors.New("max_conn_lifetime must be positive")
	}
	return d, nil
}

// ParsedMaxConnIdleTime parses max_conn_idle_time, returning 0 when unset.
func (p PostgresStorageConfig) ParsedMaxConnIdleTime() (time.Duration, error) {
	if p.MaxConnIdleTime == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(p.MaxConnIdleTime)
	if err != nil {
		return 0, fmt.Errorf("invalid max_conn_idle_time %q: %w", p.MaxConnIdleTime, err)
	}
	if d <= 0 {
		return 0, errors.New("max_conn_idle_time must be positive")
	}
	return d, nil
}

// Validate checks PostgresStorageConfig fields without reading secret files or
// environment variables.
func (p PostgresStorageConfig) Validate() error {
	dsnSources := 0
	if p.DSN != "" {
		dsnSources++
		if strings.TrimSpace(p.DSN) != p.DSN {
			return errors.New("dsn must not have leading or trailing whitespace")
		}
	}
	if p.DSNFile != "" {
		dsnSources++
		if strings.TrimSpace(p.DSNFile) == "" {
			return errors.New("dsn_file must not be whitespace")
		}
	}
	if p.DSNEnv != "" {
		dsnSources++
		if strings.TrimSpace(p.DSNEnv) != p.DSNEnv || strings.ContainsAny(p.DSNEnv, " \t\r\n=") {
			return fmt.Errorf("invalid dsn_env %q", p.DSNEnv)
		}
	}
	if dsnSources != 1 {
		return errors.New("configure exactly one of dsn, dsn_file, or dsn_env")
	}
	if p.MaxConns < 0 || p.MaxConns > math.MaxInt32 {
		return errors.New("max_conns must be between 0 and 2147483647")
	}
	if p.MinConns < 0 || p.MinConns > math.MaxInt32 {
		return errors.New("min_conns must be between 0 and 2147483647")
	}
	if p.MaxConns > 0 && p.MinConns > p.MaxConns {
		return fmt.Errorf("min_conns (%d) must not exceed max_conns (%d)", p.MinConns, p.MaxConns)
	}
	if _, err := p.ParsedMaxConnLifetime(); err != nil {
		return err
	}
	if _, err := p.ParsedMaxConnIdleTime(); err != nil {
		return err
	}
	if p.Blobs == nil {
		return errors.New("blobs configuration is required")
	}
	if err := p.Blobs.Validate(); err != nil {
		return fmt.Errorf("blobs: %w", err)
	}
	return nil
}

// Resolve validates p, loads the PostgreSQL DSN from dsn / dsn_file / dsn_env,
// and resolves the nested blob bucket configuration.
func (p PostgresStorageConfig) Resolve(getenv func(string) string) (*ResolvedPostgresConfig, error) {
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("storage.postgres: %w", err)
	}
	var dsn string
	switch {
	case p.DSN != "":
		dsn = p.DSN
	case p.DSNFile != "":
		var err error
		dsn, err = readSecretFile(p.DSNFile)
		if err != nil {
			return nil, fmt.Errorf("storage.postgres.dsn_file: %w", err)
		}
	case p.DSNEnv != "":
		if getenv != nil {
			dsn = strings.TrimSpace(getenv(p.DSNEnv))
		}
		if dsn == "" {
			return nil, fmt.Errorf("storage.postgres.dsn_env: environment variable %q is empty or unset", p.DSNEnv)
		}
	}
	maxLife, err := p.ParsedMaxConnLifetime()
	if err != nil {
		return nil, fmt.Errorf("storage.postgres: %w", err)
	}
	maxIdle, err := p.ParsedMaxConnIdleTime()
	if err != nil {
		return nil, fmt.Errorf("storage.postgres: %w", err)
	}
	blobs, err := p.Blobs.Resolve(getenv)
	if err != nil {
		return nil, fmt.Errorf("storage.postgres.blobs: %w", err)
	}
	return &ResolvedPostgresConfig{
		DSN:             dsn,
		MaxConns:        int32(p.MaxConns), // #nosec G115 -- validated in Validate
		MinConns:        int32(p.MinConns), // #nosec G115 -- validated in Validate
		MaxConnLifetime: maxLife,
		MaxConnIdleTime: maxIdle,
		AutoMigrate:     p.IsAutoMigrateEnabled(),
		Blobs:           blobs,
	}, nil
}
