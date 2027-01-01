package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostgresConfigLoadAndResolve(t *testing.T) {
	dir := t.TempDir()
	dsnFile := filepath.Join(dir, "pg-dsn")
	if err := os.WriteFile(dsnFile, []byte("postgres://cairn:secret@127.0.0.1:5432/cairn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hmacSecret := filepath.Join(dir, "hmac-secret")
	if err := os.WriteFile(hmacSecret, []byte("super-secret-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "cairn.yaml")
	if err := os.WriteFile(cfgPath, []byte(`version: 1
storage:
  postgres:
    dsn_file: pg-dsn
    max_conns: 20
    min_conns: 4
    max_conn_lifetime: 30m
    max_conn_idle_time: 5m
    auto_migrate: false
    blobs:
      bucket: cairn-blobs
      prefix: prod
      endpoint: https://storage.googleapis.com
      region: auto
      redirect_ttl: 5m
      auth:
        static:
          access_key_id: GOOG1EEXAMPLE
          secret_access_key_file: hmac-secret
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage == nil || cfg.Storage.Postgres == nil {
		t.Fatal("expected storage.postgres to be populated")
	}
	if cfg.Storage.Postgres.DSNFile != dsnFile {
		t.Fatalf("DSNFile = %q; want %q", cfg.Storage.Postgres.DSNFile, dsnFile)
	}
	if cfg.Storage.Postgres.Blobs.Auth.Static.SecretAccessKeyFile != hmacSecret {
		t.Fatalf("SecretAccessKeyFile = %q; want %q", cfg.Storage.Postgres.Blobs.Auth.Static.SecretAccessKeyFile, hmacSecret)
	}

	resolved, err := cfg.Storage.Postgres.Resolve(func(string) string { return "" })
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.DSN != "postgres://cairn:secret@127.0.0.1:5432/cairn" {
		t.Fatalf("DSN = %q", resolved.DSN)
	}
	if resolved.MaxConns != 20 || resolved.MinConns != 4 {
		t.Fatalf("pool bounds = (%d, %d); want (20, 4)", resolved.MaxConns, resolved.MinConns)
	}
	if resolved.MaxConnLifetime != 30*time.Minute || resolved.MaxConnIdleTime != 5*time.Minute {
		t.Fatalf("pool durations = (%v, %v)", resolved.MaxConnLifetime, resolved.MaxConnIdleTime)
	}
	if resolved.AutoMigrate {
		t.Fatal("expected AutoMigrate=false")
	}
	if resolved.Blobs.Bucket != "cairn-blobs" || resolved.Blobs.Prefix != "prod" || resolved.Blobs.RedirectTTL != 5*time.Minute {
		t.Fatalf("unexpected resolved blobs: %+v", resolved.Blobs)
	}
}

func TestPostgresConfigDSNEnvAndGCSAuth(t *testing.T) {
	cfg := PostgresStorageConfig{
		DSNEnv: "DATABASE_URL",
		Blobs: &S3StorageConfig{
			Bucket:      "my-gcs-bucket",
			RedirectTTL: "10m",
			Auth: &S3AuthConfig{
				GCS: &S3GCSAuthConfig{
					ServiceAccount: "default",
				},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !cfg.IsAutoMigrateEnabled() {
		t.Fatal("expected default AutoMigrate=true")
	}
	if _, err := cfg.Resolve(func(string) string { return "" }); err == nil {
		t.Fatal("expected error when DATABASE_URL is unset")
	}
	res, err := cfg.Resolve(func(k string) string {
		if k == "DATABASE_URL" {
			return "postgres://u:p@/db?host=/cloudsql/p:r:i"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res.DSN != "postgres://u:p@/db?host=/cloudsql/p:r:i" {
		t.Fatalf("DSN = %q", res.DSN)
	}
	if res.Blobs.Endpoint != DefaultGCSEndpoint {
		t.Fatalf("Endpoint = %q; want %q", res.Blobs.Endpoint, DefaultGCSEndpoint)
	}
	if _, ok := res.Blobs.Authorizer.(*GCSAuthorizer); !ok {
		t.Fatalf("expected *GCSAuthorizer, got %T", res.Blobs.Authorizer)
	}
}

func TestPostgresConfigValidationErrors(t *testing.T) {
	validBlobs := &S3StorageConfig{
		Bucket: "bkt",
		Auth:   &S3AuthConfig{GCS: &S3GCSAuthConfig{}},
	}
	cases := []struct {
		name string
		cfg  StorageConfig
		want string
	}{
		{
			name: "mutual exclusion with sqlite",
			cfg: StorageConfig{
				SQLite:   &SQLiteStorageConfig{Dir: "./data"},
				Postgres: &PostgresStorageConfig{DSNEnv: "DB", Blobs: validBlobs},
			},
			want: "at most one",
		},
		{
			name: "missing dsn source",
			cfg: StorageConfig{
				Postgres: &PostgresStorageConfig{Blobs: validBlobs},
			},
			want: "exactly one of dsn, dsn_file, or dsn_env",
		},
		{
			name: "multiple dsn sources",
			cfg: StorageConfig{
				Postgres: &PostgresStorageConfig{DSN: "postgres://a", DSNEnv: "DB", Blobs: validBlobs},
			},
			want: "exactly one of dsn, dsn_file, or dsn_env",
		},
		{
			name: "min_conns exceeds max_conns",
			cfg: StorageConfig{
				Postgres: &PostgresStorageConfig{DSNEnv: "DB", MaxConns: 4, MinConns: 8, Blobs: validBlobs},
			},
			want: "min_conns",
		},
		{
			name: "bad max_conn_lifetime",
			cfg: StorageConfig{
				Postgres: &PostgresStorageConfig{DSNEnv: "DB", MaxConnLifetime: "-1s", Blobs: validBlobs},
			},
			want: "max_conn_lifetime",
		},
		{
			name: "missing blobs",
			cfg: StorageConfig{
				Postgres: &PostgresStorageConfig{DSNEnv: "DB"},
			},
			want: "blobs configuration is required",
		},
		{
			name: "invalid gcs iam_endpoint",
			cfg: StorageConfig{
				Postgres: &PostgresStorageConfig{
					DSNEnv: "DB",
					Blobs: &S3StorageConfig{
						Bucket: "bkt",
						Auth: &S3AuthConfig{
							GCS: &S3GCSAuthConfig{IAMEndpoint: "ftp://bad"},
						},
					},
				},
			},
			want: "iam_endpoint",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %q; want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestExamplePostgresYAMLValid(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "postgres.yaml"))
	if err != nil {
		t.Fatalf("examples/postgres.yaml failed Load: %v", err)
	}
	if cfg.Storage == nil || cfg.Storage.Postgres == nil {
		t.Fatal("expected examples/postgres.yaml to configure storage.postgres")
	}
}
