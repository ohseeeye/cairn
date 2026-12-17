package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohseeeye/oci/ociserver"
)

func TestParseByteSize(t *testing.T) {
	valid := []struct {
		in   string
		want int64
	}{
		{"5242880", 5 * 1024 * 1024},
		{"5242880B", 5 * 1024 * 1024},
		{"5MiB", 5 * 1024 * 1024},
		{"8mib", 8 * 1024 * 1024},
		{"64MIB", 64 * 1024 * 1024},
		{"10MB", 10_000_000},
		{"1024KiB", 1024 * 1024},
		{"1000KB", 1_000_000},
		{"1GiB", 1024 * 1024 * 1024},
		{"1GB", 1_000_000_000},
	}
	for _, tc := range valid {
		got, err := ParseByteSize(tc.in)
		if err != nil {
			t.Errorf("ParseByteSize(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseByteSize(%q) = %d; want %d", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		" ",
		"0",
		"0MiB",
		"-8MiB",
		"8 MiB",
		" 8MiB",
		"8MiB ",
		"8M",
		"8TB",
		"MiB",
		"99999999999999999999GiB",
	}
	for _, in := range invalid {
		if got, err := ParseByteSize(in); err == nil {
			t.Errorf("ParseByteSize(%q) = %d; want error", in, got)
		}
	}
}

func TestS3ConfigValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"missing bucket", "storage:\n  s3: {}"},
		{"whitespace bucket", "storage:\n  s3:\n    bucket: ' my-bucket '"},
		{"slash in bucket", "storage:\n  s3:\n    bucket: my/bucket"},
		{"prefix traversal", "storage:\n  s3:\n    bucket: reg\n    prefix: a/../b"},
		{"prefix dot", "storage:\n  s3:\n    bucket: reg\n    prefix: ./a"},
		{"prefix backslash", "storage:\n  s3:\n    bucket: reg\n    prefix: a\\b"},
		{"invalid endpoint scheme", "storage:\n  s3:\n    bucket: reg\n    endpoint: ftp://s3.example.com"},
		{"endpoint with credentials", "storage:\n  s3:\n    bucket: reg\n    endpoint: https://user:pass@s3.example.com"},
		{"endpoint with query", "storage:\n  s3:\n    bucket: reg\n    endpoint: https://s3.example.com?foo=bar"},
		{"invalid region", "storage:\n  s3:\n    bucket: reg\n    region: us east 1"},
		{"part size too small", "storage:\n  s3:\n    bucket: reg\n    part_size: 4MiB"},
		{"part size too large", "storage:\n  s3:\n    bucket: reg\n    part_size: 65MiB"},
		{"invalid part size", "storage:\n  s3:\n    bucket: reg\n    part_size: big"},
		{"negative concurrency", "storage:\n  s3:\n    bucket: reg\n    concurrency: -1"},
		{"invalid redirect ttl", "storage:\n  s3:\n    bucket: reg\n    redirect_ttl: soon"},
		{"negative redirect ttl", "storage:\n  s3:\n    bucket: reg\n    redirect_ttl: -5m"},
		{"empty auth block", "storage:\n  s3:\n    bucket: reg\n    auth: {}"},
		{"multiple auth modes", "storage:\n  s3:\n    bucket: reg\n    endpoint: http://127.0.0.1:9000\n    auth:\n      aws: {}\n      none: {}"},
		{"aws external id without role", "storage:\n  s3:\n    bucket: reg\n    auth:\n      aws:\n        external_id: ext"},
		{"aws session name without role", "storage:\n  s3:\n    bucket: reg\n    auth:\n      aws:\n        session_name: cairn"},
		{"static missing access key", "storage:\n  s3:\n    bucket: reg\n    endpoint: http://127.0.0.1:9000\n    region: us-east-1\n    auth:\n      static:\n        secret_access_key_file: secret"},
		{"static missing secret file", "storage:\n  s3:\n    bucket: reg\n    endpoint: http://127.0.0.1:9000\n    region: us-east-1\n    auth:\n      static:\n        access_key_id: ak"},
		{"static inline secret rejected", "storage:\n  s3:\n    bucket: reg\n    endpoint: http://127.0.0.1:9000\n    region: us-east-1\n    auth:\n      static:\n        access_key_id: ak\n        secret_access_key: plain"},
		{"static missing endpoint", "storage:\n  s3:\n    bucket: reg\n    region: us-east-1\n    auth:\n      static:\n        access_key_id: ak\n        secret_access_key_file: secret"},
		{"static missing region", "storage:\n  s3:\n    bucket: reg\n    endpoint: http://127.0.0.1:9000\n    auth:\n      static:\n        access_key_id: ak\n        secret_access_key_file: secret"},
		{"gcs invalid service account", "storage:\n  s3:\n    bucket: reg\n    auth:\n      gcs:\n        service_account: bad/sa"},
		{"gcs invalid metadata endpoint", "storage:\n  s3:\n    bucket: reg\n    auth:\n      gcs:\n        metadata_endpoint: metadata.google.internal"},
		{"none missing endpoint", "storage:\n  s3:\n    bucket: reg\n    auth:\n      none: {}"},
		{"unknown s3 field", "storage:\n  s3:\n    bucket: reg\n    bogus: true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "s3.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatal("accepted invalid S3 configuration")
			}
		})
	}
}

func TestLoadS3RelativeSecretFiles(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "s3.yaml")
	writeFile(t, filename, `
version: 1
storage:
  s3:
    bucket: my-registry
    endpoint: https://r2.example.com
    region: auto
    prefix: /cairn/prod/
    path_style: true
    part_size: 16MiB
    concurrency: 4
    redirect_ttl: 5m
    auth:
      static:
        access_key_id: AKIAEXAMPLE
        secret_access_key_file: secrets/s3-secret
        session_token_file: secrets/s3-token
`)
	cfg, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage == nil || cfg.Storage.S3 == nil {
		t.Fatal("expected storage.s3 config")
	}
	s3 := cfg.Storage.S3
	if s3.Auth == nil || s3.Auth.Static == nil {
		t.Fatal("expected storage.s3.auth.static")
	}
	if want := filepath.Join(dir, "secrets", "s3-secret"); s3.Auth.Static.SecretAccessKeyFile != want {
		t.Fatalf("secret_access_key_file = %q; want %q", s3.Auth.Static.SecretAccessKeyFile, want)
	}
	if want := filepath.Join(dir, "secrets", "s3-token"); s3.Auth.Static.SessionTokenFile != want {
		t.Fatalf("session_token_file = %q; want %q", s3.Auth.Static.SessionTokenFile, want)
	}
	partSize, err := s3.ParsedPartSize()
	if err != nil || partSize != 16*1024*1024 {
		t.Fatalf("part_size = %d, %v; want %d", partSize, err, 16*1024*1024)
	}
	ttl, err := s3.ParsedRedirectTTL()
	if err != nil || ttl != 5*time.Minute {
		t.Fatalf("redirect_ttl = %v, %v; want 5m", ttl, err)
	}
}

func TestS3ResolveModes(t *testing.T) {
	t.Run("aws defaults endpoint and reads AWS_REGION", func(t *testing.T) {
		cfg := S3StorageConfig{Bucket: "my-bucket", Prefix: "/oci/"}
		resolved, err := cfg.Resolve(func(k string) string {
			if k == "AWS_REGION" {
				return "us-west-2"
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		if resolved.Region != "us-west-2" {
			t.Fatalf("region = %q; want us-west-2", resolved.Region)
		}
		if resolved.Endpoint != "https://s3.us-west-2.amazonaws.com" {
			t.Fatalf("endpoint = %q; want AWS default endpoint", resolved.Endpoint)
		}
		if resolved.Prefix != "oci" {
			t.Fatalf("prefix = %q; want oci", resolved.Prefix)
		}
		if resolved.CachePrefix("dockerhub-abc") != "oci/caches/dockerhub-abc" {
			t.Fatalf("cache prefix = %q", resolved.CachePrefix("dockerhub-abc"))
		}
		if resolved.Authorizer == nil {
			t.Fatal("expected non-nil authorizer")
		}
	})

	t.Run("aws falls back to AWS_DEFAULT_REGION and supports role_arn", func(t *testing.T) {
		cfg := S3StorageConfig{
			Bucket: "my-bucket",
			Auth: &S3AuthConfig{
				AWS: &S3AWSAuthConfig{
					RoleARN:     "arn:aws:iam::123456789012:role/cairn",
					ExternalID:  "ext-123",
					SessionName: "cairn-test",
				},
			},
		}
		resolved, err := cfg.Resolve(func(k string) string {
			if k == "AWS_DEFAULT_REGION" {
				return "eu-central-1"
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		if resolved.Region != "eu-central-1" || resolved.Endpoint != "https://s3.eu-central-1.amazonaws.com" {
			t.Fatalf("unexpected resolved AWS config: %+v", resolved)
		}
		if resolved.CachePrefix("upstream") != "caches/upstream" {
			t.Fatalf("cache prefix = %q; want caches/upstream", resolved.CachePrefix("upstream"))
		}
	})

	t.Run("aws requires region from YAML or env", func(t *testing.T) {
		cfg := S3StorageConfig{Bucket: "my-bucket"}
		if _, err := cfg.Resolve(func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "AWS_REGION") {
			t.Fatalf("got %v; want missing region error", err)
		}
	})

	t.Run("static reads secret files and rejects empty files", func(t *testing.T) {
		dir := t.TempDir()
		secretFile := filepath.Join(dir, "secret")
		tokenFile := filepath.Join(dir, "token")
		writeFile(t, secretFile, "my-secret-key\r\n")
		writeFile(t, tokenFile, "my-session-token\n")

		cfg := S3StorageConfig{
			Bucket:      "my-bucket",
			Endpoint:    "http://127.0.0.1:9000",
			Region:      "us-east-1",
			PathStyle:   true,
			PartSize:    "8MiB",
			Concurrency: 2,
			RedirectTTL: "10m",
			Auth: &S3AuthConfig{
				Static: &S3StaticAuthConfig{
					AccessKeyID:         "minioadmin",
					SecretAccessKeyFile: secretFile,
					SessionTokenFile:    tokenFile,
				},
			},
		}
		resolved, err := cfg.Resolve(nil)
		if err != nil {
			t.Fatal(err)
		}
		if resolved.PartSize != 8*1024*1024 || resolved.Concurrency != 2 || resolved.RedirectTTL != 10*time.Minute || !resolved.PathStyle {
			t.Fatalf("unexpected resolved static config: %+v", resolved)
		}

		// Empty secret file fails.
		writeFile(t, secretFile, "\n")
		if _, err := cfg.Resolve(nil); err == nil || !strings.Contains(err.Error(), "secret file is empty") {
			t.Fatalf("got %v; want empty secret file error", err)
		}

		// Missing secret file fails.
		if err := os.Remove(secretFile); err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Resolve(nil); err == nil {
			t.Fatal("accepted missing secret file")
		}
	})

	t.Run("gcs defaults endpoint", func(t *testing.T) {
		cfg := S3StorageConfig{
			Bucket: "my-gcs-bucket",
			Auth: &S3AuthConfig{
				GCS: &S3GCSAuthConfig{
					ServiceAccount: "cairn-sa",
				},
			},
		}
		resolved, err := cfg.Resolve(nil)
		if err != nil {
			t.Fatal(err)
		}
		if resolved.Endpoint != DefaultGCSEndpoint {
			t.Fatalf("endpoint = %q; want %q", resolved.Endpoint, DefaultGCSEndpoint)
		}
		if resolved.Authorizer == nil {
			t.Fatal("expected non-nil GCS authorizer")
		}
	})

	t.Run("none opens bucket and ocis3 registry", func(t *testing.T) {
		var seenPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenPath = r.URL.Path
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		cfg := S3StorageConfig{
			Bucket:      "test-bucket",
			Endpoint:    srv.URL,
			Prefix:      "cairn",
			PathStyle:   true,
			RedirectTTL: "5m",
			Auth: &S3AuthConfig{
				None: &S3NoAuthConfig{},
			},
		}
		resolved, err := cfg.Resolve(nil)
		if err != nil {
			t.Fatal(err)
		}
		bucket, err := resolved.OpenBucket()
		if err != nil {
			t.Fatal(err)
		}
		reg, err := resolved.OpenRegistry(bucket, resolved.Prefix, false)
		if err != nil {
			t.Fatal(err)
		}
		var _ ociserver.Redirecter = reg

		// Verify requests target the configured bucket and prefix.
		_, _ = reg.ResolveBlob(context.Background(), "app/web", "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
		if !strings.HasPrefix(seenPath, "/test-bucket/cairn/v1/") {
			t.Fatalf("request path = %q; want prefix /test-bucket/cairn/v1/", seenPath)
		}
	})
}
