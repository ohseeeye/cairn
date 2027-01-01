package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/oci/ocis3"
	pail "github.com/ohseeeye/pail-go"
	pailauth "github.com/ohseeeye/pail-go/auth"
)

const (
	// DefaultGCSEndpoint is the default S3-compatible XML API endpoint for GCS.
	DefaultGCSEndpoint = "https://storage.googleapis.com"

	minS3PartSize = pail.MinPartSize
	maxS3PartSize = 64 * 1024 * 1024
)

// S3StorageConfig configures the ocis3 S3-backed storage backend.
type S3StorageConfig struct {
	Bucket      string        `yaml:"bucket"`
	Endpoint    string        `yaml:"endpoint"`
	Region      string        `yaml:"region"`
	Prefix      string        `yaml:"prefix"`
	PathStyle   bool          `yaml:"path_style"`
	PartSize    string        `yaml:"part_size"`
	Concurrency int           `yaml:"concurrency"`
	RedirectTTL string        `yaml:"redirect_ttl"`
	Auth        *S3AuthConfig `yaml:"auth"`
}

// S3AuthConfig selects how outbound S3 requests are authenticated.
// Configure at most one of AWS, Static, GCS, or None. Omitting auth defaults
// to AWS (pail-go's DefaultAWS credential chain).
type S3AuthConfig struct {
	AWS    *S3AWSAuthConfig    `yaml:"aws"`
	Static *S3StaticAuthConfig `yaml:"static"`
	GCS    *S3GCSAuthConfig    `yaml:"gcs"`
	None   *S3NoAuthConfig     `yaml:"none"`
}

// S3AWSAuthConfig uses AWS Signature Version 4 with pail-go's DefaultAWS chain
// (environment variables, ECS/EKS Pod Identity, EKS IRSA, EC2 IMDSv2) and
// optional STS AssumeRole chaining.
type S3AWSAuthConfig struct {
	RoleARN     string `yaml:"role_arn"`
	ExternalID  string `yaml:"external_id"`
	SessionName string `yaml:"session_name"`
}

// S3StaticAuthConfig uses static AWS SigV4 credentials with the secret read
// from a file (matching cairn's *_file convention for secrets).
type S3StaticAuthConfig struct {
	AccessKeyID         string `yaml:"access_key_id"`
	SecretAccessKeyFile string `yaml:"secret_access_key_file"`
	SessionTokenFile    string `yaml:"session_token_file"`
}

// S3GCSAuthConfig uses keyless GCP Workload Identity OAuth2 Bearer tokens from
// the GCE metadata server against the GCS S3-compatible XML API, and supports
// keyless GCS V4 signed URLs via IAM Credentials signBlob when redirect_ttl > 0.
type S3GCSAuthConfig struct {
	ServiceAccount   string `yaml:"service_account"`
	MetadataEndpoint string `yaml:"metadata_endpoint"`
	IAMEndpoint      string `yaml:"iam_endpoint"`
}

// S3NoAuthConfig disables request signing (intended for local development
// endpoints such as `pail -dev`).
type S3NoAuthConfig struct{}

// ResolvedS3Config holds validated runtime S3 client and ocis3 backend options.
type ResolvedS3Config struct {
	Bucket      string
	Endpoint    string
	Region      string
	Prefix      string
	PathStyle   bool
	PartSize    int
	Concurrency int
	RedirectTTL time.Duration
	Authorizer  pailauth.Authorizer
}

// Validate checks S3 storage configuration fields.
func (s S3StorageConfig) Validate() error {
	if s.Bucket == "" || strings.TrimSpace(s.Bucket) != s.Bucket || strings.ContainsAny(s.Bucket, "/\\\x00") {
		return fmt.Errorf("invalid bucket %q", s.Bucket)
	}
	if err := validateS3Prefix(s.Prefix); err != nil {
		return err
	}
	if s.Endpoint != "" {
		if err := validateHTTPURL(s.Endpoint); err != nil {
			return fmt.Errorf("invalid endpoint %q: %w", s.Endpoint, err)
		}
	}
	if s.Region != "" && (strings.TrimSpace(s.Region) != s.Region || strings.ContainsAny(s.Region, " \t\r\n/\\")) {
		return fmt.Errorf("invalid region %q", s.Region)
	}
	if _, err := s.ParsedPartSize(); err != nil {
		return err
	}
	if s.Concurrency < 0 {
		return errors.New("concurrency must not be negative")
	}
	if _, err := s.ParsedRedirectTTL(); err != nil {
		return err
	}
	return s.validateAuth()
}

func (s S3StorageConfig) authMode() (string, error) {
	if s.Auth == nil {
		return "aws", nil
	}
	var modes []string
	if s.Auth.AWS != nil {
		modes = append(modes, "aws")
	}
	if s.Auth.Static != nil {
		modes = append(modes, "static")
	}
	if s.Auth.GCS != nil {
		modes = append(modes, "gcs")
	}
	if s.Auth.None != nil {
		modes = append(modes, "none")
	}
	switch len(modes) {
	case 0:
		return "", errors.New("auth: configure one of aws, static, gcs, or none")
	case 1:
		return modes[0], nil
	default:
		return "", errors.New("auth: configure at most one of aws, static, gcs, or none")
	}
}

func (s S3StorageConfig) validateAuth() error {
	mode, err := s.authMode()
	if err != nil {
		return err
	}
	switch mode {
	case "aws":
		if s.Auth != nil && s.Auth.AWS != nil {
			awsCfg := s.Auth.AWS
			if awsCfg.RoleARN != "" && strings.TrimSpace(awsCfg.RoleARN) != awsCfg.RoleARN {
				return fmt.Errorf("auth.aws: invalid role_arn %q", awsCfg.RoleARN)
			}
			if awsCfg.RoleARN == "" && (awsCfg.ExternalID != "" || awsCfg.SessionName != "") {
				return errors.New("auth.aws: external_id and session_name require role_arn")
			}
			if awsCfg.ExternalID != "" && strings.TrimSpace(awsCfg.ExternalID) != awsCfg.ExternalID {
				return errors.New("auth.aws: external_id must not have leading or trailing whitespace")
			}
			if awsCfg.SessionName != "" && strings.TrimSpace(awsCfg.SessionName) != awsCfg.SessionName {
				return errors.New("auth.aws: session_name must not have leading or trailing whitespace")
			}
		}
	case "static":
		st := s.Auth.Static
		if st.AccessKeyID == "" || strings.TrimSpace(st.AccessKeyID) != st.AccessKeyID {
			return errors.New("auth.static: access_key_id is required and must not have leading or trailing whitespace")
		}
		if strings.TrimSpace(st.SecretAccessKeyFile) == "" {
			return errors.New("auth.static: secret_access_key_file is required")
		}
		if st.SessionTokenFile != "" && strings.TrimSpace(st.SessionTokenFile) == "" {
			return errors.New("auth.static: session_token_file must not be whitespace")
		}
		if s.Endpoint == "" {
			return errors.New("endpoint is required when auth.static is configured")
		}
		if s.Region == "" {
			return errors.New("region is required when auth.static is configured")
		}
	case "gcs":
		gcs := s.Auth.GCS
		if gcs.ServiceAccount != "" && (strings.TrimSpace(gcs.ServiceAccount) != gcs.ServiceAccount || strings.ContainsAny(gcs.ServiceAccount, " \t\r\n/\\")) {
			return fmt.Errorf("auth.gcs: invalid service_account %q", gcs.ServiceAccount)
		}
		if gcs.MetadataEndpoint != "" {
			if err := validateHTTPURL(gcs.MetadataEndpoint); err != nil {
				return fmt.Errorf("auth.gcs: invalid metadata_endpoint %q: %w", gcs.MetadataEndpoint, err)
			}
		}
		if gcs.IAMEndpoint != "" {
			if err := validateHTTPURL(gcs.IAMEndpoint); err != nil {
				return fmt.Errorf("auth.gcs: invalid iam_endpoint %q: %w", gcs.IAMEndpoint, err)
			}
		}
	case "none":
		if s.Endpoint == "" {
			return errors.New("endpoint is required when auth.none is configured")
		}
	}
	return nil
}

// ParsedPartSize returns the configured multipart upload part size in bytes,
// or 0 when unset (letting ocis3 use pail.DefaultPartSize).
func (s S3StorageConfig) ParsedPartSize() (int, error) {
	if s.PartSize == "" {
		return 0, nil
	}
	n, err := ParseByteSize(s.PartSize)
	if err != nil {
		return 0, fmt.Errorf("invalid part_size %q: %w", s.PartSize, err)
	}
	if n < minS3PartSize || n > maxS3PartSize {
		return 0, fmt.Errorf("part_size must be between 5MiB and 64MiB (got %s)", s.PartSize)
	}
	return int(n), nil
}

// ParsedRedirectTTL returns the parsed presigned redirect TTL, or 0 when unset.
func (s S3StorageConfig) ParsedRedirectTTL() (time.Duration, error) {
	if s.RedirectTTL == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s.RedirectTTL)
	if err != nil {
		return 0, fmt.Errorf("invalid redirect_ttl %q: %w", s.RedirectTTL, err)
	}
	if d < 0 {
		return 0, errors.New("redirect_ttl must not be negative")
	}
	return d, nil
}

// Resolve validates the S3 config, reads any configured secret files, applies
// environment fallbacks (AWS_REGION / AWS_DEFAULT_REGION), and constructs the
// pail-go Authorizer.
func (s S3StorageConfig) Resolve(getenv func(string) string) (*ResolvedS3Config, error) {
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("storage.s3: %w", err)
	}
	partSize, err := s.ParsedPartSize()
	if err != nil {
		return nil, fmt.Errorf("storage.s3: %w", err)
	}
	redirectTTL, err := s.ParsedRedirectTTL()
	if err != nil {
		return nil, fmt.Errorf("storage.s3: %w", err)
	}
	mode, err := s.authMode()
	if err != nil {
		return nil, fmt.Errorf("storage.s3: %w", err)
	}

	resolved := &ResolvedS3Config{
		Bucket:      s.Bucket,
		Endpoint:    s.Endpoint,
		Region:      s.Region,
		Prefix:      strings.Trim(s.Prefix, "/"),
		PathStyle:   s.PathStyle,
		PartSize:    partSize,
		Concurrency: s.Concurrency,
		RedirectTTL: redirectTTL,
	}

	switch mode {
	case "aws":
		region := s.Region
		if region == "" && getenv != nil {
			region = strings.TrimSpace(getenv("AWS_REGION"))
			if region == "" {
				region = strings.TrimSpace(getenv("AWS_DEFAULT_REGION"))
			}
		}
		if region == "" {
			return nil, errors.New("storage.s3: region is required for AWS auth (set storage.s3.region or AWS_REGION)")
		}
		if strings.ContainsAny(region, " \t\r\n/\\") {
			return nil, fmt.Errorf("storage.s3: invalid region %q", region)
		}
		resolved.Region = region
		if resolved.Endpoint == "" {
			resolved.Endpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", region)
		}
		creds := pailauth.DefaultAWS(region)
		if s.Auth != nil && s.Auth.AWS != nil && s.Auth.AWS.RoleARN != "" {
			creds = pailauth.AssumeRole(creds, s.Auth.AWS.RoleARN, region, &pailauth.AssumeRoleOptions{
				ExternalID:  s.Auth.AWS.ExternalID,
				SessionName: s.Auth.AWS.SessionName,
			})
		}
		resolved.Authorizer = pailauth.NewSigV4(creds, region, nil)

	case "static":
		st := s.Auth.Static
		secretKey, err := readSecretFile(st.SecretAccessKeyFile)
		if err != nil {
			return nil, fmt.Errorf("storage.s3.auth.static: secret_access_key_file: %w", err)
		}
		var sessionToken string
		if st.SessionTokenFile != "" {
			sessionToken, err = readSecretFile(st.SessionTokenFile)
			if err != nil {
				return nil, fmt.Errorf("storage.s3.auth.static: session_token_file: %w", err)
			}
		}
		resolved.Authorizer = pailauth.StaticSigV4(st.AccessKeyID, secretKey, sessionToken, s.Region)

	case "gcs":
		if resolved.Endpoint == "" {
			resolved.Endpoint = DefaultGCSEndpoint
		}
		var gceOpts *pailauth.GCEMetadataOptions
		var gcsOpts *GCSAuthorizerOptions
		if s.Auth != nil && s.Auth.GCS != nil {
			if s.Auth.GCS.ServiceAccount != "" || s.Auth.GCS.MetadataEndpoint != "" {
				gceOpts = &pailauth.GCEMetadataOptions{
					ServiceAccount: s.Auth.GCS.ServiceAccount,
					Endpoint:       s.Auth.GCS.MetadataEndpoint,
				}
			}
			gcsOpts = &GCSAuthorizerOptions{
				ServiceAccount:   s.Auth.GCS.ServiceAccount,
				MetadataEndpoint: s.Auth.GCS.MetadataEndpoint,
				IAMEndpoint:      s.Auth.GCS.IAMEndpoint,
			}
		}
		resolved.Authorizer = NewGCSAuthorizer(pailauth.GCEMetadata(gceOpts), gcsOpts)

	case "none":
		resolved.Authorizer = pailauth.NoAuth()
	}

	return resolved, nil
}

// OpenBucket creates a pail.Client and returns a handle for the configured bucket.
func (r *ResolvedS3Config) OpenBucket() (*pail.Bucket, error) {
	if r == nil {
		return nil, errors.New("storage.s3: missing resolved S3 configuration")
	}
	client, err := pail.New(&pail.Options{
		Endpoint:  r.Endpoint,
		Auth:      r.Authorizer,
		PathStyle: r.PathStyle,
		UserAgent: "ohseeeye/cairn",
	})
	if err != nil {
		return nil, fmt.Errorf("storage.s3: create client: %w", err)
	}
	return client.Bucket(r.Bucket), nil
}

// OpenRegistry constructs an ocis3.Registry on bucket using the resolved
// transfer options.
func (r *ResolvedS3Config) OpenRegistry(bucket *pail.Bucket, prefix string, allowSparse bool) (*ocis3.Registry, error) {
	if r == nil {
		return nil, errors.New("storage.s3: missing resolved S3 configuration")
	}
	return ocis3.New(bucket, &ocis3.Options{
		Prefix:               prefix,
		PartSize:             r.PartSize,
		Concurrency:          r.Concurrency,
		AllowSparseManifests: allowSparse,
		RedirectTTL:          r.RedirectTTL,
	})
}

func validateS3Prefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if strings.TrimSpace(prefix) != prefix || strings.ContainsAny(prefix, "\\\x00") {
		return fmt.Errorf("invalid prefix %q", prefix)
	}
	trimmed := strings.Trim(prefix, "/")
	for _, component := range strings.Split(trimmed, "/") {
		if component == "." || component == ".." {
			return fmt.Errorf("invalid prefix %q: path traversal component not allowed", prefix)
		}
	}
	return nil
}

func validateHTTPURL(raw string) error {
	if strings.TrimSpace(raw) != raw {
		return errors.New("leading or trailing whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("must be an http or https URL with a host and no credentials or query")
	}
	return nil
}

func readSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	secret := string(data)
	if strings.HasSuffix(secret, "\n") {
		secret = strings.TrimSuffix(strings.TrimSuffix(secret, "\n"), "\r")
	}
	if secret == "" {
		return "", errors.New("secret file is empty")
	}
	return secret, nil
}

// ParseByteSize parses a positive byte size string such as "8MiB", "16MB",
// "5242880", or "1GiB".
func ParseByteSize(raw string) (int64, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, errors.New("must be a non-empty byte size")
	}
	i := 0
	for i < len(raw) && raw[i] >= '0' && raw[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, errors.New("missing numeric value")
	}
	n, err := strconv.ParseInt(raw[:i], 10, 64)
	if err != nil || n <= 0 {
		return 0, errors.New("size must be a positive integer")
	}
	unit := strings.ToLower(raw[i:])
	var mult int64
	switch unit {
	case "", "b":
		mult = 1
	case "kb":
		mult = 1_000
	case "kib":
		mult = 1024
	case "mb":
		mult = 1_000_000
	case "mib":
		mult = 1024 * 1024
	case "gb":
		mult = 1_000_000_000
	case "gib":
		mult = 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("unknown byte unit %q (use B, KB, KiB, MB, MiB, GB, or GiB)", raw[i:])
	}
	if n > (1<<62)/mult {
		return 0, errors.New("size overflows int64")
	}
	return n * mult, nil
}
