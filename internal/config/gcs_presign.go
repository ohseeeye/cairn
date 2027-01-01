package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pailauth "github.com/ohseeeye/pail-go/auth"
)

const (
	defaultGCPIAMEndpoint   = "https://iamcredentials.googleapis.com"
	defaultMetadataEndpoint = "http://metadata.google.internal"
	gcsV4Algorithm          = "GOOG4-RSA-SHA256"
	gcsV4TimeFmt            = "20060102T150405Z"
	maxGCSV4PresignSecs     = 7 * 24 * 60 * 60 // 7 days per GCS V4 signed URL specification
)

// GCSAuthorizerOptions configures [NewGCSAuthorizer].
type GCSAuthorizerOptions struct {
	// ServiceAccount is either "default" (resolved via the GCE metadata server)
	// or an explicit service account email address.
	ServiceAccount string
	// MetadataEndpoint overrides the GCE metadata server base URL.
	MetadataEndpoint string
	// IAMEndpoint overrides the IAM Credentials API base URL. Defaults to
	// "https://iamcredentials.googleapis.com".
	IAMEndpoint string
	// HTTPClient optionally overrides the HTTP client used for metadata and IAM
	// Credentials API calls.
	HTTPClient *http.Client
	// Now overrides the signing clock (primarily for tests).
	Now func() time.Time
}

// GCSAuthorizer implements both [pailauth.Authorizer] (via OAuth2 Bearer tokens
// from the GCE/Cloud Run metadata server) and [pailauth.Presigner] (generating
// keyless GCS V4 GOOG4-RSA-SHA256 signed URLs via IAM Credentials signBlob).
type GCSAuthorizer struct {
	bearer           *pailauth.BearerAuthorizer
	tokenSource      pailauth.TokenSource
	serviceAccount   string
	metadataEndpoint string
	iamEndpoint      string
	client           *http.Client
	now              func() time.Time

	emailMu     sync.RWMutex
	cachedEmail string
}

var (
	_ pailauth.Authorizer = (*GCSAuthorizer)(nil)
	_ pailauth.Presigner  = (*GCSAuthorizer)(nil)
)

// NewGCSAuthorizer constructs a keyless GCS XML API authorizer that also
// supports GCS V4 signed URLs via the IAM Credentials signBlob API.
func NewGCSAuthorizer(tokenSource pailauth.TokenSource, opts *GCSAuthorizerOptions) *GCSAuthorizer {
	var o GCSAuthorizerOptions
	if opts != nil {
		o = *opts
	}
	sa := o.ServiceAccount
	if sa == "" {
		sa = "default"
	}
	metaEndpoint := strings.TrimSuffix(o.MetadataEndpoint, "/")
	if metaEndpoint == "" {
		if host := strings.TrimSpace(os.Getenv("GCE_METADATA_HOST")); host != "" {
			if strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://") {
				metaEndpoint = strings.TrimSuffix(host, "/")
			} else {
				metaEndpoint = "http://" + strings.TrimSuffix(host, "/")
			}
		} else {
			metaEndpoint = defaultMetadataEndpoint
		}
	}
	iamEndpoint := strings.TrimSuffix(o.IAMEndpoint, "/")
	if iamEndpoint == "" {
		iamEndpoint = defaultGCPIAMEndpoint
	}
	client := o.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &GCSAuthorizer{
		bearer:           pailauth.Bearer(tokenSource),
		tokenSource:      tokenSource,
		serviceAccount:   sa,
		metadataEndpoint: metaEndpoint,
		iamEndpoint:      iamEndpoint,
		client:           client,
		now:              now,
	}
}

// Authorize attaches an OAuth2 Bearer token for outbound GCS XML API requests.
func (a *GCSAuthorizer) Authorize(ctx context.Context, req *http.Request, payloadSHA256 string) error {
	return a.bearer.Authorize(ctx, req, payloadSHA256)
}

// Presign generates a GCS V4 signed URL (GOOG4-RSA-SHA256) valid for expires
// (1 second to 7 days) using the IAM Credentials signBlob API.
func (a *GCSAuthorizer) Presign(ctx context.Context, req *http.Request, expires time.Duration) (string, error) {
	if a.tokenSource == nil {
		return "", errors.New("gcs presign: nil token source")
	}
	secs := int64(expires / time.Second)
	if secs < 1 || secs > maxGCSV4PresignSecs {
		return "", fmt.Errorf("gcs presign: duration %v must be between 1s and 7d", expires)
	}
	email, err := a.resolveServiceAccountEmail(ctx)
	if err != nil {
		return "", err
	}
	token, err := a.tokenSource.Token(ctx)
	if err != nil {
		return "", fmt.Errorf("gcs presign: fetch access token: %w", err)
	}

	now := a.now().UTC()
	googDate := now.Format(gcsV4TimeFmt)
	shortDate := googDate[:8]
	scope := shortDate + "/auto/storage/goog4_request"

	host := gcsCanonicalHost(req.URL, req.Host)
	canonicalHeaders, signedHeaders := buildGCSCanonicalHeaders(req.Header, host)

	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return "", fmt.Errorf("gcs presign: parse query: %w", err)
	}
	q.Set("X-Goog-Algorithm", gcsV4Algorithm)
	q.Set("X-Goog-Credential", email+"/"+scope)
	q.Set("X-Goog-Date", googDate)
	q.Set("X-Goog-Expires", strconv.FormatInt(secs, 10))
	q.Set("X-Goog-SignedHeaders", signedHeaders)

	canonicalURI := gcsCanonicalURI(req.URL)
	canonicalQuery := encodeRFC3986Query(q)

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		pailauth.UnsignedPayload,
	}, "\n")

	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		gcsV4Algorithm,
		googDate,
		scope,
		hex.EncodeToString(sum[:]),
	}, "\n")

	sigBytes, err := a.signBlob(ctx, token, email, []byte(stringToSign))
	if err != nil {
		return "", err
	}

	u := *req.URL
	u.RawQuery = canonicalQuery + "&X-Goog-Signature=" + hex.EncodeToString(sigBytes)
	return u.String(), nil
}

func (a *GCSAuthorizer) resolveServiceAccountEmail(ctx context.Context) (string, error) {
	if strings.Contains(a.serviceAccount, "@") {
		return a.serviceAccount, nil
	}
	a.emailMu.RLock()
	if a.cachedEmail != "" {
		email := a.cachedEmail
		a.emailMu.RUnlock()
		return email, nil
	}
	a.emailMu.RUnlock()

	endpoint := a.metadataEndpoint + "/computeMetadata/v1/instance/service-accounts/" + url.PathEscape(a.serviceAccount) + "/email"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("gcs presign: build metadata email request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := a.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("gcs presign: fetch service account email: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", fmt.Errorf("gcs presign: read service account email: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("gcs presign: metadata email status %d", resp.StatusCode)
	}
	email := strings.TrimSpace(string(body))
	if email == "" || !strings.Contains(email, "@") {
		return "", fmt.Errorf("gcs presign: invalid service account email %q", email)
	}
	a.emailMu.Lock()
	a.cachedEmail = email
	a.emailMu.Unlock()
	return email, nil
}

func (a *GCSAuthorizer) signBlob(ctx context.Context, token, email string, payload []byte) ([]byte, error) {
	endpoint := a.iamEndpoint + "/v1/projects/-/serviceAccounts/" + url.PathEscape(email) + ":signBlob"
	reqBody, err := json.Marshal(struct {
		Payload string `json:"payload"`
	}{
		Payload: base64.StdEncoding.EncodeToString(payload),
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("gcs presign: build signBlob request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gcs presign: signBlob request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("gcs presign: read signBlob response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gcs presign: signBlob status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		SignedBlob string `json:"signedBlob"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("gcs presign: decode signBlob response: %w", err)
	}
	if parsed.SignedBlob == "" {
		return nil, errors.New("gcs presign: empty signedBlob in IAM response")
	}
	sig, err := base64.StdEncoding.DecodeString(parsed.SignedBlob)
	if err != nil {
		return nil, fmt.Errorf("gcs presign: decode signedBlob base64: %w", err)
	}
	return sig, nil
}

func gcsCanonicalHost(u *url.URL, overrideHost string) string {
	host := overrideHost
	if host == "" {
		host = u.Host
	}
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return host
}

func gcsCanonicalURI(u *url.URL) string {
	if u.RawPath != "" {
		return u.RawPath
	}
	if u.Path == "" {
		return "/"
	}
	return encodeRFC3986(u.Path, false)
}

func buildGCSCanonicalHeaders(h http.Header, host string) (canonicalHeaders, signedHeaders string) {
	collected := make(map[string][]string, len(h)+1)
	collected["host"] = []string{host}
	for name, values := range h {
		lower := strings.ToLower(name)
		if lower == "host" {
			continue
		}
		collected[lower] = append(collected[lower], values...)
	}
	names := make([]string, 0, len(collected))
	for name := range collected {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		vals := collected[name]
		clean := make([]string, len(vals))
		for i, v := range vals {
			clean[i] = strings.Join(strings.Fields(v), " ")
		}
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(strings.Join(clean, ","))
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(names, ";")
}

func encodeRFC3986(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	const upperHex = "0123456789ABCDEF"
	for i := range len(s) {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (!encodeSlash && c == '/') {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0F])
	}
	return b.String()
}

func encodeRFC3986Query(q url.Values) string {
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(q))
	for k, vals := range q {
		ek := encodeRFC3986(k, true)
		if len(vals) == 0 {
			pairs = append(pairs, kv{ek, ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{ek, encodeRFC3986(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}
