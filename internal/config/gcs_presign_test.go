package config

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pail "github.com/ohseeeye/pail-go"
	pailauth "github.com/ohseeeye/pail-go/auth"
)

func TestGCSAuthorizerAuthorizeAndPresignViaPail(t *testing.T) {
	var emailCalls atomic.Int32
	var signCalls atomic.Int32
	var capturedStringToSign string

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing Metadata-Flavor", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/computeMetadata/v1/instance/service-accounts/default/email":
			emailCalls.Add(1)
			_, _ = w.Write([]byte("cairn-runner@my-gcp-project.iam.gserviceaccount.com\n"))
		case "/computeMetadata/v1/instance/service-accounts/default/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"ya29.test-token","expires_in":3600}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer metaSrv.Close()

	rawSig := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67}
	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ya29.test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		wantPath := "/v1/projects/-/serviceAccounts/cairn-runner@my-gcp-project.iam.gserviceaccount.com:signBlob"
		if r.URL.Path != wantPath {
			http.Error(w, "wrong path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		var body struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(body.Payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		capturedStringToSign = string(decoded)
		signCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"keyId":      "key-1",
			"signedBlob": base64.StdEncoding.EncodeToString(rawSig),
		})
	}))
	defer iamSrv.Close()

	fixedNow := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	ts := pailauth.GCEMetadata(&pailauth.GCEMetadataOptions{Endpoint: metaSrv.URL})
	authz := NewGCSAuthorizer(ts, &GCSAuthorizerOptions{
		MetadataEndpoint: metaSrv.URL,
		IAMEndpoint:      iamSrv.URL,
		Now:              func() time.Time { return fixedNow },
	})

	// Verify Authorizer attaches Bearer token.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://storage.googleapis.com/my-bucket/test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := authz.Authorize(t.Context(), req, pailauth.EmptyPayloadSHA256); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer ya29.test-token" {
		t.Fatalf("Authorization = %q; want Bearer ya29.test-token", got)
	}

	// Verify Presigner works end-to-end through pail.Bucket.PresignGet.
	client, err := pail.New(&pail.Options{
		Endpoint:  "https://storage.googleapis.com",
		PathStyle: true,
		Auth:      authz,
	})
	if err != nil {
		t.Fatal(err)
	}
	bucket := client.Bucket("my-cairn-blobs")
	signedURL, err := bucket.PresignGet(t.Context(), "cairn/blobs/sha256/abcdef01", 5*time.Minute, nil)
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}

	u, err := url.Parse(signedURL)
	if err != nil {
		t.Fatalf("parse signed URL: %v", err)
	}
	if u.Host != "storage.googleapis.com" || u.Path != "/my-cairn-blobs/cairn/blobs/sha256/abcdef01" {
		t.Fatalf("unexpected URL host/path: %s", signedURL)
	}
	q := u.Query()
	if q.Get("X-Goog-Algorithm") != "GOOG4-RSA-SHA256" {
		t.Fatalf("X-Goog-Algorithm = %q", q.Get("X-Goog-Algorithm"))
	}
	wantCred := "cairn-runner@my-gcp-project.iam.gserviceaccount.com/20270102/auto/storage/goog4_request"
	if q.Get("X-Goog-Credential") != wantCred {
		t.Fatalf("X-Goog-Credential = %q; want %q", q.Get("X-Goog-Credential"), wantCred)
	}
	if q.Get("X-Goog-Date") != "20270102T030405Z" {
		t.Fatalf("X-Goog-Date = %q", q.Get("X-Goog-Date"))
	}
	if q.Get("X-Goog-Expires") != "300" {
		t.Fatalf("X-Goog-Expires = %q; want 300", q.Get("X-Goog-Expires"))
	}
	if q.Get("X-Goog-SignedHeaders") != "host" {
		t.Fatalf("X-Goog-SignedHeaders = %q; want host", q.Get("X-Goog-SignedHeaders"))
	}
	if q.Get("X-Goog-Signature") != hex.EncodeToString(rawSig) {
		t.Fatalf("X-Goog-Signature = %q; want %q", q.Get("X-Goog-Signature"), hex.EncodeToString(rawSig))
	}

	// Verify exact string-to-sign structure per GCS V4 Signed URL spec.
	canonicalQuery := encodeRFC3986Query(url.Values{
		"X-Goog-Algorithm":     {"GOOG4-RSA-SHA256"},
		"X-Goog-Credential":    {wantCred},
		"X-Goog-Date":          {"20270102T030405Z"},
		"X-Goog-Expires":       {"300"},
		"X-Goog-SignedHeaders": {"host"},
	})
	canonicalReq := strings.Join([]string{
		"GET",
		"/my-cairn-blobs/cairn/blobs/sha256/abcdef01",
		canonicalQuery,
		"host:storage.googleapis.com\n",
		"host",
		"UNSIGNED-PAYLOAD",
	}, "\n")
	sum := sha256.Sum256([]byte(canonicalReq))
	wantSTS := strings.Join([]string{
		"GOOG4-RSA-SHA256",
		"20270102T030405Z",
		"20270102/auto/storage/goog4_request",
		hex.EncodeToString(sum[:]),
	}, "\n")
	if capturedStringToSign != wantSTS {
		t.Fatalf("stringToSign mismatch:\ngot:\n%s\n\nwant:\n%s", capturedStringToSign, wantSTS)
	}

	// Second call reuses cached service account email.
	if _, err := bucket.PresignGet(t.Context(), "cairn/blobs/sha256/abcdef02", 2*time.Minute, nil); err != nil {
		t.Fatalf("second PresignGet: %v", err)
	}
	if got := emailCalls.Load(); got != 1 {
		t.Fatalf("metadata email calls = %d; want 1 (cached)", got)
	}
	if got := signCalls.Load(); got != 2 {
		t.Fatalf("signBlob calls = %d; want 2", got)
	}
}

func TestGCSAuthorizerExplicitEmailAndDurationValidation(t *testing.T) {
	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"signedBlob": base64.StdEncoding.EncodeToString([]byte("sig")),
		})
	}))
	defer iamSrv.Close()

	authz := NewGCSAuthorizer(pailauth.TokenFunc(func(context.Context) (string, error) {
		return "tok", nil
	}), &GCSAuthorizerOptions{
		ServiceAccount:   "explicit@proj.iam.gserviceaccount.com",
		MetadataEndpoint: "http://127.0.0.1:1", // must not be called when email is explicit
		IAMEndpoint:      iamSrv.URL,
	})

	client, err := pail.New(&pail.Options{
		Endpoint: "https://storage.googleapis.com",
		Auth:     authz,
	})
	if err != nil {
		t.Fatal(err)
	}
	b := client.Bucket("bkt")
	if _, err := b.PresignGet(t.Context(), "blobs/sha256/abc", 0, nil); err == nil {
		t.Fatal("expected error for 0s duration")
	}
	if _, err := b.PresignGet(t.Context(), "blobs/sha256/abc", 8*24*time.Hour, nil); err == nil {
		t.Fatal("expected error for >7d duration")
	}
	u, err := b.PresignGet(t.Context(), "blobs/sha256/abc", 60*time.Second, &pail.PresignOptions{
		ResponseContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("PresignGet with explicit SA failed: %v", err)
	}
	if !strings.Contains(u, "bkt.storage.googleapis.com/blobs/sha256/abc") || !strings.Contains(u, "response-content-type=application%2Foctet-stream") {
		t.Fatalf("unexpected virtual-hosted URL: %s", u)
	}
}
