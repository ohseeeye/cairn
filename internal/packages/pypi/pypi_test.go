package pypi_test

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/pypi"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"golang.org/x/crypto/bcrypt"
)

func newTestRouter(t *testing.T, opts *pypi.Options, basicAuth *auth.BasicAuthenticator, externalURL string) (*packages.Router, *sqlite.Registry) {
	t.Helper()
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })

	router, err := packages.NewRouter(packages.Deps{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		Auth:        basicAuth,
		ExternalURL: externalURL,
	}, pypi.NewWithOptions(opts))
	if err != nil {
		t.Fatal(err)
	}
	return router, reg
}

func makeUploadRequest(t *testing.T, targetURL string, fields map[string]string, filename string, content []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if filename != "" {
		fw, err := mw.CreateFormFile("content", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, targetURL, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func md5Hex(b []byte) string {
	s := md5.Sum(b)
	return hex.EncodeToString(s[:])
}

func TestNormalizeAndRepoMapping(t *testing.T) {
	tests := []struct {
		in       string
		wantNorm string
		wantRepo string
	}{
		{"requests", "requests", "requests/pypi"},
		{"My_Cool.Pkg", "my-cool-pkg", "my-cool-pkg/pypi"},
		{"zope...interface__v2", "zope-interface-v2", "zope-interface-v2/pypi"},
		{"A", "a", "a/pypi"},
	}
	for _, tt := range tests {
		norm, repo, err := pypi.RepoForProject(tt.in)
		if err != nil {
			t.Fatalf("RepoForProject(%q): %v", tt.in, err)
		}
		if norm != tt.wantNorm || repo != tt.wantRepo {
			t.Fatalf("RepoForProject(%q) = (%q, %q); want (%q, %q)", tt.in, norm, repo, tt.wantNorm, tt.wantRepo)
		}
		back, ok := pypi.ProjectFromRepo(repo)
		if !ok || back != tt.wantNorm {
			t.Fatalf("ProjectFromRepo(%q) = (%q, %t); want (%q, true)", repo, back, ok, tt.wantNorm)
		}
	}

	for _, bad := range []string{"", "-bad", "bad-", "bad/name", "bad name", "@scope/pkg", "../escape"} {
		if _, err := pypi.NormalizeName(bad); err == nil {
			t.Errorf("NormalizeName(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestHostedUploadMultiArtifactSimpleIndexAndDownload(t *testing.T) {
	router, reg := newTestRouter(t, nil, nil, "https://cairn.example.com")

	sdistData := []byte("fake sdist tar.gz bytes for acme_sdk 1.2.3")
	wheelData := []byte("fake wheel zip bytes for acme_sdk 1.2.3")

	// 1. Upload sdist via POST /pkg/pypi/
	req := makeUploadRequest(t, "http://127.0.0.1:5000/pkg/pypi/", map[string]string{
		":action":         "file_upload",
		"name":            "Acme_SDK",
		"version":         "1.2.3",
		"filetype":        "sdist",
		"pyversion":       "source",
		"requires_python": ">=3.10",
		"summary":         "Acme Python SDK",
		"sha256_digest":   sha256Hex(sdistData),
		"md5_digest":      md5Hex(sdistData),
	}, "acme_sdk-1.2.3.tar.gz", sdistData)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload sdist = %d (%s); want 200", rec.Code, rec.Body.String())
	}

	// 2. Upload wheel for the SAME version via POST /pkg/pypi/legacy/
	req = makeUploadRequest(t, "http://127.0.0.1:5000/pkg/pypi/legacy/", map[string]string{
		":action":         "file_upload",
		"name":            "acme-sdk",
		"version":         "1.2.3",
		"filetype":        "bdist_wheel",
		"pyversion":       "py3",
		"requires_python": ">=3.10",
		"sha256_digest":   sha256Hex(wheelData),
	}, "acme_sdk-1.2.3-py3-none-any.whl", wheelData)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload wheel = %d (%s); want 200", rec.Code, rec.Body.String())
	}

	// 3. Duplicate filename returns 409 Conflict ("File already exists" for twine --skip-existing).
	req = makeUploadRequest(t, "http://127.0.0.1:5000/pkg/pypi/", map[string]string{
		":action": "file_upload",
		"name":    "acme-sdk",
		"version": "1.2.3",
	}, "acme_sdk-1.2.3-py3-none-any.whl", wheelData)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "File already exists") {
		t.Fatalf("duplicate upload = %d (%q); want 409 File already exists", rec.Code, rec.Body.String())
	}

	// 4. Digest mismatch returns 400.
	req = makeUploadRequest(t, "http://127.0.0.1:5000/pkg/pypi/", map[string]string{
		":action":       "file_upload",
		"name":          "acme-sdk",
		"version":       "1.2.4",
		"sha256_digest": strings.Repeat("0", 64),
	}, "acme_sdk-1.2.4.tar.gz", []byte("other"))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad sha256 upload = %d; want 400", rec.Code)
	}

	// 5. Verify OCI version manifest has BOTH distribution layers under acme-sdk/pypi:1.2.3.
	mr, err := reg.GetTag(t.Context(), "acme-sdk/pypi", "1.2.3")
	if err != nil {
		t.Fatalf("GetTag(acme-sdk/pypi:1.2.3): %v", err)
	}
	rawManifest, err := io.ReadAll(mr)
	_ = mr.Close()
	if err != nil {
		t.Fatal(err)
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.ArtifactType != pypi.ArtifactType || len(m.Layers) != 2 {
		t.Fatalf("OCI manifest artifactType=%q layers=%d; want %q and 2 layers", m.ArtifactType, len(m.Layers), pypi.ArtifactType)
	}
	if m.Layers[0].MediaType != pypi.MediaTypeSDist || m.Layers[1].MediaType != pypi.MediaTypeWheel {
		t.Fatalf("unexpected layer media types: %q, %q", m.Layers[0].MediaType, m.Layers[1].MediaType)
	}

	// 6. Verify SQLite discovery sees acme-sdk/pypi under PyPI artifactType.
	var foundRepos []string
	for summary, err := range reg.Catalog(t.Context(), &storage.CatalogParameters{ArtifactTypes: []string{pypi.ArtifactType}}) {
		if err != nil {
			t.Fatal(err)
		}
		foundRepos = append(foundRepos, summary.Name)
	}
	if len(foundRepos) != 1 || foundRepos[0] != "acme-sdk/pypi" {
		t.Fatalf("unexpected catalog discovery: %v", foundRepos)
	}

	// 7. Redirects: /simple -> /simple/, /simple/Acme_SDK -> /simple/acme-sdk/
	for _, tc := range []struct {
		path string
		loc  string
	}{
		{"/pkg/pypi/simple", "/pkg/pypi/simple/"},
		{"/pkg/pypi/simple/Acme_SDK", "/pkg/pypi/simple/acme-sdk/"},
		{"/pkg/pypi/simple/Acme_SDK/", "/pkg/pypi/simple/acme-sdk/"},
		{"/pkg/pypi/simple/acme-sdk", "/pkg/pypi/simple/acme-sdk/"},
	} {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000"+tc.path, nil))
		if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != tc.loc {
			t.Fatalf("GET %s = %d Location=%q; want 301 %q", tc.path, rec.Code, rec.Header().Get("Location"), tc.loc)
		}
	}

	// 8. Root simple index: HTML default and PEP 691 JSON.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") || !strings.Contains(rec.Body.String(), `<a href="acme-sdk/">acme-sdk</a>`) {
		t.Fatalf("root HTML = %d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	jsonReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/", nil)
	jsonReq.Header.Set("Accept", "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, jsonReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("root JSON = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var rootDoc struct {
		Meta     map[string]string `json:"meta"`
		Projects []struct {
			Name string `json:"name"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rootDoc); err != nil {
		t.Fatal(err)
	}
	if rootDoc.Meta["api-version"] != "1.1" || len(rootDoc.Projects) != 1 || rootDoc.Projects[0].Name != "acme-sdk" {
		t.Fatalf("unexpected root JSON doc: %+v", rootDoc)
	}

	// 9. Project simple index: PEP 503 HTML and PEP 691 JSON use configured external_url.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/acme-sdk/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("project HTML = %d", rec.Code)
	}
	htmlBody := rec.Body.String()
	wantHref := "https://cairn.example.com/pkg/pypi/packages/acme-sdk/acme_sdk-1.2.3-py3-none-any.whl#sha256=" + sha256Hex(wheelData)
	if !strings.Contains(htmlBody, wantHref) || !strings.Contains(htmlBody, `data-requires-python="&gt;=3.10"`) {
		t.Fatalf("unexpected project HTML:\n%s", htmlBody)
	}

	jsonReq = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/acme-sdk/", nil)
	jsonReq.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, jsonReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("project JSON = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var projDoc struct {
		Name  string `json:"name"`
		Files []struct {
			Filename       string            `json:"filename"`
			URL            string            `json:"url"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython string            `json:"requires-python"`
			Size           int64             `json:"size"`
		} `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &projDoc); err != nil {
		t.Fatal(err)
	}
	if projDoc.Name != "acme-sdk" || len(projDoc.Files) != 2 {
		t.Fatalf("unexpected project JSON: %+v", projDoc)
	}
	if projDoc.Files[1].URL != "https://cairn.example.com/pkg/pypi/packages/acme-sdk/acme_sdk-1.2.3-py3-none-any.whl" ||
		projDoc.Files[1].Hashes["sha256"] != sha256Hex(wheelData) ||
		projDoc.Files[1].RequiresPython != ">=3.10" ||
		projDoc.Files[1].Size != int64(len(wheelData)) {
		t.Fatalf("unexpected wheel entry: %+v", projDoc.Files[1])
	}

	// 10. Download wheel (HEAD + GET) and verify immutable caching headers and bytes.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "http://127.0.0.1:5000/pkg/pypi/packages/acme-sdk/acme_sdk-1.2.3-py3-none-any.whl", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("HEAD wheel = %d len=%d cc=%q", rec.Code, rec.Body.Len(), rec.Header().Get("Cache-Control"))
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/packages/acme-sdk/acme_sdk-1.2.3-py3-none-any.whl", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), wheelData) {
		t.Fatalf("GET wheel = %d body=%q", rec.Code, rec.Body.String())
	}

	// 11. Out-of-order multipart upload (content part BEFORE name/version) streams via StagingRepo + MountBlob.
	var oooBuf bytes.Buffer
	mw := multipart.NewWriter(&oooBuf)
	oooData := []byte("out-of-order-wheel-bytes")
	fw, err := mw.CreateFormFile("content", "acme_sdk-1.2.5-py3-none-any.whl")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(oooData)
	_ = mw.WriteField("name", "acme-sdk")
	_ = mw.WriteField("version", "1.2.5")
	_ = mw.WriteField("sha256_digest", sha256Hex(oooData))
	_ = mw.Close()
	oooReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:5000/pkg/pypi/", &oooBuf)
	oooReq.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, oooReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("out-of-order upload = %d (%s); want 200", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/packages/acme-sdk/acme_sdk-1.2.5-py3-none-any.whl", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), oooData) {
		t.Fatalf("GET out-of-order wheel = %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestBasicAuthEnforcement(t *testing.T) {
	hash, err := auth.HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	basic, err := auth.NewBasicAuthenticator("cairn", []auth.User{{Username: "alice", PasswordHash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	router, _ := newTestRouter(t, nil, basic, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("unauthenticated = %d hdr=%q; want 401 Basic", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/", nil)
	req.SetBasicAuth("alice", "secret")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated = %d; want 200", rec.Code)
	}
}

func TestUpstreamPullThroughJSONAndHTML(t *testing.T) {
	wheelBytes := []byte("upstream wheel payload for requests 2.32.0")
	wheelSHA := sha256Hex(wheelBytes)
	sdistBytes := []byte("upstream sdist payload for flask 3.0.0")
	sdistSHA := sha256Hex(sdistBytes)

	var indexHits, fileHits, privateHits atomic.Int32
	var filesSrvURL string

	// Separate file CDN host (mirrors pypi.org -> files.pythonhosted.org).
	filesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileHits.Add(1)
		switch r.URL.Path {
		case "/cdn/requests-2.32.0-py3-none-any.whl":
			_, _ = w.Write(wheelBytes)
		case "/cdn/flask-3.0.0.tar.gz":
			_, _ = w.Write(sdistBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer filesSrv.Close()
	filesSrvURL = filesSrv.URL

	// Upstream Simple server: serves PEP 691 JSON for "requests" and PEP 503 HTML for "flask".
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/requests/":
			indexHits.Add(1)
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]string{"api-version": "1.1"},
				"name": "requests",
				"files": []map[string]any{
					{
						"filename":        "requests-2.32.0-py3-none-any.whl",
						"url":             filesSrvURL + "/cdn/requests-2.32.0-py3-none-any.whl",
						"hashes":          map[string]string{"sha256": wheelSHA},
						"requires-python": ">=3.8",
						"size":            len(wheelBytes),
					},
				},
			})
		case "/simple/flask/":
			indexHits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!DOCTYPE html><html><body><a href="%s/cdn/flask-3.0.0.tar.gz#sha256=%s" data-requires-python="&gt;=3.9">flask-3.0.0.tar.gz</a></body></html>`, filesSrvURL, sdistSHA)
		case "/simple/mycorp-secret/":
			privateHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	upstreamCache := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	router, _ := newTestRouter(t, &pypi.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "pypi",
				URL:             upstreamSrv.URL + "/simple",
				Match:           []string{"**"},
				Exclude:         []string{"mycorp-*"},
				IndexTTL:        time.Minute,
				FallbackOnError: true,
				Client:          upstreamSrv.Client(),
				Cache:           upstreamCache,
			},
		},
	}, nil, "")

	// 1. Excluded private prefix must never query upstream.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/simple/mycorp-secret/", nil))
	if rec.Code != http.StatusNotFound || privateHits.Load() != 0 {
		t.Fatalf("excluded prefix = %d privateHits=%d; want 404 and 0 hits", rec.Code, privateHits.Load())
	}

	// 2. JSON upstream translated into PEP 503 HTML when client requests HTML, with rewritten URL.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/simple/requests/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("upstream requests HTML = %d (%s)", rec.Code, rec.Body.String())
	}
	wantURL := "http://cairn.local/pkg/pypi/packages/requests/requests-2.32.0-py3-none-any.whl#sha256=" + wheelSHA
	if !strings.Contains(rec.Body.String(), wantURL) {
		t.Fatalf("expected rewritten URL %q in:\n%s", wantURL, rec.Body.String())
	}

	// 3. HTML-only upstream translated into PEP 691 JSON when client requests JSON.
	req := httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/simple/flask/", nil)
	req.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("upstream flask JSON = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var flaskDoc struct {
		Name  string `json:"name"`
		Files []struct {
			Filename       string            `json:"filename"`
			URL            string            `json:"url"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython string            `json:"requires-python"`
		} `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &flaskDoc); err != nil {
		t.Fatal(err)
	}
	if len(flaskDoc.Files) != 1 ||
		flaskDoc.Files[0].URL != "http://cairn.local/pkg/pypi/packages/flask/flask-3.0.0.tar.gz" ||
		flaskDoc.Files[0].Hashes["sha256"] != sdistSHA ||
		flaskDoc.Files[0].RequiresPython != ">=3.9" {
		t.Fatalf("unexpected flask JSON: %+v", flaskDoc)
	}

	// 4. Download wheel twice -> upstream CDN is hit only once; second fetch comes from u.Cache.
	for i := range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/packages/requests/requests-2.32.0-py3-none-any.whl", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), wheelBytes) {
			t.Fatalf("download #%d = %d body=%q", i+1, rec.Code, rec.Body.String())
		}
	}
	if fileHits.Load() != 1 {
		t.Fatalf("fileHits = %d; want 1 (second request must hit OCI cache)", fileHits.Load())
	}

	// 5. Cold in-memory URL map (fresh router sharing same upstream server): direct file download
	// discovers upstream URL by consulting the upstream simple index automatically.
	coldRouter, _ := newTestRouter(t, &pypi.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:   "pypi",
				URL:    upstreamSrv.URL + "/simple",
				Match:  []string{"**"},
				Client: upstreamSrv.Client(),
				Cache:  ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "")
	rec = httptest.NewRecorder()
	coldRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/packages/flask/flask-3.0.0.tar.gz", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), sdistBytes) {
		t.Fatalf("cold direct download = %d body=%q", rec.Code, rec.Body.String())
	}

	// 6. Local hosted package takes precedence over upstream even when upstream matches.
	localBytes := []byte("local override for requests 9.9.9")
	upReq := makeUploadRequest(t, "http://cairn.local/pkg/pypi/", map[string]string{
		":action": "file_upload",
		"name":    "requests",
		"version": "9.9.9",
	}, "requests-9.9.9-py3-none-any.whl", localBytes)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, upReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload local override = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/simple/requests/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "requests-9.9.9-py3-none-any.whl") || strings.Contains(rec.Body.String(), "requests-2.32.0") {
		t.Fatalf("local-first precedence failed:\n%s", rec.Body.String())
	}
}

func TestUpstreamSHA256VerificationRejectsTamperedFile(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/badpkg/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]string{"api-version": "1.1"},
				"name": "badpkg",
				"files": []map[string]any{
					{
						"filename": "badpkg-1.0.0.tar.gz",
						"url":      srvURL + "/files/badpkg-1.0.0.tar.gz",
						"hashes":   map[string]string{"sha256": strings.Repeat("a", 64)},
					},
				},
			})
		case "/files/badpkg-1.0.0.tar.gz":
			_, _ = w.Write([]byte("tampered bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	router, _ := newTestRouter(t, &pypi.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:   "pypi",
				URL:    srv.URL + "/simple",
				Match:  []string{"**"},
				Client: srv.Client(),
				Cache:  ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/packages/badpkg/badpkg-1.0.0.tar.gz", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered upstream file = %d; want 502 Bad Gateway", rec.Code)
	}
}

func TestSimpleRootFallbackWithoutCatalogSearch(t *testing.T) {
	memReg := ocimem.New()
	router, err := packages.NewRouter(packages.Deps{
		Registry: memReg,
	}, pypi.New())
	if err != nil {
		t.Fatal(err)
	}

	req := makeUploadRequest(t, "http://127.0.0.1:5000/pkg/pypi/", map[string]string{
		":action": "file_upload",
		"name":    "Solo_Pkg",
		"version": "0.1.0",
	}, "solo_pkg-0.1.0.tar.gz", []byte("sdist"))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload = %d (%s)", rec.Code, rec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/pkg/pypi/simple/", nil)
	listReq.Header.Set("Accept", "application/vnd.pypi.simple.v1+html")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/vnd.pypi.simple.v1+html") {
		t.Fatalf("fallback root = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), `<a href="solo-pkg/">solo-pkg</a>`) {
		t.Fatalf("missing solo-pkg in fallback root:\n%s", rec.Body.String())
	}
}

func TestUpstreamFallbackOnErrorServesStaleIndex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/simple/urllib3/" {
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]string{"api-version": "1.1"},
				"name": "urllib3",
				"files": []map[string]any{
					{
						"filename": "urllib3-2.2.0-py3-none-any.whl",
						"url":      "https://files.example.org/urllib3-2.2.0-py3-none-any.whl",
						"hashes":   map[string]string{"sha256": strings.Repeat("b", 64)},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))

	router, _ := newTestRouter(t, &pypi.Options{
		Upstreams: []*packages.Upstream{
			{
				Name:            "pypi",
				URL:             srv.URL + "/simple",
				Match:           []string{"**"},
				IndexTTL:        time.Millisecond,
				FallbackOnError: true,
				Client:          srv.Client(),
				Cache:           ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true}),
			},
		},
	}, nil, "")

	// Warm the index cache.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/simple/urllib3/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "urllib3-2.2.0-py3-none-any.whl") {
		t.Fatalf("warm fetch = %d body=%q", rec.Code, rec.Body.String())
	}

	// Shut down upstream and let TTL expire; fallback_on_error must still serve stale index.
	srv.Close()
	time.Sleep(5 * time.Millisecond)

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local/pkg/pypi/simple/urllib3/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "urllib3-2.2.0-py3-none-any.whl") {
		t.Fatalf("stale fallback = %d body=%q", rec.Code, rec.Body.String())
	}
}
