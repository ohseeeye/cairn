package maven_test

import (
	"archive/zip"
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/config"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/maven"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

func makeTestJAR(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newMavenTestRouter(t *testing.T, opts *maven.Options, authz *auth.BasicAuthenticator) (*packages.Router, oci.Registry, *storage.CachedLabelStore) {
	t.Helper()
	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)
	r, err := packages.NewRouter(packages.Deps{
		Registry:    hosted,
		Labels:      labels,
		Auth:        authz,
		ExternalURL: "https://cairn.example.com",
	}, maven.NewWithOptions(opts))
	if err != nil {
		t.Fatal(err)
	}
	return r, raw, labels
}

func TestRepoForCoordinateAndReverse(t *testing.T) {
	repo, err := maven.RepoForCoordinate("org.apache.commons", "commons-lang3")
	if err != nil {
		t.Fatalf("RepoForCoordinate: %v", err)
	}
	if repo != "org.apache.commons/commons-lang3/maven" {
		t.Fatalf("got %q", repo)
	}
	g, a, ok := maven.CoordinateFromRepo(repo)
	if !ok || g != "org.apache.commons" || a != "commons-lang3" {
		t.Fatalf("CoordinateFromRepo(%q) = (%q, %q, %v)", repo, g, a, ok)
	}
	for _, bad := range [][2]string{{"", "lib"}, {"com/acme", "lib"}, {"com..acme", "lib"}, {"com.acme", "../bad"}} {
		if _, err := maven.RepoForCoordinate(bad[0], bad[1]); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
}

func TestMavenHostedReleaseLifecycle(t *testing.T) {
	router, _, _ := newMavenTestRouter(t, nil, nil)

	// Root probe.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pkg/maven/ = %d; want 200", rec.Code)
	}

	pomXML := `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>my-lib</artifactId>
  <version>1.0.0</version>
  <name>Acme Library</name>
  <description>A sample Java library</description>
  <licenses><license><name>Apache-2.0</name></license></licenses>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.16</version>
      <scope>compile</scope>
    </dependency>
  </dependencies>
</project>`
	jarBytes := makeTestJAR(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
		"com/acme/Hello.java":  "package com.acme; public class Hello {}\n",
	})

	// PUT .pom
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.pom", strings.NewReader(pomXML)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT pom = %d; want 201 (%s)", rec.Code, rec.Body.String())
	}

	// PUT .jar
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar", bytes.NewReader(jarBytes)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT jar = %d; want 201 (%s)", rec.Code, rec.Body.String())
	}

	wantMD5 := md5.Sum(jarBytes)
	wantSHA1 := sha1.Sum(jarBytes)
	wantSHA256 := sha256.Sum256(jarBytes)
	wantSHA512 := sha512.Sum512(jarBytes)

	// PUT valid .sha1 sidecar -> 200 OK
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar.sha1", strings.NewReader(hex.EncodeToString(wantSHA1[:])+"  my-lib-1.0.0.jar\n")))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT valid sha1 = %d; want 200 (%s)", rec.Code, rec.Body.String())
	}

	// PUT invalid .sha1 sidecar -> 400 Bad Request
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar.sha1", strings.NewReader("0000000000000000000000000000000000000000")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid sha1 = %d; want 400", rec.Code)
	}

	// PUT maven-metadata.xml -> accepted no-op 200 OK
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/my-lib/maven-metadata.xml", strings.NewReader("<metadata/>")))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT maven-metadata.xml = %d; want 200", rec.Code)
	}

	// GET .jar and HEAD .jar
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), jarBytes) {
		t.Fatalf("GET jar = %d len=%d; want 200 len=%d", rec.Code, rec.Body.Len(), len(jarBytes))
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD jar = %d body=%d; want 200 body=0", rec.Code, rec.Body.Len())
	}

	// GET all 4 dynamically served checksums
	for algo, want := range map[string]string{
		"md5":    hex.EncodeToString(wantMD5[:]),
		"sha1":   hex.EncodeToString(wantSHA1[:]),
		"sha256": hex.EncodeToString(wantSHA256[:]),
		"sha512": hex.EncodeToString(wantSHA512[:]),
	} {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar."+algo, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Fatalf("GET .%s = %d %q; want 200 %q", algo, rec.Code, rec.Body.String(), want)
		}
	}

	// GET synthesized maven-metadata.xml + .sha1
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/maven-metadata.xml", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET maven-metadata.xml = %d; want 200", rec.Code)
	}
	metaBytes := rec.Body.Bytes()
	var metaDoc struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Versioning struct {
			Latest   string   `xml:"latest"`
			Release  string   `xml:"release"`
			Versions []string `xml:"versions>version"`
		} `xml:"versioning"`
	}
	if err := xml.Unmarshal(metaBytes, &metaDoc); err != nil {
		t.Fatalf("unmarshal maven-metadata.xml: %v\n%s", err, string(metaBytes))
	}
	if metaDoc.GroupID != "com.acme" || metaDoc.ArtifactID != "my-lib" || metaDoc.Versioning.Latest != "1.0.0" || metaDoc.Versioning.Release != "1.0.0" || len(metaDoc.Versioning.Versions) != 1 {
		t.Fatalf("unexpected metadata: %+v", metaDoc)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/maven-metadata.xml.sha1", nil))
	metaSHA1 := sha1.Sum(metaBytes)
	if rec.Code != http.StatusOK || rec.Body.String() != hex.EncodeToString(metaSHA1[:]) {
		t.Fatalf("GET maven-metadata.xml.sha1 = %d %q", rec.Code, rec.Body.String())
	}

	// DELETE single file (.jar); .pom should still exist.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE jar = %d; want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.jar", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted jar = %d; want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/1.0.0/my-lib-1.0.0.pom", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET remaining pom = %d; want 200", rec.Code)
	}

	// DELETE entire version directory.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/pkg/maven/com/acme/my-lib/1.0.0", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE version = %d; want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/my-lib/maven-metadata.xml", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET metadata after deleting last version = %d; want 404", rec.Code)
	}
}

func TestMavenSnapshotLifecycle(t *testing.T) {
	router, _, _ := newMavenTestRouter(t, nil, nil)

	// Upload a release 1.0.0 first, then a timestamped 1.1.0-SNAPSHOT.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/app/1.0.0/app-1.0.0.jar", bytes.NewReader([]byte("rel-jar"))))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT release = %d", rec.Code)
	}

	for _, f := range []struct {
		name string
		body string
	}{
		{"app-1.1.0-20261229.150000-3.pom", "<project><name>App</name></project>"},
		{"app-1.1.0-20261229.150000-3.jar", "snap-jar-3"},
		{"app-1.1.0-20261229.150000-3-sources.jar", "snap-src-3"},
	} {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/app/1.1.0-SNAPSHOT/"+f.name, strings.NewReader(f.body)))
		if rec.Code != http.StatusCreated {
			t.Fatalf("PUT %s = %d", f.name, rec.Code)
		}
	}

	// Verify SNAPSHOT-level maven-metadata.xml
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/app/1.1.0-SNAPSHOT/maven-metadata.xml", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET snapshot maven-metadata.xml = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"<timestamp>20261229.150000</timestamp>",
		"<buildNumber>3</buildNumber>",
		"<value>1.1.0-20261229.150000-3</value>",
		"<classifier>sources</classifier>",
		"<extension>jar</extension>",
		"<extension>pom</extension>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("snapshot metadata missing %q:\n%s", want, body)
		}
	}

	// Artifact-level metadata should list latest=1.1.0-SNAPSHOT and release=1.0.0.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/app/maven-metadata.xml", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET artifact metadata = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<latest>1.1.0-SNAPSHOT</latest>") || !strings.Contains(rec.Body.String(), "<release>1.0.0</release>") {
		t.Fatalf("unexpected artifact metadata:\n%s", rec.Body.String())
	}
}

func TestMavenScopedAuth(t *testing.T) {
	readerToken, readerHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	writerToken, writerHash, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Tokens: []auth.Token{
			{
				Name:      "reader",
				TokenHash: readerHash,
				Permissions: []auth.Permission{
					{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
				},
			},
			{
				Name:      "acme-ci",
				TokenHash: writerHash,
				Permissions: []auth.Permission{
					{Match: []string{"com.acme/**"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush, auth.ActionDelete}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	router, _, _ := newMavenTestRouter(t, nil, authenticator)

	// Unauthenticated PUT -> 401
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/sdk/1.0.0/sdk-1.0.0.jar", strings.NewReader("jar")))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth PUT = %d; want 401", rec.Code)
	}

	// Pull-only token PUT -> 403
	req := httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/sdk/1.0.0/sdk-1.0.0.jar", strings.NewReader("jar"))
	req.Header.Set("Authorization", "Bearer "+readerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader PUT = %d; want 403", rec.Code)
	}

	// Writer token PUT to com.acme -> 201
	req = httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/sdk/1.0.0/sdk-1.0.0.jar", strings.NewReader("jar"))
	req.Header.Set("Authorization", "Bearer "+writerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("writer PUT com.acme = %d; want 201", rec.Code)
	}

	// Writer token PUT to org.other -> 403
	req = httptest.NewRequest(http.MethodPut, "/pkg/maven/org/other/sdk/1.0.0/sdk-1.0.0.jar", strings.NewReader("jar"))
	req.Header.Set("Authorization", "Bearer "+writerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("writer PUT org.other = %d; want 403", rec.Code)
	}

	// Reader token GET -> 200
	req = httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/sdk/1.0.0/sdk-1.0.0.jar", nil)
	req.Header.Set("Authorization", "Bearer "+readerToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET = %d; want 200", rec.Code)
	}
}

func TestMavenUpstreamPullThroughAndExclude(t *testing.T) {
	jarBytes := makeTestJAR(t, map[string]string{"org/slf4j/Logger.class": "bytecode"})
	metaXML := `<?xml version="1.0"?><metadata><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><versioning><latest>2.0.16</latest><release>2.0.16</release><versions><version>2.0.16</version></versions></versioning></metadata>`

	var metaHits, jarHits, otherHits atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/org/slf4j/slf4j-api/maven-metadata.xml":
			metaHits.Add(1)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(metaXML))
		case "/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar":
			jarHits.Add(1)
			w.Header().Set("Content-Type", "application/java-archive")
			_, _ = w.Write(jarBytes)
		default:
			otherHits.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)
	newCache := func(namespace string) (oci.Registry, error) {
		name, id := storage.ParseUpstreamCacheNamespace(namespace)
		return storage.NewCacheRegistry(raw, labels, name, id), nil
	}
	upstreams, err := packages.OpenUpstreams(maven.ModuleName, []config.PackageUpstream{
		{
			Name:            "central",
			URL:             upstreamSrv.URL,
			Match:           []string{"**"},
			Exclude:         []string{"com.acme/**"},
			IndexTTL:        "5m",
			FallbackOnError: true,
		},
	}, newCache)
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{
		Registry:    hosted,
		Labels:      labels,
		ExternalURL: "https://cairn.example.com",
	}, maven.NewWithOptions(&maven.Options{Upstreams: upstreams}))
	if err != nil {
		t.Fatal(err)
	}

	// Excluded private group must never query upstream.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/secret/1.0.0/secret-1.0.0.jar", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("excluded GET = %d; want 404", rec.Code)
	}
	if otherHits.Load() != 0 {
		t.Fatalf("excluded request leaked to upstream (%d hits)", otherHits.Load())
	}

	// Metadata fetch + .sha1 should hit upstream only once.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/org/slf4j/slf4j-api/maven-metadata.xml", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "2.0.16") {
		t.Fatalf("upstream metadata = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/org/slf4j/slf4j-api/maven-metadata.xml.sha1", nil))
	wantMetaSHA1 := sha1.Sum([]byte(metaXML))
	if rec.Code != http.StatusOK || rec.Body.String() != hex.EncodeToString(wantMetaSHA1[:]) {
		t.Fatalf("upstream metadata.sha1 = %d %q", rec.Code, rec.Body.String())
	}
	if metaHits.Load() != 1 {
		t.Fatalf("metaHits = %d; want 1", metaHits.Load())
	}

	// First JAR fetch caches into u.Cache; 2nd JAR fetch and .sha1/.md5/.sha256/.sha512 hit cache with 0 upstream requests.
	for i := range 2 {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), jarBytes) {
			t.Fatalf("GET jar #%d = %d len=%d", i+1, rec.Code, rec.Body.Len())
		}
	}
	if jarHits.Load() != 1 {
		t.Fatalf("jarHits = %d; want 1", jarHits.Load())
	}

	otherBefore := otherHits.Load()
	wantJarSHA1 := sha1.Sum(jarBytes)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sha1", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != hex.EncodeToString(wantJarSHA1[:]) {
		t.Fatalf("cached jar .sha1 = %d %q", rec.Code, rec.Body.String())
	}
	if otherHits.Load() != otherBefore {
		t.Fatalf("expected cached jar .sha1 to avoid upstream; got %d extra otherHits", otherHits.Load()-otherBefore)
	}

	if !labels.IsCached("org.slf4j/slf4j-api/maven") {
		t.Fatalf("expected org.slf4j/slf4j-api/maven to be labeled origin=cached")
	}
	if got := labels.LookupLabels("org.slf4j/slf4j-api/maven")[storage.LabelUpstream]; got != "central" {
		t.Fatalf("upstream label = %q; want central", got)
	}
}

func TestMavenPathSanitizationHostedIsolationAndChecksum(t *testing.T) {
	var upstreamHits atomic.Int32
	jarBytes := makeTestJAR(t, map[string]string{"A.class": "ok"})
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/org/tampered/lib/1.0.0/lib-1.0.0.jar":
			_, _ = w.Write(jarBytes)
		case "/org/tampered/lib/1.0.0/lib-1.0.0.jar.sha256":
			_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	raw := ocimem.NewWithConfig(&ocimem.Config{AllowSparseManifests: true})
	labels, err := storage.NewCachedLabelStore(storage.NewOCILabelStore(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)
	newCache := func(namespace string) (oci.Registry, error) {
		name, id := storage.ParseUpstreamCacheNamespace(namespace)
		return storage.NewCacheRegistry(raw, labels, name, id), nil
	}
	upstreams, err := packages.OpenUpstreams(maven.ModuleName, []config.PackageUpstream{
		{Name: "central", URL: upstreamSrv.URL, Match: []string{"**"}},
	}, newCache)
	if err != nil {
		t.Fatal(err)
	}
	router, err := packages.NewRouter(packages.Deps{
		Registry: hosted,
		Labels:   labels,
	}, maven.NewWithOptions(&maven.Options{Upstreams: upstreams}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Encoded query/fragment characters (%3F / %23) in version or filename return 400 with 0 upstream hits.
	for _, badPath := range []string{
		"/pkg/maven/com/acme/lib/1.0%3Ffoo=bar/lib-1.0.jar",
		"/pkg/maven/com/acme/lib/1.0.0/lib-1.0.0.jar%23frag",
		"/pkg/maven/com/acme/lib/1.0.0/bad%25name.jar",
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, badPath, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d; want 400", badPath, rec.Code)
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("invalid maven paths hit upstream %d times; want 0", upstreamHits.Load())
	}

	// 2. Hosted coordinate must never fall through to upstream on version/file miss.
	putRec := httptest.NewRecorder()
	router.ServeHTTP(putRec, httptest.NewRequest(http.MethodPut, "/pkg/maven/com/acme/priv/1.0.0/priv-1.0.0.jar", bytes.NewReader(jarBytes)))
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT hosted jar = %d; want 201", putRec.Code)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/com/acme/priv/9.9.9/priv-9.9.9.jar", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing version of hosted coord = %d; want 404", rec.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("hosted coordinate version miss leaked to upstream (%d hits)", upstreamHits.Load())
	}

	// 3. Upstream checksum mismatch returns 502 and does not serve corrupted bytes.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pkg/maven/org/tampered/lib/1.0.0/lib-1.0.0.jar", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered upstream jar = %d; want 502", rec.Code)
	}
}
