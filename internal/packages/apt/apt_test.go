package apt_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/klauspost/compress/zstd"
	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/apt"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ulikunitz/xz"
	"golang.org/x/crypto/bcrypt"
)

func buildTestDeb(t *testing.T, compression, controlText string) []byte {
	t.Helper()
	// Build control.tar
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	ctrlBytes := []byte(controlText)
	if err := tw.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(ctrlBytes))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(ctrlBytes); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var ctrlMemberName string
	var ctrlData bytes.Buffer
	switch compression {
	case "gz":
		ctrlMemberName = "control.tar.gz"
		gw := gzip.NewWriter(&ctrlData)
		_, _ = gw.Write(tarBuf.Bytes())
		_ = gw.Close()
	case "xz":
		ctrlMemberName = "control.tar.xz"
		xw, err := xz.NewWriter(&ctrlData)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = xw.Write(tarBuf.Bytes())
		_ = xw.Close()
	case "zst":
		ctrlMemberName = "control.tar.zst"
		zw, err := zstd.NewWriter(&ctrlData)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = zw.Write(tarBuf.Bytes())
		_ = zw.Close()
	default:
		t.Fatalf("unsupported compression %q", compression)
	}

	var arBuf bytes.Buffer
	arBuf.WriteString("!<arch>\n")
	writeARMember := func(name string, data []byte) {
		fmt.Fprintf(&arBuf, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0o100644, len(data))
		arBuf.Write(data)
		if len(data)%2 == 1 {
			arBuf.WriteByte('\n')
		}
	}
	writeARMember("debian-binary", []byte("2.0\n"))
	writeARMember(ctrlMemberName, ctrlData.Bytes())
	writeARMember("data.tar.gz", []byte("dummy-data-tar"))
	return arBuf.Bytes()
}

func buildTestDSC(source, version string, files map[string][]byte) []byte {
	var sha256Lines, sha1Lines, md5Lines strings.Builder
	for name, data := range files {
		s256 := sha256.Sum256(data)
		s1 := sha1.Sum(data)
		m5 := md5.Sum(data)
		fmt.Fprintf(&sha256Lines, " %s %d %s\n", hex.EncodeToString(s256[:]), len(data), name)
		fmt.Fprintf(&sha1Lines, " %s %d %s\n", hex.EncodeToString(s1[:]), len(data), name)
		fmt.Fprintf(&md5Lines, " %s %d %s\n", hex.EncodeToString(m5[:]), len(data), name)
	}
	return []byte(fmt.Sprintf(`Format: 3.0 (quilt)
Source: %s
Binary: %s
Architecture: any
Version: %s
Maintainer: Cairn Test <test@cairn.local>
Standards-Version: 4.6.2
Checksums-Sha1:
%sChecksums-Sha256:
%sFiles:
%s`, source, source, version, sha1Lines.String(), sha256Lines.String(), md5Lines.String()))
}

func TestDebParserAllCompressions(t *testing.T) {
	control := `Package: gtk+3.0
Version: 1:2.0~rc1-1
Architecture: amd64
Maintainer: Test <t@example.com>
Section: utils
Priority: optional
Description: Short summary line
 Extended multi-line description
 with continuation lines.
`
	for _, comp := range []string{"gz", "xz", "zst"} {
		deb := buildTestDeb(t, comp, control)
		parsed, err := apt.ParseDebFromReaderAt(bytes.NewReader(deb), int64(len(deb)))
		if err != nil {
			t.Fatalf("ParseDeb(%s): %v", comp, err)
		}
		if parsed.Package != "gtk+3.0" || parsed.Version != "1:2.0~rc1-1" || parsed.Architecture != "amd64" {
			t.Fatalf("ParseDeb(%s) got %+v", comp, parsed)
		}
		if !strings.Contains(parsed.Description, "Extended multi-line description") {
			t.Errorf("ParseDeb(%s) lost continuation lines: %q", comp, parsed.Description)
		}
	}

	// Verify OCI repo fallback for '+' package names and reversible tag encoding.
	repo, err := apt.RepoForPackage("gtk+3.0")
	if err != nil {
		t.Fatalf("RepoForPackage(gtk+3.0): %v", err)
	}
	if !strings.HasSuffix(repo, "/apt") || !strings.Contains(repo, "-h") {
		t.Fatalf("unexpected fallback OCI repo for gtk+3.0: %q", repo)
	}
	tag := apt.EncodeAPTTag("1:2.0~rc1+dfsg-1-amd64")
	if strings.ContainsAny(tag, ":~+") {
		t.Fatalf("EncodeAPTTag left invalid OCI tag characters: %q", tag)
	}
}

func TestAPTBinaryAndSourceLifecycle(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	keyPath := filepath.Join(t.TempDir(), "apt-key.asc")
	signer, err := apt.LoadOrCreateSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// Reloading from disk returns the exact same key fingerprint.
	reloaded, err := apt.LoadOrCreateSigner(keyPath)
	if err != nil || reloaded.Fingerprint() != signer.Fingerprint() {
		t.Fatalf("LoadOrCreateSigner reload mismatch: err=%v fp1=%s fp2=%s", err, signer.Fingerprint(), reloaded.Fingerprint())
	}

	router, err := packages.NewRouter(packages.Deps{
		Registry:    reg,
		Catalog:     reg,
		Manifests:   reg,
		ExternalURL: "https://cairn.example.com",
	}, apt.NewWithOptions(&apt.Options{
		Signer: signer,
		Origin: "Cairn Test",
		Label:  "Cairn Test",
	}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Public key endpoint returns valid armored PGP key.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/key.gpg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pkg/apt/key.gpg = %d", rec.Code)
	}
	pubKeyRing, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(rec.Body.Bytes()))
	if err != nil || len(pubKeyRing) == 0 {
		t.Fatalf("failed to parse public key from /pkg/apt/key.gpg: %v", err)
	}

	// 2. Upload binary amd64 .deb via PUT.
	amd64Deb := buildTestDeb(t, "xz", `Package: acme-tool
Version: 1.0.0-1
Architecture: amd64
Maintainer: Acme <dev@acme.test>
Section: utils
Description: Acme CLI tool
`)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/pool/bookworm/main", bytes.NewReader(amd64Deb)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT amd64 deb = %d (body=%s)", rec.Code, rec.Body.String())
	}

	// 3. Upload Architecture: all .deb via multipart POST.
	allDeb := buildTestDeb(t, "zst", `Package: acme-docs
Version: 1.0.0-1
Architecture: all
Maintainer: Acme <dev@acme.test>
Section: doc
Description: Acme documentation
`)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, _ := mw.CreateFormFile("file", "acme-docs_1.0.0-1_all.deb")
	_, _ = fw.Write(allDeb)
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/pkg/apt/pool/bookworm/main", &mpBuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST multipart all deb = %d (body=%s)", rec.Code, rec.Body.String())
	}

	// 4. Verify Packages + Packages.gz include BOTH amd64 and all packages under binary-amd64.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/main/binary-amd64/Packages", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Packages = %d", rec.Code)
	}
	pkgsTxt := rec.Body.String()
	if !strings.Contains(pkgsTxt, "Package: acme-tool") || !strings.Contains(pkgsTxt, "Package: acme-docs") {
		t.Fatalf("binary-amd64/Packages missing expected packages:\n%s", pkgsTxt)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/main/binary-amd64/Packages.gz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Packages.gz = %d", rec.Code)
	}
	gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader(Packages.gz): %v", err)
	}
	unzipped, _ := io.ReadAll(gr)
	_ = gr.Close()
	if string(unzipped) != pkgsTxt {
		t.Fatalf("Packages.gz content mismatch")
	}

	// 5. Verify pool download serves exact .deb bytes.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/pool/main/a/acme-tool/acme-tool_1.0.0-1_amd64.deb", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), amd64Deb) {
		t.Fatalf("GET pool deb = %d len=%d (want %d)", rec.Code, rec.Body.Len(), len(amd64Deb))
	}

	// 6. Verify Release + Release.gpg + InRelease cryptographic PGP signatures!
	relRec := httptest.NewRecorder()
	router.ServeHTTP(relRec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/Release", nil))
	sigRec := httptest.NewRecorder()
	router.ServeHTTP(sigRec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/Release.gpg", nil))
	inRelRec := httptest.NewRecorder()
	router.ServeHTTP(inRelRec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/InRelease", nil))
	if relRec.Code != 200 || sigRec.Code != 200 || inRelRec.Code != 200 {
		t.Fatalf("Release endpoints failed: Release=%d Release.gpg=%d InRelease=%d", relRec.Code, sigRec.Code, inRelRec.Code)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(pubKeyRing, bytes.NewReader(relRec.Body.Bytes()), bytes.NewReader(sigRec.Body.Bytes()), nil); err != nil {
		t.Fatalf("Release.gpg signature verification failed: %v", err)
	}
	block, _ := clearsign.Decode(inRelRec.Body.Bytes())
	if block == nil {
		t.Fatalf("InRelease is not a valid clearsigned PGP message")
	}
	if _, err := openpgp.CheckDetachedSignature(pubKeyRing, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
		t.Fatalf("InRelease clearsign signature verification failed: %v", err)
	}

	// 7. Upload source package (deb-src) via multipart POST.
	origTar := []byte("fake-orig-tarball-v1.0.0")
	debTar1 := []byte("fake-debian-tarball-rev1")
	dsc1 := buildTestDSC("acme-tool", "1.0.0-1", map[string][]byte{
		"acme-tool_1.0.0.orig.tar.gz":     origTar,
		"acme-tool_1.0.0-1.debian.tar.xz": debTar1,
	})
	var srcMP bytes.Buffer
	smw := multipart.NewWriter(&srcMP)
	for name, data := range map[string][]byte{
		"acme-tool_1.0.0-1.dsc":           dsc1,
		"acme-tool_1.0.0.orig.tar.gz":     origTar,
		"acme-tool_1.0.0-1.debian.tar.xz": debTar1,
	} {
		part, _ := smw.CreateFormFile("file", name)
		_, _ = part.Write(data)
	}
	_ = smw.Close()
	req = httptest.NewRequest(http.MethodPost, "https://cairn.example.com/pkg/apt/source/bookworm/main", &srcMP)
	req.Header.Set("Content-Type", smw.FormDataContentType())
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST source multipart = %d (body=%s)", rec.Code, rec.Body.String())
	}

	// Verify Sources index includes Package: acme-tool, Directory, and .dsc + both tarballs!
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/main/source/Sources", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Sources = %d", rec.Code)
	}
	sourcesTxt := rec.Body.String()
	for _, want := range []string{
		"Package: acme-tool",
		"Directory: pool/main/a/acme-tool",
		"acme-tool_1.0.0-1.dsc",
		"acme-tool_1.0.0.orig.tar.gz",
		"acme-tool_1.0.0-1.debian.tar.xz",
	} {
		if !strings.Contains(sourcesTxt, want) {
			t.Errorf("Sources index missing %q:\n%s", want, sourcesTxt)
		}
	}

	// 8. Checksum mismatch in source upload must be rejected (400).
	badDSC := buildTestDSC("acme-tool", "1.0.0-99", map[string][]byte{
		"acme-tool_1.0.0-99.debian.tar.xz": []byte("expected-bytes"),
	})
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/source/bookworm/main/acme-tool_1.0.0-99.debian.tar.xz", bytes.NewReader([]byte("tampered-bytes"))))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT staged bad tarball = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/source/bookworm/main/acme-tool_1.0.0-99.dsc", bytes.NewReader(badDSC)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT dsc with checksum mismatch = %d; want 400", rec.Code)
	}

	// 9. Staged PUT upload for revision -2 reusing existing .orig.tar.gz!
	debTar2 := []byte("fake-debian-tarball-rev2-updated")
	dsc2 := buildTestDSC("acme-tool", "1.0.0-2", map[string][]byte{
		"acme-tool_1.0.0.orig.tar.gz":     origTar,
		"acme-tool_1.0.0-2.debian.tar.xz": debTar2,
	})
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/source/bookworm/main/acme-tool_1.0.0-2.debian.tar.xz", bytes.NewReader(debTar2)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT staged rev2 tarball = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/source/bookworm/main/acme-tool_1.0.0-2.dsc", bytes.NewReader(dsc2)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT rev2 .dsc reusing orig.tar.gz = %d (body=%s)", rec.Code, rec.Body.String())
	}

	// Pool download of rev2 .dsc works.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/pool/main/a/acme-tool/acme-tool_1.0.0-2.dsc", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), dsc2) {
		t.Fatalf("GET pool rev2 .dsc = %d", rec.Code)
	}

	// 10. Forge UI displays acme-tool (binary + source) and hides internal dists/bookworm/apt.
	uiHandler, err := ui.New(ui.Options{Registry: reg, Catalog: reg, ExternalURL: "https://cairn.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/?type=apt", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acme-tool") || strings.Contains(rec.Body.String(), "dists/bookworm") {
		t.Errorf("UI catalog /?type=apt unexpected output: status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	uiHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/packages/apt/acme-tool/apt", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "apt-get source acme-tool") || !strings.Contains(rec.Body.String(), "acme-tool_1.0.0-1_amd64.deb") {
		t.Errorf("UI APT detail page missing expected content: status=%d", rec.Code)
	}

	// 11. Delete binary and source release.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "https://cairn.example.com/pkg/apt/pool/bookworm/main/acme-docs/1.0.0-1/all", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE binary = %d; want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "https://cairn.example.com/pkg/apt/source/bookworm/main/acme-tool/1.0.0-2", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE source = %d; want 204", rec.Code)
	}
}

func TestAPTScopedAuthAndKeyCLI(t *testing.T) {
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	// Test generate-apt-key CLI subcommand.
	keyFile := filepath.Join(t.TempDir(), "cli-key.asc")
	var stdout, stderr bytes.Buffer
	if err := apt.RunGenerateKey([]string{"-out", keyFile}, &stdout, &stderr); err != nil {
		t.Fatalf("RunGenerateKey: %v", err)
	}
	signer, err := apt.LoadSignerFromFile(keyFile)
	if err != nil {
		t.Fatalf("LoadSignerFromFile: %v", err)
	}

	readerHash, _ := auth.HashBcrypt("readpass", bcrypt.MinCost)
	rwTok, rwHash, _ := auth.GenerateToken()
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{
				Username:     "reader",
				PasswordHash: readerHash,
				Permissions:  []auth.Permission{{Match: []string{"**/apt"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
		Tokens: []auth.Token{
			{
				Name:      "apt-bot",
				TokenHash: rwHash,
				Permissions: []auth.Permission{
					{Match: []string{"**/apt"}, Actions: []auth.Action{auth.ActionPull, auth.ActionPush, auth.ActionDelete}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	router, err := packages.NewRouter(packages.Deps{
		Registry: reg,
		Auth:     authenticator,
	}, apt.NewWithOptions(&apt.Options{Signer: signer}))
	if err != nil {
		t.Fatal(err)
	}

	// Public key is readable without auth.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/key.gpg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth GET /pkg/apt/key.gpg = %d; want 200", rec.Code)
	}

	deb := buildTestDeb(t, "gz", "Package: hello-apt\nVersion: 1.0-1\nArchitecture: all\nDescription: Hi\n")

	// Unauth upload -> 401; pull-only reader -> 403; RW token -> 201.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/pool/bookworm/main", bytes.NewReader(deb)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth PUT = %d; want 401", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/pool/bookworm/main", bytes.NewReader(deb))
	req.SetBasicAuth("reader", "readpass")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader PUT = %d; want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/pool/bookworm/main", bytes.NewReader(deb))
	req.Header.Set("Authorization", "Bearer "+rwTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("rw token PUT = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Reader can fetch InRelease and .deb; unauth gets 401.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/InRelease", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET InRelease = %d; want 401", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "https://cairn.example.com/pkg/apt/dists/bookworm/InRelease", nil)
	req.SetBasicAuth("reader", "readpass")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reader GET InRelease = %d; want 200", rec.Code)
	}
}

func TestAPTSignReleaseWithSigningSubkeyAndDeleteTagReclaim(t *testing.T) {
	// 1. Construct an OpenPGP entity with a certify-only primary key [C] and a signing subkey [S].
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048}
	entity, err := openpgp.NewEntity("APT Cert Primary", "", "apt-subkey@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range entity.Identities {
		id.SelfSignature.FlagSign = false
		id.SelfSignature.FlagCertify = true
		if err := id.SelfSignature.SignUserId(id.UserId.Id, entity.PrimaryKey, entity.PrivateKey, cfg); err != nil {
			t.Fatal(err)
		}
	}
	if err := entity.AddSigningSubkey(cfg); err != nil {
		t.Fatal(err)
	}
	var privBuf bytes.Buffer
	aw, err := armor.Encode(&privBuf, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.SerializePrivate(aw, nil); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}

	signer, err := apt.LoadSignerFromBytes(privBuf.Bytes())
	if err != nil {
		t.Fatalf("LoadSignerFromBytes(subkey entity): %v", err)
	}
	release := []byte("Origin: Cairn\nSuite: bookworm\nCodename: bookworm\n")
	inRelease, releaseGPG, err := signer.SignRelease(release)
	if err != nil {
		t.Fatalf("SignRelease: %v", err)
	}
	pubRing, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(signer.PublicKeyArmor()))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := clearsign.Decode(inRelease)
	if block == nil {
		t.Fatal("clearsign.Decode returned nil")
	}
	if _, err := openpgp.CheckDetachedSignature(pubRing, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
		t.Fatalf("InRelease signature invalid: %v", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(pubRing, bytes.NewReader(release), bytes.NewReader(releaseGPG), nil); err != nil {
		t.Fatalf("Release.gpg signature invalid: %v", err)
	}

	// 2. Deleting a .deb removes its orphaned OCI version tag.
	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	router, err := packages.NewRouter(packages.Deps{Registry: reg}, apt.NewWithOptions(&apt.Options{Signer: signer}))
	if err != nil {
		t.Fatal(err)
	}
	deb := buildTestDeb(t, "gz", "Package: reclaim-pkg\nVersion: 1.0-1\nArchitecture: amd64\nDescription: Test\n")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "https://cairn.example.com/pkg/apt/pool/bookworm/main", bytes.NewReader(deb)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT deb = %d %s", rec.Code, rec.Body.String())
	}
	tag := apt.EncodeAPTTag("1.0-1-amd64")
	if _, err := reg.ResolveTag(t.Context(), "reclaim-pkg/apt", tag); err != nil {
		t.Fatalf("expected version tag %q before delete: %v", tag, err)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "https://cairn.example.com/pkg/apt/pool/bookworm/main/reclaim-pkg/1.0-1/amd64", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE deb = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := reg.ResolveTag(t.Context(), "reclaim-pkg/apt", tag); err == nil {
		t.Fatalf("expected orphaned version tag %q to be deleted after DELETE", tag)
	}
}
