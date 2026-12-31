package git_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func generateTestSSHKeyPair(t *testing.T, dir, name string) (privPath, pubAuthorized string) {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, name)
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(dir, name)
	if err := os.WriteFile(privPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pubAuthorized = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + name
	if err := os.WriteFile(privPath+".pub", []byte(pubAuthorized+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, pubAuthorized
}

func runGitWithEnv(t *testing.T, dir string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Alice Dev",
		"GIT_AUTHOR_EMAIL=alice@cairn.local",
		"GIT_COMMITTER_NAME=Alice Dev",
		"GIT_COMMITTER_EMAIL=alice@cairn.local",
	}
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func TestGitSSHServerAndSSHSIGEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	keysDir := t.TempDir()
	alicePriv, alicePub := generateTestSSHKeyPair(t, keysDir, "alice_ed25519")
	bobPriv, bobPub := generateTestSSHKeyPair(t, keysDir, "bob_ed25519")
	unregPriv, _ := generateTestSSHKeyPair(t, keysDir, "unreg_ed25519")

	passHash, _ := auth.HashBcrypt("secret", bcrypt.MinCost)
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm: "cairn",
		Users: []auth.User{
			{
				Username:     "alice",
				PasswordHash: passHash,
			},
		},
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{
					Username: "bob@tailnet",
					Permissions: []auth.Permission{
						{Match: []string{"acme/**"}, Actions: []auth.Action{auth.ActionPull}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	keyStore := auth.NewStorageKeyStore(reg, authenticator.PrincipalForUser, 0)
	uiHandler, err := ui.New(ui.Options{
		Registry:    reg,
		Catalog:     reg,
		Auth:        authenticator,
		KeyStore:    keyStore,
		UserKeys:    keyStore,
		AllowManage: true,
		ExternalURL: "https://cairn.example.com",
		SSHListen:   ":2222",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register Alice's SSH key via POST /profile/keys/add (Basic auth) and Bob's via POST /profile/keys/add (Tailscale proxy auth).
	addAliceReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/profile/keys/add", strings.NewReader(url.Values{
		"kind":       {"ssh"},
		"name":       {"Alice Laptop"},
		"public_key": {alicePub},
	}.Encode()))
	addAliceReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAliceReq.SetBasicAuth("alice", "secret")
	rec := httptest.NewRecorder()
	uiHandler.ServeHTTP(rec, addAliceReq)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("alice POST /profile/keys/add = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	addBobReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/profile/keys/add", strings.NewReader(url.Values{
		"kind":       {"ssh"},
		"name":       {"Bob Key"},
		"public_key": {bobPub},
	}.Encode()))
	addBobReq.RemoteAddr = "127.0.0.1:44321"
	addBobReq.Header.Set("Tailscale-User-Login", "bob@tailnet")
	addBobReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	uiHandler.ServeHTTP(rec, addBobReq)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("bob POST /profile/keys/add = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	hostKeyPath := filepath.Join(t.TempDir(), "ssh_host_ed25519_key")
	hostKey, err := gitpkg.LoadOrCreateHostKey(hostKeyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateHostKey: %v", err)
	}
	// Reloading the persisted host key yields the exact same fingerprint.
	hostKey2, err := gitpkg.LoadOrCreateHostKey(hostKeyPath)
	if err != nil {
		t.Fatalf("reload host key: %v", err)
	}
	if ssh.FingerprintSHA256(hostKey.PublicKey()) != ssh.FingerprintSHA256(hostKey2.PublicKey()) {
		t.Fatalf("reloaded host key fingerprint mismatch")
	}

	sshSrv, err := gitpkg.NewSSHServer(gitpkg.SSHOptions{
		Registry: reg,
		Auth:     authenticator,
		KeyStore: keyStore,
		HostKey:  hostKey,
	})
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshCtx, cancelSSH := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- sshSrv.Serve(sshCtx, ln, 5*time.Second)
	}()
	defer func() {
		cancelSSH()
		<-srvDone
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	sshURL := fmt.Sprintf("ssh://git@127.0.0.1:%s/acme/sshdemo.git", port)
	sshCmdFor := func(privKey string) []string {
		return []string{
			fmt.Sprintf("GIT_SSH_COMMAND=ssh -F /dev/null -i %s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes", privKey),
		}
	}

	// 1. Alice creates a repo with an SSHSIG-signed commit + signed annotated tag and pushes via SSH.
	work := t.TempDir()
	if out, err := runGitWithEnv(t, work, nil, "init", "-b", "main"); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "config", "gpg.format", "ssh"); err != nil {
		t.Fatalf("git config gpg.format: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "config", "user.signingkey", alicePriv); err != nil {
		t.Fatalf("git config user.signingkey: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hello over ssh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runGitWithEnv(t, work, nil, "add", "."); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "commit", "-S", "-m", "Signed SSH commit"); err != nil {
		t.Fatalf("git commit -S: %v\n%s", err, out)
	}
	signedSHA, _ := runGitWithEnv(t, work, nil, "rev-parse", "HEAD")

	if out, err := runGitWithEnv(t, work, nil, "tag", "-s", "v1.0.0", "-m", "Signed release tag"); err != nil {
		t.Fatalf("git tag -s: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "remote", "add", "origin", sshURL); err != nil {
		t.Fatalf("git remote add: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, sshCmdFor(alicePriv), "push", "-u", "origin", "main", "--tags"); err != nil {
		t.Fatalf("alice ssh push failed: %v\n%s", err, out)
	}

	// 2. Push a second commit signed with an UNREGISTERED SSH key (valid sig, unknown owner).
	if out, err := runGitWithEnv(t, work, nil, "config", "user.signingkey", unregPriv); err != nil {
		t.Fatalf("git config unreg signingkey: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hello v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runGitWithEnv(t, work, nil, "commit", "-a", "-S", "-m", "Unregistered signer commit"); err != nil {
		t.Fatalf("git commit -S (unreg): %v\n%s", err, out)
	}
	unregSHA, _ := runGitWithEnv(t, work, nil, "rev-parse", "HEAD")
	if out, err := runGitWithEnv(t, work, sshCmdFor(alicePriv), "push", "origin", "main"); err != nil {
		t.Fatalf("alice second ssh push failed: %v\n%s", err, out)
	}

	// 3. Clone over SSH with Protocol v2 AND Protocol v1 using bob (pull-only proxy user!).
	for _, proto := range []string{"2", "1"} {
		cloneDir := filepath.Join(t.TempDir(), "clone-v"+proto)
		if out, err := runGitWithEnv(t, t.TempDir(), sshCmdFor(bobPriv), "-c", "protocol.version="+proto, "clone", sshURL, cloneDir); err != nil {
			t.Fatalf("bob ssh clone (proto v%s) failed: %v\n%s", proto, err, out)
		}
		got, err := os.ReadFile(filepath.Join(cloneDir, "hello.txt"))
		if err != nil || string(got) != "hello v2\n" {
			t.Fatalf("cloned hello.txt (proto v%s) = %q, %v; want %q", proto, string(got), err, "hello v2\n")
		}
	}

	// 4. Bob (pull-only) is denied push over SSH.
	bobDir := filepath.Join(t.TempDir(), "bob-push")
	if out, err := runGitWithEnv(t, t.TempDir(), sshCmdFor(bobPriv), "clone", sshURL, bobDir); err != nil {
		t.Fatalf("bob clone: %v\n%s", err, out)
	}
	_ = os.WriteFile(filepath.Join(bobDir, "denied.txt"), []byte("nope\n"), 0o644)
	_, _ = runGitWithEnv(t, bobDir, nil, "add", ".")
	_, _ = runGitWithEnv(t, bobDir, nil, "commit", "-m", "Should fail")
	if out, err := runGitWithEnv(t, bobDir, sshCmdFor(bobPriv), "push", "origin", "main"); err == nil {
		t.Fatalf("bob pull-only SSH push unexpectedly succeeded:\n%s", out)
	}

	// 5. Unregistered SSH key is rejected at handshake.
	if out, err := runGitWithEnv(t, t.TempDir(), sshCmdFor(unregPriv), "ls-remote", sshURL); err == nil {
		t.Fatalf("unregistered SSH key unexpectedly succeeded:\n%s", out)
	}

	// 6. Verify SSHSIG commit & tag signatures AND /profile UI page.
	getAsAlice := func(p string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+p, nil)
		req.SetBasicAuth("alice", "secret")
		rec := httptest.NewRecorder()
		uiHandler.ServeHTTP(rec, req)
		return rec
	}

	rec = getAsAlice("/profile")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Alice Laptop") || strings.Contains(rec.Body.String(), "Bob Key") {
		t.Errorf("GET /profile as alice should show only Alice's key (status=%d)", rec.Code)
	}
	if oldRec := getAsAlice("/keys"); oldRec.Code != http.StatusNotFound {
		t.Errorf("GET /keys = %d; want 404 after moving to /profile", oldRec.Code)
	}

	rec = getAsAlice("/git/acme/sshdemo/-/commit/" + signedSHA)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET signed commit = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Verified") || !strings.Contains(body, "Signed by <strong>alice</strong>") || !strings.Contains(body, "ssh://git@cairn.example.com:2222/acme/sshdemo.git") {
		t.Errorf("signed commit detail missing Verified badge, signer, or SSH clone URL")
	}

	rec = getAsAlice("/git/acme/sshdemo/-/commit/" + unregSHA)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Unverified") {
		t.Errorf("unregistered signer commit should display Unverified badge (status=%d)", rec.Code)
	}

	rec = getAsAlice("/git/acme/sshdemo/-/refs")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v1.0.0") || !strings.Contains(rec.Body.String(), "Verified") {
		t.Errorf("signed tag v1.0.0 missing Verified badge on /-/refs (status=%d)", rec.Code)
	}

	// 7. Revoking Bob's SSH key via POST /profile/keys/delete immediately blocks Bob over SSH.
	bobKeys, err := keyStore.ListKeys(t.Context(), "bob@tailnet")
	if err != nil || len(bobKeys) != 1 {
		t.Fatalf("ListKeys(bob) = (%d, %v)", len(bobKeys), err)
	}
	delBobReq := httptest.NewRequest(http.MethodPost, "https://cairn.example.com/profile/keys/delete", strings.NewReader(url.Values{"id": {bobKeys[0].ID}}.Encode()))
	delBobReq.RemoteAddr = "127.0.0.1:44321"
	delBobReq.Header.Set("Tailscale-User-Login", "bob@tailnet")
	delBobReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	uiHandler.ServeHTTP(rec, delBobReq)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "msg=") {
		t.Fatalf("bob POST /profile/keys/delete = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if out, err := runGitWithEnv(t, t.TempDir(), sshCmdFor(bobPriv), "ls-remote", sshURL); err == nil {
		t.Fatalf("revoked bob SSH key unexpectedly succeeded:\n%s", out)
	}
}

func TestPGPCommitSignatureVerification(t *testing.T) {
	entity, err := openpgp.NewEntity("Alice PGP", "test", "alice@cairn.local", nil)
	if err != nil {
		t.Fatalf("openpgp.NewEntity: %v", err)
	}
	var pubBuf bytes.Buffer
	armW, err := armor.Encode(&pubBuf, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(armW); err != nil {
		t.Fatal(err)
	}
	if err := armW.Close(); err != nil {
		t.Fatal(err)
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	keyStore := auth.NewStorageKeyStore(reg, nil, 0)
	if _, err := keyStore.AddGPGKey(t.Context(), "alice", "Alice GPG", pubBuf.String()); err != nil {
		t.Fatalf("AddGPGKey: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	commit := &object.Commit{
		Author:    object.Signature{Name: "Alice PGP", Email: "alice@cairn.local", When: now},
		Committer: object.Signature{Name: "Alice PGP", Email: "alice@cairn.local", When: now},
		TreeHash:  plumbing.NewHash(strings.Repeat("1", 40)),
		Message:   "PGP signed commit\n",
	}
	enc := &plumbing.MemoryObject{}
	if err := commit.EncodeWithoutSignature(enc); err != nil {
		t.Fatal(err)
	}
	r, _ := enc.Reader()
	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, entity, r, nil); err != nil {
		t.Fatalf("ArmoredDetachSign: %v", err)
	}
	_ = r.Close()
	commit.PGPSignature = sigBuf.String()

	info := gitpkg.VerifyCommitSignature(t.Context(), commit, keyStore)
	if info.Status != gitpkg.SigStatusVerified || info.Signer != "alice" || info.Format != "gpg" || info.KeyID == "" {
		t.Fatalf("VerifyCommitSignature(valid PGP) = %+v; want verified by alice via gpg", info)
	}

	// Tampering with commit message invalidates the PGP signature.
	tampered := *commit
	tampered.Message = "Tampered message\n"
	badInfo := gitpkg.VerifyCommitSignature(t.Context(), &tampered, keyStore)
	if badInfo.Status != gitpkg.SigStatusInvalid {
		t.Fatalf("VerifyCommitSignature(tampered PGP) = %+v; want invalid", badInfo)
	}

	// Unknown key yields Unverified.
	unregInfo := gitpkg.VerifyCommitSignature(t.Context(), commit, nil)
	if unregInfo.Status != gitpkg.SigStatusUnverified {
		t.Fatalf("VerifyCommitSignature(no keystore) = %+v; want unverified", unregInfo)
	}
}

func TestRequireSignedPushesEnforcement(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	keysDir := t.TempDir()
	alicePriv, alicePub := generateTestSSHKeyPair(t, keysDir, "alice_ed25519")
	passHash, _ := auth.HashBcrypt("secret", bcrypt.MinCost)
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Users: []auth.User{
			{
				Username:     "alice",
				PasswordHash: passHash,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyStore := auth.NewStorageKeyStore(reg, authenticator.PrincipalForUser, 0)
	if _, err := keyStore.AddSSHKey(t.Context(), "alice", "Alice Key", alicePub); err != nil {
		t.Fatal(err)
	}

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:            reg,
		Auth:                authenticator,
		KeyStore:            keyStore,
		RequireSignedPushes: true,
	})
	srv := httptest.NewServer(gitHTTP)
	defer srv.Close()

	remoteURL := strings.Replace(srv.URL, "http://", "http://alice:secret@", 1) + "/git/acme/signed.git"

	work := t.TempDir()
	_, _ = runGitWithEnv(t, work, nil, "init", "-b", "main")
	_, _ = runGitWithEnv(t, work, nil, "remote", "add", "origin", remoteURL)
	_ = os.WriteFile(filepath.Join(work, "a.txt"), []byte("unsigned\n"), 0o644)
	_, _ = runGitWithEnv(t, work, nil, "add", ".")
	_, _ = runGitWithEnv(t, work, nil, "commit", "-m", "Unsigned commit")

	// Unsigned push MUST be rejected.
	if out, err := runGitWithEnv(t, work, nil, "push", "-u", "origin", "main"); err == nil {
		t.Fatalf("unsigned push succeeded despite require_signed_pushes=true:\n%s", out)
	}

	// Amend with Alice's registered SSH signing key -> push MUST succeed.
	_, _ = runGitWithEnv(t, work, nil, "config", "gpg.format", "ssh")
	_, _ = runGitWithEnv(t, work, nil, "config", "user.signingkey", alicePriv)
	if out, err := runGitWithEnv(t, work, nil, "commit", "--amend", "-S", "--no-edit"); err != nil {
		t.Fatalf("amend -S: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "push", "-u", "origin", "main"); err != nil {
		t.Fatalf("signed push failed despite valid SSHSIG: %v\n%s", err, out)
	}
}

func TestRequireSignedPushesHardening(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen binary not installed")
	}

	reg, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()

	keysDir := t.TempDir()
	alicePriv, alicePub := generateTestSSHKeyPair(t, keysDir, "alice_ed25519")
	readerPriv, readerPub := generateTestSSHKeyPair(t, keysDir, "reader_ed25519")

	passHash, _ := auth.HashBcrypt("secret", bcrypt.MinCost)
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Users: []auth.User{
			{
				Username:     "alice",
				PasswordHash: passHash,
			},
			{
				Username:     "reader",
				PasswordHash: passHash,
				Permissions:  []auth.Permission{{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyStore := auth.NewStorageKeyStore(reg, authenticator.PrincipalForUser, 0)
	if _, err := keyStore.AddSSHKey(t.Context(), "alice", "Alice Key", alicePub); err != nil {
		t.Fatal(err)
	}
	if _, err := keyStore.AddSSHKey(t.Context(), "reader", "Reader Key", readerPub); err != nil {
		t.Fatal(err)
	}

	gitHTTP := gitpkg.NewHTTPHandler(gitpkg.HTTPOptions{
		Registry:            reg,
		Auth:                authenticator,
		KeyStore:            keyStore,
		RequireSignedPushes: true,
	})
	srv := httptest.NewServer(gitHTTP)
	defer srv.Close()

	remoteURL := strings.Replace(srv.URL, "http://", "http://alice:secret@", 1) + "/git/acme/hardened.git"

	// 1. Push 2 commits (unsigned parent -> signed tip) -> MUST be rejected.
	work := t.TempDir()
	_, _ = runGitWithEnv(t, work, nil, "init", "-b", "main")
	_, _ = runGitWithEnv(t, work, nil, "remote", "add", "origin", remoteURL)
	_, _ = runGitWithEnv(t, work, nil, "config", "gpg.format", "ssh")
	_, _ = runGitWithEnv(t, work, nil, "config", "user.signingkey", alicePriv)

	_ = os.WriteFile(filepath.Join(work, "a.txt"), []byte("base\n"), 0o644)
	_, _ = runGitWithEnv(t, work, nil, "add", ".")
	if out, err := runGitWithEnv(t, work, nil, "commit", "-S", "-m", "Signed base"); err != nil {
		t.Fatalf("signed base commit: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "push", "-u", "origin", "main"); err != nil {
		t.Fatalf("push signed base: %v\n%s", err, out)
	}

	// Branch 1: unsigned parent followed by signed tip.
	_, _ = runGitWithEnv(t, work, nil, "checkout", "-b", "unsigned-parent")
	_ = os.WriteFile(filepath.Join(work, "b.txt"), []byte("unsigned parent\n"), 0o644)
	_, _ = runGitWithEnv(t, work, nil, "add", ".")
	if out, err := runGitWithEnv(t, work, nil, "commit", "--no-gpg-sign", "-m", "Unsigned parent"); err != nil {
		t.Fatalf("unsigned parent commit: %v\n%s", err, out)
	}
	_ = os.WriteFile(filepath.Join(work, "c.txt"), []byte("signed tip\n"), 0o644)
	_, _ = runGitWithEnv(t, work, nil, "add", ".")
	if out, err := runGitWithEnv(t, work, nil, "commit", "-S", "-m", "Signed tip"); err != nil {
		t.Fatalf("signed tip commit: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "push", "origin", "unsigned-parent"); err == nil {
		t.Fatalf("push with unsigned parent commit succeeded despite require_signed_pushes=true:\n%s", out)
	}

	// 2. Signed annotated tag pointing to an unsigned commit -> MUST be rejected.
	_, _ = runGitWithEnv(t, work, nil, "checkout", "-b", "unsigned-for-tag", "main")
	_ = os.WriteFile(filepath.Join(work, "t.txt"), []byte("unsigned target\n"), 0o644)
	_, _ = runGitWithEnv(t, work, nil, "add", ".")
	if out, err := runGitWithEnv(t, work, nil, "commit", "--no-gpg-sign", "-m", "Unsigned target for tag"); err != nil {
		t.Fatalf("unsigned commit for tag: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "tag", "-s", "-m", "Signed tag", "v1.0.0-bad"); err != nil {
		t.Fatalf("git tag -s: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "push", "origin", "refs/tags/v1.0.0-bad"); err == nil {
		t.Fatalf("signed tag targeting unsigned commit succeeded despite require_signed_pushes=true:\n%s", out)
	}

	// 3. Commit signed with read-only user's key (lacking ActionPush on acme/hardened/git) -> MUST be rejected.
	_, _ = runGitWithEnv(t, work, nil, "checkout", "-b", "readonly-signer", "main")
	_, _ = runGitWithEnv(t, work, nil, "config", "user.signingkey", readerPriv)
	_ = os.WriteFile(filepath.Join(work, "r.txt"), []byte("signed by reader\n"), 0o644)
	_, _ = runGitWithEnv(t, work, nil, "add", ".")
	if out, err := runGitWithEnv(t, work, nil, "commit", "-S", "-m", "Signed by read-only user"); err != nil {
		t.Fatalf("reader signed commit: %v\n%s", err, out)
	}
	if out, err := runGitWithEnv(t, work, nil, "push", "origin", "readonly-signer"); err == nil {
		t.Fatalf("commit signed by pull-only user succeeded despite require_signed_pushes=true:\n%s", out)
	}

	// 4. Raw commit containing custom extra header (change-id:) signed via ssh-keygen -Y sign verifies cleanly.
	rawUnsigned := strings.Join([]string{
		"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		"author Alice Dev <alice@cairn.local> 1700000000 +0000",
		"committer Alice Dev <alice@cairn.local> 1700000000 +0000",
		"change-id: I1234567890abcdef1234567890abcdef12345678",
		"",
		"Commit with custom extra header\n",
	}, "\n")
	payloadPath := filepath.Join(keysDir, "commit_payload")
	if err := os.WriteFile(payloadPath, []byte(rawUnsigned), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "sign", "-f", alicePriv, "-n", "git", payloadPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, string(out))
	}
	sigBytes, err := os.ReadFile(payloadPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	sigLines := strings.Split(strings.TrimSuffix(string(sigBytes), "\n"), "\n")
	var gpgsigHeader strings.Builder
	gpgsigHeader.WriteString("gpgsig " + sigLines[0] + "\n")
	for _, line := range sigLines[1:] {
		gpgsigHeader.WriteString(" " + line + "\n")
	}
	rawSigned := strings.Replace(rawUnsigned, "\n\n", "\n"+gpgsigHeader.String()+"\n", 1)

	memStore := memory.NewStorage()
	enc := memStore.NewEncodedObject()
	enc.SetType(plumbing.CommitObject)
	enc.SetSize(int64(len(rawSigned)))
	w, err := enc.Writer()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(rawSigned))
	_ = w.Close()
	commitHash, err := memStore.SetEncodedObject(enc)
	if err != nil {
		t.Fatal(err)
	}

	info := gitpkg.VerifyCommitObjectSignature(t.Context(), memStore, commitHash, keyStore)
	if info.Status != gitpkg.SigStatusVerified || info.Signer != "alice" || info.Format != "ssh" {
		t.Fatalf("VerifyCommitObjectSignature(custom header) = %+v; want verified by alice via ssh", info)
	}
}
