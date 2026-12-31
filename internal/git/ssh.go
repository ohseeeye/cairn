package git

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/oci"
	"golang.org/x/crypto/ssh"
)

// SSHOptions configures Cairn's embedded pure-Go Git SSH server.
type SSHOptions struct {
	Registry            oci.Registry
	Service             *Service // optional; built from Registry when nil
	Auth                *auth.BasicAuthenticator
	KeyStore            auth.KeyStore
	HostKey             ssh.Signer
	ExternalURL         string // optional HTTP external URL for bundle-uri offload
	RequireSignedPushes bool
	CompactionThreshold int
	Logger              *slog.Logger
}

// SSHServer serves Git Smart Protocol (v1 and v2) over SSH, authenticating
// clients via public keys and delegating directly to Cairn's transport-agnostic
// [Service].
type SSHServer struct {
	service     *Service
	auth        *auth.BasicAuthenticator
	keyStore    auth.KeyStore
	externalURL string
	logger      *slog.Logger
	sshCfg      *ssh.ServerConfig
}

// NewSSHServer constructs Cairn's embedded Git SSH server.
func NewSSHServer(opts SSHOptions) (*SSHServer, error) {
	if opts.HostKey == nil {
		return nil, errors.New("git ssh: HostKey is required")
	}
	svc := opts.Service
	if svc == nil {
		if opts.Registry == nil {
			return nil, errors.New("git ssh: Registry or Service is required")
		}
		store := NewStore(opts.Registry)
		if opts.CompactionThreshold > 0 {
			store.SetCompactionThreshold(opts.CompactionThreshold)
		}
		svc = NewService(store)
		svc.KeyStore = opts.KeyStore
		svc.RequireSignedPushes = opts.RequireSignedPushes
	}
	ks := opts.KeyStore
	if svc.KeyStore == nil {
		svc.KeyStore = ks
	}
	if svc.ExternalURL == "" && opts.ExternalURL != "" {
		svc.ExternalURL = strings.TrimRight(opts.ExternalURL, "/")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &SSHServer{
		service:     svc,
		auth:        opts.Auth,
		keyStore:    ks,
		externalURL: strings.TrimRight(opts.ExternalURL, "/"),
		logger:      logger,
	}

	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-Cairn",
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if s.auth == nil {
				// Open mode (no auth configured): accept any valid SSH public key,
				// resolving the registered owner name if present in KeyStore.
				user := "git"
				if s.keyStore != nil {
					if owner, ok := s.keyStore.LookupSSHSigner(context.Background(), key); ok && owner != "" {
						user = owner
					}
				}
				return &ssh.Permissions{
					Extensions: map[string]string{
						"open": "1",
						"user": user,
						"fp":   ssh.FingerprintSHA256(key),
					},
				}, nil
			}
			if s.keyStore == nil {
				return nil, errors.New("no SSH key store configured")
			}
			p, ok := s.keyStore.AuthenticateSSHKey(context.Background(), key)
			if !ok {
				return nil, errors.New("unknown public key")
			}
			return &ssh.Permissions{
				Extensions: map[string]string{
					"user":   p.DisplayName(),
					"fp":     ssh.FingerprintSHA256(key),
					"pubkey": base64.StdEncoding.EncodeToString(key.Marshal()),
				},
			}, nil
		},
	}
	cfg.AddHostKey(opts.HostKey)
	s.sshCfg = cfg
	return s, nil
}

// LoadHostKeyFromFile loads an OpenSSH/PEM private host key from path.
func LoadHostKeyFromFile(path string) (ssh.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ssh host key %q: %w", path, err)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse ssh host key %q: %w", path, err)
	}
	return signer, nil
}

const (
	maxConcurrentSSHConns = 128
	maxSessionsPerConn    = 8
	sshSessionExecTimeout = 30 * time.Second
)

// LoadOrCreateHostKey loads an existing Ed25519 host key from path, or
// generates and persists a new 0600 OpenSSH private key if path does not exist.
func LoadOrCreateHostKey(path string) (ssh.Signer, error) {
	if _, err := os.Stat(path); err == nil {
		return LoadHostKeyFromFile(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat ssh host key: %w", err)
	}
	signer, pemBytes, err := GenerateHostKey()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create ssh host key directory: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, ".ssh-host-key-*")
	if err != nil {
		return nil, fmt.Errorf("create temp ssh host key: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("chmod ssh host key: %w", err)
	}
	if _, err := tmpFile.Write(pemBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("write ssh host key: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("close ssh host key: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("persist ssh host key: %w", err)
	}
	return signer, nil
}

// GenerateHostKey generates a fresh Ed25519 SSH host key and its OpenSSH PEM bytes.
func GenerateHostKey() (ssh.Signer, []byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ed25519 host key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "cairn ssh host key")
	if err != nil {
		return nil, nil, fmt.Errorf("marshal ed25519 host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create ssh host signer: %w", err)
	}
	return signer, pemBytes, nil
}

// Run listens on addr and serves SSH connections until ctx is canceled, then
// drains active sessions up to shutdownTimeout.
func (s *SSHServer) Run(ctx context.Context, addr string, shutdownTimeout time.Duration) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("git ssh listen %s: %w", addr, err)
	}
	s.logger.Info("cairn git ssh listening", "address", ln.Addr().String())
	return s.Serve(ctx, ln, shutdownTimeout)
}

// Serve accepts SSH connections on ln until ctx is canceled, then drains active
// sessions up to shutdownTimeout.
func (s *SSHServer) Serve(ctx context.Context, ln net.Listener, shutdownTimeout time.Duration) error {
	connCtx, cancelConns := context.WithCancel(context.Background())
	defer cancelConns()

	var wg sync.WaitGroup
	connSem := make(chan struct{}, maxConcurrentSSHConns)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			s.logger.Warn("git ssh accept error", "error", err)
			continue
		}
		select {
		case connSem <- struct{}{}:
		default:
			s.logger.Warn("git ssh connection limit reached; rejecting connection", "limit", maxConcurrentSSHConns)
			_ = rawConn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				<-connSem
				wg.Done()
			}()
			s.handleConn(connCtx, c)
		}(rawConn)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	if shutdownTimeout <= 0 {
		shutdownTimeout = 10 * time.Second
	}
	select {
	case <-done:
		return nil
	case <-time.After(shutdownTimeout):
		cancelConns()
		<-done
		return nil
	}
}

func (s *SSHServer) handleConn(ctx context.Context, rawConn net.Conn) {
	defer func() { _ = rawConn.Close() }()

	// Unblock handshake and idle connections promptly when the server shuts down.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-stopWatch:
		}
	}()

	_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshCfg)
	if err != nil {
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	defer func() { _ = sshConn.Close() }()

	stopSSHWatch := make(chan struct{})
	defer close(stopSSHWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = sshConn.Close()
			_ = rawConn.Close()
		case <-stopSSHWatch:
		}
	}()

	go ssh.DiscardRequests(reqs)

	principal, ok := s.resolvePrincipal(ctx, sshConn.Permissions)
	if !ok {
		return
	}

	var sessWG sync.WaitGroup
	defer sessWG.Wait()
	sessSem := make(chan struct{}, maxSessionsPerConn)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.Prohibited, "only session channels are allowed")
			continue
		}
		select {
		case sessSem <- struct{}{}:
		default:
			_ = newChan.Reject(ssh.ResourceShortage, "too many concurrent sessions on connection")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			<-sessSem
			continue
		}
		sessWG.Add(1)
		go func() {
			defer func() {
				<-sessSem
				sessWG.Done()
			}()
			s.handleSession(ctx, principal, ch, chReqs)
		}()
	}
}

func (s *SSHServer) resolvePrincipal(ctx context.Context, perms *ssh.Permissions) (auth.Principal, bool) {
	if perms == nil || perms.Extensions == nil {
		return auth.Principal{}, false
	}
	if perms.Extensions["open"] == "1" {
		user := perms.Extensions["user"]
		if user == "" {
			user = "git"
		}
		return auth.Principal{Username: user, FullAccess: true}, true
	}
	if s.keyStore == nil {
		return auth.Principal{}, false
	}
	rawPub, err := base64.StdEncoding.DecodeString(perms.Extensions["pubkey"])
	if err != nil {
		return auth.Principal{}, false
	}
	pub, err := ssh.ParsePublicKey(rawPub)
	if err != nil {
		return auth.Principal{}, false
	}
	return s.keyStore.AuthenticateSSHKey(ctx, pub)
}

type sshExecPayload struct {
	Command string
}

type sshEnvPayload struct {
	Name  string
	Value string
}

type sshExitStatusPayload struct {
	Status uint32
}

func (s *SSHServer) handleSession(ctx context.Context, principal auth.Principal, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()

	var gitProtocol string
	idleTimer := time.NewTimer(sshSessionExecTimeout)
	defer idleTimer.Stop()

	for {
		var (
			req *ssh.Request
			ok  bool
		)
		select {
		case req, ok = <-reqs:
			if !ok {
				return
			}
		case <-idleTimer.C:
			return
		case <-ctx.Done():
			return
		}
		switch req.Type {
		case "env":
			var env sshEnvPayload
			if err := ssh.Unmarshal(req.Payload, &env); err == nil && env.Name == "GIT_PROTOCOL" {
				gitProtocol = env.Value
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			} else if req.WantReply {
				_ = req.Reply(false, nil)
			}

		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			_, _ = fmt.Fprintf(ch.Stderr(), "Hi %s! You've successfully authenticated, but Cairn does not provide interactive shell access.\n", principal.DisplayName())
			sendExitStatus(ch, 1)
			return

		case "exec":
			var execReq sshExecPayload
			if err := ssh.Unmarshal(req.Payload, &execReq); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			svcName, rawRepo, ok := parseSSHGitCommand(execReq.Command)
			if !ok {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				_, _ = io.WriteString(ch.Stderr(), "fatal: unsupported command; only git-upload-pack and git-receive-pack are allowed\n")
				sendExitStatus(ch, 1)
				return
			}
			displayName, ociRepo, err := RepoForGit(rawRepo)
			if err != nil {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				_, _ = fmt.Fprintf(ch.Stderr(), "fatal: invalid repository path: %v\n", err)
				sendExitStatus(ch, 1)
				return
			}

			action := auth.ActionPull
			if svcName == serviceReceivePack {
				action = auth.ActionPush
			}
			allowed := principal.Can(ociRepo, action)
			if !allowed && action == auth.ActionPull && s.auth != nil && s.auth.AllowsAnonymousAction(ociRepo, auth.ActionPull) {
				allowed = true
			}
			if !allowed {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				_, _ = fmt.Fprintf(ch.Stderr(), "fatal: permission denied for %s (%s)\n", displayName, action)
				sendExitStatus(ch, 1)
				return
			}

			if req.WantReply {
				_ = req.Reply(true, nil)
			}

			var runErr error
			switch svcName {
			case serviceUploadPack:
				protoVer := parseGitProtocolVersion(gitProtocol)
				if err := s.service.AdvertiseRefs(ctx, ociRepo, serviceUploadPack, protoVer, ch); err != nil {
					runErr = err
				} else {
					var uploadOpts *UploadPackOptions
					if s.externalURL != "" {
						uploadOpts = &UploadPackOptions{
							BundleURI: func(b BundleEntry) string {
								return fmt.Sprintf("%s/git/%s.git/bundle/%s", s.externalURL, displayName, b.Digest)
							},
						}
					}
					runErr = s.service.UploadPackWithOptions(ctx, ociRepo, protoVer, false, ch, ch, uploadOpts)
				}
			case serviceReceivePack:
				if err := s.service.AdvertiseRefs(ctx, ociRepo, serviceReceivePack, 1, ch); err != nil {
					runErr = err
				} else {
					runErr = s.service.ReceivePack(ctx, ociRepo, displayName, principal, ch, ch)
				}
			}

			if runErr != nil {
				s.logger.Error("git ssh session failed", "service", svcName, "repo", ociRepo, "user", principal.DisplayName(), "error", runErr)
				_, _ = fmt.Fprintf(ch.Stderr(), "fatal: %v\n", runErr)
				sendExitStatus(ch, 1)
				return
			}
			sendExitStatus(ch, 0)
			return

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(sshExitStatusPayload{Status: code}))
}

// parseSSHGitCommand parses SSH exec payloads like:
//   - git-upload-pack '/acme/app.git'
//   - git-receive-pack 'acme/app.git'
//   - git-upload-pack '/git/acme/app.git'
//   - git upload-pack 'acme/app.git'
func parseSSHGitCommand(cmd string) (service, rawRepo string, ok bool) {
	cmd = strings.TrimSpace(cmd)
	var rest string
	switch {
	case strings.HasPrefix(cmd, "git-upload-pack "):
		service = serviceUploadPack
		rest = strings.TrimSpace(strings.TrimPrefix(cmd, "git-upload-pack "))
	case strings.HasPrefix(cmd, "git-receive-pack "):
		service = serviceReceivePack
		rest = strings.TrimSpace(strings.TrimPrefix(cmd, "git-receive-pack "))
	case strings.HasPrefix(cmd, "git upload-pack "):
		service = serviceUploadPack
		rest = strings.TrimSpace(strings.TrimPrefix(cmd, "git upload-pack "))
	case strings.HasPrefix(cmd, "git receive-pack "):
		service = serviceReceivePack
		rest = strings.TrimSpace(strings.TrimPrefix(cmd, "git receive-pack "))
	default:
		return "", "", false
	}

	if len(rest) >= 2 && ((rest[0] == '\'' && rest[len(rest)-1] == '\'') || (rest[0] == '"' && rest[len(rest)-1] == '"')) {
		rest = rest[1 : len(rest)-1]
	}
	if rest == "" || strings.ContainsAny(rest, " \t\r\n") {
		return "", "", false
	}
	// Strip an explicit "/git/" mount prefix when someone uses an ssh:// URL
	// mirroring the HTTP path (e.g. ssh://git@host:2222/git/acme/app.git).
	rest = strings.TrimPrefix(rest, "/git/")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		return "", "", false
	}
	return service, rest, true
}
