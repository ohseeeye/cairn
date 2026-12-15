package tailscale

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/tsnet"
)

// ServerOptions holds resolved runtime parameters for starting a tsnet node.
type ServerOptions struct {
	Hostname   string
	StateDir   string
	AuthKey    string
	ControlURL string
	Ephemeral  bool
	TLS        bool
	Listen     string
}

// Node bundles a running tsnet server, its listener, and its local client.
type Node struct {
	Server      *tsnet.Server
	Listener    net.Listener
	LocalClient *local.Client
}

// Close shuts down the tsnet server.
func (n *Node) Close() error {
	if n == nil || n.Server == nil {
		return nil
	}
	return n.Server.Close()
}

// Start brings up a tailnet-only tsnet node and returns a listener bound solely
// to the tailnet along with its LocalClient for WhoIs queries.
func Start(ctx context.Context, opts ServerOptions, logger *slog.Logger) (*Node, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(opts.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tailscale state dir: %w", err)
	}

	tsSrv := &tsnet.Server{
		Hostname:   opts.Hostname,
		Dir:        opts.StateDir,
		AuthKey:    opts.AuthKey,
		ControlURL: opts.ControlURL,
		Ephemeral:  opts.Ephemeral,
		UserLogf: func(format string, args ...any) {
			msg := strings.TrimSpace(fmt.Sprintf(format, args...))
			if msg != "" {
				logger.Info("tsnet", "message", msg)
			}
		},
	}

	if opts.AuthKey == "" {
		logger.Info("starting tailscale node; if unregistered, watch for an interactive login URL below",
			"hostname", opts.Hostname, "state_dir", opts.StateDir)
	} else {
		logger.Info("starting tailscale node",
			"hostname", opts.Hostname, "state_dir", opts.StateDir)
	}

	if err := tsSrv.Start(); err != nil {
		return nil, fmt.Errorf("start tsnet: %w", err)
	}

	status, err := tsSrv.Up(ctx)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("bring up tsnet: %w", err), tsSrv.Close())
	}

	var dnsName string
	var ips []string
	if status != nil {
		if status.Self != nil {
			dnsName = strings.TrimSuffix(status.Self.DNSName, ".")
		}
		ips = make([]string, 0, len(status.TailscaleIPs))
		for _, ip := range status.TailscaleIPs {
			ips = append(ips, ip.String())
		}
	}
	logger.Info("tailscale node ready",
		"hostname", opts.Hostname,
		"dns_name", dnsName,
		"ips", ips,
		"tls", opts.TLS,
		"listen", opts.Listen)

	lc, err := tsSrv.LocalClient()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("tailscale local client: %w", err), tsSrv.Close())
	}

	var listener net.Listener
	if opts.TLS {
		listener, err = tsSrv.ListenTLS("tcp", opts.Listen)
	} else {
		listener, err = tsSrv.Listen("tcp", opts.Listen)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("tsnet listen: %w", err), tsSrv.Close())
	}

	return &Node{
		Server:      tsSrv,
		Listener:    listener,
		LocalClient: lc,
	}, nil
}

// ReadAuthKeyFile reads a Tailscale auth key from path, trimming a single
// trailing newline while rejecting empty or whitespace-only files.
func ReadAuthKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read auth key file: %w", err)
	}
	key := string(data)
	if strings.HasSuffix(key, "\n") {
		key = strings.TrimSuffix(strings.TrimSuffix(key, "\n"), "\r")
	}
	if strings.TrimSpace(key) == "" {
		return "", errors.New("auth key file is empty")
	}
	return key, nil
}
