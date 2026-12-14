package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocisqlite"
	"github.com/ohseeeye/oci/ociui"
	"github.com/ohseeeye/registry/internal/server"
	"tailscale.com/tsnet"
)

func main() {
	if err := run(); err != nil {
		slog.Error("registry stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	flags, visited, err := parseFlags(flag.CommandLine, os.Args[1:])
	if err != nil {
		return err
	}
	if err := server.ValidateTimeout(flags.shutdownTimeout); err != nil {
		return err
	}
	cfg, err := loadConfig(flags.configFile)
	if err != nil {
		return err
	}
	settings, err := resolveSettings(flags, visited, cfg.Tailscale, os.Getenv)
	if err != nil {
		return err
	}
	uiEnabled, uiAllowManage, _, err := cfg.UI.Resolve(flags.uiEnabled, visited["ui"], flags.uiAllowManage, visited["ui-allow-manage"])
	if err != nil {
		return err
	}
	if err := os.MkdirAll(settings.StateDir, 0o700); err != nil {
		return fmt.Errorf("create tailscale state dir: %w", err)
	}

	backend, err := ocisqlite.New(flags.dataDir, nil)
	if err != nil {
		return err
	}
	backends := []*ocisqlite.Registry{backend}
	closeBackends := func() error {
		var err error
		for _, b := range backends {
			err = errors.Join(err, b.Close())
		}
		return err
	}

	registry, err := cfg.Wrap(backend, func(namespace string) (oci.Registry, error) {
		cache, err := ocisqlite.New(filepath.Join(flags.dataDir, "caches", namespace), &ocisqlite.Options{AllowSparseManifests: true})
		if err != nil {
			return nil, err
		}
		backends = append(backends, cache)
		return cache, nil
	})
	if err != nil {
		return errors.Join(err, closeBackends())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tsSrv := &tsnet.Server{
		Hostname:   settings.Hostname,
		Dir:        settings.StateDir,
		AuthKey:    settings.AuthKey,
		ControlURL: settings.ControlURL,
		Ephemeral:  settings.Ephemeral,
		UserLogf: func(format string, args ...any) {
			msg := strings.TrimSpace(fmt.Sprintf(format, args...))
			if msg != "" {
				slog.Info("tsnet", "message", msg)
			}
		},
	}

	if settings.AuthKey == "" {
		slog.Info("starting tailscale node; if unregistered, watch for an interactive login URL below",
			"hostname", settings.Hostname, "state_dir", settings.StateDir)
	} else {
		slog.Info("starting tailscale node",
			"hostname", settings.Hostname, "state_dir", settings.StateDir)
	}

	if err := tsSrv.Start(); err != nil {
		return errors.Join(fmt.Errorf("start tsnet: %w", err), closeBackends())
	}

	status, err := tsSrv.Up(ctx)
	if err != nil {
		return errors.Join(fmt.Errorf("bring up tsnet: %w", err), tsSrv.Close(), closeBackends())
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
	slog.Info("tailscale node ready",
		"hostname", settings.Hostname,
		"dns_name", dnsName,
		"ips", ips,
		"tls", settings.TLS,
		"listen", settings.Listen,
		"enforce_capabilities", settings.EnforceCapabilities,
		"capability", settings.Capability)

	lc, err := tsSrv.LocalClient()
	if err != nil {
		return errors.Join(fmt.Errorf("tailscale local client: %w", err), tsSrv.Close(), closeBackends())
	}
	auth, err := NewAuthorizer(lc, settings.Capability, settings.EnforceCapabilities, slog.Default())
	if err != nil {
		return errors.Join(err, tsSrv.Close(), closeBackends())
	}

	var listener net.Listener
	if settings.TLS {
		listener, err = tsSrv.ListenTLS("tcp", settings.Listen)
	} else {
		listener, err = tsSrv.Listen("tcp", settings.Listen)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("tsnet listen: %w", err), tsSrv.Close(), closeBackends())
	}

	secured := auth.Wrap(registry)
	var srvOpts *server.Options
	if uiEnabled {
		uiHandler := ociui.NewWithOptions(secured, &ociui.Options{
			AllowManage: uiAllowManage,
		})
		srvOpts = &server.Options{UIHandler: auth.WrapUI(uiHandler)}
	}

	if err := server.Serve(ctx, listener, secured, flags.shutdownTimeout, srvOpts); err != nil {
		// main exits on failure. Do not close SQLite pools underneath handlers
		// still unwinding after a forced shutdown.
		return errors.Join(err, tsSrv.Close())
	}

	return errors.Join(tsSrv.Close(), closeBackends())
}
