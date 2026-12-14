package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ohseeeye/registry/internal/config"
)

const (
	// DefaultTailscaleCapability is the default Tailscale peer capability name
	// checked in ACL grants when capability enforcement is enabled.
	DefaultTailscaleCapability = "ohseeeye.dev/cap/registry"

	defaultHostname    = "registry"
	defaultDataDir     = "./data"
	defaultListenTLS   = ":443"
	defaultListenPlain = ":80"
)

// FileConfig extends the shared config.Config with the tailscale section
// supported by the tailscale binary.
type FileConfig struct {
	config.Config `yaml:",inline"`
	Tailscale     *TailscaleConfig `yaml:"tailscale"`
}

// TailscaleConfig configures the tsnet listener and Tailscale capability auth.
type TailscaleConfig struct {
	Hostname            string `yaml:"hostname"`
	StateDir            string `yaml:"state_dir"`
	AuthKeyFile         string `yaml:"auth_key_file"`
	ControlURL          string `yaml:"control_url"`
	Ephemeral           bool   `yaml:"ephemeral"`
	TLS                 *bool  `yaml:"tls"`
	Listen              string `yaml:"listen"`
	Capability          string `yaml:"capability"`
	EnforceCapabilities bool   `yaml:"enforce_capabilities"`
}

func loadConfig(filename string) (FileConfig, error) {
	cfg := FileConfig{Config: config.Config{Version: 1}}
	if filename == "" {
		return cfg, nil
	}
	if err := config.DecodeFile(filename, &cfg); err != nil {
		return FileConfig{}, err
	}
	if err := cfg.Validate(); err != nil {
		return FileConfig{}, err
	}
	baseDir := filepath.Dir(filename)
	cfg.ResolvePaths(baseDir)
	if cfg.Tailscale != nil && cfg.Tailscale.AuthKeyFile != "" && !filepath.IsAbs(cfg.Tailscale.AuthKeyFile) {
		cfg.Tailscale.AuthKeyFile = filepath.Join(baseDir, cfg.Tailscale.AuthKeyFile)
	}
	return cfg, nil
}

func (cfg FileConfig) Validate() error {
	if err := cfg.Config.Validate(); err != nil {
		return err
	}
	if cfg.Tailscale != nil {
		if err := cfg.Tailscale.Validate(); err != nil {
			return fmt.Errorf("tailscale: %w", err)
		}
	}
	return nil
}

// Validate checks optional Tailscale configuration fields when present.
func (ts TailscaleConfig) Validate() error {
	if ts.Hostname != "" {
		if strings.TrimSpace(ts.Hostname) != ts.Hostname || strings.ContainsAny(ts.Hostname, " \t\r\n/") {
			return fmt.Errorf("invalid hostname %q", ts.Hostname)
		}
	}
	if ts.ControlURL != "" {
		if err := ValidateTailscaleControlURL(ts.ControlURL); err != nil {
			return err
		}
	}
	if ts.Listen != "" {
		if err := ValidateTailscaleListen(ts.Listen); err != nil {
			return err
		}
	}
	if ts.Capability != "" {
		if err := ValidateTailscaleCapability(ts.Capability); err != nil {
			return err
		}
	}
	return nil
}

// ValidateTailscaleControlURL validates an optional Tailscale coordination server URL.
func ValidateTailscaleControlURL(raw string) error {
	if strings.TrimSpace(raw) != raw {
		return fmt.Errorf("invalid control_url %q: leading or trailing whitespace", raw)
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return fmt.Errorf("invalid control_url %q: must be an http or https URL with a host", raw)
	}
	return nil
}

// ValidateTailscaleListen validates a host:port listen address for tsnet.
func ValidateTailscaleListen(listen string) error {
	if strings.TrimSpace(listen) != listen {
		return fmt.Errorf("invalid listen address %q", listen)
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return fmt.Errorf("invalid listen address %q: must be host:port (for example :443)", listen)
	}
	return nil
}

// ValidateTailscaleCapability validates a Tailscale peer capability name of the
// form <domain>/cap/<name> (for example ohseeeye.dev/cap/registry).
func ValidateTailscaleCapability(capKey string) error {
	if capKey == "" || strings.TrimSpace(capKey) != capKey || strings.ContainsAny(capKey, " \t\r\n") || strings.Contains(capKey, "://") {
		return fmt.Errorf("invalid capability %q: must have format <domain>/cap/<name>", capKey)
	}
	domain, name, ok := strings.Cut(capKey, "/cap/")
	if !ok || domain == "" || name == "" {
		return fmt.Errorf("invalid capability %q: must have format <domain>/cap/<name>", capKey)
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") || strings.Contains(domain, "/") {
		return fmt.Errorf("invalid capability %q: domain must contain a dot", capKey)
	}
	parsed, err := url.Parse("https://" + domain)
	if err != nil || parsed.Host != domain || parsed.Hostname() != domain || parsed.Port() != "" {
		return fmt.Errorf("invalid capability %q: invalid domain %q", capKey, domain)
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//") {
		return fmt.Errorf("invalid capability %q: invalid capability path %q", capKey, name)
	}
	return nil
}

type cliFlags struct {
	dataDir             string
	configFile          string
	shutdownTimeout     time.Duration
	hostname            string
	stateDir            string
	authKeyFile         string
	controlURL          string
	ephemeral           bool
	tls                 bool
	listen              string
	capability          string
	enforceCapabilities bool
	uiEnabled           bool
	uiAllowManage       bool
}

type tailscaleSettings struct {
	Hostname            string
	StateDir            string
	AuthKey             string
	ControlURL          string
	Ephemeral           bool
	TLS                 bool
	Listen              string
	Capability          string
	EnforceCapabilities bool
}

func parseFlags(fs *flag.FlagSet, args []string) (cliFlags, map[string]bool, error) {
	var f cliFlags
	fs.StringVar(&f.dataDir, "data", defaultDataDir, "SQLite metadata and blob storage directory")
	fs.StringVar(&f.configFile, "config", "", "optional YAML configuration file")
	fs.DurationVar(&f.shutdownTimeout, "shutdown-timeout", 30*time.Second, "time to let active requests finish")
	fs.StringVar(&f.hostname, "hostname", defaultHostname, "Tailscale node hostname")
	fs.StringVar(&f.stateDir, "ts-state-dir", "", "Tailscale state directory (default <data>/tsnet)")
	fs.StringVar(&f.authKeyFile, "ts-authkey-file", "", "path to file containing a Tailscale auth key")
	fs.StringVar(&f.controlURL, "ts-control-url", "", "optional Tailscale coordination server URL")
	fs.BoolVar(&f.ephemeral, "ts-ephemeral", false, "register as an ephemeral Tailscale node")
	fs.BoolVar(&f.tls, "tls", true, "serve HTTPS using Tailscale automatic certificates")
	fs.StringVar(&f.listen, "listen", "", "tailnet listen address (default :443 with -tls, :80 without)")
	fs.StringVar(&f.capability, "ts-capability", DefaultTailscaleCapability, "Tailscale peer capability name for ACL grants")
	fs.BoolVar(&f.enforceCapabilities, "ts-enforce-capabilities", false, "require matching Tailscale ACL capability grants for all requests")
	fs.BoolVar(&f.uiEnabled, "ui", true, "serve the embedded ociui web interface alongside /v2")
	fs.BoolVar(&f.uiAllowManage, "ui-allow-manage", true, "enable tag/manifest management actions in the web UI")

	if err := fs.Parse(args); err != nil {
		return cliFlags{}, nil, err
	}
	visited := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		visited[fl.Name] = true
	})
	return f, visited, nil
}

func resolveSettings(flags cliFlags, visited map[string]bool, tsCfg *TailscaleConfig, getenv func(string) string) (tailscaleSettings, error) {
	settings := tailscaleSettings{
		Hostname:   defaultHostname,
		StateDir:   filepath.Join(flags.dataDir, "tsnet"),
		TLS:        true,
		Capability: DefaultTailscaleCapability,
	}

	var authKeyFile string
	if tsCfg != nil {
		if tsCfg.Hostname != "" {
			settings.Hostname = tsCfg.Hostname
		}
		if tsCfg.StateDir != "" {
			settings.StateDir = tsCfg.StateDir
		}
		authKeyFile = tsCfg.AuthKeyFile
		if tsCfg.ControlURL != "" {
			settings.ControlURL = tsCfg.ControlURL
		}
		settings.Ephemeral = tsCfg.Ephemeral
		if tsCfg.TLS != nil {
			settings.TLS = *tsCfg.TLS
		}
		if tsCfg.Listen != "" {
			settings.Listen = tsCfg.Listen
		}
		if tsCfg.Capability != "" {
			settings.Capability = tsCfg.Capability
		}
		settings.EnforceCapabilities = tsCfg.EnforceCapabilities
	}

	if visited["hostname"] {
		settings.Hostname = flags.hostname
	}
	if visited["ts-state-dir"] {
		settings.StateDir = flags.stateDir
	}
	if visited["ts-authkey-file"] {
		authKeyFile = flags.authKeyFile
	}
	if visited["ts-control-url"] {
		settings.ControlURL = flags.controlURL
	}
	if visited["ts-ephemeral"] {
		settings.Ephemeral = flags.ephemeral
	}
	if visited["tls"] {
		settings.TLS = flags.tls
	}
	if visited["listen"] {
		settings.Listen = flags.listen
	}
	if visited["ts-capability"] {
		settings.Capability = flags.capability
	}
	if visited["ts-enforce-capabilities"] {
		settings.EnforceCapabilities = flags.enforceCapabilities
	}

	if settings.Listen == "" {
		if settings.TLS {
			settings.Listen = defaultListenTLS
		} else {
			settings.Listen = defaultListenPlain
		}
	}

	if settings.Hostname == "" {
		return tailscaleSettings{}, errors.New("tailscale hostname must not be empty")
	}
	if settings.StateDir == "" {
		return tailscaleSettings{}, errors.New("tailscale state directory must not be empty")
	}
	resolvedCfg := TailscaleConfig{
		Hostname:   settings.Hostname,
		ControlURL: settings.ControlURL,
		Listen:     settings.Listen,
		Capability: settings.Capability,
	}
	if err := resolvedCfg.Validate(); err != nil {
		return tailscaleSettings{}, fmt.Errorf("tailscale: %w", err)
	}

	if authKeyFile != "" {
		key, err := readAuthKeyFile(authKeyFile)
		if err != nil {
			return tailscaleSettings{}, err
		}
		settings.AuthKey = key
	} else if getenv != nil {
		settings.AuthKey = getenv("TS_AUTHKEY")
	}

	return settings, nil
}

func readAuthKeyFile(path string) (string, error) {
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
