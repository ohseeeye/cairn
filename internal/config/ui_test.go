package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestUIConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UI.IsEnabled() {
		t.Fatal("UI should default to enabled when omitted")
	}
	if !cfg.UI.IsAllowManage() {
		t.Fatal("UI allow_manage should default to true when omitted")
	}
	if d, err := cfg.UI.ParsedSessionTTL(); err != nil || d != 0 {
		t.Fatalf("ParsedSessionTTL = (%v, %v); want (0, nil)", d, err)
	}

	dir := t.TempDir()
	disabledPath := filepath.Join(dir, "disabled.yaml")
	writeFile(t, disabledPath, "version: 1\nui:\n  enabled: false\n  allow_manage: false\n")
	cfg, err = Load(disabledPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UI.IsEnabled() {
		t.Fatal("UI should be disabled when ui.enabled is false")
	}
	if cfg.UI.IsAllowManage() {
		t.Fatal("UI allow_manage should be false when ui.allow_manage is false")
	}

	// Explicit CLI flags override YAML.
	enabled, allowManage, _, err := cfg.UI.Resolve(true, true, true, true)
	if err != nil || !enabled || !allowManage {
		t.Fatalf("Resolve override = (%v, %v, %v); want (true, true, nil)", enabled, allowManage, err)
	}

	enabledPath := filepath.Join(dir, "enabled.yaml")
	writeFile(t, enabledPath, "version: 1\nui:\n  enabled: true\n  allow_manage: true\n  session_ttl: 12h\n")
	cfg, err = Load(enabledPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UI.IsEnabled() || !cfg.UI.IsAllowManage() {
		t.Fatalf("unexpected UI config: %+v", cfg.UI)
	}
	if d, err := cfg.UI.ParsedSessionTTL(); err != nil || d != 12*time.Hour {
		t.Fatalf("ParsedSessionTTL = (%v, %v); want (12h, nil)", d, err)
	}
	enabled, allowManage, _, err = cfg.UI.Resolve(false, false, false, true)
	if err != nil || !enabled || allowManage {
		t.Fatalf("Resolve CLI disable manage = (%v, %v, %v); want (true, false, nil)", enabled, allowManage, err)
	}

	for _, bad := range []string{
		"version: 1\nui:\n  session_ttl: not-a-duration\n",
		"version: 1\nui:\n  session_ttl: 0s\n",
		"version: 1\nui:\n  session_ttl: -5m\n",
	} {
		p := filepath.Join(dir, "bad.yaml")
		writeFile(t, p, bad)
		if _, err := Load(p); err == nil {
			t.Fatalf("Load accepted invalid UI config:\n%s", bad)
		}
	}
}
