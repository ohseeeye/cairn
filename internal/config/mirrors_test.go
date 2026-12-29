package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMirrorsOCIConfig(t *testing.T) {
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "ghcr-pass")
	writeFile(t, pwFile, "ghp_secret_token\n")

	cfgFile := filepath.Join(dir, "cairn.yaml")
	writeFile(t, cfgFile, `
version: 1
mirrors:
  oci:
    - name: base-images
      host: registry-1.docker.io
      interval: 12h
      concurrency: 2
      include_referrers: true
      repos:
        - src: library/alpine
          tags: ["3.21", "latest"]
          exclude_tags: ["*-rc*"]
          prune: true
    - name: ghcr-tools
      host: ghcr.io
      username: bot
      password_file: ghcr-pass
      repos:
        - src: ohseeeye/cairn
          dst: mirrored/cairn
          tags: ["v*"]
`)

	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatalf("Load mirrors config: %v", err)
	}
	if cfg.Mirrors == nil || len(cfg.Mirrors.OCI) != 2 {
		t.Fatalf("expected 2 OCI mirrors, got %+v", cfg.Mirrors)
	}
	if d, err := cfg.Mirrors.OCI[0].ParsedInterval(); err != nil || d != 12*time.Hour {
		t.Fatalf("interval = %v, %v; want 12h", d, err)
	}
	if d, err := cfg.Mirrors.OCI[1].ParsedInterval(); err != nil || d != 6*time.Hour {
		t.Fatalf("default interval = %v, %v; want 6h", d, err)
	}
	if cfg.Mirrors.OCI[1].PasswordFile != pwFile {
		t.Fatalf("password_file not resolved relative to config: %q", cfg.Mirrors.OCI[1].PasswordFile)
	}
	targets, err := cfg.BuildOCIMirrors()
	if err != nil {
		t.Fatalf("BuildOCIMirrors: %v", err)
	}
	if len(targets) != 2 || targets[1].Repos[0].Dst != "mirrored/cairn" {
		t.Fatalf("unexpected built targets: %+v", targets)
	}
}

func TestLoadMirrorsOCIValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "missing repos",
			yaml: "version: 1\nmirrors:\n  oci:\n    - name: a\n      host: ghcr.io\n",
			want: "repos must contain at least one",
		},
		{
			name: "duplicate destination",
			yaml: "version: 1\nmirrors:\n  oci:\n    - name: a\n      host: ghcr.io\n      repos:\n        - src: org/one\n          dst: shared/app\n        - src: org/two\n          dst: shared/app\n",
			want: "duplicate destination",
		},
		{
			name: "internal destination",
			yaml: "version: 1\nmirrors:\n  oci:\n    - name: a\n      host: ghcr.io\n      repos:\n        - src: org/one\n          dst: cairn-internal/evil\n",
			want: "invalid dst repository",
		},
		{
			name: "invalid interval",
			yaml: "version: 1\nmirrors:\n  oci:\n    - name: a\n      host: ghcr.io\n      interval: 0s\n      repos:\n        - src: org/one\n",
			want: "interval must be positive",
		},
		{
			name: "bad tag glob",
			yaml: "version: 1\nmirrors:\n  oci:\n    - name: a\n      host: ghcr.io\n      repos:\n        - src: org/one\n          tags: ['[unclosed']\n",
			want: "invalid tag glob",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "cairn.yaml")
			writeFile(t, f, tc.yaml)
			_, err := Load(f)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() err = %v; want substring %q", err, tc.want)
			}
		})
	}
}
