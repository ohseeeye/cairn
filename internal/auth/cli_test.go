package auth

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestRunHashPasswordStdin(t *testing.T) {
	t.Run("default argon2id trims single CRLF and preserves spaces", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := RunHashPassword(nil, strings.NewReader("  my secret  \r\n"), &stdout, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		out := stdout.String()
		if !strings.HasSuffix(out, "\n") {
			t.Fatalf("stdout missing trailing newline: %q", out)
		}
		hash := strings.TrimSuffix(out, "\n")
		if !strings.HasPrefix(hash, "$argon2id$v=19$") {
			t.Fatalf("unexpected hash: %q", hash)
		}
		v, err := ParseHash(hash)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Verify("  my secret  ") {
			t.Fatal("generated argon2id hash did not verify input password")
		}
	})

	t.Run("bcrypt with explicit cost", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := RunHashPassword([]string{"-algo", "bcrypt", "-cost", "4"}, strings.NewReader("hunter2\n"), &stdout, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		hash := strings.TrimSuffix(stdout.String(), "\n")
		cost, err := bcrypt.Cost([]byte(hash))
		if err != nil {
			t.Fatal(err)
		}
		if cost != 4 {
			t.Fatalf("got cost %d; want 4", cost)
		}
		v, err := ParseHash(hash)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Verify("hunter2") {
			t.Fatal("generated bcrypt hash did not verify input password")
		}
	})

	t.Run("help exits cleanly", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if err := RunHashPassword([]string{"-h"}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("unexpected error for -h: %v", err)
		}
		if stderr.Len() == 0 || stdout.Len() != 0 {
			t.Fatalf("unexpected help output: stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})
}

func TestRunHashPasswordInteractive(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "tty"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	t.Run("matching confirmation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		calls := 0
		err := runHashPassword(
			[]string{"-algo", "bcrypt", "-cost", "4"},
			f,
			&stdout,
			&stderr,
			func(int) bool { return true },
			func(int) ([]byte, error) {
				calls++
				return []byte("top-secret"), nil
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("readPassword calls = %d; want 2", calls)
		}
		if !strings.Contains(stderr.String(), "Password:") || !strings.Contains(stderr.String(), "Confirm password:") {
			t.Fatalf("unexpected prompt on stderr: %q", stderr.String())
		}
		hash := strings.TrimSuffix(stdout.String(), "\n")
		v, err := ParseHash(hash)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Verify("top-secret") {
			t.Fatal("interactive hash did not verify password")
		}
	})

	t.Run("mismatching confirmation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		responses := [][]byte{[]byte("first"), []byte("second")}
		idx := 0
		err := runHashPassword(
			[]string{"-algo", "bcrypt", "-cost", "4"},
			f,
			&stdout,
			&stderr,
			func(int) bool { return true },
			func(int) ([]byte, error) {
				resp := responses[idx]
				idx++
				return resp, nil
			},
		)
		if err == nil || !strings.Contains(err.Error(), "do not match") {
			t.Fatalf("got err %v; want mismatch error", err)
		}
		if stdout.Len() != 0 {
			t.Fatalf("wrote unexpected stdout: %q", stdout.String())
		}
	})

	t.Run("empty interactive password", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := runHashPassword(
			nil,
			f,
			&stdout,
			&stderr,
			func(int) bool { return true },
			func(int) ([]byte, error) { return []byte(""), nil },
		)
		if err == nil {
			t.Fatal("accepted empty interactive password")
		}
	})

	t.Run("read password error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := runHashPassword(
			nil,
			f,
			&stdout,
			&stderr,
			func(int) bool { return true },
			func(int) ([]byte, error) { return nil, errors.New("tty read failed") },
		)
		if err == nil {
			t.Fatal("expected read error")
		}
	})
}

func TestRunHashPasswordErrors(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"empty stdin", nil, ""},
		{"only LF", nil, "\n"},
		{"only CRLF", nil, "\r\n"},
		{"cost with argon2id", []string{"-algo", "argon2id", "-cost", "10"}, "secret"},
		{"cost with default argon2id", []string{"-cost", "12"}, "secret"},
		{"unknown algo", []string{"-algo", "sha256"}, "secret"},
		{"bad bcrypt cost low", []string{"-algo", "bcrypt", "-cost", "2"}, "secret"},
		{"bad bcrypt cost high", []string{"-algo", "bcrypt", "-cost", "32"}, "secret"},
		{"positional argument", []string{"secret"}, "secret"},
		{"unknown flag", []string{"-nope"}, "secret"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if err := RunHashPassword(tt.args, strings.NewReader(tt.stdin), &stdout, &stderr); err == nil {
				t.Fatalf("expected error for %s", tt.name)
			}
			if stdout.Len() != 0 {
				t.Fatalf("unexpected stdout on error: %q", stdout.String())
			}
		})
	}
}
