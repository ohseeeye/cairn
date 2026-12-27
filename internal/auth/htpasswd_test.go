package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestParseAndLoadHtpasswd(t *testing.T) {
	bcryptHash, err := HashBcrypt("bob-pass", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	argonHash, err := HashArgon2id("alice-pass")
	if err != nil {
		t.Fatal(err)
	}
	bcrypt2y := "$2y$" + bcryptHash[4:]

	content := strings.Join([]string{
		"# comment at top",
		"   # indented comment",
		"",
		"   ",
		"alice:" + argonHash,
		"bob:" + bcrypt2y + "\r",
		"",
	}, "\n")

	users, err := ParseHtpasswd(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 {
		t.Fatalf("got %d users; want 2", len(users))
	}
	if users[0].Username != "alice" || users[0].PasswordHash != argonHash {
		t.Fatalf("unexpected user[0]: %+v", users[0])
	}
	if users[1].Username != "bob" || users[1].PasswordHash != bcrypt2y {
		t.Fatalf("unexpected user[1]: %+v", users[1])
	}

	path := filepath.Join(t.TempDir(), "htpasswd")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadHtpasswdFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 ||
		loaded[0].Username != users[0].Username || loaded[0].PasswordHash != users[0].PasswordHash ||
		loaded[1].Username != users[1].Username || loaded[1].PasswordHash != users[1].PasswordHash {
		t.Fatalf("LoadHtpasswdFile mismatch: %+v", loaded)
	}

	if _, err := LoadHtpasswdFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing htpasswd file")
	}
}

func TestParseHtpasswdEmptyReturnsNoUsers(t *testing.T) {
	users, err := ParseHtpasswd(strings.NewReader("# just a comment\n\n  \n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 0 {
		t.Fatalf("got %d users; want 0", len(users))
	}
}

func TestParseHtpasswdRejectsInvalid(t *testing.T) {
	validHash, err := HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		content string
	}{
		{"missing colon", "alice"},
		{"empty username", ":" + validHash},
		{"leading space in username", " alice:" + validHash},
		{"trailing space in username", "alice :" + validHash},
		{"space in username", "al ice:" + validHash},
		{"tab in username", "al\tice:" + validHash},
		{"duplicate username", "alice:" + validHash + "\nalice:" + validHash},
		{"plaintext hash", "alice:secret"},
		{"sha1 hash", "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="},
		{"md5 hash", "alice:$apr1$xyz$0123456789012345678901"},
		{"extra colon in hash", "alice:" + validHash + ":extra"},
		{"trailing space on hash", "alice:" + validHash + " "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseHtpasswd(strings.NewReader(tt.content)); err == nil {
				t.Fatalf("accepted invalid htpasswd: %q", tt.content)
			}
		})
	}
}
