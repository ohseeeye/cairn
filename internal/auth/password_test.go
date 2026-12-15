package auth

import (
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

func TestHashAndVerifyBcrypt(t *testing.T) {
	hash, err := HashBcrypt("correct horse battery staple", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseHash(hash)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify("correct horse battery staple") {
		t.Fatal("failed to verify matching bcrypt password")
	}
	if v.Verify("wrong password") {
		t.Fatal("verified wrong bcrypt password")
	}
	if v.Verify("") {
		t.Fatal("verified empty bcrypt password")
	}

	// Verify $2b$ and $2y$ prefixes are also accepted.
	for _, prefix := range []string{"$2b$", "$2y$"} {
		variant := prefix + hash[4:]
		v, err := ParseHash(variant)
		if err != nil {
			t.Fatalf("ParseHash(%s): %v", prefix, err)
		}
		if !v.Verify("correct horse battery staple") {
			t.Fatalf("failed to verify %s hash", prefix)
		}
		if v.Verify("wrong") {
			t.Fatalf("verified wrong password against %s hash", prefix)
		}
	}
}

func TestHashBcryptDefaultsAndErrors(t *testing.T) {
	hash, err := HashBcrypt("secret", 0)
	if err != nil {
		t.Fatal(err)
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		t.Fatal(err)
	}
	if cost != bcrypt.DefaultCost {
		t.Fatalf("got cost %d; want %d", cost, bcrypt.DefaultCost)
	}

	for _, badCost := range []int{-1, 1, bcrypt.MinCost - 1, bcrypt.MaxCost + 1} {
		if _, err := HashBcrypt("secret", badCost); err == nil {
			t.Fatalf("accepted invalid bcrypt cost %d", badCost)
		}
	}

	if _, err := HashBcrypt(strings.Repeat("a", 73), bcrypt.MinCost); err == nil {
		t.Fatal("accepted password longer than 72 bytes")
	}
}

func TestHashAndVerifyArgon2id(t *testing.T) {
	h1, err := HashArgon2id("s3cr3t pass")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashArgon2id("s3cr3t pass")
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("expected distinct random salts for identical passwords")
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("unexpected argon2id PHC format: %q", h1)
	}

	v, err := ParseHash(h1)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify("s3cr3t pass") {
		t.Fatal("failed to verify matching argon2id password")
	}
	if v.Verify("s3cr3t pas") {
		t.Fatal("verified wrong argon2id password")
	}
	if v.Verify("") {
		t.Fatal("verified empty argon2id password")
	}
}

func TestParseArgon2idCustomParams(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("hello"), salt, 1, 1024, 2, 32)
	encoded := "$argon2id$v=19$m=1024,t=1,p=2$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(key)

	v, err := ParseHash(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify("hello") {
		t.Fatal("failed to verify custom argon2id hash")
	}
	if v.Verify("world") {
		t.Fatal("verified wrong password")
	}
}

func TestParseHashRejectsInvalid(t *testing.T) {
	validBcrypt, err := HashBcrypt("secret", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	salt := base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef"))
	digest := base64.RawStdEncoding.EncodeToString(make([]byte, 32))

	tests := []struct {
		name string
		hash string
	}{
		{"empty", ""},
		{"plaintext", "secret"},
		{"md5 apr1", "$apr1$xyz$0123456789012345678901"},
		{"sha1", "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="},
		{"crypt md5", "$1$salt$hash"},
		{"sha256 crypt", "$5$salt$hash"},
		{"sha512 crypt", "$6$salt$hash"},
		{"bcrypt $2$", "$2$10$" + validBcrypt[7:]},
		{"bcrypt short", validBcrypt[:59]},
		{"bcrypt long", validBcrypt + "a"},
		{"bcrypt bad cost low", "$2a$03$" + validBcrypt[7:]},
		{"bcrypt bad cost high", "$2a$32$" + validBcrypt[7:]},
		{"bcrypt missing dollar", "$2a$10x" + validBcrypt[7:]},
		{"bcrypt bad char", validBcrypt[:59] + "!"},
		{"bcrypt trailing space", validBcrypt + " "},
		{"argon2i", "$argon2i$v=19$m=1024,t=1,p=1$" + salt + "$" + digest},
		{"argon2d", "$argon2d$v=19$m=1024,t=1,p=1$" + salt + "$" + digest},
		{"argon2id missing parts", "$argon2id$v=19$m=1024,t=1,p=1$" + salt},
		{"argon2id extra parts", "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$" + digest + "$extra"},
		{"argon2id bad version", "$argon2id$v=18$m=1024,t=1,p=1$" + salt + "$" + digest},
		{"argon2id missing version prefix", "$argon2id$19$m=1024,t=1,p=1$" + salt + "$" + digest},
		{"argon2id zero memory", "$argon2id$v=19$m=0,t=1,p=1$" + salt + "$" + digest},
		{"argon2id huge memory", "$argon2id$v=19$m=1048577,t=1,p=1$" + salt + "$" + digest},
		{"argon2id zero time", "$argon2id$v=19$m=1024,t=0,p=1$" + salt + "$" + digest},
		{"argon2id huge time", "$argon2id$v=19$m=1024,t=101,p=1$" + salt + "$" + digest},
		{"argon2id zero threads", "$argon2id$v=19$m=1024,t=1,p=0$" + salt + "$" + digest},
		{"argon2id huge threads", "$argon2id$v=19$m=1024,t=1,p=256$" + salt + "$" + digest},
		{"argon2id wrong param order", "$argon2id$v=19$t=1,m=1024,p=1$" + salt + "$" + digest},
		{"argon2id padded base64 salt", "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "==$" + digest},
		{"argon2id invalid base64 hash", "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$***"},
		{"argon2id newline in base64", "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$" + digest[:10] + "\n" + digest[10:]},
		{"argon2id empty salt", "$argon2id$v=19$m=1024,t=1,p=1$$" + digest},
		{"argon2id empty hash", "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseHash(tt.hash); err == nil {
				t.Fatalf("ParseHash accepted invalid hash %q", tt.hash)
			}
		})
	}
}
