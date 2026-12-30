// Package auth provides HTTP Basic authentication, password hashing, and
// htpasswd parsing for the registry binaries.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const maxPasswordBytes = 1024

// argon2Sem bounds concurrent Argon2id verifications so parallel Basic-auth
// bursts cannot exhaust RAM (each verification allocates ~64 MiB).
var argon2Sem = make(chan struct{}, max(4, runtime.GOMAXPROCS(0)))

const (
	argon2DefaultMemory  uint32 = 64 * 1024
	argon2DefaultTime    uint32 = 3
	argon2DefaultThreads uint8  = 4
	argon2SaltLen               = 16
	argon2KeyLen         uint32 = 32

	argon2MinMemory  = 1
	argon2MaxMemory  = 1048576 // 1 GiB in KiB
	argon2MinTime    = 1
	argon2MaxTime    = 100
	argon2MinThreads = 1
	argon2MaxThreads = 255
	argon2MaxBufLen  = 1024

	bcryptHashLen = 60
)

// Verifier checks a plaintext password against a parsed password hash.
type Verifier interface {
	Verify(password string) bool
}

// HashBcrypt returns a bcrypt hash of password at the given cost. A zero cost
// uses bcrypt.DefaultCost.
func HashBcrypt(password string, cost int) (string, error) {
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return "", fmt.Errorf("bcrypt cost %d out of range [%d, %d]", cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// HashArgon2id returns an Argon2id PHC string using RFC 9106 recommended
// parameters (m=65536, t=3, p=4) with a random 16-byte salt and 32-byte key.
func HashArgon2id(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argon2DefaultTime, argon2DefaultMemory, argon2DefaultThreads, argon2KeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argon2DefaultMemory,
		argon2DefaultTime,
		argon2DefaultThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// ParseHash validates encoded and returns a Verifier. Only bcrypt ($2a$, $2b$,
// $2y$) and Argon2id PHC strings ($argon2id$v=19$...) are accepted.
func ParseHash(encoded string) (Verifier, error) {
	if encoded == "" {
		return nil, errors.New("password hash is empty")
	}
	switch {
	case strings.HasPrefix(encoded, "$2a$"),
		strings.HasPrefix(encoded, "$2b$"),
		strings.HasPrefix(encoded, "$2y$"):
		return parseBcrypt(encoded)
	case strings.HasPrefix(encoded, "$argon2id$"):
		return parseArgon2id(encoded)
	default:
		return nil, errors.New("unsupported password hash format (supported: bcrypt, argon2id)")
	}
}

type bcryptVerifier struct {
	hash []byte
}

func (v bcryptVerifier) Verify(password string) bool {
	if len(password) > maxPasswordBytes {
		return false
	}
	return bcrypt.CompareHashAndPassword(v.hash, []byte(password)) == nil
}

func parseBcrypt(encoded string) (Verifier, error) {
	if len(encoded) != bcryptHashLen || encoded[6] != '$' {
		return nil, errors.New("invalid bcrypt hash")
	}
	raw := []byte(encoded)
	if _, err := bcrypt.Cost(raw); err != nil {
		return nil, fmt.Errorf("invalid bcrypt hash: %w", err)
	}
	for i := 7; i < len(encoded); i++ {
		if !isBcryptBase64(encoded[i]) {
			return nil, errors.New("invalid bcrypt hash: unexpected character")
		}
	}
	return bcryptVerifier{hash: raw}, nil
}

func isBcryptBase64(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '/'
}

type argon2idVerifier struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	hash    []byte
}

func (v argon2idVerifier) Verify(password string) bool {
	if len(password) > maxPasswordBytes {
		return false
	}
	argon2Sem <- struct{}{}
	defer func() { <-argon2Sem }()
	derived := argon2.IDKey([]byte(password), v.salt, v.time, v.memory, v.threads, uint32(len(v.hash)))
	return subtle.ConstantTimeCompare(derived, v.hash) == 1
}

func parseArgon2id(encoded string) (Verifier, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, errors.New("invalid argon2id hash format")
	}
	versionStr, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return nil, errors.New("invalid argon2id hash: missing version")
	}
	version, err := strconv.Atoi(versionStr)
	if err != nil || version != argon2.Version {
		return nil, fmt.Errorf("unsupported argon2id version %q (want %d)", parts[2], argon2.Version)
	}

	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return nil, errors.New("invalid argon2id parameters")
	}
	memStr, ok := strings.CutPrefix(params[0], "m=")
	if !ok {
		return nil, errors.New("invalid argon2id parameters: missing m")
	}
	timeStr, ok := strings.CutPrefix(params[1], "t=")
	if !ok {
		return nil, errors.New("invalid argon2id parameters: missing t")
	}
	threadsStr, ok := strings.CutPrefix(params[2], "p=")
	if !ok {
		return nil, errors.New("invalid argon2id parameters: missing p")
	}

	memory, err := strconv.ParseUint(memStr, 10, 32)
	if err != nil || memory < argon2MinMemory || memory > argon2MaxMemory {
		return nil, fmt.Errorf("invalid argon2id memory parameter %q", params[0])
	}
	iterations, err := strconv.ParseUint(timeStr, 10, 32)
	if err != nil || iterations < argon2MinTime || iterations > argon2MaxTime {
		return nil, fmt.Errorf("invalid argon2id time parameter %q", params[1])
	}
	threads, err := strconv.ParseUint(threadsStr, 10, 8)
	if err != nil || threads < argon2MinThreads || threads > argon2MaxThreads {
		return nil, fmt.Errorf("invalid argon2id parallelism parameter %q", params[2])
	}

	salt, err := decodeStrictRawStdBase64(parts[4])
	if err != nil || len(salt) == 0 || len(salt) > argon2MaxBufLen {
		return nil, errors.New("invalid argon2id salt")
	}
	hash, err := decodeStrictRawStdBase64(parts[5])
	if err != nil || len(hash) == 0 || len(hash) > argon2MaxBufLen {
		return nil, errors.New("invalid argon2id hash digest")
	}

	return argon2idVerifier{
		memory:  uint32(memory),
		time:    uint32(iterations),
		threads: uint8(threads),
		salt:    salt,
		hash:    hash,
	}, nil
}

func decodeStrictRawStdBase64(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("invalid base64")
	}
	return base64.RawStdEncoding.Strict().DecodeString(s)
}
