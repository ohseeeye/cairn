package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/ohseeeye/cairn/internal/storage"
)

// Action identifies an operation checked against a repository permission rule.
type Action string

const (
	ActionPull   Action = "pull"
	ActionPush   Action = "push"
	ActionDelete Action = "delete"
)

// ValidateAction reports whether a is a supported permission action.
func ValidateAction(a Action) error {
	switch a {
	case ActionPull, ActionPush, ActionDelete:
		return nil
	default:
		return fmt.Errorf("invalid action %q (want pull, push, or delete)", a)
	}
}

// Permission grants a set of actions on repositories matching Match globs
// and/or Labels selectors. When both Match and Labels are set on a rule, both
// must match (AND semantics).
type Permission struct {
	Match   []string
	Labels  map[string]string
	Actions []Action
}

// ValidatePermissions checks that every permission has at least one valid glob
// pattern or label selector and at least one valid action.
func ValidatePermissions(perms []Permission) error {
	for i, p := range perms {
		if len(p.Match) == 0 && len(p.Labels) == 0 {
			return fmt.Errorf("permissions[%d]: match or labels must be specified", i)
		}
		for _, pat := range p.Match {
			if err := ValidatePermissionPattern(pat); err != nil {
				return fmt.Errorf("permissions[%d]: invalid match pattern %q: %w", i, pat, err)
			}
		}
		for k, v := range p.Labels {
			if err := storage.ValidateLabelKey(k); err != nil {
				return fmt.Errorf("permissions[%d]: %w", i, err)
			}
			if err := storage.ValidateLabelValue(v); err != nil {
				return fmt.Errorf("permissions[%d]: %w", i, err)
			}
		}
		if len(p.Actions) == 0 {
			return fmt.Errorf("permissions[%d]: actions must contain at least one action", i)
		}
		for _, act := range p.Actions {
			if err := ValidateAction(act); err != nil {
				return fmt.Errorf("permissions[%d]: %w", i, err)
			}
		}
	}
	return nil
}

// ValidatePermissionPattern validates a repository permission glob pattern.
// Supported forms:
//   - "**"           matches all repositories
//   - "<prefix>/**"  matches <prefix> and all descendants beneath it
//   - "**/<suffix>"  matches any repository whose name or trailing segments match <suffix>
//   - path.Match     single-level glob patterns (no "**", no "{}")
func ValidatePermissionPattern(pattern string) error {
	if pattern == "**" {
		return nil
	}
	if strings.ContainsAny(pattern, "{}") {
		return errors.New("brace alternatives are unsupported")
	}
	if rest, ok := strings.CutPrefix(pattern, "**/"); ok {
		if rest == "" || strings.HasPrefix(rest, "/") || strings.Contains(rest, "**") {
			return errors.New("use **, <prefix>/**, **/<suffix>, or path.Match syntax")
		}
		_, err := path.Match(rest, "")
		return err
	}
	prefix := strings.TrimSuffix(pattern, "/**")
	if prefix == "" || strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "**") {
		return errors.New("use **, <prefix>/**, **/<suffix>, or path.Match syntax")
	}
	_, err := path.Match(prefix, "")
	return err
}

// MatchPermissionPattern reports whether repo matches pattern.
func MatchPermissionPattern(pattern, repo string) bool {
	if pattern == "**" {
		return true
	}
	if suffix, ok := strings.CutPrefix(pattern, "**/"); ok {
		cur := repo
		for {
			if matched, _ := path.Match(suffix, cur); matched {
				return true
			}
			slash := strings.IndexByte(cur, '/')
			if slash < 0 {
				return false
			}
			cur = cur[slash+1:]
		}
	}
	prefix, recursive := strings.CutSuffix(pattern, "/**")
	cur := repo
	for {
		if matched, _ := path.Match(prefix, cur); matched {
			return true
		}
		slash := strings.LastIndexByte(cur, '/')
		if !recursive || slash < 0 {
			return false
		}
		cur = cur[:slash]
	}
}

// Can reports whether p is permitted to perform action on repo.
func (p Principal) Can(repo string, action Action) bool {
	if storage.IsInternalRepo(repo) {
		return false
	}
	if p.FullAccess {
		return true
	}
	var (
		repoLabels map[string]string
		loadedLbls bool
	)
	for _, perm := range p.Permissions {
		if !slices.Contains(perm.Actions, action) {
			continue
		}
		if len(perm.Match) > 0 {
			matched := false
			for _, pat := range perm.Match {
				if MatchPermissionPattern(pat, repo) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if len(perm.Labels) > 0 {
			if !loadedLbls {
				loadedLbls = true
				if p.labelLookup != nil {
					repoLabels = p.labelLookup(storage.ScopeRepo(p.Namespace, repo))
				}
			}
			if !matchLabels(perm.Labels, repoLabels) {
				continue
			}
		}
		return true
	}
	return false
}

func matchLabels(required, actual map[string]string) bool {
	if len(actual) == 0 {
		return false
	}
	for k, want := range required {
		if actual[k] != want {
			return false
		}
	}
	return true
}

// HasAnyAction reports whether p has permission for action on at least one
// repository pattern or label selector.
func (p Principal) HasAnyAction(action Action) bool {
	if p.FullAccess {
		return true
	}
	for _, perm := range p.Permissions {
		if slices.Contains(perm.Actions, action) && (len(perm.Match) > 0 || len(perm.Labels) > 0) {
			return true
		}
	}
	return false
}

// DisplayName returns a human-readable identifier for logging/auditing.
func (p Principal) DisplayName() string {
	switch {
	case p.Username != "":
		return p.Username
	case p.TokenName != "":
		return "token:" + p.TokenName
	case p.Anonymous:
		return "anonymous"
	default:
		return ""
	}
}

// HashTokenSHA256 returns a "$sha256$<hex>" verifier string for a high-entropy
// API token.
func HashTokenSHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "$sha256$" + hex.EncodeToString(sum[:])
}

// GenerateToken creates a cryptographically random 256-bit API token prefixed
// with "cairn_" along with its "$sha256$..." hash string.
func GenerateToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate token: %w", err)
	}
	token = "cairn_" + base64.RawURLEncoding.EncodeToString(raw)
	return token, HashTokenSHA256(token), nil
}

// ParseTokenHash parses a token hash string. Unlike user password hashes, API
// tokens may use "$sha256$<64-hex>" (for fast constant-time verification of
// high-entropy generated tokens) in addition to bcrypt and argon2id.
func ParseTokenHash(encoded string) (Verifier, error) {
	if hexStr, ok := strings.CutPrefix(encoded, "$sha256$"); ok {
		if len(hexStr) != sha256.Size*2 {
			return nil, errors.New("invalid sha256 token hash length")
		}
		digest, err := hex.DecodeString(hexStr)
		if err != nil {
			return nil, fmt.Errorf("invalid sha256 token hash: %w", err)
		}
		return sha256Verifier{digest: digest}, nil
	}
	return ParseHash(encoded)
}

type sha256Verifier struct {
	digest []byte
}

func (v sha256Verifier) Verify(secret string) bool {
	sum := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(sum[:], v.digest) == 1
}

// RunGenerateToken implements the "generate-token" CLI subcommand.
func RunGenerateToken(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("generate-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected arguments")
	}
	token, hash, err := GenerateToken()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "token:      %s\ntoken_hash: %s\n", token, hash)
	return err
}
