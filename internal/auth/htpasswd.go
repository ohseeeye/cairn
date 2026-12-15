package auth

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// LoadHtpasswdFile opens path and parses htpasswd entries from it.
func LoadHtpasswdFile(path string) ([]User, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open htpasswd file: %w", err)
	}
	defer f.Close()
	users, err := ParseHtpasswd(f)
	if err != nil {
		return nil, fmt.Errorf("parse htpasswd file %s: %w", path, err)
	}
	return users, nil
}

// ParseHtpasswd reads "username:hash" entries from r. Blank lines and lines
// beginning with '#' (after trimming leading whitespace) are ignored.
func ParseHtpasswd(r io.Reader) ([]User, error) {
	scanner := bufio.NewScanner(r)
	var users []User
	seen := make(map[string]bool)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		username, hash, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: missing ':' separator", lineNum)
		}
		if err := ValidateUsername(username); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if seen[username] {
			return nil, fmt.Errorf("line %d: duplicate username %q", lineNum, username)
		}
		if _, err := ParseHash(hash); err != nil {
			return nil, fmt.Errorf("line %d: user %q: %w", lineNum, username, err)
		}
		seen[username] = true
		users = append(users, User{
			Username:     username,
			PasswordHash: hash,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read htpasswd: %w", err)
	}
	return users, nil
}
