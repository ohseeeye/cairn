package auth

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

// RunHashPassword implements the "hash-password" CLI subcommand.
func RunHashPassword(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runHashPassword(args, stdin, stdout, stderr, term.IsTerminal, term.ReadPassword)
}

func runHashPassword(
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	isTerminal func(fd int) bool,
	readPassword func(fd int) ([]byte, error),
) error {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	algo := fs.String("algo", "argon2id", "hash algorithm: argon2id or bcrypt")
	cost := fs.Int("cost", bcrypt.DefaultCost, "bcrypt cost (only valid with -algo bcrypt)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected arguments: supply the password via stdin or interactive prompt")
	}

	costSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "cost" {
			costSet = true
		}
	})

	switch *algo {
	case "argon2id":
		if costSet {
			return errors.New("-cost is only valid with -algo bcrypt")
		}
	case "bcrypt":
		if *cost < bcrypt.MinCost || *cost > bcrypt.MaxCost {
			return fmt.Errorf("bcrypt cost %d out of range [%d, %d]", *cost, bcrypt.MinCost, bcrypt.MaxCost)
		}
	default:
		return fmt.Errorf("unsupported algorithm %q (want argon2id or bcrypt)", *algo)
	}

	var password string
	if f, ok := stdin.(*os.File); ok && isTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		if _, err := fmt.Fprint(stderr, "Password: "); err != nil {
			return err
		}
		first, err := readPassword(fd)
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return fmt.Errorf("read password: %w", err)
		}
		if len(first) == 0 {
			return errors.New("password must not be empty")
		}
		if _, err := fmt.Fprint(stderr, "Confirm password: "); err != nil {
			return err
		}
		second, err := readPassword(fd)
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return fmt.Errorf("read password confirmation: %w", err)
		}
		if subtle.ConstantTimeCompare(first, second) != 1 {
			return errors.New("passwords do not match")
		}
		password = string(first)
	} else {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("read password from stdin: %w", err)
		}
		password = string(data)
		if strings.HasSuffix(password, "\n") {
			password = strings.TrimSuffix(strings.TrimSuffix(password, "\n"), "\r")
		}
		if password == "" {
			return errors.New("password must not be empty")
		}
	}

	var (
		hash string
		err  error
	)
	switch *algo {
	case "argon2id":
		hash, err = HashArgon2id(password)
	case "bcrypt":
		hash, err = HashBcrypt(password, *cost)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, hash)
	return err
}
