package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/pcmerc/local-athena/internal/plainfile"
)

var (
	envVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// A bearer token is token68 (RFC 7235): what a Prometheus
	// credentials_file can hold without quoting.
	bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
)

const (
	minMetricsToken = 16
	maxMetricsToken = 1024
)

// metricsTokenFor is /metrics' bearer token: "" with metrics off, else
// read from --metrics-token (env:NAME or a file) or, without one, made
// for this run (made). from says where it came from, for the start-up
// note. Errors never repeat the value given: it may be the token itself,
// pasted where a file name was expected.
func (c cli) metricsTokenFor(getenv func(string) string) (tok, from string, made bool, err error) {
	if !c.metrics && c.metricsToken == "" {
		return "", "", false, nil
	}
	if c.execute != "" || c.repl || c.check || c.export {
		if !c.metrics {
			return "", "", false, nil // a token set in the environment for the web UI runs
		}
		return "", "", false, errors.New("--metrics is for the web UI; leave it out with -e, --repl, check and export")
	}
	spec := strings.TrimSpace(c.metricsToken)
	switch {
	case spec == "":
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", "", false, err
		}
		return base64.RawURLEncoding.EncodeToString(b), "", true, nil
	case strings.HasPrefix(spec, "env:"):
		name := spec[len("env:"):]
		if !envVarName.MatchString(name) {
			return "", "", false, errors.New("--metrics-token env:NAME: give the name of an environment variable")
		}
		from = "$" + name
		if tok = strings.TrimSpace(getenv(name)); tok == "" {
			return "", "", false, fmt.Errorf("--metrics-token: %s is not set", from)
		}
	default:
		from = "the file given to --metrics-token"
		if tok, err = readTokenFile(spec); err != nil {
			return "", "", false, fmt.Errorf("--metrics-token: %w", err)
		}
	}
	if n := len(tok); n < minMetricsToken || n > maxMetricsToken || !bearerToken.MatchString(tok) {
		return "", "", false, fmt.Errorf("--metrics-token: the token in %s must be %d to %d letters, digits and - . _ ~ + / (= only at the end); make one with: openssl rand -base64 32",
			from, minMetricsToken, maxMetricsToken)
	}
	return tok, from, false, nil
}

// readTokenFile reads a token from a plain file (a link to one is fine:
// Docker and Kubernetes secrets are links), refusing one every user can
// change, since whoever changes it picks the token.
func readTokenFile(name string) (string, error) { return readSecretFile(name, "token") }

// readSecretFile is readTokenFile for a secret called what.
func readSecretFile(name, what string) (string, error) {
	b, err := plainfile.ReadFile(name, 4096)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("no file by that name; give env:NAME or the path of a file that holds the %s (not the %s itself, which ps and your shell history would show)", what, what)
	case err != nil:
		return "", errors.New("the file given can't be read as a plain file of at most 4 KB")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(name); err == nil && fi.Mode().Perm()&0o002 != 0 {
			return "", fmt.Errorf("every user on this machine can change the %s file; run chmod o-w on it", what)
		}
	}
	return strings.TrimSpace(string(b)), nil
}

// secretFrom reads a secret given as env:NAME or a file (flag says which
// flag it was, for errors): never the value, which errors don't repeat.
func secretFrom(flag, spec, what string, getenv func(string) string) (string, error) {
	spec = strings.TrimSpace(spec)
	if name, ok := strings.CutPrefix(spec, "env:"); ok {
		if !envVarName.MatchString(name) {
			return "", fmt.Errorf("%s env:NAME: give the name of an environment variable", flag)
		}
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return "", fmt.Errorf("%s: $%s is not set", flag, name)
		}
		return v, nil
	}
	v, err := readSecretFile(spec, what)
	if err != nil {
		return "", fmt.Errorf("%s: %w", flag, err)
	}
	if v == "" {
		return "", fmt.Errorf("%s: the file given is empty", flag)
	}
	return v, nil
}

// tokenFileReadable reports whether users other than the owner and group
// can read the token file name (worth a warning, not a refusal: secrets
// mounted into a container often can be).
func tokenFileReadable(name string) bool {
	if runtime.GOOS == "windows" || name == "" || strings.HasPrefix(name, "env:") {
		return false
	}
	fi, err := os.Stat(name)
	return err == nil && fi.Mode().Perm()&0o004 != 0
}
