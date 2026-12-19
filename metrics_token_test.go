package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMetricsTokenFor(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "token")
	os.WriteFile(good, []byte("  s3cr3t-token-from-a-file==\n"), 0o600)
	open := filepath.Join(dir, "open")
	os.WriteFile(open, []byte("s3cr3t-token-from-a-file"), 0o600)
	os.Chmod(open, 0o666)
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("abc"), 0o600)
	env := map[string]string{"MT": "env-token-0123456789", "SPACE": "has a space in the token", "EMPTY": " "}
	getenv := func(k string) string { return env[k] }

	if tok, _, _, err := (cli{}).metricsTokenFor(getenv); tok != "" || err != nil {
		t.Errorf("off: %q %v", tok, err)
	}
	tok, _, made, err := (cli{metrics: true}).metricsTokenFor(getenv)
	tok2, _, _, _ := (cli{metrics: true}).metricsTokenFor(getenv)
	if err != nil || !made || len(tok) < 40 || tok == tok2 || !bearerToken.MatchString(tok) {
		t.Errorf("made: %q %v %v", tok, made, err)
	}
	// A token source alone turns metrics on.
	if tok, from, made, err := (cli{metricsToken: "env:MT"}).metricsTokenFor(getenv); tok != "env-token-0123456789" || from != "$MT" || made || err != nil {
		t.Errorf("env: %q %q %v", tok, from, err)
	}
	if tok, _, _, err := (cli{metrics: true, metricsToken: good}).metricsTokenFor(getenv); tok != "s3cr3t-token-from-a-file==" || err != nil {
		t.Errorf("file: %q %v", tok, err)
	}
	// The terminal has no /metrics: --metrics there is a mistake, a token
	// source from the environment is not.
	if _, _, _, err := (cli{metrics: true, execute: "SELECT 1"}).metricsTokenFor(getenv); err == nil {
		t.Error("--metrics with -e was taken")
	}
	if tok, _, _, err := (cli{metricsToken: "env:MT", repl: true}).metricsTokenFor(getenv); tok != "" || err != nil {
		t.Errorf("token source with --repl: %q %v", tok, err)
	}

	bad := map[string]string{
		"env:":                          "environment variable",
		"env:A-B":                       "environment variable",
		"env:$(id)":                     "environment variable",
		"env:NOPE":                      "$NOPE is not set",
		"env:EMPTY":                     "$EMPTY is not set",
		"env:SPACE":                     "must be 16 to 1024",
		short:                           "must be 16 to 1024",
		dir:                             "plain file",
		"pasted-token-0123456789abcdef": "no file by that name",
	}
	if runtime.GOOS != "windows" {
		bad[open] = "chmod o-w"
	}
	for spec, want := range bad {
		_, _, _, err := (cli{metrics: true, metricsToken: spec}).metricsTokenFor(getenv)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", spec, err, want)
			continue
		}
		// A value given is never repeated: it may be the token itself.
		if strings.Contains(err.Error(), "pasted-token") || strings.Contains(err.Error(), "has a space") {
			t.Errorf("%s: the error repeats the value: %v", spec, err)
		}
	}

	if runtime.GOOS != "windows" {
		os.Chmod(good, 0o644)
		if !tokenFileReadable(good) {
			t.Error("a world-readable token file is not noted")
		}
		os.Chmod(good, 0o600)
		if tokenFileReadable(good) || tokenFileReadable("env:MT") {
			t.Error("a private token file is noted")
		}
	}
}
