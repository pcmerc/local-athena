package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/uitoken"
)

func TestTokenCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	var out bytes.Buffer
	if err := runToken([]string{"--cache-dir", dir}, &out); err == nil || !strings.Contains(err.Error(), "give a command") {
		t.Errorf("no command: %v", err)
	}
	if err := runToken([]string{"show", "--cache-dir", dir}, &out); err == nil || !strings.Contains(err.Error(), `unknown token command "show"`) {
		t.Errorf("unknown command: %v", err)
	}
	out.Reset()
	if err := runToken([]string{"reset", "--cache-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	first, err := uitoken.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the old link no longer works") || strings.Contains(out.String(), first) {
		t.Errorf("said %q", out.String()) // never the token itself
	}
	if err := runToken([]string{"reset", "--cache-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if second, err := uitoken.Open(dir); err != nil || second == first {
		t.Errorf("after a second reset: %q %v", second, err)
	}
	if _, err := os.Stat(filepath.Join(dir, uitoken.File)); err != nil {
		t.Error(err)
	}
}
