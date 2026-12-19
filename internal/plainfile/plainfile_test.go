package plainfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFile(p, 100)
	if err != nil || string(b) != "hello" {
		t.Fatalf("plain file: %q, %v", b, err)
	}
	if _, err := ReadFile(p, 3); err == nil {
		t.Error("over the limit: read")
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "folder") {
		t.Errorf("folder: %v", err)
	}
}
