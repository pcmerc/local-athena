package logformat

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// zstdFrame is a frame of one raw block holding body, whose header asks
// for a window of 1<<windowLog bytes.
func zstdFrame(windowLog int, body string) []byte {
	b := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, byte(windowLog-10) << 3}
	n := len(body)<<3 | 1 // last block, raw
	b = append(b, byte(n), byte(n>>8), byte(n>>16))
	return append(b, body...)
}

func TestHeadLinesZstdWindow(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.log")
	if err := os.WriteFile(small, zstdFrame(20, "a b c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if lines, err := headLines(small); err != nil || len(lines) != 1 || lines[0] != "a b c" {
		t.Fatalf("1 MB window: %q, %v", lines, err)
	}
	// 512 MB is the decoder's own limit; a file of a few bytes made it set
	// that much aside.
	big := filepath.Join(dir, "big.log")
	if err := os.WriteFile(big, zstdFrame(29, "a b c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, err := headLines(big); err == nil {
		t.Error("512 MB window: read")
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 32<<20 {
		t.Errorf("512 MB window: allocated %d MB", got>>20)
	}
}

// Every format names addresses somewhere, in columns it has.
func TestPeers(t *testing.T) {
	for _, f := range All {
		p := f.Peers()
		if p == nil || (len(p.Columns) == 0 && p.Text == "") || p.Summary == "" {
			t.Errorf("%s: peers %+v", f.Name, p)
			continue
		}
		has := map[string]bool{}
		for _, c := range f.Columns {
			has[c.Name] = true
		}
		for _, c := range append(append([]string(nil), p.Columns...), p.Text) {
			if c != "" && !has[c] {
				t.Errorf("%s: no column %s", f.Name, c)
			}
		}
	}
}
