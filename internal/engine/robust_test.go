package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// writeBadFiles fills dir with good logs and every kind of bad file seen in
// real buckets, and returns the names that must be skipped.
func writeBadFiles(t *testing.T, dir string) []string {
	t.Helper()
	writeGz(t, filepath.Join(dir, "good1.log.gz"), lineFull, lineOld)
	writeGz(t, filepath.Join(dir, "good2.log.gz"), lineFull)
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(strings.Repeat(lineFull+"\n", 200)))
	zw.Close()

	write("empty.log.gz", nil)                                                                // left out: empty
	write("123_elasticloadbalancing_us-east-1_app.x.1_20261201T0000Z_10.0.0.1_a.log.gz", nil) // imported: no rows
	write("plain-text.log.gz", []byte(lineFull+"\n"))                                         // imported as text
	write("gzipped.log", gz.Bytes())                                                          // imported as gzip
	write("truncated.log.gz", gz.Bytes()[:gz.Len()/2])                                        // skipped
	write("magic-only.log.gz", []byte{0x1f, 0x8b})                                            // skipped
	write("binary.log.gz", []byte{0x00, 0x01, 0x02})                                          // no known format: left out

	// Named like ALB logs, so they are sniffed rather than detected.
	alb := func(id string) string {
		return "123_elasticloadbalancing_us-east-1_app.x.1_20261201T0005Z_10.0.0.1_" + id + ".log.gz"
	}
	write(alb("zstd"), zstdBytes(t, lineFull+"\n"+lineFull+"\n"+lineOld+"\n"))         // imported as zstd
	write("zstd-detected.log.gz", zstdBytes(t, lineFull+"\n"+lineFull+"\n"))           // detected through zstd, imported
	write(alb("parquet"), append([]byte("PAR1\x15\x04\x15\x00"), make([]byte, 64)...)) // skipped: a broken Parquet file
	write(alb("binary"), []byte{0x00, 0x01, 0x02, 0xff})                               // skipped: shows its first bytes
	return []string{alb("binary"), alb("parquet"), "magic-only.log.gz", "truncated.log.gz"}
}

func zstdBytes(t *testing.T, s string) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	return enc.EncodeAll([]byte(s), nil)
}

func skippedNames(st LoadStats) []string {
	var names []string
	for _, f := range st.Skipped {
		names = append(names, filepath.Base(f.Path))
	}
	sort.Strings(names)
	return names
}

func TestSkipsUnreadableFiles(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		dir := t.TempDir()
		wantSkipped := writeBadFiles(t, dir)
		o := Options{Source: dir, Lazy: lazy}
		if !lazy {
			o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
		}
		e := open(t, o)
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatalf("lazy=%v: %v", lazy, err)
		}
		// good1 (2) + good2 (1) + plain-text (1) + gzipped (200) + zstd (3) + zstd-detected (2)
		if st.Rows != 209 {
			t.Errorf("lazy=%v: rows = %d, want 209", lazy, st.Rows)
		}
		if got := skippedNames(st); strings.Join(got, ",") != strings.Join(wantSkipped, ",") || st.FilesSkipped != 4 || st.FilesUnknown != 1 {
			t.Errorf("lazy=%v: skipped %d %v (unknown %d), want %v", lazy, st.FilesSkipped, got, st.FilesUnknown, wantSkipped)
		}
		for _, f := range st.Skipped {
			if f.Reason == "" || strings.Contains(f.Reason, f.Path) {
				t.Errorf("lazy=%v: reason for %s: %q", lazy, f.Path, f.Reason)
			}
			want := map[string]string{"parquet": "unreadable Parquet file", "binary": "starts with 00 01 02 ff"}
			for id, w := range want {
				if strings.HasSuffix(f.Path, "_"+id+".log.gz") && !strings.Contains(f.Reason, w) {
					t.Errorf("lazy=%v: reason for %s: %q, want it to say %q", lazy, id, f.Reason, w)
				}
			}
		}
		if !lazy {
			if st.FilesLoadedNow != 7 {
				t.Errorf("files loaded now = %d, want 7", st.FilesLoadedNow)
			}
			// Skipped files are retried; the rest are cached.
			e.Close()
			e2 := open(t, o)
			st2, err := e2.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if st2.Rows != 209 || st2.FilesSkipped != 4 || st2.FilesLoadedNow != 0 {
				t.Errorf("second load: rows %d, skipped %d, new %d", st2.Rows, st2.FilesSkipped, st2.FilesLoadedNow)
			}
		}
	}
}

// A bad file in the middle of a big batch costs only itself.
func TestSkipsBadFileInBatch(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 50; i++ {
		writeGz(t, filepath.Join(dir, "f"+string(rune('a'+i/26))+string(rune('a'+i%26))+".log.gz"), lineFull)
	}
	if err := os.WriteFile(filepath.Join(dir, "zzz.log.gz"), []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, 0o644); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows != 50 || st.FilesSkipped != 1 || filepath.Base(st.Skipped[0].Path) != "zzz.log.gz" {
		t.Errorf("rows %d, skipped %+v", st.Rows, st.Skipped)
	}
}

func TestUnparsedKeptIsCapped(t *testing.T) {
	defer func(n int64) { MaxUnparsedKept = n }(MaxUnparsedKept)
	MaxUnparsedKept = 5
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	good := albLine(at, 200, "10.0.0.1:80", "/", 0.01)
	var lines []string
	for i := 0; i < 4; i++ {
		lines = append(lines, good, fmt.Sprintf("junk %d", i))
	}
	writePlain(t, filepath.Join(dir, "a.log"), lines...)
	o := Options{Source: dir, Table: "alb_logs", DBPath: filepath.Join(t.TempDir(), "c.duckdb")}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	writePlain(t, filepath.Join(dir, "b.log"), lines...)
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows != 8 || st.UnparsedRows != 5 {
		t.Fatalf("rows %d, unparsed %d; want 8 and 5", st.Rows, st.UnparsedRows)
	}
}
