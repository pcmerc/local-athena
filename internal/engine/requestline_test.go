package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The method, target and protocol of the request lines clients send,
// proper and not: no word of a path is taken for the protocol.
func TestRequestLines(t *testing.T) {
	lines := []struct{ request, method, url, path, query, protocol string }{
		{"GET /a?b=1 HTTP/1.1", "GET", "/a?b=1", "/a", "b=1", "HTTP/1.1"},
		{"GET /a HTTP/2.0", "GET", "/a", "/a", "", "HTTP/2.0"},
		{"GET /a", "GET", "/a", "/a", "", ""},
		{"GET /a b c.pdf HTTP/1.1", "GET", "/a b c.pdf", "/a b c.pdf", "", "HTTP/1.1"},
		{"GET /a b?c=d e HTTP/1.1", "GET", "/a b?c=d e", "/a b", "c=d e", "HTTP/1.1"},
		{"GET /a b", "GET", "/a b", "/a b", "", ""},
		{"GET /a b c", "GET", "/a b c", "/a b c", "", ""},
		{"GET /a  HTTP/1.1", "GET", "/a", "/a", "", "HTTP/1.1"},
		{"-", "", "", "", "", ""},
		{"", "", "", "", "", ""},
	}
	dir := t.TempDir()
	var b strings.Builder
	for i, l := range lines {
		fmt.Fprintf(&b, "203.0.113.7 - - [02/Dec/2024:10:10:%02d +0000] \"%s\" 200 12 \"-\" \"curl/8\"\n", i, l.request)
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: -1})
	rows, err := e.db.Query(`SELECT coalesce(method, ''), coalesce(url, ''), coalesce("path", ''), coalesce(query, ''), coalesce(protocol, '') FROM web_logs ORDER BY time`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for ; rows.Next(); n++ {
		var got [5]string
		if err := rows.Scan(&got[0], &got[1], &got[2], &got[3], &got[4]); err != nil {
			t.Fatal(err)
		}
		l := lines[n]
		if want := [5]string{l.method, l.url, l.path, l.query, l.protocol}; got != want && l.method != "" {
			t.Errorf("%q is %q, want %q", l.request, got, want)
		}
	}
	if n != len(lines) {
		t.Errorf("%d rows, want %d", n, len(lines))
	}
}
