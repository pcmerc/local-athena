package main

import (
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// check, backtest and digest know of the reports noted on the page, and
// leave the notes as they are.
func TestCameBackCommands(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	f, err := os.Create(filepath.Join(dir, "a.log.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for i, p := range []string{"/.env", "/.git/config", "/files/Zelda_Quimby.bak"} {
		fmt.Fprintf(gz, "https %s app/lb-a/1 203.0.113.60:4100%d 10.0.0.1:80 0.001 0.010 0.000 404 404 10 100 \"GET https://shop.example.com:443%s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
			at.Add(time.Duration(i)*time.Second).Format("2006-01-02T15:04:05.000000Z"), i, p)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	events := filepath.Join(cache, "events", sourcesKey([]string{dir})+".json")
	if err := os.MkdirAll(filepath.Dir(events), 0o700); err != nil {
		t.Fatal(err)
	}
	notes := []byte(`{"events":[{"id":"a1","time":"2026-12-08T09:00:00Z","label":"Abuse report","reported":"203.0.113.60","reported_to":"abuse@example.net"}]}`)
	if err := os.WriteFile(events, notes, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(cmd string, args ...string) (out, said string, err error) {
		t.Helper()
		said = stderrOf(t, func() {
			out, err = stdout(t, func() error { return runMain(append([]string{dir, "--cache-dir", cache}, args...), cmd) })
		})
		return out, said, err
	}
	const who = "reported address that attacked again: 203.0.113.60 (3 probes; reported 8 Dec 2026)"
	for _, c := range []struct {
		cmd    string
		args   []string
		sealed bool // the notes are encrypted
		fails  bool
		want   string // on either
	}{
		{"check", []string{"--alert", "cameback"}, false, true, "1 new " + who},
		{"check", []string{"--alert", "security"}, false, true, "1 new " + who},
		{"backtest", []string{"--alert", "cameback"}, false, false, "1 new " + who},
		{"digest", []string{"--day", "2026-12-10"}, false, false, "\n1 " + who + "\n"},
		{"check", []string{"--alert", "cameback"}, true, true, "add --encrypt-cache"},
		{"check", []string{"--alert", "security"}, true, true, "cameback: the abuse reports sent are noted on the timeline, which is encrypted: add --encrypt-cache"},
		{"digest", []string{"--day", "2026-12-10"}, true, false, "this can't say whether an address you reported attacked again: add --encrypt-cache"},
	} {
		sealed := strings.TrimSuffix(events, ".json") + ".sealed"
		if c.sealed {
			if err := os.WriteFile(sealed, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, said, err := run(c.cmd, c.args...)
		all := out + said
		if err != nil {
			all += err.Error()
		}
		if (err != nil) != c.fails || !strings.Contains(all, c.want) || strings.Contains(all, "Quimby") || c.sealed && strings.Contains(all, who) {
			t.Errorf("%s %v, encrypted %v: %v, no %q in\n%s\n%s", c.cmd, c.args, c.sealed, err, c.want, out, said)
		}
	}
	if now, err := os.ReadFile(events); err != nil || string(now) != string(notes) {
		t.Errorf("the notes are %s, %v", now, err)
	}
}
