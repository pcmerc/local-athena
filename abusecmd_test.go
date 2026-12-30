package main

import (
	"compress/gzip"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAbuseCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	f, err := os.Create(filepath.Join(dir, "a.log.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/files/Zelda_Quimby.bak"} {
		fmt.Fprintf(gz, "https %s app/lb-a/1 203.0.113.60:4100%d 10.0.0.1:80 0.001 0.010 0.000 200 200 10 100 \"GET https://shop.example.com:443%s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
			at.Add(time.Duration(i)*time.Second).Format("2006-01-02T15:04:05.000000Z"), i, p)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	run := func(args ...string) (string, error) {
		t.Helper()
		return stdout(t, func() error {
			return runMain(append([]string{dir, "--cache-dir", cache, "--whois", "off"}, args...), "abuse")
		})
	}
	out, err := run("--client", "203.0.113.60", "--abuse-contact", "Example Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "Subject: Abuse report: web attacks from 203.0.113.60, 2026-12-10\n\nHello,\n") || !strings.Contains(out, "GET /files/{masked}\n") ||
		!strings.HasSuffix(out, "Regards,\nExample Security\nsecurity@example.com\n") || strings.Contains(out, "Quimby") || strings.Contains(out, "shop.example.com") || strings.Contains(out, "2xx") {
		t.Errorf("report:\n%s", out)
	}
	if out, err = run("--client", "203.0.113.60", "--name-sites", "--from", "2026-12-10T10:00:01Z", "--to", "2026-12-10T10:01Z"); err != nil || !strings.Contains(out, "shop.example.com") || strings.Contains(out, "/.env") {
		t.Errorf("%v\n%s", err, out)
	}
	file := filepath.Join(t.TempDir(), "report.EML")
	if out, err = run("--client", "203.0.113.60", "--out", file); err != nil || strings.TrimSpace(out) != file {
		t.Fatalf("%q, %v", out, err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := mail.ReadMessage(strings.NewReader(string(b))); err != nil || m.Header.Get("X-Unsent") != "1" || m.Header.Get("Subject") == "" {
		t.Errorf("%v\n%s", err, b)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "--client"},
		{[]string{"--client", "192.0.2.1"}, "nothing of it to report"},
		{[]string{"--client", "x"}, "give an IP address"},
		{[]string{"--client", "203.0.113.60", "--from", "2026-12-10T10:00Z"}, "go together"},
		{[]string{"--client", "203.0.113.60", "--from", "noon", "--to", "2026-12-10T10:00Z"}, "--from"},
		{[]string{"--client", "203.0.113.60", "--out", dir}, "give a file"},
		{[]string{"--client", "203.0.113.60", "--format", "json"}, "--format"},
		{[]string{"--client", "203.0.113.60", "--redact"}, "--redact"},
		{[]string{"--client", "203.0.113.60", "--follow"}, "--follow"},
		{[]string{"--client", "203.0.113.60", "--abuse-contact", "nobody"}, "--abuse-contact"},
	} {
		if _, err := run(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
}
