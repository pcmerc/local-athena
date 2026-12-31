package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
	"github.com/pcmerc/local-athena/internal/engine"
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

	// Others of the network: told of, put in with --network, or named.
	f2, err := os.Create(filepath.Join(dir, "b.log.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz = gzip.NewWriter(f2)
	for i, p := range []string{"/.env", "/.git/config", "/.aws/credentials"} {
		for j, ip := range []string{"203.0.113.61", "203.0.113.62", "198.51.100.7"} {
			fmt.Fprintf(gz, "https %s app/lb-a/1 %s:4100%d 10.0.0.1:80 0.001 0.010 0.000 404 404 10 100 \"GET https://shop.example.com:443%s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
				at.Add(time.Duration(60+i*3+j)*time.Second).Format("2006-01-02T15:04:05.000000Z"), ip, i, p)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f2.Close()
	if out, err = run("--client", "203.0.113.60"); err != nil || !strings.Contains(out, "web attacks from 203.0.113.60,") || strings.Contains(out, "203.0.113.61") {
		t.Errorf("one alone: %v\n%s", err, out)
	}
	if out, err = run("--client", "203.0.113.60", "--network"); err != nil || !strings.Contains(out, "from 3 addresses, ") || !strings.Contains(out, "203.0.113.61") || !strings.Contains(out, "203.0.113.62") || strings.Contains(out, "198.51.100.7") {
		t.Errorf("the network: %v\n%s", err, out)
	}
	if out, err = run("--client", "203.0.113.60, 203.0.113.62,"); err != nil || !strings.Contains(out, "from 2 addresses, ") || strings.Contains(out, "203.0.113.61") {
		t.Errorf("two of them: %v\n%s", err, out)
	}

	// The reports sent, from the timeline.
	if out, err = run("--sent"); err != nil || out != "" {
		t.Errorf("none sent: %v\n%s", err, out)
	}
	events := filepath.Join(cache, "events", sourcesKey([]string{dir})+".json")
	if err := os.MkdirAll(filepath.Dir(events), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(events, []byte(`{"events":[{"id":"a1","time":"2026-12-10T10:01:02Z","label":"Abuse report","author":"alice","reported":"203.0.113.61 203.0.113.60","reported_to":"abuse@example.net"},{"id":"a2","time":"2026-12-10T10:00:00Z","label":"Deploy"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const sent = "2026-12-10 10:01 UTC  to abuse@example.net  by alice\n  203.0.113.61     came back: 2 probes, last at 2026-12-10 10:01 UTC\n  203.0.113.60     not seen since\n"
	if out, err = run("--sent"); err != nil || out != sent {
		t.Errorf("sent: %v\n%s\nwant\n%s", err, out, sent)
	}

	said := stderrOf(t, func() { _, err = run("--client", "203.0.113.61") })
	if err != nil || !strings.Contains(said, "Noted on 2026-12-10T10:01:02Z: Abuse report\n") || !strings.Contains(said, "2 more addresses in its network (203.0.113.0/24) did something to report too: --network") {
		t.Errorf("reported before: %v\n%s", err, said)
	}
	if err := os.WriteFile(strings.TrimSuffix(events, ".json")+".sealed", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = run("--sent"); err == nil || !strings.Contains(err.Error(), "--encrypt-cache") {
		t.Errorf("encrypted notes: %v", err)
	}

	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("0123456789", 8)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "--client"},
		{[]string{"--client", " , "}, "--client"},
		{[]string{"--client", "203.0.113.60,198.51.100.7"}, "isn't in the same network"},
		{[]string{"--client", "203.0.113.60" + strings.Repeat(",203.0.113.61", 20)}, "at most 20"},
		{[]string{"--sent", "--client", "203.0.113.60"}, "--sent"},
		{[]string{"--sent", "--out", "x.eml"}, "--sent"},
		{[]string{"--client", "192.0.2.1"}, "nothing of it to report"},
		{[]string{"--client", "x"}, "give an IP address"},
		{[]string{"--client", "203.0.113.60", "--from", "2026-12-10T10:00Z"}, "go together"},
		{[]string{"--client", "203.0.113.60", "--from", "noon", "--to", "2026-12-10T10:00Z"}, "--from"},
		{[]string{"--client", "203.0.113.60", "--out", dir}, "give a file"},
		{[]string{"--client", "203.0.113.60", "--format", "json"}, "--format"},
		{[]string{"--client", "203.0.113.60", "--redact"}, "--redact"},
		{[]string{"--client", "203.0.113.60", "--follow"}, "--follow"},
		{[]string{"--client", "203.0.113.60", "--abuse-contact", "nobody"}, "--abuse-contact"},
		{[]string{"--client", "203.0.113.60", "--abuseipdb"}, "--abuseipdb-key"},
		{[]string{"--client", "203.0.113.60", "--yes"}, "--yes is for"},
		{[]string{"--sent", "--abuseipdb"}, "--sent"},
		{[]string{"--client", "203.0.113.60", "--abuseipdb", "--abuseipdb-key", key, "--out", "x"}, "--out"},
		{[]string{"--client", "203.0.113.60", "--abuseipdb", "--abuseipdb-key", key, "--name-sites"}, "--name-sites"},
		// It isn't an address of the internet's: nobody is asked, and nothing sent.
		{[]string{"--client", "203.0.113.60", "--abuseipdb", "--abuseipdb-key", key, "--yes"}, "not a public address"},
	} {
		if _, err := run(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
}

func TestAbuseToList(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "a.log.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/files/Zelda_Quimby.bak"} {
		for j, ip := range []string{"45.155.205.99", "45.155.205.60"} {
			fmt.Fprintf(gz, "https %s app/lb-a/1 %s:4100%d 10.0.0.1:80 0.001 0.010 0.000 404 404 10 100 \"GET https://shop.example.com:443%s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
				at.Add(time.Duration(i*2+j)*time.Second).Format("2006-01-02T15:04:05.000000Z"), ip, i, p)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	e, err := engine.Open(engine.Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json")})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.PostFormValue("ip")
		if ip == "45.155.205.60" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		got = append(got, ip+" "+r.PostFormValue("categories")+" "+r.PostFormValue("comment"))
		fmt.Fprintf(w, `{"data":{"ipAddress":%q,"abuseConfidenceScore":12}}`, ip)
	}))
	defer srv.Close()
	list := abuseipdb.New(abuseipdb.Options{Key: strings.Repeat("0123456789", 8), HTTP: srv.Client(), Base: srv.URL})
	var out bytes.Buffer
	run := func(clients string, ask func(string) (bool, error)) (said string, err error) {
		t.Helper()
		out.Reset()
		said = stderrOf(t, func() {
			err = runAbuse(ctx, &out, e, nil, list, ask, cli{traceClient: clients, abuseList: true})
		})
		return said, err
	}
	asked := ""
	said, err := run("45.155.205.99", func(q string) (bool, error) { asked = q; return false, nil })
	if err == nil || err.Error() != "nothing was sent" || len(got) != 0 || out.Len() != 0 || asked != "Publish this report? [y/N] " {
		t.Errorf("told no: %v %v %q %q", err, got, asked, out.String())
	}
	if !strings.Contains(said, "\n45.155.205.99  Web App Attack; last at 2026-12-10 10:00:06 UTC\n  4 requests for files") || strings.Contains(said, "Quimby") || strings.Contains(said, "shop.example.com") {
		t.Errorf("shown:\n%s", said)
	}
	if _, err = run("45.155.205.99", func(string) (bool, error) { return false, errors.New("nobody here") }); err == nil || len(got) != 0 {
		t.Errorf("nobody to ask: %v %v", err, got)
	}
	// One is taken, one isn't.
	said, err = run("45.155.205.99,45.155.205.60", func(q string) (bool, error) { asked = q; return true, nil })
	if err == nil || err.Error() != "1 of 2 reports to AbuseIPDB was not sent" || asked != "Publish these 2 reports? [y/N] " || out.String() != "45.155.205.99: reported; AbuseIPDB's score for it is now 12 of 100\n" ||
		!strings.Contains(said, "45.155.205.60: not reported: ") || len(got) != 1 || !strings.HasPrefix(got[0], "45.155.205.99 21 4 requests for files") {
		t.Errorf("%v %q %q\n%s\n%s", err, asked, got, out.String(), said)
	}
	if evs := e.AbuseReported("45.155.205.99"); len(evs) != 1 || evs[0].ReportedTo != engine.ToAbuseIPDB || len(e.AbuseReported("45.155.205.60")) != 0 {
		t.Errorf("noted: %+v", evs)
	}
}
