package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCurlCommand(t *testing.T) {
	for _, c := range []struct {
		method, url, ua string
		want            string
		notes           []string
	}{
		{"GET", "https://ex.com:443/a?b=1", "curl/8", `curl -sS -i -g -A 'curl/8' 'https://ex.com:443/a?b=1'`, nil},
		{"HEAD", "http://ex.com/", "", `curl -sS -i -g -I 'http://ex.com/'`, nil},
		{"POST", "https://ex.com/orders", "-", `curl -sS -i -g -X POST 'https://ex.com/orders'`, []string{"POST can change things"}},
		{"OPTIONS", "https://ex.com/", "", `curl -sS -i -g -X OPTIONS 'https://ex.com/'`, nil},
		// What a stranger puts in a URL or a user agent stays one argument.
		{"GET", "https://ex.com/'; rm -rf ~; echo '", "x'$(id)`id`", `curl -sS -i -g -A 'x'\''$(id)` + "`id`" + `' 'https://ex.com/'\'';%20rm%20-rf%20~;%20echo%20'\'''`, nil},
		{"GET", "https://ex.com/a\nb\x00c\u202e", "a\tb\u202e", `curl -sS -i -g -A 'a?b???' 'https://ex.com/a%0Ab%00c%E2%80%AE'`, nil},
		{"GET", "https://ex.com/{a,b}[1-9]", "", `curl -sS -i -g 'https://ex.com/{a,b}[1-9]'`, nil},
		// Web server logs have the path alone.
		{"GET", "/health?x=1", "", `curl -sS -i -g 'https://HOST/health?x=1'`, []string{"no host name"}},
		{"-", "-", "", `curl -sS -i -g 'https://HOST/-'`, []string{"no host name"}},
		{"G E T", "https://ex.com/", "", `curl -sS -i -g 'https://ex.com/'`, []string{"isn't one curl can send"}},
		{"get", "ftp://ex.com/x", "", `curl -sS -i -g 'https://HOST/ftp://ex.com/x'`, []string{"no host name"}},
	} {
		got := curlCommand(c.method, c.url, c.ua)
		if got.Command != c.want {
			t.Errorf("%q %q %q:\n got %s\nwant %s", c.method, c.url, c.ua, got.Command, c.want)
		}
		all := strings.Join(got.Notes, " ")
		for _, n := range c.notes {
			if !strings.Contains(all, n) {
				t.Errorf("%q: notes %q lack %q", c.url, all, n)
			}
		}
	}
	long := curlCommand("GET", "https://ex.com/"+strings.Repeat("a", maxCurlURL), "")
	if len(long.Command) > maxCurlURL+100 || !strings.Contains(strings.Join(long.Notes, " "), "cut short") {
		t.Fatalf("long URL: %d bytes, %v", len(long.Command), long.Notes)
	}
}

// TestCurlInShell runs commands through sh with a stand-in curl that
// prints its arguments: every logged value arrives as the argument it was,
// and nothing else runs.
func TestCurlInShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shells only")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	bin := t.TempDir()
	stub := "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\"; done\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(t.TempDir(), "ran")
	evil := "https://ex.com/'; touch " + canary + "; echo '$(touch " + canary + ")`touch " + canary + "`"
	c := curlCommand("GET", evil, "it's $(touch "+canary+") \\ \"q\"")
	cmd := exec.Command(sh, "-c", c.Command)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := os.Stat(canary); err == nil {
		t.Fatal("a logged value ran a command")
	}
	want := "[-sS]\n[-i]\n[-g]\n[-A]\n[it's $(touch " + canary + ") \\ \"q\"]\n[https://ex.com/';%20touch%20" + canary + ";%20echo%20'$(touch%20" + canary + ")`touch%20" + canary + "`]\n"
	if string(out) != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
}

func TestCurlFromLogs(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	d, err := e.Dashboard(ctx, DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z", Filter: DashboardFilter{Status: "500"}})
	if err != nil {
		t.Fatal(err)
	}
	req := d.Panels["requests"].Result
	if len(req.Rows) == 0 {
		t.Fatal("no requests")
	}
	tr := TraceRequest{Table: "alb_logs", Time: col(t, req, 0, "time"), Client: col(t, req, 0, "client_ip")}
	c, err := e.Curl(ctx, tr)
	if err != nil {
		t.Fatal(err)
	}
	if c.Command != `curl -sS -i -g -A 'agent/5' 'https://ex.com:443/checkout'` {
		t.Fatalf("command %s", c.Command)
	}
	full, err := e.Trace(ctx, tr)
	if err != nil {
		t.Fatal(err)
	}
	if full.Curl == nil || full.Curl.Command != c.Command {
		t.Fatalf("trace's curl: %+v", full.Curl)
	}
	tr.Client = "10.9.9.9"
	if _, err := e.Curl(ctx, tr); err != ErrNotFound {
		t.Fatalf("unknown client: %v", err)
	}
}
