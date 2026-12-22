package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestReplayRequest(t *testing.T) {
	base := cli{replayBase: "https://staging.example.com", replayMethods: "GET,HEAD", replayMax: 20000}
	r, err := replayRequest(base)
	if err != nil || r.Last != 3600 || r.Methods != nil || r.From != "" {
		t.Fatalf("defaults: %+v %v", r, err)
	}
	c := base
	c.replayLast, c.replayMethods = "15m", "get, post"
	c.replayFilter = listFlag{"path=/orders/{n}", "STATUS=5xx"}
	if r, err = replayRequest(c); err != nil || r.Last != 900 || strings.Join(r.Methods, ",") != "get,post" ||
		r.Filter.Path != "/orders/{n}" || r.Filter.Status != "5xx" {
		t.Fatalf("flags: %+v %v", r, err)
	}
	c = base
	c.replayFrom, c.replayTo = "2026-12-10T14:00Z", "2026-12-10T15:00Z"
	if r, err = replayRequest(c); err != nil || r.Last != 0 || r.From != c.replayFrom {
		t.Fatalf("from/to: %+v %v", r, err)
	}
	for name, f := range map[string]func(*cli){
		"long":    func(c *cli) { c.replayLast = "25h" },
		"no last": func(c *cli) { c.replayLast = "soon" },
		"max":     func(c *cli) { c.replayMax = 0 },
		"key":     func(c *cli) { c.replayFilter = listFlag{"colour=red"} },
		"twice":   func(c *cli) { c.replayFilter = listFlag{"status=5xx", "status=4xx"} },
		"no =":    func(c *cli) { c.replayFilter = listFlag{"status"} },
		"empty":   func(c *cli) { c.replayFilter = listFlag{"status="} },
	} {
		c := base
		f(&c)
		if _, err := replayRequest(c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCheckReplay(t *testing.T) {
	ok := cli{replay: true, replayBase: "https://staging.example.com", replayMethods: "GET,HEAD", replayMax: 100, replayOut: "x.js"}
	if err := checkReplay(ok); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*cli){
		"no base":   func(c *cli) { c.replayBase = "" },
		"password":  func(c *cli) { c.replayBase = "https://u:p@example.com" },
		"both":      func(c *cli) { c.replayLast, c.replayFrom, c.replayTo = "1h", "2026-12-10T14:00Z", "2026-12-10T15:00Z" },
		"from only": func(c *cli) { c.replayFrom = "2026-12-10T14:00Z" },
		"tables":    func(c *cli) { c.tablesOnly = "alb_logs,web_logs" },
		"follow":    func(c *cli) { c.follow = true },
		"digest":    func(c *cli) { c.digest = "09:00" },
	} {
		c := ok
		f(&c)
		if err := checkReplay(c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if checkTeam(cli{replay: true, teamAddr: ":8643"}) == nil || checkAsk(cli{replay: true, ask: true}) == nil {
		t.Error("--team or --ask taken with replay")
	}
}

func TestTestLength(t *testing.T) {
	for sec, want := range map[int]string{3600: "1-hour", 7200: "2-hour", 900: "15-minute", 5400: "90-minute", 50: "50-second", 60: "1-minute"} {
		if got := testLength(sec); got != want {
			t.Errorf("%d: %s, want %s", sec, got, want)
		}
	}
}

// TestReplayCommand runs local-athena replay over sample logs.
func TestReplayCommand(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, FilesPerDay: 2}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "load.js")
	args := []string{dir, "--cache-dir", t.TempDir(), "--base", "https://staging.example.com/", "--last", "2h", "--out", out, "--filter", "status=abc"}
	if err := runMain(args, "replay"); err == nil || !strings.Contains(err.Error(), "status filter") {
		t.Fatalf("a bad status: %v", err)
	}
	args[len(args)-1] = "status=200"
	if err := runMain(args, "replay"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"k6 run load.js", `const DEFAULT_BASE_URL = "https://staging.example.com";`, `executor: "ramping-arrival-rate"`, "Filtered as the dashboard was: status=200", `const STEP = "1m";`} {
		if !strings.Contains(s, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	if fi, err := os.Stat(out); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the script's mode: %v %v", fi.Mode(), err)
	}

	// The same range as vegeta's targets: a JSON object a line.
	vout := filepath.Join(t.TempDir(), "load.json")
	args = []string{dir, "--cache-dir", t.TempDir(), "--base", "https://staging.example.com/", "--last", "2h", "--out", vout, "--filter", "status=200", "--tool", "vegeta"}
	if err := runMain(args, "replay"); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(vout)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var first struct{ Method, URL string }
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first.Method == "" || !strings.HasPrefix(first.URL, "https://staging.example.com/") {
		t.Errorf("first target %q: %+v %v", lines[0], first, err)
	}
	if fi, err := os.Stat(vout); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the targets' mode: %v %v", fi.Mode(), err)
	}
	args[len(args)-1] = "jmeter"
	if err := runMain(args, "replay"); err == nil || !strings.Contains(err.Error(), "give k6 or vegeta") {
		t.Errorf("--tool jmeter: %v", err)
	}
}
