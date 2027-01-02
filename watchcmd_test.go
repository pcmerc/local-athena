package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestCheckWatch(t *testing.T) {
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, []byte("/quimby/17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(c *cli) error {
		t.Helper()
		f, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		c.watch = true
		if c.format == "" {
			c.format = "table"
		}
		return checkWatch(c, f)
	}
	for name, c := range map[string]cli{
		"list":      {},
		"as JSON":   {format: "json"},
		"asked for": {watchDo: "add"},
		"given":     {watchDo: "add", recordPath: " /quimby/17 ", recordNote: "ticket 4711"},
		"-":         {watchDo: "add", recordPath: "-"},
		"remove":    {watchDo: "remove", recordNumber: 3},
	} {
		if err := check(&c); err != nil || c.watchDo == "add" && c.recordPath != "/quimby/17" {
			t.Errorf("%s: %q, %v", name, c.recordPath, err)
		}
	}
	for name, c := range map[string]cli{
		"a path to list":   {recordPath: "/quimby"},
		"a path to remove": {watchDo: "remove", recordPath: "/quimby", recordNumber: 1},
		"a number to add":  {watchDo: "add", recordNumber: 1},
		"no number":        {watchDo: "remove"},
		"everything":       {watchDo: "add", recordPath: "/"},
		"a pattern":        {watchDo: "add", recordPath: "/quimby/{hidden}"},
		"a long note":      {watchDo: "add", recordPath: "/quimby", recordNote: strings.Repeat("n", 201)},
		"csv":              {format: "csv"},
		"follow":           {follow: true},
		"alerts":           {alerts: alertFlags{engine.AlertRule{}}},
	} {
		if err := check(&c); err == nil || strings.Contains(err.Error(), "quimby") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if checkTeam(cli{watch: true, teamAddr: ":8643"}) == nil || checkAsk(cli{watch: true, ask: true}) == nil || checkRedactAndCost(cli{watch: true, redact: true}) == nil {
		t.Error("--team, --ask or --redact taken with watch")
	}
}

// Records are added without reading a log, opened --watched and check find
// them, and no path is left behind.
func TestWatchCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	log := `203.0.113.9 - - [10/Dec/2026:10:00:00 +0000] "GET /quimby/17/labs HTTP/1.1" 200 5 "-" "-"` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(mode string, args ...string) (string, error) {
		t.Helper()
		return stdout(t, func() error { return runMain(append(args, "--cache-dir", cache), mode) })
	}
	ok := func(mode string, args ...string) string {
		t.Helper()
		out, err := run(mode, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	if out := ok("watch", dir); out != "No record is watched. Add one with local-athena watch add.\n" {
		t.Errorf("none: %q", out)
	}
	if out := ok("watch", "add", dir, "--path", "/quimby/17", "--note", "ticket 4711"); !strings.HasPrefix(out, "It is watched, as record 1.") || strings.Contains(out, "quimby") {
		t.Errorf("add: %q", out)
	}
	if out := ok("watch", "add", dir, "--path", "/Quimby/17/"); out != "It was watched already, as record 1.\n" {
		t.Errorf("again: %q", out)
	}
	if dbs, err := filepath.Glob(filepath.Join(cache, "db", "*")); err != nil || len(dbs) != 0 {
		t.Errorf("it read logs: %v, %v", dbs, err)
	}
	if out := ok("watch", dir); !strings.Contains(out, "│ ticket 4711 │") {
		t.Errorf("list: %s", out)
	}
	if out := ok("opened", dir, "--watched", "1"); !strings.Contains(out, "asked for watched record 1 in 1 request") || !strings.Contains(out, "203.0.113.9") {
		t.Errorf("opened: %s", out)
	}
	if out, err := run("check", dir, "--alert", "watched"); err == nil || !strings.Contains(out, "record 1, by someone at 203.0.113.9 (1 request)") || strings.Contains(out, "quimby") {
		t.Errorf("check: %v\n%s", err, out)
	}
	var v struct {
		Records []engine.WatchedRecord
		Hidden  bool
	}
	hide := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(hide, []byte("/quimby/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(ok("watch", dir, "--format", "json", "--hide-paths", hide)), &v); err != nil || len(v.Records) != 1 || v.Records[0].Note != "ticket 4711" || !v.Hidden {
		t.Errorf("JSON: %+v, %v", v, err)
	}
	if err := filepath.WalkDir(filepath.Join(cache, "events"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if strings.Contains(strings.ToLower(string(b)), "quimby") {
			t.Errorf("%s has the path", p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out := ok("watch", "remove", dir, "--number", "1"); out != "Record 1 isn't watched any more.\n" {
		t.Errorf("remove: %q", out)
	}
	for _, args := range [][]string{{"remove", dir, "--number", "1"}, {filepath.Join(dir, "nosuch")}, {"add", dir, "--path", "/"}} {
		if out, err := run("watch", args...); err == nil {
			t.Errorf("%v: %q", args, out)
		}
	}
}
