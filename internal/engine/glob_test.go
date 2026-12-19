package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// File names with glob characters are read as the one file they name:
// DuckDB's readers take a path as a glob, so "1*.log" would also read
// 10.log and 11.log, and every row would be counted again.
func TestGlobCharactersInNames(t *testing.T) {
	names := map[string]int{"10.log": 2, "11.log": 3, "x[1].log": 4, "x1.log": 5}
	if runtime.GOOS != "windows" {
		names["1*.log"] = 1
		names["a?.log"] = 6
		names["ab.log"] = 7
		names[`b\*.log`] = 8 // skipped: DuckDB can't name it
	}
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	// DuckDB reads a pattern that matches nothing as the path it is, so a
	// folder named like a glob hid the problem; both kinds are tried.
	for _, c := range []struct {
		lazy   bool
		folder string
	}{{false, "logs"}, {true, "logs"}, {false, "logs[1]"}, {true, "logs[1]"}} {
		lazy := c.lazy
		dir := filepath.Join(t.TempDir(), c.folder)
		want := 0
		write := func(globs bool) {
			for name, n := range names {
				if strings.ContainsAny(name, "*?[") != globs {
					continue
				}
				var lines []string
				for i := 0; i < n; i++ {
					lines = append(lines, albLine(at.Add(time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/"+name, 0.01))
				}
				writePlain(t, filepath.Join(dir, name), lines...)
				if name != `b\*.log` {
					want += n
				}
			}
		}
		o := Options{Source: dir, Table: "alb_logs", Lazy: lazy}
		if !lazy {
			o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
		}
		// The plain names first, then the others in a later load, the way
		// new files arrive: each is read on its own then.
		write(false)
		e := open(t, o)
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		write(true)
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := one(t, e, "SELECT count(*) FROM alb_logs"); fmt.Sprint(got[0]) != fmt.Sprint(want) {
			t.Errorf("%+v: %v rows, want %d", c, got[0], want)
		}
		for name, n := range names {
			if name == `b\*.log` {
				continue
			}
			q := fmt.Sprintf("SELECT count(*) FROM alb_logs WHERE suffix(source_file, %s) AND suffix(request_url, %s)",
				quoted("/"+name), quoted("/"+name))
			if got := one(t, e, q); fmt.Sprint(got[0]) != fmt.Sprint(n) {
				t.Errorf("%+v: %s has %v rows, want %d", c, name, got[0], n)
			}
		}
		if runtime.GOOS != "windows" {
			if got := skippedNames(st); len(got) != 1 || got[0] != `b\*.log` {
				t.Errorf("%+v: skipped %v, want b\\*.log", c, got)
			}
		}
	}
}
