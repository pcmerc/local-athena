package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestUnsealNotes(t *testing.T) {
	logs := t.TempDir()
	writeGz(t, filepath.Join(logs, "a.log.gz"), albLine(time.Now().Add(-time.Minute), 200, "10.0.0.1:80", "/", 0.01))
	dir := t.TempDir()
	r, _ := ParseAlertRule("5xx>2%")
	keys, err := sealed.NewKeys([]string{strings.Repeat("o", 32), testKey}, "events")
	if err != nil {
		t.Fatal(err)
	}
	plain := Options{Source: logs, Alerts: []AlertRule{r}, EventsPath: filepath.Join(dir, "x.json"), SilencesPath: filepath.Join(dir, "x.silences.json")}
	enc := plain
	enc.EventsKey, enc.EventsPath, enc.SilencesPath = keys[1], filepath.Join(dir, "x.sealed"), filepath.Join(dir, "x.silences.sealed")
	run := func(o Options, fn func(*Engine)) {
		t.Helper()
		e := open(t, o)
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		fn(e)
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
	}
	add := func(label string) func(e *Engine) {
		return func(e *Engine) {
			t.Helper()
			if _, err := e.AddEvent(EventInput{Time: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Label: label, Author: "ann"}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.AddSilence(SilenceInput{For: time.Hour, Note: label}); err != nil {
				t.Fatal(err)
			}
		}
	}
	unseal := func(what string, ks sealed.Keys, look bool, want string) {
		t.Helper()
		var got []string
		for _, p := range []string{enc.EventsPath, enc.SilencesPath} {
			u, err := UnsealNotes(p, ks, look, time.Now())
			switch {
			case err != nil:
				t.Fatalf("%s: %v", what, err)
			case u.Done == 1:
				got = append(got, "done")
			case u.Locked == 1:
				got = append(got, "locked")
			case len(u.Left) == 1:
				got = append(got, u.Left[0][strings.Index(u.Left[0], ".sealed"):])
			default:
				got = append(got, "none")
			}
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%s: %s, want %s", what, s, want)
		}
	}
	check := func(what string, labels ...string) {
		t.Helper()
		run(plain, func(e *Engine) {
			var a, b []string
			for _, ev := range e.Events(time.Time{}, time.Time{}, 0) {
				a = append(a, ev.Label)
			}
			for _, s := range e.Silences() {
				b = append(b, s.Note)
			}
			slices.Sort(a)
			slices.Sort(b)
			if !slices.Equal(a, labels) || !slices.Equal(b, labels) {
				t.Errorf("%s: %v and %v, want %v", what, a, b, labels)
			}
		})
	}

	unseal("nothing there", keys, false, "none, none")
	run(enc, add("a"))
	copies := map[string][]byte{}
	for _, p := range []string{enc.EventsPath, enc.SilencesPath} {
		if copies[p], err = os.ReadFile(p); err != nil {
			t.Fatal(err)
		}
	}
	unseal("another key", keys[:1], false, "locked, locked")
	unseal("a look", keys, true, "done, done")
	check("a look")
	unseal("decrypted", keys, false, "done, done")
	unseal("again", keys, false, "none, none")
	check("decrypted", "a")

	// Cut short before the encrypted ones went, or both there with others.
	for p, b := range copies {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run(enc, add("b"))
	run(plain, add("c"))
	unseal("both there", keys, false, "done, done")
	check("both there", "a", "b", "c")

	// One that somebody broke isn't written over.
	run(enc, add("d"))
	if err := os.WriteFile(plain.EventsPath, []byte(`{"events": [{"id": "x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unseal("a broken one there", keys, false, ".sealed: x.json has some already, and there is an entry in it that can't be read; correct or remove that, and start again, done")
	if b, err := os.ReadFile(plain.EventsPath); err != nil || !strings.Contains(string(b), `"x"`) {
		t.Errorf("the broken one: %q %v", b, err)
	}
	run(enc, func(e *Engine) {
		if evs := e.Events(time.Time{}, time.Time{}, 0); len(evs) != 1 || evs[0].Label != "d" {
			t.Errorf("what was left: %+v", evs)
		}
	})
	if err := os.WriteFile(enc.EventsPath, []byte("LA"), 0o600); err != nil {
		t.Fatal(err)
	}
	unseal("damaged", keys, false, "locked, none")
}

// Of two block lists the one that was kept last stays.
func TestUnsealBlocklist(t *testing.T) {
	keys, err := sealed.NewKeys([]string{testKey}, "events")
	if err != nil {
		t.Fatal(err)
	}
	early, late := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	list := func(addr string, at time.Time) *keptList {
		l, err := parseBlocked(addr)
		if err != nil {
			t.Fatal(err)
		}
		return keepList(l, nil, at, at)
	}
	for _, c := range []struct {
		what  string
		plain *keptList
		at    time.Time // of the encrypted one, of 203.0.113.1
		want  string
	}{
		{"none there", nil, early, "203.0.113.1/32"},
		{"an older one there", list("203.0.113.2", early), late, "203.0.113.1/32"},
		{"a newer one there", list("203.0.113.2", late), early, "203.0.113.2/32"},
	} {
		dir := t.TempDir()
		plain, enc := filepath.Join(dir, "x.blocklist.json"), filepath.Join(dir, "x.blocklist.sealed")
		if c.plain != nil {
			if err := saveBlocked(plain, c.plain, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := saveBlocked(enc, list("203.0.113.1", c.at), keys[0]); err != nil {
			t.Fatal(err)
		}
		if u, err := UnsealNotes(enc, keys, false, late); err != nil || u.Done != 1 {
			t.Errorf("%s: %+v, %v", c.what, u, err)
		}
		if l, err := readBlocked(plain, nil); err != nil || len(l.Addresses) != 1 || l.Addresses[0].Address != c.want || stampOf(enc) != nil {
			t.Errorf("%s: %+v, %v", c.what, l, err)
		}
	}
}
