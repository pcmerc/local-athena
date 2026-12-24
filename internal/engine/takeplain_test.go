package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestTakePlain(t *testing.T) {
	logs := t.TempDir()
	writeGz(t, filepath.Join(logs, "a.log.gz"), albLine(time.Now().Add(-time.Minute), 200, "10.0.0.1:80", "/", 0.01))
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r, _ := ParseAlertRule("5xx>2%")
	key, err := sealed.NewKey(testKey, "events")
	if err != nil {
		t.Fatal(err)
	}
	plain := Options{Source: logs, Alerts: []AlertRule{r}, EventsPath: filepath.Join(dir, "x.json"), SilencesPath: filepath.Join(dir, "x.silences.json")}
	enc := plain
	enc.EventsKey, enc.EventsWere, enc.SilencesWere = key, plain.EventsPath, plain.SilencesPath
	enc.EventsPath, enc.SilencesPath = filepath.Join(dir, "x.sealed"), filepath.Join(dir, "x.silences.sealed")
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
	add := func(e *Engine, label string) Event {
		t.Helper()
		ev, err := e.AddEvent(EventInput{Time: at, Label: label, Note: "MRN-4471", Author: "ann"})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	labels := func(e *Engine) string {
		var out []string
		for _, ev := range e.Events(time.Time{}, time.Time{}, 0) {
			out = append(out, ev.Label+"/"+ev.Note+"/"+ev.Author)
		}
		return strings.Join(out, " ")
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	run(enc, func(e *Engine) {
		if got := e.TakenOver(); got != (TakenOver{}) {
			t.Errorf("nothing there: %+v", got)
		}
		add(e, "sealed")
	})
	run(plain, func(e *Engine) {
		add(e, "plain")
		if _, err := e.AddSilence(SilenceInput{For: time.Hour, Note: "MRN-4471"}); err != nil {
			t.Fatal(err)
		}
	})

	// A command only reads them.
	look := enc
	look.LeavePlain = true
	run(look, func(e *Engine) {
		if labels(e) != "sealed/MRN-4471/ann plain/MRN-4471/ann" || len(e.Silences()) != 1 {
			t.Errorf("only read: %s, %d silences", labels(e), len(e.Silences()))
		}
		if got := e.TakenOver(); got != (TakenOver{}) {
			t.Errorf("only read: %+v", got)
		}
	})
	if !exists(plain.EventsPath) || !exists(plain.SilencesPath) {
		t.Fatal("a run that was to leave them deleted the plain files")
	}

	copied, err := os.ReadFile(plain.EventsPath)
	if err != nil {
		t.Fatal(err)
	}
	run(enc, func(e *Engine) {
		if got := e.TakenOver(); got != (TakenOver{Events: 1, Silences: 1}) {
			t.Errorf("taken over: %+v", got)
		}
		if labels(e) != "sealed/MRN-4471/ann plain/MRN-4471/ann" || len(e.Silences()) != 1 {
			t.Errorf("taken over: %s, %d silences", labels(e), len(e.Silences()))
		}
	})
	if exists(plain.EventsPath) || exists(plain.SilencesPath) {
		t.Error("the plain files are still there")
	}
	noPlain(t, dir, "MRN-4471")

	// One that ended before it deleted the plain file: nothing comes twice.
	if err := os.WriteFile(plain.EventsPath, copied, 0o600); err != nil {
		t.Fatal(err)
	}
	run(enc, func(e *Engine) {
		if got := e.TakenOver(); got != (TakenOver{}) || labels(e) != "sealed/MRN-4471/ann plain/MRN-4471/ann" {
			t.Errorf("again: %+v %s", got, labels(e))
		}
	})
	if exists(plain.EventsPath) {
		t.Error("the plain file is still there")
	}

	// One changed since by a run without the key: both versions are kept,
	// and each can be deleted by itself. The same if that run ends early.
	edited := bytes.Replace(copied, []byte("MRN-4471"), []byte("later"), 1)
	for i := range 2 {
		if err := os.WriteFile(plain.EventsPath, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		run(enc, func(e *Engine) {
			if got := e.TakenOver(); got != (TakenOver{Events: 1 - i}) || labels(e) != "sealed/MRN-4471/ann plain/MRN-4471/ann plain/later/ann" {
				t.Errorf("changed, run %d: %+v %s", i, got, labels(e))
			}
			ids := map[string]bool{}
			for _, ev := range e.Events(time.Time{}, time.Time{}, 0) {
				ids[ev.ID] = true
			}
			if len(ids) != 3 {
				t.Errorf("changed, run %d: %d IDs for 3 events", i, len(ids))
			}
		})
	}
	run(enc, func(e *Engine) {
		for _, ev := range e.Events(time.Time{}, time.Time{}, 0) {
			if ev.Note == "later" {
				if err := e.DeleteEvent(ev.ID, ""); err != nil {
					t.Error(err)
				}
			}
		}
	})

	// What can't be taken over whole stays, and the run says so.
	many := eventStore{Kind: eventsFileLabel}
	for i := range MaxEvents {
		many.Events = append(many.Events, newEvent(at.Add(time.Duration(i)*time.Second), "e", strings.Repeat("a", 1+i%60)+time.Duration(i).String(), ""))
	}
	tooMany, _ := json.Marshal(many)
	for name, text := range map[string]string{
		"not JSON":    "{",
		"a bad entry": `{"events":[{"id":"q1","time":"2026-12-01T10:00:00Z","label":"ok"},{"id":"q2","time":"noon","label":"x"}]}`,
		"too many":    string(tooMany),
	} {
		if err := os.WriteFile(plain.EventsPath, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		run(enc, func(e *Engine) {
			if got := e.TakenOver(); got.Events != 0 || !strings.Contains(got.Problem, "stays in plain text") {
				t.Errorf("%s: %+v", name, got)
			}
			if labels(e) != "sealed/MRN-4471/ann plain/MRN-4471/ann" {
				t.Errorf("%s: %s", name, labels(e))
			}
		})
		if b, err := os.ReadFile(plain.EventsPath); err != nil || string(b) != text {
			t.Errorf("%s: the plain file changed: %v", name, err)
		}
	}

	// With another key the sealed file can't be read: nothing is touched.
	other := enc
	other.EventsKey, _ = sealed.NewKey("another key, also thirty-two characters long", "events")
	was, _ := os.ReadFile(enc.EventsPath)
	if err := os.WriteFile(plain.EventsPath, copied, 0o600); err != nil {
		t.Fatal(err)
	}
	run(other, func(e *Engine) {
		if got := e.TakenOver(); got.Events != 0 || got.Problem == "" {
			t.Errorf("another key: %+v", got)
		}
	})
	if now, _ := os.ReadFile(enc.EventsPath); string(now) != string(was) || !exists(plain.EventsPath) {
		t.Error("another key changed the files")
	}
}
