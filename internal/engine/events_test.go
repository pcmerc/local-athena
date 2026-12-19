package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseEventTimeAndLabel(t *testing.T) {
	want := time.Date(2026, 12, 15, 14, 5, 0, 0, time.UTC)
	for _, s := range []string{"2026-12-15T14:05:00Z", "2026-12-15T15:05:00+01:00", "2026-12-15T14:05Z", "2026-12-15 14:05", "2026-12-15T14:05", " 2026-12-15 14:05:00 "} {
		if got, err := ParseEventTime(s); err != nil || !got.Equal(want) {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "yesterday", "2026-12-15", "1969-12-31T23:59:00Z", "2200-01-01T00:00:00Z", "2026-13-01T00:00Z"} {
		if _, err := ParseEventTime(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
	if got, err := CleanEventLabel("  Deploy\tv1.4.2\r\n<b>&</b>\x1b[31m "); err != nil || got != "Deploy v1.4.2 <b>&</b> [31m" {
		t.Errorf("label: %q %v", got, err)
	}
	if got, _ := CleanEventLabel("Deploy \u202egpj.exe\u202c ok"); got != "Deploy gpj.exe ok" {
		t.Errorf("bidi: %q", got)
	}
	for _, s := range []string{"", " \n\t", strings.Repeat("x", MaxEventLabel+1), "bad \xff utf-8"} {
		if _, err := CleanEventLabel(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
	if _, err := CleanEventLabel(strings.Repeat("é", MaxEventLabel)); err != nil {
		t.Errorf("%d characters: %v", MaxEventLabel, err)
	}
}

func TestReadEventsFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "deploys.csv")
	os.WriteFile(p, []byte("time,label\n# deploys from CI\n2026-12-15T14:05Z,Deploy v1.4.2\n\n2026-12-15 13:00,\"Config change: timeouts, retries\"\n2026-12-15 15:00,Rollback, to v1.4.1\n"), 0o644)
	evs, err := ReadEventsFile(p)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, ev := range evs {
		got = append(got, ev.Time+" "+ev.Label+" "+ev.Source)
	}
	want := "2026-12-15T14:05:00Z Deploy v1.4.2 deploys.csv|2026-12-15T13:00:00Z Config change: timeouts, retries deploys.csv|2026-12-15T15:00:00Z Rollback, to v1.4.1 deploys.csv"
	if strings.Join(got, "|") != want {
		t.Fatalf("events:\n%s\nwant\n%s", strings.Join(got, "|"), want)
	}
	os.WriteFile(p, []byte("2026-12-15T14:05Z,ok\nsoon,not a time\n"), 0o644)
	if _, err := ReadEventsFile(p); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("bad time: %v", err)
	}
	os.WriteFile(p, []byte("2026-12-15T14:05Z\n"), 0o644)
	if _, err := ReadEventsFile(p); !errors.Is(err, ErrEventLabel) {
		t.Fatalf("no label: %v", err)
	}
}

func TestEvents(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	dir := t.TempDir()
	file := filepath.Join(dir, "deploys.csv")
	os.WriteFile(file, []byte("2026-12-10T10:20Z,Deploy v1.4.2\n2026-12-01T00:00Z,Long ago\n"), 0o644)
	store := filepath.Join(dir, "saved", "events.json")
	e.opts.EventFiles, e.opts.EventsPath = []string{file}, store
	e.loadUIEvents()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if info := e.Info().Events; !info.Editable || info.Error != "" || len(info.Files) != 1 || info.Files[0] != "deploys.csv" {
		t.Fatalf("info: %+v", info)
	}
	gen := e.Status().Generation

	// Added in the UI: saved for its owner only, a new generation, and in
	// the SQL view, hostile label and all.
	hostile := "Paged x'); DROP TABLE alb_logs; -- <img src=x onerror=alert(1)>"
	at := time.Date(2026, 12, 10, 10, 31, 30, 500, time.UTC)
	ev, err := e.AddEvent(at, hostile)
	if err != nil {
		t.Fatal(err)
	}
	if ev.ID == "" || ev.Time != "2026-12-10T10:31:30Z" || ev.Label != hostile || ev.Source != "" {
		t.Fatalf("added: %+v", ev)
	}
	// Windows has no Unix permission bits: there the file is private by
	// living in the user's own profile folder.
	if st, err := os.Stat(store); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("saved file: %v %v", st, err)
	}
	if g := e.Status().Generation; g != gen+1 {
		t.Fatalf("generation %d after adding, was %d", g, gen)
	}
	r, err := e.Query(ctx, "SELECT time, label, coalesce(source, '-') FROM events ORDER BY time", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Rows) != 3 || r.Rows[2][1] != hostile || r.Rows[1][2] != "deploys.csv" || r.Rows[2][2] != "-" {
		t.Fatalf("events view: %v", r.Rows)
	}
	if got := one(t, e, "SELECT count(*) FROM alb_logs"); got[0] == int64(0) {
		t.Fatal("alb_logs emptied")
	}

	// The dashboard has the events in its range, in time order.
	d, err := e.Dashboard(ctx, DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Events) != 2 || d.Events[0].Label != "Deploy v1.4.2" || d.Events[1].ID != ev.ID {
		t.Fatalf("dashboard events: %+v", d.Events)
	}

	// Saved events come back after a restart.
	e2 := open(t, Options{Source: e.opts.Source, EventsPath: store})
	if evs := e2.Events(time.Time{}, time.Time{}, 0); len(evs) != 1 || evs[0].ID != ev.ID || evs[0].Label != hostile {
		t.Fatalf("reopened: %+v", evs)
	}

	// Events from a file can't be deleted; added ones can.
	if err := e.DeleteEvent(""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete a file event: %v", err)
	}
	if err := e.DeleteEvent(ev.ID); err != nil {
		t.Fatal(err)
	}
	if evs := e.Events(time.Time{}, time.Time{}, 0); len(evs) != 2 {
		t.Fatalf("after delete: %+v", evs)
	}

	// The events file is read again on every load.
	os.WriteFile(file, []byte("2026-12-10T10:20Z,Deploy v1.4.2\n2026-12-10T10:40Z,Deploy v1.4.3\n"), 0o644)
	gen = e.Status().Generation
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if evs := e.Events(time.Time{}, time.Time{}, 0); len(evs) != 2 || evs[1].Label != "Deploy v1.4.3" || e.Status().Generation <= gen {
		t.Fatalf("file read again: %+v, generation %d", evs, e.Status().Generation)
	}
	// A broken file keeps the events read from it before, and says why.
	os.WriteFile(file, []byte("not a time,oops\n"), 0o644)
	e.Load(ctx)
	if evs := e.Events(time.Time{}, time.Time{}, 0); len(evs) != 2 || !strings.Contains(e.Info().Events.Error, "line 1") {
		t.Fatalf("broken file: %+v %q", evs, e.Info().Events.Error)
	}

	// No events at all: no view.
	os.WriteFile(file, nil, 0o644)
	e.Load(ctx)
	if _, err := e.Query(ctx, "SELECT * FROM events", 1, ""); err == nil {
		t.Fatal("the events view is still there with no events")
	}
}

// A saved-events file that can't be read is never overwritten.
func TestEventsCorruptStore(t *testing.T) {
	store := filepath.Join(t.TempDir(), "events.json")
	os.WriteFile(store, []byte("{not json"), 0o600)
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	e := open(t, Options{Source: dir, EventsPath: store})
	if info := e.Info().Events; info.Editable || !strings.Contains(info.Error, "can't read the saved events") {
		t.Fatalf("info: %+v", info)
	}
	if _, err := e.AddEvent(time.Now(), "x"); err == nil {
		t.Fatal("added to a store it couldn't read")
	}
	if b, _ := os.ReadFile(store); string(b) != "{not json" {
		t.Fatalf("store overwritten: %q", b)
	}
	// Without a place to save, events can't be added.
	e2 := open(t, Options{Source: dir})
	if _, err := e2.AddEvent(time.Now(), "x"); err == nil || e2.Info().Events.Editable {
		t.Fatal("added with nowhere to save")
	}
}
