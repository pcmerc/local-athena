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
	ev, err := e.AddEvent(EventInput{Time: at, Label: hostile})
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
	if err := e.DeleteEvent("", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete a file event: %v", err)
	}
	if err := e.DeleteEvent(ev.ID, ""); err != nil {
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
	if _, err := e.AddEvent(EventInput{Time: time.Now(), Label: "x"}); err == nil {
		t.Fatal("added to a store it couldn't read")
	}
	if b, _ := os.ReadFile(store); string(b) != "{not json" {
		t.Fatalf("store overwritten: %q", b)
	}
	// Without a place to save, events can't be added.
	e2 := open(t, Options{Source: dir})
	if _, err := e2.AddEvent(EventInput{Time: time.Now(), Label: "x"}); err == nil || e2.Info().Events.Editable {
		t.Fatal("added with nowhere to save")
	}
}

func TestCleanEventNote(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		" \n\t \r\n":              "",
		"one line":                "one line",
		"\n\nfirst\r\nsecond  \n": "first\nsecond",
		"a\n\n\n\nb":              "a\n\nb",
		"tab\there":               "tab here",
		"esc\x1b[31m red\u202e":   "esc[31m red",
		"  indented\n    more":    "  indented\n    more",
		"para\u2028sep":           "para\nsep",
	} {
		if got, err := CleanEventNote(in); err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, s := range []string{strings.Repeat("x", MaxEventNote+1), strings.Repeat("x\n", maxNoteLines+1), "bad \xff"} {
		if _, err := CleanEventNote(s); !errors.Is(err, ErrEventNote) {
			t.Errorf("%.20q: %v", s, err)
		}
	}
	if got, err := CleanEventNote(strings.Repeat("é", MaxEventNote)); err != nil || len([]rune(got)) != MaxEventNote {
		t.Errorf("%d characters: %v", MaxEventNote, err)
	}
}

func TestEventNotes(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	store := filepath.Join(t.TempDir(), "events.json")
	e := open(t, Options{Source: dir, EventsPath: store})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 10, 10, 31, 0, 0, time.UTC)
	note := "Errors rose on /checkout after the deploy.\n\nRolled back at 10:40; <script>alert(1)</script> stays text."
	ev, err := e.AddEvent(EventInput{Time: at, Label: "Paged", Note: note + "\n\n"})
	if err != nil {
		t.Fatal(err)
	}
	if ev.Note != note || ev.Author != "" || ev.Edited != "" {
		t.Fatalf("added: %+v", ev)
	}
	// A teammate's note says who wrote it.
	mine, err := e.AddEvent(EventInput{Time: at.Add(time.Minute), Label: "Looked at the DB", Note: "Fine.", Author: " Dana\n"})
	if err != nil || mine.Author != "Dana" {
		t.Fatalf("teammate's: %+v, %v", mine, err)
	}

	// Editing changes the time, label and note, and says when.
	ed, err := e.EditEvent(ev.ID, EventInput{Time: at.Add(2 * time.Minute), Label: "Paged (sev2)", Note: "Shorter."})
	if err != nil || ed.Label != "Paged (sev2)" || ed.Note != "Shorter." || ed.Time != "2026-12-10T10:33:00Z" || ed.Edited == "" || ed.ID != ev.ID {
		t.Fatalf("edited: %+v, %v", ed, err)
	}
	// The same again changes nothing.
	if again, err := e.EditEvent(ev.ID, EventInput{Time: at.Add(2 * time.Minute), Label: "Paged (sev2)", Note: "Shorter."}); err != nil || again.Edited != ed.Edited {
		t.Fatalf("unchanged: %+v, %v", again, err)
	}
	// Someone else's can't be changed by a teammate, only by its author
	// and by whoever runs local-athena.
	if _, err := e.EditEvent(ev.ID, EventInput{Time: at, Label: "x", Author: "Dana"}); !errors.Is(err, ErrNotYours) {
		t.Fatalf("Dana edits the owner's: %v", err)
	}
	if err := e.DeleteEvent(ev.ID, "Dana"); !errors.Is(err, ErrNotYours) {
		t.Fatalf("Dana deletes the owner's: %v", err)
	}
	if x, err := e.EditEvent(mine.ID, EventInput{Time: at.Add(time.Minute), Label: "Looked at the DB", Note: "Fine, really.", Author: "Dana"}); err != nil || x.Author != "Dana" {
		t.Fatalf("Dana edits hers: %+v, %v", x, err)
	}
	if x, err := e.EditEvent(mine.ID, EventInput{Time: at.Add(time.Minute), Label: "Looked at the DB", Note: "Fine."}); err != nil || x.Author != "Dana" {
		t.Fatalf("the owner edits Dana's: %+v, %v", x, err)
	}
	// Bad input changes nothing.
	for _, in := range []EventInput{{Time: at, Label: ""}, {Time: at, Label: "x", Note: strings.Repeat("y", MaxEventNote+1)}, {Label: "x"}} {
		if _, err := e.EditEvent(ev.ID, in); err == nil {
			t.Errorf("%+v: no error", in)
		}
	}
	if _, err := e.EditEvent("nope", EventInput{Time: at, Label: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such event: %v", err)
	}

	// The SQL view has the notes and who wrote them.
	r, err := e.Query(ctx, "SELECT label, note, coalesce(author, '-') FROM events ORDER BY time", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Rows) != 2 || r.Rows[0][1] != "Fine." || r.Rows[0][2] != "Dana" || r.Rows[1][1] != "Shorter." || r.Rows[1][2] != "-" {
		t.Fatalf("events view: %v", r.Rows)
	}

	// Notes come back after a restart, edits and authors with them.
	e2 := open(t, Options{Source: dir, EventsPath: store})
	evs := e2.Events(time.Time{}, time.Time{}, 0)
	if len(evs) != 2 || evs[1].Note != "Shorter." || evs[1].Edited != ed.Edited || evs[0].Author != "Dana" {
		t.Fatalf("reopened: %+v", evs)
	}
	// A note edited badly by hand is left out, not the others.
	b, _ := os.ReadFile(store)
	os.WriteFile(store, []byte(strings.Replace(string(b), `"note": "Shorter."`, `"note": "`+strings.Repeat("z", MaxEventNote+1)+`"`, 1)), 0o600)
	e3 := open(t, Options{Source: dir, EventsPath: store})
	if evs := e3.Events(time.Time{}, time.Time{}, 0); len(evs) != 1 || evs[0].Author != "Dana" {
		t.Fatalf("bad note by hand: %+v", evs)
	}
}

// What another local-athena saves next to this one is neither lost nor
// overwritten: the abuse command notes a report while the web UI is open.
func TestEventsOfAnother(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), changeLine(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), "192.0.2.1", "curl/8", "10.0.0.1:80", "/", 200, 0.01))
	o := Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json")}
	labels := func(e *Engine) string {
		var out []string
		for _, ev := range e.Events(time.Time{}, time.Time{}, 0) {
			out = append(out, ev.Label)
		}
		return strings.Join(out, ", ")
	}
	at := func(n int) time.Time { return time.Date(2026, 12, 10, 10, n, 0, 0, time.UTC) }
	page, command := load(t, o), load(t, o)
	if _, err := page.AddEvent(EventInput{Time: at(1), Label: "one"}); err != nil {
		t.Fatal(err)
	}
	if _, err := command.AddEvent(EventInput{Time: at(2), Label: "two"}); err != nil {
		t.Fatal(err)
	}
	if _, err := page.AddEvent(EventInput{Time: at(3), Label: "three"}); err != nil {
		t.Fatal(err)
	}
	if got := labels(page); got != "one, two, three" {
		t.Errorf("the page has %s", got)
	}
	if _, err := command.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := labels(command); got != "one, two, three" {
		t.Errorf("after the next look at the logs the other has %s", got)
	}
	// One that can't be read any more isn't overwritten.
	if err := os.WriteFile(o.EventsPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := page.AddEvent(EventInput{Time: at(4), Label: "four"}); err == nil {
		t.Error("a broken file was overwritten")
	}
	if b, err := os.ReadFile(o.EventsPath); err != nil || string(b) != "{" {
		t.Errorf("%q %v", b, err)
	}
}
