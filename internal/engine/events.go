package engine

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/plainfile"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// Event is a moment marked on the dashboard's charts: a deploy, a config
// change, the time someone was paged. One added in the UI can carry a
// note: what was seen, what was tried, in as many lines as it takes (a
// timeline note), shown with it on the charts and in reports.
type Event struct {
	// ID names an event added in the UI, for editing or deleting it;
	// events from a file have none and are read-only.
	ID    string `json:"id,omitempty"`
	Time  string `json:"time"` // RFC 3339, UTC
	Label string `json:"label"`
	// Source is the events file's name, or "" for one added in the UI.
	Source string `json:"source,omitempty"`
	// Note is the longer text, if any: plain text, lines kept.
	Note string `json:"note,omitempty"`
	// Author is who added it: "" for whoever runs local-athena, or the
	// name a teammate's link was made for.
	Author string `json:"author,omitempty"`
	// Reported is the address an abuse report was sent about, if this is
	// the note of that (see abusemail), or several with a space between,
	// and ReportedTo is who it was sent to, if that is known.
	Reported   string `json:"reported,omitempty"`
	ReportedTo string `json:"reported_to,omitempty"`
	// Edited is when it was last changed, if it was (RFC 3339, UTC).
	Edited string `json:"edited,omitempty"`

	t time.Time
}

// Limits on events, which come from people and files, not logs.
const (
	MaxEventLabel   = 200     // characters
	MaxEventNote    = 4000    // characters
	maxNoteLines    = 100     // lines in a note
	MaxAuthor       = 64      // characters in an author's name
	MaxEvents       = 1000    // added in the UI
	maxFileEvents   = 10000   // in all the --events files together
	maxEventsFile   = 1 << 20 // bytes in one file
	eventsViewName  = "events"
	maxDashEvents   = 200 // in one dashboard response
	eventsFileLabel = "local-athena events"
)

var (
	ErrEventTime  = errors.New("give the event's time as 2026-12-15T14:05:00Z (UTC), between 1970 and 2200")
	ErrEventLabel = fmt.Errorf("give the event a label of 1 to %d characters", MaxEventLabel)
	ErrEventNote  = fmt.Errorf("a note is at most %d characters on %d lines", MaxEventNote, maxNoteLines)
	// ErrNotYours is for a change to an event someone else added.
	ErrNotYours = errors.New("only the person who added it, or whoever runs local-athena, can change or delete it")
)

// ParseEventTime reads a time in UTC: RFC 3339, or without a zone (taken as
// UTC) to the minute or second, with a T or a space.
func ParseEventTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02T15:04Z", "2006-01-02 15:04Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			if t.Year() < 1970 || t.Year() >= 2200 {
				break
			}
			return t, nil
		}
	}
	return time.Time{}, ErrEventTime
}

// CleanEventLabel trims a label and turns control characters (newlines,
// tabs, escapes) into spaces, so it is one line of plain text. Bidi controls
// go too: they can make a label show something other than what it says.
func CleanEventLabel(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrEventLabel
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
	}), " ")
	if s == "" || utf8.RuneCountInString(s) > MaxEventLabel {
		return "", ErrEventLabel
	}
	return s, nil
}

// CleanEventNote tidies a note: lines kept (any line break becomes \n),
// tabs as spaces, other control characters and bidi controls dropped,
// spaces at the ends of lines and blank lines at its ends trimmed, and no
// more than one blank line in a row. "" is no note.
func CleanEventNote(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrEventNote
	}
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n", "\t", " ").Replace(s)
	var lines []string
	blank := 0
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRightFunc(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
				return -1
			}
			return r
		}, line), unicode.IsSpace)
		if line == "" {
			if blank++; blank > 1 || len(lines) == 0 {
				continue
			}
		} else {
			blank = 0
		}
		lines = append(lines, line)
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	s = strings.Join(lines, "\n")
	if utf8.RuneCountInString(s) > MaxEventNote || len(lines) > maxNoteLines {
		return "", ErrEventNote
	}
	return s, nil
}

// cleanAuthor is a name as one short line, or "" if it isn't one.
func cleanAuthor(s string) string {
	s, err := CleanEventLabel(s)
	if err != nil || utf8.RuneCountInString(s) > MaxAuthor {
		return ""
	}
	return s
}

func newEvent(t time.Time, label, id, source string) Event {
	return Event{ID: id, Time: t.UTC().Format(time.RFC3339), Label: label, Source: source, t: t.UTC()}
}

// ReadEventsFile reads events from CSV: one per line, the time and then the
// label ("2026-12-15T14:05Z,Deploy v1.4.2"). A first line that names the
// columns, blank lines and lines starting with # are skipped; a label with
// a comma can be quoted, or just left unquoted after the time.
func ReadEventsFile(path string) ([]Event, error) {
	f, err := plainfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxEventsFile {
		return nil, fmt.Errorf("%s: larger than %d KB; events files are meant to be short", path, maxEventsFile>>10)
	}
	r := csv.NewReader(io.LimitReader(f, maxEventsFile))
	r.Comment = '#'
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	name := filepath.Base(path)
	var out []Event
	for n := 1; ; n++ {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		line, _ := r.FieldPos(0)
		if len(rec) == 1 && strings.TrimSpace(rec[0]) == "" {
			continue
		}
		t, err := ParseEventTime(rec[0])
		if err != nil {
			if n == 1 && strings.EqualFold(strings.TrimSpace(rec[0]), "time") {
				continue // a header
			}
			return nil, fmt.Errorf("%s, line %d: %q is not a time: %w", path, line, rec[0], ErrEventTime)
		}
		label, err := CleanEventLabel(strings.Join(rec[1:], ", "))
		if err != nil {
			return nil, fmt.Errorf("%s, line %d: %w", path, line, err)
		}
		if len(out) == maxFileEvents {
			return nil, fmt.Errorf("%s: more than %d events", path, maxFileEvents)
		}
		out = append(out, newEvent(t, label, "", name))
	}
	return out, nil
}

// eventStore is the JSON file events added in the UI are kept in.
type eventStore struct {
	Kind   string  `json:"kind"`
	Events []Event `json:"events"`
}

// loadUIEvents reads the events added in the UI. A file that can't be read
// is not overwritten: adding and deleting are refused until it is fixed.
func (e *Engine) loadUIEvents() {
	e.evMu.Lock()
	defer e.evMu.Unlock()
	e.uiEvents, e.uiEventsErr = nil, ""
	if e.opts.EventsPath == "" {
		return
	}
	var err error
	e.uiEventsStamp = stampOf(e.opts.EventsPath)
	if e.uiEvents, _, err = readEvents(e.opts.EventsPath, e.opts.EventsKey); err != nil {
		e.uiEventsErr = fmt.Sprintf("can't read the saved events in %s: %v", e.opts.EventsPath, err)
	}
}

// rereadUIEvents reads the events added in the UI again if another
// local-athena changed them, such as the abuse command next to the web UI,
// and says whether it did. evMu must be held.
func (e *Engine) rereadUIEvents() (bool, error) {
	if e.opts.EventsPath == "" || e.uiEventsErr != "" {
		return false, nil
	}
	stamp := stampOf(e.opts.EventsPath)
	if stamp == nil || sameStamp(e.uiEventsStamp, stamp) {
		return false, nil
	}
	list, _, err := readEvents(e.opts.EventsPath, e.opts.EventsKey)
	if err != nil {
		return false, fmt.Errorf("can't read the saved events in %s: %w", e.opts.EventsPath, err)
	}
	e.uiEvents, e.uiEventsStamp = list, stamp
	return true, nil
}

// saveUIEvents writes the events added in the UI. evMu must be held.
func (e *Engine) saveUIEvents(list []Event) error {
	if err := saveEvents(e.opts.EventsPath, list, e.opts.EventsKey); err != nil {
		return err
	}
	e.uiEventsStamp = stampOf(e.opts.EventsPath)
	return nil
}

// readEvents reads the events saved in the file at path, sealed with key
// unless that is nil; none if there is no file. bad is how many are left out
// as they were edited by hand, badly.
func readEvents(path string, key *sealed.Key) (out []Event, bad int, err error) {
	b, err := plainfile.ReadFile(path, maxEventsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err == nil && key != nil {
		b, err = key.Open(b)
	}
	if err != nil {
		return nil, 0, err
	}
	return parseEvents(b)
}

// parseEvents reads what saveEvents wrote, before any key.
func parseEvents(b []byte) (out []Event, bad int, err error) {
	var st eventStore
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, 0, err
	}
	for _, ev := range st.Events {
		t, err1 := ParseEventTime(ev.Time)
		label, err2 := CleanEventLabel(ev.Label)
		note, err3 := CleanEventNote(ev.Note)
		if err1 != nil || err2 != nil || err3 != nil || ev.ID == "" || len(ev.ID) > 64 {
			bad++
			continue
		}
		x := newEvent(t, label, ev.ID, "")
		x.Note, x.Author, x.Reported = note, cleanAuthor(ev.Author), cleanReported(ev.Reported)
		x.ReportedTo = cleanReportedTo(ev.ReportedTo, x.Reported)
		if ed, err := ParseEventTime(ev.Edited); err == nil {
			x.Edited = ed.Format(time.RFC3339)
		}
		out = append(out, x)
	}
	return out, bad, nil
}

// loadFileEvents reads the --events files again, and what another
// local-athena added to the UI's own, so new lines show up on
// the next load (and with --follow, the next check). A file with an error
// keeps the events read from it before.
func (e *Engine) loadFileEvents() {
	var all []Event
	var problems []string
	e.evMu.RLock()
	prev := e.fileEvents
	e.evMu.RUnlock()
	for _, p := range e.opts.EventFiles {
		evs, err := ReadEventsFile(p)
		if err != nil {
			problems = append(problems, err.Error())
			for _, ev := range prev {
				if ev.Source == filepath.Base(p) {
					all = append(all, ev)
				}
			}
			continue
		}
		all = append(all, evs...)
	}
	if len(all) > maxFileEvents {
		all, problems = all[:maxFileEvents], append(problems, fmt.Sprintf("more than %d events in the events files; the rest are left out", maxFileEvents))
	}
	e.evMu.Lock()
	// One that can't be read now is left as it was read before.
	added, _ := e.rereadUIEvents()
	changed := !sameEvents(prev, all) || added
	e.fileEvents, e.fileEventsErr = all, strings.Join(problems, "; ")
	e.evMu.Unlock()
	if changed {
		e.eventsChanged()
	}
}

func sameEvents(a, b []Event) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Time != b[i].Time || a[i].Label != b[i].Label || a[i].Source != b[i].Source {
			return false
		}
	}
	return true
}

// Events returns the events from from to to (both zero: all), in time
// order, at most limit of them (0: no limit), the latest kept.
func (e *Engine) Events(from, to time.Time, limit int) []Event {
	e.evMu.RLock()
	all := make([]Event, 0, len(e.fileEvents)+len(e.uiEvents))
	for _, list := range [][]Event{e.fileEvents, e.uiEvents} {
		for _, ev := range list {
			if (from.IsZero() || !ev.t.Before(from)) && (to.IsZero() || ev.t.Before(to)) {
				all = append(all, ev)
			}
		}
	}
	e.evMu.RUnlock()
	sort.SliceStable(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all
}

// EventsInfo says where events come from, for the UI.
type EventsInfo struct {
	Files []string `json:"files,omitempty"` // --events files, by name
	// Editable: events can be added in the UI (there is somewhere to save them).
	Editable bool   `json:"editable"`
	Error    string `json:"error,omitempty"`
}

func (e *Engine) eventsInfo() EventsInfo {
	e.evMu.RLock()
	defer e.evMu.RUnlock()
	var files []string
	for _, p := range e.opts.EventFiles {
		files = append(files, filepath.Base(p))
	}
	msg := e.fileEventsErr
	if e.uiEventsErr != "" {
		msg = strings.TrimPrefix(msg+"; "+e.uiEventsErr, "; ")
	}
	return EventsInfo{Files: files, Editable: e.opts.EventsPath != "" && !e.opts.EventsRead && e.uiEventsErr == "", Error: msg}
}

// EventInput is what someone writes for an event: its time, label and
// note, and who they are ("" for whoever runs local-athena).
type EventInput struct {
	Time   time.Time
	Label  string
	Note   string
	Author string
	// Reported is the address an abuse report was sent about, or several
	// with a space between, and ReportedTo who it was sent to.
	Reported   string
	ReportedTo string
}

// clean checks and tidies what was written.
func (in EventInput) clean() (EventInput, error) {
	if in.Time.Year() < 1970 || in.Time.Year() >= 2200 {
		return in, ErrEventTime
	}
	in.Time = in.Time.UTC().Truncate(time.Second)
	var err error
	if in.Label, err = CleanEventLabel(in.Label); err != nil {
		return in, err
	}
	if in.Note, err = CleanEventNote(in.Note); err != nil {
		return in, err
	}
	in.Author = cleanAuthor(in.Author)
	return in, nil
}

func newEventID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AddEvent marks a moment, and saves it with the others added in the UI.
func (e *Engine) AddEvent(in EventInput) (Event, error) {
	in, err := in.clean()
	if err != nil {
		return Event{}, err
	}
	ev := newEvent(in.Time, in.Label, newEventID(), "")
	ev.Note, ev.Author, ev.Reported = in.Note, in.Author, cleanReported(in.Reported)
	ev.ReportedTo = cleanReportedTo(in.ReportedTo, ev.Reported)
	err = e.editEvents(func(list []Event) ([]Event, error) {
		if len(list) >= MaxEvents {
			return nil, fmt.Errorf("there are %d events already; delete some first", MaxEvents)
		}
		return append(list, ev), nil
	})
	return ev, err
}

// mayChange reports whether by ("" for whoever runs local-athena) may
// change or delete ev: its author may, and so may the one running it.
func mayChange(ev Event, by string) bool { return by == "" || ev.Author == by }

// EditEvent changes the time, label and note of an event added in the UI;
// in.Author is who is changing it. Its author stays who added it.
func (e *Engine) EditEvent(id string, in EventInput) (Event, error) {
	in, err := in.clean()
	if err != nil {
		return Event{}, err
	}
	var out Event
	err = e.editEvents(func(list []Event) ([]Event, error) {
		for i, ev := range list {
			if ev.ID != id {
				continue
			}
			if !mayChange(ev, in.Author) {
				return nil, ErrNotYours
			}
			if ev.t.Equal(in.Time) && ev.Label == in.Label && ev.Note == in.Note {
				out = ev
				return list, nil
			}
			x := newEvent(in.Time, in.Label, ev.ID, "")
			x.Note, x.Author, x.Reported, x.ReportedTo = in.Note, ev.Author, ev.Reported, ev.ReportedTo
			x.Edited = time.Now().UTC().Format(time.RFC3339)
			list[i], out = x, x
			return list, nil
		}
		return nil, ErrNotFound
	})
	return out, err
}

// DeleteEvent removes an event added in the UI; by is who asks ("" for
// whoever runs local-athena).
func (e *Engine) DeleteEvent(id, by string) error {
	return e.editEvents(func(list []Event) ([]Event, error) {
		for i, ev := range list {
			if ev.ID == id {
				if !mayChange(ev, by) {
					return nil, ErrNotYours
				}
				return append(list[:i:i], list[i+1:]...), nil
			}
		}
		return nil, ErrNotFound
	})
}

func (e *Engine) editEvents(fn func([]Event) ([]Event, error)) error {
	e.evMu.Lock()
	if e.opts.EventsPath == "" || e.opts.EventsRead {
		e.evMu.Unlock()
		return errors.New("there is nowhere to save events")
	}
	if e.uiEventsErr != "" {
		e.evMu.Unlock()
		return errors.New(e.uiEventsErr)
	}
	// Not over what another local-athena saved meanwhile.
	if _, err := e.rereadUIEvents(); err != nil {
		e.evMu.Unlock()
		return err
	}
	list, err := fn(append([]Event(nil), e.uiEvents...))
	if err == nil {
		err = e.saveUIEvents(list)
	}
	if err == nil {
		e.uiEvents = list
	}
	e.evMu.Unlock()
	if err == nil {
		e.eventsChanged()
	}
	return err
}

// saveEvents writes the file whole and then renames it into place, so a
// crash never leaves half a file. It is readable by its owner only, and
// encrypted with key if there is one.
func saveEvents(path string, list []Event, key *sealed.Key) error {
	if list == nil {
		list = []Event{}
	}
	b, err := json.MarshalIndent(eventStore{Kind: eventsFileLabel, Events: list}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if key != nil {
		if b, err = key.Seal(b); err != nil {
			return err
		}
	}
	if len(b) > maxEventsFile {
		return fmt.Errorf("the events and their notes would be more than %d KB together, the most there can be; shorten or delete some", maxEventsFile>>10)
	}
	return writePrivate(path, b, ".events-*.json")
}

// eventsChanged counts a new data generation, so open pages catch up, and
// brings the events view up to date.
func (e *Engine) eventsChanged() {
	e.statsMu.Lock()
	if e.generation > 0 {
		e.generation++
		e.changedAt = time.Now()
		e.stats.Generation = e.generation
	}
	e.statsMu.Unlock()
	e.updateEventsView()
}

// updateEventsView keeps an events view for SQL (time, label, source,
// note, author),
// there only while there are events, so they can be lined up with the logs.
// It is left alone when a log table has the name.
func (e *Engine) updateEventsView() {
	e.viewMu.Lock()
	defer e.viewMu.Unlock()
	for _, t := range e.tablesNow() {
		if t.name == eventsViewName || t.errors == eventsViewName {
			return
		}
	}
	evs := e.Events(time.Time{}, time.Time{}, 0)
	if len(evs) == 0 {
		_ = e.exec(context.Background(), "DROP VIEW IF EXISTS "+eventsViewName)
		return
	}
	rows := make([]string, len(evs))
	orNull := func(s string) string {
		if s == "" {
			return "NULL"
		}
		return logformat.SQLString(s)
	}
	for i, ev := range evs {
		rows[i] = fmt.Sprintf("(TIMESTAMP '%s', %s, %s, %s, %s)", ev.t.Format("2006-01-02 15:04:05"), logformat.SQLString(ev.Label),
			orNull(ev.Source), orNull(ev.Note), orNull(ev.Author))
	}
	_ = e.exec(context.Background(), "CREATE OR REPLACE VIEW "+eventsViewName+" AS SELECT * FROM (VALUES "+strings.Join(rows, ", ")+") v(time, label, source, note, author)")
}
