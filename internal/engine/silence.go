package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/plainfile"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// Silences and maintenance windows hold back an alert's notifications: the
// alert still shows on the page, goes into the history and is marked on the
// charts, but OnAlert is told it is silenced (AlertChange.Silenced), so
// nothing is sent. An alert that started firing while silenced and still
// fires when the silence ends is reported then, once. One whose start was
// sent has its end sent too, silenced or not, so a page always gets its
// resolve.

// A Maintenance is a time when every alert is silenced, every week or once:
// "Sun 02:00-04:00", "Mon-Fri 22:00-06:00 Europe/Berlin" (one that ends at
// or before its start runs past midnight), "daily 03:00-03:30", or
// "2026-12-24 18:00-24:00 America/New_York". The zone is UTC unless named.
type Maintenance struct {
	Text string
	days [7]bool   // for a weekly window, the days it starts on
	once bool      // a one-off window, on date
	date time.Time // midnight of its day, in loc
	// from and to are minutes since midnight; to <= from runs past it.
	from, to int
	loc      *time.Location
}

var dayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// dayOf reads a day of the week: Mon, mon, Monday.
func dayOf(s string) (time.Weekday, bool) {
	s = strings.ToLower(s)
	if len(s) < 3 {
		return 0, false
	}
	d, ok := dayNames[s[:3]]
	if !ok || (len(s) > 3 && s != strings.ToLower(d.String())) {
		return 0, false
	}
	return d, true
}

// clockOf reads HH:MM as minutes since midnight; 24:00 only if end.
func clockOf(s string, end bool) (int, bool) {
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) == 0 || len(h) > 2 || len(m) != 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || mm < 0 || mm > 59 {
		return 0, false
	}
	if hh == 24 && mm == 0 && end {
		return 24 * 60, true
	}
	if hh > 23 {
		return 0, false
	}
	return hh*60 + mm, true
}

// ParseMaintenance reads a maintenance window: days (daily, weekdays,
// weekends, a day such as Sun, or a range such as Mon-Fri) or a date
// (2026-12-24), then HH:MM-HH:MM, then a time zone if not UTC.
func ParseMaintenance(s string) (Maintenance, error) {
	f := strings.Fields(s)
	bad := func(why string) (Maintenance, error) {
		return Maintenance{}, fmt.Errorf("maintenance %q: %s", strings.TrimSpace(s), why)
	}
	if len(f) < 2 || len(f) > 3 {
		return bad("write it as Sun 02:00-04:00, Mon-Fri 22:00-06:00 Europe/Berlin, daily 03:00-03:30 or 2026-12-24 18:00-24:00 UTC")
	}
	m := Maintenance{Text: strings.Join(f, " "), loc: time.UTC}
	if len(f) == 3 {
		// LoadLocation refuses names that climb out of the zone folders.
		loc, err := time.LoadLocation(f[2])
		if err != nil || len(f[2]) > 64 {
			return bad("unknown time zone " + strconv.Quote(f[2]) + "; give an IANA name such as Europe/Berlin, or UTC")
		}
		m.loc = loc
	}
	switch day := strings.ToLower(f[0]); {
	case day == "daily":
		m.days = [7]bool{true, true, true, true, true, true, true}
	case day == "weekdays":
		m.days = [7]bool{false, true, true, true, true, true, false}
	case day == "weekends":
		m.days = [7]bool{true, false, false, false, false, false, true}
	case len(day) == 10 && day[4] == '-':
		d, err := time.ParseInLocation("2006-01-02", day, m.loc)
		if err != nil {
			return bad(strconv.Quote(f[0]) + " is not a date (YYYY-MM-DD)")
		}
		m.once, m.date = true, d
	default:
		a, b, isRange := strings.Cut(day, "-")
		d1, ok1 := dayOf(a)
		d2, ok2 := d1, ok1
		if isRange {
			d2, ok2 = dayOf(b)
		}
		if !ok1 || !ok2 {
			return bad("the days are daily, weekdays, weekends, a day (Sun) or a range (Mon-Fri), or give a date (2026-12-24)")
		}
		for d := d1; ; d = (d + 1) % 7 {
			m.days[d] = true
			if d == d2 {
				break
			}
		}
	}
	a, b, ok := strings.Cut(f[1], "-")
	from, ok1 := clockOf(a, false)
	to, ok2 := clockOf(b, true)
	if !ok || !ok1 || !ok2 {
		return bad("give the time as HH:MM-HH:MM, e.g. 02:00-04:00 (24:00 for midnight at the end)")
	}
	if from == to {
		return bad("the window starts and ends at the same time")
	}
	m.from, m.to = from, to
	return m, nil
}

// window is the one that starts on the day of d (midnight in m.loc), if any.
func (m Maintenance) window(d time.Time) (start, end time.Time, ok bool) {
	y, mo, day := d.Date()
	if m.once {
		if y2, mo2, day2 := m.date.Date(); y != y2 || mo != mo2 || day != day2 {
			return time.Time{}, time.Time{}, false
		}
	} else if !m.days[d.Weekday()] {
		return time.Time{}, time.Time{}, false
	}
	start = time.Date(y, mo, day, m.from/60, m.from%60, 0, 0, m.loc)
	endDay := day
	if m.to <= m.from {
		endDay++
	}
	end = time.Date(y, mo, endDay, m.to/60, m.to%60, 0, 0, m.loc)
	return start, end, end.After(start)
}

// At reports whether t is in the window, and if so when it ends.
func (m Maintenance) At(t time.Time) (end time.Time, ok bool) {
	tl := t.In(m.loc)
	for back := 0; back <= 1; back++ {
		d := time.Date(tl.Year(), tl.Month(), tl.Day()-back, 0, 0, 0, 0, m.loc)
		if s, e, ok := m.window(d); ok && !t.Before(s) && t.Before(e) {
			return e, true
		}
	}
	return time.Time{}, false
}

// Next is the next window to start after t; ok is false if there is none
// (a one-off window that is over).
func (m Maintenance) Next(t time.Time) (start, end time.Time, ok bool) {
	tl := t.In(m.loc)
	for i := 0; i <= 8; i++ {
		d := time.Date(tl.Year(), tl.Month(), tl.Day()+i, 0, 0, 0, 0, m.loc)
		if s, e, ok := m.window(d); ok && s.After(t) {
			return s, e, true
		}
	}
	return time.Time{}, time.Time{}, false
}

// MaintenanceStatus is how a window stands: the one it is in, or the next.
type MaintenanceStatus struct {
	Window string `json:"window"`
	Active bool   `json:"active"`
	Start  string `json:"start,omitempty"`
	End    string `json:"end,omitempty"`
}

// A Silence holds back the notifications of an alert rule on a table ("" for
// every rule, or every table) until a time.
type Silence struct {
	ID    string `json:"id"`
	Rule  string `json:"rule,omitempty"`
	Table string `json:"table,omitempty"`
	Start string `json:"start"`
	Until string `json:"until"`
	Note  string `json:"note,omitempty"`
	By    string `json:"by,omitempty"`
	start time.Time
	until time.Time
}

// SilenceInput is a new silence: For how long, from now.
type SilenceInput struct {
	Rule  string
	Table string
	For   time.Duration
	Note  string
	By    string
}

const (
	// MaxSilence is the longest a silence lasts: one that is forgotten
	// still ends.
	MaxSilence = 7 * 24 * time.Hour
	// MaxSilenceNote is the most characters a silence's note has.
	MaxSilenceNote = 200
	maxSilences    = 100
	// maxSilencesFile caps what is read of the silences file.
	maxSilencesFile  = 1 << 20
	silencesFileKind = "local-athena alert silences"
)

// ErrSilenceNote is a note that is too long or not text.
var ErrSilenceNote = fmt.Errorf("a silence's note is one line of up to %d characters", MaxSilenceNote)

// cleanSilenceNote is a note as one line, or "".
func cleanSilenceNote(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrSilenceNote
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
	}), " ")
	if utf8.RuneCountInString(s) > MaxSilenceNote {
		return "", ErrSilenceNote
	}
	return s, nil
}

type silenceStore struct {
	Kind     string    `json:"kind"`
	Silences []Silence `json:"silences"`
}

// silencesName tells the sealed silences from the events, whose key is the same.
const silencesName = "silences"

// loadSilences reads the silences saved before, leaving out those that are
// over. A file that can't be read is not overwritten: adding and ending
// silences are refused until it is fixed, and the alerts are not silenced.
func (e *Engine) loadSilences(now time.Time) {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	e.silences, e.silencesErr = nil, ""
	if e.opts.SilencesPath == "" {
		return
	}
	var err error
	if e.silences, _, err = readSilences(e.opts.SilencesPath, e.opts.EventsKey, now); err != nil {
		e.silencesErr = fmt.Sprintf("can't read the saved silences in %s: %v", e.opts.SilencesPath, err)
	}
}

// readSilences reads the silences saved in the file at path that aren't over,
// sealed with key unless that is nil; none if there is no file. bad is how
// many are left out as they were edited by hand, badly.
func readSilences(path string, key *sealed.Key, now time.Time) (out []Silence, bad int, err error) {
	b, err := plainfile.ReadFile(path, maxSilencesFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err == nil && key != nil {
		b, err = key.OpenFor(b, silencesName)
	}
	if err != nil {
		return nil, 0, err
	}
	return parseSilences(b, now)
}

// parseSilences reads what saveSilences wrote, before any key.
func parseSilences(b []byte, now time.Time) (out []Silence, bad int, err error) {
	var st silenceStore
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, 0, err
	}
	for _, s := range st.Silences {
		start, err1 := time.Parse(time.RFC3339, s.Start)
		until, err2 := time.Parse(time.RFC3339, s.Until)
		note, err3 := cleanSilenceNote(s.Note)
		if err1 != nil || err2 != nil || err3 != nil || s.ID == "" || len(s.ID) > 64 ||
			len(s.Rule) > 256 || len(s.Table) > 256 || !until.After(start) || until.Sub(start) > MaxSilence {
			bad++
			continue
		}
		if !until.After(now) {
			continue
		}
		x := Silence{ID: s.ID, Rule: s.Rule, Table: s.Table, Note: note, By: cleanAuthor(s.By), start: start.UTC(), until: until.UTC()}
		x.Start, x.Until = x.start.Format(time.RFC3339), x.until.Format(time.RFC3339)
		out = append(out, x)
		if len(out) == maxSilences {
			break
		}
	}
	return out, bad, nil
}

// Silences returns the silences that hold now, the soonest to end first.
func (e *Engine) Silences() []Silence {
	now := time.Now()
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	var out []Silence
	for _, s := range e.silences {
		if s.until.After(now) {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].until.Before(out[j].until) })
	return out
}

// MaintenanceStatus returns how each maintenance window stands at now.
func (e *Engine) MaintenanceStatus(now time.Time) []MaintenanceStatus {
	var out []MaintenanceStatus
	for _, m := range e.opts.Maintenance {
		st := MaintenanceStatus{Window: m.Text}
		if end, ok := m.At(now); ok {
			st.Active, st.End = true, end.UTC().Format(time.RFC3339)
		} else if s, end, ok := m.Next(now); ok {
			st.Start, st.End = s.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339)
		}
		out = append(out, st)
	}
	return out
}

// AddSilence silences a rule on a table ("" for each: every rule, every
// table) for in.For from now, and saves it with the others.
func (e *Engine) AddSilence(in SilenceInput) (Silence, error) {
	now := time.Now()
	if len(e.opts.Alerts) == 0 {
		return Silence{}, errors.New("there are no alert rules to silence")
	}
	if in.For < time.Minute || in.For > MaxSilence {
		return Silence{}, fmt.Errorf("silence for a minute to %s", fmtAge(MaxSilence))
	}
	if in.Rule != "" {
		known := false
		for _, r := range e.opts.Alerts {
			known = known || r.Text == in.Rule
		}
		if !known {
			return Silence{}, errors.New("there is no such alert rule")
		}
	}
	if in.Table != "" {
		known := false
		for _, t := range e.tablesNow() {
			for _, r := range e.opts.Alerts {
				known = known || t.name == in.Table && r.watches(t)
			}
		}
		if !known {
			return Silence{}, errors.New("no alert rule watches that table")
		}
	}
	note, err := cleanSilenceNote(in.Note)
	if err != nil {
		return Silence{}, err
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	s := Silence{ID: hex.EncodeToString(b), Rule: in.Rule, Table: in.Table, Note: note, By: cleanAuthor(in.By),
		start: now.UTC().Truncate(time.Second)}
	s.until = s.start.Add(in.For)
	s.Start, s.Until = s.start.Format(time.RFC3339), s.until.Format(time.RFC3339)
	err = e.editSilences(now, func(list []Silence) ([]Silence, error) {
		if len(list) >= maxSilences {
			return nil, fmt.Errorf("there are %d silences already; end some first", maxSilences)
		}
		return append(list, s), nil
	})
	return s, err
}

// ErrNoSilence is a silence that isn't there, or is over.
var ErrNoSilence = errors.New("no such silence")

// EndSilence ends a silence now.
func (e *Engine) EndSilence(id string) error {
	return e.editSilences(time.Now(), func(list []Silence) ([]Silence, error) {
		for i, s := range list {
			if s.ID == id {
				return append(list[:i:i], list[i+1:]...), nil
			}
		}
		return nil, ErrNoSilence
	})
}

// editSilences changes the list, less those that are over, and saves it.
func (e *Engine) editSilences(now time.Time, fn func([]Silence) ([]Silence, error)) error {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	if e.opts.SilencesPath == "" {
		return errors.New("there is nowhere to save silences")
	}
	if e.silencesErr != "" {
		return errors.New(e.silencesErr)
	}
	var live []Silence
	for _, s := range e.silences {
		if s.until.After(now) {
			live = append(live, s)
		}
	}
	list, err := fn(live)
	if err != nil {
		return err
	}
	if err := saveSilences(e.opts.SilencesPath, list, e.opts.EventsKey); err != nil {
		return err
	}
	e.silences = list
	return nil
}

func saveSilences(path string, list []Silence, key *sealed.Key) error {
	if list == nil {
		list = []Silence{}
	}
	b, err := json.MarshalIndent(silenceStore{Kind: silencesFileKind, Silences: list}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if key != nil {
		if b, err = key.SealFor(b, silencesName); err != nil {
			return err
		}
	}
	return writePrivate(path, b, ".silences-*")
}

// writePrivate writes a file whole and then renames it into place, so a
// crash never leaves half a file, readable by its owner only.
func writePrivate(path string, b []byte, pattern string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// silencedLocked says why a rule on a table is silenced at now, or "" if it
// isn't. e.alertMu must be held.
func (e *Engine) silencedLocked(rule, table string, now time.Time) string {
	for _, s := range e.silences {
		if now.Before(s.start) || !now.Before(s.until) ||
			(s.Rule != "" && s.Rule != rule) || (s.Table != "" && s.Table != table) {
			continue
		}
		why := "silenced until " + s.until.Format("2 Jan 15:04 UTC")
		if s.By != "" {
			why += " by " + s.By
		}
		if s.Note != "" {
			why += ": " + s.Note
		}
		return why
	}
	for _, m := range e.opts.Maintenance {
		if end, ok := m.At(now); ok {
			return "maintenance window " + m.Text + ", until " + end.Format("2 Jan 15:04 MST")
		}
	}
	return ""
}

// applySilences marks the changes of silenced alerts, so they are not sent,
// and adds one for each alert that started while silenced and still fires
// now that nothing silences it. e.alertMu must not be held.
func (e *Engine) applySilences(changes []AlertChange, now time.Time) []AlertChange {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	for i := range changes {
		c := &changes[i]
		st := e.alertState[alertKey(c.Rule, c.Table)]
		if st == nil {
			continue
		}
		why := e.silencedLocked(c.Rule, c.Table, now)
		switch {
		case c.Firing && why != "":
			c.Silenced = why
			if !st.notified && st.episode != nil && st.episode.Silenced == "" {
				st.episode.Silenced = why
			}
		case c.Firing:
			st.notified = true
		case st.notified:
			// Its start was sent, so its end is too.
			st.notified = false
		default:
			c.Silenced = why
			if why == "" {
				c.Silenced = "silenced when it started"
			}
		}
	}
	for _, r := range e.opts.Alerts {
		for _, t := range e.alertTables {
			st := e.alertState[alertKey(r.Text, t)]
			if st == nil || !st.firing || st.notified || e.silencedLocked(r.Text, t, now) != "" {
				continue
			}
			st.notified = true
			if st.episode != nil {
				st.episode.Silenced = "" // sent after all
			}
			a := Alert{Rule: r.Text, Table: t, Firing: true, Value: st.value, Detail: st.detail, Since: st.since.UTC().Format(time.RFC3339), Causes: st.causes}
			st.causesTold = len(st.causes) > 0
			if st.episode != nil {
				a.Peak = st.episode.Peak
			}
			msg := "Alert " + r.Text + ": still firing now that its silence is over"
			if st.value != "" {
				msg += ": " + st.value
			}
			if st.detail != "" {
				msg += " (" + st.detail + ")"
			}
			changes = append(changes, AlertChange{Alert: a, Message: msg + " in " + t, Started: st.since})
		}
	}
	return changes
}
