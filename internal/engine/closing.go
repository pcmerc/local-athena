package engine

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/plainfile"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// Closing a finding of GuardDuty's or Security Hub's says that someone has
// dealt with it, or that it is nothing: it is out of the alerts, the digest,
// the suspicious clients with their score, and the board's figures. AWS is
// told nothing, and its findings here say nothing of what was archived there
// after they were written. A closed finding opens again by itself when it
// gets more serious, and one about something that happened, when that
// happens again.

// A Closing is a finding that was closed. Only its ID is kept, with nothing
// of what it says: the logs have that.
type Closing struct {
	// ID is GuardDuty's of the finding in both of its tables (findingKey),
	// or else what found it has.
	ID string `json:"id"`
	// Level is how serious it was, at most, when it was closed.
	Level string `json:"level"`
	Time  string `json:"time"`
	// Keep: it stays closed when it is seen again.
	Keep bool   `json:"keep,omitempty"`
	Note string `json:"note,omitempty"`
	// Batch is the same for those that were closed together.
	Batch string `json:"batch,omitempty"`
	at    time.Time
}

const (
	// maxClosings is how many findings can be closed at a time: those that
	// are open again, or gone from the logs, count as well.
	maxClosings = 10000
	// maxClosingsFile caps what is read of the file.
	maxClosingsFile  = 16 << 20
	maxFindingID     = 1024
	closingsFileKind = "local-athena closed findings"
	// closingsName tells the sealed ones from the events, whose key is the
	// same.
	closingsName = "closed"
	// closedLock is the file whose lock the one who writes them has.
	closedLock     = ".closed.lock"
	closedPatience = 5 * time.Second
)

var batchID = regexp.MustCompile(`^[0-9a-f]{8}$`)

type closingStore struct {
	Kind   string    `json:"kind"`
	Closed []Closing `json:"closed"`
}

// findingLevels are how serious a finding can be, the least first.
var findingLevels = []string{"informational", "low", "medium", "high", "critical"}

// guardARN is how Security Hub has a GuardDuty finding's ID.
var guardARN = regexp.MustCompile(`^arn:[^:]*:guardduty:[^:]*:[^:]*:detector/[^/]+/finding/([^/]+)$`)

// findingKey is a finding's ID as it is closed by: the same for a GuardDuty
// finding read from GuardDuty and from Security Hub.
func findingKey(id string) string {
	if m := guardARN.FindStringSubmatch(id); m != nil {
		return m[1]
	}
	return id
}

// closings are the closed findings by ID. It isn't changed once made.
type closings map[string]Closing

// closed reports whether a finding is closed as a row has it: this serious,
// and last seen then.
func (c closings) closed(id, level string, seen time.Time) bool {
	if len(c) == 0 {
		return false
	}
	x, ok := c[findingKey(id)]
	if !ok || slices.Index(findingLevels, level) > slices.Index(findingLevels, x.Level) {
		return false
	}
	return x.Keep || !seen.After(x.at)
}

func (e *Engine) closings() closings {
	if c := e.closedFindings.Load(); c != nil {
		return *c
	}
	return nil
}

// Closings are the findings that were closed, the last one first. Some may
// be open again.
func (e *Engine) Closings() []Closing {
	c := e.closings()
	out := make([]Closing, 0, len(c))
	for _, x := range c {
		out = append(out, x)
	}
	sortClosings(out)
	slices.Reverse(out)
	return out
}

func sortClosings(list []Closing) {
	slices.SortFunc(list, func(a, b Closing) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// loadClosings reads the findings closed before. A file that can't be read
// is not overwritten: closing one is refused until it is fixed, and all are
// open.
func (e *Engine) loadClosings() {
	e.closedMu.Lock()
	defer e.closedMu.Unlock()
	if e.opts.ClosedPath == "" {
		return
	}
	list, _ := e.closingsNow()
	e.setClosings(list)
}

// closingsNow is closingsThere for one who doesn't hold the lock. It waits
// for one who writes: on Windows, a file that is open can't be replaced.
func (e *Engine) closingsNow() (list []Closing, err error) {
	if stampOf(e.opts.ClosedPath) == nil {
		return e.closingsThere()
	}
	read := func() error {
		list, err = e.closingsThere()
		return nil
	}
	if filelock.Hold(filepath.Join(filepath.Dir(e.opts.ClosedPath), closedLock), closedPatience, read) != nil {
		read() // it is whole at any time: it is replaced, not written over
	}
	return list, err
}

// closingsThere reads the file of closed findings as it is now, which
// another local-athena may have changed. closedMu must be held, and the
// lock.
func (e *Engine) closingsThere() ([]Closing, error) {
	e.closedStamp = stampOf(e.opts.ClosedPath)
	list, _, err := readClosings(e.opts.ClosedPath, e.opts.EventsKey)
	if err == nil && len(e.closedWas) > 0 {
		list, err = addClosings(list, e.closedWas)
	}
	if err != nil {
		e.closedErr = fmt.Sprintf("can't read the closed findings in %s: %v", e.opts.ClosedPath, err)
		return nil, errors.New(e.closedErr)
	}
	e.closedErr = ""
	return list, nil
}

// stampOf tells whether a file is still the one that was read: nil for none.
func stampOf(path string) os.FileInfo {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return fi
}

func sameStamp(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == b
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// refreshClosings has the findings that another local-athena closed, or
// opened again, since the file was last read: the findings command, next to
// this web UI. The clients they are held against are looked at again; it
// waits for that if wait is set.
func (e *Engine) refreshClosings(ctx context.Context, wait bool) {
	if e.opts.ClosedPath == "" {
		return
	}
	e.closedMu.Lock()
	if sameStamp(e.closedStamp, stampOf(e.opts.ClosedPath)) {
		e.closedMu.Unlock()
		return
	}
	was := e.closings()
	list, err := e.closingsNow()
	if err == nil {
		e.setClosings(list)
	}
	now := e.closings()
	e.closedMu.Unlock()
	if err != nil {
		e.eventsChanged()
		return
	}
	var keys []string
	opened := false
	for id, c := range now {
		if o, ok := was[id]; !ok || !sameClosing(o, c) {
			keys = append(keys, id)
			opened = opened || ok // as if it were: how it is closed changed
		}
	}
	for id := range was {
		if _, ok := now[id]; !ok {
			keys = append(keys, id)
			opened = true
		}
	}
	if len(keys) == 0 {
		return
	}
	ctx = context.WithoutCancel(ctx)
	look := func() {
		found, err := e.findFindings(ctx, keys)
		if err == nil {
			err = e.closedChanged(ctx, allOf(found), !opened)
		}
		if err != nil {
			e.eventsChanged()
		}
	}
	if wait {
		look()
	} else {
		go look()
	}
}

func (e *Engine) setClosings(list []Closing) {
	c := make(closings, len(list))
	for _, x := range list {
		c[x.ID] = x
	}
	e.closedFindings.Store(&c)
}

// ClosedProblem says why the findings closed before can't be read, or "".
func (e *Engine) ClosedProblem() string {
	e.closedMu.Lock()
	defer e.closedMu.Unlock()
	return e.closedErr
}

// readClosings reads the closed findings in the file at path, sealed with
// key unless that is nil; none if there is no file. bad is how many are left
// out as they were edited by hand, badly.
func readClosings(path string, key *sealed.Key) (out []Closing, bad int, err error) {
	b, err := plainfile.ReadFile(path, maxClosingsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err == nil && key != nil {
		b, err = key.OpenFor(b, closingsName)
	}
	if err != nil {
		return nil, 0, err
	}
	return parseClosings(b)
}

// parseClosings reads what saveClosings wrote, before any key.
func parseClosings(b []byte) (out []Closing, bad int, err error) {
	var st closingStore
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, 0, err
	}
	have := map[string]bool{}
	for _, c := range st.Closed {
		at, err1 := time.Parse(time.RFC3339, c.Time)
		note, err2 := cleanSilenceNote(c.Note)
		if err1 != nil || err2 != nil || !goodFindingID(c.ID) || have[c.ID] || !slices.Contains(findingLevels, c.Level) {
			bad++
			continue
		}
		have[c.ID] = true
		c.at, c.Note = at.UTC(), note
		if !batchID.MatchString(c.Batch) {
			c.Batch = ""
		}
		c.Time = c.at.Format(time.RFC3339)
		out = append(out, c)
		if len(out) == maxClosings {
			break
		}
	}
	sortClosings(out)
	return out, bad, nil
}

func goodFindingID(id string) bool {
	return id != "" && len(id) <= maxFindingID
}

func saveClosings(path string, list []Closing, key *sealed.Key) error {
	if list == nil {
		list = []Closing{}
	}
	b, err := json.MarshalIndent(closingStore{Kind: closingsFileKind, Closed: list}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if key != nil {
		if b, err = key.SealFor(b, closingsName); err != nil {
			return err
		}
	}
	return writePrivate(path, b, ".closed-*")
}

func sameClosing(a, b Closing) bool {
	a.at, b.at = time.Time{}, time.Time{}
	return a == b
}

var (
	// ErrNoFinding is a finding the logs don't have.
	ErrNoFinding = errors.New("the logs have no such finding")
	// ErrNotClosed is a finding that isn't closed.
	ErrNotClosed = errors.New("that finding isn't closed")
	// ErrClosingNote is a note that is too long or not text.
	ErrClosingNote = fmt.Errorf("a note is one line of up to %d characters", MaxSilenceNote)
)

// ClosingInput is a finding to close: its ID in either table.
type ClosingInput struct {
	ID   string
	Note string
	Keep bool
}

// CloseFinding closes a finding now, as serious as the logs have it.
func (e *Engine) CloseFinding(ctx context.Context, in ClosingInput) (Closing, error) {
	if !goodFindingID(in.ID) {
		return Closing{}, ErrNoFinding
	}
	note, err := cleanSilenceNote(in.Note)
	if err != nil {
		return Closing{}, ErrClosingNote
	}
	f, err := e.findFinding(ctx, findingKey(in.ID))
	if err != nil {
		return Closing{}, err
	}
	c := closingOf(findingKey(in.ID), f, note, in.Keep, time.Now())
	err = e.editClosings(func(list []Closing) ([]Closing, error) {
		list = slices.DeleteFunc(list, func(x Closing) bool { return x.ID == c.ID })
		if len(list) >= maxClosings {
			return nil, fmt.Errorf("there are %d closed findings already, the most there can be: open some again first", maxClosings)
		}
		return append(list, c), nil
	})
	if err != nil {
		return Closing{}, err
	}
	return c, e.closedChanged(ctx, f, true)
}

// closingOf closes a finding at now, as serious as f has it.
func closingOf(key string, f foundFinding, note string, keep bool, now time.Time) Closing {
	c := Closing{ID: key, Level: f.level, Keep: keep || !f.happens, Note: note, at: now.UTC().Truncate(time.Second)}
	if c.at.Before(f.last) { // a clock that is behind
		c.at = f.last.UTC().Truncate(time.Second).Add(time.Second)
	}
	c.Time = c.at.Format(time.RFC3339)
	return c
}

// ReopenFinding opens a finding again that was closed here.
func (e *Engine) ReopenFinding(ctx context.Context, id string) error {
	key := findingKey(id)
	err := e.editClosings(func(list []Closing) ([]Closing, error) {
		n := len(list)
		if list = slices.DeleteFunc(list, func(x Closing) bool { return x.ID == key }); len(list) == n {
			return nil, ErrNotClosed
		}
		return list, nil
	})
	if err != nil {
		return err
	}
	f, err := e.findFinding(ctx, key)
	if err != nil && !errors.Is(err, ErrNoFinding) {
		return err
	}
	return e.closedChanged(ctx, f, false)
}

// editClosings changes which findings are closed. Another local-athena can
// do so too, at any time: this starts from what is in the file, and nobody
// else writes it meanwhile.
func (e *Engine) editClosings(fn func([]Closing) ([]Closing, error)) error {
	if e.opts.ClosedPath == "" {
		return errors.New("there is nowhere to save which findings are closed")
	}
	e.refreshClosings(context.Background(), true)
	e.closedMu.Lock()
	defer e.closedMu.Unlock()
	dir := filepath.Dir(e.opts.ClosedPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return filelock.Hold(filepath.Join(dir, closedLock), closedPatience, func() error {
		list, err := e.closingsThere()
		if err != nil {
			return err
		}
		if list, err = fn(list); err != nil {
			return err
		}
		sortClosings(list)
		if err := saveClosings(e.opts.ClosedPath, list, e.opts.EventsKey); err != nil {
			return err
		}
		e.closedStamp = stampOf(e.opts.ClosedPath)
		e.setClosings(list)
		if len(e.closedWas) == 0 {
			return nil
		}
		// They are all in this file now, but for the ones just opened again,
		// which the plain file would close at the next start.
		e.closedWas = nil
		if err := os.Remove(e.opts.ClosedWere); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the closed findings from before stay in plain text: %w", err)
		}
		return nil
	})
}

// closedChanged has all that counts findings look again: open pages, and the
// record of who was flagged on the days f counted for.
func (e *Engine) closedChanged(ctx context.Context, f foundFinding, closed bool) error {
	defer e.eventsChanged()
	if len(f.ips) == 0 || e.opts.Lazy {
		return nil
	}
	return e.forgetDays(ctx, f, closed)
}

// foundFinding is what the logs say of one finding, over all its rows.
type foundFinding struct {
	level       string    // how serious it was, at most
	happens     bool      // it is about something that happened, not how something is
	first, last time.Time // of its rows, and when it was last seen
	ips         []string
}

// add makes f what the logs say of it and of g together.
func (f *foundFinding) add(g foundFinding) {
	if f.level == "" || slices.Index(findingLevels, g.level) > slices.Index(findingLevels, f.level) {
		f.level = g.level
	}
	f.happens = f.happens || g.happens
	if f.first.IsZero() || g.first.Before(f.first) {
		f.first = g.first
	}
	if g.last.After(f.last) {
		f.last = g.last
	}
	f.ips = append(f.ips, g.ips...)
	slices.Sort(f.ips)
	f.ips = slices.Compact(f.ips)
}

// allOf is several findings as one: when any was there, and all who are in
// them.
func allOf(found map[string]foundFinding) (all foundFinding) {
	for _, f := range found {
		all.add(f)
	}
	return all
}

// findFinding looks a finding up in the tables there are, by its key.
func (e *Engine) findFinding(ctx context.Context, key string) (foundFinding, error) {
	found, err := e.findFindings(ctx, []string{key})
	if err != nil {
		return foundFinding{}, err
	}
	f, ok := found[key]
	if !ok {
		return f, ErrNoFinding
	}
	return f, nil
}

// findFindings looks findings up in the tables there are, by their keys;
// those the logs don't have are left out.
func (e *Engine) findFindings(ctx context.Context, keys []string) (map[string]foundFinding, error) {
	out := make(map[string]foundFinding, len(keys))
	for some := range slices.Chunk(keys, 500) {
		in := "IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(some)), ", ") + ")"
		var args []any
		for _, k := range some {
			args = append(args, k)
		}
		for _, t := range e.findingTables() {
			key, where, happens, args := "id", "id "+in, "true", args
			if t.format.Name == "securityhub" {
				key, where = "CASE WHEN id "+in+" THEN id ELSE guardduty_id END", "id "+in+" OR guardduty_id "+in
				args = slices.Concat(args, args, args)
				happens = "coalesce(bool_or(kind = " + logformat.SQLString(logformat.HubThreat) + "), false)"
			}
			if err := e.addFindings(ctx, "SELECT "+key+" AS key, arg_max(severity_level, severity), "+happens+`, min(time), max(greatest(time, last_seen)),
       coalesce(list_distinct(flatten(list(remote_ips))), [])
FROM `+t.name+"\nWHERE "+where+"\nGROUP BY key", args, out); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (e *Engine) addFindings(ctx context.Context, query string, args []any, out map[string]foundFinding) error {
	rows, err := e.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var level *string
		var first, last time.Time
		var g foundFinding
		var list duckdb.Composite[[]string]
		if err := rows.Scan(&key, &level, &g.happens, &first, &last, &list); err != nil {
			return err
		}
		g.level = "informational"
		if level != nil && slices.Contains(findingLevels, *level) {
			g.level = *level
		}
		g.first, g.last, g.ips = first.UTC(), last.UTC(), list.Get()
		f := out[key]
		f.add(g)
		out[key] = f
	}
	return rows.Err()
}

// closedFunc is the SQL function that says whether a finding is closed here:
// finding_closed(id, severity_level, last_seen).
const closedFunc = "finding_closed"

type closedUDF struct{ e *Engine }

func (f closedUDF) Config() duckdb.ScalarFuncConfig {
	s, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_TIMESTAMP)
	b, _ := duckdb.NewTypeInfo(duckdb.TYPE_BOOLEAN)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{s, s, t}, ResultTypeInfo: b}
}

func (f closedUDF) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		id, _ := v[0].(string)
		level, _ := v[1].(string)
		seen, _ := v[2].(time.Time)
		return f.e.closings().closed(id, level, seen), nil
	}}
}

func (e *Engine) registerClosed(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return duckdb.RegisterScalarUDF(c, closedFunc, closedUDF{e})
}

// withClosings adds to the closed findings of a panel when each was closed
// here, and the note it was closed with.
func (e *Engine) withClosings(res *Result) {
	id := slices.Index(res.Columns, "id")
	if id < 0 {
		return
	}
	c := e.closings()
	res.Columns = slices.Insert(res.Columns, id, "closed", "closed_note")
	res.Types = slices.Insert(res.Types, id, "TIMESTAMP", "VARCHAR")
	for i, r := range res.Rows {
		var when, note any
		if key, _ := r[id].(string); key != "" {
			if x, ok := c[findingKey(key)]; ok {
				when = FormatTime(x.at, "TIMESTAMP")
				if x.Note != "" {
					note = x.Note
				}
			}
		}
		res.Rows[i] = slices.Insert(r, id, when, note)
	}
}
