package engine

import (
	"cmp"
	"context"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	duckdb "github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
)

// Watched records are a few that should be looked at with more care than the
// rest, such as a well-known patient's. The watched alert rule tells when
// somebody opens one: watched, or watched/6h for another window than an hour.
//
// Their paths are kept nowhere. Each has a number, which is what alerts and
// digests call it by, and a code made of its path with the key in the cache
// folder. That is next to the block list that is kept, in the same file
// (blockkept.go). Who has both the file and the key can try out paths, as with
// the labels of addresses.
//
// A request is for a watched record when its URL gives the same code, for the
// path itself or for one it is under. Where paths are hidden the URL is gone
// once the logs are read, so the record's number is noted with the request as
// it is read (watchedCol).

const (
	// watchedCol is the column with the number of the watched record that a
	// request was for, in the tables of logs whose paths are hidden.
	watchedCol = "watched_record"
	watchedFn  = "_watch_record"
	watchedDoc = "For a request whose path is hidden: the number of the watched record it was for, if that was watched when the log was read"
	// watchedLayout is what the column adds to a table's layout.
	watchedLayout = "+watched"
	// onlyWatched is what a kept list is of when these are all it has: as with
	// onlyCountries, a local-athena that doesn't know of them can't read it.
	onlyWatched = "watched"

	maxWatched     = 1000
	maxWatchedNote = 200
	// lastWatched is the highest number the column has room for.
	lastWatched = 1<<15 - 1
)

var (
	errWatchedSealed = errors.New("the list of watched records is encrypted: add --encrypt-cache, as the web UI has it")
	errWatchedNoKeep = errors.New("there is nowhere to keep a list of watched records")
	errWatchedUnread = errors.New("the list of watched records can't be read")
	errWatchedKey    = errors.New("the watched records were added with another key (" + redact.KeyFile + " in the cache folder), so none can be told any more: remove them, and add them again")
	errNoneWatched   = errors.New("no records are watched: add one in Who opened a record…, or with local-athena watch")
	// ErrNotWatched is for a number that no watched record has.
	ErrNotWatched = errors.New("no watched record has that number")
)

// keptWatched are the watched records as they are kept. They aren't changed
// once made.
type keptWatched struct {
	// Key names the key the codes are made with.
	Key string `json:"key"`
	// Next is the number the next one gets. None is given twice: requests read
	// before have it noted with them.
	Next    int           `json:"next"`
	Kept    string        `json:"kept"`
	Records []keptWatchee `json:"records"`
	kept    time.Time
}

type keptWatchee struct {
	Number int    `json:"number"`
	Code   string `json:"code"`
	// Depth is how many parts its path has, and Param whether a parameter
	// says which record it is: what to make of a URL to compare.
	Depth int    `json:"depth"`
	Param bool   `json:"param,omitempty"`
	Added string `json:"added"`
	Note  string `json:"note,omitempty"`
	code  [16]byte
}

// WatchedRecord is one of them, as its owner sees it.
type WatchedRecord struct {
	Number int    `json:"number"`
	Added  string `json:"added"`
	Note   string `json:"note,omitempty"`
}

// WatchedRecords are all of them.
type WatchedRecords struct {
	Records []WatchedRecord `json:"records"`
	// Problem is why none can be told in the logs, or "".
	Problem string `json:"problem,omitempty"`
	// Alert: an alert rule of this run tells of them.
	Alert bool `json:"alert"`
	// Hidden: paths are hidden in some of these logs, so that only what is
	// read after a record was added can be told to be for it.
	Hidden bool `json:"hidden,omitempty"`
}

func (w *keptWatched) read() (err error) {
	bad := errors.New("it isn't as local-athena writes it")
	if w.kept, err = time.Parse(time.RFC3339, w.Kept); err != nil || w.Key == "" || w.Next < 1 || w.Next > lastWatched+1 || len(w.Records) > maxWatched {
		return bad
	}
	numbers := map[int]bool{}
	for i := range w.Records {
		r := &w.Records[i]
		b, err := hex.DecodeString(r.Code)
		if err != nil || len(b) != len(r.code) || r.Number < 1 || r.Number >= w.Next || numbers[r.Number] || r.Depth < 0 || checkWatchedNote(r.Note) != nil {
			return bad
		}
		if _, err := time.Parse(time.RFC3339, r.Added); err != nil {
			return bad
		}
		numbers[r.Number], r.code = true, [16]byte(b)
	}
	return nil
}

func (w *keptWatched) same(o *keptWatched) bool {
	if w == nil || o == nil {
		return w == o
	}
	return w.Key == o.Key && w.Next == o.Next && slices.Equal(w.Records, o.Records)
}

// with is w with records in place of its own, as of now.
func (w *keptWatched) with(records []keptWatchee, now time.Time) *keptWatched {
	out := *w
	out.Records, out.kept = records, now.UTC().Truncate(time.Second)
	out.Kept = out.kept.Format(time.RFC3339)
	return &out
}

// joinWatched is the records of both there and was, and how many it has from
// was. One of was whose number another has gets a new one: the logs in the
// cache at hand are marked with the numbers of there.
func joinWatched(there, was *keptWatched) (*keptWatched, int) {
	switch {
	case was == nil:
		return there, 0
	case there == nil:
		return was, len(was.Records)
	case len(there.Records) == 0:
		out := *was
		out.Next = max(there.Next, was.Next)
		return &out, len(was.Records)
	case there.Key != was.Key:
		return there, 0
	}
	out := *there
	out.Records, out.Next = slices.Clone(there.Records), max(there.Next, was.Next)
	if was.kept.After(there.kept) {
		out.Kept, out.kept = was.Kept, was.kept
	}
	n := 0
	for _, r := range was.Records {
		if slices.ContainsFunc(out.Records, func(x keptWatchee) bool { return x.code == r.code }) || len(out.Records) >= maxWatched {
			continue
		}
		if slices.ContainsFunc(out.Records, func(x keptWatchee) bool { return x.Number == r.Number }) {
			if out.Next > lastWatched {
				continue
			}
			r.Number = out.Next
			out.Next++
		}
		out.Records = append(out.Records, r)
		n++
	}
	return &out, n
}

func checkWatchedNote(note string) error {
	if utf8.RuneCountInString(note) > maxWatchedNote {
		return fmt.Errorf("the note is longer than %d characters", maxWatchedNote)
	}
	return checkText("note", note)
}

// ------------------------------------------------------------------ matching

// watchList are the watched records, to look up URLs in.
type watchList struct {
	code func(record string) [16]byte
	by   map[[16]byte]int
	// depths are how long the paths of records are, the longest first.
	depths []watchDepth
	// numbers are theirs, as an SQL list.
	numbers string
}

type watchDepth struct {
	parts        int
	whole, param bool // there are ones without a parameter, and with one
}

func newWatchList(w *keptWatched, key *redact.Redactor) *watchList {
	l := &watchList{code: key.WatchedCode, by: map[[16]byte]int{}}
	at := map[int]watchDepth{}
	var numbers []string
	for _, r := range w.Records {
		l.by[r.code] = r.Number
		d := at[r.Depth]
		at[r.Depth] = watchDepth{r.Depth, d.whole || !r.Param, d.param || r.Param}
		numbers = append(numbers, strconv.Itoa(r.Number))
	}
	l.depths = slices.SortedFunc(maps.Values(at), func(a, b watchDepth) int { return cmp.Compare(b.parts, a.parts) })
	l.numbers = strings.Join(numbers, ", ")
	return l
}

// watchPath is a path and its parameter however a URL has them written: read
// of its %20 and such, twice for S3's keys, without // and /../, and in small
// letters.
func watchPath(p, param string) (string, string) {
	for range 2 {
		if !strings.Contains(p, "%") {
			break
		}
		was := p
		if s, err := url.PathUnescape(p); err == nil {
			p = s
		}
		if p == was {
			break
		}
	}
	return strings.ToLower(path.Clean("/" + p)), strings.ToLower(param)
}

// of is the number of the watched record that a URL is for, 0 for none: of
// several it is under, the one with the longest path.
func (l *watchList) of(url, query string) int {
	p, param := hidepaths.RecordAt(url, query)
	if p == "" && param == "" {
		return 0
	}
	return l.find(watchPath(p, param))
}

func (l *watchList) find(p, param string) int {
	if n := l.at(p, param); n != 0 || !strings.Contains(p, ";") {
		return n
	}
	// Many servers take /patients/17;a=b for /patients/17.
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i], _, _ = strings.Cut(s, ";")
	}
	return l.at(path.Clean(strings.Join(parts, "/")), param)
}

func (l *watchList) at(p, param string) int {
	ends := []int{1} // of the path's first parts: none, one, two
	if p != "/" {
		for i := 1; i < len(p); i++ {
			if p[i] == '/' {
				ends = append(ends, i)
			}
		}
		ends = append(ends, len(p))
	}
	for _, d := range l.depths {
		if d.parts >= len(ends) {
			continue
		}
		under := p[:ends[d.parts]]
		if d.param && param != "" {
			if n := l.by[l.code(under+"?"+param)]; n != 0 {
				return n
			}
		}
		if d.whole {
			if n := l.by[l.code(under)]; n != 0 {
				return n
			}
		}
	}
	return 0
}

// watchedFunc is _watch_record(url, query): the number of the watched record
// that a request was for, NULL for none.
type watchedFunc struct{ e *Engine }

func (watchedFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_SMALLINT)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t, t}, ResultTypeInfo: out, SpecialNullHandling: true}
}

func (f watchedFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		l := f.e.watching.Load()
		if l == nil {
			return nil, nil
		}
		url, _ := v[0].(string)
		query, _ := v[1].(string)
		if n := l.of(url, query); n != 0 {
			return int16(n), nil
		}
		return nil, nil
	}}
}

// watchedSQL is the number of the watched record that a request in t was for.
func (e *Engine) watchedSQL(t *tableSet) string {
	urls, query := urlSQLOf(t.format)
	mark := watchedFn + "(" + urls + ", " + query + ")"
	if hasRecords(t.format, e.hide.Load()) {
		return "CASE WHEN " + recordCol + " IS NULL THEN " + mark + " ELSE " + watchedCol + " END"
	}
	return mark
}

// watchable are the logs that can tell of watched records.
func watchable(t *tableSet) bool {
	d := t.format.Dash
	return t.format.Trace != nil && d != nil && d.Path != "" && d.Client != "" && len(hideSpecs[t.format.Name].urls) > 0
}

// ------------------------------------------------------------------- keeping

// watch has w as the records that are watched. blockedMu must be held.
func (e *Engine) watch(w *keptWatched) {
	e.watchErr = ""
	if w == nil || len(w.Records) == 0 {
		e.watching.Store(nil)
		return
	}
	key, err := e.watchKey()
	if err == nil && key.KeyID() != w.Key {
		err = errWatchedKey
	}
	if err != nil {
		e.watchErr = withoutPath(err)
		e.watching.Store(nil)
		return
	}
	e.watching.Store(newWatchList(w, key))
}

// watchKey is the key that the codes of watched records are made with.
func (e *Engine) watchKey() (*redact.Redactor, error) {
	switch {
	case e.opts.HideKey != nil:
		return e.opts.HideKey()
	case e.opts.Redactor != nil:
		return e.opts.Redactor, nil
	}
	return nil, errors.New("there is no key to make the codes of watched records with")
}

// watchNeed says what keeps a run from having watched records.
func (opts *Options) watchNeed() error {
	switch {
	case opts.BlockedSealed:
		return errWatchedSealed
	case opts.BlockedPath == "":
		return errWatchedNoKeep
	}
	return nil
}

// watchProblem says why no watched record can be told in the logs, or nil.
func (e *Engine) watchProblem() error {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	switch {
	case e.blockedErr != "":
		return errWatchedUnread
	case e.watchErr != "":
		return errors.New(e.watchErr)
	}
	return nil
}

// WatchedRecords lists the records that are watched.
func (e *Engine) WatchedRecords() (*WatchedRecords, error) {
	if err := e.opts.watchNeed(); err != nil {
		return nil, err
	}
	e.refreshBlocked(time.Now())
	e.blockedMu.Lock()
	kept, unread := e.blocked.rest().watched, e.blockedErr != ""
	e.blockedMu.Unlock()
	if unread {
		return nil, fmt.Errorf("%w. To start over, delete %s", errWatchedUnread, e.opts.BlockedPath)
	}
	out := &WatchedRecords{Records: []WatchedRecord{},
		Alert:  slices.ContainsFunc(e.opts.Alerts, func(r AlertRule) bool { return r.Metric == "watched" }),
		Hidden: slices.ContainsFunc(e.tablesNow(), func(t *tableSet) bool { return watchable(t) && e.hide.Load().Paths() })}
	if kept != nil {
		for _, r := range kept.Records {
			out.Records = append(out.Records, WatchedRecord{Number: r.Number, Added: r.Added, Note: r.Note})
		}
	}
	if err := e.watchProblem(); err != nil {
		out.Problem = err.Error()
	}
	return out, nil
}

// OpenWatched is an engine for the list of watched records alone, for a
// command that changes it. It has no logs.
func OpenWatched(opts Options) *Engine {
	return &Engine{opts: opts}
}

// watchedNumber says when the watched record with that number was added.
func (e *Engine) watchedNumber(n int) (added string, err error) {
	w, err := e.WatchedRecords()
	if err != nil {
		return "", err
	}
	for _, r := range w.Records {
		if r.Number == n {
			if w.Problem != "" {
				return "", errors.New(w.Problem)
			}
			return r.Added, nil
		}
	}
	return "", ErrNotWatched
}

// watchedAsked is a path that somebody typed, as it is compared.
func watchedAsked(raw string) (p, param string, err error) {
	raw = strings.TrimSpace(raw)
	if err := checkText("path", raw); err != nil {
		return "", "", err
	}
	p, param = hidepaths.Record(raw)
	p = strings.TrimSuffix(p, recordUnder)
	switch {
	case raw == "":
		return "", "", errors.New("give the record's path, such as /patients/17")
	case strings.Contains(raw, hidepaths.Hidden):
		return "", "", errors.New("give the record's path whole: " + hidepaths.Hidden + " stands for any of them")
	case strings.Contains(p, "*"):
		return "", "", errors.New("give the record's path whole: everything under it is watched too")
	}
	if p, param = watchPath(p, param); p == "/" && param == "" {
		return "", "", errors.New("give the path of one record, such as /patients/17: everything is under /")
	}
	return p, param, nil
}

// CheckWatched is what is wrong with a path and a note for a watched record,
// before anything is looked up.
func CheckWatched(path, note string) error {
	_, _, err := watchedAsked(path)
	return cmp.Or(err, checkWatchedNote(strings.TrimSpace(note)))
}

// WatchRecord adds a record, by its path, to those that are watched, with a
// note for its owner. There is no telling the path from what is kept. was says
// that it was watched already.
func (e *Engine) WatchRecord(path, note string) (rec WatchedRecord, was bool, err error) {
	p, param, err := watchedAsked(path)
	note = strings.TrimSpace(note)
	if err = cmp.Or(err, checkWatchedNote(note), e.opts.watchNeed()); err != nil {
		return rec, false, err
	}
	key, err := e.watchKey()
	if err != nil {
		return rec, false, err
	}
	now := time.Now()
	err = e.editWatched(func(w *keptWatched) (*keptWatched, error) {
		switch {
		case w == nil:
			w = &keptWatched{Key: key.KeyID(), Next: 1}
		case w.Key != key.KeyID() && len(w.Records) > 0:
			return nil, errWatchedKey
		}
		records := slices.Clone(w.Records)
		if n := newWatchList(w, key).find(p, param); n != 0 {
			r := w.Records[slices.IndexFunc(w.Records, func(r keptWatchee) bool { return r.Number == n })]
			if r.code != key.WatchedCode(watchedAs(p, param)) {
				return nil, fmt.Errorf("watched record %d covers that one already: it is under its path", n)
			}
			rec, was = WatchedRecord{Number: n, Added: r.Added, Note: r.Note}, true
			return w, nil
		}
		switch {
		case len(records) >= maxWatched:
			return nil, fmt.Errorf("there are %d watched records, and no more can be: remove some", maxWatched)
		case w.Next > lastWatched:
			return nil, errors.New("all the numbers for watched records are used up")
		}
		code, depth := key.WatchedCode(watchedAs(p, param)), strings.Count(p, "/")
		if p == "/" {
			depth = 0 // any page with that parameter
		}
		rec = WatchedRecord{Number: w.Next, Added: now.UTC().Format(time.RFC3339), Note: note}
		out := w.with(append(records, keptWatchee{Number: rec.Number, Code: hex.EncodeToString(code[:]), Depth: depth, Param: param != "", Added: rec.Added, Note: note, code: code}), now)
		out.Key, out.Next = key.KeyID(), w.Next+1
		return out, nil
	})
	return rec, was, err
}

// watchedAs is what a record's code is made from.
func watchedAs(p, param string) string {
	if param == "" {
		return p
	}
	return p + "?" + param
}

// UnwatchRecord stops watching the record with that number.
func (e *Engine) UnwatchRecord(n int) error {
	if err := e.opts.watchNeed(); err != nil {
		return err
	}
	return e.editWatched(func(w *keptWatched) (*keptWatched, error) {
		if w == nil || !slices.ContainsFunc(w.Records, func(r keptWatchee) bool { return r.Number == n }) {
			return nil, ErrNotWatched
		}
		return w.with(slices.DeleteFunc(slices.Clone(w.Records), func(r keptWatchee) bool { return r.Number == n }), time.Now()), nil
	})
}

// editWatched changes which records are watched: fn gets those there are, nil
// for none ever.
func (e *Engine) editWatched(fn func(*keptWatched) (*keptWatched, error)) error {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	err := e.editBlocked(func(was *keptList) (*keptList, error) {
		r := was.rest()
		w, err := fn(r.watched)
		if err != nil {
			return nil, err
		}
		r.watched = w
		return was.put(r), nil
	})
	if errors.Is(err, errBlockedUnread) {
		return fmt.Errorf("%w. To start over, delete %s", errWatchedUnread, e.opts.BlockedPath)
	}
	return err
}

// ------------------------------------------------------------------- telling

func init() {
	caughtRules["watched"] = &caughtRule{window: time.Hour, since: true, across: true,
		one: "opening of a watched record", many: "openings of watched records", who: "opening",
		found: "of watched records", none: "nobody opened a watched record",
		needs: func(e *Engine) error {
			if err := e.opts.watchNeed(); err != nil {
				return err
			}
			return e.watchProblem()
		},
		idle: func(e *Engine, _ time.Time) string {
			if e.watching.Load() == nil {
				return errNoneWatched.Error()
			}
			return ""
		},
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.watchedIn(ctx, []*tableSet{t}, from, to)
		},
		windows: func(b *btRun, ctx context.Context, _ DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			l := b.e.watching.Load()
			if l == nil {
				return nil, errNoneWatched
			}
			look := &recordLook{e: b.e, a: &recordAsked{}, from: start, to: b.to}
			return b.windowsOf(ctx, "SELECT DISTINCT (epoch_us(time) - {origin}) // {w}\nFROM {t}\nWHERE "+look.sqlOf(b.t).Replace("{range} AND "+watchedOpened+" AND {watched} IN ("+l.numbers+")"), start, w)
		}}
}

// watchedOpened says that a request opened what it asked for: it got no error,
// wasn't sent elsewhere, and isn't a browser asking what it may ask.
const watchedOpened = "({status} IS NULL OR {status} < 300 OR {status} = 304) AND upper({method}) IS DISTINCT FROM 'OPTIONS'"

// watchedOn says whether the rule is checked: without a record a rule of
// security's says nothing.
func (e *Engine) watchedOn(r AlertRule) bool {
	return !r.set || e.watching.Load() != nil || e.watchProblem() != nil
}

// watchedIn lists who opened which watched records in [from, to) of tables: a
// person, or an address where the logs name nobody, once a day for each
// record, the newest first. A record goes by its number.
func (e *Engine) watchedIn(ctx context.Context, tables []*tableSet, from, to time.Time) ([]newItem, error) {
	w := e.watching.Load()
	if w == nil {
		return nil, nil
	}
	l := &recordLook{e: e, a: &recordAsked{}, out: &RecordView{}, from: from, to: to, watched: w.numbers, opened: true}
	var hits []*recordHit
	for _, t := range tables {
		if !watchable(t) {
			continue
		}
		h, err := l.find(ctx, t)
		if err != nil {
			return nil, err
		}
		hits = append(hits, h...)
	}
	if len(hits) == 0 {
		return nil, nil
	}
	slices.SortStableFunc(hits, func(a, b *recordHit) int { return b.at.Compare(a.at) })
	if err := giveBrowsers(hits); err != nil {
		return nil, err
	}
	if t := e.logTable(); t != nil {
		if err := l.users(ctx, t, hits); err != nil {
			return nil, err
		}
	}
	// Two logs can have the same requests: those of the one with more count.
	type in struct {
		client  string
		clients map[string]bool
		n       int64
	}
	type opening struct {
		number int
		name   string
		sure   bool
		logs   map[*tableSet]*in
		most   *in
	}
	at := map[string]*opening{}
	var order []string
	for _, h := range hits {
		name, who, sure := h.whose()
		client := h.client
		if ip, ok := loggedAddr(client); ok {
			client = ip
		}
		if who == "" {
			who = "@" + client
		}
		k := strings.Join([]string{strconv.Itoa(h.watched), h.at.Format(time.DateOnly), who}, " ")
		o := at[k]
		if o == nil {
			o = &opening{number: h.watched, name: name, sure: true, logs: map[*tableSet]*in{}}
			at[k] = o
			order = append(order, k)
		}
		o.sure = o.sure && sure
		x := o.logs[h.t]
		if x == nil {
			x = &in{client: client, clients: map[string]bool{}}
			o.logs[h.t] = x
		}
		x.n++
		x.clients[client] = true
		if o.most == nil || x.n > o.most.n {
			o.most = x
		}
	}
	var out []newItem
	for _, k := range order[:min(len(order), caughtLimit)] {
		o := at[k]
		n, from := plural(o.most.n, "request"), clientText(shown(ctx, "client_ip", o.most.client))
		if len(o.most.clients) > 1 {
			from = counted(int64(len(o.most.clients)), "address", "addresses")
		}
		by := "by someone at " + from + " (" + n + ")"
		if o.name != "" {
			by = "by " + e.userText(ctx, shown(ctx, "username", o.name)) + " (" + n + " from " + from + ")"
			if !o.sure {
				by = "perhaps " + by
			}
		}
		out = append(out, newItem{key: k, text: "record " + strconv.Itoa(o.number) + ", " + by})
	}
	return out, nil
}

// whose is the user a request is taken to be of, "" for none, and whether that
// is at least likely.
func (h *recordHit) whose() (name, who string, sure bool) {
	if !unsigned[strings.ToLower(h.named)] {
		return h.named, strings.ToLower(h.named), true
	}
	u := h.by
	if u == nil || u.failed {
		return "", "", false
	}
	apart := h.browser != "" && u.known && !u.same
	return u.name, u.who, !apart && (u.others == 0 || u.same && u.alike == 0)
}

// addWatched adds the watched records that were opened to a digest.
func (e *Engine) addWatched(ctx context.Context, d *Digest) {
	e.refreshBlocked(time.Now())
	problem := e.watchProblem()
	if e.opts.watchNeed() != nil || e.watching.Load() == nil && problem == nil {
		return
	}
	var tables []*tableSet
	for _, t := range e.tablesNow() {
		if watchable(t) && d.has(t.name) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		return
	}
	list, err := e.watchedIn(ctx, tables, d.From, d.To)
	if f, ok := foundOf(ctx, "watched", list, cmp.Or(err, problem)); ok {
		d.Watched = &f
	}
}
