package engine

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
)

// What a user opened: RecordOpens the other way around. It finds the requests
// for records in every log that has paths, patients' pages and documents, of
// which the user was whom the application's log named last at the address, with
// the browser. A page is a record when its path has a number or an ID in it,
// and a document is one whatever its name is.
//
// Where paths are hidden the code of each (hidepaths.Codes) tells one record
// from another on a day, and not which one it is.

// UserOpensRequest asks what a user opened; the rest is as in RecordRequest.
type UserOpensRequest struct {
	User   string `json:"user"`
	Table  string `json:"table"`
	Last   int    `json:"last"`
	From   string `json:"from"`
	To     string `json:"to"`
	Redact bool   `json:"redact"`
}

// UserOpensView is what a user opened.
type UserOpensView struct {
	User string      `json:"user"`
	From string      `json:"from"`
	To   string      `json:"to"`
	Logs []RecordLog `json:"logs"`
	// Opens are the records, each once for a day, an address and a log, the
	// newest first. MoreOpens is how many more there are.
	Opens     []RecordOpen `json:"opens"`
	MoreOpens int          `json:"more_opens,omitempty"`
	// Requests are those in Opens, and MoreRequests the older ones that
	// weren't looked at closely.
	Requests     int64 `json:"requests"`
	MoreRequests int64 `json:"more_requests,omitempty"`
	// Records are how many different ones that was: a hidden one counts for
	// each day.
	Records int `json:"records"`
	// Hidden: some paths are hidden, and only their codes tell them apart.
	Hidden bool `json:"hidden,omitempty"`
	// NamedIn is the log that says who was at an address, "" without one.
	NamedIn   string   `json:"named_in,omitempty"`
	Says      []string `json:"says"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// Check is what is wrong with the name, before anything is looked up.
func (req UserOpensRequest) Check() error {
	_, err := userName(req.User)
	return err
}

// UserOpens finds the records a user opened.
func (e *Engine) UserOpens(ctx context.Context, req UserOpensRequest) (*UserOpensView, error) {
	started := time.Now()
	name, err := userName(req.User)
	if err != nil {
		return nil, err
	}
	for _, v := range []struct{ what, s string }{{"table", req.Table}, {"time", req.From}, {"time", req.To}} {
		if err := checkText(v.what, v.s); err != nil {
			return nil, err
		}
	}
	if req.Redact && e.opts.Redactor == nil {
		return nil, ErrNoRedact
	}
	log := e.logTable()
	tables, err := e.recordTables(req.Table)
	if err != nil {
		return nil, err
	}
	if log == nil && !slices.ContainsFunc(tables, func(t *tableSet) bool { return namedIn[t.format.Name] != "" }) {
		return nil, errors.New("these logs name no users: that takes an application's log, from CloudWatch")
	}
	out := &UserOpensView{Logs: []RecordLog{}, Opens: []RecordOpen{}, Says: []string{}}
	l := &recordLook{e: e, a: &recordAsked{}, out: &RecordView{}}
	if l.from, l.to, err = e.recordSpan(ctx, RecordRequest{Last: req.Last, From: req.From, To: req.To}, tables); err != nil {
		return nil, e.lookFailed(ctx, err)
	}
	out.From, out.To = l.from.Format(time.RFC3339), l.to.Format(time.RFC3339)
	if log != nil {
		out.NamedIn = log.name
		if name, err = e.userLabeled(ctx, log, name, minDashTime, maxDashTime); err != nil {
			return nil, err
		}
	}
	var hits []*recordHit
	for _, t := range tables {
		h, all, err := e.openedBy(ctx, recordsAsked{t: t, log: log, from: l.from, to: l.to}, name)
		if err != nil {
			return nil, e.lookFailed(ctx, err)
		}
		hits = append(hits, h...)
		out.Requests += all
		out.Logs = append(out.Logs, RecordLog{Table: t.name, Title: t.format.Title, Requests: all})
	}
	slices.SortStableFunc(hits, func(a, b *recordHit) int { return b.at.Compare(a.at) })
	hits = hits[:min(len(hits), recordRequests)]
	out.Requests, out.MoreRequests = int64(len(hits)), out.Requests-int64(len(hits))
	if err := giveBrowsers(hits); err != nil {
		return nil, e.lookFailed(ctx, err)
	}
	if log != nil && len(hits) > 0 {
		if err := l.users(ctx, log, hits); err != nil {
			return nil, e.lookFailed(ctx, err)
		}
	}
	out.group(l, hits)
	if out.User, err = e.writtenAs(ctx, log, name); err != nil {
		return nil, e.lookFailed(ctx, err)
	}
	out.says(l)
	if out.User == "" {
		out.User = name
	}
	if req.Redact {
		out.redact(e.opts.Redactor)
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// openedBy finds the newest requests for records in a log that a user may
// have made, and how many there are in all.
func (e *Engine) openedBy(ctx context.Context, a recordsAsked, name string) (out []*recordHit, all int64, err error) {
	var args sqlArgs
	a.user = func() string { return args.bind(name) }
	a.more = "CAST(" + orNull(methodSQL(a.t)) + " AS VARCHAR) AS method"
	rows, err := e.db.QueryContext(ctx, e.askersSQL(a)+`
SELECT time, client, agent, method, status, signed, p, q, code, count(*) OVER () AS n
FROM whose
WHERE who = lower(`+args.bind(name)+`) AND `+oneRecord+`
ORDER BY time DESC, client, p LIMIT `+strconv.Itoa(recordRequests), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		h := &recordHit{t: a.t}
		var client, agent, method, named, path, param sql.NullString
		if err := rows.Scan(&h.at, &client, &agent, &method, &h.status, &named, &path, &param, &h.code, &all); err != nil {
			return nil, 0, err
		}
		h.at, h.client, h.agent, h.method, h.named, h.path = h.at.UTC(), client.String, agent.String, method.String, named.String, path.String
		switch {
		case param.String != "":
			h.path += "?" + param.String
		case h.code.Valid && !strings.Contains(h.path, hidepaths.Hidden):
			h.path += "?" + hidepaths.Hidden // it is the parameter that is
		}
		out = append(out, h)
	}
	return out, all, rows.Err()
}

// writtenAs is the user as the newest line of log that names them has it, ""
// when none does.
func (e *Engine) writtenAs(ctx context.Context, log *tableSet, name string) (string, error) {
	if log == nil {
		return "", nil
	}
	var as sql.NullString
	err := e.db.QueryRowContext(ctx, "SELECT max_by(username, time) FROM "+log.name+" WHERE lower(username) = lower(?)", name).Scan(&as)
	return as.String, err
}

// group puts hits together: what the user asked for of one record, on one
// day from one address, is one row.
func (o *UserOpensView) group(l *recordLook, hits []*recordHit) {
	at := map[string]*recordGroup{}
	var groups []*recordGroup
	records := map[string]bool{}
	for _, h := range hits {
		day := h.at.Format(time.DateOnly)
		record := h.path
		if h.code.Valid {
			o.Hidden = true
			record = strings.Join([]string{h.path, day, h.client, strconv.FormatInt(h.code.Int64, 10)}, "\x00")
		}
		records[record] = true
		signed := !unsigned[strings.ToLower(h.named)]
		if signed {
			h.by = nil
		}
		k := strings.Join([]string{h.t.name, day, h.client, record}, "\x00")
		g := at[k]
		if g == nil {
			g = &recordGroup{RecordOpen: RecordOpen{Table: h.t.name, Client: h.client, Last: FormatTime(h.at, "TIMESTAMP"), Browser: h.browser, Path: h.path},
				named: signed, methods: map[string]int64{}, paths: map[string]int64{}}
			at[k] = g
			groups = append(groups, g)
		}
		g.add(h)
	}
	o.Records, o.MoreOpens = len(records), max(len(groups)-recordOpens, 0)
	for _, g := range groups[:min(len(groups), recordOpens)] {
		g.finish(l)
		o.Opens = append(o.Opens, g.RecordOpen)
	}
}

// says puts what was found in sentences.
func (o *UserOpensView) says(l *recordLook) {
	say := func(s string) { o.Says = append(o.Says, s) }
	var refused, elsewhere int64
	for _, r := range o.Opens {
		refused, elsewhere = refused+r.Refused, elsewhere+r.Elsewhere
	}
	switch {
	case o.Requests > 0:
		s := several(int64(o.Records), "record", "records") + " in " + several(o.Requests, "request", "requests")
		switch {
		case refused > 0 && elsewhere > 0:
			s += ": " + commas(refused) + " got an error, and " + commas(elsewhere) + map[bool]string{true: " was", false: " were"}[elsewhere == 1] + " sent to another page"
		case refused > 0:
			s += ", " + commas(refused) + " of which got an error"
		case elsewhere > 0:
			s += ", " + commas(elsewhere) + " of which " + map[bool]string{true: "was", false: "were"}[elsewhere == 1] + " sent to another page"
		}
		say(s + ".")
	case o.User == "" && o.NamedIn != "":
		say("No line of " + o.NamedIn + " names this user. The name has to be as the log has it, in small or capital letters.")
	default:
		say("These logs have no request for a record that goes back to this user.")
	}
	if o.MoreRequests > 0 {
		say("Those are the newest: " + commas(o.MoreRequests) + " older ones weren't looked at, for which give an earlier time range.")
	}
	if o.Hidden {
		say("Where a path is hidden in these logs, a line is one record, or now and then two that have the same code, and which one can't be told. The same one on another day is another line, and is counted again.")
	}
	if !l.namedTo.IsZero() && (l.from.Before(l.namedFrom.Add(-time.Hour)) || l.to.After(l.namedTo.Add(whoBefore))) {
		say(o.NamedIn + " has lines from " + l.namedFrom.Format("2006-01-02 15:04") + " to " + l.namedTo.Format("2006-01-02 15:04") + " UTC. Who made the requests from before that, or long after, isn't known.")
	}
}

// redact puts labels in place of names, addresses and paths.
func (o *UserOpensView) redact(rd *redact.Redactor) {
	o.User = rd.Value(redact.Person, o.User)
	redactOpens(rd, o.Opens)
}

// Table is what the user opened as rows, for a terminal or a spreadsheet.
func (o *UserOpensView) Table() (cols, types []string, rows [][]any) {
	return opensTable(o.Opens, false, false, true)
}

// File is what the user opened as a file for a spreadsheet.
func (o *UserOpensView) File() (*BlocklistFile, error) {
	text, err := opensCSV(o.Table())
	return &BlocklistFile{Name: "local-athena-user-records.csv", Type: "text/csv", What: "What the user opened, a line for each record, address and day", Text: text}, err
}
