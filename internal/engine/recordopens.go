package engine

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// Who opened a record: a patient's page, a document. Given its path, this
// finds the requests for it in every log that has paths, and for each, whom
// the application's log names at the address it came from (logwho.go).
//
// Where paths are hidden (--hide-paths) the record isn't in the logs as read,
// but each request for one has a code made from the client, the day and the
// path (hidepaths.Codes). The path asked about gives, with each client and
// day, the code its requests would have. One with another code was for another
// record, for certain; one with the same code is nearly always for this one,
// and how nearly can be told (chances).
//
// The path someone asks about says as much as one in the logs, so it goes no
// further than the queries' parameters: it is in no answer, and no error.

// RecordRequest asks who opened a record: From and To narrow what of the
// logs is looked at, as Last does, the seconds before the newest request.
type RecordRequest struct {
	Path string `json:"path"`
	// Watched is the number of a watched record (watched.go), in place of a path.
	Watched int `json:"watched"`
	// Table is the one log to look in, "" for all that have paths.
	Table string `json:"table"`
	Last  int    `json:"last"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Redact puts labels in place of addresses and names.
	Redact bool `json:"redact"`
}

// RecordView is who opened a record.
type RecordView struct {
	// From and To are what of the logs was looked at.
	From string      `json:"from"`
	To   string      `json:"to"`
	Logs []RecordLog `json:"logs"`
	// Opens are who asked for it, by the day, the newest first. MoreOpens is
	// how many more there are.
	Opens     []RecordOpen `json:"opens"`
	MoreOpens int          `json:"more_opens,omitempty"`
	// Requests are those in Opens, and MoreRequests the older ones that
	// weren't looked at closely.
	Requests     int64 `json:"requests"`
	MoreRequests int64 `json:"more_requests,omitempty"`
	// Users are how many different ones are in Opens, and Clients how many
	// addresses.
	Users   int `json:"users"`
	Clients int `json:"clients"`
	// Hidden: the logs as read don't have the path; what they show in its
	// place is Shown.
	Hidden bool   `json:"hidden,omitempty"`
	Shown  string `json:"shown,omitempty"`
	// Under: it is all paths under one that were asked about.
	Under bool `json:"under,omitempty"`
	// Watched is the number of the watched record that was asked about, or
	// that the path is for.
	Watched int `json:"watched,omitempty"`
	// NamedIn is the log that says who was at an address, "" without one.
	NamedIn string `json:"named_in,omitempty"`
	// Says is what that comes to, in a few sentences.
	Says      []string `json:"says"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// RecordLog is one log that was looked in.
type RecordLog struct {
	Table    string `json:"table"`
	Title    string `json:"title"`
	Requests int64  `json:"requests"`
	// For hidden paths: how many clients' days have such a path, how many of
	// those have the record's code, and how many would by chance alone.
	Days     int64   `json:"days,omitempty"`
	Matched  int64   `json:"matched,omitempty"`
	ByChance float64 `json:"by_chance,omitempty"`
}

// RecordOpen is what one client asked of a record on one day, as one user.
type RecordOpen struct {
	// User is whom the logs name; Says, how sure that is, and Sure in a
	// word: named (the request's own log says so), likely, maybe, or doubt.
	User   string      `json:"user,omitempty"`
	Sure   string      `json:"sure,omitempty"`
	Says   string      `json:"says,omitempty"`
	Table  string      `json:"table"`
	Client string      `json:"client"`
	Geo    *geoip.Info `json:"geo,omitempty"`
	Cloud  string      `json:"cloud,omitempty"`
	// Browser is what they asked with, and Path what for, when not one path
	// was asked about: the one they asked for the most, of Paths.
	Browser string `json:"browser,omitempty"`
	Path    string `json:"path,omitempty"`
	Paths   int    `json:"paths,omitempty"`
	// Requests they made, by Methods (GET 3, PUT 1), and how many of them
	// were answered with an error (4xx, 5xx), so that nothing was opened.
	Requests int64 `json:"requests"`
	Refused  int64 `json:"refused,omitempty"`
	// Elsewhere are those that were sent on to another address, such as a
	// login page's: those opened nothing either.
	Elsewhere int64  `json:"elsewhere,omitempty"`
	Methods   string `json:"methods,omitempty"`
	First     string `json:"first"`
	Last      string `json:"last"`
	// Other is how likely it is, from 0 to 1, that this was another record,
	// whose code is the same by chance. 0 where the path is shown.
	Other float64 `json:"other,omitempty"`
}

const (
	recordRequests = 5000 // how many of the newest requests are looked at closely
	recordOpens    = 500
	recordUnder    = "/*"
)

// namedIn are the logs of requests that say who made one.
var namedIn = map[string]string{
	"s3": "requester", "web": "remote_user", "traefik": "remote_user", "apigw": `coalesce("user", caller)`,
	"lattice": "coalesce(caller_principal, resolved_user)",
}

// unsigned are what those say for a request nobody signed.
var unsigned = map[string]bool{"": true, "-": true, "anonymous": true, "unknown": true}

// recordAsked is the record asked about, as a log may have it written.
type recordAsked struct {
	paths []string // as it was typed, and with its %20 and such read, or written
	again []string // and written twice over, as S3 does with the keys it is asked for by name
	param string   // the parameter that says which record it is: patientId=17
	under bool
}

// Check is what is wrong with the path, before anything is looked up.
func (req RecordRequest) Check() error {
	_, err := req.asked()
	return err
}

func (req RecordRequest) asked() (*recordAsked, error) {
	raw := strings.TrimSpace(req.Path)
	switch {
	case req.Watched < 0 || req.Watched > lastWatched:
		return nil, ErrNotWatched
	case req.Watched > 0 && raw != "":
		return nil, errors.New("give the record's path, or the number of a watched one, not both")
	case req.Watched > 0:
		return &recordAsked{}, nil
	}
	if err := checkText("path", raw); err != nil {
		return nil, err
	}
	a := &recordAsked{}
	path, param := hidepaths.Record(raw)
	switch {
	case raw == "":
		return nil, errors.New("give the record's path, such as /patients/17")
	case strings.Contains(raw, hidepaths.Hidden):
		return nil, errors.New("give the record's path whole: " + hidepaths.Hidden + " stands for any of them")
	case strings.HasSuffix(path, recordUnder):
		a.under, path = true, strings.TrimSuffix(path, "*")
	case strings.Contains(path, "*"):
		return nil, errors.New("give the record's path whole, or end it in " + recordUnder + " for everything under it")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if a.under && path == "/" {
		return nil, errors.New("give a path before the " + recordUnder + ": everything is under /")
	}
	a.param = param
	a.add(path)
	plain := path
	if p, err := url.PathUnescape(path); err == nil && checkText("path", p) == nil {
		plain = p
		a.add(p)
	}
	// What writes a URL leaves different marks as they are: a browser, a
	// script in a page (encodeURIComponent), and stricter programs.
	for _, asIs := range []string{"!$&'()*+,:;=@[]|^", "!'()*", ""} {
		once := percent(plain, asIs)
		a.add(once)
		if twice := percent(once, asIs); twice != once && !slices.Contains(a.again, twice) {
			a.again = append(a.again, twice)
		}
	}
	return a, nil
}

func (a *recordAsked) add(p string) {
	if !slices.Contains(a.paths, p) {
		a.paths = append(a.paths, p)
	}
}

// percent writes a path as a URL has it, with the marks in asIs left.
func percent(path, asIs string) string {
	var b strings.Builder
	for _, c := range []byte(path) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/-_.~"+asIs, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// url is the path p as a log's URL has it.
func (a *recordAsked) url(p string) string {
	if a.param == "" {
		return p
	}
	return p + "?" + a.param
}

// recordLook is one look at who opened a record.
type recordLook struct {
	e        *Engine
	a        *recordAsked
	out      *RecordView
	from, to time.Time
	// unnamed are the requests from before or after what the application's
	// log has, which is namedFrom to namedTo.
	unnamed            int64
	namedFrom, namedTo time.Time
	// watched are the numbers of watched records to look for, as an SQL list,
	// in place of a path, and opened leaves out what opened nothing.
	watched string
	opened  bool
	added   string // when the one was that is looked for
}

// recordHit is a request for the record.
type recordHit struct {
	t                     *tableSet
	at                    time.Time
	client, agent, method string
	status                sql.NullInt64
	named, path           string
	code                  sql.NullInt64 // of a hidden one, in what a user opened
	watched               int           // the number of the watched record it is for, where that was looked for
	other                 float64

	browser string
	by      *recordUser
}

// recordUser is whom the application's log names for a request.
type recordUser struct {
	name, who string
	// failed: only logins that failed name them there. same: a line has the
	// request's browser, and known: it has one at all.
	failed, same, known bool
	// others are the other users named there, and alike those of them that
	// the browser doesn't tell from this one.
	others, alike int64
	before        time.Duration
}

// RecordOpens finds who opened a record.
func (e *Engine) RecordOpens(ctx context.Context, req RecordRequest) (*RecordView, error) {
	started := time.Now()
	a, err := req.asked()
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
	fail := func(err error) error { return e.lookFailed(ctx, err) }
	tables, err := e.recordTables(req.Table)
	if err != nil {
		return nil, err
	}
	l := &recordLook{e: e, a: a, out: &RecordView{Logs: []RecordLog{}, Opens: []RecordOpen{}, Says: []string{}, Under: a.under, Watched: req.Watched}}
	e.refreshBlocked(started) // for the watched records
	if req.Watched > 0 {
		if l.added, err = e.watchedNumber(req.Watched); err != nil {
			return nil, err
		}
		l.watched = strconv.Itoa(req.Watched)
	} else if w := e.watching.Load(); w != nil {
		if p, param, err := watchedAsked(req.Path); err == nil {
			l.out.Watched = w.find(p, param)
		}
	}
	if l.from, l.to, err = e.recordSpan(ctx, req, tables); err != nil {
		return nil, fail(err)
	}
	l.out.From, l.out.To = l.from.Format(time.RFC3339), l.to.Format(time.RFC3339)
	var hits []*recordHit
	for _, t := range tables {
		h, err := l.find(ctx, t)
		if err != nil {
			return nil, fail(err)
		}
		hits = append(hits, h...)
	}
	slices.SortStableFunc(hits, func(a, b *recordHit) int { return b.at.Compare(a.at) })
	if more := len(hits) - recordRequests; more > 0 {
		hits = hits[:recordRequests]
	}
	for _, g := range l.out.Logs {
		l.out.Requests += g.Requests
	}
	l.out.Requests, l.out.MoreRequests = int64(len(hits)), l.out.Requests-int64(len(hits))
	if err := giveBrowsers(hits); err != nil {
		return nil, fail(err)
	}
	if t := e.logTable(); t != nil {
		l.out.NamedIn = t.name
		if err := l.users(ctx, t, hits); err != nil {
			return nil, fail(err)
		}
	}
	l.group(hits)
	l.says(ctx)
	if req.Redact {
		l.redact(e.opts.Redactor)
	}
	l.out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return l.out, nil
}

// lookFailed is the error of a look in the logs, err, as it can be shown.
func (e *Engine) lookFailed(ctx context.Context, err error) error {
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ErrCancelled
	case e.opts.Lazy:
		return e.hideError(err) // it can quote a line of a file
	}
	return err
}

// recordTables are the logs of requests that have paths and addresses, or
// the one of them called name.
func (e *Engine) recordTables(name string) (tables []*tableSet, err error) {
	var names []string
	for _, t := range e.requestTables() {
		if t.format.Dash == nil || t.format.Dash.Path == "" || t.format.Dash.Client == "" {
			continue
		}
		names = append(names, t.name)
		if name == "" || strings.EqualFold(name, t.name) {
			tables = append(tables, t)
		}
	}
	switch {
	case len(names) == 0:
		return nil, errors.New("these logs have no requests with paths in them: load those of a load balancer, CloudFront, S3, API Gateway or a web server")
	case len(tables) == 0:
		return nil, fmt.Errorf("no such log of requests (those here: %s)", strings.Join(names, ", "))
	}
	return tables, nil
}

// giveBrowsers reads the browsers in hits' user agents.
func giveBrowsers(hits []*recordHit) error {
	browsers := map[string]string{"": "", "-": ""}
	for _, h := range hits {
		b, ok := browsers[h.agent]
		if !ok {
			var err error
			if b, err = browserOf(h.agent); err != nil {
				return err
			}
			browsers[h.agent] = b
		}
		h.browser = b
	}
	return nil
}

// recordSpan is what of the logs to look at: all of it, unless req says.
func (e *Engine) recordSpan(ctx context.Context, req RecordRequest, tables []*tableSet) (from, to time.Time, err error) {
	for _, t := range tables {
		var lo, hi sql.NullTime
		if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi); err != nil {
			return from, to, err
		}
		if lo.Valid && (from.IsZero() || lo.Time.Before(from)) {
			from = lo.Time.UTC()
		}
		if hi.Valid {
			to = later(to, hi.Time.UTC())
		}
	}
	if from.IsZero() {
		return from, to, errors.New("these logs have no requests yet")
	}
	from, to = from.Truncate(time.Second), to.Truncate(time.Second).Add(time.Second)
	if req.Last > 0 && req.Last < int(to.Sub(from)/time.Second) {
		return to.Add(-time.Duration(req.Last) * time.Second), to, nil
	}
	if req.From != "" {
		if from, err = ParseTime(req.From); err != nil {
			return from, to, err
		}
	}
	if req.To != "" {
		if to, err = ParseTime(req.To); err != nil {
			return from, to, err
		}
	}
	if !to.After(from) {
		return from, to, errors.New("the end of the time range must come after its start")
	}
	return from, to, nil
}

// recordSQL is what the queries have of a log: its columns, and how the
// record reads in it.
type recordSQL struct {
	*strings.Replacer
	urlIn string // what goes before a path in the log's URLs
	strip bool   // a path has no / before it there: S3's keys
	coded bool   // its hidden records have codes
	// shown are the record's path where it isn't hidden; hidden is what such
	// a path reads as where it is, or its parameter is, and urls what its
	// code is made from.
	shown, hidden, urls []string
}

func (l *recordLook) sqlOf(t *tableSet) *recordSQL {
	d, tr := t.format.Dash, t.format.Trace
	text := func(sql string) string {
		if sql == "" {
			sql = "NULL"
		}
		return "CAST(" + sql + " AS VARCHAR)"
	}
	s := &recordSQL{strip: t.format.Name == "s3", coded: hasRecords(t.format, l.e.hide.Load())}
	if strings.HasPrefix(d.Path, "url_extract_path(") {
		s.urlIn = "https://host:443"
	}
	method := ""
	if tr != nil {
		method = tr.Method
	}
	s.Replacer = strings.NewReplacer("{t}", t.name, "{client}", text(d.Client), "{status}", "TRY_CAST("+d.Status+" AS INTEGER)", "{method}", text(method), "{agent}", text(d.UserAgent),
		"{watched}", "("+l.e.watchedSQL(t)+")", "{named}", text(namedIn[t.format.Name]), "{bare}", bareIn(d), "{url}", text(urlSQL(tr, d)), "{range}", betweenSQL(l.from, l.to))
	return s
}

func bareIn(d *logformat.Dash) string { return strings.ReplaceAll(bareSQL, "{raw_path}", d.Path) }

// reads fills in how the record reads in t, by reading a request for it with
// the SQL that t's own were read with.
func (l *recordLook) reads(ctx context.Context, t *tableSet, s *recordSQL) error {
	f, rules, spec := t.format, l.e.hide.Load(), hideSpecs[t.format.Name]
	add := func(to *[]string, v string) {
		if !slices.Contains(*to, v) {
			*to = append(*to, v)
		}
	}
	paths := l.a.paths
	if s.strip {
		paths = slices.Concat(paths, l.a.again)
	}
	if !rules.Active() || len(spec.urls) == 0 {
		s.shown = paths
		return nil
	}
	for _, p := range paths {
		if s.strip {
			p = strings.TrimPrefix(p, "/")
		}
		have := map[string]bool{"time": true, f.Dash.Client: true}
		parse := "SELECT TIMESTAMP '2000-01-01' AS time, '' AS " + f.Dash.Client
		var args sqlArgs
		put := func(col, v string) {
			have[col] = true
			parse += ", CAST(" + args.bind(v) + " AS VARCHAR) AS " + col
		}
		if spec.method != "" {
			put(spec.method, "GET")
		}
		for i, u := range spec.urls {
			switch {
			case i == 0:
				put(u, s.urlIn+l.a.url(p))
			case u == "transformed_uri":
				put(u, "")
			default:
				put(u, p)
			}
		}
		for _, c := range f.Columns {
			if spec.kinds[c.Name] == hidepaths.Query && !have[c.Name] {
				put(c.Name, l.a.param)
			}
		}
		var cols []hiddenCol
		for _, c := range hiddenCols(f, rules) {
			if have[c.name] {
				cols = append(cols, c)
			}
		}
		read := func(col, from string, args []any, to ...any) error {
			return l.e.db.QueryRowContext(ctx, "SELECT coalesce("+bareIn(f.Dash)+", '')"+col+" FROM ("+from+")", args...).Scan(to...)
		}
		var is, as string
		var coded bool
		if err := read("", parse, args, &is); err != nil {
			return err
		}
		if err := read(", "+recordCol+" IS NOT NULL", hideRecords(f, parse, cols, false), args, &as, &coded); err != nil {
			return err
		}
		// The parameter can be hidden alone: /report?patientId={hidden}.
		param := l.a.param != "" && !strings.Contains(rules.Value(hidepaths.URL, "", l.a.url(p)), l.a.param)
		switch {
		case is != as:
			l.out.Hidden, l.out.Shown = true, as
		case param:
			l.out.Hidden, l.out.Shown = true, as+"?"+hidepaths.Hidden
		}
		if is == as && !param {
			add(&s.shown, is)
		}
		if coded {
			add(&s.hidden, as)
			add(&s.urls, l.a.url(p))
		}
	}
	switch {
	case len(s.shown) > 0:
	case l.a.under:
		return errUnderHidden
	case !s.coded:
		return errNoCodes
	}
	return nil
}

var (
	errUnderHidden = errors.New("that path is hidden in these logs (--hide-paths), and a hidden one can only be looked for whole: leave out the " + recordUnder)
	errNoCodes     = errors.New("that path is hidden in these logs (--hide-paths), and they have no codes to look for it by: only what a path's own line in that file hides gets one, with the key in the cache folder")
)

// codedDay is a client's day with a request for the record, by its code.
type codedDay struct {
	client, day string
	code        int64
	other       float64
}

// days finds the clients' days that have the code of the record, and how
// likely each is to have it for another one.
func (l *recordLook) days(ctx context.Context, s *recordSQL, g *RecordLog) ([]codedDay, error) {
	var args sqlArgs
	masks := binds(&args, s.hidden)
	codes := make([]string, len(s.urls))
	for i, u := range s.urls {
		codes[i] = "_hide_record(client, day, " + args.bind(u) + ", '', '', '')"
	}
	n := strconv.Itoa(hidepaths.Codes)
	// That many different records share the codes there are: as in different.
	chance := "1 - pow(1 - 1.0 / " + n + ", -" + n + " * ln(1 - least(len(codes), " + n + " - 1) / " + n + ".0) * " + strconv.Itoa(len(codes)) + ")"
	rows, err := l.e.db.QueryContext(ctx, s.Replace(`WITH days AS (
  SELECT {client} AS client, strftime(time, '%Y-%m-%d') AS day, list(DISTINCT `+recordCol+`) AS codes
  FROM {t}
  WHERE {range} AND `+recordCol+` IS NOT NULL AND {bare} IN (`+masks+`)
  GROUP BY ALL
), asked AS MATERIALIZED (
  SELECT client, day, `+chance+` AS chance, list_intersect(codes, [`+strings.Join(codes, ", ")+`]) AS hit
  FROM days
)
SELECT * FROM (SELECT NULL AS client, '' AS day, count(*) AS n, coalesce(sum(chance), 0.0) AS chance, count(*) FILTER (WHERE len(hit) > 0) AS matched FROM asked)
UNION ALL
SELECT * FROM (SELECT client, day, unnest(hit), chance, 0 FROM asked WHERE len(hit) > 0 ORDER BY day DESC, client LIMIT `+strconv.Itoa(recordRequests)+`)`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []codedDay
	for rows.Next() {
		var client sql.NullString
		var d codedDay
		var matched int64
		if err := rows.Scan(&client, &d.day, &d.code, &d.other, &matched); err != nil {
			return nil, err
		}
		if !client.Valid {
			g.Days, g.ByChance, g.Matched = d.code, d.other, matched
			continue
		}
		d.client = client.String
		out = append(out, d)
	}
	for i := range out {
		out[i].other = likelyOther(out[i].other, *g)
	}
	return out, rows.Err()
}

// likelyOther is how likely it is that a client's day that has the record's
// code has it for another record. chance is how likely that code is there by
// chance. How many days have it for the record itself is what is left of
// those that have it once the ones by chance are taken off: of few, some
// doubt stays.
func likelyOther(chance float64, g RecordLog) float64 {
	real := max(float64(g.Matched)-g.ByChance, 0.5) / float64(g.Days+1)
	return (1 - real) * chance / (real + (1-real)*chance)
}

func binds(args *sqlArgs, list []string) string {
	at := make([]string, len(list))
	for i, v := range list {
		at[i] = args.bind(v)
	}
	return strings.Join(at, ", ")
}

// find finds the newest requests for the record in t.
func (l *recordLook) find(ctx context.Context, t *tableSet) ([]*recordHit, error) {
	s, mark := l.sqlOf(t), "0"
	if l.watched != "" {
		mark = "{watched}"
	} else if err := l.reads(ctx, t, s); err != nil {
		return nil, err
	}
	g := RecordLog{Table: t.name, Title: t.format.Title}
	var days []codedDay
	if len(s.hidden) > 0 && !l.a.under {
		var err error
		if days, err = l.days(ctx, s, &g); err != nil {
			return nil, err
		}
	}
	// The two kinds of requests: where the path is shown, by it, and where
	// it is hidden, by the code it has for that client on that day.
	query := func(cols, end string) (string, []any) {
		var args sqlArgs
		var from []string
		if len(s.shown) > 0 {
			is := "{bare} IN (" + binds(&args, s.shown) + ")"
			if l.a.under {
				is = ""
				for i, p := range s.shown {
					if i > 0 {
						is += " OR "
					}
					is += "starts_with({bare} || '/', " + args.bind(strings.TrimSuffix(p, "/")+"/") + ")"
				}
			}
			if l.a.param != "" {
				is = "(" + is + ") AND contains({url}, '=') AND trim(" + paramSQL + ", '?&') = " + args.bind(l.a.param)
			}
			from = append(from, "SELECT "+cols+", -1 AS hit\nFROM {t}\nWHERE {range} AND ("+is+")")
		}
		if l.watched != "" {
			is := "{watched} IN (" + l.watched + ")"
			if l.opened {
				is += " AND " + watchedOpened
			}
			from = append(from, "SELECT "+cols+", -1 AS hit\nFROM {t}\nWHERE {range} AND "+is)
		}
		if len(days) > 0 {
			vals := make([]string, len(days))
			for i, d := range days {
				vals[i] = fmt.Sprintf("(%d, %s, %s, %d)", i, alb.SQLString(d.client), alb.SQLString(d.day), d.code)
			}
			from = append(from, "SELECT "+cols+", hit\nFROM {t} JOIN (VALUES "+strings.Join(vals, ", ")+") AS h(hit, h_client, h_day, h_code)\n  ON "+recordCol+" = h_code AND {client} = h_client AND strftime(time, '%Y-%m-%d') = h_day\nWHERE {range} AND {bare} IN ("+binds(&args, s.hidden)+")")
		}
		if len(from) == 0 {
			return "", nil
		}
		return s.Replace(strings.Replace(end, "{found}", "("+strings.Join(from, "\nUNION ALL\n")+")", 1)), args
	}
	q, args := query("time, {client} AS client, {agent} AS agent, {method} AS method, {status} AS status, {named} AS named, {bare} AS path, "+mark+" AS watched",
		"SELECT * FROM {found} ORDER BY time DESC, client LIMIT "+strconv.Itoa(recordRequests+1))
	if q == "" {
		l.out.Logs = append(l.out.Logs, g)
		return nil, nil
	}
	rows, err := l.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*recordHit
	for rows.Next() {
		h := &recordHit{t: t}
		var client, agent, method, named, path sql.NullString
		var hit int
		if err := rows.Scan(&h.at, &client, &agent, &method, &h.status, &named, &path, &h.watched, &hit); err != nil {
			return nil, err
		}
		h.at, h.client, h.agent, h.method, h.named, h.path = h.at.UTC(), client.String, agent.String, method.String, named.String, path.String
		if hit >= 0 {
			h.other = days[hit].other
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if g.Requests = int64(len(out)); g.Requests > recordRequests {
		q, args = query("1 AS one", "SELECT count(*) FROM {found}")
		if err := l.e.db.QueryRowContext(ctx, q, args...).Scan(&g.Requests); err != nil {
			return nil, err
		}
	}
	// The older days that have the code, of which each has a request.
	g.Requests += max(g.Matched-int64(len(days)), 0)
	l.out.Logs = append(l.out.Logs, g)
	return out, nil
}

// users finds whom t, the application's log, names for each of hits: of
// those it says were in from that address in the hours before, the last that
// had the request's browser, or else the last. Where none was, whom logins
// failed for.
func (l *recordLook) users(ctx context.Context, t *tableSet, hits []*recordHit) error {
	moments := map[string][]*recordHit{} // by address
	for _, h := range hits {
		if ip, ok := loggedAddr(h.client); ok {
			moments[ip] = append(moments[ip], h)
		}
	}
	if len(moments) == 0 {
		return nil
	}
	// Each moment there is a request from an address, in order, and how else
	// the log may have that address.
	var at [][]*recordHit
	var vals, forms []string
	var lo, hi time.Time
	for _, ip := range slices.Sorted(maps.Keys(moments)) {
		hs := moments[ip]
		slices.SortStableFunc(hs, func(a, b *recordHit) int { return a.at.Compare(b.at) })
		for i, h := range hs {
			if i > 0 && h.at.Equal(hs[i-1].at) {
				at[len(at)-1] = append(at[len(at)-1], h)
				continue
			}
			vals = append(vals, fmt.Sprintf("(%d, %s, %s)", len(at), alb.SQLString(ip), tsLiteral(h.at.Add(whoSlack))))
			at = append(at, []*recordHit{h})
		}
		if first := hs[0].at; lo.IsZero() || first.Before(lo) {
			lo = first
		}
		hi = later(hi, hs[len(hs)-1].at)
		forms = append(forms, "("+alb.SQLString(ip)+", "+alb.SQLString(ip)+")")
		if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
			forms = append(forms, "("+alb.SQLString(ip)+", "+alb.SQLString(a.StringExpanded())+")")
		}
	}
	var first, last sql.NullTime
	if err := l.e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&first, &last); err != nil {
		return err
	}
	l.namedFrom, l.namedTo = first.Time.UTC(), last.Time.UTC()
	// What the log says between one request from an address and the next, so
	// that it is gone through once however many there are. (An ASOF JOIN says
	// the same, and takes 50 times as long where an address has a million lines.)
	rows, err := l.e.db.QueryContext(ctx, `WITH asked(id, ip, until) AS (VALUES `+strings.Join(vals, ", ")+`), lines AS (
  SELECT ip, lower(username) AS who, username AS name, coalesce(browser, '') AS browser, login = 'failed' AS failed, time, NULL AS id
  FROM `+t.name+` JOIN (VALUES `+strings.Join(forms, ", ")+`) AS f(ip, form) ON lower(client_ip) = form
  WHERE time >= `+tsLiteral(lo.Add(-whoBefore))+` AND time <= `+tsLiteral(hi.Add(whoSlack))+` AND login IS NOT NULL AND username IS NOT NULL
  UNION ALL
  SELECT ip, NULL, NULL, NULL, NULL, until, id FROM asked
)
SELECT next, who, arg_max(name, time), browser, failed, max(time)
FROM (SELECT *, min(id) OVER (PARTITION BY ip ORDER BY time DESC, id NULLS LAST ROWS UNBOUNDED PRECEDING) AS next FROM lines)
WHERE who IS NOT NULL AND next IS NOT NULL
GROUP BY next, who, browser, failed ORDER BY next`)
	if err != nil {
		return err
	}
	defer rows.Close()
	there := usersThere{}
	done := 0 // moments whose requests have their users
	upTo := func(id int) {
		for ; done < id; done++ {
			for _, h := range at[done] {
				h.by = there.by(h)
			}
			if done+1 < len(at) && at[done+1][0].client != at[done][0].client {
				clear(there)
			}
		}
	}
	for rows.Next() {
		var id int
		var who string
		var n namedThere
		if err := rows.Scan(&id, &who, &n.name, &n.browser, &n.failed, &n.at); err != nil {
			return err
		}
		n.at = n.at.UTC()
		upTo(id)
		there.say(who, n)
	}
	upTo(len(at))
	return rows.Err()
}

// usersThere are the users the log has named at one address so far, and when
// it last did, with each browser.
type usersThere map[string][]namedThere

type namedThere struct {
	name, browser string
	failed        bool
	at            time.Time
}

func (t usersThere) say(who string, n namedThere) {
	for i, o := range t[who] {
		if o.browser == n.browser && o.failed == n.failed {
			t[who][i] = n
			return
		}
	}
	t[who] = append(t[who], n)
}

// by is whose request h is, going by who was named there before it. What is
// older than that can be is forgotten: requests come in order.
func (t usersThere) by(h *recordHit) *recordUser {
	same := func(n namedThere) bool { return n.browser != "" && n.browser == h.browser }
	after := func(a, b bool) int {
		switch {
		case a == b:
			return 0
		case a:
			return 1
		}
		return -1
	}
	var who string
	var best *namedThere
	oldest := h.at.Add(-whoBefore)
	for u, list := range t {
		list = slices.DeleteFunc(list, func(n namedThere) bool { return n.at.Before(oldest) })
		if len(list) == 0 {
			delete(t, u)
			continue
		}
		t[u] = list
		for i := range list {
			n := &list[i]
			if best == nil || cmp.Or(after(!n.failed, !best.failed), after(same(*n), same(*best)), n.at.Compare(best.at), cmp.Compare(u, who), cmp.Compare(n.browser, best.browser)) > 0 {
				who, best = u, n
			}
		}
	}
	if best == nil {
		return nil
	}
	out := &recordUser{name: best.name, who: who, failed: best.failed, same: same(*best), known: best.browser != "", before: max(h.at.Sub(best.at), 0)}
	for u, list := range t {
		if u == who {
			continue
		}
		there, alike := false, false
		for _, n := range list {
			if n.failed == best.failed {
				there, alike = true, alike || same(n) || n.browser == "" || !out.same
			}
		}
		if there {
			out.others++
		}
		if alike {
			out.alike++
		}
	}
	return out
}

// group puts hits together: what one client asked for on one day, as one
// user, is one row.
func (l *recordLook) group(hits []*recordHit) {
	at := map[string]*recordGroup{}
	var groups []*recordGroup
	for _, h := range hits {
		user, who, failed := "", "", false
		switch {
		case !unsigned[strings.ToLower(h.named)]:
			user, who = h.named, h.named
			h.by = nil
		case h.by != nil:
			user, who, failed = h.by.name, h.by.who, h.by.failed
		}
		if user == "" && !l.namedTo.IsZero() && (h.at.Before(l.namedFrom) || h.at.After(l.namedTo)) {
			l.unnamed++
		}
		k := strings.Join([]string{h.t.name, h.at.Format(time.DateOnly), h.client, who, strconv.FormatBool(failed)}, "\x00")
		g := at[k]
		if g == nil {
			g = &recordGroup{RecordOpen: RecordOpen{Table: h.t.name, User: user, Client: h.client, Last: FormatTime(h.at, "TIMESTAMP"), Browser: h.browser, Other: h.other},
				who: who, failed: failed, named: h.by == nil && user != "", methods: map[string]int64{}, paths: map[string]int64{}}
			at[k] = g
			groups = append(groups, g)
		}
		g.add(h)
	}
	l.out.MoreOpens = max(len(groups)-recordOpens, 0)
	users, clients := map[string]bool{}, map[string]bool{}
	for i, g := range groups {
		clients[g.Client] = true
		if g.who != "" && !g.failed && !strings.Contains(g.User, hidepaths.Hidden) {
			users[g.who] = true
		}
		if i < recordOpens {
			g.finish(l)
			l.out.Opens = append(l.out.Opens, g.RecordOpen)
		}
	}
	l.out.Users, l.out.Clients = len(users), len(clients)
}

// recordGroup is a RecordOpen being put together, its newest request first.
type recordGroup struct {
	RecordOpen
	who            string
	failed, named  bool
	methods, paths map[string]int64
	// by is the least that is sure of the user in any of the requests.
	by *recordUser
}

func (g *recordGroup) add(h *recordHit) {
	g.Requests++
	g.First = FormatTime(h.at, "TIMESTAMP")
	switch s := h.status.Int64; {
	case s >= 400:
		g.Refused++
	case s >= 300 && s != 304: // they have what 304 is about
		g.Elsewhere++
	}
	if h.method != "" && h.method != "-" {
		g.methods[h.method]++
	}
	g.paths[h.path]++
	if g.Browser == "" {
		g.Browser = h.browser
	}
	switch u := h.by; {
	case u == nil:
	case g.by == nil:
		c := *u
		g.by = &c
	default:
		g.by.same, g.by.known = g.by.same && u.same, g.by.known || u.known
		g.by.others, g.by.alike, g.by.before = max(g.by.others, u.others), max(g.by.alike, u.alike), max(g.by.before, u.before)
	}
}

func (g *recordGroup) finish(l *recordLook) {
	var methods []string
	for _, m := range byCount(g.methods) {
		methods = append(methods, fmt.Sprintf("%s %d", m, g.methods[m]))
	}
	g.Methods = strings.Join(methods, ", ")
	if l.a.under || l.watched != "" {
		paths := byCount(g.paths)
		g.Path, g.Paths = paths[0], len(paths)
	}
	g.Sure, g.Says = g.how()
	ip, ok := loggedAddr(g.Client)
	if !ok {
		return
	}
	g.Client = ip
	if db := l.e.geoDB(); db != nil {
		info := db.Lookup(ip)
		g.Geo = &info
	}
	if r := l.e.ranges(); r != nil {
		g.Cloud = r.Cloud(ip)
	}
}

// how is how sure it is that the user made the requests, in a word and in
// some.
func (g *recordGroup) how() (sure, says string) {
	u := g.by
	switch {
	case g.named:
		return "named", "named in the request's own log"
	case u == nil:
		return "", ""
	case u.failed:
		return "doubt", "logins for them failed there, and nobody was in"
	}
	ago := "within a minute before"
	if u.before >= time.Minute {
		ago = "at most " + roughly(u.before) + " before"
	}
	apart := g.Browser != "" && u.known && !u.same // two browsers
	switch all := several(u.others+1, "user", "users"); {
	case u.others == 0 && !apart:
		return "likely", "the only user named there, " + ago
	case u.others == 0:
		return "maybe", "the only user named there, " + ago + ", but with another browser"
	case u.same && u.alike == 0:
		return "likely", "of " + all + " named there the only one with this browser, " + ago
	case u.same:
		return "maybe", "of " + all + " named there, " + commas(u.alike+1) + " may have this browser: the last of those, " + ago
	default:
		return "maybe", "of " + all + " named there, the last, " + ago
	}
}

// several is how many of something there are.
func several(n int64, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return commas(n) + " " + more
}

// roughly is a time in its largest unit, rounded up.
func roughly(d time.Duration) string {
	if d <= 90*time.Minute {
		return strconv.Itoa(int(math.Ceil(d.Minutes()))) + " min"
	}
	return strconv.Itoa(int(math.Ceil(d.Hours()))) + " h"
}

// byCount are m's keys, those with the most first.
func byCount(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(m[b], m[a]), cmp.Compare(a, b)) })
	return keys
}

// says puts what was found in sentences.
func (l *recordLook) says(ctx context.Context) {
	o := l.out
	say := func(s string) { o.Says = append(o.Says, s) }
	var days, matched int64
	var chance float64
	for _, g := range o.Logs {
		days, matched, chance = days+g.Days, matched+g.Matched, chance+g.ByChance
	}
	it := "it"
	switch {
	case o.Under:
		it = "anything under it"
	case l.watched != "":
		it = "watched record " + l.watched
	}
	if o.Requests == 0 {
		say("Nobody asked for " + it + " in these logs.")
	} else {
		who := several(int64(o.Clients), "address", "addresses")
		if o.Users > 0 {
			who = several(int64(o.Users), "user", "users") + ", at " + who + ","
		}
		var refused, elsewhere int64
		for _, r := range o.Opens {
			refused, elsewhere = refused+r.Refused, elsewhere+r.Elsewhere
		}
		s := who + " asked for " + strings.Replace(it, "anything", "something", 1) + " in " + several(o.Requests, "request", "requests")
		switch {
		case refused+elsewhere == 0:
		case elsewhere == o.Requests:
			s += ", and was sent to another page each time, such as one to log in"
		case refused > 0 && elsewhere > 0:
			s += ": " + commas(refused) + " got an error, and " + commas(elsewhere) + map[bool]string{true: " was", false: " were"}[elsewhere == 1] + " sent to another page, such as one to log in"
		case elsewhere > 0:
			s += ", " + commas(elsewhere) + " of which " + map[bool]string{true: "was", false: "were"}[elsewhere == 1] + " sent to another page, such as one to log in"
		case refused == o.Requests:
			s += ", and got an error each time"
		case refused > 0:
			s += ", " + commas(refused) + " of which got an error"
		}
		say(s + ".")
	}
	if o.MoreRequests > 0 {
		say("Those are the newest: " + commas(o.MoreRequests) + " older ones weren't looked at, for which give an earlier time range.")
	}
	if o.Hidden && !o.Under {
		switch {
		case days == 0:
			say("The path is hidden in these logs, which show it as " + o.Shown + ": nobody asked for one like it.")
		case matched == 0:
			say("The path is hidden in these logs, which show it as " + o.Shown + ". Clients asked for ones like it on " + several(days, "day", "days") + " between them, and none of those has this one's code: nobody opened it, if that is how the application writes it.")
		default:
			s := "The path is hidden in these logs, which show it as " + o.Shown + ", so this goes by codes, which other records can share. Clients asked for ones like it on " + several(days, "day", "days") + " between them, and " + commas(matched) + " of those "
			if matched == 1 {
				s += "has this one's code; "
			} else {
				s += "have this one's code; "
			}
			if chance < 0.1 {
				s += "fewer than 0.1 would by chance."
			} else {
				s += "about " + strconv.FormatFloat(chance, 'f', 1, 64) + " would by chance."
			}
			if chance >= float64(matched)/2 {
				s += " So it may well be that none of these opened it."
			}
			say(s)
		}
		if l.e.meta(ctx, hideCodesOld) != "" {
			say("Some of these logs have codes made before addresses were hidden, or with another key, and their files are deleted: what those have of this record can't be found.")
		}
	}
	if o.Watched != 0 && l.watched == "" {
		say("It is watched, as record " + strconv.Itoa(o.Watched) + ".")
	}
	if l.watched != "" && l.e.hide.Load().Paths() {
		say("Paths are hidden in these logs, so only the requests in what was read since it was added, on " + strings.Replace(strings.TrimSuffix(l.added, "Z"), "T", " at ", 1)[:len("2006-01-02 at 15:04")] + " UTC, are known to be for it. For those before, look for its path.")
	}
	if o.Under && l.e.hide.Load().Paths() {
		say("Hidden paths are only found when asked for whole, so this leaves out those under it that are hidden.")
	}
	if l.unnamed > 0 {
		say(several(l.unnamed, "request is", "requests are") + " from before or after what " + o.NamedIn + " has (" + l.namedFrom.Format("2006-01-02 15:04") + " to " + l.namedTo.Format("2006-01-02 15:04") + " UTC), so nobody is named for " + map[bool]string{true: "it", false: "them"}[l.unnamed == 1] + ".")
	}
	switch {
	case o.Requests == 0 || o.Users > 0 || l.unnamed == o.Requests:
	case o.NamedIn == "":
		say("These logs don't say who was at those addresses: load the application's log from CloudWatch as well, which names users as they log in.")
	case slices.ContainsFunc(o.Opens, func(r RecordOpen) bool { return strings.Contains(r.User, hidepaths.Hidden) }):
		say("The names of users are hidden in " + o.NamedIn + ".")
	default:
		say(o.NamedIn + " names nobody at those addresses in the " + strconv.Itoa(int(whoBefore.Hours())) + " hours before.")
	}
}

// redact puts labels in place of addresses and names.
func (l *recordLook) redact(rd *redact.Redactor) { redactOpens(rd, l.out.Opens) }

func redactOpens(rd *redact.Redactor, opens []RecordOpen) {
	for i := range opens {
		o := &opens[i]
		if o.User != "" && !strings.Contains(o.User, hidepaths.Hidden) {
			role := redact.Person
			if o.Sure == "named" {
				role = redact.ColumnRole("requester")
			}
			o.User = rd.Value(role, o.User)
		}
		o.Client = rd.Value(redact.ColumnRole("client_ip"), o.Client)
		if o.Path != "" {
			o.Path = rd.Value(redact.ColumnRole("path"), o.Path)
		}
	}
}

// Table is who opened the record as rows, for a terminal or a spreadsheet.
func (v *RecordView) Table() (cols, types []string, rows [][]any) {
	return opensTable(v.Opens, v.Under || slices.ContainsFunc(v.Opens, func(o RecordOpen) bool { return o.Path != "" }), v.Hidden, false)
}

// opensTable are opens as rows: with what each was for (paths), with how
// likely that was another record (hidden), and of one user alone.
func opensTable(opens []RecordOpen, paths, hidden, user bool) (cols, types []string, rows [][]any) {
	add := func(name, typ string, on bool, value func(RecordOpen) any) {
		if !on {
			return
		}
		cols, types = append(cols, name), append(types, typ)
		for i, o := range opens {
			if len(rows) <= i {
				rows = append(rows, nil)
			}
			rows[i] = append(rows[i], value(o))
		}
	}
	text := func(get func(RecordOpen) string) func(RecordOpen) any {
		return func(o RecordOpen) any {
			if s := get(o); s != "" {
				return s
			}
			return nil
		}
	}
	some := func(has func(RecordOpen) bool) bool { return slices.ContainsFunc(opens, has) }
	second := func(s string) string { return s[:min(len(s), len(time.DateTime))] }
	named := some(func(o RecordOpen) bool { return o.User != "" })
	path := func(o RecordOpen) any {
		if o.Paths > 1 {
			return o.Path + " and " + commas(int64(o.Paths-1)) + " more"
		}
		return o.Path
	}
	add("first", "TIMESTAMP", true, text(func(o RecordOpen) string { return second(o.First) }))
	add("last", "TIMESTAMP", true, text(func(o RecordOpen) string { return second(o.Last) }))
	add("user", "VARCHAR", named, text(func(o RecordOpen) string { return o.User }))
	add("record", "VARCHAR", user, path)
	add("sure", "VARCHAR", named || user, text(func(o RecordOpen) string { return o.Sure }))
	add("client", "VARCHAR", true, text(func(o RecordOpen) string { return o.Client }))
	add("where", "VARCHAR", some(func(o RecordOpen) bool { return o.Geo != nil || o.Cloud != "" }), text(RecordOpen.where))
	add("browser", "VARCHAR", true, text(func(o RecordOpen) string { return o.Browser }))
	add("requests", "BIGINT", true, func(o RecordOpen) any { return o.Requests })
	add("errors", "BIGINT", true, func(o RecordOpen) any { return o.Refused })
	add("sent_elsewhere", "BIGINT", some(func(o RecordOpen) bool { return o.Elsewhere > 0 }), func(o RecordOpen) any { return o.Elsewhere })
	add("methods", "VARCHAR", true, text(func(o RecordOpen) string { return o.Methods }))
	add("path", "VARCHAR", paths, path)
	add("other_record", "VARCHAR", hidden, func(o RecordOpen) any { return o.Likely() })
	add("log", "VARCHAR", true, text(func(o RecordOpen) string { return o.Table }))
	add("why_this_user", "VARCHAR", some(func(o RecordOpen) bool { return o.Says != "" }), text(func(o RecordOpen) string { return o.Says }))
	return cols, types, rows
}

// where is the country and the network of a client.
func (o RecordOpen) where() string {
	var parts []string
	if g := o.Geo; g != nil {
		parts = append(parts, cmp.Or(g.CountryName, g.Country), g.Org)
	}
	parts = append(parts, o.Cloud)
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), ", ")
}

// Likely is how likely it is that this was for another record, in words: 3%.
func (o RecordOpen) Likely() string {
	switch p := o.Other * 100; {
	case p == 0:
		return ""
	case p < 1:
		return "under 1%"
	case p > 99:
		return "over 99%"
	default:
		return strconv.Itoa(int(math.Round(p))) + "%"
	}
}

// File is who opened the record as a file for a spreadsheet. Its name, and
// what is in it, don't say which record it is about.
func (v *RecordView) File() (*BlocklistFile, error) {
	text, err := opensCSV(v.Table())
	return &BlocklistFile{Name: "local-athena-opened.csv", Type: "text/csv", What: "Who opened the record, a line for each user, address and day", Text: text}, err
}

func opensCSV(cols, _ []string, rows [][]any) (string, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(cols)
	for _, r := range rows {
		line := make([]string, len(r))
		for i, c := range r {
			if c != nil {
				line[i] = FormulaSafe(TextValue(c, ""))
			}
		}
		_ = w.Write(line)
	}
	w.Flush()
	return buf.String(), w.Error()
}
