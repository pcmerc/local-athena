package engine

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logwho"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/useragent"
)

// Whom an application's log names at an address. A load balancer knows a
// request's address, not who sent it; the application behind it does, and
// often logs the two together: "User: jane  IP Address: 203.0.113.7". So
// the users named at an address not long before a request are who may have
// sent it: one, or several where they share it.

// LogFunctions are the SQL functions that read a line of an application's log.
var LogFunctions = []SQLFunction{
	{"log_user", "the user a log line names, such as jane in \"User: jane\" or user=jane; NULL for none"},
	{"log_ip", "the address a log line gives for whom it is about, such as 203.0.113.7 in \"IP Address: 203.0.113.7\"; NULL for none"},
	{"log_login", "what a log line tells of a login: failed, worked, or active for one that only names a user as at work; NULL for none of them"},
	{"log_seen", "what log_login, log_ip and log_user say of a log line, in one text with chr(31) between them; quicker than all three"},
	{"log_browser", "the browser or app in a log line's user agent, and what it runs on, such as Chrome on Windows; NULL for none"},
}

// What those say of each line is stored with it, in the columns login,
// client_ip, username and browser: reading a line for it takes long, and
// most of what asks about logins asks for weeks of them. readFunc says it
// all at once. Its number is for when it reads lines otherwise: the columns
// are made again then.
const readFunc = "_log_read_1"

// whoRead is the i'th thing readFunc says of a message.
func whoRead(i int) string {
	return fmt.Sprintf("nullif(split_part(%s(message), chr(31), %d), '')", readFunc, i)
}

// logRead is readFunc; "" for a line that says nothing of it.
func logRead(line string) (string, error) {
	did, ip, who, agent := logwho.Read(line)
	browser, err := browserOf(agent)
	if err != nil || did == "" && ip == "" && who == "" && browser == "" {
		return "", err
	}
	return strings.Join([]string{did, ip, who, browser}, "\x1f"), nil
}

// browserOf is what a user agent comes to, by which one browser is told from
// another: what it is and what it runs on, and no version, as those change by
// themselves. "" for none, and for one the rules don't know.
func browserOf(agent string) (string, error) {
	if agent == "" {
		return "", nil
	}
	u, err := useragent.Parse(agent)
	if err != nil {
		return "", err
	}
	s := u.Family
	if s == "Other" || s == "" || strings.Contains(s, "WebView") && !strings.HasPrefix(agent, "Mozilla") {
		// An app's own name: "Shop App/3.1".
		if s = appRe.FindString(agent); s == "" || strings.HasPrefix(s, "Mozilla") {
			return "", nil
		}
	}
	if u.OS != "Other" && u.OS != "" {
		s += " on " + u.OS
	}
	return s, nil
}

// appRe is the name an app's user agent starts with.
var appRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,30}(?: [A-Za-z][A-Za-z0-9_.-]{0,20}){0,2}`)

const (
	// whoBefore: how long before a request a line that names a user at its
	// address still says something of who sent it: a working day.
	whoBefore = 12 * time.Hour
	whoUsers  = 20
	whoLines  = 200
	// whoSlack: a load balancer logs a request when it is answered, so the
	// line written while it was handled can be a little later than that.
	whoSlack = 2 * time.Second
	// whoAgent is how long a user agent must be to tell one browser from
	// another.
	whoAgent = 20
)

// whoFailed is the condition for a line that tells of a login that failed.
const whoFailed = `regexp_matches(message, '(?i)\b(fail(ed|ure|s)?|denied|invalid|incorrect|rejected|unauthori[sz]ed|locked|wrong password)\b')`

// LogUser is a user log lines name at an address.
type LogUser struct {
	Name string `json:"name"`
	// Hidden: the logs here have only {hidden} for the name, which may be
	// anyone's, or several people's.
	Hidden bool  `json:"hidden,omitempty"`
	Lines  int64 `json:"lines"`
	// Failed are the lines that tell of something that failed: with no
	// others, the user never got in.
	Failed int64  `json:"failed,omitempty"`
	First  string `json:"first"`
	Last   string `json:"last"`
	// For a request: the last line before it, or the first after it, and
	// how many seconds before it that is, under 0 for after.
	Nearest string  `json:"nearest,omitempty"`
	Seconds float64 `json:"seconds,omitempty"`
	// Browser: "same" when a line has the request's user agent, "other"
	// when its lines have only others; "" when that can't be told.
	Browser string `json:"browser,omitempty"`
}

// AddressLogs is what applications logged about a request's address: the
// lines around it that name the address, and the users named there.
type AddressLogs struct {
	Table string `json:"table"`
	Title string `json:"title"`
	// Says is what Users come to, in a sentence or two.
	Says        string    `json:"says"`
	Users       []LogUser `json:"users"`
	More        int64     `json:"more,omitempty"` // users beyond those
	UsersSQL    string    `json:"users_sql"`
	BeforeHours int       `json:"before_hours"`
	// Lines are those within WindowSeconds of the request.
	WindowSeconds int        `json:"window_seconds"`
	Lines         *TracePart `json:"lines"`
}

// TraceLine is the log line a trace began at, when that is how its request
// was found: as the nearest one of the line's address.
type TraceLine struct {
	Time string `json:"time"`
	// Seconds: how long after the line the request was logged, under 0 for
	// before.
	Seconds float64 `json:"seconds"`
	// Browser: the line has the request's user agent.
	Browser bool `json:"browser,omitempty"`
	// AfterHours is how long after the line a request was looked for.
	AfterHours int `json:"after_hours"`
}

// logFunc is a function of a line of text.
type logFunc func(string) (string, error)

// says is one that never fails.
func says(f func(string) string) logFunc {
	return func(s string) (string, error) { return f(s), nil }
}

func (logFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

// onceFunc is one that DuckDB calls once for each line. For others it puts
// the call in place of its result wherever a query uses that, as quick ones
// don't mind, and so reads a line again for each condition on it.
type onceFunc struct{ logFunc }

func (f onceFunc) Config() duckdb.ScalarFuncConfig {
	c := f.logFunc.Config()
	c.Volatile = true
	return c
}

func (f logFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		out, err := f(s)
		if err != nil {
			return nil, err
		}
		return nonEmpty(out), nil
	}}
}

// registerLogFuncs adds LogFunctions to the database, and those only used here.
func (e *Engine) registerLogFuncs(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	fns := map[string]duckdb.ScalarFunc{"log_user": says(func(s string) string { who, _ := logwho.Find(s); return who }), "log_ip": says(logwho.Addr),
		"log_login": says(logwho.Login), "log_seen": onceFunc{says(logwho.Seen)},
		"log_browser": logFunc(func(s string) (string, error) { return browserOf(logwho.Agent(s)) }), readFunc: logFunc(logRead),
		addressFunc: says(func(s string) string { a, _ := loggedAddr(s); return a }), browserFunc: logFunc(browserOf)}
	for name, fn := range fns {
		if err := duckdb.RegisterScalarUDF(c, name, fn); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// loggedAddr is a client's address as log lines have it: the address, or
// its label in logs that hold none. ok is false for anything else.
func loggedAddr(client string) (string, bool) {
	if client = strings.TrimSpace(client); redact.StoredRe.MatchString(client) {
		return client, true
	}
	return parseClient(client)
}

// addressLogs is what t's lines say of addr around a request at at, whose
// user agent is agent ("" if its log has none); nil when none names it.
func (e *Engine) addressLogs(ctx context.Context, t *tableSet, addr, agent string, at time.Time) (*AddressLogs, error) {
	out := &AddressLogs{Table: t.name, Title: t.format.Title, Users: []LogUser{},
		BeforeHours: int(whoBefore / time.Hour), WindowSeconds: int(traceWindow / time.Second)}
	named := clientMatch(t.format.Peers(), addr, alb.SQLString)
	same := "CAST(NULL AS BOOLEAN)"
	if len(agent) >= whoAgent {
		same = "contains(message, " + alb.SQLString(agent) + ")"
	}
	q := fmt.Sprintf(`WITH l AS (
  SELECT time, username AS who, %s AS failed, browser IS NOT NULL AS browser, %s AS same
  FROM %s
  WHERE time BETWEEN %s AND %s
    AND %s
)
SELECT max_by(who, time) AS "user", count(*) AS lines, count(*) FILTER (WHERE failed) AS failed, min(time) AS first, max(time) AS last,
       coalesce(max(time) FILTER (WHERE time <= %s), min(time)) AS nearest,
       coalesce(bool_or(same), false) AS same_browser, bool_or(browser) AS has_browser, count(*) OVER () AS users
FROM l
WHERE who IS NOT NULL
GROUP BY lower(who)
ORDER BY same_browser DESC, nearest <= %[7]s DESC, abs(epoch_ms(nearest) - epoch_ms(%[8]s)), 1
LIMIT %[9]d`, whoFailed, same, t.name, tsLiteral(at.Add(-whoBefore)), tsLiteral(at.Add(traceWindow)), named, tsLiteral(at.Add(whoSlack)), tsLiteral(at), whoUsers)
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	defer rows.Close()
	var all int64
	for rows.Next() {
		var u LogUser
		var first, last, nearest time.Time
		var sameOne, browser bool
		if err := rows.Scan(&u.Name, &u.Lines, &u.Failed, &first, &last, &nearest, &sameOne, &browser, &all); err != nil {
			return nil, err
		}
		u.Hidden = strings.Contains(u.Name, hidepaths.Hidden)
		u.First, u.Last, u.Nearest = FormatTime(first, "TIMESTAMP"), FormatTime(last, "TIMESTAMP"), FormatTime(nearest, "TIMESTAMP")
		u.Seconds = math.Round(at.Sub(nearest).Seconds()*1000) / 1000
		switch {
		case sameOne:
			u.Browser = "same"
		case browser && len(agent) >= whoAgent:
			u.Browser = "other"
		}
		out.Users = append(out.Users, u)
	}
	if err := rows.Err(); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	if len(out.Users) > 0 {
		out.More, out.UsersSQL = all-int64(len(out.Users)), q+";"
	}

	q = fmt.Sprintf(`SELECT time, username AS "user", coalesce(function_name, log_group) AS log, level, message, request_id, log_group, log_stream
FROM %s
WHERE time BETWEEN %s AND %s
  AND %s
ORDER BY time, log_group, log_stream, event_id
LIMIT %d`, t.name, tsLiteral(at.Add(-traceWindow)), tsLiteral(at.Add(traceWindow)), named, whoLines)
	res, err := e.Query(ctx, q, whoLines, "")
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 && len(out.Users) == 0 {
		return nil, nil
	}
	out.Lines = &TracePart{Table: t.name, Title: t.format.Title, SQL: q + ";", Result: res}
	return out, nil
}

// says is what the users at t's address come to, in a sentence or two. It is
// made last, of the labels in a redacted copy.
func (t *Trace) says() string {
	a, of := t.Address, "the request"
	if t.Request == nil {
		of = "the line"
	}
	n := int64(len(a.Users)) + a.More
	in := fmt.Sprintf("in the %d hours before %s", a.BeforeHours, of)
	if n == 0 {
		return "No line here names a user at this address " + in + "."
	}
	var same []LogUser
	for _, u := range a.Users {
		if u.Browser == "same" {
			same = append(same, u)
		}
		if u.Seconds < -whoSlack.Seconds() {
			in = fmt.Sprintf("from %d hours before %s to %d minutes after it", a.BeforeHours, of, a.WindowSeconds/60)
		}
	}
	u := a.Users[0]
	if n == 1 {
		with := ""
		switch u.Browser {
		case "same":
			with = ", with the same browser"
		case "other":
			with = ", but with another browser"
		}
		tried := ""
		if u.Failed == u.Lines {
			tried = " Each line tells of something that failed, so they may never have got in."
		}
		if u.Hidden {
			return fmt.Sprintf("Lines name users at this address %s, %s%s. Their names are hidden here, so they may be one person or several.%s", in, whenNear(u.Seconds), with, tried)
		}
		return fmt.Sprintf("%s is the only user named at this address %s: %s%s.%s", u.Name, in, whenNear(u.Seconds), with, tried)
	}
	s := fmt.Sprintf("%d users were named at this address %s, so it may be any of them.", n, in)
	if len(same) == 1 && !same[0].Hidden {
		s += fmt.Sprintf(" Only %s had the request's browser, %s.", same[0].Name, whenNear(same[0].Seconds))
	} else if len(same) > 1 {
		least := ""
		if a.More > 0 && len(same) == len(a.Users) {
			least = "At least " // those with it are listed first, and the list is full
		}
		s += fmt.Sprintf(" %s%d of them had the request's browser.", least, len(same))
	}
	return s
}

// whenNear words how long before the request a user's nearest line is, s
// seconds, or after it: the last before it, or the first after.
func whenNear(s float64) string {
	d := time.Duration(math.Abs(s) * float64(time.Second))
	if d < time.Second {
		return "last within a second of it"
	}
	long := fmt.Sprintf("%.0f h", d.Hours())
	switch {
	case d < 2*time.Minute:
		long = fmt.Sprintf("%.0f s", d.Seconds())
	case d < 2*time.Hour:
		long = fmt.Sprintf("%.0f min", d.Minutes())
	}
	if s < 0 {
		return "first " + long + " after it"
	}
	return "last " + long + " before it"
}

// agentOf is the user agent of the request f found; "" if its log has none.
func (e *Engine) agentOf(ctx context.Context, f *found) string {
	tr := f.t.format.Trace
	if tr.UserAgent == "" {
		return ""
	}
	var ua sql.NullString
	q := fmt.Sprintf("SELECT CAST(%s AS VARCHAR) FROM %s WHERE %s LIMIT 1", tr.UserAgent, f.t.name, strings.Join(f.pin(), " AND "))
	if err := e.db.QueryRowContext(ctx, q).Scan(&ua); err != nil {
		return ""
	}
	return ua.String
}

// findByLine finds the request a log line is about by the line's address:
// the nearest one in time that the address sent within traceWindow of it, or
// else the next within whoBefore, as someone who signs in may read for a
// while. One with the browser the line names comes before others. f is nil
// when there is none.
func (e *Engine) findByLine(ctx context.Context, logs *tableSet, req TraceRequest) (line *TraceLine, at time.Time, addr string, f *found, err error) {
	if at, err = req.check(); err != nil {
		return nil, at, "", nil, err
	}
	when := "time = CAST(? AS TIMESTAMP)"
	stamp := at.UTC().Format(dashTimeLayout)
	addr, ok := loggedAddr(req.Client)
	if !ok {
		// A redacted link's label, turned back here.
		if addr, err = e.labelInLine(ctx, logs, req.Client, at); err != nil {
			return nil, at, "", nil, err
		}
		if addr == "" {
			return nil, at, "", nil, ErrNotFound
		}
	}
	args := []any{stamp}
	param := func(v string) string { args = append(args, v); return "?" }
	var msg string
	err = e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT message FROM %s WHERE %s AND %s ORDER BY username IS NULL, event_id LIMIT 1",
		logs.name, when, clientMatch(logs.format.Peers(), addr, param)), args...).Scan(&msg)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, at, addr, nil, ErrNotFound
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ErrCancelled
		}
		return nil, at, addr, nil, err
	}
	line = &TraceLine{Time: FormatTime(at, "TIMESTAMP"), AfterHours: int(whoBefore / time.Hour)}
	if f, err = e.nearLine(ctx, line, msg, addr, at, at.Add(-traceWindow), at.Add(traceWindow)); err == nil && f == nil {
		f, err = e.nearLine(ctx, line, msg, addr, at, at.Add(traceWindow), at.Add(whoBefore))
	}
	return line, at, addr, f, err
}

// nearLine finds the request of addr nearest to the line at at, which says
// msg, of those from from to to, and puts how near it is in line.
func (e *Engine) nearLine(ctx context.Context, line *TraceLine, msg, addr string, at, from, to time.Time) (*found, error) {
	// Of every log's nearest, the best: the same browser, then the nearest,
	// then the load balancers' before the WAF's.
	var f *found
	var best time.Duration
	for _, t := range e.requestTables() {
		tr, p := t.format.Trace, t.format.Peers()
		if tr.Client == "" || p == nil {
			continue
		}
		id, same := "NULL", "false"
		if tr.ID != "" {
			id = "CAST(" + tr.ID + " AS VARCHAR)"
		}
		var args []any
		param := func(v string) string { args = append(args, v); return "?" }
		if tr.UserAgent != "" {
			ua := "CAST(" + tr.UserAgent + " AS VARCHAR)"
			same = fmt.Sprintf("coalesce(length(%s) >= %d AND contains(%s, %s), false)", ua, whoAgent, param(msg), ua)
		}
		where := clientMatch(p, addr, param)
		args = append(args, at.UnixMilli())
		x := &found{t: t}
		var browser bool
		err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT %s, CAST(%s AS VARCHAR), time, %s AS same FROM %s WHERE %s AND time BETWEEN %s AND %s ORDER BY same DESC, abs(epoch_ms(time) - ?), time LIMIT 1",
			id, tr.Client, same, t.name, where, tsLiteral(from), tsLiteral(to)), args...).Scan(&x.id, &x.client, &x.at, &browser)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				err = ErrCancelled
			}
			return nil, err
		}
		d := x.at.Sub(at).Abs()
		if f == nil || browser && !line.Browser || browser == line.Browser && d+whoSlack < best {
			f, best = x, d
			line.Seconds, line.Browser = math.Round(x.at.Sub(at).Seconds()*1000)/1000, browser
		}
	}
	return f, nil
}

// labelInLine is the address a line of t at at names that has the label l in
// redacted copies; "" for none.
func (e *Engine) labelInLine(ctx context.Context, t *tableSet, l string, at time.Time) (string, error) {
	role := redact.Client
	if strings.HasPrefix(l, "ip-") {
		role = redact.Addr
	}
	if e.opts.Redactor == nil || !redact.LabelRe.MatchString(l) || strings.ContainsAny(l, ":/") {
		return "", nil
	}
	return e.findLabel(ctx, t.name, "client_ip", role, l, at, at.Add(time.Microsecond))
}

// lineOnly is the trace of a log line whose address sent no request near it.
func (e *Engine) lineOnly(ctx context.Context, t *tableSet, line *TraceLine, at time.Time, addr string, started time.Time) (*Trace, error) {
	out := &Trace{Table: t.name, Title: t.format.Title, XRayIDs: []string{}, Client: addr, Time: line.Time, Line: line,
		Related: []*TracePart{}, WindowSeconds: int(traceWindow / time.Second)}
	e.whoIs(out)
	var err error
	if out.Address, err = e.addressLogs(ctx, t, addr, "", at); err != nil {
		return nil, err
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// whoIs fills in what the databases on this computer say of a trace's client.
func (e *Engine) whoIs(out *Trace) {
	if out.Client == "" {
		return
	}
	if e.geoDB() != nil {
		g := e.geoDB().Lookup(out.Client)
		out.ClientGeo = &g
	}
	if r := e.ranges(); r != nil {
		out.ClientCloud, out.ClientCrawler = r.Cloud(out.Client), r.Crawler(out.Client)
		out.ClientBad, out.ClientTor = r.Bad(out.Client), r.Tor(out.Client)
	}
}

// clientUsers are the users t's lines name at addr, where span holds, the
// last seen first, and how many more there are.
func (e *Engine) clientUsers(ctx context.Context, t *tableSet, addr string, span func(func(string) string) string) (users []LogUser, more int64, err error) {
	var args []any
	param := func(v string) string { args = append(args, v); return "?" }
	where := clientMatch(t.format.Peers(), addr, param) + span(param)
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf(`SELECT max_by(who, time), count(*), count(*) FILTER (WHERE failed), min(time), max(time), count(*) OVER ()
FROM (SELECT time, username AS who, %s AS failed FROM %s WHERE %s)
WHERE who IS NOT NULL
GROUP BY lower(who)
ORDER BY max(time) DESC, 1
LIMIT %d`, whoFailed, t.name, where, whoUsers), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var all int64
	for rows.Next() {
		var u LogUser
		var first, last time.Time
		if err := rows.Scan(&u.Name, &u.Lines, &u.Failed, &first, &last, &all); err != nil {
			return nil, 0, err
		}
		u.Hidden = strings.Contains(u.Name, hidepaths.Hidden)
		u.First, u.Last = FormatTime(first, "TIMESTAMP"), FormatTime(last, "TIMESTAMP")
		users = append(users, u)
	}
	return users, all - int64(len(users)), rows.Err()
}
