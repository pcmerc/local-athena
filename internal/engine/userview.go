package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
)

// What the logs say of one user of an application: where its log names them,
// at which addresses, which logins failed, and what those addresses did in
// the logs of requests while the user was who was named there. Those logs
// name nobody, so that is as near as it gets: of several people at one
// address, a request goes to the one the application named last.

// UserRequest asks about a user, From and To narrowing what of the logs is
// looked at ("" for all of it).
type UserRequest struct {
	User string `json:"user"`
	From string `json:"from"`
	To   string `json:"to"`
}

// UserView is everything the logs say about one user.
type UserView struct {
	User string `json:"user"` // as the last line that names them has it
	// The timeline, as of a ClientView, and of the log lines those that
	// tell of a login that failed.
	First         string   `json:"first,omitempty"`
	Last          string   `json:"last,omitempty"`
	BucketSeconds int      `json:"bucket_seconds"`
	Buckets       []string `json:"buckets"`
	FailedCounts  []int64  `json:"failed_counts"`
	// Failed and Worked are the logins that did: several lines within a
	// second about one address are one.
	Failed int64 `json:"failed"`
	Worked int64 `json:"worked"`
	// Sources are the application's log, then the logs of requests.
	Sources []ClientSource `json:"sources"`
	// Addresses are where they were named, those they were in from first,
	// then the last seen; MoreAddresses, how many more there are, of which
	// no requests are counted.
	Addresses     []UserAddress `json:"addresses"`
	MoreAddresses int64         `json:"more_addresses,omitempty"`
	// RequestsFrom: only requests from then on are counted, as someone else
	// was named in between too often to go further back.
	RequestsFrom string `json:"requests_from,omitempty"`
	// Travel is where they were too far apart for the time between.
	Travel []UserTravel `json:"travel,omitempty"`
	// New is where they were in from, or with, for the first time.
	New []UserNew `json:"new,omitempty"`
	// Similar are users whose names have the one asked for in them, when
	// nobody has just that one.
	Similar   []string `json:"similar,omitempty"`
	Searched  []string `json:"searched"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// UserAddress is an address a user was named at.
type UserAddress struct {
	Client  string      `json:"client"`
	Geo     *geoip.Info `json:"geo,omitempty"`
	Cloud   string      `json:"cloud,omitempty"`
	Crawler string      `json:"crawler,omitempty"`
	Bad     string      `json:"bad,omitempty"`
	Tor     bool        `json:"tor,omitempty"`
	First   string      `json:"first"`
	Last    string      `json:"last"`
	Lines   int64       `json:"lines"`
	Failed  int64       `json:"failed"`
	Worked  int64       `json:"worked"`
	// In: a line says that they were in from there, and not only that a
	// login failed.
	In bool `json:"in"`
	// Others are the other users named there, and OthersFailed those of them
	// whose logins failed there.
	Others       int64 `json:"others"`
	OthersFailed int64 `json:"others_failed"`
	// What it asked for while the user was who was named there, how much of
	// it was answered with an error (4xx, 5xx), and how much WAF blocked.
	Requests int64 `json:"requests"`
	Errors   int64 `json:"errors"`
	Blocked  int64 `json:"blocked"`
}

// UserNew is a country a user was in from, or a browser they were in with,
// that none of their earlier days in the logs had.
type UserNew struct {
	New          string `json:"new"` // country, browser, or country and browser
	Country      string `json:"country,omitempty"`
	Network      string `json:"network,omitempty"`
	Client       string `json:"client,omitempty"`
	Browser      string `json:"browser,omitempty"`
	Usual        string `json:"usual,omitempty"`
	UsualBrowser string `json:"usual_browser,omitempty"`
	Times        int64  `json:"times"`
	First        string `json:"first"`
	Last         string `json:"last"`
}

// UserTravel is two places a user was in, in less time than it takes to get
// from one to the other.
type UserTravel struct {
	Country      string `json:"country"`
	Client       string `json:"client"`
	Network      string `json:"network,omitempty"`
	Usual        string `json:"usual"`
	UsualClient  string `json:"usual_client"`
	MinutesApart int64  `json:"minutes_apart"`
	KmApart      int64  `json:"km_apart"`
	Times        int64  `json:"times"`
	First        string `json:"first"`
	Last         string `json:"last"`
}

const (
	userAddresses = 100
	userSimilar   = 10
	// userStays is how many stretches of time the requests are looked for
	// in: someone at an address of their own has one a day.
	userStays = 1000
)

// stay is when a user was who was named at an address.
type stay struct {
	ip       string
	from, to time.Time
}

// userName is the name someone gives of a user, once it is known to be one.
func userName(s string) (string, error) {
	name := strings.TrimSpace(s)
	switch err := checkText("user", name); {
	case len(name) > 256:
		return "", errors.New("the user is too long")
	case err != nil:
		return "", err
	case name == "":
		return "", errors.New("give a user's name, as the application's log has it")
	case strings.Contains(name, hidepaths.Hidden):
		return "", errors.New("names are hidden in these logs (--hide-paths), so " + hidepaths.Hidden + " can be anyone: look up an address instead")
	}
	return name, nil
}

// userLabeled is the user of t that name is the label of, in a redacted link
// or an alert, turned back here; or else name itself.
func (e *Engine) userLabeled(ctx context.Context, t *tableSet, name string, lo, hi time.Time) (string, error) {
	if e.opts.Redactor == nil || !redact.PersonRe.MatchString(name) {
		return name, nil
	}
	v, err := e.findLabel(ctx, t.name, "username", redact.Person, name, lo, hi)
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", fmt.Errorf("%w: no user in these logs has the label %s. A redacted link opens only on the computer it was made on, while its key is in the cache folder", ErrUnknownLabel, name)
	}
	return v, nil
}

// UserView finds the lines that name a user, and what their addresses did.
func (e *Engine) UserView(ctx context.Context, req UserRequest) (*UserView, error) {
	started := time.Now()
	name, err := userName(req.User)
	if err != nil {
		return nil, err
	}
	for _, s := range []string{req.From, req.To} {
		if len(s) > 256 {
			return nil, errors.New("the time is too long")
		}
		if err := checkText("time", s); err != nil {
			return nil, err
		}
	}
	lo, hi := minDashTime, maxDashTime
	if req.From != "" || req.To != "" {
		var err error
		if lo, err = ParseTime(req.From); err != nil {
			return nil, err
		}
		if hi, err = ParseTime(req.To); err != nil {
			return nil, err
		}
		if !hi.After(lo) {
			return nil, errors.New("the range ends before it starts")
		}
	}
	t := e.logTable()
	if t == nil {
		return nil, errors.New("these logs name no users: that takes an application's log, from CloudWatch")
	}
	fail := func(err error) error {
		if err != nil && ctx.Err() != nil {
			return ErrCancelled
		}
		if err != nil && e.opts.Lazy {
			return e.hideError(err) // it can quote a line of a file
		}
		return err
	}
	if name, err = e.userLabeled(ctx, t, name, lo, hi); err != nil {
		return nil, err
	}

	out := &UserView{User: name, Sources: []ClientSource{}, Buckets: []string{}, FailedCounts: []int64{}, Addresses: []UserAddress{}, Searched: []string{t.name}}
	requests := e.requestTables()
	for _, r := range requests {
		if r.format.Trace.Client != "" {
			out.Searched = append(out.Searched, r.name)
		}
	}
	u := &userLook{e: e, t: t, name: name, out: out, at: map[string]int{}, raw: map[string][]string{}, waf: map[string]int64{}}
	rows, first, last, err := u.addresses(ctx, lo, hi)
	if err != nil {
		return nil, fail(err)
	}
	if rows == 0 {
		if out.Similar, err = u.similar(ctx, lo, hi); err != nil {
			return nil, fail(err)
		}
		out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
		return out, nil
	}
	stays, err := u.stays(ctx, lo, hi, first, last)
	if err != nil {
		return nil, fail(err)
	}
	// Each log of requests, for what they did, and when.
	var hits []*userHit
	for _, r := range requests {
		if r.format.Trace.Client == "" || len(stays) == 0 {
			continue
		}
		h, err := u.requests(ctx, r, stays)
		if err != nil {
			return nil, fail(err)
		}
		if h != nil {
			hits = append(hits, h)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].rows > hits[j].rows })
	// WAF's log has the load balancer's requests too: those are one.
	for i := range out.Addresses {
		a := &out.Addresses[i]
		a.Requests = max(a.Requests, u.waf[a.Client])
	}

	// One timeline for them all.
	start, end := first, last
	for _, h := range hits {
		if h.first.Before(start) {
			start = h.first
		}
		if h.last.After(end) {
			end = h.last
		}
	}
	out.BucketSeconds = clientBucket(end.Sub(start))
	step := int64(out.BucketSeconds)
	u.b0 = floorDiv(start.Unix(), step)
	for b := u.b0; b <= floorDiv(end.Unix(), step); b++ {
		out.Buckets = append(out.Buckets, time.Unix(b*step, 0).UTC().Format(time.RFC3339))
	}
	out.First, out.Last = FormatTime(start, "TIMESTAMP"), FormatTime(end, "TIMESTAMP")
	if err := u.logSource(ctx, rows, first, last); err != nil {
		return nil, fail(err)
	}
	for _, h := range hits {
		if err := u.requestSource(ctx, h); err != nil {
			return nil, fail(err)
		}
	}
	if e.placesNeed() == nil {
		if err := u.travel(ctx, first, last); err != nil {
			return nil, fail(err)
		}
	}
	if err := u.newPlaces(ctx, first, last); err != nil {
		return nil, fail(err)
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// userLook is one look at a user.
type userLook struct {
	e    *Engine
	t    *tableSet // the application's log
	name string
	out  *UserView
	at   map[string]int      // an address to its place in out.Addresses
	raw  map[string][]string // and how the log writes it
	waf  map[string]int64    // how many of its requests WAF's log has
	b0   int64               // the timeline's first bucket
}

// namedSQL are the lines of t in a range that name the user, whose name lit
// puts in.
func (u *userLook) namedSQL(from, to string, lit func(string) string) string {
	return `SELECT time, username, client_ip, login, browser, coalesce(function_name, log_group) AS log, level, message, log_group, log_stream
  FROM ` + u.t.name + `
  WHERE time >= ` + from + ` AND time < ` + to + ` AND lower(username) = lower(` + lit(u.name) + `)`
}

// failedLogins and workedLogins count the logins of lines: those in one
// second about one address are one.
const (
	failedLogins = "count(DISTINCT (coalesce(client_ip, ''), date_trunc('second', time))) FILTER (WHERE login = 'failed')"
	workedLogins = "count(DISTINCT (coalesce(client_ip, ''), date_trunc('second', time))) FILTER (WHERE login = 'worked')"
)

// addresses finds where the log names the user, and when first and last.
func (u *userLook) addresses(ctx context.Context, lo, hi time.Time) (rows int64, first, last time.Time, err error) {
	var args sqlArgs
	named := u.namedSQL(tsLiteral(lo), tsLiteral(hi), args.bind)
	var from, to sql.NullTime
	var as sql.NullString
	if err = u.e.db.QueryRowContext(ctx, "SELECT count(*), min(time), max(time), max_by(username, time), "+failedLogins+", "+workedLogins+"\nFROM ("+named+")", args...).
		Scan(&rows, &from, &to, &as, &u.out.Failed, &u.out.Worked); err != nil || rows == 0 {
		return rows, first, last, err
	}
	u.out.User, first, last = as.String, from.Time.UTC(), to.Time.UTC()
	found, err := u.e.db.QueryContext(ctx, `SELECT client_ip, count(*), min(time), max(time), `+failedLogins+`, `+workedLogins+`, bool_or(login IS DISTINCT FROM 'failed') AS was_in, count(*) OVER ()
FROM (`+named+`)
WHERE client_ip IS NOT NULL
GROUP BY client_ip
ORDER BY was_in DESC, max(time) DESC, client_ip
LIMIT `+fmt.Sprint(userAddresses), args...)
	if err != nil {
		return 0, first, last, err
	}
	defer found.Close()
	var all, read int64
	for found.Next() {
		var raw string
		var a UserAddress
		var from, to time.Time
		if err := found.Scan(&raw, &a.Lines, &from, &to, &a.Failed, &a.Worked, &a.In, &all); err != nil {
			return 0, first, last, err
		}
		read++
		ip, ok := loggedAddr(raw)
		if !ok {
			continue
		}
		a.Client, a.First, a.Last = ip, FormatTime(from, "TIMESTAMP"), FormatTime(to, "TIMESTAMP")
		u.raw[ip] = append(u.raw[ip], raw)
		if i, ok := u.at[ip]; ok { // one IPv6 address written in two ways
			b := &u.out.Addresses[i]
			b.Lines, b.Failed, b.Worked = b.Lines+a.Lines, b.Failed+a.Failed, b.Worked+a.Worked
			b.First, b.Last, b.In = min(b.First, a.First), max(b.Last, a.Last), b.In || a.In
			continue
		}
		if g := u.e.geoDB(); g != nil {
			info := g.Lookup(ip)
			a.Geo = &info
		}
		if r := u.e.ranges(); r != nil {
			a.Cloud, a.Crawler, a.Bad, a.Tor = r.Cloud(ip), r.Crawler(ip), r.Bad(ip), r.Tor(ip)
		}
		u.at[ip] = len(u.out.Addresses)
		u.out.Addresses = append(u.out.Addresses, a)
	}
	u.out.MoreAddresses = all - read
	return rows, first, last, found.Err()
}

// similar are users with the name asked for in theirs.
func (u *userLook) similar(ctx context.Context, lo, hi time.Time) ([]string, error) {
	var out []string
	rows, err := u.e.db.QueryContext(ctx, `SELECT max_by(username, time)
FROM `+u.t.name+`
WHERE time >= `+tsLiteral(lo)+` AND time < `+tsLiteral(hi)+` AND contains(lower(username), lower(?)) AND NOT contains(username, `+alb.SQLString(hidepaths.Hidden)+`)
GROUP BY lower(username)
ORDER BY count(*) DESC, 1
LIMIT `+fmt.Sprint(userSimilar), u.name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// stays are when the user was who was named at each of their addresses: from
// a line that names them until one that names someone else, for no longer
// than whoBefore. A failed login says who was tried, not who is there, so it
// counts only where nobody is known to be. It also counts who else is named
// at each.
func (u *userLook) stays(ctx context.Context, lo, hi, first, last time.Time) ([]stay, error) {
	if len(u.at) == 0 {
		return nil, nil
	}
	var args sqlArgs
	canon := map[string]string{}
	var in []string
	for ip, raws := range u.raw {
		for _, raw := range raws {
			canon[raw] = ip
		}
	}
	for raw := range canon {
		in = append(in, raw)
	}
	slices.Sort(in)
	for i, raw := range in {
		in[i] = args.bind(raw)
	}
	back := int(whoBefore.Seconds())
	q := `WITH seen AS (
  SELECT time, login AS did, client_ip AS ip, lower(username) AS who
  FROM ` + u.t.name + `
  WHERE time >= ` + tsLiteral(first.Add(-whoBefore)) + ` AND time <= ` + tsLiteral(last.Add(whoBefore)) + ` AND login IS NOT NULL AND username IS NOT NULL AND client_ip IN (` + strings.Join(in, ", ") + `)
), named AS MATERIALIZED (
  SELECT *, max(time) FILTER (WHERE did <> 'failed') OVER (PARTITION BY ip ORDER BY time, who ROWS UNBOUNDED PRECEDING) AS was_in
  FROM seen
), turns AS (
  SELECT ip, who, time, lead(time) OVER (PARTITION BY ip ORDER BY time, who) AS next
  FROM named
  WHERE did <> 'failed' OR was_in IS NULL OR was_in < time - INTERVAL ` + fmt.Sprint(back) + ` SECOND
)
SELECT ip, time, next, 0 AS others, 0 AS others_failed FROM turns WHERE who = lower(` + args.bind(u.name) + `) AND time >= ` + tsLiteral(first) + ` AND time <= ` + tsLiteral(last) + `
UNION ALL
SELECT ip, NULL, NULL, count(DISTINCT who), count(DISTINCT who) FILTER (WHERE did = 'failed') FROM named WHERE who <> lower(` + args.bind(u.name) + `) AND time >= ` + tsLiteral(first) + ` AND time <= ` + tsLiteral(last) + ` GROUP BY ip
ORDER BY ip, time`
	rows, err := u.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[string][]stay{}
	for rows.Next() {
		var raw string
		var at, next sql.NullTime
		var others, failed int64
		if err := rows.Scan(&raw, &at, &next, &others, &failed); err != nil {
			return nil, err
		}
		ip := canon[raw]
		if !at.Valid {
			a := &u.out.Addresses[u.at[ip]]
			a.Others, a.OthersFailed = max(a.Others, others), max(a.OthersFailed, failed)
			continue
		}
		s := stay{ip, at.Time.UTC().Add(-whoSlack), at.Time.UTC().Add(whoBefore)}
		if n := next.Time.UTC().Add(-whoSlack); next.Valid && n.Before(s.to) {
			s.to = n
		}
		if s.from.Before(lo) {
			s.from = lo
		}
		if s.to.After(hi) {
			s.to = hi
		}
		if s.to.After(s.from) {
			by[ip] = append(by[ip], s)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []stay
	for _, l := range by {
		sort.Slice(l, func(i, j int) bool { return l[i].from.Before(l[j].from) })
		for i, s := range l {
			if last := len(out) - 1; i > 0 && !s.from.After(out[last].to) {
				if s.to.After(out[last].to) {
					out[last].to = s.to
				}
				continue
			}
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].from.Equal(out[j].from) {
			return out[i].from.After(out[j].from)
		}
		return out[i].ip < out[j].ip
	})
	if len(out) > userStays {
		u.out.RequestsFrom = FormatTime(out[userStays-1].from, "TIMESTAMP")
		out = out[:userStays]
	}
	return out, nil
}

// userHit is a log of requests that has some of the user's.
type userHit struct {
	t           *tableSet
	rows        int64
	first, last time.Time
	stays       []stayed // those with requests, the newest first
}

type stayed struct {
	stay
	rows        int64
	first, last time.Time
}

// staySQL is t's requests in stays, as what follows FROM: an address and a
// time are from the logs, and read, so they are safe in it.
func staySQL(t *tableSet, stays []stay) string {
	var vals []string
	lo, hi := stays[0].from, stays[0].to
	for _, s := range stays {
		vals = append(vals, "("+alb.SQLString(s.ip)+", "+tsLiteral(s.from)+", "+tsLiteral(s.to)+")")
		if s.from.Before(lo) {
			lo = s.from
		}
		if s.to.After(hi) {
			hi = s.to
		}
	}
	client := "CAST(" + t.format.Trace.Client + " AS VARCHAR)"
	if slices.ContainsFunc(stays, func(s stay) bool { return strings.Contains(s.ip, ":") }) {
		client = "lower(" + client + ")"
	}
	return t.name + `
  ASOF JOIN (VALUES ` + strings.Join(vals, ", ") + `) AS stay(stay_ip, stay_from, stay_to)
    ON ` + client + ` = stay_ip AND time >= stay_from
WHERE time < stay_to AND time >= ` + tsLiteral(lo) + ` AND time < ` + tsLiteral(hi)
}

// requests counts what the user's addresses asked for in t; nil for nothing.
func (u *userLook) requests(ctx context.Context, t *tableSet, stays []stay) (*userHit, error) {
	status, blocked, waf := "false", "false", t.format.Name == "waf"
	if d := t.format.Dash; d != nil && d.Status != "" {
		status = "TRY_CAST(" + d.Status + " AS INTEGER) >= 400"
	}
	if waf {
		blocked = "action = 'BLOCK'"
	}
	h := &userHit{t: t}
	err := u.e.eachTime(ctx, "SELECT stay_ip, stay_from, stay_to, min(time), max(time), count(*), count(*) FILTER (WHERE "+status+"), count(*) FILTER (WHERE "+blocked+")\nFROM "+staySQL(t, stays)+"\nGROUP BY ALL\nORDER BY max(time) DESC, stay_ip",
		func(ip string, from, to, first, last time.Time, n [3]int64) {
			h.stays = append(h.stays, stayed{stay{ip, from, to}, n[0], first, last})
			h.rows += n[0]
			if h.first.IsZero() || first.Before(h.first) {
				h.first = first
			}
			if last.After(h.last) {
				h.last = last
			}
			a := &u.out.Addresses[u.at[ip]]
			a.Errors, a.Blocked = a.Errors+n[1], a.Blocked+n[2]
			if waf {
				u.waf[ip] += n[0]
			} else {
				a.Requests += n[0]
			}
		})
	if err != nil || h.rows == 0 {
		return nil, err
	}
	return h, nil
}

// eachTime runs requests' query.
func (e *Engine) eachTime(ctx context.Context, q string, row func(ip string, from, to, first, last time.Time, n [3]int64)) error {
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var from, to, first, last time.Time
		var n [3]int64
		if err := rows.Scan(&ip, &from, &to, &first, &last, &n[0], &n[1], &n[2]); err != nil {
			return err
		}
		row(ip, from.UTC(), to.UTC(), first.UTC(), last.UTC(), n)
	}
	return rows.Err()
}

// counts fills in the timeline of q's rows: a bucket, how many, and how many
// of those failed.
func (u *userLook) counts(ctx context.Context, q string, args []any, row func(i int, n, failed int64)) error {
	rows, err := u.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b, n, failed int64
		if err := rows.Scan(&b, &n, &failed); err != nil {
			return err
		}
		if i := b - u.b0; i >= 0 && i < int64(len(u.out.Buckets)) {
			row(int(i), n, failed)
		}
	}
	return rows.Err()
}

// logSource is the application's log: the lines that name the user.
func (u *userLook) logSource(ctx context.Context, n int64, first, last time.Time) error {
	from, to := tsLiteral(first), tsLiteral(last.Add(time.Microsecond))
	s := ClientSource{Table: u.t.name, Title: u.t.format.Title, Rows: n, First: FormatTime(first, "TIMESTAMP"), Last: FormatTime(last, "TIMESTAMP"),
		Counts: make([]int64, len(u.out.Buckets)), Traceable: len(u.e.requestTables()) > 0}
	u.out.FailedCounts = make([]int64, len(u.out.Buckets))
	var args sqlArgs
	named := u.namedSQL(from, to, args.bind)
	if err := u.counts(ctx, fmt.Sprintf("SELECT floor(epoch(time) / %d)::BIGINT AS b, count(*), count(*) FILTER (WHERE login = 'failed')\nFROM (%s)\nGROUP BY b", u.out.BucketSeconds, named), args, func(i int, n, failed int64) {
		s.Counts[i] += n
		u.out.FailedCounts[i] += failed
	}); err != nil {
		return err
	}
	newest := func(named string) string {
		return "SELECT time, client_ip, login, log, level, message, log_group, log_stream\nFROM (\n  " + named + "\n)\nORDER BY time DESC\nLIMIT " + fmt.Sprint(clientRecent)
	}
	res, err := u.e.queryBound(ctx, newest(named), clientRecent, args)
	if err != nil {
		return err
	}
	s.Recent = &TracePart{Table: u.t.name, Title: u.t.format.Title, SQL: newest(u.namedSQL(from, to, alb.SQLString)) + ";", Result: res}
	u.out.Sources = append(u.out.Sources, s)
	return nil
}

// requestSource is a log of requests: what the user's addresses did in it.
func (u *userLook) requestSource(ctx context.Context, h *userHit) error {
	t := h.t
	s := ClientSource{Table: t.name, Title: t.format.Title, Rows: h.rows, First: FormatTime(h.first, "TIMESTAMP"), Last: FormatTime(h.last, "TIMESTAMP"),
		Counts: make([]int64, len(u.out.Buckets)), Traceable: true}
	// The newest rows are in the last stays with enough of them, or in
	// others that went on meanwhile.
	var all, newest []stay
	var n int64
	since := h.last
	for _, x := range h.stays {
		if n < clientRecent || !x.last.Before(since) {
			newest = append(newest, x.stay)
		}
		if n < clientRecent && x.first.Before(since) {
			since = x.first
		}
		n += x.rows
		all = append(all, x.stay)
	}
	from := staySQL(t, all)
	if err := u.counts(ctx, fmt.Sprintf("SELECT floor(epoch(time) / %d)::BIGINT AS b, count(*), 0\nFROM %s\nGROUP BY b", u.out.BucketSeconds, from), nil, func(i int, n, _ int64) { s.Counts[i] += n }); err != nil {
		return err
	}
	if d := t.format.Dash; d != nil {
		for _, x := range []struct {
			expr  string
			limit int
			to    *[]ClientCount
		}{{d.Status, clientTop, &s.Statuses}, {d.Path, clientTop, &s.Paths}, {d.UserAgent, clientAgents, &s.Agents}} {
			if x.expr == "" {
				continue
			}
			rows, err := u.e.db.QueryContext(ctx, fmt.Sprintf("SELECT coalesce(CAST(%s AS VARCHAR), ''), count(*) AS n\nFROM %s\nGROUP BY 1 ORDER BY n DESC, 1 LIMIT %d", x.expr, from, x.limit))
			if err != nil {
				return err
			}
			for rows.Next() {
				var c ClientCount
				if err := rows.Scan(&c.Value, &c.Count); err != nil {
					rows.Close()
					return err
				}
				*x.to = append(*x.to, c)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
	}
	q := "SELECT time, stay_ip AS client_ip, " + strings.TrimPrefix(t.format.Trace.Summary, "time, ") + "\nFROM " + staySQL(t, newest) + "\nORDER BY time DESC\nLIMIT " + fmt.Sprint(clientRecent)
	res, err := u.e.Query(ctx, q, clientRecent, "")
	if err != nil {
		return err
	}
	s.Recent = &TracePart{Table: t.name, Title: t.format.Title, SQL: q + ";", Result: res}
	u.out.Sources = append(u.out.Sources, s)
	return nil
}

// travel finds where the user was in two places too far apart.
func (u *userLook) travel(ctx context.Context, first, last time.Time) error {
	to := last.Add(time.Microsecond)
	lines := "time >= " + tsLiteral(first.Add(-travelBack)) + " AND time < " + tsLiteral(to.Add(time.Minute))
	q := strings.NewReplacer("{rows}", lines+" AND lower(username) = lower(?)", "{lines}", lines, "{t}", u.t.name, "{from}", tsLiteral(first), "{to}", tsLiteral(to)).Replace(u.e.loginFill().Replace(travelSQL))
	n := strings.Count(q, "lower(?)")
	args := slices.Repeat([]any{u.name}, n+1)
	return u.e.eachRow(ctx, "SELECT *, strftime(first, '%Y-%m-%d %H:%M:%S') AS first_at, strftime(last, '%Y-%m-%d %H:%M:%S') AS last_at\nFROM ("+q+"\n)\nWHERE lower(username) = lower(?)"+travelOrder+"\nLIMIT 10", args, func(text func(string) string, num func(string) int64) {
		u.out.Travel = append(u.out.Travel, UserTravel{Country: text("country"), Client: text("client_ip"), Network: text("network"), Usual: text("usual"), UsualClient: text("usual_ip"),
			MinutesApart: num("minutes_apart"), KmApart: num("km_apart"), Times: num("times"), First: text("first_at"), Last: text("last_at")})
	})
}

// newPlaces finds the countries and browsers that were new for the user.
func (u *userLook) newPlaces(ctx context.Context, first, last time.Time) error {
	q := boardFill(u.t, first, last.Add(time.Microsecond), "").Replace(u.e.newLogins(newLoginsSQL, "lower(username) = lower(?)"))
	args := slices.Repeat([]any{u.name}, strings.Count(q, "lower(?)"))
	return u.e.eachRow(ctx, "SELECT * REPLACE (strftime(first, '%Y-%m-%d %H:%M:%S') AS first, strftime(last, '%Y-%m-%d %H:%M:%S') AS last)\nFROM ("+q+"\n)\nORDER BY last DESC, new, country, browser\nLIMIT 10", args, func(text func(string) string, num func(string) int64) {
		u.out.New = append(u.out.New, UserNew{New: text("new"), Country: text("country"), Network: text("network"), Client: text("client_ip"), Browser: text("browser"),
			Usual: text("usual"), UsualBrowser: text("usual_browser"), Times: num("times"), First: text("first"), Last: text("last")})
	})
}
