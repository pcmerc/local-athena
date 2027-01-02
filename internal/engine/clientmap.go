package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The map: where the clients of a log are, by country, over the dashboard's
// range and filters. What it shades by is a layer: the traffic of the log
// itself (requests, clients, errors), or attacks: suspicious clients, attack
// attempts, and, from the other logs loaded, logins that failed and requests
// WAF blocked. Each country is compared with the period before, as the
// dashboard's figures are, and named when it is new or has far more.
//
// GeoIP is right about the country far more often than about the city, so
// it goes no further than that.

// MapRequest asks for a map: the dashboard's request, and the layer, by its
// ID, "" for the log's first. The filter's country is not one of the map's,
// which shows them all: it is whose addresses are listed.
type MapRequest struct {
	DashboardRequest
	Layer string `json:"layer"`
	// Addresses: only the country's addresses, for a map on show already.
	Addresses bool `json:"addresses"`
}

// ClientMap is where the clients of a log are.
type ClientMap struct {
	Kind   string   `json:"kind"`
	Table  string   `json:"table"`
	Tables []string `json:"tables"` // those that can be mapped
	Groups []string `json:"groups"`
	From   string   `json:"from"`
	To     string   `json:"to"`

	// Labels are the dashboard's words for the log's parts.
	Labels      logformat.DashLabels `json:"labels"`
	DataFrom    string               `json:"data_from"`
	DataTo      string               `json:"data_to"`
	Filter      DashboardFilter      `json:"filter"`
	Compare     string               `json:"compare"`
	CompareFrom string               `json:"compare_from"`
	CompareTo   string               `json:"compare_to"`
	CompareNote string               `json:"compare_note,omitempty"`

	Layers []MapLayer `json:"layers"`
	Layer  string     `json:"layer"`
	// Countries are country, name, and for each of the layer's measures its
	// figure and, as NAME_before, the one of the period before; the most of
	// what the layer shades by first. Country - is an address no country is
	// known for, a private one say.
	Countries *DashboardPanel `json:"countries,omitempty"`
	// Changes says which countries are new, or have far more than before, by
	// the measure: {"BR": {"requests": "new"}}.
	Changes map[string]map[string]string `json:"changes"`
	// Uncompared is why there are no changes, "" when they were looked for.
	Uncompared string `json:"uncompared,omitempty"`
	// Addresses are those of the filter's country, MoreAddresses how many
	// more there are.
	Addresses     *DashboardPanel `json:"addresses,omitempty"`
	MoreAddresses int64           `json:"more_addresses,omitempty"`

	// RuleTable is the log what a rule on a country would match is counted
	// in (CountryRule), "" for none.
	RuleTable string `json:"rule_table,omitempty"`

	Note        string  `json:"note,omitempty"`
	Attribution string  `json:"attribution,omitempty"`
	ElapsedMS   float64 `json:"elapsed_ms"`
}

// MapLayer is something the map can be shaded by.
type MapLayer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Attack: it is about attackers, and not all of the traffic.
	Attack bool `json:"attack"`
	// Measure is the column of Countries it shades by, and Unit what that
	// counts, for people: requests.
	Measure string `json:"measure"`
	Unit    string `json:"unit"`
	// Source is the same for layers that one answer has the figures of.
	Source string `json:"source"`
	// Table is the log it is read from.
	Table string `json:"table"`
	// Other: that is another log than the one on show, whose filters don't
	// apply to it.
	Other bool `json:"other,omitempty"`
	// Missing is why it can't be shown, and Need what it takes: geoip.
	Missing string `json:"missing,omitempty"`
	Need    string `json:"need,omitempty"`
}

const (
	mapCountries = 260 // more than there are
	mapAddresses = 100
	// A country is new or well up by a measure only with this many more: of
	// what there can be a lot of, and of clients.
	mapMoreRows, mapMoreClients = 10, 3
	// and well up when it has this many times what it had.
	mapTimes = 2
)

// mapMeasure is a figure of each country: agg, one aggregate over the rows
// of a mapSource.
type mapMeasure struct {
	name, agg string
	// more is how many more than before count as a change; 0 for a measure
	// that is not compared.
	more int64
	// only: it is the addresses' alone, which shows more of each.
	only bool
}

// mapSource is where layers get their figures: c, a CTE of rows that each
// have ip, cur (in the range, or else in the period before), and what the
// measures count.
type mapSource struct {
	id       string
	ctes     string // c, and what it reads
	country  string // SQL for an ip's country, over c
	own      bool   // the log says it, so there is no need of GeoIP
	measures []mapMeasure
	// grew: its figures go up and down with all of the traffic, so a
	// country's are held against how much the others' grew.
	grew bool
}

// mapOf says whether a log has addresses of clients to put on a map.
// Resolver's are all in the VPC.
func mapOf(t *tableSet) bool {
	if d := t.format.Dash; d != nil {
		return d.Client != ""
	}
	b := boards[t.format.Name]
	return b != nil && (b.kind == "cloudwatch" || b.client != "" && b.kind != "resolver")
}

// ErrNoMap is what ClientMap says when none of the logs can be mapped.
var ErrNoMap = errors.New("none of these logs has addresses of clients to put on a map")

// ClientMap counts a log's clients, or attackers, by country.
func (e *Engine) ClientMap(ctx context.Context, req MapRequest) (*ClientMap, error) {
	started := time.Now()
	out := &ClientMap{Tables: []string{}, Groups: []string{}, Changes: map[string]map[string]string{}}
	var first, named *tableSet
	for _, t := range e.tablesNow() {
		switch {
		case strings.EqualFold(t.name, req.Table):
			named = t
		case req.Table == "" && named == nil && t.format.Dash != nil && mapOf(t):
			named = t
		}
		if !mapOf(t) {
			continue
		}
		out.Tables = append(out.Tables, t.name)
		if first == nil || first.format.Dash == nil && t.format.Dash != nil {
			first = t
		}
	}
	dr := req.DashboardRequest
	switch {
	case first == nil:
		return nil, ErrNoMap
	case named == nil && req.Table != "":
		return nil, fmt.Errorf("the map has no %q: pick one of %s", req.Table, strings.Join(out.Tables, ", "))
	case named == nil:
		named = first
	case !mapOf(named):
		// The dashboard can be on a log without clients: another one, over
		// the same time. Its filters are about other things.
		out.Note = "There are no addresses of clients in " + named.name + ", so this is " + first.name + "."
		named, dr.Filter = first, DashboardFilter{Country: dr.Filter.Country}
	}
	dr.Table = named.name
	country := strings.ToUpper(strings.TrimSpace(dr.Filter.Country))
	if country != "" && country != "-" && !countryFilter.MatchString(country) {
		return nil, fmt.Errorf("country filter %q: use a two-letter code such as US", dr.Filter.Country)
	}
	dr.Filter.Country = ""
	sc, err := e.scope(ctx, dr)
	if err != nil {
		return nil, err
	}
	m := &mapLook{e: e, sc: sc, country: country, out: out}
	mode, prev, note, err := comparison(dr.Compare, sc.from, sc.to)
	if err != nil {
		return nil, err
	}
	m.prevFrom, m.prevTo = prev, prev.Add(sc.to.Sub(sc.from))

	out.Table, out.Kind, out.Filter = named.name, "http", sc.filter
	if sc.board != nil {
		out.Kind, out.Labels = sc.board.kind, sc.board.labels
	} else {
		out.Labels = sc.spec.Labels
	}
	out.Filter.Country = country
	out.From, out.To = sc.from.UTC().Format(time.RFC3339), sc.to.UTC().Format(time.RFC3339)
	out.DataFrom, out.DataTo = sc.dataFrom.Format(time.RFC3339), sc.dataTo.Format(time.RFC3339)
	out.Compare, out.CompareNote = mode, note
	out.CompareFrom, out.CompareTo = m.prevFrom.UTC().Format(time.RFC3339), m.prevTo.UTC().Format(time.RFC3339)
	if t := e.countryRuleTable(named); t != nil {
		out.RuleTable = t.name
	}
	if e.geoDB() != nil {
		out.Attribution = geoip.Attribution
	}

	out.Layers = m.layers()
	i := slices.IndexFunc(out.Layers, func(l MapLayer) bool { return l.ID == req.Layer && l.Missing == "" })
	i = max(i, 0) // one that another log has: this one's first
	l := out.Layers[i]
	out.Layer = l.ID
	if l.Missing == "" {
		if err := m.look(ctx, l, req.Addresses); err != nil {
			if ctx.Err() != nil {
				return nil, ErrCancelled
			}
			if e.opts.Lazy {
				err = e.hideError(err) // it can quote a line of a file
			}
			return nil, e.noAddresses(err)
		}
	}
	if !req.Addresses {
		if err := m.groups(ctx); err != nil {
			return nil, err
		}
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// mapLook is one look at a map.
type mapLook struct {
	e                *Engine
	sc               *dashScope
	prevFrom, prevTo time.Time
	country          string // whose addresses are listed, "" for none
	out              *ClientMap
}

// layers are those of the log on show, and of the others.
func (m *mapLook) layers() []MapLayer {
	t, kind := m.sc.tbl, m.out.Kind
	var ls []MapLayer
	add := func(id, name, measure, unit, source string, of *tableSet) *MapLayer {
		ls = append(ls, MapLayer{ID: id, Name: name, Measure: measure, Unit: unit, Source: source, Table: of.name, Other: of != t})
		return &ls[len(ls)-1]
	}
	attack := func(id, name, measure, unit string, of *tableSet) *MapLayer {
		l := add(id, name, measure, unit, id, of)
		l.Attack = true
		return l
	}
	switch kind {
	case "http":
		add("requests", "Requests", "requests", "requests", "traffic", t)
		add("clients", "Clients", "clients", "clients", "traffic", t)
		add("5xx", "Server errors (5xx)", "5xx", "5xx", "traffic", t)
		add("4xx", "Client errors (4xx)", "4xx", "4xx", "traffic", t)
		attack("suspects", "Suspicious clients", "suspects", "suspicious clients", t)
		attack("attacks", "Attack attempts", "attacks", "attack attempts", t)
	case "cloudwatch":
		add("users", "Users", "users", "users", "traffic", t)
		add("clients", "Addresses they used", "clients", "addresses", "traffic", t)
	default:
		bad := boardBad[kind]
		who := "clients"
		if kind != "waf" && kind != "nlb" && kind != "alb-conn" {
			who = "addresses"
		}
		add("requests", strings.ToUpper(bad.unit[:1])+bad.unit[1:], bad.unit, bad.unit, "traffic", t)
		add("clients", strings.ToUpper(who[:1])+who[1:], "clients", who, "traffic", t)
		l := add("bad", strings.ToUpper(bad.name[:1])+bad.name[1:], mapBad(bad.name), bad.name+" "+bad.unit, "traffic", t)
		l.Attack = kind == "waf"
	}
	if l := m.e.logTable(); l != nil {
		attack("logins", "Failed logins", "failed", "failed logins", l)
	}
	if kind != "waf" {
		if name := m.e.wafTable(); name != "" {
			for _, w := range m.e.tablesNow() {
				if w.name == name {
					attack("waf", "Blocked by the WAF", "blocked", "blocked requests", w)
				}
			}
		}
	}
	// Where an address is takes GeoIP, except where the log says.
	need := m.e.placesNeed()
	for i := range ls {
		l := &ls[i]
		if of := m.e.tableNamed(l.Table); need == nil || of != nil && boards[of.format.Name] != nil && boards[of.format.Name].country != "" {
			continue
		}
		l.Missing = need.Error()
		if errors.Is(need, ErrNoGeoIP) {
			l.Need = "geoip"
		}
	}
	// What can be shown comes first, as the first is what is.
	if need != nil {
		slices.SortStableFunc(ls, func(a, b MapLayer) int { return strings.Compare(a.Missing, b.Missing) })
	}
	return ls
}

// mapBad is the column of what went wrong on a board: high_or_critical.
func mapBad(name string) string { return strings.ReplaceAll(name, " ", "_") }

// inSpan says that a time is in [from, to).
func inSpan(time string, from, to time.Time) string {
	return fmt.Sprintf("%s >= %s AND %s < %s", time, tsLiteral(from), time, tsLiteral(to))
}

// both is the range and the period before it, as a condition.
func (m *mapLook) both() string {
	if m.prevTo.Equal(m.sc.from) {
		return inSpan("time", m.prevFrom, m.sc.to)
	}
	return "(" + inSpan("time", m.sc.from, m.sc.to) + " OR " + inSpan("time", m.prevFrom, m.prevTo) + ")"
}

// source is where a layer's figures come from, its range and filters
// filled in.
func (m *mapLook) source(l MapLayer) *mapSource {
	s := &mapSource{id: l.Source, country: "geo_country(ip)", grew: l.Source == "traffic"}
	t, conds := m.sc.tbl, m.sc.conds
	if l.Other {
		t, conds = m.e.tableNamed(l.Table), nil
		if b := boards[t.format.Name]; b.base != "" {
			conds = []string{b.base}
		}
	}
	// The log's fields first, the filters last, so a filter's value is
	// never read as a placeholder.
	fill := func(sql string) string {
		if t.format.Dash != nil {
			sql = m.e.securityFields(t).Replace(sql)
		}
		return strings.NewReplacer("{t}", t.name, "{cur}", "("+inSpan("time", m.sc.from, m.sc.to)+")",
			"{where}", strings.Join(append([]string{m.both()}, conds...), "\n    AND ")).Replace(sql)
	}
	last := mapMeasure{name: "last_seen", agg: "max(last_seen)", only: true}
	clients := mapMeasure{name: "clients", agg: "count(DISTINCT ip)", more: mapMoreClients}
	allow, _ := m.e.allowList()
	switch kind := strings.ToLower(t.format.Name); {
	case l.Source == "suspects":
		// What makes a client suspicious is worked out over a period, so the
		// one before is a query of its own.
		of := func(from, to time.Time, cur bool) string {
			o := m.e.suspectOpts(true, MaxBlocklist)
			o.allow = allow
			o.taking(m.e, t)
			sc := *m.sc
			sc.from, sc.to = from, to
			return fmt.Sprintf("SELECT client_ip AS ip, %v AS cur, risk, why, requests, last_seen\n  FROM (\n%s\n  )", cur, m.e.inScope(&sc, suspectsSQL(o)))
		}
		s.ctes = "c AS MATERIALIZED (\n  " + of(m.sc.from, m.sc.to, true) + "\n  UNION ALL\n  " + of(m.prevFrom, m.prevTo, false) + "\n)"
		s.measures = []mapMeasure{{name: "suspects", agg: "count(DISTINCT ip)", more: 1}, {name: "requests", agg: "sum(requests)"}, {name: "risk", agg: "max(risk)"},
			{name: "why", agg: "any_value(why)", only: true}, last}

	case l.Source == "attacks":
		with, join, not := "", "", ""
		if allow != nil {
			cte, j, row := allowSQL(allow)
			if cte != "" {
				with = cte + ",\n"
			}
			join, not = j, "\n    AND NOT "+row
		}
		s.ctes = fill(with + `cand AS MATERIALIZED (
  SELECT coalesce(CAST({url} AS VARCHAR), '') AS url, coalesce(CAST({ua} AS VARCHAR), '') AS ua,
         CAST({client} AS VARCHAR) AS ip, {status} AS status, time
  FROM {t}` + join + `
  WHERE {where}
    AND ` + attackPrefilter + not + `
),
kinds AS (
  SELECT url, ua, attack_kinds(url, ua) AS what
  FROM (SELECT DISTINCT url, ua FROM cand)
),
c AS MATERIALIZED (
  SELECT ip, {cur} AS cur, what, count(*) AS n, count(*) FILTER (WHERE status BETWEEN 200 AND 299) AS n2, max(time) AS last_seen
  FROM cand JOIN kinds USING (url, ua)
  WHERE what IS NOT NULL
  GROUP BY ALL
)`)
		s.measures = []mapMeasure{{name: "attacks", agg: "sum(n)", more: mapMoreRows}, clients, {name: "2xx", agg: "sum(n2)"},
			{name: "what", agg: "string_agg(DISTINCT what, ', ')", only: true}, last}

	case kind == "cloudwatch" && l.Source == "logins":
		s.ctes = m.e.loginFill().Replace(fill(seenCTE("failing", "{t}", "{where} AND regexp_matches(message, {mayfail})") + ",\n" + triedCTE("failing") + `,
c AS MATERIALIZED (
  SELECT ip, (` + inSpan("sec", m.sc.from, m.sc.to) + `) AS cur, who, count(*) AS n, max(sec) AS last_seen
  FROM tried
  WHERE ip <> '' AND {allowed}
  GROUP BY ALL
)`))
		s.measures = []mapMeasure{{name: "failed", agg: "sum(n)", more: mapMoreRows}, clients, {name: "users", agg: "count(DISTINCT nullif(who, ''))"}, last}

	case kind == "cloudwatch":
		s.ctes = fill(`c AS MATERIALIZED (
  SELECT split_part(s, chr(31), 2) AS ip, cur, lower(split_part(s, chr(31), 3)) AS who, sum(n) AS n, max(last_seen) AS last_seen
  FROM (
    SELECT log_seen(message) AS s, {cur} AS cur, count(*) AS n, max(time) AS last_seen
    FROM {t}
    WHERE {where}
    GROUP BY ALL
  )
  WHERE NOT starts_with(s, 'failed') AND split_part(s, chr(31), 2) <> ''
  GROUP BY ALL
)`)
		s.measures = []mapMeasure{{name: "users", agg: "count(DISTINCT nullif(who, ''))", more: mapMoreClients}, clients, {name: "lines", agg: "sum(n)"}, last}

	case t.format.Dash != nil:
		s.ctes = fill(`c AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS ip, {cur} AS cur, count(*) AS n,
         count(*) FILTER (WHERE {status} >= 500) AS n5, count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS n4, max(time) AS last_seen
  FROM {t}
  WHERE {where}
  GROUP BY ALL
)`)
		s.measures = []mapMeasure{{name: "requests", agg: "sum(n)", more: mapMoreRows}, clients, {name: "5xx", agg: "sum(n5)", more: mapMoreRows}, {name: "4xx", agg: "sum(n4)", more: mapMoreRows}, last}

	default:
		b, bad := boards[kind], boardBad[kind]
		rows, each, place := "{t}\n  WHERE {where}", "count(*)", ""
		if hasFindings(kind) {
			// A finding is counted once, as its newest row has it.
			rows = onePer(kind, "{t}", "{where}", "{cur}")
		}
		if kind == "cloudtrail" {
			rows += " AND regexp_matches(sourceipaddress, '^[0-9a-fA-F.:]+$')" // calls AWS services make come from a name
		}
		if b.country != "" {
			// ZZ is how an address of no country is written too.
			s.own, s.country, place = true, "nullif(nullif(upper(country), '-'), 'ZZ')", b.country+" AS country, "
		}
		where := ""
		if l.Source == "waf" {
			rows += " AND action = 'BLOCK'"
			where = ", terminatingruleid AS rule"
		}
		s.ctes = fill(`c AS MATERIALIZED (
  SELECT CAST(` + b.client + ` AS VARCHAR) AS ip, ` + place + `{cur} AS cur` + where + `, ` + each + ` AS n, count(*) FILTER (WHERE ` + bad.sql + `) AS n_bad, max(time) AS last_seen
  FROM ` + rows + `
  GROUP BY ALL
)`)
		s.measures = []mapMeasure{{name: bad.unit, agg: "sum(n)", more: mapMoreRows}, clients, {name: mapBad(bad.name), agg: "sum(n_bad)", more: mapMoreRows}, last}
		if l.Source == "waf" {
			s.measures = []mapMeasure{{name: "blocked", agg: "sum(n)", more: mapMoreRows}, clients, {name: "rule", agg: "arg_max(rule, (n, rule))", only: true}, last}
		}
	}
	return s
}

// look fills in a layer's countries, and the addresses of one.
func (m *mapLook) look(ctx context.Context, l MapLayer, addresses bool) error {
	s := m.source(l)
	if m.country != "" {
		if err := m.addresses(ctx, l, s); err != nil {
			return err
		}
	}
	if addresses {
		return nil
	}
	name := "geo_country_name(any_value(ip))"
	switch {
	case m.e.placesNeed() != nil:
		name = "NULL"
	case s.own: // WAF has the code alone: GeoIP's name for it, where it puts one of them there too
		name = "any_value(geo_country_name(ip)) FILTER (WHERE geo_country(ip) = place)"
	}
	var cols strings.Builder
	for _, c := range s.measures {
		if c.only {
			continue
		}
		fmt.Fprintf(&cols, ",\n       coalesce(%s FILTER (WHERE cur), 0) AS %q", c.agg, c.name)
		if c.more > 0 {
			fmt.Fprintf(&cols, ", coalesce(%s FILTER (WHERE NOT cur), 0) AS %q", c.agg, c.name+"_before")
		}
	}
	// Materialized, as counting different addresses reads the rows once more
	// for each count, and would look up where each address is every time.
	sql := "WITH " + s.ctes + ",\nplaced AS MATERIALIZED (\n  SELECT *, coalesce(" + s.country + ", '-') AS place\n  FROM c\n)\nSELECT place AS country, CAST(" + name + " AS VARCHAR) AS name" + cols.String() +
		"\nFROM placed\nGROUP BY 1\nORDER BY " + strconv.Quote(l.Measure) + " DESC, country\nLIMIT " + strconv.Itoa(mapCountries)
	res, err := m.e.Query(ctx, sql, mapCountries, "")
	if err != nil {
		return err
	}
	m.out.Countries = &DashboardPanel{SQL: sql, Result: res}
	return m.changes(ctx, l, s, res)
}

// changes says which countries are new, or have far more than before.
func (m *mapLook) changes(ctx context.Context, l MapLayer, s *mapSource, res *Result) error {
	// Before what, if the log begins later? In part of the period before
	// most countries would be missing too.
	start := m.sc.dataFrom
	if l.Other {
		var t *time.Time
		if err := m.e.db.QueryRowContext(ctx, "SELECT min(time) FROM "+l.Table).Scan(&t); err != nil {
			return err
		}
		if t == nil {
			return nil
		}
		start = t.UTC()
	}
	span := m.prevTo.Sub(m.prevFrom)
	switch {
	case !start.Before(m.prevTo):
		m.out.Uncompared = "There is nothing from before in " + l.Table + " to compare with."
		return nil
	case start.Sub(m.prevFrom) > span/10:
		m.out.Uncompared = fmt.Sprintf("The first of %s is from %s, in the middle of the period to compare with, so no country is marked as new.", l.Table, start.Format("Jan 2 15:04")+" UTC")
		return nil
	}
	at := func(name string) int { return slices.Index(res.Columns, name) }
	num := func(row []any, i int) int64 {
		n, _ := strconv.ParseInt(TextValue(row[i], res.Types[i]), 10, 64)
		return n
	}
	for _, c := range s.measures {
		now, was := at(c.name), at(c.name+"_before")
		if c.more == 0 || now < 0 || was < 0 {
			continue
		}
		var all, allWas int64
		for _, r := range res.Rows {
			all, allWas = all+num(r, now), allWas+num(r, was)
		}
		for _, r := range res.Rows {
			code, _ := r[0].(string)
			n, p := num(r, now), num(r, was)
			grew := 1.0
			if s.grew && allWas > p {
				grew = max(1, float64(all-n)/float64(allWas-p))
			}
			what := ""
			switch {
			case code == "-" || n-p < c.more:
			case p == 0:
				what = "new"
			case float64(n) >= mapTimes*grew*float64(p):
				what = "up"
			}
			if what == "" {
				continue
			}
			if m.out.Changes[code] == nil {
				m.out.Changes[code] = map[string]string{}
			}
			m.out.Changes[code][c.name] = what
		}
	}
	return nil
}

// addresses lists those of the country, the most of what the layer shades by
// first.
func (m *mapLook) addresses(ctx context.Context, l MapLayer, s *mapSource) error {
	is := " IS NULL"
	if m.country != "-" {
		is = " = " + quote(m.country)
	}
	var cols strings.Builder
	first, did := l.Measure, ""
	for _, c := range s.measures {
		if strings.HasPrefix(c.agg, "count(DISTINCT ip)") {
			continue // one each
		}
		fmt.Fprintf(&cols, ",\n       %s AS %q", c.agg, c.name)
		if did == "" {
			did = c.name
		}
		if c.name == first {
			did = first
		}
	}
	first = did // what they did, where the map counts the addresses
	if l.Source == "suspects" {
		first = "risk"
	}
	more := ""
	if m.e.geoDB() != nil {
		more = ", geo_org(client_ip) AS network"
	}
	if m.e.clouds() {
		more += ", ip_cloud(client_ip) AS cloud"
	}
	if s := m.e.listedSQL("client_ip"); s != "" {
		more += ", " + s + " AS listed"
	}
	sql := "WITH " + s.ctes + ",\nfound AS (\n  SELECT ip AS client_ip" + cols.String() + ",\n       count(*) OVER () AS all_of_them\n  FROM c\n  WHERE cur AND " + s.country + is +
		"\n  GROUP BY ip\n  ORDER BY " + strconv.Quote(first) + " DESC, client_ip\n  LIMIT " + strconv.Itoa(mapAddresses) + "\n)\nSELECT * EXCLUDE (all_of_them, last_seen)" + more + ", last_seen, all_of_them\nFROM found\nORDER BY " + strconv.Quote(first) + " DESC, client_ip"
	res, err := m.e.Query(ctx, sql, mapAddresses, "")
	if err != nil {
		return err
	}
	// How many there are is the same in each row, and no column to show.
	n := len(res.Columns) - 1
	if len(res.Rows) > 0 {
		all, _ := strconv.ParseInt(TextValue(res.Rows[0][n], res.Types[n]), 10, 64)
		m.out.MoreAddresses = all - int64(len(res.Rows))
	}
	res.Columns, res.Types = res.Columns[:n], res.Types[:n]
	for i := range res.Rows {
		res.Rows[i] = res.Rows[i][:n]
	}
	m.out.Addresses = &DashboardPanel{SQL: sql, Result: res}
	return nil
}

// groups are the log's load balancers, or what it has of the kind, for the
// dashboard's picker.
func (m *mapLook) groups(ctx context.Context) error {
	group := ""
	if m.sc.spec != nil {
		group = m.sc.spec.Group
	} else {
		group = m.sc.board.group
	}
	if group == "" {
		return nil
	}
	rows, err := m.e.db.QueryContext(ctx, "SELECT CAST("+group+" AS VARCHAR) AS grp FROM "+m.sc.tbl.name+" WHERE "+inSpan("time", m.sc.from, m.sc.to)+" AND "+group+" IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC, grp LIMIT 50")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return err
		}
		m.out.Groups = append(m.out.Groups, g)
	}
	return rows.Err()
}
