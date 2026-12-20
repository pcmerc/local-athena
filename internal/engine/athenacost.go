package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// What a query would cost on Amazon Athena, over the same logs in S3.
//
// Athena bills the bytes a query reads, rounded up to the next MB and at
// least 10 MB a query. AWS writes its logs as gzip text (or JSON), which
// Athena can't skip into: a query reads every file of each table it scans,
// whatever columns it names. With the table partitioned by day (partition
// projection on the date folders) and the query naming its days, it reads
// only those days' files. So the estimate is the size of the files the
// tables were imported from: all of them, and, when the query's time
// filter can be read from its plan, those of the days it covers.
//
// The tables a query scans, and the time filter of each scan, come from
// DuckDB's plan of the query (EXPLAIN), asked only for a single SELECT.

// DefaultAthenaPrice is what Athena charges a TB (1024⁴ bytes) scanned in
// most regions, in dollars.
const DefaultAthenaPrice = 5.0

const (
	athenaMinBytes = 10 << 20
	athenaTB       = 1 << 40
)

// AthenaCost is about what a query would cost on Athena.
type AthenaCost struct {
	Price  float64  `json:"price"`  // dollars a TB
	Tables []string `json:"tables"` // the log tables the query reads
	Files  int      `json:"files"`  // their source files
	Bytes  int64    `json:"bytes"`  // and those files' size
	Cost   float64  `json:"cost"`   // dollars, reading every file
	Days   int      `json:"days"`   // days of logs the files hold (by their folders)
	PerDay float64  `json:"per_day,omitempty"`
	// With the tables partitioned by day: the days the query's time filter
	// covers, their files' size and the cost. Empty when the plan shows no
	// time filter that can be read.
	DayFrom  string  `json:"day_from,omitempty"`
	DayTo    string  `json:"day_to,omitempty"`
	DayFiles int     `json:"day_files,omitempty"`
	DayBytes int64   `json:"day_bytes,omitempty"`
	DayCost  float64 `json:"day_cost,omitempty"`
	// Some files are Parquet (VPC Flow Logs can be): Athena reads only the
	// columns a query names in those, so it costs less than this.
	Columnar bool `json:"columnar,omitempty"`
}

// AthenaPrice is the price a TB the estimates use.
func (e *Engine) AthenaPrice() float64 {
	if e.opts.AthenaPrice > 0 {
		return e.opts.AthenaPrice
	}
	return DefaultAthenaPrice
}

// athenaDollars is what reading n bytes costs at price a TB.
func athenaDollars(n int64, price float64) float64 {
	mb := (n + (1<<20 - 1)) >> 20 << 20
	return float64(max(mb, athenaMinBytes)) / athenaTB * price
}

// AthenaCost estimates what query would cost on Athena. It is nil, with no
// error, for anything but a single SELECT that reads a log table, and with
// --lazy (whose tables are views over the files).
func (e *Engine) AthenaCost(ctx context.Context, query string) (*AthenaCost, error) {
	if e.opts.Lazy {
		return nil, nil
	}
	query = CleanSQL(query)
	if query == "" {
		return nil, nil
	}
	conn, err := e.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := onlySelect(conn, query); err != nil {
		return nil, nil
	}
	// EXPLAIN plans DuckDB's own printing of the statement it parsed, from
	// the text as a bound value: one SELECT, with nothing of what was typed
	// (comments, a semicolon) taken as SQL. Its plan is the same.
	var printed string
	if err := conn.QueryRowContext(ctx, "SELECT json_deserialize_sql(json_serialize_sql(?))", query).Scan(&printed); err != nil {
		return nil, nil // not something DuckDB can print back: no estimate
	}
	var key, plan string
	if err := conn.QueryRowContext(ctx, "EXPLAIN (FORMAT JSON) "+printed).Scan(&key, &plan); err != nil {
		return nil, err
	}
	scans, empty, err := planScans(plan)
	if err != nil {
		return nil, err
	}
	formats := map[string]string{} // table: format
	for _, t := range e.tablesNow() {
		formats[t.name] = t.format.Name
	}
	ranges := map[string]*dayRange{} // log table: the days its scans read
	for _, s := range scans {
		name := s.table[strings.LastIndex(s.table, ".")+1:]
		if _, ok := formats[name]; !ok {
			continue
		}
		r := scanDays(s.filters)
		if prev, ok := ranges[name]; ok {
			r = prev.union(r)
		}
		ranges[name] = r
	}
	// DuckDB answers some queries from the tables' statistics: no scan of
	// the table is in the plan. A count(*) of a whole table is one, and
	// Athena reads it all the same, so the tables the query names count
	// too, at every day. A filter the statistics show keeps no row is the
	// other (the plan has an empty result in place of the scan): Athena
	// would read every file unpartitioned, and none of a day it names.
	var tree string
	if err := conn.QueryRowContext(ctx, "SELECT CAST(json_serialize_sql(?) AS VARCHAR)", query).Scan(&tree); err == nil {
		for _, name := range namedTables(tree) {
			if _, ok := formats[name]; !ok {
				continue
			}
			if _, ok := ranges[name]; !ok {
				ranges[name] = &dayRange{all: !empty, none: empty}
			}
		}
	}
	if len(ranges) == 0 {
		return nil, nil
	}
	c := &AthenaCost{Price: e.AthenaPrice()}
	byFormat := map[string]*dayRange{}
	for name, r := range ranges {
		c.Tables = append(c.Tables, name)
		byFormat[formats[name]] = r
	}
	sort.Strings(c.Tables)

	rows, err := conn.QueryContext(ctx, "SELECT path, size, coalesce(format, 'alb') FROM "+filesTable)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	days := map[time.Time]bool{}
	bounded := false
	for _, r := range byFormat {
		bounded = bounded || !r.all
	}
	var first, last time.Time
	for rows.Next() {
		var p, format string
		var size int64
		if err := rows.Scan(&p, &size, &format); err != nil {
			return nil, err
		}
		r, ok := byFormat[format]
		if !ok {
			continue
		}
		c.Files++
		c.Bytes += size
		c.Columnar = c.Columnar || strings.HasSuffix(strings.ToLower(p), ".parquet")
		day, dated := PathDate(e.underSource(p))
		if dated {
			days[day] = true
		}
		// A file with no date in its path is in no day's partition: it is
		// read whatever the days.
		if bounded && (!dated || r.has(day)) {
			c.DayFiles++
			c.DayBytes += size
			if dated && (first.IsZero() || day.Before(first)) {
				first = day
			}
			if dated && day.After(last) {
				last = day
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	c.Cost = athenaDollars(c.Bytes, c.Price)
	c.Days = len(days)
	if c.Days > 1 {
		// What a query of one day costs, with the 10 MB minimum.
		c.PerDay = athenaDollars(c.Bytes/int64(c.Days), c.Price)
	}
	if bounded {
		c.DayCost = athenaDollars(c.DayBytes, c.Price)
		if !first.IsZero() {
			c.DayFrom, c.DayTo = first.Format("2006-01-02"), last.Format("2006-01-02")
		}
	}
	return c, nil
}

// scan is a table a plan reads, and the filter DuckDB reads it with.
type scan struct{ table, filters string }

// planScans lists the table scans in a plan EXPLAIN (FORMAT JSON) wrote,
// and says whether part of it is an empty result.
func planScans(plan string) (scans []scan, empty bool, err error) {
	type node struct {
		Name      string                     `json:"name"`
		Children  []node                     `json:"children"`
		ExtraInfo map[string]json.RawMessage `json:"extra_info"`
	}
	var roots []node
	if err := json.Unmarshal([]byte(plan), &roots); err != nil {
		return nil, false, fmt.Errorf("reading the query plan: %w", err)
	}
	text := func(raw json.RawMessage) string {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		var list []string
		if json.Unmarshal(raw, &list) == nil {
			return strings.Join(list, " AND ")
		}
		return ""
	}
	var walk func(n node)
	walk = func(n node) {
		if t := text(n.ExtraInfo["Table"]); t != "" {
			scans = append(scans, scan{table: t, filters: text(n.ExtraInfo["Filters"])})
		}
		empty = empty || n.Name == "EMPTY_RESULT"
		for _, ch := range n.Children {
			walk(ch)
		}
	}
	for _, r := range roots {
		walk(r)
	}
	return scans, empty, nil
}

// namedTables lists the tables of this database a statement names, from
// the tree json_serialize_sql wrote of it: not the CTEs it names.
func namedTables(tree string) []string {
	var root any
	if json.Unmarshal([]byte(tree), &root) != nil {
		return nil
	}
	ctes := map[string]bool{}
	type ref struct{ schema, name string }
	var refs []ref
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if m, ok := v["cte_map"].(map[string]any); ok {
				list, _ := m["map"].([]any)
				for _, c := range list {
					if c, ok := c.(map[string]any); ok {
						if k, ok := c["key"].(string); ok {
							ctes[strings.ToLower(k)] = true
						}
					}
				}
			}
			if v["type"] == "BASE_TABLE" {
				name, _ := v["table_name"].(string)
				schema, _ := v["schema_name"].(string)
				refs = append(refs, ref{strings.ToLower(schema), strings.ToLower(name)})
			}
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(root)
	var out []string
	for _, r := range refs {
		if r.schema != "" && r.schema != "main" {
			continue
		}
		if r.schema == "" && ctes[r.name] {
			continue
		}
		out = append(out, r.name)
	}
	return out
}

// dayRange is the days a scan reads: all, none, or from..to (UTC
// midnights, to included; either zero for no bound).
type dayRange struct {
	all, none bool
	from, to  time.Time
}

func (r *dayRange) has(day time.Time) bool {
	return r.all || !r.none && (r.from.IsZero() || !day.Before(r.from)) && (r.to.IsZero() || !day.After(r.to))
}

// union is the days either reads, as one range (the gap between two, if
// any, is read too: a bound on what is read, not the least).
func (r *dayRange) union(o *dayRange) *dayRange {
	switch {
	case r.all || o.all:
		return &dayRange{all: true}
	case r.none:
		return o
	case o.none:
		return r
	}
	u := &dayRange{from: r.from, to: r.to}
	if r.from.IsZero() || o.from.IsZero() {
		u.from = time.Time{}
	} else if o.from.Before(u.from) {
		u.from = o.from
	}
	if r.to.IsZero() || o.to.IsZero() {
		u.to = time.Time{}
	} else if o.to.After(u.to) {
		u.to = o.to
	}
	if u.from.IsZero() && u.to.IsZero() {
		u.all = true
	}
	return u
}

// timeBound is a comparison of the time column with a timestamp, as DuckDB
// prints a scan's filter.
var timeBound = regexp.MustCompile(`\btime (>=|>|<=|<|=) '([0-9]{4}-[0-9]{2}-[0-9]{2}(?: [0-9:.]+)?)'::TIMESTAMP\b`)

// scanDays reads the days a scan's filter keeps. Only a filter of ANDed
// conditions is read: with an OR in it, or no bound on time, it is all.
func scanDays(filters string) *dayRange {
	if filters == "" || strings.Contains(filters, " OR ") {
		return &dayRange{all: true}
	}
	r := &dayRange{}
	for _, m := range timeBound.FindAllStringSubmatch(filters, -1) {
		t, err := time.Parse("2006-01-02 15:04:05.999999999", m[2])
		if err != nil {
			if t, err = time.Parse("2006-01-02", m[2]); err != nil {
				continue
			}
		}
		day := t.Truncate(24 * time.Hour)
		lo, hi := day, day
		switch m[1] {
		case ">", ">=":
			hi = time.Time{}
		case "<":
			// Before midnight: the day before is the last.
			hi = t.Add(-time.Nanosecond).Truncate(24 * time.Hour)
			lo = time.Time{}
		case "<=":
			lo = time.Time{}
		}
		if !lo.IsZero() && (r.from.IsZero() || lo.After(r.from)) {
			r.from = lo
		}
		if !hi.IsZero() && (r.to.IsZero() || hi.Before(r.to)) {
			r.to = hi
		}
	}
	switch {
	case r.from.IsZero() && r.to.IsZero():
		r.all = true
	case !r.from.IsZero() && !r.to.IsZero() && r.from.After(r.to):
		r.none = true
	}
	return r
}

// FormatAthenaCost is a line on what a query would cost on Athena.
func FormatAthenaCost(c *AthenaCost) string {
	if c == nil {
		return ""
	}
	line := fmt.Sprintf("Athena: about %s, reading %s in %d %s of %s",
		Dollars(c.Cost), HumanSize(c.Bytes), c.Files, nouns(c.Files, "file", "files"), strings.Join(c.Tables, ", "))
	switch {
	case c.DayCost > 0:
		days := c.DayFrom
		if c.DayTo != c.DayFrom {
			days += " to " + c.DayTo
		}
		if days == "" {
			days = "none of the days the logs hold"
		}
		line += fmt.Sprintf("; about %s partitioned by day (%s, %s)", Dollars(c.DayCost), days, HumanSize(c.DayBytes))
	case c.PerDay > 0 && c.PerDay < c.Cost:
		line += fmt.Sprintf("; about %s a day of logs, partitioned by day", Dollars(c.PerDay))
	}
	if c.Columnar {
		line += "; less for the Parquet files, of which Athena reads only the columns named"
	}
	return line + fmt.Sprintf(" (at $%g a TB)", c.Price)
}

// Dollars writes an amount of dollars with two significant digits past
// the cents when it is less than one.
func Dollars(d float64) string {
	if d >= 1 || d == 0 {
		return fmt.Sprintf("$%.2f", d)
	}
	places := min(int(-math.Floor(math.Log10(d)))+1, 8)
	return fmt.Sprintf("$%.*f", max(places, 2), d)
}

// HumanSize writes a size in bytes in 1024s, as du -h does.
func HumanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func nouns(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
