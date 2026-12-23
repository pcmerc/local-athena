package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/repl"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const compareUsage = `Usage: local-athena compare <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --at TIME [flags]

Says how a deploy, a rule change or anything else went: the logs just
before a moment against those just after it, as Before/after does in the
web UI. It gives a verdict, the figures either side, and which paths,
rules, targets or functions changed the most.

For web requests, when new targets started at that moment the requests
after are theirs. More of what your own rules turn away (WAF's blocked
requests, a VPC's rejected flows) is "changed", neither worse nor better.

--window is how long before and after to compare (30m unless you say), and
--tables picks the logs: one, several, or all of those with a dashboard.
--filter works as the dashboard's does, but for the filters on how each
request turned out, which would decide the answer. --redact puts labels in
place of addresses and names.

With --exit-code the command ends with status 1 when any of the logs is
worse after, so a deploy script can stop; 0 otherwise. It ends with 2
when it could not compare. Too few requests to tell is not worse.

For a page or Markdown to share, put the comparison in an incident report:
local-athena report --before-after TIME.

Examples:
  local-athena compare ./logs --at 2026-12-10T14:05Z
  local-athena compare ./logs --at 2026-12-10T14:05Z --window 1h --tables waf_logs,alb_logs
  local-athena compare s3://my-alb-logs/AWSLogs/123456789012/elasticloadbalancing/ --since 1d --at 2026-12-10T14:05Z --tables all --exit-code

Flags:
`

// compareFlags are the compare command's own flags.
func (c *cli) compareFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.compareAt, "at", "", "the moment to compare before and after, a UTC `time` such as 2026-12-10T14:05Z")
	fs.StringVar(&c.compareWindow, "window", "", "how `long` before and after to compare, from 5m to 24h (default 30m)")
	fs.Var(&c.replayFilter, "filter", "narrow the logs as the dashboard does, as `key=value`: path=/orders/{n}, group, source, rule, function…, by the names in the dashboard's address; repeatable")
	fs.StringVar(&c.tablesOnly, "tables", "", "the `tables` to compare, comma-separated, or all (default: the one the dashboard opens with)")
	fs.BoolVar(&c.exitCode, "exit-code", false, "end with status 1 when any of the logs is worse after")
}

func checkCompare(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("compare answers once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("compare doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for compare")
	}
	_, err := compareRequest(c)
	return err
}

// compareRequest is what the compare command's flags ask for, but for the
// table.
func compareRequest(c cli) (engine.DeployCompareRequest, error) {
	req := engine.DeployCompareRequest{Redact: c.redact}
	if strings.TrimSpace(c.compareAt) == "" {
		return req, errors.New("before and after what? Give the moment, such as --at 2026-12-10T14:05Z")
	}
	at, err := engine.ParseTime(c.compareAt)
	if err != nil {
		return req, fmt.Errorf("--at: %w; write it as 2026-12-10T14:05Z", err)
	}
	req.At = at.Format(time.RFC3339Nano)
	if req.Window, err = parseWindow(c.compareWindow); err != nil {
		return req, err
	}
	f, err := parseFilters(c.replayFilter)
	if err != nil {
		return req, err
	}
	if err := decodeFilters(f, &req.Filter); err != nil {
		return req, fmt.Errorf("--filter: %w: use the names in the dashboard's address, such as path, group, rule, function or source", err)
	}
	return req, nil
}

// parseWindow reads --window: the minutes either side, 0 for the usual.
func parseWindow(s string) (int, error) {
	if s = strings.TrimSpace(s); s == "" {
		return 0, nil
	}
	d, err := parseAge(s)
	if err != nil || d < 5*time.Minute || d > 24*time.Hour || d%time.Minute != 0 {
		return 0, fmt.Errorf("--window %q: give a length from 5m to 24h, such as 30m or 2h", s)
	}
	return int(d / time.Minute), nil
}

// chartedTables are the tables --tables asks for, of those with a
// dashboard: "" is the one the dashboard opens with.
func chartedTables(st engine.LoadStats, c cli) ([]string, error) {
	var charted []string
	for _, t := range st.Tables {
		if t.Dashboard {
			charted = append(charted, t.Table)
		}
	}
	if len(charted) == 0 {
		return nil, engine.ErrNoDashboard
	}
	tables := c.reportTables()
	switch {
	case len(tables) == 0:
		return []string{""}, nil
	case slices.Contains(tables, "all"):
		return charted, nil
	}
	for _, t := range tables {
		if !slices.ContainsFunc(charted, func(x string) bool { return strings.EqualFold(x, t) }) {
			return nil, fmt.Errorf("--tables: no dashboard for %s (those here: %s)", termsafe.Line(t), strings.Join(charted, ", "))
		}
	}
	return tables, nil
}

// runCompare writes how the logs did either side of a moment to w. Its
// error is codeError{1} when some are worse after and --exit-code asks.
func runCompare(ctx context.Context, w io.Writer, e *engine.Engine, st engine.LoadStats, c cli) error {
	req, err := compareRequest(c)
	if err != nil {
		return err
	}
	tables, err := chartedTables(st, c)
	if err != nil {
		return err
	}
	width, terminal := 0, false
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		terminal = true
		if n, _, err := term.GetSize(int(f.Fd())); err == nil {
			width = n
		}
	}
	limit := c.limit
	if limit < 0 {
		limit = 10
	}
	done := []*engine.DeployComparison{}
	worse := false
	for _, t := range tables {
		req.Table = t
		d, err := e.DeployCompare(ctx, req)
		if err != nil {
			if t != "" {
				err = fmt.Errorf("%s: %w", t, err)
			}
			if len(tables) == 1 || ctx.Err() != nil {
				return err
			}
			// Logs that end before the moment, say: the others can still tell.
			eprintln("Not compared: " + termsafe.Line(err.Error()))
			continue
		}
		worse = worse || d.Verdict == "worse"
		done = append(done, d)
		if c.format == "json" {
			continue
		}
		if len(done) > 1 {
			fmt.Fprintln(w)
		}
		if err := printComparison(w, d, width, limit); err != nil {
			return err
		}
	}
	if len(done) == 0 {
		return errors.New("none of these logs could be compared")
	}
	if c.format == "json" {
		b, err := json.MarshalIndent(map[string]any{"comparisons": done}, "", "  ")
		if err != nil {
			return err
		}
		if terminal {
			b = termsafe.JSON(b)
		}
		if _, err := fmt.Fprintf(w, "%s\n", b); err != nil {
			return err
		}
	}
	if worse && c.exitCode {
		return codeError{1, nil}
	}
	return nil
}

// printComparison writes a comparison as text: tables no wider than width
// (0: any), of at most limit rows (0: all).
func printComparison(w io.Writer, d *engine.DeployComparison, width, limit int) error {
	var b strings.Builder
	line, head := traceLine(&b)
	at, err := time.Parse(time.RFC3339, d.At)
	if err != nil {
		return err
	}
	line("%s, %s either side of %s UTC", d.Table, windowText(d.Window), at.UTC().Format("2006-01-02 15:04:05"))
	line("%s", d.Headline)
	for _, f := range d.Findings {
		line("  - %s", f)
	}
	if d.ByTarget {
		more := ""
		if n := d.NNew - len(d.NewTargets); n > 0 {
			more = fmt.Sprintf(" and %d more", n)
		}
		line("  New then: %s%s", strings.Join(d.NewTargets, ", "), more)
	}
	line("")
	rows := comparisonRows(d)
	wide := make([]int, len(d.Sides)+1)
	for _, r := range rows {
		for i, c := range r {
			wide[i] = max(wide[i], utf8.RuneCountInString(c))
		}
	}
	for _, r := range rows {
		text := " "
		for i, c := range r {
			text += fmt.Sprintf(" %-*s ", wide[i], c)
		}
		line("%s", strings.TrimRight(text, " "))
	}
	list := func(title string, p *engine.DashboardPanel) error {
		if p == nil || p.Result == nil || len(p.Result.Rows) == 0 {
			return nil
		}
		head("%s", title)
		var keep []int
		var cols, types []string
		for i, c := range p.Result.Columns {
			switch c {
			case "filter_key":
				continue
			case "now":
				c = "after"
			}
			keep, cols, types = append(keep, i), append(cols, c), append(types, p.Result.Types[i])
		}
		rows := p.Result.Rows
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		out := make([][]any, len(rows))
		for i, r := range rows {
			for _, k := range keep {
				out[i] = append(out[i], r[k])
			}
		}
		if err := repl.WriteTable(&b, cols, types, out, width); err != nil {
			return err
		}
		if len(rows) < len(p.Result.Rows) {
			line("  (the first %d of %d)", len(rows), len(p.Result.Rows))
		}
		return nil
	}
	if err := list("What changed most", d.Changed); err != nil {
		return err
	}
	for _, l := range d.Lists {
		if err := list(l.Title+", the most changed first", l.Panel); err != nil {
			return err
		}
	}
	if err := list("Paths, the most extra 5xx first", d.Paths); err != nil {
		return err
	}
	if err := list("Targets, the most 5xx after first", d.Targets); err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// windowText is how long d minutes are: 30 minutes, 2 hours.
func windowText(minutes int) string {
	if minutes%60 == 0 {
		return plural(minutes/60, "hour")
	}
	return plural(minutes, "minute")
}

// comparisonRows are the figures either side, a row each, as the web UI's
// comparison has them, under a row of the sides' names.
func comparisonRows(d *engine.DeployComparison) [][]string {
	var rows [][]string
	add := func(name string, of func(s engine.DeploySide) string) {
		row := []string{name}
		for _, s := range d.Sides {
			row = append(row, of(s))
		}
		rows = append(rows, row)
	}
	clock := func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return s
		}
		return t.UTC().Format("15:04")
	}
	share := func(n, of int64) string {
		if of == 0 {
			return "-"
		}
		return fmt.Sprintf("%.2f%% (%d)", 100*float64(n)/float64(of), n)
	}
	secs := func(v *float64) string {
		switch {
		case v == nil:
			return "-"
		case *v < 1:
			return fmt.Sprintf("%.0f ms", 1000**v)
		}
		return fmt.Sprintf("%.2f s", *v)
	}
	add("", func(s engine.DeploySide) string { return s.Name })
	add("UTC", func(s engine.DeploySide) string { return clock(s.From) + " to " + clock(s.To) })
	add(d.Unit, func(s engine.DeploySide) string { return fmt.Sprint(s.Requests) })
	if d.Kind == "http" {
		add("5xx", func(s engine.DeploySide) string { return share(s.S5xx, s.Requests) })
		add("4xx", func(s engine.DeploySide) string { return share(s.S4xx, s.Requests) })
	} else {
		for _, f := range d.Figures {
			if f.Before.N == 0 && f.After.N == 0 {
				continue
			}
			name := f.Name
			if f.Of != d.Unit {
				name += ", of " + f.Of
			}
			add(name, func(s engine.DeploySide) string {
				if s.Key == "after" {
					return share(f.After.N, f.After.Of)
				}
				return share(f.Before.N, f.Before.Of)
			})
		}
	}
	if slices.ContainsFunc(d.Sides, func(s engine.DeploySide) bool { return s.P95 != nil }) {
		add("p50 "+d.TimeName, func(s engine.DeploySide) string { return secs(s.P50) })
		add("p95 "+d.TimeName, func(s engine.DeploySide) string { return secs(s.P95) })
		add("p99 "+d.TimeName, func(s engine.DeploySide) string { return secs(s.P99) })
	}
	return rows
}
