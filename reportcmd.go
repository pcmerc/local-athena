package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const reportUsage = `Usage: local-athena report <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags]

Writes the incident report that the web UI's Report menu saves, without a
browser: a page with the range's figures, objectives, charts, events and
lists, that needs no server, no script and no network to open, or
Markdown to paste into a ticket. Schedule it, or attach it.

The range is the last 24 hours of the logs unless --last, or --from and
--to, say otherwise; --filter and --compare work as the dashboard's do,
and --explain adds what stands out in a stretch of the range against the
rest of it. --before-after adds how the logs did either side of a deploy
or any other moment (local-athena compare prints that alone). --tables picks the logs: one report each, for one table or
several (all for every one with a dashboard); without it, the logs the
dashboard opens with.

The report goes in this folder, named after its logs and range, unless
--out names a file or a folder (- is stdout). A file already there is
replaced, and only you can read a new one: it holds what the logs do.
--redact puts labels in place of addresses and names, as the web UI's
redacted copies do. The file's name is printed on stdout.

Examples:
  local-athena report ./logs
  local-athena report ./logs --from 2026-12-10T14:00Z --to 2026-12-10T15:00Z --explain 2026-12-10T14:20Z/2026-12-10T14:35Z
  local-athena report ./logs --last 3h --before-after 2026-12-10T14:05Z --as md
  local-athena report ./logs --last 7d --compare week --slo availability=99.9% --out reports/
  local-athena report ./logs --tables alb_logs,cloudwatch_logs --last 3h --filter source=prod --out reports/
  local-athena report s3://my-alb-logs/AWSLogs/123456789012/elasticloadbalancing/ --since 2d --redact --out ticket.md

Flags:
`

// reportFlags are the report command's own flags.
func (c *cli) reportFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.replayFrom, "from", "", "the range's start, a UTC `time` such as 2026-12-10T14:00Z (with --to)")
	fs.StringVar(&c.replayTo, "to", "", "the range's end, a UTC `time` (with --from)")
	fs.StringVar(&c.replayLast, "last", "", "the range: this much up to the newest log line, such as 3h or 7d, or all (default 24h)")
	fs.Var(&c.replayFilter, "filter", "narrow the range as the dashboard does, as `key=value`: path=/orders/{n}, status=5xx, group, target, client_ip, source…, by the names in the dashboard's address; repeatable")
	fs.StringVar(&c.reportCompare, "compare", "", "the `period` to compare the range with: previous (the default, the one just before), day or week (the same hours a day or a week earlier), or the UTC time it starts at")
	fs.StringVar(&c.reportExplain, "explain", "", "a `stretch` of the range to explain, as START/END in UTC: what stands out in it against the rest")
	fs.StringVar(&c.compareAt, "before-after", "", "a UTC `time` to compare the logs before and after, such as a deploy's: 2026-12-10T14:05Z")
	fs.StringVar(&c.compareWindow, "window", "", "how `long` either side --before-after compares, from 5m to 24h (default 30m)")
	fs.StringVar(&c.tablesOnly, "tables", "", "the `tables` to report on, comma-separated, a report each, or all (default: the one the dashboard opens with)")
	fs.StringVar(&c.replayOut, "out", "", "the `file` to write, or a folder to put it in (it ends in / or is there already), or - for stdout (default: this folder)")
	fs.StringVar(&c.reportAs, "as", "", "html for a page, with the charts, or md for Markdown (default: what --out ends in, else html)")
}

func checkReport(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("report writes its file once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("report doesn't watch anything: leave out --alert, --notify and --digest")
	}
	tables := c.reportTables()
	if c.replayOut != "" && !reportFolder(c.replayOut) && (len(tables) > 1 || slices.Contains(tables, "all")) {
		return errors.New("--out: several tables make several files: give a folder, ending in /")
	}
	_, err := reportRequest(c)
	return err
}

// reportTables are the tables asked for, "all" for every one, none for the
// dashboard's own.
func (c cli) reportTables() []string {
	var out []string
	for t := range strings.SplitSeq(c.tablesOnly, ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// reportFolder is whether --out names a folder.
func reportFolder(out string) bool {
	if out == "-" {
		return false
	}
	if os.IsPathSeparator(out[len(out)-1]) {
		return true
	}
	fi, err := os.Stat(out)
	return err == nil && fi.IsDir()
}

// reportRequest is what the report's flags ask for, but for the table.
func reportRequest(c cli) (report.Request, error) {
	req := report.Request{Redact: c.redact}
	utc := func(flag, s string) (string, error) {
		t, err := engine.ParseTime(s)
		if err != nil {
			return "", fmt.Errorf("--%s: %w; write it as 2026-12-10T14:00Z", flag, err)
		}
		return t.Format(time.RFC3339Nano), nil
	}
	var err error
	switch {
	case c.replayLast != "" && (c.replayFrom != "" || c.replayTo != ""):
		return req, errors.New("give the range as --last, or as --from and --to, not both")
	case (c.replayFrom == "") != (c.replayTo == ""):
		return req, errors.New("--from and --to go together")
	case strings.EqualFold(c.replayLast, "all"):
		req.Last = -1
	case c.replayLast != "":
		d, err := parseAge(c.replayLast)
		if err != nil || d < time.Minute {
			return req, fmt.Errorf("--last %q: give a length such as 3h or 7d, or all", c.replayLast)
		}
		req.Last = int(d / time.Second)
	case c.replayFrom != "":
		if req.From, err = utc("from", c.replayFrom); err != nil {
			return req, err
		}
		if req.To, err = utc("to", c.replayTo); err != nil {
			return req, err
		}
	}
	if req.Filter, err = parseFilters(c.replayFilter); err != nil {
		return req, err
	}
	if err := knownFilters(req.Filter); err != nil {
		return req, fmt.Errorf("--filter: %w: use the names in the dashboard's address, such as path, status, group, target, client_ip or source", err)
	}
	switch v := strings.ToLower(strings.TrimSpace(c.reportCompare)); v {
	case "", "previous":
	case "day", "week":
		req.Compare = v
	default:
		if req.Compare, err = utc("compare", c.reportCompare); err != nil {
			return req, fmt.Errorf("%w, or give previous, day or week", err)
		}
	}
	if c.reportExplain != "" {
		a, b, ok := strings.Cut(c.reportExplain, "/")
		if !ok {
			return req, fmt.Errorf("--explain %q: give the stretch as START/END, such as 2026-12-10T14:20Z/2026-12-10T14:35Z", c.reportExplain)
		}
		if req.ExplainFrom, err = utc("explain", a); err != nil {
			return req, err
		}
		if req.ExplainTo, err = utc("explain", b); err != nil {
			return req, err
		}
		from, _ := time.Parse(time.RFC3339Nano, req.ExplainFrom)
		to, _ := time.Parse(time.RFC3339Nano, req.ExplainTo)
		if !to.After(from) {
			return req, errors.New("--explain: the stretch's end must come after its start")
		}
	}
	if c.compareAt != "" {
		if req.Around, err = utc("before-after", c.compareAt); err != nil {
			return req, err
		}
	} else if c.compareWindow != "" {
		return req, errors.New("--window is how long either side of --before-after's time: give that too")
	}
	if req.Window, err = parseWindow(c.compareWindow); err != nil {
		return req, err
	}
	as := strings.ToLower(strings.TrimSpace(c.reportAs))
	if as == "" && !reportFolderOrNone(c.replayOut) {
		as = strings.ToLower(strings.TrimPrefix(filepath.Ext(c.replayOut), "."))
	}
	switch as {
	case "md", "markdown":
		req.Markdown = true
	case "html", "htm":
	case "":
	default:
		if c.reportAs != "" {
			return req, fmt.Errorf("--as %s: give html or md", termsafe.Line(c.reportAs))
		}
	}
	return req, nil
}

func reportFolderOrNone(out string) bool { return out == "" || out == "-" || reportFolder(out) }

// parseFilters reads --filter's key=value pairs.
func parseFilters(list []string) (map[string]string, error) {
	f := map[string]string{}
	for _, kv := range list {
		k, v, ok := strings.Cut(kv, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || k == "" || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("--filter %q: give key=value, such as status=5xx", kv)
		}
		if _, dup := f[k]; dup {
			return nil, fmt.Errorf("--filter %s is given twice", k)
		}
		f[k] = strings.TrimSpace(v)
	}
	return f, nil
}

// knownFilters checks that each of f is one of the dashboard's filters.
func knownFilters(f map[string]string) error {
	var df engine.DashboardFilter
	return decodeFilters(f, &df)
}

// decodeFilters is f as the engine's filters.
func decodeFilters(f map[string]string, into *engine.DashboardFilter) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s is not a filter", strings.TrimPrefix(err.Error(), "json: unknown field "))
	}
	return nil
}

// runReport writes a report on each table, and each one's file name to w.
func runReport(ctx context.Context, w io.Writer, e *engine.Engine, saved *queries.Store, st engine.LoadStats, c cli) error {
	req, err := reportRequest(c)
	if err != nil {
		return err
	}
	tables, err := chartedTables(st, c)
	if err != nil {
		return err
	}
	port := c.port
	if port == 0 {
		port = 8642
	}
	page := reportPage(e, saved, "http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	failed := 0
	for _, t := range tables {
		r := req
		r.Table, r.Filter = t, maps.Clone(req.Filter)
		began := time.Now()
		rep, err := report.Make(ctx, page, r)
		if err != nil {
			if t != "" {
				err = fmt.Errorf("%s: %w", t, err)
			}
			if len(tables) == 1 || ctx.Err() != nil {
				return err
			}
			// The other tables' reports are written all the same.
			eprintln("No report on " + termsafe.Line(err.Error()))
			failed++
			continue
		}
		for _, m := range rep.Missing {
			eprintln("Not in the report: " + termsafe.Line(m))
		}
		if c.replayOut == "-" {
			if _, err := io.WriteString(w, rep.Text); err != nil {
				return err
			}
			continue
		}
		name, err := writeReport(c.replayOut, rep)
		if err != nil {
			return err
		}
		what := "The incident report"
		if c.redact {
			what = "The redacted incident report"
		}
		eprintf("%s (%s) took %s:\n", what, engine.HumanSize(int64(len(rep.Text))), time.Since(began).Round(100*time.Millisecond))
		fmt.Fprintln(w, termsafe.Line(name))
	}
	if failed > 0 {
		return fmt.Errorf("%d of the %s could not be written", failed, plural(len(tables), "report"))
	}
	return nil
}

// writeReport writes rep to out: a file, a folder (made if it isn't there)
// or "" for this folder. It returns the file's path.
func writeReport(out string, rep *report.Report) (string, error) {
	path := out
	if out == "" || reportFolder(out) {
		dir := "."
		if out != "" {
			dir = out
			if err := os.MkdirAll(out, 0o700); err != nil {
				return "", err
			}
		}
		// The page's own name for it: letters, digits, dots, - and _.
		return kept.WriteFile(dir, rep.Name, []byte(rep.Text))
	}
	// 0600: it holds what the logs do.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(f, rep.Text); err != nil {
		f.Close()
		return "", err
	}
	return path, f.Close()
}
