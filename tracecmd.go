package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/repl"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const traceUsage = `Usage: local-athena trace <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --id ID [flags]
       local-athena trace <source>... --time TIME --client ADDRESS [flags]

Follows one request through the logs, as the web UI's Trace view does:
the request itself, its entries in every other log (each load balancer it
passed, WAF's decision on it), what the application logged about it in
CloudWatch Logs, the users its logs name at the client's address, and the
client's requests just before and after it.

It goes by an ID: the trace ID a load balancer gives a request
(Root=1-..., in the X-Amzn-Trace-Id header), or the request ID of
CloudFront, S3, API Gateway, WAF or a Lambda function. For logs without
IDs, give the request's time, as its log has it, and its client. A log
line that names a client, such as a login, leads to its request the same
way: give the line's time, the address in it and --tables cloudwatch_logs.

The trace is printed. --format json prints it as JSON, and --as html or md
saves it as the web UI's Report menu does: a page that needs no server and
no network to open, or Markdown for a ticket. The file goes in this folder,
named after the request, unless --out names a file or a folder (- is
stdout); only you can read it, as it holds what the logs do. --redact puts
labels in place of addresses and names, however it comes out.

Examples:
  local-athena trace ./logs --id 1-67d2f1a3-4b1c0de25a7f3c9912ab34cd
  local-athena trace ./logs --time 2026-12-10T14:03:12.482113Z --client 203.0.113.7 --tables elb_logs
  local-athena trace ./logs --id 1-67d2f1a3-4b1c0de25a7f3c9912ab34cd --redact --out ticket.md

Flags:
`

// traceFlags are the trace command's own flags.
func (c *cli) traceFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.traceID, "id", "", "the request's trace or request `ID`")
	fs.StringVar(&c.traceTime, "time", "", "the request's UTC `time`, to the last digit its log has, such as 2026-12-10T14:03:12.482113Z (with --client)")
	fs.StringVar(&c.traceClient, "client", "", "the request's client `address` (with --time)")
	fs.StringVar(&c.tablesOnly, "tables", "", "the `table` to look for the request in, such as alb_logs (default: each, the load balancers' first)")
	fs.StringVar(&c.replayOut, "out", "", "save it to this `file`, or in this folder (it ends in / or is there already), or - for stdout; without --as, a page unless the file's name ends in .md")
	fs.StringVar(&c.reportAs, "as", "", "save it as html (a page) or md (Markdown), instead of printing it")
}

func checkTrace(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("trace shows one request and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("trace doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for trace")
	case strings.Contains(c.tablesOnly, ","):
		return errors.New("--tables: a request is traced from one table: give that one")
	}
	_, saved, err := traceRequest(c)
	if err == nil && saved && c.format == "json" {
		err = errors.New("--format json prints the trace; --as and --out save a report on it: give one or the other")
	}
	return err
}

// traceRequest is what the trace command's flags ask for, and whether it is
// to be saved as a report rather than printed.
func traceRequest(c cli) (req report.TraceRequest, saved bool, err error) {
	req = report.TraceRequest{Table: strings.ToLower(strings.TrimSpace(c.tablesOnly)), ID: strings.TrimSpace(c.traceID),
		Client: strings.TrimSpace(c.traceClient), Redact: c.redact}
	if c.traceTime != "" {
		t, err := engine.ParseTime(c.traceTime)
		if err != nil {
			return req, false, fmt.Errorf("--time: %w; write it as 2026-12-10T14:03:12.482113Z", err)
		}
		req.Time = t.UTC().Format("2006-01-02T15:04:05.999999999")
	}
	if (req.ID == "" || req.ID == "-") && (req.Time == "" || req.Client == "") {
		return req, false, errors.New("which request? Give its --id, or its --time and --client")
	}
	as := strings.ToLower(strings.TrimSpace(c.reportAs))
	saved = as != "" || c.replayOut != ""
	if as == "" && !reportFolderOrNone(c.replayOut) {
		as = strings.ToLower(strings.TrimPrefix(filepath.Ext(c.replayOut), "."))
	}
	switch as {
	case "md", "markdown":
		req.Markdown = true
	case "", "html", "htm":
	default:
		if c.reportAs != "" {
			return req, false, fmt.Errorf("--as %s: give html or md", termsafe.Line(c.reportAs))
		}
	}
	return req, saved, nil
}

// runTrace prints the trace of one request to w, or saves a report on it and
// writes its file's name.
func runTrace(ctx context.Context, w io.Writer, e *engine.Engine, saved *queries.Store, c cli) error {
	req, save, err := traceRequest(c)
	if err != nil {
		return err
	}
	if !save {
		find := e.Trace
		if c.redact {
			find = e.RedactedTrace
		}
		t, err := find(ctx, engine.TraceRequest{Table: req.Table, ID: req.ID, Time: req.Time, Client: req.Client})
		if errors.Is(err, engine.ErrNotFound) {
			return notTraced(req)
		}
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
		if c.format == "json" {
			b, err := json.MarshalIndent(t, "", "  ")
			if err != nil {
				return err
			}
			if terminal {
				b = termsafe.JSON(b)
			}
			_, err = fmt.Fprintf(w, "%s\n", b)
			return err
		}
		return printTrace(w, t, width, max(c.limit, 0))
	}
	port := c.port
	if port == 0 {
		port = 8642
	}
	rep, err := report.MakeTrace(ctx, reportPage(e, saved, "http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port))), req)
	if errors.Is(err, engine.ErrNotFound) {
		return notTraced(req)
	}
	if err != nil {
		return err
	}
	if c.replayOut == "-" {
		_, err := io.WriteString(w, rep.Text)
		return err
	}
	name, err := writeReport(c.replayOut, rep)
	if err != nil {
		return err
	}
	what := "The trace"
	if c.redact {
		what = "The redacted trace"
	}
	eprintf("%s (%s) is in:\n", what, engine.HumanSize(int64(len(rep.Text))))
	fmt.Fprintln(w, termsafe.Line(name))
	return nil
}

// notTraced says that the logs have no such request.
func notTraced(req report.TraceRequest) error {
	in := "these logs"
	if req.Table != "" {
		in = req.Table
	}
	if req.ID != "" && req.ID != "-" {
		at, by := "", ""
		if req.Time != "" {
			at = " at exactly that time"
		}
		if req.Client != "" {
			by = " by that client"
		}
		if at+by != "" {
			return fmt.Errorf("no request with that ID in %s%s%s: leave those out to look by the ID alone", termsafe.Line(in), at, by)
		}
		return fmt.Errorf("no request with that ID in %s, and no log line that names it", termsafe.Line(in))
	}
	if req.Table == "cloudwatch_logs" {
		return fmt.Errorf("no line in %s at exactly that time names that address: give the time to the last digit the log has", termsafe.Line(in))
	}
	return fmt.Errorf("no request in %s at exactly that time by that client: give the time to the last digit its log has", termsafe.Line(in))
}

// printTrace writes a trace as text, in the order the Trace view has it:
// tables no wider than width (0: any), of at most limit rows (0: all).
func printTrace(w io.Writer, t *engine.Trace, width, limit int) error {
	var b strings.Builder
	line, head := traceLine(&b)
	id := ""
	if t.IDName != "" && t.ID != "" && t.ID != "-" {
		id = t.IDName + " " + t.ID
	}
	line("%s, %s UTC", t.Title, t.Time)
	line("  %s", joined(", ", t.Table, id))
	if t.Client != "" {
		if who := traceWho(t); who != "" {
			line("  client %s (%s)", t.Client, who)
		} else {
			line("  client %s", t.Client)
		}
	}
	if t.FakeBot != "" {
		line("  ! It says it is %s, but its address isn't one its company publishes for its crawlers: someone else using the name.", t.FakeBot)
	}
	if t.ClientBad != "" {
		line("  ! The client's address is on a known-bad list: %s.", t.ClientBad)
	}

	table := func(p *engine.TracePart) error {
		rows := p.Result.Rows
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		if err := repl.WriteTable(&b, p.Result.Columns, p.Result.Types, rows, width); err != nil {
			return err
		}
		if n := len(p.Result.Rows); len(rows) < n || p.Result.Truncated {
			line("  (the first %d)", len(rows))
		}
		return nil
	}
	if t.Request == nil && t.Line != nil {
		head("This log line names %s, which sent no request in the other logs here,", t.Client)
		line("from %d minutes before it to %d hours after it.", t.WindowSeconds/60, t.Line.AfterHours)
	} else if t.Request == nil {
		head("These log lines name %s, but no request in the other logs here has an ID that is in them:", t.ID)
		line("it was called another way, or by a request whose log isn't loaded.")
	} else {
		head("The request")
		if l := t.Line; l != nil {
			browser, others := "", " Where several people share the address, it can be someone else's."
			if l.Browser {
				browser, others = ", with the browser the line names", ""
			}
			side := "after"
			if l.Seconds < 0 {
				side = "before"
			}
			line("  Found from the log line of %s UTC: the request of its address nearest to it%s, %s %s it.%s",
				l.Time, browser, time.Duration(math.Abs(l.Seconds)*float64(time.Second)).Round(time.Millisecond), side, others)
		}
		traceFields(&b, t.Request.Result)
		if t.Curl != nil {
			line("")
			// The command's own line breaks are part of it.
			for l := range strings.SplitSeq(t.Curl.Command, "\n") {
				line("  %s", l)
			}
			for _, n := range t.Curl.Notes {
				line("  # %s", n)
			}
		}
		head("The same request in every log")
		switch {
		case t.IDName == "":
			line("  %s logs have no request ID, so it can't be followed into other logs.", t.Title)
		case id == "":
			line("  This request has no trace ID, so it can't be followed into other logs.")
		default:
			for _, p := range t.Related {
				line("%s, %s: %s", p.Title, p.Table, howMany(p.Result))
				if err := table(p); err != nil {
					return err
				}
			}
			if len(t.Related) == 1 && len(t.Related[0].Result.Rows) == 1 {
				line("  No other log has an entry with this ID.")
			}
		}
	}
	if t.Address != nil {
		if err := traceUsers(&b, t, width, limit); err != nil {
			return err
		}
	}
	if g := t.Logs; g != nil {
		traceLines(&b, g, limit)
	}
	if t.Nearby != nil {
		head("This client around it: %s, %d minutes either side, %s", t.Client, t.WindowSeconds/60, plural(len(t.Nearby.Result.Rows), "request"))
		if err := table(t.Nearby); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// traceUsers writes whom the applications' logs name at the client's address.
func traceUsers(b *strings.Builder, t *engine.Trace, width, limit int) error {
	line, head := traceLine(b)
	a := t.Address
	head("Who was at this address: %s", a.Table)
	line("  %s", a.Says)
	if len(a.Users) > 0 {
		cols, types := []string{"user", "lines", "failed", "first", "last"}, []string{"VARCHAR", "BIGINT", "BIGINT", "VARCHAR", "VARCHAR"}
		if t.Request != nil {
			cols, types = append(cols, "browser"), append(types, "VARCHAR")
		}
		var rows [][]any
		for _, u := range a.Users {
			row := []any{u.Name, u.Lines, u.Failed, u.First, u.Last}
			if t.Request != nil {
				row = append(row, map[string]any{"same": "the request's", "other": "another"}[u.Browser])
			}
			rows = append(rows, row)
		}
		all := len(rows)
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		if err := repl.WriteTable(b, cols, types, rows, width); err != nil {
			return err
		}
		if int64(all)+a.More > int64(len(rows)) {
			line("  (the first %d of %d)", len(rows), int64(all)+a.More)
		}
		line("  People share an address, so a name says who may have sent the request, not who did.")
	}
	if r := a.Lines.Result; len(r.Rows) > 0 {
		line("  Lines that name the address, %d minutes either side: %s", a.WindowSeconds/60, plural(len(r.Rows), "line"))
		logLines(b, r, []string{"time", "user", "log"}, limit)
	}
	return nil
}

// traceLine is how a trace's text is written: line writes one, head one that
// starts a part. What is in them comes from the logs, and stays on its line.
func traceLine(b *strings.Builder) (line, head func(format string, a ...any)) {
	line = func(format string, a ...any) { b.WriteString(termsafe.Line(fmt.Sprintf(format, a...)) + "\n") }
	return line, func(format string, a ...any) {
		b.WriteString("\n")
		line(format, a...)
	}
}

// nodePrefix is what Lambda's Node.js runtime starts a line with: the time,
// request ID and level, which have columns of their own.
var nodePrefix = regexp.MustCompile(`^\d{4}-\d\d-\d\dT[0-9:.]+Z\t[0-9a-f-]{36}\t[A-Z]+\t`)

// traceFields writes the request's columns, a line each, and then the names
// of those with no value.
func traceFields(b *strings.Builder, r *engine.Result) {
	if len(r.Rows) == 0 {
		return
	}
	wide := 0
	for _, c := range r.Columns {
		wide = max(wide, len(c))
	}
	var none []string
	for i, v := range r.Rows[0] {
		if v == nil {
			none = append(none, r.Columns[i])
			continue
		}
		fmt.Fprintf(b, "  %-*s  %s\n", wide, termsafe.Line(r.Columns[i]), termsafe.Line(engine.TextValue(v, "")))
	}
	if len(none) > 0 {
		fmt.Fprintf(b, "  no value: %s\n", termsafe.Line(strings.Join(none, ", ")))
	}
}

// traceLines writes what the application logged about the request.
func traceLines(b *strings.Builder, g *engine.TraceLogs, limit int) {
	line, head := traceLine(b)
	if g.Lines == nil || len(g.Lines.Result.Rows) == 0 {
		head("What the application logged: %s", g.Table)
		if len(g.Looked) == 0 {
			line("  This request has no ID to look for in the application's logs.")
		} else {
			line("  No line within %d minutes of the request names it.", g.WindowSeconds/60)
		}
		return
	}
	r := g.Lines.Result
	head("What the application logged: %s, %s", g.Table, plural(len(r.Rows), "line"))
	for _, x := range g.Runs {
		how := ""
		switch {
		case x.TimedOut:
			how = "timed out"
		case x.Crashed:
			how = "crashed"
		case x.Errors > 0:
			how = "logged " + plural(int(x.Errors), "error")
		}
		ms := func(what string, v *float64) string {
			if v == nil {
				return ""
			}
			return what + time.Duration(*v*float64(time.Millisecond)).Round(time.Microsecond).String()
		}
		memory := ""
		if x.MemoryMB != nil && x.MemorySize != nil {
			memory = fmt.Sprintf("%g of %g MB used", *x.MemoryMB, *x.MemorySize)
		}
		facts := joined(", ", ms("ran ", x.DurationMS), how, ms("cold start ", x.ColdMS), memory)
		if facts == "" {
			facts = "no REPORT line yet"
		}
		line("  %s: %s (request %s)", x.Function, facts, x.RequestID)
	}
	logLines(b, r, []string{"time", "level", "log"}, limit)
}

// logLines writes a log's lines, of at most limit rows (0: all), each with
// what it has in cols before it.
func logLines(b *strings.Builder, r *engine.Result, cols []string, limit int) {
	line, _ := traceLine(b)
	col := map[string]int{}
	for i, c := range r.Columns {
		col[c] = i
	}
	cell := func(row []any, name string) string {
		i, ok := col[name]
		if !ok || row[i] == nil {
			return "-"
		}
		return termsafe.Line(engine.TextValue(row[i], ""))
	}
	rows := r.Rows
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	wide := map[string]int{}
	for _, row := range rows {
		for _, c := range cols {
			wide[c] = max(wide[c], len(cell(row, c)))
		}
	}
	for _, row := range rows {
		msg := ""
		if i, ok := col["message"]; ok && row[i] != nil {
			msg = nodePrefix.ReplaceAllString(strings.TrimRight(engine.TextValue(row[i], ""), " \t\r\n"), "")
		}
		// A stack trace's lines go under the first.
		for i, l := range strings.Split(msg, "\n") {
			if i == 0 {
				for _, c := range cols {
					fmt.Fprintf(b, "  %-*s", wide[c], cell(row, c))
				}
				fmt.Fprintf(b, "  %s\n", termsafe.Line(l))
			} else {
				fmt.Fprintf(b, "      %s\n", termsafe.Line(l))
			}
		}
	}
	if len(rows) < len(r.Rows) || r.Truncated {
		line("  (the first %d)", len(rows))
	}
}

// traceWho is what is known of the client's address.
func traceWho(t *engine.Trace) string {
	var where []string
	if g := t.ClientGeo; g != nil {
		if g.Country != "" {
			where = append(where, joined(", ", g.CountryName, g.Country))
		}
		if g.ASN != 0 {
			where = append(where, strings.TrimSpace(fmt.Sprintf("AS%d %s", g.ASN, g.Org)))
		}
	}
	where = append(where, t.ClientCloud)
	if t.ClientCrawler != "" {
		where = append(where, "a "+t.ClientCrawler+" crawler address")
	}
	if t.ClientTor {
		where = append(where, "a Tor exit")
	}
	return joined("; ", where...)
}

func howMany(r *engine.Result) string {
	if len(r.Rows) == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", len(r.Rows))
}

// joined is the parts that aren't empty, with sep between them.
func joined(sep string, parts ...string) string {
	out := parts[:0:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}
