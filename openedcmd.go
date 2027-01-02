package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/repl"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const openedUsage = `Usage: local-athena opened <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [--path PATH] [flags]

Who opened a record: give the path of a patient's page, a document or
anything else your application serves, and this lists which users and
addresses asked for it, and when.

The requests come from the logs of load balancers, CloudFront, S3, API
Gateway and web servers. Those have addresses; the names come from the
application's log in CloudWatch Logs, so give that as a source too. For
each request it takes whom that log named at the same address in the hours
before, and with the same browser where there are several, and says how sure
that is: likely, maybe (several people were at that address) or doubt (only
logins that failed). People share addresses, so a name says who may have
opened the record, not who did. A log that says itself who asked, such as
S3's, is taken at its word.

The path can be a whole URL. Its query is left out, but for a parameter that
says which record it is: /report?patientId=17. End it in /* for everything
under it.

Paths that --hide-paths hides can be found too, when they are asked for
whole: each request for one has a code that the path gives, which other
records can share. It says how likely it is that a request was for another.

A path can say whom it is about, and your shell keeps what you type: leave
--path out to be asked for it, or give --path - to read it from standard
input. local-athena keeps it nowhere, and it isn't in what is printed.

Examples:
  local-athena opened ./logs
  local-athena opened ./logs --path /patients/17
  local-athena opened s3://my-alb-logs/AWSLogs/ cloudwatch:/app/portal --since 7d --path '/patients/17/*'
  local-athena opened ./logs --format csv > opened.csv < path.txt

Flags:
`

// openedFlags are the opened command's own flags.
func (c *cli) openedFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.recordPath, "path", "", "the record's `path`, as your application's URLs have it; - reads it from standard input, and without this you are asked for it")
	fs.StringVar(&c.replayFrom, "from", "", "only requests from this UTC `time` on, such as 2026-12-10T14:00Z")
	fs.StringVar(&c.replayTo, "to", "", "only requests before this UTC `time`")
	fs.StringVar(&c.replayLast, "last", "", "only this much up to the newest request, such as 6h or 7d (default: all of the logs)")
	fs.StringVar(&c.tablesOnly, "tables", "", "the `table` to look for requests in, such as alb_logs (default: each that has paths)")
}

// checkOpened checks the flags, and asks for the path where there is none,
// before the logs are read: that can take a while.
func checkOpened(c *cli, in *os.File) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("opened answers once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("opened doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json" && c.format != "csv":
		return errors.New("--format is table (the default), csv or json for opened")
	case len(c.reportTables()) > 1:
		return errors.New("--tables: give one table, or none for all that have paths")
	}
	if _, err := openedRequest(*c); err != nil {
		return err
	}
	if c.recordPath == "" || c.recordPath == "-" {
		if term.IsTerminal(int(in.Fd())) {
			eprint("Which record? Its path, such as /patients/17: ")
		}
		line, err := bufio.NewReader(io.LimitReader(in, 1<<16)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		c.recordPath = line
	}
	c.recordPath = strings.TrimSpace(c.recordPath)
	return engine.RecordRequest{Path: c.recordPath}.Check()
}

// openedRequest is what the opened command's flags ask for.
func openedRequest(c cli) (engine.RecordRequest, error) {
	req := engine.RecordRequest{Path: c.recordPath, Table: strings.ToLower(strings.TrimSpace(c.tablesOnly)), From: c.replayFrom, To: c.replayTo, Redact: c.redact}
	for _, v := range []struct{ name, s string }{{"--from", req.From}, {"--to", req.To}} {
		if v.s != "" {
			if _, err := engine.ParseTime(v.s); err != nil {
				return req, fmt.Errorf("%s: %w; write it as 2026-12-10T14:00Z", v.name, err)
			}
		}
	}
	switch last := strings.TrimSpace(c.replayLast); {
	case last == "" || strings.EqualFold(last, "all"):
	case req.From != "" || req.To != "":
		return req, errors.New("give the range as --last, or as --from and --to, not both")
	default:
		d, err := parseAge(last)
		if err != nil || d < time.Minute {
			return req, fmt.Errorf("--last %q: give a length such as 6h or 7d, or all", last)
		}
		req.Last = int(d / time.Second)
	}
	return req, nil
}

// runOpened prints who opened a record.
func runOpened(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	req, err := openedRequest(c)
	if err != nil {
		return err
	}
	v, err := e.RecordOpens(ctx, req)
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
	switch c.format {
	case "json":
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if terminal {
			b = termsafe.JSON(b)
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err
	case "csv":
		f, err := v.File()
		if err != nil {
			return err
		}
		for _, s := range openedSays(v) {
			eprintln(s)
		}
		if terminal {
			f.Text = termsafe.Text(f.Text)
		}
		_, err = io.WriteString(w, f.Text)
		return err
	}
	return printOpened(w, v, width, max(c.limit, 0))
}

// openedSays is what there is to say besides the rows.
func openedSays(v *engine.RecordView) []string {
	span := func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return s
		}
		return t.UTC().Format("2006-01-02 15:04")
	}
	var logs []string
	for _, l := range v.Logs {
		logs = append(logs, l.Table)
	}
	if len(logs) > 3 {
		logs = []string{fmt.Sprintf("all %d logs of requests", len(logs))}
	}
	out := []string{fmt.Sprintf("Looked at %s, from %s to %s UTC.", strings.Join(logs, ", "), span(v.From), span(v.To))}
	for _, s := range v.Says {
		out = append(out, termsafe.Line(s))
	}
	if v.Users > 0 {
		out = append(out, "People share addresses, so a name says who may have opened it, not who did.")
	}
	return out
}

func printOpened(w io.Writer, v *engine.RecordView, width, limit int) error {
	var b strings.Builder
	for _, s := range openedSays(v) {
		b.WriteString(termsafe.Line(s) + "\n")
	}
	if cols, types, rows := v.Table(); len(rows) > 0 {
		all := len(rows) + v.MoreOpens
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		b.WriteString("\n")
		if err := repl.WriteLongTable(&b, cols, types, rows, width, 120); err != nil {
			return err
		}
		if len(rows) < all {
			fmt.Fprintf(&b, "(the newest %d of %d)\n", len(rows), all)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
