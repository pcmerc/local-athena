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

const openedUsage = `Usage: local-athena opened <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [--path PATH | --watched N | --user NAME] [flags]

Who opened a record: give the path of a patient's page, a document or
anything else your application serves, and this lists which users and
addresses asked for it, and when. Or the other way around, what a user
opened: give --user, and this lists the records they asked for.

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

For a record you watch (local-athena watch), --watched and its number will do
in place of the path.

With --user the paths are printed, as the logs have them: add --redact for
labels and patterns in place of names, addresses and paths. A record is a
document, or a page with a number or an ID in its path. Of a hidden path it
shows that it was one, and not which. The name can be one from an alert or a
redacted report, such as user-3f9c2a71.

Examples:
  local-athena opened ./logs
  local-athena opened ./logs --path /patients/17
  local-athena opened s3://my-alb-logs/AWSLogs/ cloudwatch:/app/portal --since 7d --path '/patients/17/*'
  local-athena opened ./logs --format csv > opened.csv < path.txt
  local-athena opened ./logs --watched 1 --last 7d
  local-athena opened ./logs --user ana.lopez --last 7d

Flags:
`

// openedFlags are the opened command's own flags.
func (c *cli) openedFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.recordPath, "path", "", "the record's `path`, as your application's URLs have it; - reads it from standard input, and without this you are asked for it")
	fs.IntVar(&c.recordNumber, "watched", 0, "list who opened the watched record with this `number` (local-athena watch lists them), in place of --path")
	fs.StringVar(&c.recordUser, "user", "", "list what this user opened instead: a `name`, as the application's log has it")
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
	if c.recordUser != "" {
		if c.recordPath != "" || c.recordNumber != 0 {
			return errors.New("give --path or --watched for who opened a record, or --user for what a user opened, not both")
		}
		return engine.UserOpensRequest{User: c.recordUser}.Check()
	}
	if c.recordNumber != 0 {
		if c.recordPath != "" {
			return errors.New("give the record's --path, or --watched and its number, not both")
		}
		return engine.RecordRequest{Watched: c.recordNumber}.Check()
	}
	if err := c.askRecord(in); err != nil {
		return err
	}
	return engine.RecordRequest{Path: c.recordPath}.Check()
}

// readLine is the first line of in.
func readLine(in io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(in, 1<<16)).ReadString('\n')
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return line, err
}

// openedRequest is what the opened command's flags ask for.
func openedRequest(c cli) (engine.RecordRequest, error) {
	req := engine.RecordRequest{Path: c.recordPath, Watched: c.recordNumber, Table: strings.ToLower(strings.TrimSpace(c.tablesOnly)), From: c.replayFrom, To: c.replayTo, Redact: c.redact}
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

// opened is what the command prints, either way around.
type opened interface {
	Table() (cols, types []string, rows [][]any)
	File() (*engine.BlocklistFile, error)
}

// runOpened prints who opened a record, or what a user opened.
func runOpened(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	req, err := openedRequest(c)
	if err != nil {
		return err
	}
	var v opened
	var says []string
	more := 0
	if c.recordUser != "" {
		u, err := e.UserOpens(ctx, engine.UserOpensRequest{User: c.recordUser, Table: req.Table, Last: req.Last, From: req.From, To: req.To, Redact: req.Redact})
		if err != nil {
			return err
		}
		v, more = u, u.MoreOpens
		says = openedSays(u.Logs, u.From, u.To, append([]string{"User " + u.User + ": " + u.Says[0]}, u.Says[1:]...), len(u.Opens) > 0 && u.NamedIn != "", "so these are what they may have opened")
	} else {
		r, err := e.RecordOpens(ctx, req)
		if err != nil {
			return err
		}
		v, more = r, r.MoreOpens
		says = openedSays(r.Logs, r.From, r.To, r.Says, r.Users > 0, "so a name says who may have opened it, not who did")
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
		for _, s := range says {
			eprintln(s)
		}
		if terminal {
			f.Text = termsafe.Text(f.Text)
		}
		_, err = io.WriteString(w, f.Text)
		return err
	}
	return printOpened(w, v, says, more, width, max(c.limit, 0))
}

// openedSays is what there is to say besides the rows: which logs were looked
// at, what was found, and, where the application's log names people, what
// that is worth.
func openedSays(looked []engine.RecordLog, from, to string, says []string, named bool, worth string) []string {
	span := func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return s
		}
		return t.UTC().Format("2006-01-02 15:04")
	}
	var logs []string
	for _, l := range looked {
		logs = append(logs, l.Table)
	}
	if len(logs) > 3 {
		logs = []string{fmt.Sprintf("all %d logs of requests", len(logs))}
	}
	out := []string{fmt.Sprintf("Looked at %s, from %s to %s UTC.", strings.Join(logs, ", "), span(from), span(to))}
	for _, s := range says {
		out = append(out, termsafe.Line(s))
	}
	if named {
		out = append(out, "People share addresses, "+worth+".")
	}
	return out
}

func printOpened(w io.Writer, v opened, says []string, more, width, limit int) error {
	var b strings.Builder
	for _, s := range says {
		b.WriteString(termsafe.Line(s) + "\n")
	}
	if cols, types, rows := v.Table(); len(rows) > 0 {
		all := len(rows) + more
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
