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

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const digestUsage = `Usage: local-athena digest <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags]

Sums up a day of logs in a few lines, as --digest sends it each morning,
but now, for any day, and to the terminal: for web requests how many there
were, the 5xx rate and p95 against the day before, the paths that failed
most and what was behind them, and the suspicious clients; for the other
logs their own figures; and for all of them what the security checks
found, such as port scans, DNS tunnels, accounts used from a new place,
record walking and clients that keep coming back.

The day is the last 24 hours of the logs, up to the newest log line.
--day gives another: a date or yesterday, from midnight to midnight UTC, or
in a time zone named after it. The logs of the day before it are what it is
compared with, so read those too (--since 3d, say).

--tables picks the logs. --slo adds how an objective stood at the end of
the day. The trap paths, expected countries, allowlist, GeoIP database and
known-bad lists are used as the web UI uses them. It watches nothing, so it
has no alerts in it: local-athena backtest says when a rule would have
fired.

It names addresses and callers. --redact puts labels in their place, as the
web UI's redacted copies do, for a digest to pass on: client-7f3a9c21 is the
same client wherever it stands, and paths are patterns.

Examples:
  local-athena digest ./logs
  local-athena digest ./logs --day 2026-12-15
  local-athena digest ./logs --day 'yesterday Europe/Berlin' --tables alb_logs,waf_logs
  local-athena digest ./logs --day yesterday --redact
  local-athena digest s3://my-alb-logs/AWSLogs/123456789012/elasticloadbalancing/ --since 3d --day yesterday --format json

Flags:
`

var errDigestSends = errors.New("digest doesn't watch or send anything: leave out --alert and --notify. To have a summary sent each day: --follow --digest 09:00 --notify DESTINATION")

// digestFlags are the digest command's own flags.
func (c *cli) digestFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.digestDay, "day", "", "the `day` to sum up: YYYY-MM-DD or yesterday, in UTC, or in a time zone after it: '2026-12-15 Europe/Berlin' (default: the last 24 hours of the logs)")
	fs.StringVar(&c.tablesOnly, "tables", "", "only these `tables`, comma-separated (default: every table a digest sums up)")
}

func checkDigest(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("digest prints its summary once and exits: leave out --follow, -e and --repl")
	case c.digest != "":
		return errors.New("--digest sends a summary each day while the logs are followed; the digest command prints one now: leave out --digest, and give the day with --day")
	case len(c.alerts) > 0 || len(c.notify) > 0:
		return errDigestSends
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for digest")
	}
	_, _, err := parseDigestDay(c.digestDay, time.Now())
	return err
}

// parseDigestDay reads a --day value: a date or yesterday, and a time zone
// after it if it isn't UTC's day that is meant. It returns the zero times
// for "", the last 24 hours of the logs.
func parseDigestDay(s string, now time.Time) (from, to time.Time, err error) {
	from, to, err = engine.ParseDay(s, now)
	switch {
	case errors.Is(err, engine.ErrDayNotOver):
		err = fmt.Errorf("--day %w. Leave --day out for the last 24 hours", err)
	case err != nil:
		err = fmt.Errorf("--day %w", err)
	}
	return from, to, err
}

// digestTablesFor are the tables --tables asks for, of those a digest sums
// up: none for all of them.
func digestTablesFor(have []string, c cli) ([]string, error) {
	if len(have) == 0 {
		return nil, errors.New("none of these logs has a digest: it sums up those with a dashboard")
	}
	tables := c.reportTables()
	if len(tables) == 0 || slices.Contains(tables, "all") {
		return have, nil
	}
	for i, t := range tables {
		k := slices.IndexFunc(have, func(x string) bool { return strings.EqualFold(x, t) })
		if k < 0 {
			return nil, fmt.Errorf("--tables: no digest of %s (those here: %s)", termsafe.Line(t), strings.Join(have, ", "))
		}
		tables[i] = have[k]
	}
	return tables, nil
}

// runDigest writes the digest of a day to w.
func runDigest(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	from, to, err := parseDigestDay(c.digestDay, time.Now())
	if err != nil {
		return err
	}
	tables, err := digestTablesFor(e.DigestTables(), c)
	if err != nil {
		return err
	}
	d, err := e.DigestNow(ctx, from, to, c.redact, tables...)
	if err != nil {
		return err
	}
	if c.format == "json" {
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return err
		}
		if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			b = termsafe.JSON(b)
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err
	}
	for _, l := range d.Lines() {
		if _, err := fmt.Fprintln(w, termsafe.Line(l)); err != nil {
			return err
		}
	}
	return nil
}
