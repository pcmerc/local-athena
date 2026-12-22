package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const replayUsage = `Usage: local-athena replay <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --base URL [flags] > replay.js

Writes a load test for k6 (https://k6.io) that sends a range's requests
again, to the base URL you give: the same paths and query strings, in the
order they came, at the pace they came (10 seconds, a minute or 5 minutes
at a time), with the user agents that sent them. local-athena sends
nothing: you run the script with k6, against the host you chose.

With --tool vegeta it writes targets for vegeta
(https://github.com/tsenart/vegeta) instead: the same requests in the
same order, a JSON object a line, and the vegeta attack command to run
them with. vegeta sends at one steady rate, so the command's rate is the
range's average, and the busiest stretch is said beside it.

The range is the last hour of the logs unless --last, or --from and --to,
say otherwise, and it can be up to 24 hours; --filter narrows it as the
dashboard's filters do. Only GET and HEAD are replayed unless --methods
picks more: logs keep no request bodies, so a POST would go without its
own. A range with more than --max requests is sampled: every nth goes in
the script, sent at the full pace.

The script holds the logged paths, query strings and user agents: keep it
as you keep the logs, or leave the query strings out with --drop-query.

Examples:
  local-athena replay ./logs --base https://staging.example.com > replay.js
  local-athena replay ./logs --base https://staging.example.com --from 2026-12-10T14:00Z --to 2026-12-10T15:00Z --out replay.js
  local-athena replay ./logs --base http://localhost:8080 --last 15m --filter 'path=/orders/{n}' --methods GET,HEAD,OPTIONS > replay.js
  k6 run replay.js
  k6 run -e BASE_URL=https://other.example.com -e RATE=2 replay.js
  local-athena replay ./logs --base https://staging.example.com --tool vegeta --out replay.json

Flags:
`

// replayFlags are the replay command's own flags.
func (c *cli) replayFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.replayBase, "base", "", "the `URL` the requests go to, such as https://staging.example.com; each logged path goes after it")
	fs.StringVar(&c.replayFrom, "from", "", "the range's start, a UTC `time` such as 2026-12-10T14:00Z (with --to)")
	fs.StringVar(&c.replayTo, "to", "", "the range's end, a UTC `time` (with --from)")
	fs.StringVar(&c.replayLast, "last", "", "the range: this much up to the newest log line, such as 15m or 2h (default 1h, at most 24h)")
	fs.StringVar(&c.replayMethods, "methods", "GET,HEAD", "the `methods` to replay, comma-separated, or all (logs keep no request bodies: a POST goes without one)")
	fs.BoolVar(&c.replayDropQuery, "drop-query", false, "leave the query strings out of the paths")
	fs.IntVar(&c.replayMax, "max", engine.DefaultReplayMax, fmt.Sprintf("the most `requests` the script holds (up to %d); a range with more is sampled", engine.MaxReplayMax))
	fs.Var(&c.replayFilter, "filter", "narrow the range as the dashboard does, as `key=value`: path=/orders/{n}, status=5xx, group, target, client_ip, user_agent, ua_kind, country, source…; repeatable")
	fs.StringVar(&c.replayOut, "out", "", "write the script to this `file` (default: stdout)")
	fs.StringVar(&c.tablesOnly, "tables", "", "the `table` to replay (default: the first table of HTTP logs)")
	fs.StringVar(&c.replayTool, "tool", engine.ReplayK6, "what runs it: k6 for a k6 script, or vegeta for vegeta's targets (a JSON object a line) and the vegeta attack command")
}

func checkReplay(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("replay writes the script once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("replay doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case strings.Contains(c.tablesOnly, ","):
		return errors.New("replay takes one table: --tables alb_logs, say")
	case c.replayLast != "" && (c.replayFrom != "" || c.replayTo != ""):
		return errors.New("give the range as --last, or as --from and --to, not both")
	case (c.replayFrom == "") != (c.replayTo == ""):
		return errors.New("--from and --to go together")
	case c.replayTool != "" && !strings.EqualFold(c.replayTool, engine.ReplayK6) && !strings.EqualFold(c.replayTool, engine.ReplayVegeta):
		return fmt.Errorf("--tool %s: give k6 or vegeta", termsafe.Line(c.replayTool))
	case c.replayOut == "" && term.IsTerminal(int(os.Stdout.Fd())):
		f := replayFile(c)
		return fmt.Errorf("the script goes to stdout: send it to a file (> %s) or give --out %s", f, f)
	}
	if _, err := engine.ParseReplayBase(c.replayBase); err != nil {
		return fmt.Errorf("--base: %w", err)
	}
	if _, err := replayRequest(c); err != nil {
		return err
	}
	return nil
}

// replayRequest is the engine's request for the replay flags.
func replayRequest(c cli) (engine.ReplayRequest, error) {
	req := engine.ReplayRequest{
		DashboardRequest: engine.DashboardRequest{Table: strings.TrimSpace(c.tablesOnly), From: c.replayFrom, To: c.replayTo},
		Base:             c.replayBase, DropQuery: c.replayDropQuery, Max: c.replayMax,
		Tool: strings.ToLower(strings.TrimSpace(c.replayTool)),
	}
	if c.replayMax < 1 || c.replayMax > engine.MaxReplayMax {
		return req, fmt.Errorf("--max: 1 to %d requests", engine.MaxReplayMax)
	}
	if c.replayFrom == "" {
		last := time.Hour
		if c.replayLast != "" {
			d, err := parseAge(c.replayLast)
			if err != nil || d < time.Second {
				return req, fmt.Errorf("--last %q: give a length such as 15m or 2h", c.replayLast)
			}
			if d > engine.MaxReplayRange {
				return req, errors.New("--last: a replay covers up to 24h")
			}
			last = d
		}
		req.Last = int(last / time.Second)
	}
	for _, m := range strings.Split(c.replayMethods, ",") {
		if m = strings.TrimSpace(m); m != "" {
			req.Methods = append(req.Methods, m)
		}
	}
	if strings.EqualFold(strings.Join(req.Methods, ","), "GET,HEAD") {
		req.Methods = nil // the default, said as such
	}
	if len(c.replayFilter) > 0 {
		f := map[string]string{}
		for _, kv := range c.replayFilter {
			k, v, ok := strings.Cut(kv, "=")
			k = strings.ToLower(strings.TrimSpace(k))
			if !ok || k == "" || strings.TrimSpace(v) == "" {
				return req, fmt.Errorf("--filter %q: give key=value, such as status=5xx", kv)
			}
			if _, dup := f[k]; dup {
				return req, fmt.Errorf("--filter %s is given twice", k)
			}
			f[k] = strings.TrimSpace(v)
		}
		b, _ := json.Marshal(f)
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req.Filter); err != nil {
			return req, fmt.Errorf("--filter: %s is not a filter: use path, status, group, target, client_ip, user_agent, ua_kind, country, asn, tls, latency or source", strings.TrimPrefix(err.Error(), "json: unknown field "))
		}
	}
	return req, nil
}

// runReplay writes the script to --out or w, and what it holds to stderr.
func runReplay(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	req, err := replayRequest(c)
	if err != nil {
		return err
	}
	req.FileName = replayFile(c)
	if c.replayOut != "" {
		req.FileName = filepath.Base(c.replayOut)
	}
	r, err := e.Replay(ctx, req)
	if err != nil {
		return err
	}
	where := "stdout"
	if c.replayOut != "" {
		// 0600: it holds what the logs do.
		f, err := os.OpenFile(c.replayOut, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(f, r.Script); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		where = c.replayOut
	} else if _, err := io.WriteString(w, r.Script); err != nil {
		return err
	}
	from, _ := time.Parse(time.RFC3339, r.From)
	to, _ := time.Parse(time.RFC3339, r.To)
	what := "A k6 script"
	if r.Tool == engine.ReplayVegeta {
		what = "vegeta targets"
	}
	eprintf("%s with %s from %s, %s to %s UTC (a %s test), to %s.\n",
		what, plural(r.Requests, "request"), r.Table, from.Format("2006-01-02 15:04:05"), to.Format("2006-01-02 15:04:05"),
		testLength(r.Seconds), termsafe.Line(where))
	for _, n := range r.Notes {
		eprintln("  " + termsafe.Line(n))
	}
	file := replayFile(c)
	if c.replayOut != "" {
		file = c.replayOut
	}
	// The command names the file as given to --out, path and all.
	cmd := "k6 run " + file
	if r.Tool == engine.ReplayVegeta {
		cmd = engine.VegetaCommand(file, r.Rate, r.Duration)
	}
	eprintln("Run it with: " + termsafe.Line(cmd))
	return nil
}

// replayFile is the file the output is called when --out doesn't name one.
func replayFile(c cli) string {
	if strings.EqualFold(strings.TrimSpace(c.replayTool), engine.ReplayVegeta) {
		return "replay.json"
	}
	return "replay.js"
}

// testLength is how long a test runs: 1-hour, 15-minute, 50-second.
func testLength(sec int) string {
	switch {
	case sec >= 3600 && sec%3600 == 0:
		return fmt.Sprintf("%d-hour", sec/3600)
	case sec >= 60 && sec%60 == 0:
		return fmt.Sprintf("%d-minute", sec/60)
	default:
		return fmt.Sprintf("%d-second", sec)
	}
}
