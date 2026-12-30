package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/sample"
)

func mustRule(t *testing.T, s string) AlertRule {
	t.Helper()
	r, err := ParseAlertRule(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestParseBoardRule(t *testing.T) {
	for in, want := range map[string]string{
		"cloudtrail denied>20":       "cloudtrail denied>20|cloudtrail|denied|true|20|false|15m0s",
		"  CloudTrail  Denied > 20 ": "cloudtrail denied>20|cloudtrail|denied|true|20|false|15m0s",
		"cloudtrail denied>5%/1h":    "cloudtrail denied>5%/1h|cloudtrail|denied|true|5|true|1h0m0s",
		"cloudtrail denied>5%/15m":   "cloudtrail denied>5%|cloudtrail|denied|true|5|true|15m0s",
		"cloudtrail calls<10/1h":     "cloudtrail calls<10/1h|cloudtrail|calls|false|10|false|1h0m0s",
		"cloudtrail stale>2h":        "cloudtrail stale>2h|cloudtrail|stale|true|7.2e+12|false|0s",
		"cloudtrail findings":        "cloudtrail findings|cloudtrail|findings|true|0|false|1h0m0s",
		"cloudtrail findings / 24H":  "cloudtrail findings/24h|cloudtrail|findings|true|0|false|24h0m0s",
		"cloudwatch newerrors/60m":   "cloudwatch newerrors|cloudwatch|newerrors|true|0|false|1h0m0s",
		"cloudwatch p95>800ms":       "cloudwatch p95>800ms|cloudwatch|p95|true|0.8|false|15m0s",
		"cloudwatch timeouts>0":      "cloudwatch timeouts>0|cloudwatch|timeouts|true|0|false|15m0s",
		"waf blocked>10%":            "waf blocked>10%|waf|blocked|true|10|true|15m0s",
		"vpc rejected>1000/5m":       "vpc rejected>1000/5m|vpc|rejected|true|1000|false|5m0s",
		"netfw alerts>5":             "netfw alerts>5|netfw|alerts|true|5|false|15m0s",
		"resolver queries<100":       "resolver queries<100|resolver|queries|false|100|false|15m0s",
		"nlb failed>5%":              "nlb failed>5%|nlb|failed|true|5|true|15m0s",
		"ALB-conn failed > 5%":       "alb-conn failed>5%|alb-conn|failed|true|5|true|15m0s",
	} {
		r, err := ParseAlertRule(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := fmt.Sprintf("%s|%s|%s|%v|%g|%v|%s", r.Text, r.Kind, r.Metric, r.Above, r.Threshold, r.Share, r.Window); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
		// What a rule is shown as reads back as the same rule.
		if again, err := ParseAlertRule(r.Text); err != nil || again.Text != r.Text || again.Threshold != r.Threshold || again.Window != r.Window {
			t.Errorf("%q read back: %+v %v", r.Text, again, err)
		}
	}
	for in, want := range map[string]string{
		"cloudtrail 5xx>2%":       "cloudtrail rules take calls, denied, failed, changes, root, signins, stale, findings",
		"cloudtrail":              "write it as",
		"cloudtrail nonsense":     "write a rule such as cloudtrail denied>5%",
		"cloudtrail denied>5s":    "a share in percent",
		"cloudtrail denied>101%":  "at most 100%",
		"cloudtrail denied>5/25h": "1m to 24h",
		"cloudtrail calls>5%":     "give a number of calls",
		"cloudtrail findings/0m":  "1m to 24h",
		"cloudtrail newerrors":    "newerrors is for cloudwatch",
		"cloudtrail p95>1s":       "cloudtrail rules take",
		"cloudtrail stale>5":      "stale>1h",
		"cloudtrail stale<5m":     "stale>1h",
		"cloudwatch p95>1h":       "ms or s",
		"nlb cost>2/h":            "takes no kind of log",
		// Without the kind, it says which.
		"denied>20":   "denied is for cloudtrail logs: write the kind of log first, cloudtrail denied>20",
		"blocked>20%": "blocked is for netfw, resolver, waf logs",
		"findings":    "write the kind of log first, cloudtrail findings",
		"newerrors":   "cloudwatch newerrors",
		"events<5":    "events is for cloudwatch, netfw logs",
		"bogus>5":     "the metrics are 5xx",
	} {
		if r, err := ParseAlertRule(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", in, r, err, want)
		}
	}
	// Rules that were always there read as they did.
	if r := mustRule(t, "requests < 100 / 10m"); r.Kind != "" || r.Text != "requests<100/10m" {
		t.Errorf("an HTTP rule: %+v", r)
	}
}

// Every kind with a board has rules, digest figures and a top list, and
// their figures are ones the rules know.
func TestBoardRulesComplete(t *testing.T) {
	for kind := range boards {
		b := boardRules[kind]
		if b == nil || b.name == "" || b.unit == "" || len(b.metrics) == 0 || digestFigures[kind] == nil || digestTops[kind].expr == "" {
			t.Errorf("%s: a part is missing", kind)
			continue
		}
		if !strings.Contains(boardLogs, b.name) {
			t.Errorf("%s: %q isn't a name boardLogs uses", kind, b.name)
		}
		for _, f := range digestFigures[kind] {
			if b.metric(f.key) == nil {
				t.Errorf("%s: no figure %s", kind, f.key)
			}
		}
		if _, err := ParseAlertRule(b.example(kind)); err != nil {
			t.Error(err)
		}
	}
	if len(boardRules) != len(boards) {
		t.Errorf("%d kinds with rules, %d boards", len(boardRules), len(boards))
	}
}

// Every figure of every kind is SQL that runs, on that kind's sample logs,
// live and replayed, and counts what the board does.
func TestBoardRulesOnSamples(t *testing.T) {
	ctx := context.Background()
	for kind, b := range boardRules {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := boardSample(t, kind)
			var rules []AlertRule
			add := func(s string) { rules = append(rules, mustRule(t, kind+" "+s)) }
			add(b.unit + ">1000000/24h")
			add("stale>1h")
			for _, m := range b.plain() { // known-bad addresses need lists: TestOwnServersKnownBad
				add(m.key + ">0/24h")
				add(m.key + ">99%/24h")
			}
			if b.lat != "" {
				add("p95>100s/24h")
			}
			if b.fresh != "" {
				add(b.fresh + "/24h")
			}
			if b.noAnomaly == "" {
				add("anomaly")
				for _, f := range b.anomalyFigures() {
					add("anomaly:" + f + "/24h")
				}
			} else if _, err := ParseAlertRule(kind + " anomaly"); err == nil || !strings.Contains(err.Error(), b.noAnomaly) {
				t.Errorf("anomaly: %v", err)
			}
			e.opts.Alerts = rules
			_ = e.checkAlerts(ctx, time.Now())
			as := e.Alerts()
			if len(as) != len(rules) {
				t.Fatalf("%d alerts for %d rules", len(as), len(rules))
			}
			d, err := e.Dashboard(ctx, DashboardRequest{Last: 24 * 3600})
			if err != nil || d.Kind != kind {
				t.Fatal(err)
			}
			some := false
			for i, a := range as {
				if a.Error != "" || a.Detail == "" {
					t.Errorf("%s: %+v", a.Rule, a)
				}
				if m := b.metric(rules[i].Metric); m != nil && !rules[i].Share && a.Firing {
					some = true
				}
			}
			if !some {
				t.Error("no figure of the sample is over 0")
			}
			res, err := e.Backtest(ctx, rules, BacktestOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range res {
				if r.Error != "" || r.Checks == 0 {
					t.Errorf("replay %s: %+v", r.Rule, r)
				}
			}
			hi, _ := time.Parse(time.RFC3339, res[0].To)
			dg, err := e.Digest(ctx, hi.Add(-24*time.Hour), hi.Add(time.Second))
			if err != nil || len(dg.Boards) != 1 || dg.Boards[0].Error != "" || dg.Boards[0].Count == 0 || len(dg.Boards[0].Top) == 0 {
				t.Errorf("digest: %+v %v", dg, err)
			}
		})
	}
}

func TestCloudTrailAlerts(t *testing.T) {
	ctx := context.Background()
	e := trailFixture(t, Options{SilencesPath: filepath.Join(t.TempDir(), "silences.json")})
	// The newest call is 10:45; the hour before it holds everything.
	for _, s := range []string{"cloudtrail denied>5/1h", "cloudtrail denied>20%/1h", "cloudtrail root>0/1h", "cloudtrail signins>5/1h", "cloudtrail signins>10%/1h",
		"cloudtrail denied>0/5m", "cloudtrail calls<100/1h", "cloudtrail stale>1h", "cloudtrail findings", "5xx>1%", "waf blocked>0"} {
		e.opts.Alerts = append(e.opts.Alerts, mustRule(t, s))
	}
	now := trailT0.Add(50 * time.Minute)
	changes := e.checkAlerts(ctx, now)
	got := map[string]string{}
	for _, a := range e.Alerts() {
		got[a.Rule] = fmt.Sprintf("%v|%s|%s", a.Firing, a.Value, a.Detail)
	}
	for rule, want := range map[string]string{
		"cloudtrail denied>5/1h":    "true|6 denied calls|of 27 calls in the newest 1 h of logs, most by `App/task`",
		"cloudtrail denied>20%/1h":  "true|22.2% denied calls|6 of 27 calls in the newest 1 h of logs, most by `App/task`",
		"cloudtrail root>0/1h":      "true|1 call by the root user|of 27 calls in the newest 1 h of logs, most often `ConsoleLogin`",
		"cloudtrail signins>5/1h":   "false|2 failed console sign-ins|of 5 console sign-ins in the newest 1 h of logs, most from `203.0.113.50`",
		"cloudtrail signins>10%/1h": "false||2 of 5 console sign-ins in the newest 1 h of logs, most from `203.0.113.50`",
		"cloudtrail denied>0/5m":    "true|3 denied calls|of 5 calls in the newest 5 min of logs, most by `App/task`",
		"cloudtrail calls<100/1h":   "true|27 calls|in the newest 1 h of logs",
		"cloudtrail stale>1h":       "false|no new logs for 5 min|newest log entry at 2026-12-01 10:45:00 UTC",
	} {
		if got[rule] != want {
			t.Errorf("%s:\n%s\nwant\n%s", rule, got[rule], want)
		}
	}
	if _, ok := got["5xx>1%"]; ok || len(got) != 9 {
		t.Errorf("rules for other logs were checked: %v", got)
	}
	if u := strings.Join(e.Unwatched(), ","); u != "5xx>1%,waf blocked>0" {
		t.Errorf("unwatched: %s", u)
	}
	var found AlertChange
	for _, c := range changes {
		if c.Rule == "cloudtrail findings" {
			found = c
		}
	}
	// The most serious first; a failed sign-in isn't one of them.
	if want := "Alert cloudtrail findings: 6 new findings: root user (`ConsoleLogin` from 198.51.100.7), " +
		"logging or detection turned off (`StopLogging` on `main` by `alice` from 203.0.113.50), " +
		"security group open to everyone (`AuthorizeSecurityGroupIngress` on `sg-1` by `alice` from 203.0.113.50) and 3 more, in the newest 1 h of logs in cloudtrail_logs"; found.Message != want {
		t.Errorf("findings:\n%s\nwant\n%s", found.Message, want)
	}
	// Told of once.
	for _, c := range e.checkAlerts(ctx, now.Add(time.Minute)) {
		if c.Rule == "cloudtrail findings" && c.Firing {
			t.Errorf("told again: %s", c.Message)
		}
	}
	// A board's table can be silenced; one no rule watches can't.
	if _, err := e.AddSilence(SilenceInput{Table: "cloudtrail_logs", For: time.Hour}); err != nil {
		t.Error(err)
	}
	if _, err := e.AddSilence(SilenceInput{Table: "waf_logs", For: time.Hour}); err == nil {
		t.Error("silenced a table that isn't there")
	}
}

// A finding in a file that comes late, and one from a gap longer than the
// window, are both told of.
func TestFindingsCatchUp(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	put := func(name string, recs ...map[string]any) {
		t.Helper()
		writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_"+name+".json.gz"), trailDoc(t, recs...))
	}
	stop := func(m int, who string) map[string]any {
		return trailRec(m, who, "cloudtrail", "StopLogging", "203.0.113.50", false, nil)
	}
	quiet := func(m int) map[string]any {
		return trailRec(m, "Mon/collector", "ec2", "DescribeInstances", "10.0.0.5", true, nil)
	}
	put("a", quiet(0), quiet(60))
	// A load checks the rules.
	var out []string
	e := open(t, Options{Source: dir, Alerts: []AlertRule{mustRule(t, "cloudtrail findings/10m")}, OnAlert: func(c AlertChange) {
		if c.Firing {
			out = append(out, c.Message)
		}
	}})
	check := func() string {
		t.Helper()
		out = nil
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, "\n")
	}
	if got := check(); got != "" {
		t.Errorf("first check: %s", got)
	}
	// Late by 8 minutes, and then 5 hours of logs at once.
	put("b", stop(52, "alice"), quiet(61))
	if got := check(); !strings.Contains(got, "`alice`") {
		t.Errorf("a late one: %q", got)
	}
	put("c", stop(100, "bob"), quiet(360))
	got := check()
	if !strings.Contains(got, "`bob`") || strings.Contains(got, "`alice`") || !strings.Contains(got, "in the newest 6 h of logs") {
		t.Errorf("after a gap: %q", got)
	}
}

func cwFixture(t *testing.T, o Options, lines ...string) *Engine {
	t.Helper()
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "2026/12/21", logformat.ChunkName(cwT0, "p1", 1, logformat.CloudWatch)), lines...)
	o.Source = dir
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

var cwT0 = time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)

func TestCloudWatchAlerts(t *testing.T) {
	ctx := context.Background()
	const fn, st = "/aws/lambda/checkout", "2026/12/21/[$LATEST]abc"
	at := func(m int) time.Time { return cwT0.Add(time.Duration(m) * time.Minute) }
	id := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	lines := []string{
		cwEvent(t, at(-180), fn, st, "ERROR"),
		cwEvent(t, at(-120), fn, st, "2026-12-21T03:00:00.002Z\t"+id(900)+"\tERROR\tpayment failed for order 1"),
		// Known from two hours before; the rest are new.
		cwEvent(t, at(1), fn, st, "2026-12-21T05:01:00.002Z\t"+id(901)+"\tERROR\tpayment failed for order 22"),
		cwEvent(t, at(2), fn, st, "2026-12-21T05:02:00.002Z\t"+id(902)+"\tERROR\tcannot connect: postgres://app:hunter2@db/shop `now` password=S3cret! token: 'abc'"),
		cwEvent(t, at(3), fn, st, "2026-12-21T05:03:00.002Z\t"+id(903)+"\tERROR\tcannot connect: postgres://app:hunter3@db/shop `now` password=S3cret! token: 'abc'"),
		cwEvent(t, at(4), fn, st, "2026-12-21T05:04:03.000Z "+id(3)+" Task timed out after 3.00 seconds"),
	}
	for i := range 40 {
		lines = append(lines, cwEvent(t, at(5).Add(time.Duration(i)*time.Second), fn, st,
			fmt.Sprintf("REPORT RequestId: %s\tDuration: %d.00 ms\tBilled Duration: 1000 ms\tMemory Size: 1024 MB\tMax Memory Used: 512 MB\t", id(i), 100+100*i)))
	}
	rules := []string{"cloudwatch newerrors", "cloudwatch p95>3s", "cloudwatch timeouts>1%", "cloudwatch errors>50%", "cloudwatch errors>3", "cloudwatch crashes>0"}
	var o Options
	for _, s := range rules {
		o.Alerts = append(o.Alerts, mustRule(t, s))
	}
	var changes []AlertChange
	o.OnAlert = func(c AlertChange) { changes = append(changes, c) }
	e := cwFixture(t, o, lines...)
	got := map[string]string{}
	for _, a := range e.Alerts() {
		got[a.Rule] = fmt.Sprintf("%v|%s|%s", a.Firing, a.Value, a.Detail)
	}
	for rule, want := range map[string]string{
		"cloudwatch p95>3s":      "true|p95 3.80 s|40 Lambda invocations in the newest 15 min of logs",
		"cloudwatch timeouts>1%": "true|2.5% Lambda timeouts|1 of 40 Lambda invocations in the newest 15 min of logs, most in `checkout`",
		"cloudwatch errors>50%":  "false|9.1% errors|4 of 44 events in the newest 15 min of logs, most in `/aws/lambda/checkout`",
		"cloudwatch errors>3":    "true|4 errors|of 44 events in the newest 15 min of logs, most in `/aws/lambda/checkout`",
		"cloudwatch crashes>0":   "false|0 Lambda crashes|of 40 Lambda invocations in the newest 15 min of logs",
	} {
		if got[rule] != want {
			t.Errorf("%s:\n%s\nwant\n%s", rule, got[rule], want)
		}
	}
	var msg string
	for _, c := range changes {
		if c.Rule == "cloudwatch newerrors" {
			msg = c.Message
		}
	}
	// What was known isn't told of, and secrets in what is new are hidden.
	if !strings.HasPrefix(msg, "Alert cloudwatch newerrors: 2 new errors: `cannot connect: postgres://app:{secret}@db/shop 'now' password={secret} token: {…` (2 in `/aws/lambda/checkout`), `Task timed out after # seconds` (1 in") {
		t.Errorf("new errors: %s", msg)
	}
	for _, bad := range []string{"hunter", "S3cret", "abc", "payment"} {
		if strings.Contains(msg, bad) {
			t.Errorf("%q in %s", bad, msg)
		}
	}
	// Replayed: the same two, and nothing in the first window.
	res, err := e.Backtest(ctx, o.Alerts, BacktestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r := res[0]; r.Fired != 2 || r.Unknown != 1 || !strings.Contains(r.Episodes[1].Value, "2 new errors: `cannot connect") || !strings.Contains(r.Episodes[0].Value, "`payment failed for order #`") {
		t.Errorf("newerrors replayed: %+v", r)
	}
	if r := res[1]; r.Fired != 1 || !strings.HasPrefix(r.Worst, "p95 3.") || r.UnknownWhy != "too few Lambda invocations" {
		t.Errorf("p95 replayed: %+v", r)
	}
	if r := res[4]; r.Fired != 1 || r.Worst != "4 errors" {
		t.Errorf("errors replayed: %+v", r)
	}

	// The day so far, against the one before.
	d, err := e.Digest(ctx, at(0), at(60))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(d.Lines(), "\n")
	want := strings.Join([]string{
		"Daily digest, Mon 21 Dec 05:00 to Mon 21 Dec 06:00 UTC",
		"cloudwatch_logs: 44 events · errors 9.1% · 1 Lambda timeout · Lambda p95 3.80 s",
		"  Most errors: `cannot connect: postgres://app:{secret}@db/shop 'now' password={secret} token: {…` 2, `Task timed out after # seconds` 1, `payment failed for order #` 1",
		"  2 new errors: `cannot connect: postgres://app:{secret}@db/shop 'now' password={secret} token: {…` (2 in `/aws/lambda/checkout`); `Task timed out after # seconds` (1 in `/aws/lambda/checkout`)",
	}, "\n")
	if !strings.HasPrefix(text, want+"\n") {
		t.Errorf("digest:\n%s\nwant\n%s", text, want)
	}
}

func TestCloudTrailDigestAndReplay(t *testing.T) {
	ctx := context.Background()
	e := trailFixture(t, Options{})
	d, err := e.Digest(ctx, trailT0.Add(15*time.Minute), trailT0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"Daily digest, Tue 1 Dec 10:15 to Tue 1 Dec 11:00 UTC",
		"cloudtrail_logs: 17 calls (+70% on the day before) · 6 changes (was 0) · denied 35.3% (was 0.0%) · 2 failed console sign-ins (was 0)",
		"  Most denied: `App/task` 3, `alice` 2, `Ops/bob` 1",
		"  Worth a look: root user (`ConsoleLogin` from 198.51.100.7); logging or detection turned off (`StopLogging` on `main` by `alice` from 203.0.113.50); " +
			"security group open to everyone (`AuthorizeSecurityGroupIngress` on `sg-1` by `alice` from 203.0.113.50); console sign-in without MFA (`ConsoleLogin` by `alice` from 203.0.113.50); " +
			"credentials or MFA changed (`CreateAccessKey` for `carol` by `alice` from 203.0.113.50); and 1 more",
		"No alerts.",
	}, "\n")
	if got := strings.Join(d.Lines(), "\n"); got != want {
		t.Errorf("digest:\n%s\nwant\n%s", got, want)
	}
	if d, err = e.Digest(ctx, trailT0.Add(24*time.Hour), trailT0.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := d.Lines()[1]; got != "cloudtrail_logs: no logs in this period (the newest is from Tue 1 Dec 10:45 UTC)" {
		t.Errorf("an empty day: %s", got)
	}

	rules := []AlertRule{mustRule(t, "cloudtrail findings/10m"), mustRule(t, "cloudtrail denied>2/10m"), mustRule(t, "cloudtrail stale>8m")}
	res, err := e.Backtest(ctx, rules, BacktestOptions{Table: "cloudtrail_logs"})
	if err != nil {
		t.Fatal(err)
	}
	if r := res[0]; r.Fired != 1 || r.Episodes[0].Start != "2026-12-01T10:30:00Z" || !strings.HasPrefix(r.Episodes[0].Value, "6 new findings: root user") {
		t.Errorf("findings replayed: %+v", r)
	}
	if r := res[1]; r.Fired != 1 || r.Worst != "4 denied calls" || r.Episodes[0].Start != "2026-12-01T10:43:00Z" {
		t.Errorf("denied replayed: %+v", r)
	}
	if r := res[2]; r.Fired != 2 {
		t.Errorf("stale replayed: %+v", r)
	}
	for _, c := range []struct{ rule, table, want string }{
		{"5xx>1%", "cloudtrail_logs", "start it with cloudtrail: cloudtrail denied>5%"},
		{"waf blocked>0", "cloudtrail_logs", "waf rules are tested on AWS WAF logs; cloudtrail_logs isn't one"},
		{"waf blocked>0", "", "none are loaded"},
	} {
		_, err := e.Backtest(ctx, []AlertRule{mustRule(t, c.rule)}, BacktestOptions{Table: c.table})
		if !errors.Is(err, ErrBacktestTable) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s on %q: %v", c.rule, c.table, err)
		}
	}
}

// trailDoc is a CloudTrail file's text.
func trailDoc(t *testing.T, recs ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Records": recs})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// boardSample is two days of a kind's sample logs.
func boardSample(t *testing.T, kind string) *Engine {
	t.Helper()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 4000, FilesPerDay: 2, Format: kind}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}
