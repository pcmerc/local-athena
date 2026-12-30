package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/routes"
)

func newFlags() (*cli, *flag.FlagSet) {
	var c cli
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.flags(fs)
	return &c, fs
}

func TestFlagsFromEnv(t *testing.T) {
	env := map[string]string{
		"LOCAL_ATHENA_HOST":       "0.0.0.0",
		"LOCAL_ATHENA_NO_BROWSER": "true",
		"LOCAL_ATHENA_CACHE_DIR":  "/cache",
		"LOCAL_ATHENA_PORT":       "9000",
		"LOCAL_ATHENA_VERSION":    "0.2.1", // not --version
		"LOCAL_ATHENA_E":          "SELECT 1",
	}
	c, fs := newFlags()
	// The command line wins over the environment.
	pos, err := parseArgs(fs, []string{"/data", "--port", "8000"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.fromEnv(fs, func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	if c.host != "0.0.0.0" || !c.noBrowser || c.cacheDir != "/cache" || c.port != 8000 {
		t.Fatalf("got host=%q noBrowser=%v cacheDir=%q port=%d", c.host, c.noBrowser, c.cacheDir, c.port)
	}
	if c.showVersion || c.execute != "" {
		t.Fatalf("version/-e taken from the environment: %v %q", c.showVersion, c.execute)
	}
	if len(pos) != 1 || pos[0] != "/data" {
		t.Fatalf("pos = %v", pos)
	}

	c, fs = newFlags()
	err = c.fromEnv(fs, func(k string) string {
		if k == "LOCAL_ATHENA_PORT" {
			return "lots"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "LOCAL_ATHENA_PORT") {
		t.Fatalf("bad value: %v", err)
	}
}

func TestParseArgsAnyOrder(t *testing.T) {
	c, fs := newFlags()
	pos, err := parseArgs(fs, []string{"--repl", "./logs", "--limit", "5", "--", "-odd"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.repl || c.limit != 5 || strings.Join(pos, "|") != "./logs|-odd" {
		t.Fatalf("repl=%v limit=%d pos=%v", c.repl, c.limit, pos)
	}
}

func TestOpenGeoIP(t *testing.T) {
	cache := t.TempDir()
	if db, err := openGeoIP("", cache); db != nil || err != nil {
		t.Errorf("empty cache: %v %v", db, err)
	}
	if _, err := openGeoIP(filepath.Join(cache, "missing.mmdb"), cache); err == nil {
		t.Error("missing file: no error")
	}
	bad := filepath.Join(cache, "bad.mmdb")
	if err := os.WriteFile(bad, []byte("not a database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openGeoIP(bad, cache); err == nil {
		t.Error("bad file: no error")
	}
	if err := os.Mkdir(filepath.Join(cache, "geoip"), 0o755); err != nil {
		t.Fatal(err)
	}
	geoiptest.Write(t, filepath.Join(cache, "geoip", geoip.DBIPFile("country")), "DBIP-Country-Lite",
		map[string]mmdbtype.Map{"203.0.113.0/24": geoiptest.Country("US", "United States")})
	db, err := openGeoIP("", cache)
	if err != nil || db == nil {
		t.Fatalf("downloaded: %v %v", db, err)
	}
	defer db.Close()
	if db.Lookup("203.0.113.9").Country != "US" || db.Attribution() == "" {
		t.Errorf("downloaded: %+v", db.Lookup("203.0.113.9"))
	}
	for _, off := range []string{"off", "OFF", " none "} {
		if db, err := openGeoIP(off, cache); db != nil || err != nil {
			t.Errorf("%q: %v %v", off, db, err)
		}
	}
	db2, err := openGeoIP(" "+filepath.Join(cache, "geoip")+" , ", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db2.Close()
}

func TestFollowChecks(t *testing.T) {
	now := time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)
	day := func(s string) time.Time { d, _ := time.Parse("2006-01-02", s); return d }
	ok := cli{follow: true, followEvery: time.Minute}
	if err := checkFollow(ok, engine.DateRange{Since: day("2026-12-01")}, now); err != nil {
		t.Fatal(err)
	}
	if err := checkFollow(ok, engine.DateRange{Until: day("2026-12-19")}, now); err != nil {
		t.Fatalf("--until today: %v", err)
	}
	for name, c := range map[string]struct {
		c     cli
		dates engine.DateRange
	}{
		"-e":                {cli{follow: true, followEvery: time.Minute, execute: "SELECT 1"}, engine.DateRange{}},
		"--repl":            {cli{follow: true, followEvery: time.Minute, repl: true}, engine.DateRange{}},
		"too often":         {cli{follow: true, followEvery: 5 * time.Second}, engine.DateRange{}},
		"past":              {ok, engine.DateRange{Until: day("2026-12-18")}},
		"alert, no follow":  {cli{followEvery: time.Minute, alerts: alertFlags{{Text: "5xx>2%"}}}, engine.DateRange{}},
		"quiet too long":    {cli{follow: true, followEvery: time.Minute, alertQuiet: 25 * time.Hour}, engine.DateRange{}},
		"quiet negative":    {cli{follow: true, followEvery: time.Minute, alertQuiet: -time.Second}, engine.DateRange{}},
		"digest, no follow": {cli{followEvery: time.Minute, digest: "09:00", notify: listFlag{"https://example.com/h"}}, engine.DateRange{}},
		"digest, no notify": {cli{follow: true, followEvery: time.Minute, digest: "09:00"}, engine.DateRange{}},
	} {
		if err := checkFollow(c.c, c.dates, now); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	// An S3 check lists today and yesterday, or less if --since says so.
	if got := recentDates(engine.DateRange{}, now); !got.Since.Equal(day("2026-12-18")) || !got.Until.IsZero() {
		t.Errorf("no range: %+v", got)
	}
	if got := recentDates(engine.DateRange{Since: day("2026-12-19")}, now); !got.Since.Equal(day("2026-12-19")) {
		t.Errorf("--since today: %+v", got)
	}

	for d, want := range map[time.Duration]string{time.Minute: "1m", 30 * time.Second: "30s", 90 * time.Second: "1m30s", time.Hour: "1h", 2*time.Hour + 30*time.Minute: "2h30m"} {
		if got := shortDuration(d); got != want {
			t.Errorf("shortDuration(%s) = %s, want %s", d, got, want)
		}
	}
}

func TestAlertFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	var c cli
	c.flags(fs)
	if err := fs.Parse([]string{"--alert", "5xx>2%, p95>800ms/10m", "--alert", "stale>20m"}); err != nil {
		t.Fatal(err)
	}
	if c.alerts.String() != "5xx>2%,p95>800ms/10m,stale>20m" {
		t.Fatalf("rules: %s", c.alerts.String())
	}
	if err := fs.Parse([]string{"--alert", "cpu>2%"}); err == nil {
		t.Fatal("a bad rule was taken")
	}
	// A comma in a quoted name is the name's.
	c = cli{}
	if err := fs.Parse([]string{"--alert", `cloudwatch function="a,b" errors>5%, tgw lost>100/5m`}); err != nil {
		t.Fatal(err)
	}
	if len(c.alerts) != 2 || c.alerts[0].Filter.Function != "a,b" || c.alerts[0].Text != `cloudwatch function="a,b" errors>5%` || c.alerts[1].Text != "tgw lost>100/5m" {
		t.Fatalf("rules for a part: %+v", c.alerts)
	}
}

func TestCheckCheck(t *testing.T) {
	rule := alertFlags{{Text: "5xx>2%"}}
	if err := checkCheck(cli{alerts: rule}); err != nil {
		t.Error(err)
	}
	for name, c := range map[string]cli{
		"no rule": {},
		"follow":  {alerts: rule, follow: true},
		"execute": {alerts: rule, execute: "SELECT 1"},
		"repl":    {alerts: rule, repl: true},
		"digest":  {alerts: rule, digest: "09:00"},
	} {
		if checkCheck(c) == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestReportCheck(t *testing.T) {
	alerts := []engine.Alert{
		{Rule: "5xx>2%", Table: "alb_logs", Firing: true, Value: "5xx 6.1%", Detail: "31 of 509 requests in the newest 5 min of logs",
			Causes: []string{"20 of the 31 requests with a 5xx: `no stock\x1b[2J`, logged by `orders`"}},
		{Rule: "p95>800ms", Table: "alb_logs", Value: "p95 120 ms", Detail: "498 timed requests in the newest 5 min of logs"},
		{Rule: "p99>2s", Table: "alb_logs", Detail: "3 timed requests in the newest 5 min of logs"},
	}
	var b strings.Builder
	err := reportCheck(&b, alerts, nil, false)
	var ce codeError
	if !errors.As(err, &ce) || ce.code != 1 || ce.err != nil {
		t.Fatalf("firing: %v", err)
	}
	want := "FIRING  5xx>2% on alb_logs: 5xx 6.1% (31 of 509 requests in the newest 5 min of logs)\n" +
		"        20 of the 31 requests with a 5xx: `no stock␛[2J`, logged by `orders`\n" +
		"OK      p95>800ms on alb_logs: p95 120 ms (498 timed requests in the newest 5 min of logs)\n" +
		"UNKNOWN p99>2s on alb_logs: too few to judge (3 timed requests in the newest 5 min of logs)\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	if err := reportCheck(&b, alerts[1:], nil, true); err != nil {
		t.Fatalf("all clear: %v", err)
	}
	var js struct {
		Firing  int
		Results []struct{ Status, Rule string }
	}
	if err := json.Unmarshal([]byte(b.String()), &js); err != nil || js.Firing != 0 || len(js.Results) != 2 || js.Results[1].Status != "unknown" {
		t.Errorf("json %v %s", err, b.String())
	}
	if err := reportCheck(&b, nil, nil, false); !errors.As(err, &ce) || ce.code != 2 {
		t.Errorf("nothing to check: %v", err)
	}
}

// What security has nothing to tell of is one line a table; the rest, and
// all of it as JSON, is as for any rule.
func TestReportCheckSecurity(t *testing.T) {
	sec := func(rule, table, value string, firing bool) engine.Alert {
		return engine.Alert{Rule: rule, Table: table, Security: true, Value: value, Firing: firing}
	}
	alerts := []engine.Alert{
		{Rule: "walking/6h", Table: "alb_logs", Value: "no new clients walking through records"},
		sec("suspects", "alb_logs", "no new suspicious clients", false),
		sec("exposed", "alb_logs", "1 new secret file or admin page answered: `/.env`", true),
		sec("exposed", "web_logs", "no new secret files", false),
		sec("bulk", "alb_logs", "no new clients", false),
		sec("cloudtrail newplaces", "cloudtrail_logs", "", false),
	}
	var b strings.Builder
	var ce codeError
	if err := reportCheck(&b, alerts, nil, false); !errors.As(err, &ce) || ce.code != 1 {
		t.Errorf("firing: %v", err)
	}
	want := "OK      walking/6h on alb_logs: no new clients walking through records\n" +
		"FIRING  exposed on alb_logs: 1 new secret file or admin page answered: `/.env`\n" +
		"OK      exposed on web_logs: no new secret files\n" +
		"UNKNOWN cloudtrail newplaces on cloudtrail_logs: too few to judge\n" +
		"OK      security on alb_logs: nothing new (suspects, bulk)\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	if err := reportCheck(&b, alerts, nil, true); !errors.As(err, &ce) || strings.Count(b.String(), `"rule":`) != len(alerts) {
		t.Errorf("json %v %s", err, b.String())
	}
}

// A silenced alert is reported, but doesn't fail the check.
func TestReportCheckSilenced(t *testing.T) {
	alerts := []engine.Alert{{Rule: "5xx>2%", Table: "alb_logs", Firing: true, Value: "5xx 6.1%",
		Silenced: "maintenance window Sun 02:00-04:00, until 20 Dec 04:00 UTC"}}
	var b strings.Builder
	if err := reportCheck(&b, alerts, nil, false); err != nil {
		t.Fatalf("silenced: %v", err)
	}
	if want := "SILENCED 5xx>2% on alb_logs: 5xx 6.1%; maintenance window Sun 02:00-04:00, until 20 Dec 04:00 UTC\n"; b.String() != want {
		t.Errorf("got %q", b.String())
	}
	b.Reset()
	if err := reportCheck(&b, alerts, nil, true); err != nil || !strings.Contains(b.String(), `"status": "silenced"`) || !strings.Contains(b.String(), `"firing": 0`) {
		t.Errorf("json %v %s", err, b.String())
	}
}

func TestMaintFlags(t *testing.T) {
	var m maintFlags
	if err := m.Set("Sun 02:00-04:00 Europe/Berlin, daily 03:00-03:30"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set("weekends 00:00-24:00"); err != nil {
		t.Fatal(err)
	}
	if m.String() != "Sun 02:00-04:00 Europe/Berlin,daily 03:00-03:30,weekends 00:00-24:00" {
		t.Errorf("%q", m.String())
	}
	if err := m.Set("Sun 2am"); err == nil {
		t.Error("no error")
	}
	if got := maintenanceText(engine.MaintenanceStatus{Window: "x"}); got != "over" {
		t.Errorf("%q", got)
	}
}

func TestCheckBacktest(t *testing.T) {
	rule := alertFlags{{Text: "5xx>2%"}}
	for name, c := range map[string]cli{
		"rule":      {backtest: true, alerts: rule},
		"objective": {backtest: true, slos: sloFlags{{Kind: "availability", Target: 0.999}}},
		"quiet 0":   {backtest: true, alerts: rule, alertQuiet: 0},
		"quiet 24h": {backtest: true, alerts: rule, alertQuiet: 24 * time.Hour},
	} {
		if err := checkBacktest(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]cli{
		"no rule":    {backtest: true},
		"follow":     {backtest: true, alerts: rule, follow: true},
		"execute":    {backtest: true, alerts: rule, execute: "SELECT 1"},
		"repl":       {backtest: true, alerts: rule, repl: true},
		"digest":     {backtest: true, alerts: rule, digest: "09:00"},
		"quiet long": {backtest: true, alerts: rule, alertQuiet: 25 * time.Hour},
		"quiet < 0":  {backtest: true, alerts: rule, alertQuiet: -time.Second},
	} {
		if checkBacktest(c) == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Nothing is sent while replaying.
	if _, err := notifyTargets(cli{backtest: true, alerts: rule, notify: listFlag{"https://example.com/h"}}, os.Getenv); err == nil {
		t.Error("--notify taken with backtest")
	}
}

func TestReportBacktest(t *testing.T) {
	res := []engine.Backtest{
		{Rule: "5xx>10%", Table: "alb_logs", From: "2026-12-14T10:00:00Z", To: "2026-12-14T12:59:46Z",
			Checks: 176, EverySeconds: 60, Unknown: 4, UnknownWhy: "too few requests", Fired: 2, FiringSeconds: 1500,
			Episodes: []engine.AlertEpisode{
				{Start: "2026-12-14T11:32:00Z", End: "2026-12-14T11:44:00Z", Seconds: 720, Value: "5xx 13.3%", Peak: "5xx 33.3%", Flaps: 1},
				{Start: "2026-12-14T12:47:00Z", Seconds: 780, Value: "5xx 11.0%", Peak: "5xx 11.0%"},
			}},
		{Rule: "p99>2s", Table: "alb_logs", From: "2026-12-13T23:00:00Z", To: "2026-12-15T01:00:00Z",
			Checks: 1561, EverySeconds: 60, Worst: "p99 1.40 s", WorstAt: "2026-12-14T11:35:00Z", Note: "percentiles within 1%"},
		{Rule: "stale>20m", Table: "alb_logs", From: "2026-12-14T23:50:00Z", To: "2026-12-15T00:30:00Z", Checks: 40, EverySeconds: 60, Fired: 1, FiringSeconds: 600,
			Episodes: []engine.AlertEpisode{{Start: "2026-12-14T23:55:00Z", End: "2026-12-15T00:05:00Z", Seconds: 600, Value: "no logs for 20 min", Peak: "no logs for 20 min"}}},
		{Rule: "5xx>2%", Table: "waf_logs", Error: "the logs replayed are shorter than its 5m window"},
	}
	var b strings.Builder
	if err := reportBacktest(&b, res, 5*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	want := "5xx>10% on alb_logs: would have fired twice in 3 h of logs, for 25 min in all (14% of the time)\n" +
		"  2026-12-14 11:32-11:44 UTC (12 min): 5xx 13.3%; at worst 5xx 33.3%; cleared and came back once\n" +
		"  2026-12-14 12:47 UTC, still firing at the end (13 min): 5xx 11.0%\n" +
		"  checked 176 times, once a minute; 2.3% of checks couldn't judge: too few requests\n" +
		"p99>2s on alb_logs: would not have fired in 26 h of logs; at worst p99 1.40 s (2026-12-14 11:35 UTC)\n" +
		"  checked 1,561 times, once a minute; percentiles within 1%\n" +
		"stale>20m on alb_logs: would have fired once in 40 min of logs, for 10 min in all (25% of the time)\n" +
		"  2026-12-14 23:55 UTC to 2026-12-15 00:05 UTC (10 min): no logs for 20 min\n" +
		"  checked 40 times, once a minute\n" +
		"5xx>2% on waf_logs: can't test: the logs replayed are shorter than its 5m window\n" +
		"An alert is resolved once clear for 5m (--alert-quiet); back sooner, it is the same alert.\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}

	// Only the newest are listed, and the rest counted.
	many := engine.Backtest{Rule: "5xx>1%", Table: "alb_logs", From: "2026-12-14T00:00:00Z", To: "2026-12-15T00:00:00Z", Checks: 1440, EverySeconds: 60, More: 5}
	for i := range backtestListed + 3 {
		s := time.Date(2026, 12, 14, i, 0, 0, 0, time.UTC)
		many.Episodes = append(many.Episodes, engine.AlertEpisode{Start: s.Format(time.RFC3339), End: s.Add(time.Minute).Format(time.RFC3339), Seconds: 60, Value: "5xx 2%", Peak: "5xx 2%"})
		many.Fired++
	}
	lines := backtestLines(many)
	if len(lines) != backtestListed+3 || !strings.HasPrefix(lines[1], "  2026-12-14 03:00-03:01 UTC") || lines[len(lines)-2] != "  … and 8 earlier" {
		t.Errorf("listed:\n%s", strings.Join(lines, "\n"))
	}

	// JSON has it all; exit code 2 once nothing could be replayed.
	b.Reset()
	err := reportBacktest(&b, res[3:], 0, true)
	var ce codeError
	if !errors.As(err, &ce) || ce.code != 2 {
		t.Errorf("all failed: %v", err)
	}
	var js struct {
		QuietSeconds float64 `json:"quiet_seconds"`
		Results      []engine.Backtest
	}
	if err := json.Unmarshal([]byte(b.String()), &js); err != nil || len(js.Results) != 1 || js.Results[0].Error == "" || js.QuietSeconds != 0 {
		t.Errorf("json %v %s", err, b.String())
	}
	b.Reset()
	if err := reportBacktest(&b, res, 0, false); err != nil || strings.Contains(b.String(), "--alert-quiet") {
		t.Errorf("quiet 0: %v\n%s", err, b.String())
	}
}

func TestNotifyTargets(t *testing.T) {
	env := map[string]string{"HOOK": "https://hooks.slack.com/services/T/B/secret"}
	getenv := func(k string) string { return env[k] }
	rules := alertFlags{}
	if err := rules.Set("5xx>2%"); err != nil {
		t.Fatal(err)
	}
	ts, err := notifyTargets(cli{follow: true, alerts: rules, notify: listFlag{"env:HOOK", "https://example.com/h"}}, getenv)
	if err != nil || len(ts) != 2 || ts[0].Label != "Slack (hooks.slack.com)" || ts[1].Label != "JSON (example.com)" {
		t.Errorf("%+v %v", ts, err)
	}
	// A digest alone is reason enough for a webhook.
	if ts, err := notifyTargets(cli{follow: true, digest: "09:00", notify: listFlag{"https://example.com/h"}}, getenv); err != nil || len(ts) != 1 {
		t.Errorf("digest: %+v %v", ts, err)
	}
	if ts, err := notifyTargets(cli{follow: true, alerts: rules}, getenv); ts != nil || err != nil {
		t.Errorf("none: %v %v", ts, err)
	}
	for _, c := range []cli{
		{follow: true, notify: listFlag{"https://example.com/h"}},               // no rules
		{check: true, alerts: rules, notify: listFlag{"https://example.com/h"}}, // check
		{follow: true, alerts: rules, notify: listFlag{"http://example.com/h"}}, // not https
	} {
		if _, err := notifyTargets(c, getenv); err == nil {
			t.Errorf("%+v: accepted", c)
		}
	}
	var l listFlag
	if l.Set("  ") == nil {
		t.Error("empty --notify accepted")
	}

	// PagerDuty and Opsgenie take alerts, not the digest.
	env["PD"] = "0123456789abcdef0123456789abcdef"
	if _, err := notifyTargets(cli{follow: true, alerts: rules, digest: "09:00", notify: listFlag{"pagerduty:env:PD"}}, getenv); err == nil ||
		!strings.Contains(err.Error(), "alerts only") {
		t.Errorf("digest to PagerDuty alone: %v", err)
	}
	ts, err = notifyTargets(cli{follow: true, alerts: rules, digest: "09:00", notify: listFlag{"pagerduty:env:PD", "env:HOOK"}}, getenv)
	if err != nil || len(ts) != 2 {
		t.Fatalf("%+v %v", ts, err)
	}
	for _, c := range []struct {
		alerts, digest bool
		want           string
	}{
		{true, true, "Sending alerts and the daily digest to Slack (hooks.slack.com); alerts only to PagerDuty (events.pagerduty.com)."},
		{true, false, "Sending alerts to PagerDuty (events.pagerduty.com), Slack (hooks.slack.com)."},
		{false, true, "Sending the daily digest to Slack (hooks.slack.com)."},
	} {
		if got := sendingTo(ts, c.alerts, c.digest); got != c.want {
			t.Errorf("%v %v: %q, want %q", c.alerts, c.digest, got, c.want)
		}
	}
}

func TestAlertMessage(t *testing.T) {
	start := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	a := engine.AlertChange{Alert: engine.Alert{Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 0.2%", Peak: "5xx 7.0%", Causes: []string{"a", "b"}},
		Message: "Resolved 5xx>2% after 12 min: …", Started: start, Lasted: 12 * time.Minute}
	m := alertMessage(a, "s3://b/p", start.Add(12*time.Minute))
	if m.State != "resolved" || m.Peak != "5xx 7.0%" || m.Lasted != 12*time.Minute || m.Source != "s3://b/p" || !m.Since.Equal(start) || len(m.Causes) != 2 {
		t.Errorf("%+v", m)
	}
	a.Firing = true
	if m := alertMessage(a, "", start); m.State != "firing" {
		t.Errorf("%+v", m)
	}
}

func TestSLOFlags(t *testing.T) {
	var s sloFlags
	if err := s.Set("availability=99.9%, latency=p95<500ms/7d"); err != nil || len(s) != 2 || s.String() != "availability=99.9%/30d,latency=p95<500ms/7d" {
		t.Errorf("%v %q", err, s.String())
	}
	if s.Set("availability=100%") == nil {
		t.Error("100% accepted")
	}
	// check takes objectives alone.
	if err := checkCheck(cli{check: true, slos: s}); err != nil {
		t.Error(err)
	}
	if _, err := notifyTargets(cli{follow: true, slos: s, notify: listFlag{"https://example.com/h"}}, os.Getenv); err != nil {
		t.Error(err)
	}
}

func TestBudgetText(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	for _, c := range []struct {
		st   engine.SLOStatus
		want string
	}{
		{engine.SLOStatus{SLO: engine.SLO{PeriodDays: 30}, Unit: "requests", Requests: 5790, Good: f(99.48), BudgetLeft: f(-418), CoveredSeconds: 2 * 86400, State: "fast burn"},
			"99.48% good of 5790 requests; error budget spent (518% of it used), from 2.0 days of logs; fast burn"},
		{engine.SLOStatus{SLO: engine.SLO{PeriodDays: 7}, Unit: "requests", Requests: 100000, Good: f(99.9549), BudgetLeft: f(54.9), CoveredSeconds: 7 * 86400, State: "ok"},
			"99.95% good of 100000 requests; 54% of the error budget left"},
		{engine.SLOStatus{SLO: engine.SLO{PeriodDays: 30}, Unit: "requests", Requests: 100000, Good: f(99.9951), BudgetLeft: f(51), CoveredSeconds: 30 * 86400, State: "ok"},
			"99.995% good of 100000 requests; 51% of the error budget left"},
		{engine.SLOStatus{SLO: engine.SLO{PeriodDays: 30}, Unit: "requests", Requests: 10, Good: f(99.9), BudgetLeft: f(0.4), CoveredSeconds: 30 * 86400, State: "ok"},
			"99.90% good of 10 requests; under 1% of the error budget left"},
		{engine.SLOStatus{SLO: engine.SLO{PeriodDays: 30}, Unit: "connections"}, "no connections to judge"},
	} {
		if got := budgetText(c.st); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}

// TestHidePathsFlag: which file --hide-paths reads, and that a run asked to
// hide paths never goes on without the patterns.
func TestHidePathsFlag(t *testing.T) {
	home, cache := t.TempDir(), t.TempDir()
	for _, v := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(v, home)
	}
	t.Setenv("LOCAL_ATHENA_CONTAINER", "")
	def := hidepaths.DefaultPath()
	file := filepath.Join(home, "phi.txt")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := routes.Parse([]byte("/orders/{id}\n"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(env string, container bool, args ...string) (f *hidepaths.File, said string, err error) {
		t.Helper()
		if container {
			t.Setenv("LOCAL_ATHENA_CONTAINER", "1")
			defer t.Setenv("LOCAL_ATHENA_CONTAINER", "")
		}
		c, fs := newFlags()
		if _, err := parseArgs(fs, append(args, "--cache-dir", cache)); err != nil {
			t.Fatal(err)
		}
		if err := c.fromEnv(fs, func(k string) string {
			if k == "LOCAL_ATHENA_HIDE_PATHS" {
				return env
			}
			return ""
		}); err != nil {
			t.Fatal(err)
		}
		said = stderrOf(t, func() { f, err = c.openHide(rs, nil) })
		return f, said, err
	}

	// Nothing set up: the default file, which Hide… makes.
	if f, said, err := open("", false); err != nil || f.Path() != def || f.Rules().Active() || said != "" {
		t.Errorf("nothing set up: %v %q %v", f, said, err)
	}
	write(def, "/a/*\n/b/*\n")
	if f, said, err := open("", false); err != nil || f.Rules().Len() != 2 || said != "Hiding what 2 patterns match, from "+def+"\n" {
		t.Errorf("the default file: %v %q %v", f, said, err)
	}
	// Named, on the command line or in the environment.
	if _, _, err := open("", false, "--hide-paths", file); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("a file that isn't there: %v", err)
	}
	if _, said, err := open(file, false); err != nil || !strings.HasPrefix(said, "Hiding nothing: ") {
		t.Errorf("a file in the environment that isn't there: %q %v", said, err)
	}
	write(file, "strict\n/orders/*\n")
	for _, how := range []struct {
		env  string
		args []string
	}{{"", []string{"--hide-paths", file}}, {file, nil}, {"off", []string{"--hide-paths", file}}} {
		if f, said, err := open(how.env, false, how.args...); err != nil || f.Path() != file || !strings.HasPrefix(said, "Hiding every path that --routes doesn't name, and what 1 pattern matches,") {
			t.Errorf("%v: %v %q %v", how, f, said, err)
		}
	}
	// A file with a mistake in it stops the run.
	write(file, "patients\n")
	if _, _, err := open(file, false); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("a mistake: %v", err)
	}
	// Off is off only when it says so.
	if f, said, err := open("", false, "--hide-paths", "OFF"); f != nil || said != "" || err != nil {
		t.Errorf("off: %v %q %v", f, said, err)
	}
	if _, _, err := open("", false, "--hide-paths", ""); err == nil {
		t.Error("a blank --hide-paths was taken for something")
	}
	// A container keeps its cache folder alone, so the file is there.
	inCache := filepath.Join(cache, "hide-paths.txt")
	if f, said, err := open("", true); err != nil || f.Path() != inCache || said != "" {
		t.Errorf("in a container: %v %q %v", f, said, err)
	}
	write(inCache, "/c/*\n")
	if f, _, err := open("", true); err != nil || f.Rules().Len() != 1 {
		t.Errorf("in a container: %v %v", f, err)
	}
}

func TestSavedQueriesFlag(t *testing.T) {
	for _, v := range []string{"", " ", "off", "OFF"} {
		if st, err := openSaved(v, t.TempDir(), "", nil); st != nil || err != nil {
			t.Errorf("--queries %q = %v, %v; want off", v, st, err)
		}
	}
	st, err := openSaved("team/queries", t.TempDir(), "", nil)
	if err != nil || !filepath.IsAbs(st.Dir()) || !strings.HasSuffix(st.Dir(), filepath.Join("team", "queries")) {
		t.Fatalf("--queries team/queries = %v, %v", st, err)
	}
}

func TestCheckExport(t *testing.T) {
	ok := cli{export: true, exportTo: "out", compression: "snappy"}
	if err := checkExport(ok); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*cli){
		"no --to":     func(c *cli) { c.exportTo = " " },
		"s3 --to":     func(c *cli) { c.exportTo = "s3://bucket/x" },
		"compression": func(c *cli) { c.compression = "lz4" },
		"follow":      func(c *cli) { c.follow = true },
		"-e":          func(c *cli) { c.execute = "select 1" },
		"alert":       func(c *cli) { c.alerts.Set("5xx>1%") },
		"notify":      func(c *cli) { c.notify = listFlag{"https://example.com/x"} },
		"digest":      func(c *cli) { c.digest = "09:00" },
	}
	for name, f := range bad {
		c := ok
		f(&c)
		if err := checkExport(c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1234: "-1,234"} {
		if got := humanInt(n); got != want {
			t.Errorf("humanInt(%d) = %q, want %q", n, got, want)
		}
	}
	// --overwrite never comes from the environment.
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	var c cli
	c.exportFlags(fs)
	if err := c.fromEnv(fs, func(k string) string {
		return map[string]string{"LOCAL_ATHENA_OVERWRITE": "true", "LOCAL_ATHENA_TO": "d"}[k]
	}); err != nil {
		t.Fatal(err)
	}
	if c.overwrite || c.exportTo != "d" {
		t.Fatalf("from the environment: overwrite %v, to %q", c.overwrite, c.exportTo)
	}
}

func TestCacheAge(t *testing.T) {
	for in, want := range map[string]time.Duration{"off": 0, "0": 0, "": 0, "OFF": 0, "30d": 30 * 24 * time.Hour, "36h": 36 * time.Hour, "1h": time.Hour, "1h30m": 90 * time.Minute} {
		if got, err := parseCacheAge(in); err != nil || got != want {
			t.Errorf("parseCacheAge(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"5m", "-1d", "x", "30days", "1.5d", "99999d"} {
		if got, err := parseCacheAge(in); err == nil {
			t.Errorf("parseCacheAge(%q) = %v, want an error", in, got)
		}
	}
	for d, want := range map[time.Duration]string{24 * time.Hour: "1 day", 30 * 24 * time.Hour: "30 days", 36 * time.Hour: "36 hours", 90 * time.Minute: "1h30m0s"} {
		if got := humanDuration(d); got != want {
			t.Errorf("humanDuration(%v) = %q, want %q", d, got, want)
		}
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for ago, want := range map[time.Duration]string{time.Minute: "in the last hour", 5 * time.Hour: "5 hours ago", 30 * time.Hour: "yesterday", 40 * 24 * time.Hour: "40 days ago"} {
		if got := usedAgo(now.Add(-ago), now); got != want {
			t.Errorf("usedAgo(%v) = %q, want %q", ago, got, want)
		}
	}
}

func TestListCache(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "db", "logs-abc.duckdb")
	os.MkdirAll(filepath.Dir(db), 0o700)
	os.WriteFile(db, make([]byte, 2048), 0o600)
	var b strings.Builder
	if err := listCache(&b, dir, 30*24*time.Hour, time.Now().Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "logs-abc.duckdb  (goes at the next start)") || !strings.Contains(out, "1 entry. What no run uses for 30 days") {
		t.Fatalf("list:\n%s", out)
	}
}

func TestRedirectFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	url := "http://127.0.0.1:8642/#token=abc_DEF-123"
	f, err := redirectFile(url, dir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(f) != dir || !strings.HasSuffix(f, ".html") {
		t.Fatalf("file %s", f)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `content="0;url=`+url+`"`) {
		t.Fatalf("no redirect to %s in:\n%s", url, b)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(f)
		dst, _ := os.Stat(dir)
		if st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
			t.Fatalf("modes %v %v", st.Mode(), dst.Mode())
		}
	}
	// A URL is escaped, not trusted, in the page.
	f2, err := redirectFile(`http://x/"><script>`, dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(f2)
	if strings.Contains(string(b), "<script>") {
		t.Fatalf("unescaped: %s", b)
	}
}

func TestSourcesKey(t *testing.T) {
	if got, want := sourcesKey([]string{"./logs"}), sourceKey("./logs"); got != want {
		t.Errorf("one source: %s, want its own key %s", got, want)
	}
	a := sourcesKey([]string{"./east", "s3://b/AWSLogs/1/"})
	b := sourcesKey([]string{"s3://b/AWSLogs/1/", "./east"})
	if a != b || !strings.Contains(a, "-and-1-more-") || a == sourcesKey([]string{"./east", "s3://b/AWSLogs/2/"}) {
		t.Errorf("%s, %s", a, b)
	}
	got, err := parseSourceSpecs([]string{"./logs", "logs", "s3://b/p/", "s3://b/p/", "../x"})
	if err != nil || specsText(got) != "./logs s3://b/p/ ../x" {
		t.Errorf("%v %v", got, err)
	}
	if _, err := parseSourceSpecs([]string{"./logs", " "}); err == nil {
		t.Error("an empty source was taken")
	}

	// Log groups: never taken for a path, and named by the group (or
	// cloudwatch, for every group).
	got, err = parseSourceSpecs([]string{"cloudwatch:/aws/lambda/x", "cloudwatch:/aws/lambda/x", "cloudwatch:/aws/lambda/*"})
	if err != nil || len(got) != 2 {
		t.Errorf("%v %v", got, err)
	}
	if id := sourceIdentity("cloudwatch:/aws/lambda/x"); id != "cloudwatch:/aws/lambda/x" {
		t.Errorf("identity: %s", id)
	}
	for src, want := range map[string]string{
		"cloudwatch://123456789012/us-east-1//aws/lambda/checkout": "checkout-",
		"cloudwatch://123456789012/us-east-1/aws-waf-logs-*":       "aws-waf-logs-",
		"cloudwatch://123456789012/us-east-1/*":                    "cloudwatch-",
	} {
		if k := sourceKey(src); !strings.HasPrefix(k, want) || len(k) != len(want)+10 {
			t.Errorf("sourceKey(%s) = %s", src, k)
		}
	}
	if sourceKey("cloudwatch://1/us-east-1/vpc") == sourceKey("cloudwatch://2/us-east-1/vpc") {
		t.Error("the same group in two accounts shares a cache")
	}
}

func TestCheckAsk(t *testing.T) {
	for _, c := range []cli{{ask: true}, {ask: true, follow: true}, {check: true}, {repl: true}} {
		if err := checkAsk(c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for name, c := range map[string]cli{
		"check":  {ask: true, check: true},
		"export": {ask: true, export: true},
		"-e":     {ask: true, execute: "SELECT 1"},
		"repl":   {ask: true, repl: true},
	} {
		if checkAsk(c) == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseRollups(t *testing.T) {
	for in, want := range map[string]int64{"auto": 0, "": 0, "ON": 1, "off": -1} {
		if got, err := parseRollups(in); err != nil || got != want {
			t.Errorf("%q: %d, %v", in, got, err)
		}
	}
	if _, err := parseRollups("5m"); err == nil {
		t.Error("5m taken")
	}
}

func TestPrintFlags(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.Bool("follow", false, "keep checking")
	fs.Bool("v", false, "log requests")
	fs.String("e", "", "run SQL")
	fs.String("cache-max-age", "30d", "remove what is older than an `age`")
	var b strings.Builder
	fs.SetOutput(&b)
	printFlags(fs)
	want := "  --cache-max-age age\n    \tremove what is older than an age (default \"30d\")\n" +
		"  -e string\n    \trun SQL\n" +
		"  --follow\n    \tkeep checking\n" +
		"  -v\tlog requests\n"
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}

	// The real flags: two dashes before every long name, and none that
	// takes no value shows one.
	fs = flag.NewFlagSet("local-athena", flag.ContinueOnError)
	var c cli
	c.flags(fs)
	b.Reset()
	fs.SetOutput(&b)
	printFlags(fs)
	out := b.String()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "  -") && !strings.HasPrefix(line, "  --") && !strings.HasPrefix(line, "  -e ") && !strings.HasPrefix(line, "  -v\t") {
			t.Errorf("one dash: %q", line)
		}
	}
	for _, f := range []string{"ask", "follow", "lazy", "rebuild"} {
		if !strings.Contains(out, "\n  --"+f+"\n") {
			t.Errorf("--%s shows a value:\n%s", f, out)
		}
	}
	if !strings.Contains(out, "\n  --cache-max-age age\n") {
		t.Errorf("--cache-max-age:\n%s", out)
	}
}

func TestRedactAndCostFlags(t *testing.T) {
	ok := cli{athenaPrice: engine.DefaultAthenaPrice}
	for _, c := range []cli{
		ok,
		{redact: true, execute: "SELECT 1", athenaPrice: 5},
		{redact: true, repl: true, athenaPrice: 5},
		{redact: true, export: true, athenaPrice: 6.25},
		{athenaPrice: 1000},
		{athenaPrice: 5, rtSampling: 1}, {athenaPrice: 5, rtSampling: 100},
	} {
		if err := checkRedactAndCost(c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, c := range []cli{
		{redact: true, athenaPrice: 5},
		{redact: true, check: true, athenaPrice: 5},
		{redact: true, suggest: true, athenaPrice: 5},
		{athenaPrice: 0}, {athenaPrice: -1}, {athenaPrice: 1001}, {athenaPrice: math.NaN()}, {athenaPrice: math.Inf(1)},
		{athenaPrice: 5, rtSampling: -1}, {athenaPrice: 5, rtSampling: 101},
	} {
		if err := checkRedactAndCost(c); err == nil {
			t.Errorf("%+v: want an error", c)
		}
	}
}

func TestKeepFlag(t *testing.T) {
	const day = 24 * time.Hour
	for in, want := range map[string]keepSpec{
		"": {}, "off": {}, "0": {},
		"14d": {Age: 14 * day}, "36h": {Age: 36 * time.Hour}, "1h": {Age: time.Hour},
		"20GB": {Bytes: 20 << 30}, "20gib": {Bytes: 20 << 30}, "500 MB": {Bytes: 500 << 20},
		"1.5TB": {Bytes: 3 << 39}, "100MB": {Bytes: 100 << 20}, "102400KB": {Bytes: 100 << 20},
		"14d,20GB": {Age: 14 * day, Bytes: 20 << 30}, " 20GB , 14d ": {Age: 14 * day, Bytes: 20 << 30},
	} {
		if got, err := parseKeep(in); err != nil || got != want {
			t.Errorf("parseKeep(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"30m", "-1d", "x", "1.5d", "20G", "20B", "99MB", "-1GB", "1.2.3GB", "GB", "1e3GB",
		"2000TB", "14d,7d", "1GB,2GB", "14d,20GB,1h", "14d,", "20GB,off",
	} {
		if got, err := parseKeep(in); err == nil {
			t.Errorf("parseKeep(%q) = %+v, want an error", in, got)
		}
	}
	st := engine.LoadStats{KeptFrom: "2026-12-06 14:00:00", RowsDropped: 1234567, CopiesDeleted: 3, CopyBytesDeleted: 5 << 20}
	if got, want := keptLine(st, keepSpec{Age: 14 * day}), "Keeping 14 days (--keep): logs from 2026-12-06 14:00 UTC on; 1,234,567 older rows dropped, 3 older S3 downloads deleted (5.0 MB)"; got != want {
		t.Errorf("keptLine:\n got %q\nwant %q", got, want)
	}
	st.KeptBytes = 19<<30 + 600<<20
	if got, want := keptLine(st, keepSpec{Age: 14 * day, Bytes: 20 << 30}), "Keeping 14 days, at most 20 GB (--keep): logs from 2026-12-06 14:00 UTC on, about 19.6 GB; 1,234,567 older rows dropped, 3 older S3 downloads deleted (5.0 MB)"; got != want {
		t.Errorf("keptLine with a size:\n got %q\nwant %q", got, want)
	}
	over := engine.LoadStats{KeptFrom: "2026-12-06 14:00:00", KeptBytes: 30 << 30, KeepOver: true}
	if got, want := keptLine(over, keepSpec{Bytes: 20 << 30}), "Keeping at most 20 GB (--keep): logs from 2026-12-06 14:00 UTC on, about 30 GB; the newest hour alone takes more than 20 GB, and is kept"; got != want {
		t.Errorf("keptLine over:\n got %q\nwant %q", got, want)
	}
	fits := engine.LoadStats{KeptBytes: 3 << 30}
	if got, want := keptLine(fits, keepSpec{Bytes: 20 << 30}), "Keeping at most 20 GB (--keep): all of the logs fit, about 3 GB"; got != want {
		t.Errorf("keptLine, all fit:\n got %q\nwant %q", got, want)
	}
	if got := keptLine(engine.LoadStats{}, keepSpec{Age: time.Hour}); got != "" {
		t.Errorf("keptLine without --keep: %q", got)
	}
}

func TestCheckKeepPreview(t *testing.T) {
	keep := keepSpec{Age: 14 * 24 * time.Hour}
	for _, c := range []struct {
		c    cli
		keep keepSpec
		ok   bool
	}{
		{cli{}, keepSpec{}, true},
		{cli{keepPreview: true}, keep, true},
		{cli{keepPreview: true}, keepSpec{}, false},
		{cli{keepPreview: true, follow: true}, keep, false},
		{cli{keepPreview: true, execute: "select 1"}, keep, false},
		{cli{keepPreview: true, check: true}, keep, false},
		{cli{keepPreview: true, teamAddr: ":8443"}, keep, false},
		{cli{keepPreview: true, rebuild: true}, keep, false},
	} {
		if err := checkKeepPreview(c.c, c.keep); (err == nil) != c.ok {
			t.Errorf("%+v %v: %v", c.c, c.keep, err)
		}
	}
}

func TestReportKeepPreview(t *testing.T) {
	keep := keepSpec{Age: 72 * time.Hour, Bytes: 20 << 30}
	p := &engine.KeepPreview{
		AgeSeconds: int64(keep.Age / time.Second), Bytes: keep.Bytes,
		Newest: "2026-11-10 23:30:00.5", Cut: "2026-11-07 23:00:00", By: "age", AgeCut: "2026-11-07 23:00:00", From: "2026-11-06",
		Tables: []engine.KeepPreviewTable{
			{Table: "alb_logs", Rows: 252000, Drop: 175000, Oldest: "2026-11-01 00:30:00"},
			{Table: "waf_logs", Rows: 10, Drop: 0, Oldest: "2026-11-08 00:30:00"},
		},
		Rows: 252010, Drop: 175000, Copies: 5, CopyBytes: 5 << 20, Mirrors: true,
		SizeNow: 3 << 30, SizeKept: 1 << 30, KeptFrom: "2026-11-01 00:00:00",
	}
	var b strings.Builder
	if err := reportKeepPreview(&b, p, keep, false); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"--keep 3 days, at most 20 GB, previewed (nothing was deleted):",
		"from 2026-11-07 23:00 UTC on (the age cuts there), counted back from the newest log, 2026-11-10 23:30 UTC.",
		"alb_logs  175,000 of 252,000 rows would go; oldest now 2026-11-01 00:30",
		"waf_logs  0 of 10 rows would go\n",
		"In all, 175,000 of 252,010 rows would go.",
		"5 S3 downloads (5 MB) from before 2026-11-06 would be deleted, and not downloaded again.",
		"About 1 GB of the 3 GB the logs take now would be kept.",
		"An earlier --keep cut these logs at 2026-11-01 00:00 UTC: what it cut is not counted.",
		"Files in your own folders are never deleted",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}

	// Nothing to cut, and a cut before an earlier one.
	b.Reset()
	_ = reportKeepPreview(&b, &engine.KeepPreview{Rows: 5, SizeNow: 1 << 20, Bytes: 1 << 30}, keepSpec{Bytes: 1 << 30}, false)
	if !strings.Contains(b.String(), "It would cut nothing: every log here is within it (about 1 MB of 1 GB).") {
		t.Errorf("nothing to cut:\n%s", b.String())
	}
	b.Reset()
	_ = reportKeepPreview(&b, &engine.KeepPreview{Rows: 5, Cut: "2026-10-01 00:00:00", By: "age", Newest: "2026-11-01 00:00:00", KeptFrom: "2026-10-20 00:00:00", Tables: []engine.KeepPreviewTable{{Table: "alb_logs", Rows: 5}}}, keepSpec{Age: 31 * 24 * time.Hour}, false)
	if s := b.String(); !strings.Contains(s, "it would delete nothing") || !strings.Contains(s, "would import again what it cut") || strings.Contains(s, "rows would go") {
		t.Errorf("a longer keep:\n%s", s)
	}

	b.Reset()
	if err := reportKeepPreview(&b, p, keep, true); err != nil {
		t.Fatal(err)
	}
	var back engine.KeepPreview
	if err := json.Unmarshal([]byte(b.String()), &back); err != nil || back.Drop != p.Drop || back.Copies != 5 {
		t.Errorf("json: %v %+v", err, back)
	}
}

func specsText(specs []sourceSpec) string {
	var l []string
	for _, sp := range specs {
		l = append(l, sp.String())
	}
	return strings.Join(l, " ")
}

func TestParseSourceSpec(t *testing.T) {
	for in, want := range map[string]sourceSpec{
		"./logs":                       {Source: "./logs"},
		"./odd?name":                   {Source: "./odd?name"}, // a local path keeps its ?
		"s3://b/AWSLogs/111111111111/": {Source: "s3://b/AWSLogs/111111111111/"},
		"s3://b/AWSLogs/111111111111/?profile=prod":                                            {Source: "s3://b/AWSLogs/111111111111/", Profile: "prod"},
		"s3://b/p/?profile=AdministratorAccess-123456789012&region=eu-west-1":                  {Source: "s3://b/p/", Profile: "AdministratorAccess-123456789012", Region: "eu-west-1"},
		"cloudwatch:/aws/lambda/*?label=prod-lambda&profile=prod&region=us-gov-west-1":         {Source: "cloudwatch:/aws/lambda/*", Profile: "prod", Region: "us-gov-west-1", Label: "prod-lambda"},
		"cloudwatch:waf#1?label=prod/waf":                                                      {Source: "cloudwatch:waf#1", Label: "prod/waf"},
		"s3://b/p/?role=arn:aws:iam::111111111111:role/logs/LogReader&label=prod":              {Source: "s3://b/p/", Role: "arn:aws:iam::111111111111:role/logs/LogReader", Label: "prod"},
		"s3://b/p/?queue=https://sqs.us-east-1.amazonaws.com/111111111111/alb-logs&label=prod": {Source: "s3://b/p/", Queue: "https://sqs.us-east-1.amazonaws.com/111111111111/alb-logs", Label: "prod"},
		"cloudwatch:/aws/x?profile=base&role=arn:aws:iam::222222222222:role/Read=Only":         {Source: "cloudwatch:/aws/x", Profile: "base", Role: "arn:aws:iam::222222222222:role/Read=Only"},
	} {
		got, err := parseSourceSpec(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{
		"s3://b/p/?",
		"s3://b/p/?profile",
		"s3://b/p/?profile=",
		"s3://b/p/?=prod",
		"s3://b/p/?profile=a&profile=b",
		"s3://b/p/?Profile=prod",
		"s3://b/p/?role=arn:aws:iam::1:role/x",
		"s3://b/p/?profile=pr od",
		"s3://b/p/?profile=prod%0a",
		"s3://b/p/?profile=" + strings.Repeat("p", 129),
		"s3://b/p/?region=US-EAST-1",
		"s3://b/p/?region=us-east-1;x",
		"s3://b/p/?label=-x",
		"s3://b/p/?label=a b",
		"s3://b/p/?label=" + strings.Repeat("l", 65),
		"s3://b/p/?label=\x1b[31m",
		"cloudwatch:/aws/x?profile=a&",
		"s3://b/p/?role=LogReader",
		"s3://b/p/?role=arn:aws:iam::111111111111:user/bob",
		"s3://b/p/?role=arn:aws:iam::111111111111:role/a&b=c",
		"cloudwatch:/aws/x?queue=https://sqs.us-east-1.amazonaws.com/111111111111/q",
		"s3://b/p/?queue=https://evil.example/111111111111/q",
		"s3://b/p/?queue=http://sqs.us-east-1.amazonaws.com/111111111111/q",
	} {
		if sp, err := parseSourceSpec(in); err == nil {
			t.Errorf("%q taken: %+v", in, sp)
		}
	}
	sp, _ := parseSourceSpec("cloudwatch:/aws/x?region=us-east-1&label=x&role=arn:aws:iam::111111111111:role/R&profile=p")
	if sp.String() != "cloudwatch:/aws/x?profile=p&role=arn:aws:iam::111111111111:role/R&region=us-east-1&label=x" {
		t.Errorf("String: %s", sp)
	}
	if w := asWho(sp); w != " as profile p, role arn:aws:iam::111111111111:role/R" {
		t.Errorf("asWho: %q", w)
	}
	if w := asWho(sourceSpec{Source: "s3://b/"}); w != "" {
		t.Errorf("asWho with nothing: %q", w)
	}

	// The same source twice: once is enough, but with other options it is
	// refused, unless it is log groups, which other credentials or another
	// region may make other groups.
	got, err := parseSourceSpecs([]string{"s3://b/p/?profile=a", "s3://b/p/?profile=a", "./logs", "logs"})
	if err != nil || specsText(got) != "s3://b/p/?profile=a ./logs" {
		t.Errorf("%v %v", got, err)
	}
	for _, in := range [][]string{
		{"s3://b/p/?profile=a", "s3://b/p/?profile=b"},
		{"s3://b/p/?profile=a", "s3://b/p/"},
		{"s3://b/p/?label=a", "s3://b/p/?label=b"},
		{"cloudwatch:/aws/x?profile=a&label=x", "cloudwatch:/aws/x?profile=a&label=y"},
		{"s3://b/p/?role=arn:aws:iam::111111111111:role/A", "s3://b/p/?role=arn:aws:iam::111111111111:role/B"},
		{"s3://b/p/?queue=https://sqs.us-east-1.amazonaws.com/111111111111/a", "s3://b/p/"},
	} {
		if _, err := parseSourceSpecs(in); err == nil {
			t.Errorf("%v taken", in)
		}
	}
	got, err = parseSourceSpecs([]string{"cloudwatch:/aws/x?profile=staging", "cloudwatch:/aws/x?profile=prod", "cloudwatch:/aws/x?profile=prod&region=eu-west-1",
		"cloudwatch:/aws/x?role=arn:aws:iam::333333333333:role/R"})
	if err != nil || len(got) != 4 {
		t.Errorf("one group name in several accounts: %v %v", got, err)
	}
}

func TestReadSourcesFile(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "sources.txt")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	got, err := readSourcesFile(write("\ufeff# Every account's load balancers\n" +
		"s3://my-alb-logs/AWSLogs/111111111111/?profile=prod&label=prod\r\n" +
		"\n   \n" +
		"  s3://my-alb-logs/AWSLogs/222222222222/?profile=staging  \n" +
		"cloudwatch:waf#1\n" +
		"   # indented comment\n" +
		"./logs"))
	want := []string{"s3://my-alb-logs/AWSLogs/111111111111/?profile=prod&label=prod", "s3://my-alb-logs/AWSLogs/222222222222/?profile=staging", "cloudwatch:waf#1", "./logs"}
	if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%q %v", got, err)
	}
	for name, body := range map[string]string{
		"empty":     "# nothing\n\n",
		"flag":      "./logs\n--since 1d\n",
		"control":   "./lo\x1bgs\n",
		"long line": strings.Repeat("a", maxSourceLine+1),
		"too many":  strings.Repeat("./logs\n", maxSources+1),
	} {
		if got, err := readSourcesFile(write(body)); err == nil {
			t.Errorf("%s: taken: %q", name, got)
		}
	}
	if _, err := readSourcesFile(dir); err == nil {
		t.Error("a folder was taken")
	}
	if _, err := readSourcesFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file was taken")
	}
	big := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(big, make([]byte, maxSourcesFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSourcesFile(big); err == nil {
		t.Error("a file over 1 MB was taken")
	}
}
