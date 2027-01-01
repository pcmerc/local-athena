package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

func TestParseUnhiddenRule(t *testing.T) {
	for in, want := range map[string]AlertRule{
		"unhidden":       {Text: "unhidden", Metric: "unhidden", Above: true, Window: 15 * time.Minute},
		" Unhidden /15m": {Text: "unhidden", Metric: "unhidden", Above: true, Window: 15 * time.Minute},
		"unhidden / 1H":  {Text: "unhidden/1h", Metric: "unhidden", Above: true, Window: time.Hour},
	} {
		if got, err := ParseAlertRule(in); err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
	}
	for in, why := range map[string]string{
		"unhidden/0m":                  "from 1m to 24h",
		"unhidden/25h":                 "from 1m to 24h",
		"unhidden>1":                   "unhidden for what looks like",
		"/patients unhidden":           "leave the route out",
		"group=app/a/1 unhidden":       "leave group=app/a/1 out",
		"cloudwatch unhidden":          "takes no kind of log",
		"cloudwatch group=/x unhidden": "takes no kind of log",
	} {
		if r, err := ParseAlertRule(in); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: %+v, %v; want %s", in, r, err, why)
		}
	}
}

// planted is what the logs of these tests have of a made-up patient's.
var planted = []string{"Zelda", "Quimby", "QUIMBY", "example.org", "44718", "1971-03", "0142", "/55"}

// clock is what a printed time has after its seconds: any digits, so those of
// a planted number now and then.
var clock = regexp.MustCompile(`(:\d\d:\d\d)\.\d+| m=[+-]\d+\.\d+`)

func noneTold(t *testing.T, what, s string) {
	t.Helper()
	s = clock.ReplaceAllString(s, "$1")
	for _, p := range planted {
		if strings.Contains(s, p) {
			t.Errorf("%s has %s: %s", what, p, s)
		}
	}
}

func TestUnhiddenAlert(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	day := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	n := 0
	log := func(events ...string) {
		n++
		writeGz(t, filepath.Join(dir, "2026/12/10", logformat.ChunkName(day, fmt.Sprintf("p%d", n), 1, logformat.CloudWatch)), events...)
	}
	at := func(min int, msg string) string {
		return cwEvent(t, day.Add(time.Duration(min)*time.Minute), "/ecs/app", "a", msg)
	}
	web := func(name string, lines ...string) { writeGz(t, filepath.Join(dir, "web", name+".log.gz"), lines...) }
	get := func(min int, path string) string {
		return fmt.Sprintf(`203.0.113.7 - - [10/Dec/2026:10:%02d:00 +0000] "GET %s HTTP/1.1" 200 12 "-" "curl/8"`, min, path)
	}
	log(at(1, "saved chart of zelda@example.org"), // long before the newest
		at(50, `{"level":"info","msg":"saved","patient":{"name":"Zelda Quimby","mrn":4471829}}`),
		at(51, `{"level":"info","msg":"saved","patient":{"name":"Zelda Quimby","mrn":4471829}}`),
		at(52, "Zelda Qorbin waved"), // may be anything
		at(53, "Zelda Quimby waved"), // two names there are
		at(55, "order 7 saved"))
	web("a", get(50, "/api/patients/55121"), get(51, "/api/patients/55122"), get(52, "/api/orders"), "a line about a call to 617-555-0142")

	r, err := ParseAlertRule("unhidden")
	if err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json"), AlertQuiet: 5 * time.Minute})
	reload := func() {
		t.Helper()
		e.opts.Alerts = nil
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = []AlertRule{r}
	}
	reload()
	if w := e.Unwatched(); len(w) != 0 {
		t.Errorf("not watched: %v", w)
	}
	now := day.Add(time.Hour)
	messages := func(cs []AlertChange) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Message+" | "+c.Detail)
			noneTold(t, "an alert", fmt.Sprintf("%+v", c))
		}
		return strings.Join(out, "\n")
	}
	want := `Alert unhidden: what looks like personal data isn't hidden: patients in paths (path, url; 2 lines), phone numbers (lines that couldn't be read; 1 line), in the newest 15 min of logs in web_logs | 2 kinds of it in the newest 15 min of logs
Alert unhidden: what looks like personal data isn't hidden: what is under patient, whole (fields, message; 2 lines), people's names, also in paths and joined, as Jane_Roe (message; 1 line), in the newest 15 min of logs in cloudwatch_logs | 2 kinds of it in the newest 15 min of logs`
	got := messages(e.checkAlerts(ctx, now))
	if got != want {
		t.Fatalf("first check:\n%s\nwant\n%s", got, want)
	}
	noneTold(t, "the events", fmt.Sprintf("%+v", e.Events(time.Time{}, time.Time{}, 0)))
	noneTold(t, "the state", fmt.Sprintf("%+v", e.Alerts()))

	// The same ones again are no news, and it is over; the message says
	// that they are still there.
	if cs := e.checkAlerts(ctx, now.Add(time.Minute)); len(cs) != 0 {
		t.Fatalf("second check: %s", messages(cs))
	}
	got = messages(e.checkAlerts(ctx, now.Add(7*time.Minute)))
	if want := "Resolved unhidden after 7 min: nothing new that looks like personal data (2 kinds of it in the newest 15 min of logs) in web_logs"; !strings.HasPrefix(got, want) {
		t.Errorf("resolved:\n%s\nwant\n%s", got, want)
	}

	// A new kind of it, in a line from before the newest that came late.
	log(at(45, "mail to zelda@example.org"), at(59, "order 8 saved"))
	reload()
	want = "Alert unhidden: what looks like personal data isn't hidden: e-mail addresses (message; 1 line), in the newest 19 min of logs in cloudwatch_logs | 3 kinds of it in the newest 19 min of logs"
	if got := messages(e.checkAlerts(ctx, now.Add(8*time.Minute))); got != want {
		t.Errorf("a late line:\n%s\nwant\n%s", got, want)
	}

	// Replayed, a check for every 15 minutes of logs.
	res, err := e.Backtest(ctx, []AlertRule{r}, BacktestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("tested on %+v", res)
	}
	noneTold(t, "the backtest", fmt.Sprintf("%+v", res))
	for _, b := range res {
		switch b.Table {
		case "web_logs":
			if b.Error != "" || b.Fired != 1 || b.Checks != 1 || b.Worst != "what looks like personal data isn't hidden: patients in paths (path, url; 2 lines)" {
				t.Errorf("web backtest: %+v", b)
			}
		case "cloudwatch_logs":
			// 10:00 has the address; 10:45 the patient, and the address again.
			if b.Error != "" || b.Fired != 2 || b.Checks != 4 || b.EverySeconds != 900 || !strings.HasPrefix(b.Episodes[0].Value, "what looks like personal data isn't hidden: e-mail addresses (message; 1 line)") ||
				b.WorstAt != "2026-12-10T11:00:00Z" {
				t.Errorf("cloudwatch backtest: %+v", b)
			}
		}
	}

	// With all of it hidden, nothing.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/**/patients/*", "field patient", "text {phone}", "text {email}", "names")})
	e.opts.Alerts = []AlertRule{r}
	if cs := e.checkAlerts(ctx, now); len(cs) != 0 {
		t.Errorf("hidden: %s", messages(cs))
	}
	if a := e.Alerts(); len(a) != 2 || a[0].Detail != "nothing that looks like it in the newest 15 min of logs" || a[0].Error != "" {
		t.Errorf("hidden: %+v", a)
	}
}

// Of more lines than there is time for, it looks at a part each time, and
// so at all of them in a few.
// Lines in a file of which none could be read have no time to go by: they
// are looked at when the file is new.
func TestUnhiddenAlertUnreadFile(t *testing.T) {
	ctx := context.Background()
	rules := func(s string) []AlertRule {
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		return []AlertRule{r}
	}
	const bad = "nothing to go by but a call to 617-555-0142"
	web := func(dir, name string, lines ...string) { writeGz(t, filepath.Join(dir, name+".log.gz"), lines...) }
	get := func(min int) string {
		return fmt.Sprintf(`203.0.113.7 - - [10/Dec/2026:10:%02d:00 +0000] "GET / HTTP/1.1" 200 12 "-" "curl/8"`, min)
	}
	reload := func(e *Engine, s string) {
		t.Helper()
		e.opts.Alerts = nil
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = rules(s)
	}
	tell := func(what, want string, cs []AlertChange) {
		t.Helper()
		got := ""
		for _, c := range cs {
			got += c.Message
			noneTold(t, what, fmt.Sprintf("%+v", c))
		}
		if got != want {
			t.Errorf("%s:\n%s\nwant\n%s", what, got, want)
		}
	}
	const want = "Alert unhidden: what looks like personal data isn't hidden: phone numbers (lines that couldn't be read; 1 line), in the newest 15 min of logs in web_logs"
	for _, c := range []struct {
		name, label string // of a folder of downloads: where they are from
		lazy        bool
	}{{"folder", "", false}, {"downloads", "s3://logs", false}, {"lazy", "", true}, {"lazy downloads", "s3://logs", true}} {
		t.Run(c.name, func(t *testing.T) {
			dir, lazy := t.TempDir(), c.lazy
			web(dir, "a", get(1), get(50))
			e := open(t, Options{Source: dir, SourceLabel: c.label, Lazy: lazy, Format: logformat.Web.Name})
			reload(e, "unhidden")
			now := time.Now().Truncate(time.Second).Add(201_421_803) // which has 0142 in it
			tell("before", "", e.checkAlerts(ctx, now))
			web(dir, "b", bad)
			reload(e, "unhidden")
			tell("a file with no line that can be read", want, e.checkAlerts(ctx, now.Add(time.Minute)))
			noneTold(t, "the state", fmt.Sprintf("%+v", e.Alerts()))
			res, err := e.Backtest(ctx, rules("unhidden"), BacktestOptions{})
			if err != nil || len(res) != 1 || res[0].Fired != 0 || !strings.Contains(res[0].Note, "without the lines that couldn't be read") {
				t.Errorf("backtest: %+v, %v", res, err)
			}
			if lazy {
				return
			}
			// Loaded long ago, and not looked at since: as old as other logs
			// from before the window.
			if _, err := e.db.ExecContext(ctx, "UPDATE "+filesTable+" SET loaded_at = loaded_at - INTERVAL 1 HOUR"); err != nil {
				t.Fatal(err)
			}
			e.alertState = nil
			tell("loaded an hour ago", "", e.checkAlerts(ctx, now.Add(2*time.Minute)))
			e.opts.Alerts = rules("unhidden/2h")
			tell("in two hours", strings.NewReplacer("unhidden:", "unhidden/2h:", "15 min", "2 h").Replace(want), e.checkAlerts(ctx, now.Add(3*time.Minute)))
		})
	}
	// Nothing else in the logs.
	dir := t.TempDir()
	web(dir, "a", bad)
	e := open(t, Options{Source: dir, Format: logformat.Web.Name, AlertQuiet: time.Hour, EventsPath: filepath.Join(t.TempDir(), "events.json")})
	reload(e, "unhidden")
	now := time.Now()
	tell("no line that can be read", want, e.checkAlerts(ctx, now))
	tell("again", "", e.checkAlerts(ctx, now.Add(time.Minute)))
	if ev := e.Events(time.Time{}, time.Time{}, 0); len(ev) != 1 || ev[0].Time != now.UTC().Truncate(time.Second).Format(time.RFC3339) {
		t.Errorf("events: %+v", ev)
	}
}

func TestUnhiddenAlertInParts(t *testing.T) {
	ctx := context.Background()
	defer func(n int64, d time.Duration) { findRows, findTime = n, d }(findRows, findTime)
	dir := t.TempDir()
	day := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var events []string
	for i := range 100 {
		msg := fmt.Sprintf("order %d saved", i)
		if i == 70 {
			msg = "mail to zelda@example.org"
		}
		events = append(events, cwEvent(t, day.Add(time.Duration(i)*time.Second), "/ecs/app", "a", msg))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10", logformat.ChunkName(day, "p1", 1, logformat.CloudWatch)), events...)
	r, _ := ParseAlertRule("unhidden")
	e := load(t, Options{Source: dir})
	e.opts.Alerts = []AlertRule{r}
	findRows = 25
	found := 0
	for i := range 4 {
		for _, c := range e.checkAlerts(ctx, day.Add(time.Duration(i)*time.Minute)) {
			if c.Firing {
				found++
			}
		}
		if a := e.Alerts()[0]; !strings.HasSuffix(a.Detail, " in the newest 15 min of logs, looking at one line in 4") || a.Error != "" {
			t.Errorf("check %d: %+v", i, a)
		}
	}
	if found != 1 {
		t.Errorf("found %d times in the four parts", found)
	}
	res, err := e.Backtest(ctx, []AlertRule{r}, BacktestOptions{})
	if err != nil || len(res) != 1 || !strings.HasSuffix(res[0].Note, "looking at one line in 4") {
		t.Errorf("backtest: %+v, %v", res, err)
	}

	// Seen whole, the same logs aren't looked through again.
	findRows = 1000
	e = load(t, Options{Source: dir, AlertQuiet: time.Hour})
	e.opts.Alerts = []AlertRule{r}
	if cs := e.checkAlerts(ctx, day); len(cs) != 1 || !cs[0].Firing {
		t.Fatalf("whole: %+v", cs)
	}
	findTime = 0 // over at once, also where the clock ticks coarsely
	e.checkAlerts(ctx, day.Add(time.Minute))
	if a := e.Alerts()[0]; a.Error != "" || !a.Firing || a.Detail != "1 kind of it in the newest 15 min of logs" {
		t.Errorf("the same logs: %+v", a)
	}
	// With no time at all it says so, and isn't quiet about it.
	e.statsMu.Lock()
	e.generation++
	e.statsMu.Unlock()
	e.checkAlerts(ctx, day.Add(2*time.Minute))
	if a := e.Alerts()[0]; a.Error != "looking for personal data in the newest logs took too long" || !a.Firing {
		t.Errorf("no time: %+v", a)
	}
}

// It watches logs that have no dashboard too, and views of files.
func TestUnhiddenAlertEveryLog(t *testing.T) {
	r, _ := ParseAlertRule("unhidden")
	for _, f := range logformat.All {
		if ts := (&tableSet{format: f}); !r.watches(ts) {
			t.Errorf("%s isn't watched", f.Name)
		}
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), `203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "GET /api/patients/55121 HTTP/1.1" 200 12 "-" "curl/8"`)
	e := load(t, Options{Source: dir, Lazy: true})
	e.opts.Alerts = []AlertRule{r}
	cs := e.checkAlerts(context.Background(), time.Now())
	if len(cs) != 1 || !strings.Contains(cs[0].Message, "patients in paths (path, url; 1 line)") {
		t.Errorf("%+v", cs)
	}
}
