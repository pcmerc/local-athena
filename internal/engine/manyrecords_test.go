package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// openedLogs are ten days of an office behind one address: who each opened how
// many records of which kind on day d, each record but once. The application's
// log goes on for more after the last login.
func openedLogs(t *testing.T, days int, more time.Duration, opened func(d int) map[string]map[string]int) string {
	t.Helper()
	browsers := map[string]string{"ana": winChrome, "bob": linuxFirefox, "cleo": iPhoneSafari, "dev": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0"}
	dir, l := t.TempDir(), &loginLines{t: t}
	for d := range days {
		start := time.Duration(d) * 24 * time.Hour
		var lines []string
		for user, kinds := range opened(d) {
			agent, ip := browsers[user], "203.0.113.5"
			if agent == "" { // the rest are at home, each at an address of their own
				agent, ip = winChrome, fmt.Sprintf("198.51.100.%d", len(user))
			}
			l.say(start, "INFO Login succeeded for user %s from %s %s", user, ip, agent)
			for kind, n := range kinds {
				for i := range n {
					// A number of its own for each day, and read twice.
					url := strings.ReplaceAll(kind, "{n}", fmt.Sprint(1000*(d+1)+i))
					for range 2 {
						lines = append(lines, sizedLine(loginAt.Add(start+time.Minute*time.Duration(1+3*i)), ip, agent, "10.0.0.1:80", url, 200, 500))
					}
				}
				lines = append(lines, sizedLine(loginAt.Add(start+time.Minute), ip, agent, "10.0.0.1:80", "/patients/999999", 404, 500),
					sizedLine(loginAt.Add(start+time.Minute), ip, agent, "10.0.0.1:80", "/patients?page=3", 200, 500))
			}
		}
		writeGz(t, filepath.Join(dir, "alb", fmt.Sprintf("%02d.log.gz", d)), lines...)
	}
	if more > 0 {
		l.say(time.Duration(days-1)*24*time.Hour+more, "INFO done")
	}
	l.write(dir, "20261210T10_p1_000001")
	return dir
}

func TestManyRecords(t *testing.T) {
	ctx := context.Background()
	const last = 9
	dir := openedLogs(t, last+1, 220*time.Minute, func(d int) map[string]map[string]int {
		who := map[string]map[string]int{
			"ana": {"/patients/{n}": 5 + d%3, "/patients/{n}/labs": 2},
			"bob": {"/patients/{n}": 40}, // who always opens many
			"dev": {"/patients/{n}": 12},
		}
		if d > last-3 {
			who["cleo"] = map[string]int{"/patients/{n}": 3} // new here
		}
		if d == last {
			who["ana"] = map[string]int{"/patients/{n}": 75, "/patients/{n}/labs": 20, "/charts/{n}": 50}
			who["bob"] = map[string]int{"/patients/{n}": 60, "/patients/{n}/labs": 45}
			who["cleo"] = map[string]int{"/patients/{n}": 90}
			who["dev"]["/patients/{n}"] = 32
		}
		return who
	})
	e := load(t, Options{Source: dir})
	cols := []string{"username", "day", "path", "records", "usual", "most_before"}
	// Bob's 60 are no more than half as many again as on a busy day, Dev's 32
	// less than three times the usual, Cleo is too new, and so are /charts.
	want := "ana | 2026-12-19 | /patients/{n} | 75 | 6 | 7\nbob | 2026-12-19 | /patients/{n}/labs | 45 | 0 | 0"
	if got := rowsText(t, panel(t, e, DashboardRequest{Table: "cloudwatch_logs", Last: -1}, "many_records"), cols...); got != want {
		t.Errorf("panel:\n%s\nwant\n%s", got, want)
	}
	hour := func(d int, from time.Duration) DashboardRequest {
		at := loginAt.AddDate(0, 0, d).Add(from)
		return DashboardRequest{Table: "cloudwatch_logs", From: at.Format(time.RFC3339), To: at.Add(time.Hour).Format(time.RFC3339)}
	}
	// A range shows the day it is on, if they opened any in it.
	if got := rowsText(t, panel(t, e, hour(last, 3*time.Hour), "many_records"), cols...); got != strings.Split(want, "\n")[0] {
		t.Errorf("later that day:\n%s", got)
	}
	if got := rowsText(t, panel(t, e, hour(last-1, 0), "many_records"), cols...); got != "" {
		t.Errorf("the day before:\n%s", got)
	}
	// A filter picks the users.
	req := DashboardRequest{Table: "cloudwatch_logs", Last: -1, Filter: DashboardFilter{Level: "INFO"}}
	if got := rowsText(t, panel(t, e, req, "many_records"), cols...); got != want {
		t.Errorf("their lines:\n%s", got)
	}
	req.Filter.Level = "ERROR"
	if d, err := e.Dashboard(ctx, req); err != nil || d.Panels["many_records"] != nil {
		t.Errorf("other lines: %v, %v", d.Panels["many_records"], err)
	}

	// The alert and the digest, without names.
	e.opts.Alerts = signRules(t, "cloudwatch manyrecords")
	end := loginAt.AddDate(0, 0, last).Add(6 * time.Hour)
	ana := e.userText(ctx, "ana") + " (75 different records in `/patients/{n}` on Dec 19, usually 6 a day and 7 at most)"
	bob := e.userText(ctx, "bob") + " (45 different records in `/patients/{n}/labs` on Dec 19, none of those on their other days)"
	if strings.Contains(ana+bob, "ana") || strings.Contains(ana+bob, "bob") {
		t.Fatalf("an alert names a user: %s, %s", ana, bob)
	}
	cs := e.checkAlerts(ctx, end)
	if len(cs) != 1 || cs[0].Value != "2 new users opening far more records than usual: "+ana+", "+bob {
		t.Errorf("alert: %+v\nwant %s, %s", cs, ana, bob)
	}
	if cs := e.checkAlerts(ctx, end.Add(time.Minute)); len(cs) > 0 && cs[0].Firing {
		t.Errorf("told again: %+v", cs)
	}
	day := loginAt.Truncate(24*time.Hour).AddDate(0, 0, last)
	d, err := e.Digest(ctx, day, day.AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	found := ""
	for _, b := range d.Boards {
		for _, f := range b.Found {
			if f.Rule == "cloudwatch manyrecords" {
				found += strings.Join(f.Top, "; ") + f.Error
			}
		}
	}
	if found != ana+"; "+bob {
		t.Errorf("digest: %s", found)
	}
	if text := strings.Join(d.Lines(), "\n"); !strings.Contains(text, "\n  2 users opening far more records than usual: "+ana+"; "+bob) {
		t.Errorf("digest: %s", text)
	}
	// It would have told of each once they had opened enough: Bob's 30th
	// after 88 minutes, and Ana's 30th then too.
	b := backtest(t, e, BacktestOptions{}, "cloudwatch manyrecords")["cloudwatch manyrecords"]
	if b.Error != "" || b.Fired != 1 || b.Unknown == 0 || !strings.HasPrefix(b.Episodes[0].Start, "2026-12-19T12:") {
		t.Errorf("backtest: %+v", b)
	}

	// Each day is counted once, and the kept counts have no path, and go with
	// the logs.
	rows := func() string {
		return rowsText(t, query(t, e, "SELECT count(DISTINCT day) AS days, count(*) AS n, coalesce(string_agg(DISTINCT kind, ' ' ORDER BY kind), '') AS kinds FROM "+openedTable), "days", "n", "kinds")
	}
	if got := rows(); got != "10 | 45 | /charts/{n} /patients/{n} /patients/{n}/labs" {
		t.Errorf("kept: %s", got)
	}
	if err := e.exec(ctx, "UPDATE "+openedTable+" SET records = 1 WHERE who = 'ana'"); err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, panel(t, e, hour(last, 0), "many_records"), cols...); strings.Contains(got, "ana") {
		t.Errorf("counted again:\n%s", got)
	}
	if err := e.dropRecord(ctx, "cloudwatch_logs"); err != nil {
		t.Fatal(err)
	}
	if got := rows(); got != "0 | 0 | " {
		t.Errorf("left: %s", got)
	}
	if got := rowsText(t, panel(t, e, DashboardRequest{Table: "cloudwatch_logs", Last: -1}, "many_records"), cols...); got != want {
		t.Errorf("counted anew:\n%s", got)
	}
	// Lines that came late say whose more of them were.
	if err := e.exec(ctx, "DELETE FROM cloudwatch_logs WHERE username = 'bob' AND time > '2026-12-19'"); err != nil {
		t.Fatal(err)
	}
	e.opened.forget()
	if got := rowsText(t, panel(t, e, DashboardRequest{Table: "cloudwatch_logs", Last: -1}, "many_records"), cols...); got != want {
		t.Errorf("just counted, and again at once:\n%s", got)
	}
	if err := e.exec(ctx, "UPDATE "+openedDaysTable+" SET read_at = read_at - INTERVAL 15 MINUTE"); err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, panel(t, e, DashboardRequest{Table: "cloudwatch_logs", Last: -1}, "many_records"), cols...); got != strings.Split(want, "\n")[0] {
		t.Errorf("without Bob's line:\n%s", got)
	}

	// Hidden paths: the same by the records' codes, with all under one pattern.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*"), HideKey: hideKeyFor("k")})
	got := rowsText(t, panel(t, e, DashboardRequest{Table: "cloudwatch_logs", Last: -1}, "many_records"), cols...)
	var n, usual, most int
	if _, err := fmt.Sscanf(strings.Split(got, "\n")[0], "ana | 2026-12-19 | /patients/{hidden} | %d | %d | %d", &n, &usual, &most); err != nil || n < 85 || n > 100 || usual < 7 || usual > 9 || most > 9 {
		t.Errorf("hidden:\n%s (%v)", got, err)
	}
	b = backtest(t, e, BacktestOptions{}, "cloudwatch manyrecords")["cloudwatch manyrecords"]
	if b.Error != "" || b.Fired != 1 {
		t.Errorf("hidden backtest: %+v", b)
	}
}

// What can't be told apart isn't counted, and what it lacks is said.
func TestManyRecordsUnsure(t *testing.T) {
	ctx := context.Background()
	opened := func(d int) map[string]map[string]int {
		n := 5
		if d == 7 {
			n = 80
		}
		return map[string]map[string]int{"ana": {"/patients/{n}": n}}
	}
	dir := openedLogs(t, 8, 0, opened)
	// Ben has the same browser at the same address, and was named first.
	l := &loginLines{t: t}
	for d := range 8 {
		l.say(time.Duration(d)*24*time.Hour-time.Hour, "INFO Login succeeded for user %s from %s %s", "ben", "203.0.113.5", winChrome)
	}
	l.write(dir, "20261210T09_p1_000002")
	e := load(t, Options{Source: dir})
	if got := panel(t, e, DashboardRequest{Table: "cloudwatch_logs", Last: -1}, "many_records"); len(got.Rows) != 0 {
		t.Errorf("one of two: %v", got.Rows)
	}

	rule := "cloudwatch manyrecords"
	e = load(t, Options{Source: openedLogs(t, 8, 0, opened), Lazy: true})
	d, err := e.Dashboard(ctx, DashboardRequest{Table: "cloudwatch_logs", Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if d.Panels["many_records"] != nil || d.Panels["new_logins"] == nil {
		t.Error("a panel with --lazy")
	}
	if b := backtest(t, e, BacktestOptions{}, rule)[rule]; !strings.Contains(b.Error, "--lazy") {
		t.Errorf("backtest with --lazy: %+v", b)
	}

	// The application's log alone.
	l = &loginLines{t: t}
	for d := range 8 {
		l.worked(time.Duration(d)*24*time.Hour, "ana", "203.0.113.5")
	}
	dir = t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	e = load(t, Options{Source: dir, Alerts: signRules(t, rule)})
	if cs := e.checkAlerts(ctx, loginAt.AddDate(0, 0, 8)); len(cs) > 0 {
		t.Errorf("alerts: %+v", cs)
	}
	if s := e.Alerts(); len(s) != 1 || !strings.Contains(s[0].Error+s[0].Detail, "no requests with paths") {
		t.Errorf("status: %+v", s)
	}
	if d, err = e.Dashboard(ctx, DashboardRequest{Table: "cloudwatch_logs", Last: -1}); err != nil || d.Panels["many_records"] != nil {
		t.Errorf("a panel without requests: %v", err)
	}
}
