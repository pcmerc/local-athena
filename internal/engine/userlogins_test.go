package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

var loginAt = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

// loginLines are an application's lines about logins, each some time after
// loginAt.
type loginLines struct {
	t     *testing.T
	lines []string
}

func (l *loginLines) say(after time.Duration, msg string, args ...any) {
	l.lines = append(l.lines, cwEvent(l.t, loginAt.Add(after), "Shop_Logs", "web-1", fmt.Sprintf(msg, args...)))
}

// failed writes the two lines the application has for one that failed.
func (l *loginLines) failed(after time.Duration, user, ip string) {
	l.say(after, "WARN wrong password user=%s ip=%s", user, ip)
	l.say(after+40*time.Millisecond, "INFO Login failed for user %s from %s", user, ip)
}

func (l *loginLines) worked(after time.Duration, user, ip string) {
	l.say(after, "INFO Login succeeded for user %s from %s", user, ip)
}

func (l *loginLines) write(dir, name string) {
	writeGz(l.t, filepath.Join(dir, "cw/"+name+".cw-cloudwatch.gz"), l.lines...)
	l.lines = nil
}

// attackedLogins are two hours with someone guessing in four ways, and with
// people who aren't.
func attackedLogins(t *testing.T) string {
	l := &loginLines{t: t}
	// One address tries many, and gets in as one of them.
	for i := range 14 {
		l.failed(time.Duration(i)*20*time.Second, fmt.Sprintf("user%02d@example.com", i), "203.0.113.50")
	}
	l.worked(6*time.Minute, "User03@example.com", "203.0.113.50")
	// One tries one, and never does; the application names them at work, as
	// it does everyone who asks, just before it says no.
	for i := range 12 {
		l.say(time.Duration(i)*30*time.Second, "request user=lee ip=203.0.113.51 path=/login")
		l.failed(time.Duration(i)*30*time.Second+300*time.Millisecond, "lee", "203.0.113.51")
	}
	// Many addresses try one.
	for i := range 12 {
		l.failed(time.Duration(i)*time.Minute, "admin", fmt.Sprintf("198.51.100.%d", 1+i%6))
	}
	// A log without addresses.
	for i := range 11 {
		l.say(time.Duration(i)*time.Minute, "authentication failure for user backup")
	}
	l.say(20*time.Minute, "authentication succeeded for user backup")
	// An office's address, where most get in.
	for i := range 40 {
		l.worked(time.Duration(i)*time.Minute, fmt.Sprintf("staff%02d", i), "203.0.113.90")
		if i%4 == 0 {
			l.failed(time.Duration(i)*time.Minute+5*time.Second, fmt.Sprintf("staff%02d", i+1), "203.0.113.90")
		}
	}
	// Too few, and too slow.
	for i := range 9 {
		l.failed(time.Duration(i)*time.Second, "pat", "203.0.113.52")
	}
	for i := range 11 {
		l.failed(time.Duration(i)*11*time.Minute, "kim", "203.0.113.53")
	}
	l.say(2*time.Hour, "done")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	return dir
}

// TestGuessingGotIn: whoever gets in is where logins failed before, and not
// where the user was in already, only to get their own password wrong.
func TestGuessingGotIn(t *testing.T) {
	l := &loginLines{t: t}
	// Ann is in at home, and at work where Bob has a typo. From twelve
	// addresses someone tries her password and another's, and has it at the
	// last one. Then she has a typo of her own.
	l.worked(time.Minute, "ann", "203.0.113.60")
	l.worked(2*time.Minute, "ann", "203.0.113.61")
	l.failed(3*time.Minute, "bob", "203.0.113.61")
	for i := range 12 {
		ip := fmt.Sprintf("198.51.100.%d", 10+i)
		l.failed(time.Duration(10+i)*time.Minute, "someone", ip)
		if i < 11 {
			l.failed(time.Duration(10+i)*time.Minute+5*time.Second, "ann", ip)
		}
	}
	l.worked(21*time.Minute+5*time.Second, "ann", "198.51.100.21")
	l.failed(30*time.Minute, "ann", "203.0.113.60")
	l.worked(31*time.Minute, "ann", "203.0.113.60")
	l.worked(32*time.Minute, "ann", "203.0.113.61")
	// Cy was in, can't remember the password, and then does.
	l.worked(0, "cy", "203.0.113.70")
	for i := range 12 {
		l.failed(time.Duration(5+i)*time.Minute, "cy", "203.0.113.70")
	}
	l.worked(20*time.Minute, "cy", "203.0.113.70")
	// Nobody was in as Di from there before.
	for i := range 12 {
		l.failed(time.Duration(5+i)*time.Minute, "di", "203.0.113.71")
	}
	l.worked(20*time.Minute, "di", "203.0.113.71")
	l.say(time.Hour, "done")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	want := "one user, many addresses | 198.51.100.21 | ann | 12 | 1 | ann\n" +
		"one address, one user | 203.0.113.71 | di | 12 | 1 | di\n" +
		"one user, many addresses | 198.51.100.10 | someone | 12 | 0 | <nil>\n" +
		"one address, one user | 203.0.113.70 | cy | 12 | 0 | <nil>"
	e := load(t, Options{Source: dir})
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "guessing"), "what", "client_ip", "username", "failed", "got_in", "got_in_as"); got != want {
		t.Errorf("got:\n%s\nwant\n%s", got, want)
	}
}

func TestGuessing(t *testing.T) {
	ctx := context.Background()
	dir := attackedLogins(t)
	r := redact.New([]byte("0123456789abcdef0123456789abcdef"))
	e := load(t, Options{Source: dir, Redactor: r})
	cols := []string{"what", "client_ip", "username", "users", "clients", "failed", "got_in", "got_in_as", "first_seen", "last_seen"}
	want := "one address, several users | 203.0.113.50 | <nil> | 14 | 1 | 14 | 1 | User03@example.com | Dec 10 10:00 | Dec 10 10:04\n" +
		"one user | <nil> | backup | 1 | <nil> | 11 | 1 | backup | Dec 10 10:00 | Dec 10 10:10\n" +
		"one user, many addresses | 198.51.100.1 | admin | 1 | 6 | 12 | 0 | <nil> | Dec 10 10:00 | Dec 10 10:11\n" +
		"one address, one user | 203.0.113.51 | lee | 1 | 1 | 12 | 0 | <nil> | Dec 10 10:00 | Dec 10 10:05"
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "guessing"), cols...); got != want {
		t.Errorf("panel:\n%s\nwant\n%s", got, want)
	}

	rules := []string{"cloudwatch guessing", "cloudwatch guessed"}
	e.opts.Alerts = signRules(t, rules...)
	e.opts.Alerts[0].Window, e.opts.Alerts[1].Window = 3*time.Hour, 3*time.Hour
	got := map[string]string{}
	for _, c := range e.checkAlerts(ctx, loginAt.Add(2*time.Hour+time.Minute)) {
		got[c.Rule] = c.Value + "; " + c.Detail
	}
	name := func(s string) string { return r.Value(redact.Person, s) }
	many := "203.0.113.50 (14 failed logins for 14 users, then got in as " + name("User03@example.com") + "), " + name("backup") + " (11 failed logins, then one worked)"
	for rule, want := range map[string][]string{
		"cloudwatch guessing": {many, name("admin") + " (12 failed logins from 6 addresses, most from 198.51.100.1)"},
		"cloudwatch guessed":  {many},
	} {
		for _, w := range want {
			if !strings.Contains(got[rule], w) {
				t.Errorf("%s: %q lacks %q", rule, got[rule], w)
			}
		}
		for _, n := range []string{"User03", "lee", "backup", "admin", "example.com"} {
			if strings.Contains(got[rule], n) {
				t.Errorf("%s names %s: %s", rule, n, got[rule])
			}
		}
	}
	if strings.Contains(got["cloudwatch guessed"], "203.0.113.51") {
		t.Errorf("who never got in: %s", got["cloudwatch guessed"])
	}
	for s, b := range backtest(t, e, BacktestOptions{}, rules...) {
		if b.Error != "" || b.Fired == 0 {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}

	// A known good address isn't looked into, nor one that guesses at it.
	e = load(t, Options{Source: dir, Allowlist: allowOpen(t, "203.0.113.50/31")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "guessing"), "what"); got != "one user\none user, many addresses" {
		t.Errorf("allowed:\n%s", got)
	}
}

// What is hidden is no name, and many of them not one user.
func TestGuessingHidden(t *testing.T) {
	l := &loginLines{t: t}
	for i := range 12 {
		l.failed(time.Duration(i)*20*time.Second, hidepaths.Hidden, "203.0.113.50")
		l.failed(time.Duration(i)*20*time.Second+5*time.Second, hidepaths.Hidden, fmt.Sprintf("198.51.100.%d", 1+i))
	}
	l.worked(6*time.Minute, hidepaths.Hidden, "203.0.113.50")
	l.say(10*time.Minute, "done")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	e := load(t, Options{Source: dir, Alerts: signRules(t, "cloudwatch guessing")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "guessing"), "what", "client_ip", "username", "users", "failed", "got_in"); got != "one address | 203.0.113.50 | <nil> | <nil> | 12 | 1" {
		t.Errorf("panel:\n%s", got)
	}
	got := e.Alerts()
	if len(got) != 1 || !got[0].Firing || !strings.Contains(got[0].Detail+got[0].Value, "203.0.113.50 (12 failed logins, then got in as a user)") {
		t.Errorf("alert: %+v", got)
	}
}

// Logs that tell of no users have no such panels.
func TestNoLoginsNoPanel(t *testing.T) {
	l := &loginLines{t: t}
	l.say(0, "GET /reports 200 from cache")
	l.say(time.Minute, "worker 7 finished in 31 ms")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	e := load(t, Options{Source: dir, GeoIP: placesGeo(t)})
	d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"guessing", "travel", anyLogin} {
		if d.Panels[id] != nil {
			t.Errorf("there is a panel %s", id)
		}
	}
}

func travelLogins(t *testing.T) string {
	l := &loginLines{t: t}
	const us, de = "203.0.113.7", "198.51.100.20"
	for i := range 6 {
		l.worked(time.Duration(i)*10*time.Minute, "Jo@example.com", us)
	}
	l.worked(80*time.Minute, "jo@example.com", de)
	l.say(85*time.Minute, "report opened user=jo@example.com ip=%s", de)
	// Who took a plane, and whom only someone else tried from there.
	l.worked(0, "max", us)
	l.worked(8*time.Hour, "max", de)
	for i := range 4 {
		l.worked(time.Duration(i)*time.Hour, "fay", us)
	}
	l.failed(90*time.Minute, "fay", de)
	// Nowhere known, and no name.
	l.worked(time.Minute, "ann", us)
	l.worked(2*time.Minute, "ann", "192.0.2.9")
	l.worked(3*time.Minute, hidepaths.Hidden, us)
	l.worked(4*time.Minute, hidepaths.Hidden, de)
	l.say(9*time.Hour, "done")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	return dir
}

func TestTravel(t *testing.T) {
	ctx := context.Background()
	dir := travelLogins(t)
	r := redact.New([]byte("0123456789abcdef0123456789abcdef"))
	e := load(t, Options{Source: dir, GeoIP: placesGeo(t), Redactor: r})
	cols := []string{"username", "country", "client_ip", "network", "usual", "usual_ip", "minutes_apart", "times", "first_seen", "last_seen"}
	want := "jo@example.com | DE | 198.51.100.20 | Example `Hosting` | US | 203.0.113.7 | 30 | 1 | Dec 10 11:20 | Dec 10 11:20"
	all := DashboardRequest{Last: -1}
	if got := rowsText(t, panel(t, e, all, "travel"), cols...); got != want {
		t.Errorf("panel:\n%s\nwant\n%s", got, want)
	}
	// Where they were before the range counts.
	hour := DashboardRequest{From: loginAt.Add(time.Hour).Format(time.RFC3339), To: loginAt.Add(2 * time.Hour).Format(time.RFC3339)}
	if got := rowsText(t, panel(t, e, hour, "travel"), cols...); got != want {
		t.Errorf("an hour:\n%s\nwant\n%s", got, want)
	}
	hour.From, hour.To = loginAt.Add(2*time.Hour).Format(time.RFC3339), loginAt.Add(8*time.Hour).Format(time.RFC3339)
	if got := rowsText(t, panel(t, e, hour, "travel"), cols...); got != "" {
		t.Errorf("later:\n%s", got)
	}

	e.opts.Alerts = signRules(t, "cloudwatch travel")
	e.opts.Alerts[0].Window = 12 * time.Hour
	got := ""
	for _, c := range e.checkAlerts(ctx, loginAt.Add(9*time.Hour+time.Minute)) {
		got += c.Value + "; " + c.Detail
	}
	if w := r.Value(redact.Person, "jo@example.com") + ": Germany (198.51.100.20) and United States (203.0.113.7), at least "; !strings.Contains(got, w) ||
		!strings.Contains(got, "km apart, within 30 minutes") || strings.Contains(got, "jo@") {
		t.Errorf("alert: %q lacks %q", got, w)
	}
	for s, b := range backtest(t, e, BacktestOptions{}, "cloudwatch travel") {
		if b.Error != "" || b.Fired != 1 {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}

	// The VPN's way out is nowhere.
	e = load(t, Options{Source: dir, GeoIP: placesGeo(t), Allowlist: allowOpen(t, "198.51.100.20")})
	if got := rowsText(t, panel(t, e, all, "travel"), "username"); got != "" {
		t.Errorf("allowed:\n%s", got)
	}
	// Without GeoIP there is no such panel, and the rule says why.
	e = load(t, Options{Source: dir})
	if d, err := e.Dashboard(ctx, all); err != nil || d.Panels["travel"] != nil || d.Panels["guessing"] == nil {
		t.Errorf("no GeoIP: %v, %v", err, d.Panels["travel"])
	}
	if _, err := Open(Options{Source: dir, Alerts: signRules(t, "cloudwatch travel")}); err == nil || !strings.Contains(err.Error(), "GeoIP") {
		t.Errorf("no GeoIP: %v", err)
	}
}

func TestLoginFunctions(t *testing.T) {
	e := load(t, Options{Source: attackedLogins(t), GeoIP: placesGeo(t)})
	for q, want := range map[string]string{
		"log_login('Login failed for user jane')":                                         "failed",
		"log_login('Login succeeded for user jane')":                                      "worked",
		"log_login('report opened user=jane')":                                            "active",
		"coalesce(log_login('worker 7 finished'), 'none')":                                "none",
		"replace(log_seen('Login failed for user jane from 203.0.113.9'), chr(31), ', ')": "failed, 203.0.113.9, jane",
		"CAST(geo_km('US', 'JP') > 3000 AS VARCHAR)":                                      "true",
		"CAST(geo_km('US', 'CA') AS VARCHAR)":                                             "0",
		"coalesce(CAST(geo_km('US', 'ZZ') AS VARCHAR), 'none')":                           "none",
		"coalesce(CAST(geo_km(NULL, 'US') AS VARCHAR), 'none')":                           "none",
	} {
		r, err := e.Query(context.Background(), "SELECT "+q+" AS v", 10, "")
		if err != nil || len(r.Rows) != 1 || fmt.Sprint(r.Rows[0][0]) != want {
			t.Errorf("%s: %v, %v; want %s", q, r, err, want)
		}
	}
}

// The sample logs have both ways to guess a password, a user in two distant
// places, and two in from a new one.
func TestSampleLogins(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "cloudwatch", Days: 6, FilesPerDay: 2, Rows: 400, Scanners: true, Seed: 42}); err != nil {
		t.Fatal(err)
	}
	geo := t.TempDir()
	geoiptest.Write(t, filepath.Join(geo, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{"3.88.0.0/16": geoiptest.Country("US", "United States"), "3.120.0.0/16": geoiptest.Country("DE", "Germany"), "13.236.0.0/14": geoiptest.Country("AU", "Australia")})
	db, err := geoip.Open(geo)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := load(t, Options{Source: dir, GeoIP: db})
	if got, want := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "guessing"), "what", "client_ip", "username", "users", "clients", "failed", "got_in", "got_in_as"),
		"one address, several users | 192.0.2.44 | <nil> | 20 | 1 | 120 | 1 | hugo.silva\n"+
			"one user, many addresses | 203.0.113.117 | priya.nair | 1 | 41 | 45 | 1 | priya.nair"; got != want {
		t.Errorf("guessing:\n%s\nwant\n%s", got, want)
	}
	if got, want := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "travel"), "username", "country", "client_ip", "usual", "usual_ip", "minutes_apart", "times"),
		"ana.lopez | DE | 3.120.0.10 | US | 3.88.14.77 | 9 | 1"; got != want {
		t.Errorf("travel:\n%s\nwant\n%s", got, want)
	}
	if got, want := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_logins"), "username", "new", "country", "client_ip", "browser", "usual", "usual_browser", "times"),
		"sofia.lind | country and browser | AU | 13.236.8.21 | Firefox on Linux | US | Chrome on Windows | 4\n"+
			"tom.okafor | browser | US | 3.88.14.91 | Mobile Safari on iOS | US | Chrome on Windows | 2"; got != want {
		t.Errorf("new logins:\n%s\nwant\n%s", got, want)
	}
}

// A user and an address can be written in more than one way, and many others
// fail meanwhile.
func TestGuessingWritten(t *testing.T) {
	for _, others := range []int{0, 25} {
		l := &loginLines{t: t}
		// A program writes an IPv6 address in its own way.
		for i := range 12 {
			l.failed(time.Duration(i)*time.Minute, fmt.Sprintf("User%02d", i), "2001:0DB8:0:0::5")
			for k := range others {
				l.failed(time.Duration(i)*time.Minute+time.Second, "someone", fmt.Sprintf("203.0.113.%d", 1+k))
			}
		}
		l.worked(20*time.Minute, "USER07", "2001:DB8::0005")
		l.worked(21*time.Minute, "jane", "2001:db8::6")
		l.say(time.Hour, "done")
		dir := t.TempDir()
		l.write(dir, "20261210T10_p1_000001")
		e := load(t, Options{Source: dir})
		got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "guessing"), "what", "client_ip", "users", "failed", "got_in", "got_in_as")
		if want := "one address, several users | 2001:db8::5 | 12 | 12 | 1 | USER07"; strings.Split(got, "\n")[0] != want {
			t.Errorf("with %d others: %s\nwant %s", others, got, want)
		}
		v, err := e.UserView(context.Background(), UserRequest{User: "user07"})
		if err != nil {
			t.Fatal(err)
		}
		// Four of them after that.
		want := "USER07 1 failed 1 worked, 0 more\n2001:db8::5 10:07:00-10:20:00 3 lines 1/1, 4 others (4 failed), 0 requests 0 errors 0 blocked\ncloudwatch_logs 3=3 rows 3"
		if got := userViewText(v); got != want {
			t.Errorf("user with %d others:\n%s\nwant\n%s", others, got, want)
		}
	}
}

// What a line says of a login is stored with it: the same as the functions
// say, of text in which what is hidden is masked, and in lazy mode too.
func TestLoginColumns(t *testing.T) {
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	l := &loginLines{t: t}
	l.worked(0, "jane", "203.0.113.7")
	l.failed(time.Second, "jane", "2001:DB8::0005")
	l.say(2*time.Second, "User:jane\tIP Address: 203.0.113.7\t%s", chrome)
	l.say(3*time.Second, `{"user":"jane","ip":"203.0.113.7","user_agent":"Shop App/3.1 (iPhone; iOS 17.5)"}`)
	l.say(4*time.Second, "GET /reports 200 from 203.0.113.9")
	l.say(5*time.Second, "worker 7 finished in 31 ms")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	const cols = "SELECT login, username, client_ip, browser FROM cloudwatch_logs ORDER BY time"
	const fns = "SELECT log_login(message), log_user(message), log_ip(message), log_browser(message) FROM cloudwatch_logs ORDER BY time"
	text := func(e *Engine, q string) string {
		r, err := e.Query(context.Background(), q, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, row := range r.Rows {
			out = append(out, strings.ReplaceAll(strings.Trim(fmt.Sprint(row), "[]"), "<nil>", "-"))
		}
		return strings.Join(out, "\n")
	}
	want := "worked jane 203.0.113.7 -\nfailed jane 2001:db8::5 -\nfailed jane 2001:db8::5 -\nactive jane 203.0.113.7 Chrome on Windows\nactive jane 203.0.113.7 Shop App on iOS\n- - 203.0.113.9 -\n- - - -"
	for name, o := range map[string]Options{"stored": {Source: dir}, "lazy": {Source: dir, Lazy: true}} {
		e := load(t, o)
		if got := text(e, cols); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
		if got := text(e, fns); got != want {
			t.Errorf("%s, by the functions:\n%s\nwant\n%s", name, got, want)
		}
	}
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, `text (?i)\bjane\b`), HideKey: hideKeyFor("k")})
	if got := text(e, cols); strings.Contains(got, "jane") || !strings.Contains(got, "worked {hidden} 203.0.113.7") {
		t.Errorf("hidden:\n%s", got)
	}
}
