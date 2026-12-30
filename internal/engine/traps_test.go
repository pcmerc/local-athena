package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// signLogs is a morning of ordinary clients, and those that trip a trap,
// keep a steady pace, act together, or come from elsewhere.
func signLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	var lines []string
	add := func(when time.Time, client, agent, path string, status int) {
		target := "10.0.0.1:80"
		lines = append(lines, sizedLine(when, client, agent, target, path, status, 4000))
	}
	post := func(when time.Time, client, agent, path string, status int) {
		lines = append(lines, strings.Replace(sizedLine(when, client, agent, "10.0.0.1:80", path, status, 400), `"GET `, `"POST `, 1))
	}
	// Ordinary clients: pauses that differ widely, over the whole morning.
	for c := 0; c < 20; c++ {
		when := at.Add(time.Duration(c*7) * time.Minute)
		for i := 0; i < 80; i++ {
			when = when.Add(time.Duration(5+(i*i*37+c*11)%300) * time.Second)
			add(when, fmt.Sprintf("192.0.2.%d", 1+c), browser, fmt.Sprintf("/products/%d", 1000+(c*313+i*391)%8000), 200)
		}
	}
	// A page left open that asks for the same thing, and a monitor.
	for i := 0; i < 600; i++ {
		add(at.Add(time.Duration(i)*30*time.Second), "192.0.2.60", browser, "/api/notifications", 200)
		add(at.Add(time.Duration(i)*30*time.Second), "192.0.2.61", "Uptime/1.0", "/health", 200)
	}
	// A device that sends what it recorded every two minutes.
	for i := 0; i < 150; i++ {
		post(at.Add(time.Duration(i)*2*time.Minute), "192.0.2.62", "recorder/3", "/uploads/"+uuidOf(9000+i), 200)
	}
	// The steady one: a product every 40 to 50 s for four hours, and what each
	// page loads with it.
	when := at.Add(10 * time.Minute)
	for i := 0; i < 320; i++ {
		when = when.Add(time.Duration(40+(i*7)%11) * time.Second)
		add(when, "203.0.113.70", browser, fmt.Sprintf("/products/%d", 9000+(i*131)%977), 200)
		add(when.Add(300*time.Millisecond), "203.0.113.70", browser, "/app.js", 200)
		add(when.Add(900*time.Millisecond), "203.0.113.70", browser, fmt.Sprintf("/api/stock/%d", 9000+(i*131)%977), 200)
	}
	// The traps: one client in two of them, one in an odd case, and one that
	// asks for what only starts like it.
	add(at.Add(3*time.Hour), "203.0.113.80", browser, "/Old-Admin/login.php", 404)
	add(at.Add(3*time.Hour+time.Minute), "203.0.113.80", browser, "/old-admin/login.php", 200)
	add(at.Add(3*time.Hour+2*time.Minute), "203.0.113.80", browser, "/staff-only", 404)
	add(at.Add(3*time.Hour+3*time.Minute), "203.0.113.81", browser, "/staff-only/", 404)
	add(at.Add(3*time.Hour+4*time.Minute), "203.0.113.82", browser, "/staff-only-sale", 404)
	// A network whose clients guess passwords, a few each, of whom one also
	// looks for what isn't there; then one that probes, one that gets
	// nothing but 404s, and one that shares out the patients.
	for c := 0; c < 12; c++ {
		ip := fmt.Sprintf("198.51.100.%d", 10+c)
		for i := 0; i < 4; i++ {
			post(at.Add(time.Hour+time.Duration(c*7+i)*time.Minute), ip, fmt.Sprintf("agent-%d/1.0", c), "/api/login", 401)
		}
	}
	for c := 0; c < 6; c++ {
		for i := 0; i < 2; i++ {
			add(at.Add(2*time.Hour+time.Duration(c*5+i)*time.Minute), fmt.Sprintf("203.0.114.%d", 10+c), fmt.Sprintf("scan-%d/1.0", c), []string{"/.env", "/wp-login.php"}[i], 404)
		}
	}
	for c := 0; c < 12; c++ {
		for i := 0; i < 10; i++ {
			add(at.Add(2*time.Hour+time.Duration(c*5+i)*time.Minute), fmt.Sprintf("198.18.%d.9", c), "lister/2.0 <!channel>", fmt.Sprintf("/files/report-%d-%d", c, i), 404)
		}
	}
	for c := 0; c < 10; c++ {
		for i := 0; i < 25; i++ {
			add(at.Add(3*time.Hour+time.Duration(c*5+i)*time.Minute), fmt.Sprintf("203.0.115.%d", 10+c), browser, fmt.Sprintf("/patients/%d", 1000+c*25+i), 200)
		}
	}
	for c := 0; c < 20; c++ {
		add(at.Add(3*time.Hour+time.Duration(c)*time.Minute), fmt.Sprintf("192.0.2.%d", 1+c), browser, fmt.Sprintf("/patients/%d", 7000+c), 200)
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	return dir
}

var signMorning = DashboardRequest{Table: "alb_logs", From: "2026-12-10T06:00:00Z", To: "2026-12-10T12:00:00Z"}

func signRules(t *testing.T, texts ...string) (out []AlertRule) {
	t.Helper()
	for _, s := range texts {
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestTraps(t *testing.T) {
	traps, err := ParseTrapPaths("/old-admin/*, /staff-only")
	if err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: signLogs(t), TrapPaths: traps})
	e.opts.Alerts = signRules(t, "traps/6h")
	want := "203.0.113.81 | /staff-only/ | 1 | 0 | 2026-12-10 09:03:00\n" +
		"203.0.113.80 | /staff-only | 1 | 0 | 2026-12-10 09:02:00\n" +
		"203.0.113.80 | /old-admin/login.php | 1 | 1 | 2026-12-10 09:01:00\n" +
		"203.0.113.80 | /Old-Admin/login.php | 1 | 0 | 2026-12-10 09:00:00"
	if got := rowsText(t, panel(t, e, signMorning, "traps"), "client_ip", "path", "requests", "answered", "last_seen"); got != want {
		t.Errorf("traps:\n%s\nwant\n%s", got, want)
	}
	sus := rowsText(t, panel(t, e, signMorning, "suspects"), "client_ip", "why")
	for _, w := range []string{"203.0.113.81 | asked for a trap path, /staff-only/", "203.0.113.80 | asked for a trap path, /Old-Admin/login.php (3 times)"} {
		if !strings.Contains(sus, w) {
			t.Errorf("suspects lack %q:\n%s", w, sus)
		}
	}
	if strings.Contains(sus, "203.0.113.82") {
		t.Errorf("suspects:\n%s", sus)
	}
	cs := e.checkAlerts(context.Background(), time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	msg := "Alert traps/6h: 2 new clients that asked for a trap path: 203.0.113.80 (`/Old-Admin/login.php`, and 2 more), 203.0.113.81 (`/staff-only/`), in the newest 6 h of logs in alb_logs"
	if len(cs) != 1 || cs[0].Message != msg {
		t.Errorf("alert: %+v\nwant %s", cs, msg)
	}
	if b := backtest(t, e, BacktestOptions{}, "traps")["traps"]; b.Error != "" || b.Fired != 1 {
		t.Errorf("backtest: %+v", b)
	}

	// Known-good clients aren't told of.
	known := load(t, Options{Source: e.opts.Source, TrapPaths: traps, Allowlist: allowOpen(t, "203.0.113.80", "203.0.113.81")})
	if r := panel(t, known, signMorning, "traps"); len(r.Rows) != 0 {
		t.Errorf("known: %v", r.Rows)
	}
	// Without any there is no panel, and the rule says why.
	plain := load(t, Options{Source: e.opts.Source})
	d, err := plain.Dashboard(context.Background(), signMorning)
	if err != nil || d.Panels["traps"] != nil || d.Traps != nil {
		t.Errorf("without: %v %v %v", d.Panels["traps"], d.Traps, err)
	}
	if b := backtest(t, plain, BacktestOptions{}, "traps")["traps"]; !strings.Contains(b.Error, "--trap-paths") {
		t.Errorf("without: %+v", b)
	}
}

func TestTrapsHidden(t *testing.T) {
	dir := signLogs(t)
	for _, p := range []string{"/old-admin/*", "/old-admin/login.php"} {
		_, err := Open(Options{Source: dir, TrapPaths: []string{p}, Hide: hideFile(t, nil, "/old-admin/*"), HideKey: hideKeyFor("k")})
		if err == nil || !strings.Contains(err.Error(), "is hidden") {
			t.Errorf("%s: %v", p, err)
		}
	}
	e := load(t, Options{Source: dir, TrapPaths: []string{"/staff-only"}, Hide: hideFile(t, nil, "/old-admin/*"), HideKey: hideKeyFor("k")})
	if r := panel(t, e, signMorning, "traps"); len(r.Rows) != 2 {
		t.Errorf("not hidden: %v", r.Rows)
	}
}

func TestParseTrapPaths(t *testing.T) {
	if got, err := ParseTrapPaths(" /a/* ,/b,, "); err != nil || strings.Join(got, "|") != "/a/*|/b" {
		t.Errorf("%q %v", got, err)
	}
	for _, s := range []string{"/", "/*", "//", "a", "/a*b", "/a?b", "/a b", "/a\x1b", "/" + strings.Repeat("a", maxPathGiven), strings.Repeat("/a,", maxPathsGiven+1)} {
		if got, err := ParseTrapPaths(s); err == nil {
			t.Errorf("%.40q: %q", s, got)
		}
	}
}

func TestSteady(t *testing.T) {
	e := load(t, Options{Source: signLogs(t)})
	e.opts.Alerts = signRules(t, "steady")
	cols := []string{"client_ip", "pages", "every s", "vary %", "hours", "path"}
	want := "203.0.113.70 | 640 | 45 | 7 | 4 | /products/{n}"
	if got := rowsText(t, panel(t, e, signMorning, "steady"), cols...); got != want {
		t.Errorf("steady:\n%s\nwant\n%s", got, want)
	}
	if sus := rowsText(t, panel(t, e, signMorning, "suspects"), "client_ip", "why"); !strings.Contains(sus, "opened a new page every 45 s for 4 hours") || strings.Contains(sus, "192.0.2.") {
		t.Errorf("suspects:\n%s", sus)
	}
	cs := e.checkAlerts(context.Background(), time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	msg := "Alert steady: 1 new client at a steady pace for hours: 203.0.113.70 (640 different pages, one every 45 s, for 4 hours), in the newest 6 h of logs in alb_logs"
	if len(cs) != 1 || cs[0].Message != msg {
		t.Errorf("alert: %+v\nwant %s", cs, msg)
	}
	if b := backtest(t, e, BacktestOptions{}, "steady")["steady"]; b.Error != "" || b.Fired != 1 || !strings.Contains(b.Note, "overlap") {
		t.Errorf("backtest: %+v", b)
	}
	// Hidden, its pages are told apart by their codes.
	h := load(t, Options{Source: e.opts.Source, Hide: hideFile(t, nil, "/products/*", "/api/stock/*"), HideKey: hideKeyFor("k")})
	if got := rowsText(t, panel(t, h, signMorning, "steady"), "client_ip", "pages", "every s"); got != "203.0.113.70 | 639 | 45" { // of 640: each shares a code with a few
		t.Errorf("hidden: %s", got)
	}
	if _, err := ParseAlertRule("steady/1h"); err == nil {
		t.Error("steady/1h: too short a window to see hours in")
	}
}

func TestGroups(t *testing.T) {
	e := load(t, Options{Source: signLogs(t)})
	e.opts.Alerts = signRules(t, "groups")
	cols := []string{"filter_key", "value", "what", "clients", "times", "most by one", "path"}
	want := "client_ip | 198.51.100.0/24 | failed logins | 12 | 48 | 4 | /api/login\n" +
		"client_ip | 203.0.115.0/24 | different records | 10 | 250 | 25 | /patients/{n}\n" +
		"client_ip | 203.0.114.0/24 | probes | 6 | 12 | 2 | /.env\n" +
		"user_agent | lister/2.0 <!channel> | 4xx answers | 12 | 120 | 10 | /files/report-0-0"
	if got := rowsText(t, panel(t, e, signMorning, "together"), cols...); got != want {
		t.Errorf("groups:\n%s\nwant\n%s", got, want)
	}
	// None of them is suspicious alone.
	sus := rowsText(t, panel(t, e, signMorning, "suspects"), "client_ip", "why")
	for _, n := range []string{"198.51.100.", "203.0.114.", "203.0.115.", "198.18."} {
		if strings.Contains(sus, n) {
			t.Errorf("suspects have %s:\n%s", n, sus)
		}
	}
	cs := e.checkAlerts(context.Background(), time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	if len(cs) != 1 {
		t.Fatalf("alerts: %+v", cs)
	}
	for _, w := range []string{"4 new groups of clients acting together: 198.51.100.0/24 (12 clients, 48 failed logins, such as `/api/login`)", "203.0.115.0/24 (10 clients, 250 different records"} {
		if !strings.Contains(cs[0].Message, w) {
			t.Errorf("alert lacks %q: %s", w, cs[0].Message)
		}
	}
	if strings.Contains(cs[0].Message, "lister") || strings.Contains(cs[0].Message, "<!") {
		t.Errorf("the alert shows a user agent: %s", cs[0].Message)
	}
	// Each row's filter shows its clients, and no others.
	for _, f := range []struct {
		f    DashboardFilter
		want string
	}{{DashboardFilter{ClientIP: "198.51.100.0/24"}, "48 | 12"}, {DashboardFilter{ClientIP: "203.0.115.9/24"}, "250 | 10"}, {DashboardFilter{ClientIP: "198.18.0.0/15"}, "120 | 12"}} {
		req := signMorning
		req.Filter = f.f
		if got := rowsText(t, panel(t, e, req, "totals"), "requests", "clients"); got != f.want {
			t.Errorf("%s: %s, want %s", f.f.ClientIP, got, f.want)
		}
	}
	known := load(t, Options{Source: e.opts.Source, Allowlist: allowOpen(t, "198.51.100.0/24", "203.0.115.0/24")})
	if got := rowsText(t, panel(t, known, signMorning, "together"), "value"); strings.Contains(got, "198.51") || !strings.Contains(got, "203.0.114.0/24") {
		t.Errorf("known: %s", got)
	}
}

func TestCountries(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	add := func(m int, client, verb, path string, status int) {
		target := "10.0.0.1:80"
		if status == 403 {
			target = "-"
		}
		lines = append(lines, strings.Replace(sizedLine(at.Add(time.Duration(m)*time.Minute), client, browser, target, path, status, 400), `"GET `, `"`+verb+` `, 1))
	}
	for i := 0; i < 5; i++ {
		add(i, "203.0.113.5", "GET", "/items", 200)
		add(i, "10.0.0.7", "GET", "/items", 200)     // private
		add(i, "192.0.2.9", "GET", "/items", 200)    // not in the database
		add(i, "198.51.100.7", "GET", "/items", 403) // turned away
	}
	add(9, "203.0.113.5", "POST", "/login", 200)
	add(10, "198.51.100.9", "POST", "/login", 401)
	add(11, "198.51.100.9", "POST", "/login", 302)
	add(12, "198.51.100.9", "GET", "/account", 200)
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	served, err := ParseCountries("us, ca,US")
	if err != nil || strings.Join(served, ",") != "US,CA" {
		t.Fatal(served, err)
	}
	e := load(t, Options{Source: dir, Countries: served, GeoIP: testGeoDB(t)})
	e.opts.Alerts = signRules(t, "countries", "countries:logins")
	cols := []string{"country", "name", "requests", "clients", "answered", "logins", "logged in", "client_ip"}
	if got := rowsText(t, panel(t, e, takingHour, "abroad"), cols...); got != "DE | Germany | 8 | 2 | 1 | 2 | 1 | 198.51.100.9" {
		t.Errorf("abroad:\n%s", got)
	}
	if sus := panel(t, e, takingHour, "suspects"); len(sus.Rows) != 0 {
		t.Errorf("suspects: %v", sus.Rows)
	}
	var got []string
	for _, c := range e.checkAlerts(context.Background(), at.Add(time.Hour)) {
		got = append(got, c.Message)
	}
	want := "Alert countries: 1 new country you don't serve, with requests answered: Germany (1 of 8 requests answered, from 2 clients), in the newest 1 h of logs in alb_logs\n" +
		"Alert countries:logins: 1 new country you don't serve that someone logged in from: Germany (1 of 2 logins worked, most from 198.51.100.9), in the newest 1 h of logs in alb_logs"
	if strings.Join(got, "\n") != want {
		t.Errorf("alerts:\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
	for s, b := range backtest(t, e, BacktestOptions{}, "countries", "countries:logins") {
		if b.Error != "" || b.Fired != 1 {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}
	both := load(t, Options{Source: dir, Countries: []string{"US", "DE"}, GeoIP: testGeoDB(t)})
	if r := panel(t, both, takingHour, "abroad"); len(r.Rows) != 0 {
		t.Errorf("served: %v", r.Rows)
	}
	// What is missing is said.
	no := load(t, Options{Source: dir, Countries: served})
	d, err := no.Dashboard(context.Background(), takingHour)
	if err != nil || d.Panels["abroad"] != nil || d.Countries == nil || d.Countries.Missing == "" {
		t.Errorf("without GeoIP: %+v %v", d.Countries, err)
	}
	if b := backtest(t, no, BacktestOptions{}, "countries")["countries"]; b.Error == "" {
		t.Errorf("without GeoIP: %+v", b)
	}
}

// A rule that could never fire is an error at the start, with what it needs.
func TestRuleSettings(t *testing.T) {
	dir := signLogs(t)
	for name, c := range map[string]struct {
		o     Options
		rules []string
		want  string
	}{
		"traps":     {Options{}, []string{"suspects", "traps/6h"}, `alert "traps/6h": no trap paths are set`},
		"countries": {Options{GeoIP: testGeoDB(t)}, []string{"countries"}, `alert "countries": no countries are set`},
		"geoip":     {Options{Countries: []string{"US"}}, []string{"countries:logins"}, `alert "countries:logins": no GeoIP database`},
		"addresses": {Options{Countries: []string{"US"}, GeoIP: testGeoDB(t), Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")}, []string{"countries"}, `their countries can't be told`},
		"all there": {Options{Countries: []string{"US"}, GeoIP: testGeoDB(t), TrapPaths: []string{"/old-admin/*"}}, []string{"countries", "countries:logins", "traps"}, ""},
	} {
		c.o.Source, c.o.Alerts = dir, signRules(t, c.rules...)
		c.o.DBPath = filepath.Join(t.TempDir(), "x.duckdb")
		e, err := Open(c.o)
		if err == nil {
			e.Close()
		}
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestParseCountries(t *testing.T) {
	for _, s := range []string{"UK", "USA", "U", "ZZ", "U S", "US;CA", "' '"} {
		if got, err := ParseCountries(s); err == nil {
			t.Errorf("%q: %q", s, got)
		}
	}
	if n := len(strings.Fields(countryCodes)); n != 250 {
		t.Errorf("%d codes: ISO 3166-1 has 249, and XK", n)
	}
}

func TestNetworks(t *testing.T) {
	for s, want := range map[string]string{"198.51.100.7": "198.51.100.0/24", "198.51.100.7:443": "198.51.100.0/24", "2001:db8:1:2::3": "2001:db8:1::/48",
		"[2001:db8:1:2::3]:80": "2001:db8:1::/48", "::ffff:198.51.100.7": "198.51.100.0/24", "client a": "", "": "", "-": ""} {
		if got := clientNetwork(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
	for s, want := range map[string]string{"198.51.100.7/24": "198.51.100.0/24", "::ffff:198.51.100.7/120": "198.51.100.0/24", "::/0": "::/0", "1.2.3.4": "", "a/b": "", "1.2.3.4/33": ""} {
		p, ok := parseNetwork(s)
		if ok != (want != "") || ok && p.String() != want {
			t.Errorf("%q: %v %v, want %q", s, p, ok, want)
		}
	}
	e := load(t, Options{Source: signLogs(t)})
	res, err := e.Query(context.Background(), "SELECT ip_network('198.51.100.7') AS a, ip_in('198.51.100.7', '198.51.0.0/16') AS b, ip_in('198.51.100.7', '10.0.0.0/8') AS c, ip_in('x', '10.0.0.0/8') AS d", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, res, "a", "b", "c", "d"); got != "198.51.100.0/24 | true | false | <nil>" {
		t.Error(got)
	}
	if _, err := e.Query(context.Background(), "SELECT ip_in('1.2.3.4', 'ten')", 1, ""); err == nil || !strings.Contains(err.Error(), "is not a network") {
		t.Errorf("a bad network: %v", err)
	}
}
