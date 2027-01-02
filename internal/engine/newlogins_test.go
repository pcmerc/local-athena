package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	winChrome    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	linuxFirefox = "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0"
	iPhoneSafari = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
	newDay       = 7 * 24 * time.Hour // after loginAt: the day of the new ones
)

// newLoginLogs are a week of who was in, and a day on which some of them were
// in from elsewhere or with something else.
func newLoginLogs(t *testing.T) string {
	t.Helper()
	l := &loginLines{t: t}
	in := func(at time.Duration, user, ip, ua string) {
		l.say(at, "User:%s\tIP Address: %s\t%s", user, ip, ua)
	}
	worked := func(at time.Duration, user, ip, ua string) {
		l.say(at, "INFO Login succeeded for user %s from %s %s", user, ip, ua)
	}
	const home, abroad = "203.0.113.5", "198.51.100.20"
	for d := range 7 {
		at := time.Duration(d) * 24 * time.Hour
		in(at, "jane", home, winChrome)
		worked(at+time.Minute, "Bob", home, winChrome)
		in(at+2*time.Minute, "lee", home, winChrome)
		in(at+3*time.Minute, "ann", home, winChrome)
		in(at+4*time.Minute, "guest", home, fmt.Sprintf("user_agent=\"%sApp/1.0\"", []string{"One", "Two", "Three", "Four", "Five"}[d%5]))
		in(at+5*time.Minute, "shared", home, winChrome)
		if d >= 4 {
			in(at+6*time.Minute, "kim", home, winChrome)
			in(at+7*time.Minute, "pat", home, winChrome)
		}
		if d == 6 {
			in(at+8*time.Minute, "max", home, winChrome)
		}
	}
	// Another country and browser, twice; then the browser at home.
	worked(newDay, "jane", abroad, linuxFirefox)
	in(newDay+time.Minute, "JANE", abroad, linuxFirefox)
	in(newDay+2*time.Minute, "jane", home, linuxFirefox)
	// A new phone at home; its next version is no other browser.
	in(newDay+3*time.Minute, "bob", home, iPhoneSafari)
	in(newDay+4*time.Minute, "bob", home, strings.ReplaceAll(iPhoneSafari, "17.5", "18.0"))
	// Abroad with the computer of always.
	in(newDay+5*time.Minute, "kim", abroad, winChrome)
	// Known for too short: a phone not seen yet, and a country after a day.
	in(newDay+6*time.Minute, "pat", home, iPhoneSafari)
	in(newDay+7*time.Minute, "max", abroad, winChrome)
	in(newDay+8*time.Minute, "zoe", abroad, winChrome)
	// Someone guesses lee's password abroad and never gets in, and ann's until
	// they do. The application names them at work just before it says no.
	for i := range 4 {
		at := newDay + 10*time.Minute + time.Duration(i)*20*time.Second
		for _, user := range []string{"lee", "ann"} {
			in(at, user, abroad, winChrome)
			l.failed(at+300*time.Millisecond, user, abroad)
		}
	}
	worked(newDay+13*time.Minute, "ann", abroad, winChrome)
	// One more of many, and nowhere known to GeoIP.
	in(newDay+14*time.Minute, "guest", home, `user_agent="SixApp/1.0"`)
	in(newDay+15*time.Minute, "shared", "192.0.2.9", winChrome)
	l.say(newDay+30*time.Minute, "done")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	return dir
}

func TestNewLogins(t *testing.T) {
	ctx := context.Background()
	dir := newLoginLogs(t)
	e := load(t, Options{Source: dir, GeoIP: placesGeo(t)})
	end := loginAt.Add(newDay)
	req := DashboardRequest{From: end.Format(time.RFC3339), To: end.Add(time.Hour).Format(time.RFC3339)}
	cols := []string{"username", "new", "country", "network", "client_ip", "browser", "usual", "usual_browser", "times"}
	jane := "jane | country and browser | DE | Example `Hosting` | 198.51.100.20 | Firefox on Linux | US | Chrome on Windows | 2"
	abroad := "ann | country | DE | Example `Hosting` | 198.51.100.20 | Chrome on Windows | US | Chrome on Windows | 1\n" +
		"kim | country | DE | Example `Hosting` | 198.51.100.20 | Chrome on Windows | US | Chrome on Windows | 1"
	bob := "bob | browser | US | Example Cable | 203.0.113.5 | Mobile Safari on iOS | US | Chrome on Windows | 2"
	want := strings.ReplaceAll(jane, "jane |", "JANE |") + "\n" + abroad + "\n" + bob
	if got := rowsText(t, panel(t, e, req, "new_logins"), cols...); got != want {
		t.Errorf("panel:\n%s\nwant\n%s", got, want)
	}
	// Over all the logs: two countries after two days, and no browsers that
	// someone began with.
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_logins"), cols...); got != want {
		t.Errorf("all the logs:\n%s\nwant\n%s", got, want)
	}
	// A filter picks lines, and leaves what they are compared with.
	req.Filter = DashboardFilter{Level: "INFO"}
	if got := rowsText(t, panel(t, e, req, "new_logins"), "username", "new", "usual", "times"); got != "jane | country and browser | US | 1\nann | country | US | 1" {
		t.Errorf("filtered:\n%s", got)
	}

	rules := []string{"cloudwatch newlogins", "cloudwatch newlogins:countries", "cloudwatch newlogins:browsers"}
	e.opts.Alerts = signRules(t, rules...)
	got := map[string]string{}
	for _, c := range e.checkAlerts(ctx, end.Add(40*time.Minute)) {
		got[c.Rule] = c.Value + "; " + c.Detail
	}
	u := func(name string) string { return e.userText(ctx, name) }
	janeText := u("jane") + " (in from Germany, `Example 'Hosting'`, 198.51.100.20 with Firefox on Linux, both new for them; before mostly US with Chrome on Windows)"
	annText := u("ann") + " (in from Germany, `Example 'Hosting'`, 198.51.100.20, a country new for them; before mostly US)"
	kimText := u("kim") + " (in from Germany, `Example 'Hosting'`, 198.51.100.20, a country new for them; before mostly US)"
	bobText := u("bob") + " (in with Mobile Safari on iOS, new for them, from United States, `Example Cable`, 203.0.113.5; before mostly Chrome on Windows)"
	if strings.Contains(janeText, "jane") {
		t.Fatalf("an alert names the user: %s", janeText)
	}
	for rule, want := range map[string]string{
		"cloudwatch newlogins": "4 new users in from a country or with a browser new for them: " + janeText + ", " + annText + ", " + kimText +
			" and 1 more; 4 users in from a country or with a browser they never used before in the newest 1 h of logs",
		"cloudwatch newlogins:countries": "3 new users in from a country new for them: " + janeText + ", " + annText + ", " + kimText +
			"; 3 users in from a country they never were in from before in the newest 1 h of logs",
		"cloudwatch newlogins:browsers": "2 new users in with a browser new for them: " + janeText + ", " + bobText +
			"; 2 users in with a browser they never used before in the newest 1 h of logs",
	} {
		if got[rule] != want {
			t.Errorf("%s:\n%s\nwant\n%s", rule, got[rule], want)
		}
	}
	for s, b := range backtest(t, e, BacktestOptions{}, rules...) {
		if b.Error != "" || b.Fired != 1 || b.Unknown == 0 {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}

	// Their page says so too, and only for who it is about.
	v, err := e.UserView(ctx, UserRequest{User: "Jane"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fmt.Sprintf("%+v", v.New), "[{New:country and browser Country:DE Network:Example `Hosting` Client:198.51.100.20 Browser:Firefox on Linux Usual:US UsualBrowser:Chrome on Windows Times:2 First:2026-12-17 10:00:00 Last:2026-12-17 10:01:00}]"; got != want {
		t.Errorf("jane's page:\n%s\nwant\n%s", got, want)
	}
	if v, err = e.UserView(ctx, UserRequest{User: "lee"}); err != nil || len(v.New) > 0 {
		t.Errorf("lee's page: %+v, %v", v.New, err)
	}

	// From the VPN's address nothing is new.
	e = load(t, Options{Source: dir, GeoIP: placesGeo(t), Allowlist: allowOpen(t, "198.51.100.20")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_logins"), "username", "new", "country", "times"); got != "bob | browser | US | 2\njane | browser | US | 1" {
		t.Errorf("allowed:\n%s", got)
	}

	// Without GeoIP, and with the addresses hidden, there are still browsers.
	for name, o := range map[string]Options{"no GeoIP": {}, "hidden": {GeoIP: placesGeo(t), Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")}} {
		o.Source = dir
		e := load(t, o)
		if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_logins"), "username", "new", "country", "browser", "usual_browser", "times"); got != "jane | browser | <nil> | Firefox on Linux | Chrome on Windows | 3\nbob | browser | <nil> | Mobile Safari on iOS | Chrome on Windows | 2" {
			t.Errorf("%s:\n%s", name, got)
		}
		for s, b := range backtest(t, e, BacktestOptions{}, rules...) {
			if browsers := strings.HasSuffix(s, ":browsers"); browsers && (b.Error != "" || b.Fired != 1) || !browsers && b.Error == "" {
				t.Errorf("%s: backtest %s: %+v", name, s, b)
			}
		}
	}

	// A hidden name is nobody's.
	e = load(t, Options{Source: dir, GeoIP: placesGeo(t), Hide: hideFile(t, nil, `text (?i)\b(jane|ann|bob)\b`), HideKey: hideKeyFor("k")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_logins"), "username", "new"); got != "kim | country" {
		t.Errorf("hidden names:\n%s", got)
	}
}

func TestBrowserText(t *testing.T) {
	for s, want := range map[string]string{"Chrome on Windows": "Chrome on Windows", "Mobile Safari UI/WKWebView on iOS": "Mobile Safari UI/WKWebView on iOS", "": "another browser", "a`b": "another browser", "<!channel>": "another browser", strings.Repeat("x", 61): "another browser"} {
		if got := browserText(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}
