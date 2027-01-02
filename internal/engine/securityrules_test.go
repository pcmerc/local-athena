package engine

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

func texts(rules []AlertRule) string {
	var out []string
	for _, r := range rules {
		out = append(out, r.Text)
	}
	return strings.Join(out, ", ")
}

// Every rule that tells of new ones is one security turns on, or has a
// reason not to be.
func TestSecurityHasThemAll(t *testing.T) {
	not := map[string]string{"scans:inside": "vpc scans tells of these too", "newplaces:countries": "cloudtrail newplaces tells of these too",
		"waf newcountries": "newcountries watches these logs too",
		"newlogins":        "many people have a new phone, and cloudwatch newlogins:countries tells of the rest", "newlogins:browsers": "many people have a new phone", "nlb newcountries": "newcountries watches these logs too"}
	set := map[string]bool{}
	for _, s := range securityRules {
		r := mustRule(t, s)
		if r.Text != s || r.Metric == "security" {
			t.Errorf("%s: %+v", s, r)
		}
		set[r.name()] = true
	}
	for name, c := range caughtRules {
		kinds := c.kinds
		if len(kinds) == 0 {
			kinds = []string{""}
		}
		if name == "newcountries" { // it is one of no kind too
			kinds = append(kinds, "")
		}
		for _, k := range kinds {
			if n := strings.TrimSpace(k + " " + name); set[n] == (not[name]+not[n] != "") {
				t.Errorf("%s: in security: %v; %s", n, set[n], not[name]+not[n])
			}
		}
	}
	for _, k := range knownBadKinds {
		if !set[k+" knownbad"] {
			t.Errorf("%s knownbad isn't in security", k)
		}
	}
}

func TestParseSecurity(t *testing.T) {
	for _, c := range []struct{ s, text, without string }{
		{"security", "security", ""}, {" Security ", "security", ""},
		{"-bulk", "-bulk", "bulk"}, {"- VPC  Scans", "-vpc scans", "vpc scans"}, {"-vpc", "-vpc", "vpc"}, {"-knownbad>0", "-knownbad", "knownbad"},
		{"-tgw knownbad", "-tgw knownbad", "tgw knownbad"}, {"-countries:logins", "-countries:logins", "countries:logins"},
	} {
		r, err := ParseAlertRule(c.s)
		if err != nil || r.Text != c.text || r.without != c.without || r.Metric != "security" {
			t.Errorf("%q: %+v, %v", c.s, r, err)
		}
	}
	for s, want := range map[string]string{
		"security/1h":        "write security on its own",
		"security -bulk":     "write security on its own",
		"/checkout security": "security watches all the logs; leave /checkout out",
		"group=a security":   "security watches all the logs; leave group=a out",
		"vpc security":       "to leave these out, security,-vpc",
		"-bulks":             "it leaves a rule out of security, so name one of them",
		"-bulk/6h":           "it leaves a rule out of security, so name one of them",
		"-5xx>2%":            "it leaves a rule out of security, so name one of them",
		"-":                  "it leaves a rule out of security, so name one of them",
		"-waf blocked":       "it leaves a rule out of security, so name one of them",
	} {
		if r, err := ParseAlertRule(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %s", s, r, err, want)
		}
	}
}

func TestExpandSecurity(t *testing.T) {
	const http = "suspects, exposed, attacks, guessed, walking, bulk, traps, steady, groups, smuggling, mistaken, rotating, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, countries, countries:logins, newcountries"
	const logins = "cloudwatch guessing, cloudwatch guessed, cloudwatch travel, cloudwatch newlogins:countries, cloudwatch manyrecords, cloudwatch newcountries"
	const boards = "waf rotating, waf mistaken, cloudtrail findings, cloudtrail newplaces, guardduty findings, securityhub findings, vpc scans, vpc knownbad>0, tgw scans, tgw knownbad>0, netfw scans, netfw knownbad>0, resolver tunnels, resolver knownbad>0, " + logins
	all := Options{EventsPath: "events.json", BlockedPath: "blocklist.json", TrapPaths: []string{"/old-admin/*"}, Countries: []string{"US"}, GeoIP: testGeoDB(t), IPRanges: badListsFixture(t, false)}
	for _, c := range []struct {
		rules []string
		o     Options
		want  string
		left  string // the rules that need something
	}{
		{[]string{"5xx>2%", "stale>20m"}, all, "5xx>2%, stale>20m", ""},
		{[]string{"security"}, all, http + ", " + boards, ""},
		{[]string{"5xx>2%", "security", "stale>20m", "security"}, all, "5xx>2%, " + http + ", " + boards + ", stale>20m", ""},
		{[]string{"-countries", "security", "-vpc", "-knownbad", "-netfw scans", "-suspects"}, all,
			"exposed, attacks, guessed, walking, bulk, traps, steady, groups, smuggling, mistaken, rotating, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, newcountries, waf rotating, waf mistaken, cloudtrail findings, cloudtrail newplaces, guardduty findings, securityhub findings, tgw scans, resolver tunnels, " + logins, ""},
		// A rule given besides is used in place of its own.
		{[]string{"security", "walking/6h", "vpc scans:inside", "cloudtrail newplaces:countries", "vpc knownbad>10", "countries:logins/6h", "-tgw", "-netfw", "-resolver"}, all,
			"suspects, exposed, attacks, guessed, bulk, traps, steady, groups, smuggling, mistaken, rotating, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, countries, newcountries, waf rotating, waf mistaken, cloudtrail findings, guardduty findings, securityhub findings, " + logins + ", walking/6h, vpc scans:inside, cloudtrail newplaces:countries, vpc knownbad>10, countries:logins/6h", ""},
		{[]string{"security", "cloudwatch newlogins", "-vpc", "-tgw", "-netfw", "-resolver", "-cloudtrail"}, all,
			http + ", waf rotating, waf mistaken, guardduty findings, securityhub findings, cloudwatch guessing, cloudwatch guessed, cloudwatch travel, cloudwatch manyrecords, cloudwatch newcountries, cloudwatch newlogins", ""},
		{[]string{"security", "cloudwatch newlogins:browsers", "-vpc", "-tgw", "-netfw", "-resolver", "-cloudtrail"}, all,
			http + ", waf rotating, waf mistaken, guardduty findings, securityhub findings, " + logins + ", cloudwatch newlogins:browsers", ""},
		// One for a part of the logs isn't.
		{[]string{"security", "vpc tag=web scans", "-tgw", "-netfw", "-resolver", "-cloudtrail"}, all, http + ", waf rotating, waf mistaken, guardduty findings, securityhub findings, vpc scans, vpc knownbad>0, " + logins + ", vpc tag=web scans", ""},
		// A name two kinds of log have goes for both, and with its kind for one.
		{[]string{"security", "-guessed", "-suspects", "-waf", "-cloudtrail", "-guardduty", "-securityhub", "-vpc", "-tgw", "-netfw", "-resolver"}, all,
			"exposed, attacks, walking, bulk, traps, steady, groups, smuggling, mistaken, rotating, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, countries, countries:logins, newcountries, cloudwatch guessing, cloudwatch travel, cloudwatch newlogins:countries, cloudwatch manyrecords, cloudwatch newcountries", ""},
		{[]string{"security", "-cloudwatch guessed", "-suspects", "-waf", "-cloudtrail", "-guardduty", "-securityhub", "-vpc", "-tgw", "-netfw", "-resolver"}, all,
			"exposed, attacks, guessed, walking, bulk, traps, steady, groups, smuggling, mistaken, rotating, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, countries, countries:logins, newcountries, cloudwatch guessing, cloudwatch travel, cloudwatch newlogins:countries, cloudwatch manyrecords, cloudwatch newcountries", ""},
		// Without the settings and lists some need.
		{[]string{"security"}, Options{Lazy: true}, "suspects, exposed, attacks, guessed, walking, bulk, steady, groups, smuggling, mistaken, rotating, waf rotating, waf mistaken, cloudtrail findings, guardduty findings, securityhub findings, vpc scans, tgw scans, netfw scans, resolver tunnels, cloudwatch guessing, cloudwatch guessed",
			"traps, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, countries, countries:logins, newcountries, cloudtrail newplaces, vpc knownbad>0, tgw knownbad>0, netfw knownbad>0, resolver knownbad>0, cloudwatch travel, cloudwatch newlogins:countries, cloudwatch manyrecords, cloudwatch newcountries"},
	} {
		o := c.o
		out, left, err := expandSecurity(signRules(t, c.rules...), &o, nil)
		if err != nil {
			t.Errorf("%q: %v", c.rules, err)
		}
		if got := texts(out); got != c.want {
			t.Errorf("%q:\n%s\nwant\n%s", c.rules, got, c.want)
		}
		var lt []string
		for _, l := range left {
			lt = append(lt, l.Rule.Text)
			if l.Why == nil {
				t.Errorf("%s is left out, and nothing says why", l.Rule.Text)
			}
		}
		if got := strings.Join(lt, ", "); got != c.left {
			t.Errorf("%q leaves out %s, want %s", c.rules, got, c.left)
		}
	}
	if _, _, err := expandSecurity(signRules(t, "5xx>2%", "-bulk"), &all, nil); err == nil || !strings.Contains(err.Error(), "give that too, security,-bulk") {
		t.Error(err)
	}
	// Hidden addresses keep some from working, and the lists don't help.
	o := all
	_, left, err := expandSecurity(signRules(t, "security"), &o, hideFile(t, nil, "addresses").Rules())
	if err != nil {
		t.Fatal(err)
	}
	var lt []string
	for _, l := range left {
		lt = append(lt, l.Rule.Text)
	}
	if got := strings.Join(lt, ", "); got != "cameback, blocklist, blockedcountries, turnedaway, countries, countries:logins, newcountries, cloudtrail newplaces, vpc knownbad>0, tgw knownbad>0, netfw knownbad>0, resolver knownbad>0, cloudwatch travel, cloudwatch newlogins:countries, cloudwatch newcountries" {
		t.Errorf("with hidden addresses it leaves out %s", got)
	}
}

func TestSecurityChecks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for _, f := range []string{"alb", "vpc"} {
		if _, err := sample.Write(dir+"/"+f, sample.Options{Days: 1, Rows: 3000, Seed: 3, Format: f, Scanners: true}); err != nil {
			t.Fatal(err)
		}
	}
	e := load(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json"), BlockedPath: filepath.Join(t.TempDir(), "blocklist.json"), Alerts: signRules(t, "5xx>2%", "security", "-bulk", "waf blocked>10%")})
	on, left := e.Security()
	if got := strings.Join(on, ", "); got != "suspects, exposed, attacks, guessed, walking, steady, groups, smuggling, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, vpc scans" {
		t.Errorf("it watches for %s", got)
	}
	// Only what the logs here could be watched for is worth a word.
	want := []string{"traps: " + ErrNoTraps.Error(), "countries and countries:logins: " + ErrNoCountries.Error(), "newcountries: " + ErrNoGeoIP.Error(), "vpc knownbad>0: " + ErrNoBadLists.Error()}
	if !slices.Equal(left, want) {
		t.Errorf("it leaves out %q\nwant %q", left, want)
	}
	if got := e.Unwatched(); !slices.Equal(got, []string{"waf blocked>10%"}) {
		t.Errorf("unwatched: %q", got)
	}
	checked := map[string]int{}
	for _, a := range e.Alerts() {
		checked[a.Table]++
		if a.Error != "" {
			t.Errorf("%s on %s: %s", a.Rule, a.Table, a.Error)
		}
	}
	if checked["alb_logs"] != 11 || checked["vpc_flow_logs"] != 2 {
		t.Errorf("checked %v", checked)
	}

	// Test an alert: each rule by itself, those that need something too.
	rules, err := e.ParseBacktestRule("security,-walking,-groups")
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Backtest(ctx, rules, BacktestOptions{Table: "alb_logs"})
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	failed := map[string]string{}
	for _, r := range res {
		fired[r.Rule] = r.Fired
		if r.Error != "" {
			failed[r.Rule] = r.Error
		}
	}
	if _, ok := fired["walking"]; ok || len(res) != 17 || fired["exposed"] == 0 || fired["guessed"] == 0 {
		t.Errorf("fired %v", fired)
	}
	if len(failed) != 8 || !strings.HasPrefix(failed["blocklist"], "no block list is kept") || failed["watched"] != errNoneWatched.Error() || failed["blockedcountries"] != ErrNoGeoIP.Error() || failed["turnedaway"] != ErrNoGeoIP.Error() || failed["traps"] != ErrNoTraps.Error() || failed["countries"] == "" {
		t.Errorf("failed %v", failed)
	}
	if _, err := e.ParseBacktestRule("security,5xx>2%"); err == nil {
		t.Error("another rule after security is taken")
	}
	if e = load(t, Options{Source: dir + "/vpc", Alerts: signRules(t, "security", "-vpc")}); !slices.Equal(e.Unwatched(), []string{"security"}) {
		t.Errorf("nothing for these logs: %q", e.Unwatched())
	}
	o := Options{Source: dir, Alerts: signRules(t, "-bulk")}
	if _, err := Open(o); err == nil || errors.Is(err, ErrNoTraps) {
		t.Errorf("a minus alone: %v", err)
	}
}
