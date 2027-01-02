package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// ruleLogs is countryBlock with somewhere to keep a rule.
func ruleLogs(t *testing.T, o Options) *Engine {
	t.Helper()
	o.Source, o.GeoIP = countryBlock(t), countriesGeo(t)
	if o.BlockedPath == "" {
		o.BlockedPath = filepath.Join(t.TempDir(), "x.blocklist.json")
	}
	return load(t, o)
}

func keepRuleOf(t *testing.T, e *Engine, req BlockCheckRequest) *RuleKept {
	t.Helper()
	k, err := e.KeepCountryRule(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func itemTexts(list []newItem) string {
	var out []string
	for _, it := range list {
		out = append(out, it.key+": "+it.text)
	}
	return strings.Join(out, "\n")
}

// The rule on Brazil and Germany works from 11:00 on.
func TestRuleTells(t *testing.T) {
	ctx := context.Background()
	hour := func(h, m int) time.Time {
		return mapAt.Add(time.Duration(h-10)*time.Hour + time.Duration(m)*time.Minute)
	}
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := ruleLogs(t, Options{Lazy: lazy, Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
			in := func(from, to time.Time, tables ...string) string {
				t.Helper()
				var ts []*tableSet
				for _, n := range tables {
					ts = append(ts, e.tableNamed(n))
				}
				list, err := e.countriesIn(ctx, ts, from, to)
				if err != nil {
					t.Fatal(err)
				}
				return itemTexts(list)
			}
			away := func(from, to time.Time, tables ...string) string {
				t.Helper()
				var ts []*tableSet
				for _, n := range tables {
					ts = append(ts, e.tableNamed(n))
				}
				list, err := e.awayIn(ctx, ts, from, to)
				if err != nil {
					t.Fatal(err)
				}
				return itemTexts(list)
			}
			if got := in(hour(10, 0), hour(12, 0), "alb_logs") + away(hour(10, 0), hour(12, 0), "alb_logs"); got != "" {
				t.Errorf("nothing kept: %s", got)
			}
			k := keepRuleOf(t, e, BlockCheckRequest{List: "BR, DE, JP", From: "2026-12-10T11:00"})
			if fmt.Sprintf("%+v", *k) != "{Kind: Countries:[BR DE JP] Only:false Spares:false Kept:"+k.Kept+" Since:2026-12-10T11:00:00Z File:false Watched:false}" {
				t.Errorf("%+v", *k)
			}
			// What got in before the rule was there is no failing of it.
			if got := in(hour(10, 0), hour(11, 0), "alb_logs", "waf_logs"); got != "" {
				t.Errorf("before it was there: %s", got)
			}
			want := "JP: Japan (20 requests from 3 addresses let in: no rule stopped or counted it)\nDE: DE (3 requests from 1 address let in: no web ACL is in front of this load balancer, at `app/lb-a/1`; its country is by the GeoIP database here)"
			got := in(hour(10, 30), hour(12, 0), "alb_logs", "waf_logs")
			if got = strings.Replace(got, ", at `shop`", "", 1); strings.Count(got, "\n") != 1 || !strings.HasPrefix(got, "JP: Japan (20 requests from 3 addresses let in") || !strings.Contains(got, "no web ACL is in front of this load balancer") {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
			t.Log(got)
			// Ana was in from there at 10:10, and was stopped; max was in again
			// after the last that was.
			got = away(hour(11, 0), hour(12, 0), "alb_logs", "waf_logs")
			t.Log(got)
			ana, max := e.opts.Redactor.Value(redact.Person, "Ana"), e.opts.Redactor.Value(redact.Person, "max")
			if !strings.HasPrefix(got, "ana: "+ana+" (in from Brazil before; 5 requests from the same address stopped since)") || strings.Contains(got, max) || strings.Count(got, "\n") != 0 {
				t.Errorf("turned away:\n%s", got)
			}
			if got := away(hour(10, 0), hour(11, 0), "alb_logs"); got != "" {
				t.Errorf("nobody was stopped yet: %s", got)
			}
			// By 11:30 max hadn't been in again.
			if got := away(hour(11, 0), hour(11, 30), "alb_logs"); !strings.Contains(got, max) {
				t.Errorf("at 11:30:\n%s", got)
			}

			// A rule that lets in only the US is about Japan too, and the list
			// beside it stays.
			if _, err := e.KeepBlocklist(ctx, BlockCheckRequest{List: "192.0.2.0/24", From: "2026-12-10T11:00"}); err != nil {
				t.Fatal(err)
			}
			keepRuleOf(t, e, BlockCheckRequest{List: "only US", From: "2026-12-10T11:00"})
			if got := in(hour(11, 0), hour(12, 0), "waf_logs"); !strings.HasPrefix(got, "JP: Japan (20 requests") || strings.Count(got, "\n") != 0 {
				t.Errorf("only US: %s", got)
			}
			if k, err := e.KeptBlocklist(); err != nil || k == nil || k.Addresses != 1 {
				t.Errorf("the list is gone: %+v %v", k, err)
			}
			d, err := e.RedactedDigest(ctx, hour(0, 0), hour(24, 0))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(d.Lines(), "\n")
			if b, _ := json.Marshal(d); d.CountriesIn == nil || d.TurnedAway == nil || d.GotIn == nil || !strings.Contains(text, "\n2 blocked countries that still get in: Japan (20 requests") ||
				!strings.Contains(text, "\n1 user your country rule may have turned away: "+ana+" (in from Brazil before; 5 requests") || anyAddress.MatchString(string(b)) || strings.Contains(string(b), "Ana") {
				t.Errorf("digest:\n%s", text)
			}
			if s := d.sections(); s[len(s)-2].Title != "Blocked countries" || len(s[len(s)-2].Lines) != 2 {
				t.Errorf("%+v", s)
			}
			if err := e.ForgetCountryRule(); err != nil {
				t.Fatal(err)
			}
			if k, err := e.KeptCountryRule(); k != nil || err != nil {
				t.Errorf("not forgotten: %+v %v", k, err)
			}
			if k, err := e.KeptBlocklist(); err != nil || k == nil || k.Addresses != 1 {
				t.Errorf("the list went with it: %+v %v", k, err)
			}
		})
	}
}

// In a quiet hour the few that only GeoIP places in a country are no hole in
// the rule, when many were told apart the day before.
func TestRuleStray(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var lb []string
	add := func(n int, after time.Duration, ip, did string) {
		for i := range n {
			lb = append(lb, wafALB(mapAt.Add(after+time.Duration(i)*time.Second), ip, did))
		}
	}
	add(300, 0, "192.0.2.1", "waf")           // from Brazil, in the morning
	add(300, 0, "203.0.113.9", "waf,forward") // from the US
	add(3, 6*time.Hour, "192.0.2.9", "waf,forward")
	add(3, 6*time.Hour, "192.0.2.200", "waf,forward") // from Japan
	writeGz(t, filepath.Join(dir, "1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lb...)
	e := load(t, Options{Source: dir, GeoIP: countriesGeo(t), BlockedPath: filepath.Join(t.TempDir(), "x.json")})
	in := func(rule string) string {
		t.Helper()
		keepRuleOf(t, e, BlockCheckRequest{List: rule, Last: -1})
		list, err := e.countriesIn(ctx, []*tableSet{e.tableNamed("alb_logs")}, mapAt.Add(5*time.Hour), mapAt.Add(7*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return itemTexts(list)
	}
	if got := in("BR"); got != "" {
		t.Errorf("the rule on Brazil: %s", got)
	}
	if got := in("BR JP"); !strings.HasPrefix(got, "JP: Japan (3 requests from 1 address let in: AWS WAF let it in, at `app/lb-a/1`; its country is by the GeoIP database here)") || strings.Contains(got, "BR") {
		t.Errorf("one on Japan too: %s", got)
	}
	// One that lets in only the US lets in hundreds, and so does GeoIP place a
	// few of them elsewhere.
	if got := in("only US"); got != "" {
		t.Errorf("only the US: %s", got)
	}
	if b := checkOf(t, e, BlockCheckRequest{List: "only US", Last: -1}); b.Through != 0 || b.Stopped != 2 || !strings.Contains(strings.Join(b.Notes, "\n"), "or that the rule lets in, are taken for those") {
		t.Errorf("%s\n%q", checkedCountries(b), b.Notes)
	}
}

// What is read of the users as more comes in is what reading all of it gives.
func TestUsersSeen(t *testing.T) {
	ctx := context.Background()
	say := func(u *usersSeen) string {
		var out []string
		for a, users := range u.by {
			for _, x := range users {
				out = append(out, fmt.Sprint(a, " ", x.who, " ", x.name, " ", x.at))
			}
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	e := ruleLogs(t, Options{})
	end := mapAt.Add(2 * time.Hour)
	all, err := e.usersIn(ctx, mapAt, end)
	if err != nil || len(all.by) != 6 || !strings.Contains(say(all), "192.0.2.1 ana Ana [") || strings.Contains(say(all), "lee") {
		t.Fatalf("%s %v", say(all), err)
	}
	e.seenUsers = nil
	for _, m := range []int{12, 80, 95, 120} {
		u, err := e.usersIn(ctx, mapAt, mapAt.Add(time.Duration(m)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if m == 12 && len(u.by) != 2 {
			t.Errorf("at first: %s", say(u))
		}
		if m == 120 && say(u) != say(all) {
			t.Errorf("got\n%s\nwant\n%s", say(u), say(all))
		}
	}
	// What is there already is taken as it is, and an earlier start read anew.
	was := e.seenUsers
	if u, _ := e.usersIn(ctx, mapAt.Add(time.Hour), mapAt.Add(time.Hour)); u != was {
		t.Error("read again")
	}
	e.seenUsers = nil
	if u, _ := e.usersIn(ctx, mapAt.Add(time.Hour), end); len(u.by) != 3 {
		t.Errorf("the second hour: %s", say(u))
	}
	if u, _ := e.usersIn(ctx, mapAt, mapAt.Add(time.Hour)); say(u) != say(all) {
		t.Errorf("from before it: %s", say(u))
	}
}

// The checks of the two rules, one after another as more logs come in, and a
// replay of them.
func TestRuleAlerts(t *testing.T) {
	ctx := context.Background()
	e := ruleLogs(t, Options{Alerts: signRules(t, "security")})
	on := func() (out []string) {
		e.checkAlerts(ctx, mapAt.Add(2*time.Hour))
		for _, a := range e.Alerts() {
			if strings.HasPrefix(a.Rule, "blockedc") || a.Rule == "turnedaway" {
				out = append(out, fmt.Sprintf("%s %s %v %s", a.Rule, a.Table, a.Firing, a.Detail))
			}
		}
		slices.Sort(out)
		return out
	}
	if got := on(); len(got) != 0 {
		t.Errorf("with no rule: %v", got)
	}
	keepRuleOf(t, e, BlockCheckRequest{List: "BR, JP", From: "2026-12-10T11:00"})
	got := strings.Join(on(), "\n")
	t.Log(got)
	for _, s := range []string{"blockedcountries alb_logs true 1 blocked country that got through in the newest", "turnedaway alb_logs true 1 user that the country rule may have turned away in the newest", "blockedcountries waf_logs", "turnedaway waf_logs"} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q in\n%s", s, got)
		}
	}
	if strings.Contains(got, "cloudwatch") || strings.Contains(strings.ToLower(got), "ana") {
		t.Errorf("%s", got)
	}
	res := backtest(t, e, BacktestOptions{Table: "alb_logs"}, "blockedcountries", "turnedaway")
	if b := res["blockedcountries"]; b.Error != "" || b.Fired != 1 || !strings.Contains(b.Episodes[0].Value, "Japan (20 requests") {
		t.Errorf("%+v", b)
	}
	if b := res["turnedaway"]; b.Error != "" || b.Fired != 1 || !strings.Contains(b.Episodes[0].Value, "in from Brazil before") {
		t.Errorf("%+v", b)
	}
	e = ruleLogs(t, Options{})
	if b := backtest(t, e, BacktestOptions{Table: "alb_logs"}, "blockedcountries")["blockedcountries"]; !strings.Contains(b.Error, "no country rule is kept") {
		t.Errorf("nothing kept: %+v", b)
	}
	for _, s := range []string{"/checkout turnedaway", "waf blockedcountries", "turnedaway>2", "blockedcountries/25h"} {
		if _, err := ParseAlertRule(s); err == nil {
			t.Errorf("%q is a rule", s)
		}
	}
}

// --country-rule gives countries or a file with a rule, which is read again
// when it changes.
func TestRuleFromFlag(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, file := filepath.Join(dir, "x.blocklist.json"), filepath.Join(dir, "rule.json")
	write := func(at time.Time, text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	rule := func(codes string) string {
		return `{"Name":"x","Action":{"Block":{}},"Statement":{"GeoMatchStatement":{"CountryCodes":["` + strings.ReplaceAll(codes, " ", `","`) + `"]}}}`
	}
	since := func(e *Engine, now time.Time) string {
		e.refreshBlocked(now)
		r := e.ruleNow()
		var out []string
		for _, c := range r.Countries {
			out = append(out, c.Code+" "+c.since.Format("15:04"))
		}
		return fmt.Sprintf("%s %v %s", r.Of, r.Only, strings.Join(out, ", "))
	}
	at := func(h, m int) time.Time { return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC) }
	write(at(9, 0), rule("BR"))
	e := ruleLogs(t, Options{BlockedPath: store, CountryRule: file})
	if got := since(e, at(12, 0)); got != "waf false BR 09:10" {
		t.Errorf("from the file: %s", got)
	}
	write(at(10, 0), rule("BR JP"))
	if got := since(e, at(12, 0)); got != "waf false BR 09:10, JP 10:10" {
		t.Errorf("one more: %s", got)
	}
	write(at(10, 30), "nothing")
	for _, c := range []struct {
		at  time.Time
		bad bool
	}{{at(12, 1), false}, {at(12, 4), true}} {
		e.refreshBlocked(c.at)
		if err := e.ruleProblem(); (err != nil) != c.bad || e.ruleNow() == nil || err != nil && strings.Contains(err.Error(), file) {
			t.Errorf("at %s: %v", c.at, err)
		}
	}
	if _, err := e.KeepCountryRule(ctx, BlockCheckRequest{List: "BR"}); !errors.Is(err, ErrRuleFromFlag) {
		t.Errorf("kept over the file's: %v", err)
	}
	if err := e.ForgetCountryRule(); !errors.Is(err, ErrRuleFromFlag) {
		t.Errorf("forgot the file's: %v", err)
	}
	// Countries themselves, in another run on the same logs.
	e = ruleLogs(t, Options{BlockedPath: store, CountryRule: "br, jp"})
	if got := since(e, time.Now()); got != " false BR 09:10, JP 10:10" {
		t.Errorf("the next run: %s", got)
	}
	e = ruleLogs(t, Options{BlockedPath: store, CountryRule: "only US,CA"})
	first := e.ruleNow().first()
	if first.Before(time.Now()) || !e.ruleNow().Only {
		t.Errorf("another way around: %+v", e.ruleNow())
	}
	for _, c := range []struct{ given, want string }{{"UK", "GB"}, {filepath.Join(dir, "none"), "no such file"}, {store, "no rule on countries in it"}} {
		if c.want == "no such file" && os.PathSeparator == '\\' {
			continue // in other words there
		}
		if c.given == store {
			write(at(11, 0), "203.0.113.9")
			c.given = file
		}
		if _, err := Open(Options{Source: t.TempDir(), CountryRule: c.given, BlockedPath: store}); err == nil || !strings.HasPrefix(err.Error(), "--country-rule: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.given, err)
		}
	}
	write(at(11, 0), rule("BR"))
	if _, err := Open(Options{Source: t.TempDir(), Blocklist: file, BlockedPath: store}); err == nil || !strings.Contains(err.Error(), "give it with --country-rule") {
		t.Errorf("as a block list: %v", err)
	}
}

// What is kept of a rule reads the same, and only as it was written.
func TestRuleKept(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	was := keepRule(&countryList{codes: []string{"US", "CA"}, only: true}, nil, now.Add(-time.Hour), now)
	for _, c := range []struct {
		codes string
		only  bool
		want  string
	}{{"US CA MX", true, "09:00 09:00 09:00"}, {"US", true, "10:00"}, {"US CA", false, "10:00 10:00"}} {
		r := keepRule(&countryList{codes: strings.Fields(c.codes), only: c.only}, was, now, now)
		var got []string
		for _, x := range r.Countries {
			got = append(got, x.since.Format("15:04"))
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%+v: %s", c, s)
		}
	}
	path := filepath.Join(t.TempDir(), "x.json")
	l := (*keptList)(nil).with(was)
	if err := saveBlocked(path, l, nil); err != nil {
		t.Fatal(err)
	}
	got, err := readBlocked(path, nil)
	if err != nil || !l.same(got) || !got.Rule.first().Equal(now.Add(-time.Hour)) {
		t.Errorf("%+v %v", got, err)
	}
	b, _ := os.ReadFile(path)
	for _, c := range [][2]string{{`"US"`, `"us"`}, {`"US"`, `"UK"`}, {`"since": "2026`, `"since": "x026`}, {`"only": true,`, `"of": "acl",`}, {`"of": "countries"`, `"of": ""`}} {
		bad := strings.Replace(string(b), c[0], c[1], 1)
		if _, err := parseKept([]byte(bad)); (err == nil) != (c[1] == `"of": ""`) || bad == string(b) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if l.with(nil) != nil {
		t.Error("nothing is kept as something")
	}
}

// A run with a key takes the rule over too, and each of the two that was kept
// last stays.
func TestRuleSealed(t *testing.T) {
	dir := t.TempDir()
	plain, enc := filepath.Join(dir, "x.blocklist.json"), filepath.Join(dir, "x.blocklist.sealed")
	key, err := sealed.NewKey(strings.Repeat("k", 44), "events")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	list, _ := parseBlocked("203.0.113.1")
	if err := saveBlocked(plain, keepList(list, nil, now, now).with(keepRule(&countryList{codes: []string{"BR", "VN"}}, nil, now, now.Add(time.Hour))), nil); err != nil {
		t.Fatal(err)
	}
	later, _ := parseBlocked("203.0.113.7")
	if err := saveBlocked(enc, keepList(later, nil, now, now.Add(time.Minute)).with(keepRule(&countryList{codes: []string{"JP"}}, nil, now, now)), key); err != nil {
		t.Fatal(err)
	}
	e := ruleLogs(t, Options{BlockedPath: enc, BlockedWere: plain, EventsKey: key})
	if got := e.TakenOver(); got.Blocked != 2 || got.Problem != "" || stampOf(plain) != nil {
		t.Errorf("%+v", got)
	}
	if b, err := os.ReadFile(enc); err != nil || !sealed.IsSealed(b) || bytes.Contains(b, []byte("country_rule")) {
		t.Errorf("not encrypted: %v", err)
	}
	if got := fmt.Sprintf("%v %s", e.ruleNow().list().codes, e.blockedNow().Addresses[0].Address); got != "[BR VN] 203.0.113.7/32" {
		t.Errorf("%s", got)
	}
	u, err := UnsealNotes(enc, sealed.Keys{key}, false, now)
	if err != nil || u.Done != 1 {
		t.Fatalf("%+v %v", u, err)
	}
	if l, err := readBlocked(plain, nil); err != nil || len(l.Addresses) != 1 || len(l.Rule.Countries) != 2 {
		t.Errorf("in plain text again: %+v %v", l, err)
	}
}
