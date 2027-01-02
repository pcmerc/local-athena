package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
	"github.com/pcmerc/local-athena/internal/sample"

	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func countriesGeo(t *testing.T) *geoip.DB {
	t.Helper()
	dir := t.TempDir()
	geoiptest.Write(t, filepath.Join(dir, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24":  geoiptest.Country("US", "United States"),
		"198.51.100.0/24": geoiptest.Country("DE", "Germany"),
		"192.0.2.0/25":    geoiptest.Country("BR", "Brazil"),
		"192.0.2.128/25":  geoiptest.Country("JP", "Japan"),
		"3.0.0.0/8":       geoiptest.Country("FR", "France"),
		"4.0.0.0/8":       geoiptest.Country("VN", "Viet `Nam`"), // no name for an alert
	})
	db, err := geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// The newest hour of countryLogs starts here, two days after its first.
var countriesAt = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

// countryLogs are two days of a load balancer's log, WAF's, a Network Load
// Balancer's and an application's, and an hour in which who comes changes.
func countryLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var lb, waf []string
	app := &loginLines{t: t}
	hour := func(h int, prefix string, addrs, n int, status int) {
		for i := range n {
			lb = append(lb, changeLine(countriesAt.Add(time.Duration(h)*time.Hour+time.Duration(i)*3500/time.Duration(n)*time.Second), fmt.Sprintf("%s.%d", prefix, 1+i%addrs), "Mozilla/5.0", "10.0.0.1:80", "/home", status, 0.05))
		}
	}
	for h := -48; h < 0; h++ {
		hour(h, "203.0.113", 4, 60, 200)
		hour(h, "198.51.100", 4, 20, 200)
		hour(h, "3.3.3", 4, 30, 200)
		app.worked(time.Duration(h)*time.Hour+time.Minute, "jane", "203.0.113.1")
	}
	hour(-30, "3.3.3", 4, 60, 200) // once as many as now
	app.worked(-20*time.Hour, "max", "198.51.100.1")
	waf = append(waf, traceWAF(countriesAt.Add(-48*time.Hour), "203.0.113.1", "1-a", "ALLOW"))
	// The hour: a little more at home.
	hour(0, "203.0.113", 4, 90, 200)
	hour(0, "198.51.100", 8, 200, 200) // well up
	hour(0, "3.3.3", 8, 100, 200)      // up, but it was so before
	hour(0, "192.0.2", 6, 80, 404)     // new
	hour(0, "4.4.4", 2, 100, 200)      // two clients
	for i := range 40 {                // few
		lb = append(lb, changeLine(countriesAt.Add(time.Duration(i)*time.Second), fmt.Sprintf("192.0.2.%d", 200+i%5), "Mozilla/5.0", "10.0.0.1:80", "/home", 200, 0.05))
	}
	block := func(ip, country string, i int) {
		waf = append(waf, strings.Replace(traceWAF(countriesAt.Add(time.Duration(i)*time.Second), ip, "1-"+country+fmt.Sprint(i), "BLOCK"), `"country":"US"`, `"country":"`+country+`"`, 1))
	}
	for i := range 70 {
		block(fmt.Sprintf("192.0.2.%d", 1+i%6), "BR", i)
		block(fmt.Sprintf("4.4.4.%d", 1+i%7), "VN", i)
	}
	waf = append(waf, traceWAF(countriesAt.Add(58*time.Minute), "203.0.113.1", "1-z", "ALLOW"))
	app.worked(5*time.Minute, "jane", "192.0.2.77")
	app.failed(6*time.Minute, "lee", "4.4.4.4")
	app.worked(7*time.Minute, "max", "198.51.100.1")
	app.worked(58*time.Minute, "jane", "203.0.113.1")
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lb...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/1_waflogs_us-east-1_acl_a.log.gz"), waf...)
	app.write(dir, "shop")
	return dir
}

func TestNewCountries(t *testing.T) {
	ctx := context.Background()
	dir := countryLogs(t)
	rules := []string{"newcountries", "cloudwatch newcountries", "waf newcountries"}
	const (
		de = "Germany (200 requests from 8 addresses; at most 20 in an hour of the 2 days before)"
		br = "Brazil (80 requests from 6 addresses, 80 answered with an error; none in the 2 days before)"
		vn = "VN (70 requests from 7 addresses, 70 blocked; none in the 2 days before)"
	)
	now := countriesAt.Add(time.Hour)
	for _, tt := range []struct {
		name string
		o    Options
		want map[string]string
	}{
		{"all", Options{}, map[string]string{
			"newcountries on alb_logs": "2 countries new or well up: " + de + ", " + br + "; 2 countries new or well up in the newest 1 h of logs",
			// Brazil was told of by the log before.
			"newcountries on waf_logs":                   "1 country new or well up: " + vn + "; 2 countries new or well up in the newest 1 h of logs",
			"waf newcountries on waf_logs":               "2 countries new or well up: " + strings.Replace(strings.Replace(br, "80 answered with an error", "70 blocked", 1), "(80", "(70", 1) + ", " + vn + "; 2 countries new or well up in the newest 1 h of logs",
			"cloudwatch newcountries on cloudwatch_logs": "1 country new or well up: Brazil (1 user in from there; nobody in the 2 days before); 1 country new or well up in the newest 1 h of logs",
		}},
		{"lazy", Options{Lazy: true, Countries: []string{"US", "DE"}, Allowlist: allowOpen(t, "4.4.4.0/24")}, map[string]string{
			"newcountries on alb_logs":                   "2 countries new or well up: " + de + ", " + strings.Replace(br, ")", "; you don't serve it)", 1) + "; 2 countries new or well up in the newest 1 h of logs",
			"waf newcountries on waf_logs":               "1 country new or well up: " + strings.Replace(strings.Replace(strings.Replace(br, ")", "; you don't serve it)", 1), "80 answered with an error", "70 blocked", 1), "(80", "(70", 1) + "; 1 country new or well up in the newest 1 h of logs",
			"cloudwatch newcountries on cloudwatch_logs": "1 country new or well up: Brazil (1 user in from there; nobody in the 2 days before; you don't serve it); 1 country new or well up in the newest 1 h of logs",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.o.Source, tt.o.GeoIP = dir, countriesGeo(t)
			e := load(t, tt.o)
			e.opts.Alerts = signRules(t, rules...)
			got := map[string]string{}
			for _, c := range e.checkAlerts(ctx, now) {
				got[c.Rule+" on "+c.Table] = c.Value + "; " + c.Detail
			}
			for k, want := range tt.want {
				if got[k] != want {
					t.Errorf("%s:\n%s\nwant\n%s", k, got[k], want)
				}
				delete(got, k)
			}
			if len(got) != 0 {
				t.Errorf("also %v", got)
			}
			// Again: what is usual is known, and nothing is new.
			if n := len(e.usualBy); n != 3 {
				t.Errorf("%d kept", n)
			}
			for _, c := range e.checkAlerts(ctx, now.Add(time.Minute)) {
				if c.Firing || !strings.HasPrefix(c.Value, "no other countries new or well up") {
					t.Errorf("again: %+v", c)
				}
			}
		})
	}

	e := load(t, Options{Source: dir, GeoIP: countriesGeo(t)})
	// Max was the first from Germany, a day after the log began.
	fired := map[string]int{"newcountries": 1, "cloudwatch newcountries": 2}
	for s, b := range backtest(t, e, BacktestOptions{}, "newcountries", "cloudwatch newcountries") {
		if b.Error != "" || b.Fired != fired[s] || b.Unknown == 0 || !strings.Contains(b.UnknownWhy, "the first 24 h") || !strings.Contains(b.Episodes[len(b.Episodes)-1].Value, "Brazil") {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}
	// A digest tells of each once: a day of it, which is as long as there are
	// logs before it.
	d, err := e.Digest(ctx, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(d.Lines(), "\n")
	for _, want := range []string{
		"1 country new or well up: VN (70 requests from 7 addresses, 70 blocked; none in the day before)",
		"Brazil (80 requests from 6 addresses, 80 answered with an error; none in the day before)",
		"2 countries new or well up: Brazil (1 user in from there; nobody in the day before); Germany (1 user in from there; nobody in the day before)",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("digest: no %q in\n%s", want, text)
		}
	}

	// Without GeoIP, or with hidden addresses, it can't tell, and says so.
	for want, o := range map[string]Options{"geoip download": {}, "hid": {GeoIP: countriesGeo(t), Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")}} {
		o.Source, o.Alerts = dir, signRules(t, "newcountries")
		if _, err := Open(o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// It reads each kind of log that has clients, as the samples are written.
func TestNewCountriesSamples(t *testing.T) {
	for _, f := range []string{"alb", "elb", "cloudfront", "s3", "waf", "nlb", "apigw", "web", "cloudflare", "cloudwatch"} {
		t.Run(f, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 1500, Seed: 3, Format: f, Scanners: true}); err != nil {
				t.Fatal(err)
			}
			e := load(t, Options{Source: dir, Format: f, GeoIP: mapGeo(t)})
			rule := "newcountries/2h"
			if f == "cloudwatch" {
				rule = "cloudwatch newcountries/2h"
			}
			b := backtest(t, e, BacktestOptions{}, rule)[rule]
			if b.Error != "" || b.Checks == 0 || b.Unknown == b.Checks {
				t.Errorf("%+v", b)
			}
		})
	}
}

// What all do alike is no country's.
func TestNewCountriesTogether(t *testing.T) {
	l := &countryLog{}
	for _, tt := range []struct {
		n, clients, was int64
		grew            float64
		want            bool
	}{
		{50, 3, 0, 1, true}, {49, 3, 0, 1, false}, {50, 2, 0, 1, false},
		{90, 9, 30, 1, true}, {89, 9, 30, 1, false}, {79, 9, 30, 0.1, false},
		{90, 9, 30, 2, false}, {180, 9, 30, 2, true},
	} {
		if got := l.up(tt.n, tt.clients, tt.was, tt.grew); got != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
	u := &countryLog{users: true}
	for _, tt := range []struct {
		n, was int64
		want   bool
	}{{1, 0, true}, {2, 1, false}, {4, 1, true}, {5, 2, false}, {6, 2, true}} {
		if got := u.up(tt.n, 1, tt.was, 1); got != tt.want {
			t.Errorf("users %+v: %v", tt, got)
		}
	}
}
