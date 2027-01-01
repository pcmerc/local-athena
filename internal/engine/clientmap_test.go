package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
	"github.com/pcmerc/local-athena/internal/sample"
)

func mapGeo(t *testing.T) *geoip.DB {
	t.Helper()
	dir := t.TempDir()
	geoiptest.Write(t, filepath.Join(dir, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24":  geoiptest.Country("US", "United States"),
		"198.51.100.0/24": geoiptest.Country("DE", "Germany"),
		"192.0.2.0/24":    geoiptest.Country("BR", "Brazil"),
		"3.0.0.0/8":       geoiptest.Country("FR", "France"),
	})
	db, err := geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

var mapAt = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

// mapLogs are two hours of a load balancer's log, WAF's and an
// application's: the second has clients in Brazil, and far more in Germany.
func mapLogs(t *testing.T) string {
	dir := t.TempDir()
	var lb, waf []string
	add := func(after time.Duration, ip, url, agent string, status int) {
		lb = append(lb, changeLine(mapAt.Add(after), ip, agent, "10.0.0.1:80", url, status, 0.05))
	}
	block := func(after time.Duration, ip, country string) {
		waf = append(waf, strings.Replace(traceWAF(mapAt.Add(after), ip, "1-"+fmt.Sprint(len(waf)), "BLOCK"), `"country":"US"`, `"country":"`+country+`"`, 1))
	}
	for h := range 2 {
		at := func(i int) time.Duration {
			return time.Duration(h)*time.Hour + time.Minute + time.Duration(i)*time.Second
		}
		for i := range 60 { // as many in both
			add(at(i), fmt.Sprintf("203.0.113.%d", 1+i%4), "/home", "Mozilla/5.0", 200)
		}
		for i := range 10 + 40*h {
			add(at(i), fmt.Sprintf("198.51.100.%d", 1+i%(2+4*h)), "/home", "Mozilla/5.0", []int{200, 404, 502}[i%3])
		}
		add(at(1), "10.0.0.5", "/health", "probe", 200)
		for i := range 20 * h {
			add(at(i), "192.0.2.7", fmt.Sprintf("/find?q=1%%27+OR+1%%3D1+--+%d", i), "sqlmap/1.7", 200)
		}
		block(at(2), "203.0.113.1", "US")
		for i := range 15 * h {
			block(at(i), "3.3.3.3", "FR")
		}
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lb...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/1_waflogs_us-east-1_acl_a.log.gz"), waf...)
	l := &loginLines{t: t}
	l.worked(2*time.Minute, "jane", "203.0.113.1")
	for i := range 12 {
		l.failed(70*time.Minute+time.Duration(i)*time.Second, fmt.Sprintf("user%d", i%3), fmt.Sprintf("192.0.2.%d", 50+i%2))
	}
	l.worked(80*time.Minute, "jane", "203.0.113.1")
	l.worked(81*time.Minute, "lee", "203.0.113.2")
	l.worked(118*time.Minute, "lee", "203.0.113.2")
	l.write(dir, "shop")
	return dir
}

// mapText is a map's rows, one a line: country, the figures, and how it
// changed.
func mapText(t *testing.T, m *ClientMap) string {
	t.Helper()
	if m.Countries == nil {
		return "nothing"
	}
	var out []string
	for i := range m.Countries.Result.Rows {
		code := col(t, m.Countries.Result, i, "country")
		s := code
		for _, c := range m.Countries.Result.Columns[2:] {
			s += " " + c + "=" + col(t, m.Countries.Result, i, c)
		}
		for _, c := range m.Countries.Result.Columns {
			if w := m.Changes[code][c]; w != "" {
				s += " (" + c + " " + w + ")"
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func TestClientMap(t *testing.T) {
	dir := mapLogs(t)
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := load(t, Options{Source: dir, GeoIP: mapGeo(t), Lazy: lazy})
			req := DashboardRequest{From: "2026-12-10T11:00:00Z", To: "2026-12-10T12:00:00Z"}
			look := func(table, layer string, f DashboardFilter) *ClientMap {
				t.Helper()
				r := MapRequest{DashboardRequest: req, Layer: layer}
				r.Table, r.Filter = table, f
				m, err := e.ClientMap(context.Background(), r)
				if err != nil {
					t.Fatalf("%s %s: %v", table, layer, err)
				}
				if layer != "" && m.Layer != layer {
					t.Errorf("%s: layer %s, want %s", table, m.Layer, layer)
				}
				return m
			}
			traffic := "US requests=60 requests_before=60 clients=4 clients_before=4 5xx=0 5xx_before=0 4xx=0 4xx_before=0\n" +
				"DE requests=50 requests_before=10 clients=6 clients_before=2 5xx=16 5xx_before=3 4xx=17 4xx_before=3 (requests up) (clients up) (5xx up) (4xx up)\n" +
				"BR requests=20 requests_before=0 clients=1 clients_before=0 5xx=0 5xx_before=0 4xx=0 4xx_before=0 (requests new)\n" +
				"- requests=1 requests_before=1 clients=1 clients_before=1 5xx=0 5xx_before=0 4xx=0 4xx_before=0"
			m := look("", "", DashboardFilter{})
			if got := mapText(t, m); got != traffic {
				t.Errorf("traffic:\n%s\nwant\n%s", got, traffic)
			}
			var ids []string
			for _, l := range m.Layers {
				ids = append(ids, l.ID+"@"+l.Table)
			}
			if got, want := strings.Join(ids, " "), "requests@alb_logs clients@alb_logs 5xx@alb_logs 4xx@alb_logs suspects@alb_logs attacks@alb_logs logins@cloudwatch_logs waf@waf_logs"; got != want {
				t.Errorf("layers: %s, want %s", got, want)
			}
			if got, want := strings.Join(m.Tables, " "), "alb_logs waf_logs cloudwatch_logs"; got != want || m.Attribution == "" || m.Kind != "http" || m.Uncompared != "" || m.CompareFrom != "2026-12-10T10:00:00Z" {
				t.Errorf("map: %s, want %s; %+v", got, want, m)
			}
			for _, c := range []struct {
				table, layer string
				f            DashboardFilter
				want         string
			}{
				{"", "clients", DashboardFilter{Status: "4xx"}, "DE requests=17 requests_before=3 clients=2 clients_before=2 5xx=0 5xx_before=0 4xx=17 4xx_before=3 (requests up) (4xx up)"},
				{"", "attacks", DashboardFilter{}, "BR attacks=20 attacks_before=0 clients=1 clients_before=0 2xx=20 (attacks new)"},
				{"", "suspects", DashboardFilter{}, "BR suspects=1 suspects_before=0 requests=20 risk=*\nDE suspects=0 suspects_before=1 requests=0 risk=0"},
				{"", "logins", DashboardFilter{Status: "5xx"}, "BR failed=12 failed_before=0 clients=2 clients_before=0 users=3 (failed new)"},
				{"", "waf", DashboardFilter{Status: "5xx"}, "FR blocked=15 blocked_before=0 clients=1 clients_before=0 (blocked new)\nUS blocked=1 blocked_before=1 clients=1 clients_before=1"},
				{"waf_logs", "bad", DashboardFilter{}, "FR requests=15 requests_before=0 clients=1 clients_before=0 blocked=15 blocked_before=0 (requests new) (blocked new)\n" +
					"US requests=1 requests_before=1 clients=1 clients_before=1 blocked=1 blocked_before=1"},
				{"cloudwatch_logs", "users", DashboardFilter{}, "US users=2 users_before=1 clients=2 clients_before=1 lines=3"},
			} {
				m := look(c.table, c.layer, c.f)
				got := mapText(t, m)
				if i := strings.Index(c.want, "risk=*"); i >= 0 {
					got = got[:min(i, len(got))] + "risk=*" + got[strings.IndexAny(got+"\n", "\n"):]
					c.want = strings.Split(c.want, "\n")[0]
					got = strings.Split(got, "\n")[0]
				}
				if !strings.HasPrefix(got, c.want) {
					t.Errorf("%s %s:\n%s\nwant\n%s", c.table, c.layer, got, c.want)
				}
			}
			// A country's addresses, with the rest of the map as it was.
			m = look("", "requests", DashboardFilter{Country: "de"})
			if got := mapText(t, m); got != traffic || m.Filter.Country != "DE" {
				t.Errorf("with a country picked:\n%s\n%s", m.Filter.Country, got)
			}
			if got, want := rowsText(t, m.Addresses.Result, "client_ip", "requests", "5xx", "4xx"), "198.51.100.1 | 9 | 0 | 0\n198.51.100.2 | 9 | 0 | 9\n"; !strings.HasPrefix(got, want) || len(m.Addresses.Result.Rows) != 6 || m.MoreAddresses != 0 {
				t.Errorf("Germany:\n%s\nwant\n%s", got, want)
			} else if by := rowsText(t, look("", "clients", DashboardFilter{Country: "DE"}).Addresses.Result, "client_ip", "requests", "5xx", "4xx"); by != got {
				t.Errorf("Germany, where the map counts clients:\n%s\nwant those with the most requests first:\n%s", by, got)
			}
			for layer, want := range map[string]string{"attacks": "192.0.2.7 | 20 | 20 | SQL injection", "suspects": "192.0.2.7 | *", "logins": "192.0.2.50 | 6\n192.0.2.51 | 6", "clients": "192.0.2.7 | 20"} {
				cols := map[string][]string{"attacks": {"attacks", "2xx", "what"}, "suspects": {"requests"}, "logins": {"failed"}, "clients": {"requests"}}[layer]
				r := MapRequest{DashboardRequest: req, Layer: layer, Addresses: true}
				r.Filter.Country = "BR"
				m, err := e.ClientMap(context.Background(), r)
				if err != nil || m.Countries != nil || m.Addresses == nil {
					t.Fatalf("%s: %+v, %v", layer, m, err)
				}
				if got := rowsText(t, m.Addresses.Result, append([]string{"client_ip"}, cols...)...); !strings.HasPrefix(got, strings.TrimSuffix(want, "*")) {
					t.Errorf("Brazil's %s:\n%s\nwant\n%s", layer, got, want)
				}
			}
			if got := rowsText(t, look("", "requests", DashboardFilter{Country: "-"}).Addresses.Result, "client_ip"); got != "10.0.0.5" {
				t.Errorf("unknown: %s", got)
			}
			// Nothing to compare with.
			all := MapRequest{DashboardRequest: DashboardRequest{Last: -1}}
			if m, err := e.ClientMap(context.Background(), all); err != nil || len(m.Changes) != 0 || m.Uncompared == "" {
				t.Errorf("all of it: %v, %v", m, err)
			}
			for _, r := range []MapRequest{{DashboardRequest: DashboardRequest{Table: "nope"}}, {DashboardRequest: DashboardRequest{Filter: DashboardFilter{Country: "D' OR 1=1"}}}, {DashboardRequest: DashboardRequest{Filter: DashboardFilter{Country: "USA"}}}} {
				if m, err := e.ClientMap(context.Background(), r); err == nil {
					t.Errorf("%+v: %+v", r, m)
				}
			}
		})
	}
}

// Without a GeoIP database there is what WAF says itself.
func TestClientMapNoGeoIP(t *testing.T) {
	e := load(t, Options{Source: mapLogs(t)})
	m, err := e.ClientMap(context.Background(), MapRequest{DashboardRequest: DashboardRequest{Last: 3600}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Layer != "waf" || m.Layers[1].Need != "geoip" || m.Layers[1].Missing != ErrNoGeoIP.Error() || m.Attribution != "" || !strings.HasPrefix(mapText(t, m), "FR blocked=15") {
		t.Errorf("%+v\n%s", m, mapText(t, m))
	}
	r := MapRequest{DashboardRequest: DashboardRequest{Table: "waf_logs", Last: 3600, Filter: DashboardFilter{Country: "FR"}}}
	if m, err = e.ClientMap(context.Background(), r); err != nil || m.Layer != "requests" || rowsText(t, m.Addresses.Result, "client_ip", "requests") != "3.3.3.3 | 15" {
		t.Errorf("%+v, %v", m, err)
	}
	r.Table = "cloudwatch_logs"
	if m, err = e.ClientMap(context.Background(), r); err != nil || m.Countries == nil || m.Layer != "waf" {
		t.Errorf("%+v, %v", m, err)
	}
}

// Every log there is, and every layer of each: as many as the dashboard has.
func TestClientMapSamples(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 600, Seed: 5, FilesPerDay: 2, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, GeoIP: mapGeo(t)})
	first, err := e.ClientMap(context.Background(), MapRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Tables) < 15 {
		t.Errorf("only %v", first.Tables)
	}
	for _, table := range first.Tables {
		m, err := e.ClientMap(context.Background(), MapRequest{DashboardRequest: DashboardRequest{Table: table, Last: 86400}})
		if err != nil {
			t.Errorf("%s: %v", table, err)
			continue
		}
		for _, l := range m.Layers {
			if l.Other && table != first.Table {
				continue // the same for each
			}
			r := MapRequest{DashboardRequest: DashboardRequest{Table: table, Last: 86400}, Layer: l.ID}
			r.Filter.Country = "-"
			m, err := e.ClientMap(context.Background(), r)
			if err != nil {
				t.Errorf("%s %s: %v", table, l.ID, err)
				continue
			}
			if m.Layer != l.ID || m.Countries == nil || m.Addresses == nil || len(m.Countries.Result.Rows) == 0 && !l.Attack {
				t.Errorf("%s %s: %+v", table, l.ID, m)
			}
		}
	}
	for _, table := range []string{"resolver_query_logs", "alb_health_check_logs"} {
		m, err := e.ClientMap(context.Background(), MapRequest{DashboardRequest: DashboardRequest{Table: table, Filter: DashboardFilter{Group: "x"}}})
		if err != nil || m.Table != first.Table || m.Note != "There are no addresses of clients in "+table+", so this is "+first.Table+"." || m.Filter.Group != "" {
			t.Errorf("%s: %+v, %v", table, m, err)
		}
	}
	none := load(t, Options{Source: resolverOnly(t)})
	if _, err := none.ClientMap(context.Background(), MapRequest{}); !errors.Is(err, ErrNoMap) {
		t.Errorf("resolver alone: %v", err)
	}
}

func resolverOnly(t *testing.T) string {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 50, Seed: 5, FilesPerDay: 1, Format: "resolver"}); err != nil {
		t.Fatal(err)
	}
	return dir
}
