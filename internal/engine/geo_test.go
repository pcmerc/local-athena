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
)

func testGeoDB(t *testing.T) *geoip.DB {
	t.Helper()
	dir := t.TempDir()
	geoiptest.Write(t, filepath.Join(dir, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24":  geoiptest.Country("US", "United States"),
		"198.51.100.0/24": geoiptest.Country("DE", "Germany"),
		"3.120.0.0/16":    geoiptest.Country("DE", "Germany"),
	})
	geoiptest.Write(t, filepath.Join(dir, "asn.mmdb"), "DBIP-ASN-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24": geoiptest.ASN(16509, "Amazon.com, Inc."),
	})
	db, err := geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func geoFixture(t *testing.T, lazy bool, geo *geoip.DB) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 6; i++ { // US, AS16509
		lines = append(lines, traceALB(at.Add(time.Duration(i)*time.Second), "lb-a", fmt.Sprintf("203.0.113.%d:4000", 1+i%2), "/us", "-"))
	}
	for i := 0; i < 3; i++ { // Germany, no ASN known
		lines = append(lines, traceALB(at.Add(time.Duration(i)*time.Second), "lb-a", "198.51.100.9:4000", "/de", "-"))
	}
	lines = append(lines, traceALB(at, "lb-a", "10.0.0.5:4000", "/private", "Root=1-67890000-aaaaaaaaaaaaaaaaaaaaaaaa"))
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	o := Options{Source: dir, Lazy: lazy, GeoIP: geo}
	if !lazy {
		o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestGeoIP(t *testing.T) {
	geo := testGeoDB(t)
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := geoFixture(t, lazy, geo)
			ctx := context.Background()

			if got := rowString(t, e, `SELECT geo_country('203.0.113.7'), geo_country_name('203.0.113.7:443'), geo_asn('203.0.113.7'), geo_org('203.0.113.7'),
				geo_country('198.51.100.1'), geo_asn('198.51.100.1'), geo_country('10.0.0.1'), geo_country(NULL), geo_country('x''); DROP TABLE alb_logs; --')`); got != "US|United States|16509|Amazon.com, Inc.|DE|NULL|NULL|NULL|NULL" {
				t.Errorf("functions: %s", got)
			}
			if got := rowString(t, e, `SELECT string_agg(c || '=' || n, ',' ORDER BY c) FROM (SELECT coalesce(geo_country(client_ip), '-') AS c, count(*) AS n FROM alb_logs GROUP BY 1)`); got != "-=1,DE=3,US=6" {
				t.Errorf("per country: %s", got)
			}

			d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
			if err != nil {
				t.Fatal(err)
			}
			if !d.GeoIP || col(t, d.Panels["countries"].Result, 0, "country") != "US" || col(t, d.Panels["countries"].Result, 0, "clients") != "2" ||
				col(t, d.Panels["networks"].Result, 0, "asn") != "AS16509" || col(t, d.Panels["networks"].Result, 1, "asn") != "-" ||
				col(t, d.Panels["clients"].Result, 0, "country") == "" {
				t.Errorf("panels: %v %v %v", d.Panels["countries"].Result.Rows, d.Panels["networks"].Result.Rows, d.Panels["clients"].Result.Rows)
			}
			for f, want := range map[DashboardFilter]string{
				{Country: "US"}: "6", {Country: "de"}: "3", {Country: "-"}: "1",
				{ASN: "AS16509"}: "6", {ASN: "16509"}: "6", {ASN: "-"}: "4",
				{Country: "DE", ASN: "-"}: "3", {Country: "JP"}: "0",
			} {
				d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: f})
				if err != nil {
					t.Fatalf("%+v: %v", f, err)
				}
				if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != want {
					t.Errorf("%+v: %s requests, want %s", f, got, want)
				}
			}
			for _, f := range []DashboardFilter{{Country: "USA"}, {Country: "U'"}, {Country: "US' OR '1'='1"}, {ASN: "AS1x"}, {ASN: "1; DROP TABLE alb_logs"}, {ASN: "99999999999"}} {
				if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: f}); err == nil {
					t.Errorf("%+v: no error", f)
				}
			}

			tr, err := e.Trace(ctx, TraceRequest{Table: "alb_logs", Time: "2026-12-10T10:00:00Z", Client: "203.0.113.1"})
			if err != nil || tr.ClientGeo == nil || tr.ClientGeo.Country != "US" || tr.ClientGeo.ASN != 16509 {
				t.Errorf("trace geo: %+v %v", tr, err)
			}
			if g := e.Info().GeoIP; g == nil || len(g.Files) != 2 || g.Attribution == "" || len(g.Functions) != 5 {
				t.Errorf("info: %+v", g)
			}
			if one(t, e, "SELECT count(*) FROM alb_logs")[0] != int64(10) {
				t.Error("alb_logs changed")
			}
		})
	}
}

func TestNoGeoIP(t *testing.T) {
	e := geoFixture(t, false, nil)
	ctx := context.Background()
	_, err := e.Query(ctx, "SELECT geo_country('203.0.113.7')", 10, "")
	if err == nil || !strings.Contains(err.Error(), "geoip download") {
		t.Errorf("without a database: %v", err)
	}
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if e.Info().GeoIP != nil {
		t.Error("info has GeoIP")
	}
	if d.GeoIP || d.Panels["countries"] != nil || d.Panels["networks"] != nil || len(d.Panels["clients"].Result.Columns) != 5 {
		t.Errorf("geo panels without a database: %v", d.Panels["clients"].Result.Columns)
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Country: "US"}}); !errors.Is(err, ErrNoGeoIP) {
		t.Errorf("country filter without a database: %v", err)
	}
	if tr, err := e.Trace(ctx, TraceRequest{Table: "alb_logs", Time: "2026-12-10T10:00:00Z", Client: "203.0.113.1"}); err != nil || tr.ClientGeo != nil {
		t.Errorf("trace: %+v %v", tr, err)
	}
}

// Without a cache a filter looks its values up for each row, and picks the
// rows it does with one. A line that says "-" for its client has no place.
func TestFiltersPerRow(t *testing.T) {
	dir, geo := t.TempDir(), testGeoDB(t)
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i, client := range []string{"203.0.113.1:4000", "203.0.113.2:4000", "198.51.100.9:4000", "10.0.0.5:4000", "10.0.0.6:4000", "-"} {
		lines = append(lines, traceALB(at.Add(time.Duration(i)*time.Second), "lb-a", client, "/", "-"))
	}
	lines = append(lines, strings.Replace(traceALB(at, "lb-a", "203.0.113.3:4000", "/", "-"), "curl/8", "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", 1))
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	cached, lazy := load(t, Options{Source: dir, GeoIP: geo}), load(t, Options{Source: dir, Lazy: true, GeoIP: geo})
	for _, c := range []struct {
		f    DashboardFilter
		want int64
	}{
		{DashboardFilter{Country: "us"}, 3}, {DashboardFilter{Country: "-"}, 3}, {DashboardFilter{ASN: "AS16509"}, 3}, {DashboardFilter{ASN: "-"}, 4},
		{DashboardFilter{ClientIP: "203.0.113.0/31"}, 1}, {DashboardFilter{UAKind: "browser"}, 1}, {DashboardFilter{Country: "US", UAKind: "browser", ClientIP: "203.0.113.0/24"}, 1},
	} {
		for name, e := range map[string]*Engine{"cached": cached, "lazy": lazy} {
			d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1, Filter: c.f})
			if err != nil {
				t.Fatalf("%s %+v: %v", name, c.f, err)
			}
			if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != fmt.Sprint(c.want) {
				t.Errorf("%s %+v: %s requests, want %d", name, c.f, got, c.want)
			}
		}
	}
}

// Without a cache every panel reads the files itself, some a dozen times: what
// those readers set aside has to fit a small memory limit when the logs are
// small, and the filters must not read them once more each. More threads than cores open more readers at
// once, as slower file access does.
func TestLazyMemory(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		traceALB(at, "lb-a", "198.51.100.9:4000", "/de", "-"))
	e := open(t, Options{Source: dir, Lazy: true, GeoIP: testGeoDB(t), MemoryLimit: "700MB", Threads: 16})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1, Filter: DashboardFilter{Country: "DE", ASN: "-"}}); err != nil {
		t.Error(err)
	}
}

// With Lazy, a query that names the tables many times runs alone, others two
// at a time; otherwise nothing waits.
func TestLazySlots(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		traceALB(at, "lb-a", "198.51.100.9:4000", "/de", "-"))
	for _, lazy := range []bool{false, true} {
		e := open(t, Options{Source: dir, Lazy: lazy})
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		s := e.newLazySlots()
		if (s != nil) != lazy {
			t.Fatalf("lazy=%v: slots %v", lazy, s)
		}
		s.take("SELECT 1 FROM alb_logs")() // no slots: nothing to wait for
		if !lazy {
			continue
		}
		light := strings.Repeat("SELECT 1 FROM alb_logs, not_alb_logs, alb_logs_2;", lazyReads)
		heavy := light + "SELECT 1 FROM alb_logs"
		free := func(n int64) bool {
			ok := s.sem.TryAcquire(n)
			if ok {
				s.sem.Release(n)
			}
			return ok
		}
		done := s.take(light)
		if !free(1) || free(2) {
			t.Error("a light query takes other than one slot")
		}
		done()
		done = s.take(heavy)
		if free(1) {
			t.Error("another query runs next to a heavy one")
		}
		done()
		if !free(lazyWorkers) {
			t.Error("slots left taken")
		}
	}
}
