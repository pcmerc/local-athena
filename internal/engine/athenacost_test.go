package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestAthenaCost(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 3, Rows: 3000, Seed: 2, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// What the files of a format, and of one day of it, add up to.
	sizes := func(format string, day time.Time) (all, oneDay int64, files int) {
		rows, err := e.db.QueryContext(ctx, "SELECT path, size FROM "+filesTable+" WHERE coalesce(format, 'alb') = ?", format)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			var n int64
			if err := rows.Scan(&p, &n); err != nil {
				t.Fatal(err)
			}
			all += n
			files++
			if d, ok := PathDate(e.underSource(p)); ok && d.Equal(day) {
				oneDay += n
			}
		}
		return all, oneDay, files
	}
	var maxT time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM alb_logs").Scan(&maxT); err != nil {
		t.Fatal(err)
	}
	day := maxT.UTC().Truncate(24 * time.Hour)
	albAll, albDay, albFiles := sizes("alb", day)
	if albDay == 0 || albDay >= albAll {
		t.Fatalf("sample: %d of %d bytes on %s", albDay, albAll, day)
	}

	// The whole table, whatever the columns.
	c, err := e.AthenaCost(ctx, "SELECT elb_status_code FROM alb_logs;")
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || c.Bytes != albAll || c.Files != albFiles || strings.Join(c.Tables, ",") != "alb_logs" || c.DayBytes != 0 || c.Days != 3 {
		t.Fatalf("whole table: %+v (want %d bytes in %d files)", c, albAll, albFiles)
	}
	if c.Cost != athenaDollars(albAll, DefaultAthenaPrice) || c.Cost < 10.0/1024/1024*5 {
		t.Errorf("cost %v", c.Cost)
	}
	// Planned as DuckDB prints it back: comments and DuckDB's own syntax
	// (FROM first, QUALIFY) keep their estimate.
	for _, q := range []string{
		"-- status codes\nSELECT elb_status_code FROM alb_logs; -- all of them",
		"FROM alb_logs SELECT client_ip, row_number() OVER (PARTITION BY client_ip ORDER BY time) AS n QUALIFY n = 1",
	} {
		if c2, err := e.AthenaCost(ctx, q); err != nil || c2 == nil || c2.Bytes != albAll || strings.Join(c2.Tables, ",") != "alb_logs" {
			t.Errorf("%q: %+v %v", q, c2, err)
		}
	}

	// One day, by a time filter DuckDB pushes into the scan.
	ts := func(t time.Time) string { return t.Format("2006-01-02 15:04:05") }
	for _, q := range []string{
		"SELECT count(*) FROM alb_logs WHERE time >= TIMESTAMP '" + ts(day.Add(2*time.Hour)) + "' AND time < TIMESTAMP '" + ts(day.Add(24*time.Hour)) + "'",
		"SELECT count(*) FROM alb_logs WHERE time >= '" + ts(day) + "' AND elb_status_code >= 500",
		"SELECT count(*) FROM alb_logs WHERE time BETWEEN '" + ts(day.Add(time.Hour)) + "' AND '" + ts(day.Add(3*time.Hour)) + "'",
	} {
		c, err := e.AthenaCost(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if c == nil || c.DayBytes != albDay || c.DayFrom != day.Format("2006-01-02") || c.DayTo != c.DayFrom || c.DayCost == 0 {
			t.Errorf("%s:\n%+v (want %d bytes on %s)", q, c, albDay, day.Format("2006-01-02"))
		}
	}
	// An OR, and a bound that isn't on time, read every day.
	for _, q := range []string{
		"SELECT count(*) FROM alb_logs WHERE time >= '" + ts(day) + "' OR elb_status_code = 500",
		"SELECT count(*) FROM alb_logs WHERE elb_status_code = 500",
	} {
		c, err := e.AthenaCost(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if c == nil || c.DayBytes != 0 || c.Bytes != albAll {
			t.Errorf("%s:\n%+v", q, c)
		}
	}

	// Two tables: both formats' files.
	_, _, wafFiles := sizes("waf", day)
	c, err = e.AthenaCost(ctx, "SELECT (SELECT count(*) FROM alb_logs) + (SELECT count(*) FROM waf_logs)")
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || strings.Join(c.Tables, ",") != "alb_logs,waf_logs" || c.Files != albFiles+wafFiles {
		t.Fatalf("two tables: %+v", c)
	}
	// A view over a log table counts the table under it.
	if _, err := e.db.ExecContext(ctx, "CREATE VIEW errs AS SELECT * FROM alb_logs WHERE elb_status_code >= 500"); err != nil {
		t.Fatal(err)
	}
	if c, err := e.AthenaCost(ctx, "SELECT count(*) FROM errs"); err != nil || c == nil || c.Bytes != albAll {
		t.Errorf("view: %+v, %v", c, err)
	}
	// A count DuckDB answers from the statistics, the filter keeping
	// every row: still every file.
	c, err = e.AthenaCost(ctx, "SELECT count(*) FROM alb_logs WHERE time >= '"+ts(day.AddDate(0, 0, -30))+"'")
	if err != nil || c == nil || c.Bytes != albAll || c.DayCost != 0 {
		t.Errorf("filter keeping all: %+v, %v", c, err)
	}
	// A time filter after the logs end: partitioned, no day's files, so
	// Athena's least.
	for _, q := range []string{
		"SELECT count(*) FROM alb_logs WHERE time >= '" + ts(day.AddDate(0, 0, 30)) + "'",
		"SELECT * FROM alb_logs WHERE time >= '" + ts(day.AddDate(0, 0, 30)) + "'",
	} {
		c, err := e.AthenaCost(ctx, q)
		if err != nil || c == nil || c.Bytes != albAll || c.DayBytes != 0 || c.DayCost != athenaDollars(0, c.Price) || c.DayFrom != "" {
			t.Errorf("%s:\n%+v, %v", q, c, err)
		}
		if line := FormatAthenaCost(c); !strings.Contains(line, "none of the days") {
			t.Errorf("line: %s", line)
		}
	}

	// Nothing to estimate: no log table, more than one statement, not a
	// SELECT.
	for _, q := range []string{
		"SELECT 1",
		"SELECT 1; SELECT count(*) FROM alb_logs",
		"DELETE FROM alb_logs",
		"   ",
		"SELECT * FROM " + filesTable,
	} {
		if c, err := e.AthenaCost(ctx, q); err != nil || c != nil {
			t.Errorf("%q: %+v, %v", q, c, err)
		}
	}
	var n int64
	if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM alb_logs").Scan(&n); err != nil || n == 0 {
		t.Fatalf("rows after the DELETE was asked about: %d, %v", n, err)
	}

	// The price can be set.
	e2 := open(t, Options{Source: dir, AthenaPrice: 6.75})
	if _, err := e2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c, err = e2.AthenaCost(ctx, "SELECT * FROM alb_logs")
	if err != nil || c == nil || c.Price != 6.75 || c.Cost != athenaDollars(albAll, 6.75) {
		t.Fatalf("price: %+v, %v", c, err)
	}
	if line := FormatAthenaCost(c); !strings.Contains(line, "$6.75 a TB") || !strings.Contains(line, "alb_logs") {
		t.Errorf("line: %s", line)
	}
}

func TestAthenaCostParquet(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 500, Seed: 1, Format: "alb"}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := e.AthenaCost(ctx, "SELECT count(*) FROM alb_logs")
	if err != nil || c == nil || c.Columnar {
		t.Fatalf("text files: %+v, %v", c, err)
	}
	// As if a Parquet file had been read too: Athena reads only some of
	// it, so the figure is at most.
	if _, err := e.db.ExecContext(ctx, "INSERT INTO "+filesTable+" (path, size, mtime, format) VALUES (?, 4096, 0, 'alb')",
		filepath.Join(dir, "2026", "12", "01", "part-0.parquet")); err != nil {
		t.Fatal(err)
	}
	c2, err := e.AthenaCost(ctx, "SELECT count(*) FROM alb_logs")
	if err != nil || c2 == nil || !c2.Columnar || c2.Bytes != c.Bytes+4096 || c2.Files != c.Files+1 {
		t.Fatalf("with Parquet: %+v, %v", c2, err)
	}
	if !strings.Contains(FormatAthenaCost(c2), "Parquet") {
		t.Errorf("line: %s", FormatAthenaCost(c2))
	}
}

func TestScanDays(t *testing.T) {
	d := func(s string) time.Time { t, _ := time.Parse("2006-01-02", s); return t }
	for _, tc := range []struct {
		filters  string
		all      bool
		from, to string
	}{
		{"", true, "", ""},
		{"(elb_status_code >= 500)", true, "", ""},
		{"((time >= '2026-12-01 05:00:00'::TIMESTAMP) AND (time < '2026-12-03 00:00:00'::TIMESTAMP))", false, "2026-12-01", "2026-12-02"},
		{"((time >= '2026-12-01 05:00:00'::TIMESTAMP) AND (time < '2026-12-03 00:00:01'::TIMESTAMP))", false, "2026-12-01", "2026-12-03"},
		{"(time > '2026-12-01 23:59:59.5'::TIMESTAMP)", false, "2026-12-01", ""},
		{"(time <= '2026-12-04 00:00:00'::TIMESTAMP)", false, "", "2026-12-04"},
		{"(time = '2026-12-04 10:00:00'::TIMESTAMP)", false, "2026-12-04", "2026-12-04"},
		{"((time >= '2026-12-05 00:00:00'::TIMESTAMP) AND (time < '2026-12-04 00:00:00'::TIMESTAMP))", false, "2026-12-05", "2026-12-03"},
		{"((time >= '2026-12-01 00:00:00'::TIMESTAMP) OR (elb_status_code = 500))", true, "", ""},
		// Another column called time-something is no bound.
		{"(request_time >= '2026-12-01 00:00:00'::TIMESTAMP)", true, "", ""},
	} {
		r := scanDays(tc.filters)
		var from, to string
		if !r.from.IsZero() {
			from = r.from.Format("2006-01-02")
		}
		if !r.to.IsZero() {
			to = r.to.Format("2006-01-02")
		}
		if r.all != tc.all || from != tc.from || to != tc.to {
			t.Errorf("%s: all %v %s..%s", tc.filters, r.all, from, to)
		}
		if r.none != (from > to && to != "") {
			t.Errorf("%s: none %v", tc.filters, r.none)
		}
		if !r.all && !r.none && tc.from != "" && !r.has(d(tc.from)) {
			t.Errorf("%s: lacks %s", tc.filters, tc.from)
		}
	}
	// The union of two ranges spans both.
	u := (&dayRange{from: d("2026-12-01"), to: d("2026-12-01")}).union(&dayRange{from: d("2026-12-05"), to: d("2026-12-06")})
	if u.all || !u.from.Equal(d("2026-12-01")) || !u.to.Equal(d("2026-12-06")) {
		t.Errorf("union %+v", u)
	}
	if u := (&dayRange{from: d("2026-12-01")}).union(&dayRange{to: d("2026-12-03")}); !u.all {
		t.Errorf("open union %+v", u)
	}
	if u := (&dayRange{none: true}).union(&dayRange{from: d("2026-12-01"), to: d("2026-12-02")}); u.none || u.all || !u.has(d("2026-12-02")) || u.has(d("2026-12-03")) {
		t.Errorf("union with none %+v", u)
	}
	if (&dayRange{none: true}).has(d("2026-12-01")) {
		t.Error("none has a day")
	}
}

func TestDollars(t *testing.T) {
	for in, want := range map[float64]string{
		0: "$0.00", 12.345: "$12.35", 1: "$1.00", 0.5: "$0.50", 0.05: "$0.050",
		0.0123: "$0.012", 0.0000476837: "$0.000048", 1e-12: "$0.00000000",
	} {
		if got := Dollars(in); got != want {
			t.Errorf("%v: %s, want %s", in, got, want)
		}
	}
	if athenaDollars(1, 5) != float64(10<<20)/(1<<40)*5 {
		t.Error("10 MB minimum")
	}
	if athenaDollars(11<<20+1, 5) != float64(12<<20)/(1<<40)*5 {
		t.Error("rounds up to the MB")
	}
}
