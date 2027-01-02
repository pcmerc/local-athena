package engine

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

// What a dashboard shows doesn't depend on the order its table's rows are
// in, which is as the files were read and as DuckDB's threads come to them:
// of several values or rows that are equal in what a panel goes by, it is
// always the same ones.
func TestSteadyDashboards(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 1200, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, GeoIP: mapGeo(t)})
	var tables []string
	for _, tb := range e.tables {
		if tb.format.Dash != nil || boards[tb.format.Name] != nil {
			tables = append(tables, tb.name)
		}
	}
	panels := func() map[string][][]any {
		out := map[string][][]any{}
		for _, table := range tables {
			d, err := e.Dashboard(ctx, DashboardRequest{Table: table, Last: -1})
			if err != nil {
				t.Fatalf("%s: %v", table, err)
			}
			for name, p := range d.Panels {
				if p != nil && p.Result != nil {
					out[table+" "+name] = p.Result.Rows
				}
			}
		}
		return out
	}
	was := panels()
	for seed := range 2 {
		mix := []string{fmt.Sprintf("SELECT setseed(0.%d)", seed+1)}
		for _, table := range tables {
			mix = append(mix, "CREATE OR REPLACE TABLE "+table+" AS SELECT * FROM "+table+" ORDER BY random()")
		}
		if err := e.exec(ctx, mix...); err != nil {
			t.Fatal(err)
		}
		is := panels()
		for name, a := range was {
			b := is[name]
			if len(a) != len(b) {
				t.Errorf("%s: %d rows, and %d", name, len(a), len(b))
				continue
			}
			for i := range a {
				if !slices.EqualFunc(a[i], b[i], sameCell) {
					t.Errorf("%s: row %d is another:\n%v\n%v", name, i+1, a[i], b[i])
					delete(was, name)
					break
				}
			}
		}
	}
}

// sameCell is whether two cells are the same, but for the last digits of a
// sum, which are of the order it was added in, and so for whether a figure
// of it was rounded up or down.
func sameCell(a, b any) bool {
	x, ok := a.(float64)
	y, ok2 := b.(float64)
	if !ok || !ok2 {
		return fmt.Sprint(a) == fmt.Sprint(b)
	}
	decimals := func(f float64) int {
		_, after, _ := strings.Cut(strconv.FormatFloat(f, 'f', -1, 64), ".")
		return len(after)
	}
	step := math.Pow10(-max(decimals(x), decimals(y)))
	return math.Abs(x-y) <= max(1e-9*math.Abs(x), 1.01*step)
}

// Of several values as common, mode() is whichever DuckDB's threads came to
// first, unless it has an order: modeSQL's.
func TestModesInOrder(t *testing.T) {
	files, err := filepath.Glob("../*/*.go")
	if err != nil || len(files) < 100 {
		t.Fatal(len(files), err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if n := strings.Count(line, "mode("); n > strings.Count(line, "ORDER BY") && !strings.HasPrefix(strings.TrimSpace(line), "//") && modeRe.MatchString(line) {
				t.Errorf("%s:%d: mode() with no ORDER BY in it", f, i+1)
			}
		}
	}
}

var modeRe = regexp.MustCompile(`(^|[^A-Za-z_.])mode\(`)
