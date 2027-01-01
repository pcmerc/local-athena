package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/sample"
)

func findLine(t *testing.T, r *HideFinds, start string) HideFind {
	t.Helper()
	for _, f := range r.Finds {
		if strings.HasPrefix(f.Pattern, start) {
			return f
		}
	}
	t.Errorf("nothing found for %s, only %v", start, r.Finds)
	return HideFind{}
}

// Each column of each format that can have personal data in it is looked
// through.
func TestFindHideEveryFormat(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 60, Seed: 5, FilesPerDay: 1, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: -1})
	before, err := e.FindHide(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if before.Rows == 0 || before.Rows != before.Of || len(before.Skipped) > 0 {
		t.Errorf("looked at %d of %d rows, not at %v", before.Rows, before.Of, before.Skipped)
	}
	planted, tables := map[string]bool{}, int64(0)
	for _, st := range e.Stats().Tables {
		f := logformat.ByName(st.Format)
		var set []string
		for col, kind := range hideSpecs[f.Name].kinds {
			v := "opened MRN 4471829"
			switch kind {
			case hidepaths.Addr, hidepaths.Method, hidepaths.Protocol:
				continue
			case hidepaths.Path, hidepaths.URL, hidepaths.Link:
				v = "/view/mrn/4471829"
			case hidepaths.RequestLine:
				v = "GET /view/mrn/4471829 HTTP/1.1"
			case hidepaths.Query:
				v = "id=MRN-4471829"
			case hidepaths.JSON, hidepaths.Message, hidepaths.Call, hidepaths.Finding:
				v = `{"note":"opened MRN 4471829"}`
			}
			set = append(set, alb.SQLIdent(col)+" = "+logformat.SQLString(v))
			planted[st.Table+"."+col] = true
		}
		if len(set) == 0 {
			if f.Name != "tgw" {
				t.Errorf("%s has no column to look through", st.Table)
			}
			continue
		}
		tables++
		if _, err := e.db.Exec(fmt.Sprintf("UPDATE %s SET %s WHERE rowid IN (SELECT rowid FROM %[1]s LIMIT 7)", alb.SQLIdent(st.Table), strings.Join(set, ", "))); err != nil {
			t.Fatalf("%s: %v", st.Table, err)
		}
	}
	r, err := e.FindHide(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	mrn := findLine(t, r, `text \bMRN`)
	if want := 7 * tables; !mrn.Sure || mrn.Rows != want {
		t.Errorf("%d rows, want %d: %+v", mrn.Rows, want, mrn)
	}
	for _, c := range mrn.Columns {
		if at := c.Table + "." + c.Column; !planted[at] || c.Rows != 7 {
			t.Errorf("%s: %d rows", at, c.Rows)
		} else {
			delete(planted, at)
		}
	}
	if len(planted) > 0 {
		t.Errorf("not found in %v", planted)
	}
}

// What is found is what the lines hide: with them in the file nothing more
// is. And the text itself is in nothing that comes back.
func TestFindHide(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	at := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	var events []string
	log := func(n int, msg func(i int) string) {
		for i := range n {
			events = append(events, cwEvent(t, at, "/ecs/app", "a", msg(i)))
		}
	}
	log(9, func(i int) string { return fmt.Sprintf("saved chart of Zelda Quimby (zelda%d@example.org)", i) })
	log(8, func(i int) string {
		return fmt.Sprintf(`{"level":"info","msg":"saved","patient":{"name":"Zelda Quimby","mrn":%d}}`, 4471829+i)
	})
	log(6, func(i int) string { return fmt.Sprintf("study EP-00482%02d ready", i) })
	log(6, func(i int) string { return "study QUIMBY-19710311 ready" })
	log(30, func(i int) string { return fmt.Sprintf("order %d saved in 35 ms for the checkout service", i) })
	writeGz(t, filepath.Join(dir, at.Format("2006/01/02"), logformat.ChunkName(at, "p1", 1, logformat.CloudWatch)), events...)
	line := func(i int) string {
		return fmt.Sprintf(`203.0.113.7 - - [02/Dec/2024:10:10:%02d +0000] "GET /api/patients/55%d?dob=1971-03-11 HTTP/1.1" 200 12 "-" "curl/8"`, i, i)
	}
	writeGz(t, filepath.Join(dir, "web.log.gz"), line(1), line(2), line(3), "a line about Zelda Quimby, 617-555-0142")

	opts := Options{Source: dir, RollupRows: -1}
	e := load(t, opts)
	r, err := e.FindHide(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	r.ElapsedMS = 0 // any digits
	b, _ := json.Marshal(r)
	for _, s := range []string{"Zelda", "Quimby", "QUIMBY", "example.org", "44718", "19710311", "00482", "1971-03", "0142"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%s is told: %s", s, b)
		}
	}
	var got []string
	for i, f := range r.Finds {
		got = append(got, f.Pattern)
		if i > 0 && f.Sure && !r.Finds[i-1].Sure {
			t.Errorf("%s comes after one that isn't sure", f.Pattern)
		}
	}
	for start, rows := range map[string]int64{"text {email}": 9, "field patient": 8, "/**/patients/*": 3, "field dob": 3, "text {phone}": 1, "names": 10, `text \bEP[-_#]?`: 6, "strict messages": 29} {
		if f := findLine(t, r, start); f.Rows != rows {
			t.Errorf("%s: %d rows, want %d", start, f.Rows, rows)
		}
	}
	if len(got) != 8 || got[len(got)-1] != "strict messages" {
		t.Errorf("found %q", got)
	}
	if c := findLine(t, r, "names").Columns; len(c) != 2 || c[0] != (HideFindColumn{"cloudwatch_logs", "message", 9}) || c[1] != (HideFindColumn{"web_logs_unparsed", "line", 1}) {
		t.Errorf("columns %+v", c)
	}

	opts.Hide = hideFile(t, nil, slices.DeleteFunc(got, func(l string) bool { return l == "strict messages" })...)
	r, err = load(t, opts).FindHide(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Finds) != 0 {
		t.Errorf("still found %+v", r.Finds)
	}

	// Of a large log, a part; with no time, what it couldn't look at.
	defer func(n int64, d time.Duration) { findRows, findTime = n, d }(findRows, findTime)
	findRows = 12
	for name, o := range map[string]Options{"cache": {Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: -1}, "lazy": {Source: dir, Lazy: true}} {
		if r, err = load(t, o).FindHide(ctx, false); err != nil || r.Of != 63 || r.Rows < 5 || r.Rows > 40 {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	// Every row, however few are enough.
	if r, err = e.FindHide(ctx, true); err != nil || r.Rows != 63 {
		t.Errorf("every row: %+v, %v", r, err)
	}
	findTime = 0 // over at once, also where the clock ticks coarsely
	if r, err = e.FindHide(ctx, false); err != nil || len(r.Skipped) != 3 || r.Rows != 0 || len(r.Finds) != 0 {
		t.Errorf("no time: %+v, %v", r, err)
	}
	over, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.FindHide(over, false); !errors.Is(err, ErrCancelled) {
		t.Errorf("cancelled: %v", err)
	}
}
