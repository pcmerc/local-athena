package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

// hideKeyFor is an Options.HideKey with a key of its own.
func hideKeyFor(key string) func() (*redact.Redactor, error) {
	return func() (*redact.Redactor, error) { return redact.New([]byte(key)), nil }
}

// ofMessage is whether a column says what a message does of a login: it has
// what the message still says once text is hidden in it.
func ofMessage(table, col string) bool {
	return table == logformat.CloudWatch.Table && strings.Contains(madeCols["cloudwatch"][col], readFunc)
}

// columnText is allText by table and column: the columns text can be hidden
// in, and the ones whose text is the log's own. The tables are read once: a
// lazy one parses its logs, and hides them, each time.
func columnText(t *testing.T, e *Engine) (hides, shown map[string][]string) {
	t.Helper()
	format := map[string]hideSpec{}
	for _, f := range logformat.All {
		format[f.Table] = hideSpecs[f.Name]
	}
	hides, shown = map[string][]string{}, map[string][]string{}
	for _, l := range strings.Split(allText(t, e), "\n") {
		at, v, _ := strings.Cut(l, "\t")
		table, col, _ := strings.Cut(at, ".")
		if s, ok := format[table]; ok && slices.Contains(s.shown, col) && !ofMessage(table, col) {
			shown[at] = append(shown[at], v)
		} else if ok {
			hides[at] = append(hides[at], v)
		}
	}
	return hides, shown
}

// distinct counts the values in each of cols, in one query.
func distinct(t *testing.T, e *Engine, table string, cols []string) []int {
	t.Helper()
	n, dest, q := make([]int, len(cols)), make([]any, len(cols)), make([]string, len(cols))
	for i, c := range cols {
		dest[i], q[i] = &n[i], "count(DISTINCT "+c+")"
	}
	if err := e.db.QueryRow("SELECT " + strings.Join(q, ", ") + " FROM " + table).Scan(dest...); err != nil {
		t.Fatal(err)
	}
	return n
}

var (
	testIPv4 = regexp.MustCompile(`(?:^|[^0-9./])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:[^0-9.]|$)`)
	testIPv6 = regexp.MustCompile(`\b2001:[0-9a-f:]+[0-9a-f]\b`)
)

func addressesIn(s string) []string {
	var out []string
	for _, m := range testIPv4.FindAllStringSubmatch(s, -1) {
		if a, err := netip.ParseAddr(m[1]); err == nil && !strings.HasSuffix(m[1], ".0.0.0") {
			out = append(out, a.String())
		}
	}
	return append(out, testIPv6.FindAllString(s, -1)...)
}

// Text, and addresses, that are to be hidden are in no column of any table
// of any format, but for the ones that hold the log's own words; and those
// stay as they were.
func TestHideTextEveryFormat(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 400, Seed: 5, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	ref := load(t, Options{Source: dir})
	was, wasShown := columnText(t, ref)
	for _, vs := range wasShown {
		slices.Sort(vs)
	}
	addrs := map[string]bool{}
	for _, vs := range was {
		for _, v := range vs {
			for _, a := range addressesIn(v) {
				addrs[a] = true
			}
		}
	}
	// Some of what is in each column that text can be in.
	texts := map[string]bool{}
	for _, f := range logformat.All {
		for col, kind := range hideSpecs[f.Name].kinds {
			if kind != hidepaths.Word && kind != hidepaths.Agent && kind != hidepaths.Text {
				continue
			}
			n := 0
			for _, v := range was[f.Table+"."+col] {
				if len(v) < 8 || strings.Contains(v, " #") || len(v) > 300 || v[0] == '{' {
					continue
				}
				texts[v] = true
				if n++; n == 4 {
					break
				}
			}
		}
	}
	if len(addrs) < 40 || len(texts) < 40 {
		t.Fatalf("only %d addresses and %d texts in the sample", len(addrs), len(texts))
	}
	rules := []string{"addresses all"}
	for v := range texts {
		rules = append(rules, "text "+regexp.QuoteMeta(v))
	}
	for name, o := range map[string]Options{
		"cache": {DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: 1},
		"lazy":  {Lazy: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o.Source, o.Hide, o.HideKey = dir, hideFile(t, nil, rules...), hideKeyFor("k")
			e := load(t, o)
			now, shown := columnText(t, e)
			bad := 0
			for at, vs := range now {
				all := strings.Join(vs, "\n")
				for _, a := range addressesIn(all) {
					if addrs[a] && bad < 20 {
						bad++
						t.Errorf("%s has %s: %.300s", at, a, lineWith(all+"\n", a))
					}
				}
				for v := range texts {
					if strings.Contains(all, v) && bad < 20 {
						bad++
						t.Errorf("%s has %q", at, v)
					}
				}
			}
			// Nor is an address in a column that is said to have no text.
			for at, vs := range shown {
				for _, a := range addressesIn(strings.Join(vs, "\n")) {
					if addrs[a] && bad < 20 {
						bad++
						t.Errorf("%s has %s, and is said to have no text", at, a)
					}
				}
			}
			for i, ts := range e.Stats().Tables {
				if r := ref.Stats().Tables[i]; ts.Rows != r.Rows || ts.UnparsedRows != r.UnparsedRows {
					t.Errorf("%s: %d rows and %d unparsed, %d and %d with nothing hidden", ts.Table, ts.Rows, ts.UnparsedRows, r.Rows, r.UnparsedRows)
				}
				// A label stands for one address.
				f := logformat.ByName(ts.Format)
				p := f.Peers()
				if p == nil || len(p.Columns) == 0 {
					continue
				}
				a, b := distinct(t, ref, ts.Table, p.Columns), distinct(t, e, ts.Table, p.Columns)
				for i, c := range p.Columns {
					if a[i] != b[i] {
						t.Errorf("%s.%s: %d labels for %d addresses", ts.Table, c, b[i], a[i])
					}
				}
			}
			for at, vs := range wasShown {
				slices.Sort(shown[at])
				if !slices.Equal(vs, shown[at]) {
					t.Errorf("%s isn't as it was", at)
				}
			}
			for _, s := range e.Samples() {
				q := s.SQL
				if o.Lazy {
					// It fits the views; what it answers is the cache's.
					q = "EXPLAIN " + q
				}
				if _, err := e.Query(ctx, q, 10, ""); err != nil && !strings.Contains(err.Error(), "GeoIP") {
					t.Errorf("the sample %q: %v", s.Name, err)
				}
			}
		})
	}
}

// A field line hides the values under a name in JSON, text, query strings,
// headers and the columns of that name.
func TestHideFields(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ev := func(msg string) string {
		return fmt.Sprintf(`{"timestamp":1733133010123,"ingestionTime":1733133010999,"logGroup":"/ecs/api","logStream":"web/1","id":"1","message":%q}`+"\n", msg)
	}
	write("cw.json", ev(`{"level":"error","msg":"no slot for Jane Doe","patient":{"name":"Jane Doe","mrn":1234567},"patient_name":"Jane Doe"}`)+
		ev("2024-12-02 ERROR saving patient_name=Jane Doe mrn=1234567 took 3 ms")+
		ev("2024-12-02T10:10:10.123Z\t0b5b4c1a-1111-2222-3333-444455556666\tERROR\t"+`{"patientName":"Jane Doe","n":1}`))
	write("access.log", `203.0.113.7 - janedoe [02/Dec/2024:10:10:10 +0000] "GET /find?patient_name=Jane+Doe&page=2 HTTP/1.1" 200 12 "https://x.example/find?patient_name=Jane%20Doe" "curl/8"`+"\n")
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "field patient_name mrn name remote_user", `text Jane\W+Doe`)})
	text := allText(t, e)
	for _, s := range []string{"Jane", "Doe", "1234567", "janedoe"} {
		if strings.Contains(text, s) {
			t.Errorf("%s is in %s", s, lineWith(text, s))
		}
	}
	for q, want := range map[string]string{
		"SELECT string_agg(level, ',') FROM cloudwatch_logs":                                    "ERROR,ERROR,ERROR",
		"SELECT fields->>'msg' FROM cloudwatch_logs WHERE fields->>'msg' IS NOT NULL":           "no slot for {hidden}",
		"SELECT fields->'patient'->>'mrn' FROM cloudwatch_logs WHERE fields->>'msg' <> ''":      "{hidden}",
		"SELECT message FROM cloudwatch_logs WHERE fields IS NULL":                              "2024-12-02 ERROR saving patient_name={hidden} mrn={hidden}",
		"SELECT url || ' ' || referrer || ' ' || remote_user || ' ' || client_ip FROM web_logs": "/find?patient_name={hidden}&page=2 https://x.example/find?patient_name={hidden} {hidden} 203.0.113.7",
	} {
		var got string
		if err := e.db.QueryRowContext(ctx, q).Scan(&got); err != nil {
			t.Errorf("%s: %v", q, err)
		} else if got != want {
			t.Errorf("%s:\n got %s\nwant %s", q, got, want)
		}
	}
}

// The query string alone: the request keeps its path, wherever the log
// has the two.
func TestHideQueryStrings(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 300, Seed: 5, FilesPerDay: 1, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	ref := load(t, Options{Source: dir})
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "/*?*")})
	for _, ts := range ref.Stats().Tables {
		f := logformat.ByName(ts.Format)
		if f.Dash == nil {
			continue
		}
		q := fmt.Sprintf("SELECT CAST(list(p ORDER BY p) AS VARCHAR) FROM (SELECT split_part(CAST(%s AS VARCHAR), '?', 1) AS p FROM %s)", f.Dash.Path, ts.Table)
		var a, b string
		if err := ref.db.QueryRow(q).Scan(&a); err != nil {
			t.Fatal(err)
		}
		if err := e.db.QueryRow(q).Scan(&b); err != nil {
			t.Fatal(err)
		}
		if a != b {
			t.Errorf("%s: the paths changed", ts.Table)
		}
	}
	text := allText(t, e)
	for _, m := range regexp.MustCompile(`\?[a-z_]+=[^\s"]*`).FindAllString(text, 20) {
		t.Errorf("%s is in %s", m, lineWith(text, m))
	}
	if !strings.Contains(text, "?{hidden}") {
		t.Error("nothing was hidden")
	}
}

// The labels need a key; without it nothing opens, and with another key
// they are other labels, so the cache is made anew.
func TestHideAddressKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(`203.0.113.7 - - [02/Dec/2024:10:10:10 +0000] "GET / HTTP/1.1" 200 12 "-" "curl/8"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := hideFile(t, nil, "addresses")
	if e, err := Open(Options{Source: dir, Hide: h}); err == nil {
		e.Close()
		t.Fatal("opened without a key")
	}
	db := filepath.Join(t.TempDir(), "c.duckdb")
	client := func(o Options) string {
		t.Helper()
		e, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		var s string
		if err := e.db.QueryRow("SELECT client_ip FROM web_logs").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := client(Options{Source: dir, Hide: h, HideKey: hideKeyFor("a"), DBPath: db})
	if b := client(Options{Source: dir, Hide: h, HideKey: hideKeyFor("a"), DBPath: db}); a != b || !redact.StoredRe.MatchString(a) {
		t.Errorf("%s, then %s", a, b)
	}
	if b := client(Options{Source: dir, Hide: h, HideKey: hideKeyFor("b"), DBPath: db}); a == b {
		t.Error("another key, the same label")
	}
	if fileHas(t, db, "203.0.113.7") {
		t.Error("the address is in the cache")
	}
}

// A preview counts what a line would hide, and hides nothing: with the
// line in the file, as many rows change.
func TestHidePreview(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 400, Seed: 5, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.log"), []byte("GET /orders/1 broken line for MRN-1234\n"+
		`203.0.113.7 - - [02/Dec/2024:10:10:10 +0000] "GET /find?q=MRN-1234 HTTP/1.1" 200 12 "-" "curl/8"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := Options{Source: dir, Hide: hideFile(t, nil), HideKey: hideKeyFor("k")}
	e := load(t, o)
	before := allText(t, e)
	t.Run("lines", func(t *testing.T) {
		for _, line := range []string{"/orders/*", "/**/orders/{id}", "/*?*", "/*", "text MRN-\\d+", "text curl/[\\d.]+", "text {email}", "field patient_name cookie user-agent", "addresses", "addresses all", "strict messages", "text zzzzzz"} {
			t.Run(line, func(t *testing.T) {
				t.Parallel()
				p, err := e.PreviewHide(ctx, line)
				if err != nil {
					t.Fatalf("%s: %v", line, err)
				}
				if len(p.Skipped) > 0 || p.Rows == 0 {
					t.Errorf("%s: %d rows, skipped %v", line, p.Rows, p.Skipped)
				}
				if (p.Hits == 0) != (line == "text zzzzzz") {
					t.Errorf("%s: %d hits", line, p.Hits)
				}
				// Now for real.
				o := o
				o.Hide = hideFile(t, nil, line)
				h := load(t, o)
				hits := map[string]HideTable{}
				for _, ht := range p.Tables {
					hits[ht.Table] = ht
				}
				for _, ts := range e.Stats().Tables {
					f := logformat.ByName(ts.Format)
					cols := hits[ts.Table].Columns
					now, dest, q := make([]int64, len(cols)), make([]any, len(cols)), make([]string, len(cols))
					for i, c := range cols {
						dest[i], q[i] = &now[i], "count(*) FILTER (contains(CAST("+c.Name+" AS VARCHAR), '{hidden}') OR regexp_matches(CAST("+c.Name+" AS VARCHAR), 'ip-[0-9a-f]{12}'))"
					}
					if len(cols) > 0 {
						if err := h.db.QueryRowContext(ctx, "SELECT "+strings.Join(q, ", ")+" FROM "+ts.Table).Scan(dest...); err != nil {
							t.Fatal(err)
						}
					}
					for i, c := range cols {
						if now[i] != c.Rows {
							t.Errorf("%s: %s.%s: %d rows in the preview, %d hidden", line, ts.Table, c.Name, c.Rows, now[i])
						}
						if c.Was == c.Now || c.Was == "" {
							t.Errorf("%s: %s.%s: %q reads as %q", line, ts.Table, c.Name, c.Was, c.Now)
						}
					}
					if ht, ok := hits[ts.Table]; ok && f.Dash != nil && line[0] == '/' && (ht.Paths == 0 || len(ht.Top) == 0 || ht.Top[0].Was == ht.Top[0].Now) {
						t.Errorf("%s: %s: %d paths, %+v", line, ts.Table, ht.Paths, ht.Top)
					}
				}
			})
		}
	})
	if allText(t, e) != before {
		t.Error("the tables changed")
	}
	n := 0
	e.tries.Range(func(any, any) bool { n++; return true })
	if n > 0 {
		t.Error("rules of a preview are left")
	}
	for _, line := range []string{"", "strict", "text (", "/a b", "/a\n/b"} {
		if _, err := e.PreviewHide(ctx, line); err == nil {
			t.Errorf("%q has a preview", line)
		}
	}
	// A cancelled one, and one with no time.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.PreviewHide(gone, "/*"); err == nil {
		t.Error("cancelled, and it ran")
	}
	was := previewTime
	defer func() { previewTime = was }()
	previewTime = 0
	if p, err := e.PreviewHide(ctx, "/*"); err != nil || len(p.Skipped) == 0 || p.Hits != 0 {
		t.Errorf("no time: %+v, %v", p, err)
	}
}

// SQL from the page can't ask the functions that hide: they would tell
// which address a label stands for.
func TestHideFunctionsFenced(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(`203.0.113.7 - - [02/Dec/2024:10:10:10 +0000] "GET / HTTP/1.1" 200 12 "-" "curl/8"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")})
	if err := e.Sandbox(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"SELECT _hide_addr('', '203.0.113.7')", "SELECT _HIDE_WORD('', '203.0.113.7')", `SELECT "_hide_text"('', 'x')`,
		"SELECT list_transform(['203.0.113.7'], lambda x: _hide_addr('', x))", "SELECT '203.0.113.7'._hide_row('', '')",
		"SELECT x FROM (SELECT _hide_addr('', '1.2.3.4') AS x)", "SELECT main._hide_addr('', '1.2.3.4')", "SELECT _local_athena_redact(1, '1.2.3.4')", "SELECT _Watch_record('/patients/17', '')",
		"SELECT list_aggregate(['1.2.3.4'], '_hide_addr')", "SELECT list_reduce(['', '1.2.3.4'], lambda a, b: _hide_addr(a, b))",
	} {
		if res, err := e.QueryReadOnly(ctx, q, 5, ""); err == nil {
			t.Errorf("%s ran: %v", q, res.Rows)
		}
	}
}
