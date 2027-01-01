package server

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// TestEditorSuggestsWhatWorks: every function and type the SQL editor
// suggests is one DuckDB has, with the arguments the page shows for it.
func TestEditorSuggestsWhatWorks(t *testing.T) {
	js, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile("(?s)const SQL_FUNCTIONS = `(.*?)`;").FindStringSubmatch(string(js))
	types := regexp.MustCompile(`const SQL_TYPES = "([A-Z ]+)"`).FindStringSubmatch(string(js))
	if list == nil || types == nil {
		t.Fatal("no SQL_FUNCTIONS or SQL_TYPES in app.js")
	}
	s, ts := setup(t)
	run := func(what, sql string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"sql": sql, "limit": 5})
		if code, out := do(t, ts, "POST", "/api/query", s.Token, string(b)); code != 200 || out["error"] != nil {
			t.Errorf("%s: %d %v\n%s", what, code, out["error"], sql)
		}
	}
	line := regexp.MustCompile(`^(\w+\([^)]*\)(?: OVER \(\))?): \S`)
	lines := strings.Split(list[1], "\n")
	if len(lines) < 50 {
		t.Fatalf("only %d functions", len(lines))
	}
	for _, l := range lines {
		m := line.FindStringSubmatch(l)
		if m == nil {
			t.Errorf("not a function and what it does: %q", l)
			continue
		}
		// What the arguments are called, as columns of their kind.
		ab := "TIMESTAMP '2026-01-02 03:04:05' AS a, TIMESTAMP '2026-01-02 04:04:05' AS b"
		if strings.HasPrefix(l, "format(") {
			ab = "'one' AS a, 'two' AS b"
		}
		text := "'a/b,c' AS text"
		if strings.HasPrefix(l, "strptime(") {
			text = "'2026-01-02' AS text"
		}
		call := strings.ReplaceAll(m[1], ", by)", `, "by")`)
		run(m[1], "SELECT "+call+` FROM (SELECT 1.5::DOUBLE AS x, 2 AS "by", true AS condition, 60 AS seconds, TIMESTAMP '2026-01-02 03:04:05' AS time, `+
			`'{"key": 1}' AS json, [1.5, 2] AS list, `+ab+", "+text+")")
	}
	for _, typ := range strings.Fields(types[1]) {
		run(typ, "SELECT CAST(NULL AS "+typ+"), NULL::"+typ)
	}
}
