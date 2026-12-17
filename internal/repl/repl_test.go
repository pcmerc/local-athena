package repl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestSplitter(t *testing.T) {
	var s Splitter
	got := s.Feed("SELECT 'a;b', \"c;d\" -- x;y\nFROM t; SELECT /* ; */ 2;")
	got = append(got, s.Feed("SELECT 'it''s;")...)
	got = append(got, s.Feed(" fine';\n;  -- only a comment;\n")...)
	want := []string{"SELECT 'a;b', \"c;d\" -- x;y\nFROM t", "SELECT /* ; */ 2", "SELECT 'it''s; fine'"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if strings.TrimSpace(stripComments(s.Rest())) != "" {
		t.Fatalf("rest %q", s.Rest())
	}
}

func newEngine(t *testing.T) *engine.Engine {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 100, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func TestScriptAndModes(t *testing.T) {
	e := newEngine(t)
	var out, errb bytes.Buffer
	r := &REPL{Engine: e, Out: &out, Err: &errb, Limit: 2}
	script := `SELECT range AS n, NULL AS x, 'a,b' AS s FROM range(5);
.mode csv
SELECT range AS n, NULL AS x FROM range(3);
.mode json
.limit 0
SELECT 1 AS a, [1,2] AS l;
.mode jsonl
SELECT 'x' AS a UNION ALL SELECT 'y';
`
	if err := r.RunScript(context.Background(), strings.NewReader(script)); err != nil {
		t.Fatal(err)
	}
	want := `┌────────┬─────────┬─────────┐
│ n      │ x       │ s       │
│ bigint │ sqlnull │ varchar │
├────────┼─────────┼─────────┤
│      0 │ NULL    │ a,b     │
│      1 │ NULL    │ a,b     │
└────────┴─────────┴─────────┘
2 rows shown (stopped at .limit 2)
n,x
0,
1,
[
  {"a":1,"l":[1,2]}
]
{"a":"x"}
{"a":"y"}
`
	got := out.String()
	if got != want {
		t.Fatalf("got:\n%s", got)
	}
	if !strings.Contains(errb.String(), "stopped at .limit 2") {
		t.Fatalf("stderr: %s", errb.String())
	}
}

func TestDotCommands(t *testing.T) {
	e := newEngine(t)
	var out, errb bytes.Buffer
	r := &REPL{Engine: e, Out: &out, Err: &errb}
	file := filepath.Join(t.TempDir(), "o.csv")
	script := ".schema\n.samples\n.mode csv\n.output " + file + "\n.sample 2\n.output\n.bogus\n"
	err := r.RunScript(context.Background(), strings.NewReader(script))
	if err == nil || !strings.Contains(err.Error(), "unknown command .bogus") {
		t.Fatalf("want unknown command error, got %v", err)
	}
	if !strings.Contains(out.String(), "elb_status_code") || !strings.Contains(out.String(), "Status codes") {
		t.Fatalf("out: %s", out.String())
	}
	b, _ := os.ReadFile(file)
	if !strings.HasPrefix(string(b), "elb_status_code,target_status_code,requests\n") {
		t.Fatalf("file: %q", b)
	}
}
