package repl

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/redact"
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

func TestCost(t *testing.T) {
	e := newEngine(t)
	var out, errb bytes.Buffer
	r := &REPL{Engine: e, Out: &out, Err: &errb}
	script := "SELECT count(*) FROM alb_logs;\n.cost on\nSELECT count(*) FROM alb_logs;\nSELECT 1;\n.cost off\nSELECT 2;\n.cost maybe\n"
	err := r.RunScript(context.Background(), strings.NewReader(script))
	if err == nil || !strings.Contains(err.Error(), "usage: .cost on|off") {
		t.Fatalf("err %v", err)
	}
	if n := strings.Count(errb.String(), "Athena: about $"); n != 1 || !strings.Contains(errb.String(), "of alb_logs") {
		t.Fatalf("stderr: %s", errb.String())
	}
	if strings.Contains(out.String(), "Athena") {
		t.Fatalf("stdout: %s", out.String())
	}
}

func TestRedacted(t *testing.T) {
	e := newEngine(t)
	rd := redact.New(bytes.Repeat([]byte{5}, 32))
	var ip string
	if err := e.DB().QueryRow("SELECT client_ip FROM alb_logs ORDER BY time LIMIT 1").Scan(&ip); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"csv", "json", "table", "line"} {
		var out, errb bytes.Buffer
		r := &REPL{Engine: e, Out: &out, Err: &errb, Mode: mode, Redactor: rd}
		q := "SELECT client_ip, user_agent, request_url, elb_status_code, time FROM alb_logs ORDER BY time LIMIT 1;"
		if err := r.RunScript(context.Background(), strings.NewReader(q)); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if strings.Contains(got, ip) || !strings.Contains(got, rd.Value(redact.Client, ip)) || !strings.Contains(got, redact.Removed) ||
			strings.Contains(got, "Mozilla") || !strings.Contains(got, "200") {
			t.Errorf("%s:\n%s", mode, got)
		}
	}
}

func TestSavedQueries(t *testing.T) {
	e := newEngine(t)
	var out, errb bytes.Buffer
	r := &REPL{Engine: e, Out: &out, Err: &errb, Mode: "csv"}
	ctx := context.Background()
	if err := r.Exec(ctx, ".saved"); err == nil || !strings.Contains(err.Error(), "off") {
		t.Fatalf(".saved while off: %v", err)
	}
	st := queries.New(filepath.Join(t.TempDir(), "q"))
	r.Queries = st
	if err := r.Exec(ctx, ".save first"); err == nil || !strings.Contains(err.Error(), "run a query first") {
		t.Fatalf(".save before a query: %v", err)
	}
	script := "SELECT 41 + 1 AS answer;\n.save the answer\n.save the answer\n"
	if err := r.RunScript(ctx, strings.NewReader(script)); err == nil || !strings.Contains(err.Error(), ".save! the answer") {
		t.Fatalf("second .save: %v", err)
	}
	if q, err := st.Get("the answer"); err != nil || q.SQL != "SELECT 41 + 1 AS answer;\n" {
		t.Fatalf("saved %+v, %v", q, err)
	}
	out.Reset()
	if err := r.RunScript(ctx, strings.NewReader("SELECT 7 AS n;\n.save! the answer\n.run the answer\n.saved\n")); err != nil {
		t.Fatal(err)
	}
	if out.String() != "n\n7\nn\n7\nthe answer\n" {
		t.Fatalf("out: %q", out.String())
	}
	if _, err := st.Save("dotty", "SELECT 1;\n.output /tmp/x\nSELECT 2;", false); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := r.Exec(ctx, ".run dotty"); err == nil || !strings.Contains(err.Error(), "SQL only") || out.Len() != 0 {
		t.Fatalf(".run with a dot-command: %v, out %q", err, out.String())
	}
	if err := r.Exec(ctx, ".run ../etc/passwd"); err == nil {
		t.Fatal(".run with a path ran")
	}
}

func TestWriteHistory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	name := filepath.Join(dir, "history")
	write := func(w io.Writer) (int, error) { return io.WriteString(w, "SELECT 1;\n") }
	if err := writeHistory(name, write); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	// An old history anyone could read, or a link put in its place, is
	// replaced by a private file, not written through.
	os.Chmod(name, 0o644)
	other := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(other, []byte("keep"), 0o644)
	if err := writeHistory(name, write); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Lstat(name); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	os.Remove(name)
	os.Symlink(other, name)
	if err := writeHistory(name, write); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(other); string(b) != "keep" {
		t.Errorf("wrote through a link: %q", b)
	}
	if st, _ := os.Lstat(name); !st.Mode().IsRegular() {
		t.Errorf("history is %v", st.Mode())
	}
}

// Log values are anyone's who can send a request; their escapes must not
// reach a terminal.
func TestPrinterControlCharacters(t *testing.T) {
	e := newEngine(t)
	q := `SELECT 'ua' || chr(27) || ']52;c;ZXZpbA==' || chr(7) || chr(155) || '31m' || chr(8238) AS "c` + "\x1b" + `ol"`
	for _, mode := range Modes {
		for _, terminal := range []bool{true, false} {
			var b bytes.Buffer
			p := &Printer{W: &b, Mode: mode, Terminal: terminal}
			if _, err := p.Print(context.Background(), e, q, 0); err != nil {
				t.Fatal(mode, err)
			}
			out := b.String()
			raw := strings.ContainsAny(out, "\x1b\a\u009b\u202e")
			// Table and line output are always clean; the rest only when
			// they go to a terminal (a file keeps the data as it is).
			if want := !terminal && mode != "table" && mode != "line"; raw != want {
				t.Errorf("mode %s, terminal %v: raw controls %v in %q", mode, terminal, raw, out)
			}
		}
	}
}

// .functions lists the IP range lists' functions when there are lists.
func TestFunctionsWithLists(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 100, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	lists := t.TempDir()
	if err := os.WriteFile(filepath.Join(lists, "tor-exits.txt"), []byte("185.220.101.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lists, "feodo-tracker.txt"), []byte("# DstIP\n50.16.16.211\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := ipranges.Load(lists)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir, IPRanges: set})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	r := &REPL{Engine: e, Out: &out, Err: &errb}
	if err := r.RunScript(context.Background(), strings.NewReader(".functions\n")); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"fake_bot(user_agent, ip)\t", "ip_known_bad(ip)\t", "is_tor(ip)\t", "ip_network(ip)\t", "ip_in(ip, network)\t", "attack_kinds(url, user_agent)\t"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("no %q in:\n%s", w, out.String())
		}
	}
}
