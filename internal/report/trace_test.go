package report

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/sample"
)

// Every table a request can be traced from makes a report on one, plain and
// redacted.
func TestMakeTraceEveryTable(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 300, FilesPerDay: 2, Seed: 3, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	e, page, st := openEngine(t, dir)
	n := 0
	var logged atomic.Int32
	for _, f := range logformat.All {
		if f.Trace == nil || !hasTable(st, f.Table) {
			continue
		}
		n++
		id := "''"
		if f.Trace.ID != "" {
			id = "CAST(" + f.Trace.ID + " AS VARCHAR)"
		}
		res, err := e.Query(t.Context(), fmt.Sprintf("SELECT CAST(time AS VARCHAR), CAST(%s AS VARCHAR), %s FROM %s WHERE %[1]s IS NOT NULL ORDER BY time DESC LIMIT 1", f.Trace.Client, id, f.Table), 1, "")
		if err != nil || len(res.Rows) != 1 {
			t.Fatalf("%s: %v", f.Table, err)
		}
		cell := func(i int) string { s, _ := res.Rows[0][i].(string); return s }
		req := TraceRequest{Table: f.Table, Time: cell(0), Client: cell(1)}
		if f.Trace.ID != "" {
			req = TraceRequest{Table: f.Table, ID: cell(2)}
		}
		t.Run(f.Table, func(t *testing.T) {
			t.Parallel()
			r, err := MakeTrace(t.Context(), page, req)
			if err != nil {
				t.Fatal(err)
			}
			checkPage(t, r)
			if !regexp.MustCompile(`^trace-` + f.Table + `-2026-12-1\d-\d\d-\d\d-\d\d(-[A-Za-z0-9._-]+)?\.html$`).MatchString(r.Name) {
				t.Errorf("name: %s", r.Name)
			}
			for _, want := range []string{"<h1>Trace: " + f.Table + ", ", "The request", "The same request in every log", "This client around it", "What the application logged", cell(1), "SELECT"} {
				if !strings.Contains(r.Text, want) {
					t.Errorf("no %q", want)
				}
			}
			if strings.Contains(r.Text, `class="mini log-lines"`) {
				logged.Add(1)
			}
			for _, markdown := range []bool{true, false} {
				red := req
				red.Redact, red.Markdown = true, markdown
				if r, err = MakeTrace(t.Context(), page, red); err != nil {
					t.Fatal(err)
				}
				if markdown && (!strings.HasPrefix(r.Text, "# Trace: ") || !strings.HasSuffix(r.Name, ".md")) {
					t.Errorf("Markdown: %s: %.60q", r.Name, r.Text)
				}
				checkRedacted(t, r)
				if strings.Contains(r.Text, cell(1)) || strings.Contains(r.Text, "Mozilla/") {
					t.Error("a redacted trace has the client or a user agent")
				}
			}
		})
	}
	if n < 11 {
		t.Errorf("%d tables to trace from", n)
	}
	t.Cleanup(func() { // once they are all done
		if logged.Load() == 0 {
			t.Error("no trace here has log lines")
		}
	})
}

func hasTable(st engine.LoadStats, name string) bool {
	for _, t := range st.Tables {
		if t.Table == name && t.Rows > 0 {
			return true
		}
	}
	return false
}

// What the logs hold is text in a trace too, in the page and in Markdown;
// and one that isn't there says so.
func TestMakeTraceHostile(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	write := func(name string, line string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		zw := gzip.NewWriter(f)
		_, err = zw.Write([]byte(line + "\n"))
		if err := errors.Join(err, zw.Close(), f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	const id = "Root=1-67890000-aaaaaaaaaaaaaaaaaaaaaaaa"
	stamp := at.Format("2006-01-02T15:04:05.000000Z")
	write("alb/1_elasticloadbalancing_us-east-1_app.lb.50dc_20260105T1000Z_10.0.0.1_a.log.gz",
		`https `+stamp+` app/lb/50dc 203.0.113.7:4000 10.0.0.1:80 0.001 0.020 0.000 500 500 10 100 "GET https://www.example.com:443/a</title><script>alert(1)</script>?q=|`+"`"+`x`+"`"+` HTTP/1.1" "</style><svg/onload=alert(1)>" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:tg "`+id+`" "www.example.com" "-" 1 `+stamp+` "forward" "-" "-" "10.0.0.1:80" "500" "-" "-" TID_1 "-" "-" "-"`)
	msg := "failed " + id + "\n```\n<script>alert(2)</script>\n# A heading\n````\n[a link](javascript:alert(3)) \u202egnp.exe"
	ev, err := json.Marshal(map[string]any{"timestamp": at.UnixMilli(), "ingestionTime": at.UnixMilli() + 9, "logGroup": "/ecs/shop", "logStream": "web/1", "id": "1", "message": msg})
	if err != nil {
		t.Fatal(err)
	}
	write("cw/20260105T10_p1_000001.cw-cloudwatch.gz", string(ev))
	_, page, _ := openEngine(t, dir)
	r, err := MakeTrace(t.Context(), page, TraceRequest{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	if low := strings.ToLower(style.ReplaceAllString(r.Text, "")); strings.Contains(low, "<script") || strings.Contains(low, "<svg") || strings.Count(r.Text, "</style>") != 1 ||
		strings.Contains(r.Text, "\u202e") || !strings.Contains(r.Text, "&lt;script&gt;alert(2)&lt;/script&gt;") || !strings.Contains(r.Text, "default-src 'none'") {
		t.Error("a value from the logs is in the page as markup, or isn't in it")
	}
	if r, err = MakeTrace(t.Context(), page, TraceRequest{ID: id, Markdown: true}); err != nil {
		t.Fatal(err)
	}
	// The lines are in a fence longer than any of theirs.
	_, after, ok := strings.Cut(r.Text, "\n`````text\n")
	body, _, closed := strings.Cut(after, "\n`````\n")
	if !ok || !closed || !strings.Contains(body, "\n```\n<script>alert(2)</script>\n# A heading\n````\n[a link]") || strings.Contains(r.Text, "\u202e") {
		t.Errorf("the log line isn't kept in its fence: %q", after)
	}
	if rest := strings.Replace(r.Text, body, "", 1); strings.Contains(rest, "alert(2)") || strings.Contains(regexp.MustCompile("`[^`\n]*`").ReplaceAllString(cutFences(rest), ""), "<script>") {
		t.Error("markup from the logs is outside a code span")
	}
	for _, req := range []TraceRequest{{ID: "nope"}, {Time: "2026-01-05T10:00:01", Client: "203.0.113.7"}} {
		if _, err := MakeTrace(t.Context(), page, req); !errors.Is(err, engine.ErrNotFound) {
			t.Errorf("%+v: %v", req, err)
		}
	}
	if _, err := MakeTrace(t.Context(), page, TraceRequest{ID: id, Table: "nosuch"}); err == nil || errors.Is(err, engine.ErrNotFound) || !strings.Contains(err.Error(), "alb_logs") {
		t.Errorf("a table that isn't there: %v", err)
	}
}

// cutFences is Markdown without its fenced blocks.
func cutFences(md string) string {
	var out []string
	fence := ""
	for l := range strings.SplitSeq(md, "\n") {
		switch {
		case fence != "":
			if l == fence {
				fence = ""
			}
		case strings.HasPrefix(l, "```"):
			fence = l[:len(l)-len(strings.TrimLeft(l, "`"))]
		default:
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
