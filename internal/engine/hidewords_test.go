package engine

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/sample"
)

// With strict messages, what isn't fixed wording is in no message, while the
// boards count the same errors, and the errors behind the 5xx are found.
func TestHideStrictMessages(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 400, Seed: 5, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	const who = "quimbyish"
	writeGz(t, filepath.Join(dir, at.Format("2006/01/02"), logformat.ChunkName(at, "p1", 1, logformat.CloudWatch)),
		cwEvent(t, at, "/ecs/more", "a", "Error: no record of "+who+" MRN-4711, born 1971-03-11"),
		cwEvent(t, at, "/ecs/more", "a", `{"level":"error","msg":"no record of `+who+`","patient":{"name":"`+who+`","n":4711}}`),
		cwEvent(t, at, "/aws/lambda/more", "a", "RequestId: c0ffee00-0000-4000-8000-000000000001 Error: Runtime exited with error: signal: killed\nRuntime.ExitError"),
		cwEvent(t, at, "/ecs/more", "a", "[ERROR] KeyError: '"+who+"'\nTraceback (most recent call last):\n  File \"/srv/"+who+".py\", line 7, in handler"))
	if err := os.WriteFile(filepath.Join(dir, "bad.log"), []byte("a line of "+who+" 4711\n"+
		`203.0.113.7 - - [02/Dec/2024:10:10:10 +0000] "GET /a HTTP/1.1" 200 12 "-" "curl/8"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := load(t, Options{Source: dir})
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "strict messages"), HideKey: hideKeyFor("k")})
	plain, text := allText(t, ref), allText(t, e)
	if !strings.Contains(plain, who) {
		t.Fatal("the marker isn't in the logs")
	}
	for _, s := range []string{who, "1971-03-11"} {
		if strings.Contains(text, s) {
			t.Errorf("%s: %.300s", s, lineWith(text, s))
		}
	}
	// The number as it is written above: clients' ports and request IDs can
	// have its digits in them.
	number := regexp.MustCompile(`.{0,60}(MRN-|[ :])4711\b.{0,60}`)
	if got := number.FindAllString(plain, -1); len(got) < 3 {
		t.Fatalf("the number isn't in the logs: %q", got)
	}
	if got := number.FindString(text); got != "" {
		t.Errorf("4711: %s", got)
	}
	for _, s := range []string{"no record of {hidden}", "a line of {hidden}", "Task timed out after {hidden} seconds", "is not authorized to perform this operation"} {
		if !strings.Contains(text, s) {
			t.Errorf("%q isn't left", s)
		}
	}
	// Nothing but messages changed, and what is made from them.
	others := func(text string) []string {
		return slices.DeleteFunc(strings.Split(text, "\n"), func(l string) bool {
			at, _, _ := strings.Cut(l, "\t")
			table, col, _ := strings.Cut(at, ".")
			return ofMessage(table, col)
		})
	}
	is, was := others(text), others(plain)
	if len(is) != len(was) {
		t.Fatalf("%d values, %d with nothing hidden", len(is), len(was))
	}
	left := map[string]int{}
	for _, l := range was {
		left[l]++
	}
	changed := map[string]bool{}
	for _, l := range is {
		if left[l]--; left[l] < 0 {
			if at, _, ok := strings.Cut(l, "\t"); ok && strings.Contains(at, "_logs") { // not a message's next line
				changed[at] = true
			}
		}
	}
	for at := range changed {
		switch at {
		case "cloudwatch_logs.message", "cloudwatch_logs.fields", "web_logs_unparsed.line", "apigw_logs.record", "apigw_logs.error_message", "apigw_logs.integration_error",
			"cloudtrail_logs.errormessage", "cloudtrail_logs.requestparameters", "cloudtrail_logs.responseelements":
		default:
			t.Errorf("%s changed", at)
		}
	}
	if !changed["cloudwatch_logs.message"] || !changed["cloudwatch_logs.fields"] {
		t.Error("changed:", changed)
	}
	for name, cond := range map[string]string{"errors": cwIsError, "warnings": cwKind + " = 'warning'", "timeouts": cwTimeout, "crashes": cwCrash, "thrown": cwUnhandled, "reports": cwReport} {
		var a, b int
		q := "SELECT count(*) FILTER (" + cond + ") FROM cloudwatch_logs"
		if err := ref.db.QueryRow(q).Scan(&a); err != nil {
			t.Fatal(err)
		}
		if err := e.db.QueryRow(q).Scan(&b); err != nil {
			t.Fatal(err)
		}
		if a != b || a == 0 {
			t.Errorf("%s: %d, and %d with nothing hidden", name, b, a)
		}
	}
	found := func(e *Engine, table string) string {
		d, err := e.Dashboard(ctx, DashboardRequest{Table: table, Last: -1})
		if err != nil || d.Panels["app_errors"] == nil {
			t.Fatalf("%s: %v", table, err)
		}
		return rowsText(t, d.Panels["app_errors"].Result, "requests", "found")
	}
	for _, table := range []string{"alb_logs", "apigw_logs"} {
		if a, b := found(ref, table), found(e, table); a != b || !strings.Contains(a, "| error") {
			t.Errorf("%s: the errors behind the 5xx:\n%s\nwith nothing hidden\n%s", table, b, a)
		}
	}
}
