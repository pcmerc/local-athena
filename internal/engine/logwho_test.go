package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

const (
	whoChrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	whoFirefox = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
	whoAlone   = "203.0.113.25"  // one person's
	whoOffice  = "198.51.100.40" // three people's
	whoQuiet   = "192.0.2.77"    // logs in, and sends nothing the logs have
)

var whoAt = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

// whoFixture is a load balancer and a WAF, and the application behind them,
// which logs who logs in from where.
func whoFixture(t *testing.T, o Options) *Engine {
	t.Helper()
	dir := t.TempDir()
	req := func(after time.Duration, client, path, ua string) string {
		return strings.Replace(traceALB(whoAt.Add(after), "lb-a", client+":4000", path, fmt.Sprintf("Root=1-67890000-%024x", int64(after/time.Millisecond)+1e9)), `"curl/8"`, `"`+ua+`"`, 1)
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		req(0, whoAlone, "/reports", whoChrome),
		req(time.Second, whoOffice, "/start", whoFirefox),
		req(2*time.Second, whoOffice, "/other", whoChrome),
		req(3*time.Second, "203.0.113.99", "/later", whoChrome),
		req(4*time.Second, "203.0.113.98", "/nobody", whoChrome))
	waf := strings.Replace(traceWAF(whoAt.Add(-30*time.Minute), whoOffice, "-", "BLOCK"), `"headers":[]`, `"headers":[{"name":"User-Agent","value":"`+whoFirefox+`"}]`, 1)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/09/30/1_waflogs_us-east-1_acl_20261210T0930Z_ab.log.gz"), waf)
	login := func(after time.Duration, user, client, ua string) string {
		at := whoAt.Add(after)
		return cwEvent(t, at, "Shop_Logs", "web-1", fmt.Sprintf("%s\t5608:34\t\tUser:%s\tIP Address: %s\t%s", at.Format("2006-01-02T15:04:05.000Z"), user, client, ua))
	}
	writeGz(t, filepath.Join(dir, "cw/20261210T10_p1_000001.cw-cloudwatch.gz"),
		login(-13*time.Hour, "long.ago@example.com", whoAlone, whoChrome),
		login(-4*time.Hour, "Dana.Reyes@example.com", whoAlone, whoChrome),
		login(-3*time.Minute, "dana.reyes@example.com", whoAlone, whoChrome),
		cwEvent(t, whoAt.Add(-time.Minute), "Shop_Logs", "web-1", "opened report 12 for "+whoAlone),
		login(6*time.Minute, "too.late@example.com", whoAlone, whoChrome),
		login(-30*time.Minute+200*time.Millisecond, "sam", whoOffice, whoFirefox),
		login(-10*time.Minute, "kim", whoOffice, whoChrome),
		cwEvent(t, whoAt.Add(-9*time.Minute), "Shop_Logs", "web-1", "Login failed for user admin ("+whoOffice+")"),
		login(900*time.Millisecond, "sam", whoOffice, whoFirefox),
		login(-time.Hour, "o'brien", whoQuiet, whoChrome),
		cwEvent(t, whoAt.Add(time.Minute), "Shop_Logs", "web-1", `{"msg":"login","requestId":"req-000017","username":"lee","ip":"203.0.113.99","ua":"`+whoChrome+`"}`),
		cwEvent(t, whoAt.Add(time.Minute+time.Second), "Shop_Logs", "web-1", `{"msg":"loaded","requestId":"req-000017"}`),
		cwEvent(t, whoAt.Add(2*time.Minute), "Shop_Logs", "web-1", `{"msg":"login","requestId":"req-000018","username":"lee","ip":"`+whoQuiet+`"}`),
		// Another address that only starts the same.
		login(-time.Minute, "someone.else", whoAlone+"0", whoChrome))
	o.Source = dir
	if !o.Lazy {
		o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

// whoText is the users of a trace, a line each.
func whoText(a *AddressLogs) string {
	if a == nil {
		return "nobody"
	}
	var out []string
	for _, u := range a.Users {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %d/%d %gs %s", u.Name, u.Failed, u.Lines, u.Seconds, u.Browser)))
	}
	return strings.Join(out, ", ")
}

func whoTime(after time.Duration) string {
	return whoAt.Add(after).Format("2006-01-02T15:04:05.999999Z")
}

func TestTraceUsers(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := whoFixture(t, Options{Lazy: lazy})
			ctx := context.Background()
			trace := func(req TraceRequest) *Trace {
				t.Helper()
				tr, err := e.Trace(ctx, req)
				if err != nil {
					t.Fatalf("%+v: %v", req, err)
				}
				return tr
			}

			// One user at the address: not the one of yesterday evening, nor
			// one who came later, nor one at an address that starts the same.
			tr := trace(TraceRequest{Table: "alb_logs", Time: whoTime(0), Client: whoAlone})
			if got, want := whoText(tr.Address), "dana.reyes@example.com 0/2 180s same"; got != want {
				t.Errorf("users %s, want %s", got, want)
			}
			if want := "dana.reyes@example.com is the only user named at this address in the 12 hours before the request: last 3 min before it, with the same browser."; tr.Address.Says != want {
				t.Errorf("says %q", tr.Address.Says)
			}
			if got := column(t, tr.Address.Lines.Result, "user"); !slices.Equal(got, []string{"dana.reyes@example.com", ""}) && !slices.Equal(got, []string{"dana.reyes@example.com", "<nil>"}) {
				t.Errorf("lines of %q", got)
			}
			if tr.Line != nil {
				t.Errorf("found from a line: %+v", tr.Line)
			}
			// What it shows runs as it is.
			for _, q := range []string{tr.Address.UsersSQL, tr.Address.Lines.SQL} {
				if _, err := e.Query(ctx, strings.TrimSuffix(q, ";"), 10, ""); err != nil {
					t.Errorf("%v in %s", err, q)
				}
			}

			// An office: each of them, the one with the same browser first.
			tr = trace(TraceRequest{Table: "alb_logs", Time: whoTime(time.Second), Client: whoOffice})
			if got, want := whoText(tr.Address), "sam 0/2 0.1s same, admin 1/1 541s, kim 0/1 601s other"; got != want {
				t.Errorf("users %s, want %s", got, want)
			}
			if want := "3 users were named at this address in the 12 hours before the request, so it may be any of them. Only sam had the request's browser, last within a second of it."; tr.Address.Says != want {
				t.Errorf("says %q", tr.Address.Says)
			}

			// An address no line names.
			if tr = trace(TraceRequest{Table: "alb_logs", Time: whoTime(4 * time.Second), Client: "203.0.113.98"}); tr.Address != nil {
				t.Errorf("users %s", whoText(tr.Address))
			}

			// From a line: the nearest request of its address and browser, in
			// whichever log has it.
			for _, c := range []struct {
				after         time.Duration
				client, table string
				at            time.Duration
				seconds       float64
			}{
				{900 * time.Millisecond, whoOffice, "alb_logs", time.Second, 0.1},
				{-30*time.Minute + 200*time.Millisecond, whoOffice, "waf_logs", -30 * time.Minute, -0.2},
				{-3 * time.Minute, whoAlone, "alb_logs", 0, 180},
				// The next one, hours later.
				{-4 * time.Hour, whoAlone, "alb_logs", 0, 4 * 3600},
			} {
				tr = trace(TraceRequest{Table: "cloudwatch_logs", Time: whoTime(c.after), Client: c.client})
				if tr.Table != c.table || tr.Time != FormatTime(whoAt.Add(c.at), "TIMESTAMP") || tr.Line == nil || tr.Line.Seconds != c.seconds || !tr.Line.Browser || tr.Request == nil {
					t.Errorf("from the line at %v: %s %s, line %+v", c.after, tr.Table, tr.Time, tr.Line)
				}
			}
			// One whose address sent nothing near it: what was logged, alone.
			tr = trace(TraceRequest{Table: "cloudwatch_logs", Time: whoTime(-time.Hour), Client: whoQuiet})
			if tr.Request != nil || tr.Line == nil || tr.Client != whoQuiet || whoText(tr.Address) != "o'brien 0/1 0s" || tr.Logs != nil {
				t.Errorf("a line alone: %+v, %s", tr, whoText(tr.Address))
			}

			// A user named only after the request.
			tr = trace(TraceRequest{Table: "alb_logs", Time: whoTime(3 * time.Second), Client: "203.0.113.99"})
			if want := "lee is the only user named at this address from 12 hours before the request to 5 minutes after it: first 57 s after it, with the same browser."; tr.Address == nil || tr.Address.Says != want {
				t.Errorf("after it: %+v", tr.Address)
			}
			// A line with an ID of the application's own: by its address, with
			// what else has the ID; or, where the address sent nothing, both.
			tr = trace(TraceRequest{Table: "cloudwatch_logs", ID: "req-000017", Time: whoTime(time.Minute), Client: "203.0.113.99"})
			if tr.Table != "alb_logs" || tr.Line == nil || tr.Line.Seconds != -57 || strings.Count(logText(t, tr), "req-000017") != 2 {
				t.Errorf("by the application's ID: %s, line %+v, lines %s", tr.Table, tr.Line, logText(t, tr))
			}
			tr = trace(TraceRequest{Table: "cloudwatch_logs", ID: "req-000018", Time: whoTime(2 * time.Minute), Client: whoQuiet})
			if tr.Request != nil || tr.Client != whoQuiet || tr.Address == nil || len(tr.Address.Users) != 2 || tr.Logs == nil || !strings.Contains(logText(t, tr), "req-000018") {
				t.Errorf("an ID and no request: %+v", tr)
			}

			// No such line, and things that are no address.
			for _, req := range []TraceRequest{{Time: whoTime(-2 * time.Hour), Client: whoQuiet}, {Time: whoTime(-time.Hour), Client: "' OR 1=1 --"},
				{Time: whoTime(-time.Hour), Client: "%"}, {Time: whoTime(-time.Hour), Client: "client-00000000"}} {
				req.Table = "cloudwatch_logs"
				if _, err := e.Trace(ctx, req); !errors.Is(err, ErrNotFound) {
					t.Errorf("%+v: %v", req, err)
				}
			}

			v, err := e.ClientView(ctx, ClientRequest{Client: whoOffice})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, u := range v.Users {
				got = append(got, fmt.Sprintf("%s %d/%d", u.Name, u.Failed, u.Lines))
			}
			if want := "sam 0/2, admin 1/1, kim 0/1"; strings.Join(got, ", ") != want || v.MoreUsers != 0 {
				t.Errorf("client's users %q, %d more, want %s", got, v.MoreUsers, want)
			}
			for _, s := range v.Sources {
				if !s.Traceable {
					t.Errorf("%s's rows don't trace", s.Table)
				}
			}
		})
	}
}

// TestTraceUsersRedacted: a copy to share has a user's label, the same in
// every place, and a link's labels find the line again.
func TestTraceUsersRedacted(t *testing.T) {
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	e := whoFixture(t, Options{Redactor: rd})
	ctx := context.Background()
	for _, req := range []TraceRequest{
		{Table: "alb_logs", Time: whoTime(time.Second), Client: whoOffice},
		{Table: "alb_logs", Time: whoTime(0), Client: whoAlone},
		{Table: "cloudwatch_logs", Time: whoTime(-time.Hour), Client: whoQuiet},
	} {
		tr, err := e.RedactedTrace(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(tr)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{"dana", "reyes", "brien", "example.com\\t", `"sam"`, `"kim"`, "User:sam", "User:kim", "user admin", whoAlone, whoOffice, whoQuiet, "Chrome", "Firefox", "SELECT"} {
			if strings.Contains(string(b), v) {
				t.Errorf("%+v: %q is in the redacted trace: %s", req, v, b)
			}
		}
		u := tr.Address.Users[0].Name
		if !strings.HasPrefix(u, "user-") || !strings.Contains(tr.Address.Says, u) && len(tr.Address.Users) == 1 {
			t.Errorf("user %q, says %q", u, tr.Address.Says)
		}
		if !strings.Contains(strings.Join(column(t, tr.Address.Lines.Result, "message"), "\n"), u) {
			t.Errorf("the lines have another label than %s: %q", u, column(t, tr.Address.Lines.Result, "message"))
		}
		// The label a link has for the address.
		req.Client = rd.Value(redact.Client, req.Client)
		if again, err := e.Trace(ctx, req); err != nil || again.Time != tr.Time || whoText(again.Address) == whoText(tr.Address) {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

// TestTraceUsersHidden: names and addresses hidden before they were stored
// stay so, and the lines are still matched.
func TestTraceUsersHidden(t *testing.T) {
	e := whoFixture(t, Options{Hide: hideFile(t, nil, "text {email}", "field user", "addresses"), HideKey: hideKeyFor("k")})
	ctx := context.Background()
	res, err := e.Query(ctx, "SELECT client_ip FROM alb_logs ORDER BY time LIMIT 1", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	client := col(t, res, 0, "client_ip")
	tr, err := e.Trace(ctx, TraceRequest{Table: "alb_logs", Time: whoTime(0), Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := whoText(tr.Address), "{hidden} 0/2 180s same"; got != want || !tr.Address.Users[0].Hidden {
		t.Errorf("users %s, want %s", got, want)
	}
	if want := "Lines name users at this address in the 12 hours before the request, last 3 min before it, with the same browser. Their names are hidden here, so they may be one person or several."; tr.Address.Says != want {
		t.Errorf("says %q", tr.Address.Says)
	}
	if tr, err = e.Trace(ctx, TraceRequest{Table: "cloudwatch_logs", Time: whoTime(-3 * time.Minute), Client: client}); err != nil || tr.Table != "alb_logs" {
		t.Errorf("from the line: %+v, %v", tr, err)
	}
	// The address itself tells nothing of its label.
	if _, err := e.Trace(ctx, TraceRequest{Table: "cloudwatch_logs", Time: whoTime(-3 * time.Minute), Client: whoAlone}); !errors.Is(err, ErrNotFound) {
		t.Errorf("by the hidden address: %v", err)
	}
}

func TestLogFunctions(t *testing.T) {
	e := whoFixture(t, Options{})
	res, err := e.Query(context.Background(), `SELECT log_user(m) AS u, log_ip(m) AS ip FROM (VALUES (1, 'User: dana  IP Address: 203.0.113.25'), (2, 'started'), (3, NULL)) v(n, m) ORDER BY n`, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(res.Rows); got != "[[dana 203.0.113.25] [<nil> <nil>] [<nil> <nil>]]" {
		t.Errorf("got %s", got)
	}
}

func TestErrorTextUser(t *testing.T) {
	for in, want := range map[string]string{
		"ERROR login failed for jane.roe: wrong password": "`ERROR login failed for {user}: wrong password`",
		"User:jane@example.com  timeout after # ms":       "`User:{user}  timeout after # ms`",
		"login failed for user-7f3a#c21":                  "`login failed for user-7f3a#c21`",
		"connection refused":                              "`connection refused`",
	} {
		if got := errorText(in); got != want {
			t.Errorf("errorText(%q) = %s, want %s", in, got, want)
		}
	}
}
