package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// panelText is a panel's cols, row by row.
func panelText(t *testing.T, d *Dashboard, panel, cols string) string {
	t.Helper()
	p := d.Panels[panel]
	if p == nil {
		t.Fatalf("no %s panel", panel)
	}
	var out []string
	for i := range p.Result.Rows {
		var r []string
		for _, c := range strings.Split(cols, ",") {
			r = append(r, col(t, p.Result, i, c))
		}
		out = append(out, strings.Join(r, "|"))
	}
	return strings.Join(out, "\n")
}

var trailT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// trailRec is a CloudTrail record, m minutes in; more replaces fields.
func trailRec(m int, who, service, name, ip string, readOnly bool, more map[string]any) map[string]any {
	ui := map[string]any{"type": "IAMUser", "userName": who, "arn": "arn:aws:iam::111111111111:user/" + who}
	switch {
	case who == "root":
		ui = map[string]any{"type": "Root", "arn": "arn:aws:iam::111111111111:root"}
	case strings.Contains(who, "/"):
		ui = map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/" + who}
	}
	r := map[string]any{"eventVersion": "1.09", "userIdentity": ui, "eventTime": trailT0.Add(time.Duration(m) * time.Minute).Format(time.RFC3339),
		"eventSource": service + ".amazonaws.com", "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip,
		"readOnly": readOnly, "eventType": "AwsApiCall", "recipientAccountId": "111111111111"}
	for k, v := range more {
		if v == nil {
			delete(r, k)
			continue
		}
		r[k] = v
	}
	return r
}

func trailSignInRec(m int, who, ip, result, mfa string) map[string]any {
	return trailRec(m, who, "signin", "ConsoleLogin", ip, false, map[string]any{"eventType": "AwsConsoleSignIn",
		"responseElements": map[string]any{"ConsoleLogin": result}, "additionalEventData": map[string]any{"MFAUsed": mfa}})
}

func trailFixture(t *testing.T, o Options) *Engine {
	t.Helper()
	params := func(kv ...any) map[string]any {
		p := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			p[kv[i].(string)] = kv[i+1]
		}
		return map[string]any{"requestParameters": p}
	}
	fail := func(code string) map[string]any { return map[string]any{"errorCode": code, "errorMessage": "no"} }
	const bad, home = "203.0.113.50", "198.51.100.7"
	var recs []map[string]any
	for i := range 10 {
		recs = append(recs, trailRec(i, "Mon/collector", "ec2", "DescribeInstances", "10.0.0.5", true, nil))
	}
	recs = append(recs,
		trailSignInRec(20, "alice", bad, "Failure", "No"),
		trailSignInRec(21, "alice", bad, "Failure", "No"),
		trailSignInRec(22, "alice", bad, "Success", "No"),
		trailRec(23, "alice", "cloudtrail", "StopLogging", bad, false, params("name", "main")),
		trailRec(24, "alice", "iam", "CreateAccessKey", bad, false, params("userName", "carol")),
		trailRec(25, "alice", "iam", "AttachUserPolicy", bad, false, params("userName", "carol", "policyArn", "arn:aws:iam::aws:policy/AdministratorAccess")),
		trailRec(26, "alice", "ec2", "AuthorizeSecurityGroupIngress", bad, false, params("groupId", "sg-1", "cidrIp", "0.0.0.0/0")),
		// To one address: no finding.
		trailRec(27, "Ops/bob", "ec2", "AuthorizeSecurityGroupIngress", home, false, params("groupId", "sg-2", "cidrIp", "198.51.100.7/32")),
		// Single sign-on: AWS can't see its MFA, so it isn't flagged.
		trailSignInRec(28, "Ops/bob", home, "Success", "No"),
		trailSignInRec(29, "root", home, "Success", "Yes"),
		// A service acting as root is not someone using it.
		trailRec(30, "root", "kms", "RotateKey", "kms.amazonaws.com", false, map[string]any{
			"userIdentity": map[string]any{"type": "Root", "invokedBy": "kms.amazonaws.com"}}),
		trailRec(40, "App/task", "s3", "GetObject", "10.0.0.9", true, fail("AccessDenied")),
		trailRec(41, "App/task", "s3", "GetObject", "10.0.0.9", true, fail("AccessDenied")),
		trailRec(42, "App/task", "ec2", "RunInstances", "10.0.0.9", false, fail("Client.UnauthorizedOperation")),
		trailRec(43, "App/task", "dynamodb", "PutItem", "10.0.0.9", false, fail("ThrottlingException")),
		// It doesn't say whether it reads, but its name does; and one that
		// tried to stop the trail and couldn't.
		trailRec(44, "Ops/bob", "ec2", "DescribeVpcs", home, true, map[string]any{"readOnly": nil}),
		trailRec(45, "Ops/bob", "cloudtrail", "StopLogging", home, false, fail("AccessDeniedException")),
	)
	doc, err := json.Marshal(map[string]any{"Records": recs})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_a.json.gz"), string(doc))
	o.Source = dir
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCloudTrailBoard(t *testing.T) {
	e := trailFixture(t, Options{})
	ctx := context.Background()
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	// CloudTrail alone opens its board.
	d := board(DashboardFilter{})
	if d.Kind != "cloudtrail" || d.Labels.Group != "Account" || fmt.Sprint(d.Groups) != "[111111111111]" {
		t.Errorf("kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	// 27 calls: changes are alice's 4, bob's 1 and the service's; denied are
	// 2 sign-ins, 3 of App's and bob's; failed the throttled one.
	if got := panelText(t, d, "totals", "calls,changes,denied,failed,actors,root,signins,failed_signins,nomfa_signins"); got != "27|6|6|1|5|1|5|2|1" {
		t.Errorf("totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"outcomes", "action,calls", "read|14\nchange|6\ndenied|6\nfailed|1"},
		{"findings", "finding,event,actor,calls,resource,on_user", strings.Join([]string{
			"root user|ConsoleLogin|root|1|<nil>|<nil>",
			"logging or detection turned off|StopLogging|alice|1|main|<nil>",
			"security group open to everyone|AuthorizeSecurityGroupIngress|alice|1|sg-1|<nil>",
			"console sign-in without MFA|ConsoleLogin|alice|1|<nil>|<nil>",
			"credentials or MFA changed|CreateAccessKey|alice|1|<nil>|carol",
			"permissions changed|AttachUserPolicy|alice|1|arn:aws:iam::aws:policy/AdministratorAccess|carol",
			"console sign-in failed|ConsoleLogin|alice|2|<nil>|<nil>"}, "\n")},
		{"denied", "actor,event,error,calls", "App/task|GetObject|AccessDenied|2\nalice|ConsoleLogin|sign-in failed|2\nApp/task|RunInstances|Client.UnauthorizedOperation|1\nOps/bob|StopLogging|AccessDeniedException|1"},
		{"errors", "error,calls,top_call", "AccessDenied|2|s3:GetObject\nAccessDeniedException|1|cloudtrail:StopLogging\nClient.UnauthorizedOperation|1|ec2:RunInstances\nThrottlingException|1|dynamodb:PutItem"},
		{"regions", "region,calls,changes,failed", "us-east-1|27|6|7"},
	} {
		if got := panelText(t, d, c.panel, c.cols); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.panel, got, c.want)
		}
	}
	if got := panelText(t, d, "actors", "actor,type,calls,changes,denied"); !strings.HasPrefix(got, "alice|IAMUser|7|4|2\n") {
		t.Errorf("actors:\n%s", got)
	}
	if got := panelText(t, d, "sources", "client_ip,denied,changes"); !strings.HasPrefix(got, "10.0.0.9|3|0\n203.0.113.50|2|4\n") {
		t.Errorf("sources:\n%s", got)
	}
	// The latest panel leaves reads other than sign-ins out, unless they are asked for.
	if n := len(d.Panels["requests"].Result.Rows); n != 16 {
		t.Errorf("latest: %d rows", n)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string // calls, and the latest panel's rows
	}{
		{DashboardFilter{Action: "READ"}, "14 14"},
		{DashboardFilter{Action: "denied"}, "6 6"},
		{DashboardFilter{Actor: "alice"}, "7 7"},
		{DashboardFilter{Actor: "Ops/bob", Service: "ec2"}, "2 1"},
		{DashboardFilter{Event: "DescribeInstances"}, "10 10"},
		{DashboardFilter{Error: "AccessDenied"}, "2 2"},
		{DashboardFilter{Region: "eu-west-1"}, "0 0"},
		{DashboardFilter{ClientIP: "203.0.113.50"}, "7 7"},
		{DashboardFilter{Group: "111111111111"}, "27 16"},
		{DashboardFilter{Actor: "x' OR 1=1 --"}, "0 0"},
		{DashboardFilter{Event: "{where}"}, "0 0"},
	} {
		d := board(c.f)
		if got := fmt.Sprint(panelText(t, d, "totals", "calls"), " ", len(d.Panels["requests"].Result.Rows)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.f, got, c.want)
		}
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Level: "ERROR"}, "level filter is not for cloudtrail_logs"},
		{DashboardFilter{Status: "5xx"}, "for HTTP logs"},
		{DashboardFilter{Path: "/"}, "no path"},
		{DashboardFilter{Actor: "a\nb"}, "control character"},
	} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: c.f}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.f, err, c.want)
		}
	}

	// 6 of the 13 calls from 10:20 on failed or were denied; App's 4 calls
	// aren't enough to name.
	x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"},
		SelFrom: "2026-12-01T10:40:00Z", SelTo: "2026-12-01T10:44:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "cloudtrail" || x.Unit != "calls" || x.Selected.Requests != 4 || x.Selected.Bad == nil || *x.Selected.Bad != 100 || x.Result == nil {
		t.Errorf("explain: %+v", x)
	}
}

// A redacted link names a caller by a label, and opens on the caller.
func TestCloudTrailRedactedActor(t *testing.T) {
	rd := redact.New([]byte("0123456789abcdef0123456789abcdef"))
	e := trailFixture(t, Options{Redactor: rd})
	for actor, calls := range map[string]string{"alice": "7", "App/task": "4"} {
		l := rd.Value(redact.FilterRole("actor"), actor)
		if l == actor || strings.Contains(l, "alice") || strings.Contains(l, "task") {
			t.Fatalf("%s redacted: %s", actor, l)
		}
		d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1, Filter: DashboardFilter{Actor: l}})
		if err != nil {
			t.Fatal(err)
		}
		if got := panelText(t, d, "totals", "calls"); got != calls {
			t.Errorf("%s (%s): %s calls, want %s", l, actor, got, calls)
		}
	}
	if _, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1, Filter: DashboardFilter{Actor: "user-00000000"}}); err == nil || !strings.Contains(err.Error(), "no caller in this range") {
		t.Errorf("unknown label: %v", err)
	}
	// The panels' people and addresses have roles of their own.
	for c, want := range map[string]redact.Role{"actor": redact.Person, "top_actor": redact.Person, "on_user": redact.Person, "top_source": redact.Client, "client_ip": redact.Client} {
		if got := redact.ColumnRole(c); got != want {
			t.Errorf("%s: role %v", c, got)
		}
	}
}

func TestCloudWatchBoard(t *testing.T) {
	const fn, app, st = "/aws/lambda/checkout", "/ecs/shop", "2026/12/21/[$LATEST]abc"
	t0 := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	id := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	report := func(n int, ms string, more string) string {
		return "REPORT RequestId: " + id(n) + "\tDuration: " + ms + " ms\tBilled Duration: 1000 ms\tMemory Size: 1024 MB\tMax Memory Used: 512 MB\t" + more
	}
	lines := []string{
		// The same error twice (an order's number, a request and an address
		// apart), and once in the hour before.
		cwEvent(t, at(-50), fn, st, "2026-12-21T04:10:00.002Z\t"+id(9)+"\tERROR\tpayment failed for order 1 (a@example.com)"),
		cwEvent(t, at(1), fn, st, "2026-12-21T05:01:00.002Z\t"+id(1)+"\tERROR\tpayment failed for order 1234 (bob@example.com)"),
		cwEvent(t, at(2), fn, st, "2026-12-21T05:02:00.002Z\t"+id(2)+"\tERROR\tpayment failed for order 77 (eve@example.org)"),
		cwEvent(t, at(1), fn, st, report(1, "100.00", "Init Duration: 200.00 ms\t")),
		cwEvent(t, at(2), fn, st, report(2, "300.00", "")),
		// A timeout is one error: its REPORT line isn't counted again.
		cwEvent(t, at(3), fn, st, "2026-12-21T05:03:03.000Z "+id(3)+" Task timed out after 3.00 seconds"),
		cwEvent(t, at(3), fn, st, report(3, "3000.00", "Status: timeout")),
		// In the JSON format the report itself says.
		cwEvent(t, at(4), "/aws/lambda/json", st, `{"time":"2026-12-21T05:04:00Z","type":"platform.report","record":{"requestId":"`+id(4)+`","status":"timeout","metrics":{"durationMs":5000,"billedDurationMs":5000,"memorySizeMB":128,"maxMemoryUsedMB":64}}}`),
		cwEvent(t, at(5), "/aws/lambda/json", st, "RequestId: "+id(5)+" Error: Runtime exited with error: exit status 1\nRuntime.ExitError"),
		// An application's: JSON with pino's levels, and text with none.
		cwEvent(t, at(6), app, "web/1", `{"level":50,"msg":"db down\nat line 3","requestId":"r-9"}`),
		cwEvent(t, at(7), app, "web/1", `{"level":"warn","msg":"pool low: 3 left"}`),
		cwEvent(t, at(8), app, "web/1", "Traceback (most recent call last):\n  File \"x.py\""),
		cwEvent(t, at(9), app, "web/2", "ValueError: bad thing"),
		cwEvent(t, at(10), app, "web/2", "finished with 0 errors, no Exception: fine"),
		cwEvent(t, at(11), app, "web/2", `{"level":"info","msg":"Error: is only quoted"}`),
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "2026/12/21", logformat.ChunkName(t0, "p1", 1, logformat.CloudWatch)), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{From: "2026-12-21T05:00:00Z", To: "2026-12-21T06:00:00Z", Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	d := board(DashboardFilter{})
	if d.Kind != "cloudwatch" || d.Labels.Group != "Log group" || len(d.Groups) != 3 {
		t.Errorf("kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	if got := panelText(t, d, "totals", "events,errors,warnings,invocations,functions,timeouts,crashes,cold_starts,p50_ms,prev_events,prev_errors"); got != "14|8|1|4|2|2|1|1|1650|1|1" {
		t.Errorf("totals %s", got)
	}
	// Errors first, each once, with how many there were in the hour before.
	got := panelText(t, d, "errors", "pattern,kind,events,before")
	for _, want := range []string{
		"payment failed for order # (#)|error|2|1\n", "Task timed out after # seconds|error|1|0", "db down at line #|error|1|0",
		"RequestId: # Error: Runtime exited with error: exit status # Runtime.ExitError|error|1|0", "ValueError: bad thing|error|1|0", "platform.report: timeout|error|1|0",
		`Traceback (most recent call last): File "x.py"|error|1|0`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("errors: no %q in\n%s", want, got)
		}
	}
	if !strings.HasPrefix(got, "payment failed") || !strings.HasSuffix(got, "pool low: # left|warning|1|0") || strings.Contains(got, "example.") || strings.Contains(got, "quoted") {
		t.Errorf("errors:\n%s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"functions", "function,invocations,errors,timeouts,crashes,p50_ms,cold_starts,avg_cold_ms,peak memory %,gb_seconds", "json|1|2|1|1|5000|0|<nil>|50|0.6\ncheckout|3|3|1|0|300|1|200|50|3"},
		{"log_groups", "log_group,events,errors,warnings", "/aws/lambda/checkout|6|3|0\n/ecs/shop|6|3|1\n/aws/lambda/json|2|2|0"},
		{"slowest", "request_id,function,duration_ms", id(4) + "|json|5000\n" + id(3) + "|checkout|3000\n" + id(2) + "|checkout|300\n" + id(1) + "|checkout|100"},
	} {
		if got := panelText(t, d, c.panel, c.cols); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.panel, got, c.want)
		}
	}
	if n := len(d.Panels["requests"].Result.Rows); n != 9 {
		t.Errorf("latest: %d rows", n)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string // events, errors, and the latest panel's rows
	}{
		{DashboardFilter{Action: "Error"}, "8|8 8"},
		{DashboardFilter{Action: "other"}, "5|0 5"},
		{DashboardFilter{Level: "error"}, "2|2 2"},
		{DashboardFilter{Level: "-"}, "9|5 9"},
		{DashboardFilter{Function: "checkout"}, "6|3 3"},
		{DashboardFilter{Stream: "web/2"}, "3|1 1"},
		{DashboardFilter{Request: id(1)}, "2|1 2"},
		// A message filters as the errors panel shows it.
		{DashboardFilter{Pattern: "payment failed for order # (#)"}, "2|2 2"},
		{DashboardFilter{Pattern: "db down at line #"}, "1|1 1"},
		{DashboardFilter{Group: "/ecs/shop"}, "6|3 4"},
		{DashboardFilter{Pattern: "x' OR '1'='1"}, "0|0 0"},
	} {
		d := board(c.f)
		if got := fmt.Sprint(panelText(t, d, "totals", "events,errors"), " ", len(d.Panels["requests"].Result.Rows)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.f, got, c.want)
		}
	}
	// Where nothing went wrong, the latest panel has all there is.
	quiet, err := e.Dashboard(ctx, DashboardRequest{From: "2026-12-21T05:10:00Z", To: "2026-12-21T05:12:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if got := panelText(t, quiet, "requests", "kind,level"); got != "other|INFO\nother|<nil>" {
		t.Errorf("latest of a quiet log:\n%s", got)
	}
	// There is no client to filter by.
	for _, f := range []DashboardFilter{{ClientIP: "192.0.2.1"}, {Country: "US"}, {ASN: "AS1"}, {Listed: "tor"}} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: f}); err == nil || !strings.Contains(err.Error(), "no client address") {
			t.Errorf("%+v: %v", f, err)
		}
	}
	x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{From: "2026-12-21T05:00:00Z", To: "2026-12-21T06:00:00Z"},
		SelFrom: "2026-12-21T05:01:00Z", SelTo: "2026-12-21T05:07:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "cloudwatch" || x.BadName != "error" || x.Selected.Requests != 9 || x.Result == nil {
		t.Errorf("explain: %+v", x)
	}
}

// With GeoIP, CloudTrail's addresses have countries; the AWS services among
// its sources have none, and are no trouble.
func TestCloudTrailGeo(t *testing.T) {
	e := trailFixture(t, Options{GeoIP: testGeoDB(t)})
	ctx := context.Background()
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if got := panelText(t, d, "countries", "country,calls,changes,denied,sources"); got != "-|14|0|3|2\nUS|7|4|2|1\nDE|5|1|1|1" {
		t.Errorf("countries:\n%s", got)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{{DashboardFilter{Country: "us"}, "7"}, {DashboardFilter{Country: "-"}, "15"}, {DashboardFilter{ASN: "AS16509"}, "7"}} {
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: c.f})
		if err != nil {
			t.Fatal(err)
		}
		if got := panelText(t, d, "totals", "calls"); got != c.want {
			t.Errorf("%+v: %s calls, want %s", c.f, got, c.want)
		}
	}
	if x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"},
		SelFrom: "2026-12-01T10:20:00Z", SelTo: "2026-12-01T10:31:00Z"}); err != nil || x.Selected.Requests != 11 {
		t.Errorf("explain: %+v %v", x, err)
	}
}

// With GeoIP, a board with no client address asks for no countries.
func TestCloudWatchExplainGeo(t *testing.T) {
	if s := boardChangesSQL("cloudwatch", DashboardFilter{}, false, false); strings.Contains(s, "client_ip") {
		t.Errorf("a client in %s", s)
	}
	if s := boardChangesSQL("cloudtrail", DashboardFilter{}, true, false); !strings.Contains(s, "geo_country") {
		t.Error("no country for CloudTrail")
	}
}

// Every board has what the others do, by kind.
func TestBoardsComplete(t *testing.T) {
	keys := map[string]bool{}
	for _, bf := range boardFilters {
		keys[bf.key] = true
	}
	for name, b := range boards {
		if b.kind != name || boardQueries[name] == nil || boardLatest[name] == "" || boardBad[name].sql == "" || boardDims[name] == nil {
			t.Errorf("%s: a part is missing", name)
		}
		for k := range b.filters {
			if !keys[k] {
				t.Errorf("%s: filter %s isn't in boardFilters", name, k)
			}
		}
		for _, p := range []string{"totals", "series", "requests"} {
			if boardQueries[name][p] == "" {
				t.Errorf("%s: no %s query", name, p)
			}
		}
	}
}

// How languages and loggers write an error in plain text, with no level
// that cloudwatch.go reads: each is one, and what only mentions one isn't.
// With only the fixed wording of them left, each still is.
func TestCloudWatchLanguages(t *testing.T) {
	kinds := map[string][]string{
		"error": {
			// Python, Java, Node.js, Deno, Dart.
			"Traceback (most recent call last):\n  File \"x.py\", line 1, in <module>",
			"2026-12-21 05:00:00,123 ValueError: bad thing",
			"Exception in thread \"main\" java.lang.IllegalStateException: no",
			"java.lang.OutOfMemoryError: Java heap space", "SEVERE: could not start", "Terminating due to java.lang.OutOfMemoryError: Java heap space",
			"Uncaught TypeError: x is not a function", "(node:17) UnhandledPromiseRejectionWarning: Error: no", "error: Uncaught (in promise) Error: no",
			"Unhandled exception:\nBad state: no element", "    TypeError: Cannot read properties of undefined (reading 'id')",
			// Ruby and Rails.
			"app.rb:3:in `pay': no card (CardError)\n\tfrom app.rb:9:in `<main>'", "/srv/app/lib/shop.rb:12:in 'Shop#pay': divided by 0 (ZeroDivisionError)",
			"app.rb:1:in `<main>': unhandled exception", "E, [2026-12-21T05:00:00.123456 #1] ERROR -- : no card", "F, [2026-12-21T05:00:00.123456 #1] FATAL -- : ",
			"NoMethodError (undefined method `id' for nil:NilClass):", "ActiveRecord::RecordNotFound (Couldn't find User with 'id'=1):",
			// PHP.
			"PHP Fatal error:  Uncaught Exception: no in /app/x.php:3", "[21-Dec-2026 05:00:00 UTC] PHP Parse error:  syntax error, unexpected end of file in /app/x.php on line 3",
			"NOTICE: PHP message: PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted", "Fatal error: Uncaught Error: no in /app/x.php:3",
			"[2026-12-21 05:00:00] production.ERROR: Call to undefined method App\\User::pay() {\"exception\":\"\"}", "[2026-12-21T05:00:00.123456+00:00] app.CRITICAL: no database [] []",
			"App\\Exceptions\\CardException: no card", "Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException: No route",
			// Rust, Go, Zig, Swift.
			"thread 'main' panicked at src/main.rs:3:5:\nno card", "thread 'tokio-runtime-worker' (41) panicked at 'no card', src/main.rs:3:5", "thread 41 panic: index out of bounds",
			"panic: runtime error: index out of range [3] with length 3", "fatal error: concurrent map writes", "2026/12/21 05:00:00 http: panic serving 10.0.0.1:5000: no",
			"E1221 05:00:00.123456       1 reflector.go:7] no", "F1221 05:00:00.123456 1 main.go:7] no",
			"Shop/main.swift:3: Fatal error: Index out of range", "Fatal error: Index out of range: file Swift/x.swift, line 3",
			// .NET.
			"Unhandled exception. System.InvalidOperationException: no", "fail: Microsoft.AspNetCore.Server.Kestrel[13]", "crit: Shop.Pay[0]\n      no card",
			"[05:00:00 ERR] no card", "[05:00:00 FTL] no database", "2026-12-21T05:00:00.123Z\tc0ffee00-0000-4000-8000-000000000001\tfail\tno card",
			"      System.InvalidOperationException: no card",
			// Elixir, Erlang, Perl, R, Clojure.
			"** (RuntimeError) no card\n    app.exs:3: (file)", "05:00:00.123 [error] GenServer Shop.Pay terminating", "=CRASH REPORT==== 21-Dec-2026::05:00:00 ===",
			"no card at /srv/app/pay.pl line 10.", "Can't locate Shop.pm in @INC at pay.cgi line 3, <STDIN> line 1.",
			"Error in pay(card) : no card", "Execution error (ArithmeticException) at user/eval1 (REPL:1).\nDivide by zero",
			// C, C++, the shell and the kernel.
			"Segmentation fault (core dumped)", "/entrypoint.sh: line 5:    12 Segmentation fault      (core dumped) ./app", "/entrypoint.sh: line 5: 12 Killed ./app", "Killed", "Aborted\n",
			"terminate called after throwing an instance of 'std::runtime_error'\n  what():  no", "app: x.c:12: pay: Assertion `card != NULL' failed.",
			"*** stack smashing detected ***: terminated", "double free or corruption (out)", "free(): invalid pointer", "==12==ERROR: AddressSanitizer: heap-use-after-free",
			// Servers and programs.
			"2026/12/21 05:00:00 [error] 29#29: *1 connect() failed (111: Connection refused) while connecting to upstream", "[Mon Dec 21 05:00:00.123456 2026] [php:error] [pid 1] no",
			"[Mon Dec 21 05:00:00.123456 2026] [core:crit] [pid 1] no", "[error] no database", "2026-12-21T05:00:00.123Z\terror\tpay/main.go:3\tno card",
			"fatal: not a git repository", "error: no such file or directory",
		},
		"warning": {
			"PHP Warning:  Undefined variable $x in /app/x.php on line 3", "[21-Dec-2026 05:00:00 UTC] PHP Warning:  foreach() in /app/x.php on line 3",
			"W, [2026-12-21T05:00:00.123456 #1]  WARN -- : slow", "[2026-12-21 05:00:00] production.WARNING: slow", "W1221 05:00:00.123456       1 reflector.go:7] slow",
			"warn: Shop.Pay[0]\n      slow", "[05:00:00 WRN] slow", "2026/12/21 05:00:00 [warn] 29#29: *1 a client request body is buffered", "05:00:00.123 [warning] slow",
			"(node:17) [DEP0005] DeprecationWarning: Buffer() is deprecated", "(node:17) ExperimentalWarning: no", "/app/x.py:3: DeprecationWarning: no",
			"Use of uninitialized value $x in addition (+) at pay.pl line 3.", "warning: slow", "2026-12-21T05:00:00.123Z\twarn\tpay/main.go:3\tslow",
		},
		"other": {
			"finished with 0 errors, no Exception: fine", "no errors", "errors: 0", "error: 0", "the last panic: was fixed", "retry after TypeError: x", "saw a Segmentation fault earlier",
			"at handleError (/app/x.js:3:4)", "[info] ready", "2026/12/21 05:00:00 [notice] 1#1: start worker processes", "PHP Deprecated:  no in x.php on line 3", "NOTICE: ready to handle connections",
			"info: Shop.Pay[0]\n      paid", "[05:00:00 INF] paid", "I1221 05:00:00.123456 1 main.go:7] ready", "I, [2026-12-21T05:00:00.123456 #1]  INFO -- : ready", "[2026-12-21 05:00:00] production.INFO: ready",
			"thread 'main' started", "10.0.0.1 - - [21/Dec/2026:05:00:00 +0000] \"GET /error: HTTP/1.1\" 200 3", "Killed by order", "Aborted transactions: 3", "read page at line 3", "Error rate 0%", "",
			"==> starting", "*** ready ***", "GET /fatal error: x", "\t", "ErrorHandler registered", "Exceptions (0)", "[error-reporter] ready", "terminated normally",
		},
	}
	t0 := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	want := map[string]string{}
	var lines []string
	for kind, texts := range kinds {
		for i, s := range texts {
			id := fmt.Sprintf("%s-%d", kind, i)
			want[id] = kind + "|" + s
			lines = append(lines, cwEvent(t, t0.Add(time.Duration(len(lines))*time.Second), "/ecs/app", id, s))
		}
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "2026/12/21", logformat.ChunkName(t0, "p1", 1, logformat.CloudWatch)), lines...)
	for i, o := range []Options{{Source: dir}, {Source: dir, Hide: hideFile(t, nil, "strict messages")}, {Source: dir, Lazy: true}, {Source: dir}, {Source: dir, Hide: hideFile(t, nil, "strict messages")}} {
		e := load(t, o)
		if i > 2 {
			// A table of a version without the column, whose files are gone.
			files, err := filepath.Glob(filepath.Join(dir, "2026/12/21/*"))
			if err != nil || len(files) != 1 {
				t.Fatal(files, err)
			}
			tx, err := e.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("ALTER TABLE cloudwatch_logs DROP COLUMN kind"); err != nil {
				t.Fatal(err)
			}
			if err := e.carry(context.Background(), tx, logformat.CloudWatch, "cloudwatch_logs", []fileInfo{{path: files[0]}}); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		rows, err := e.db.Query("SELECT log_stream, " + cwKind + ", coalesce(level, ''), " + cwPattern + ", message FROM cloudwatch_logs")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var id, kind, level, pattern, message string
			if err := rows.Scan(&id, &kind, &level, &pattern, &message); err != nil {
				t.Fatal(err)
			}
			n++
			w, text, _ := strings.Cut(want[id], "|")
			if kind != w && !(w == "other" && level != "") {
				t.Errorf("%q (%q) is %s (level %q), not %s", message, text, kind, level, w)
			}
			for _, clock := range []string{"2026", "05:00", "Mon Dec"} {
				if strings.Contains(pattern, clock) {
					t.Errorf("%q: the time is left in %q", message, pattern)
				}
			}
		}
		if err := rows.Err(); err != nil || n != len(lines) {
			t.Errorf("%d of %d events: %v", n, len(lines), err)
		}
		rows.Close()
		e.Close()
	}
}
