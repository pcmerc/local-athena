package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

var guardT0 = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

// guardRec is a finding as it was m minutes after guardT0: made at made,
// seen n times. more is set in it by path (service.action.actionType).
func guardRec(id, kind string, severity float64, made, m, n int, more map[string]any) map[string]any {
	at := func(m int) string {
		return guardT0.Add(time.Duration(m) * time.Minute).Format("2006-01-02T15:04:05.000Z")
	}
	r := map[string]any{"schemaVersion": "2.0", "accountId": "111111111111", "region": "us-east-1", "partition": "aws", "id": id,
		"arn": "arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/" + id, "type": kind, "severity": severity,
		"createdAt": at(made), "updatedAt": at(m), "title": "Something about Jane Roe's machine", "description": "It was seen again by Jane Roe.",
		"resource": map[string]any{"resourceType": "Instance"},
		"service": map[string]any{"serviceName": "guardduty", "detectorId": "d1", "archived": false, "count": n, "resourceRole": "TARGET",
			"eventFirstSeen": at(made - 5), "eventLastSeen": at(m - 5)}}
	for path, v := range more {
		o := r
		keys := strings.Split(path, ".")
		for _, k := range keys[:len(keys)-1] {
			next, _ := o[k].(map[string]any)
			if next == nil {
				next = map[string]any{}
				o[k] = next
			}
			o = next
		}
		o[keys[len(keys)-1]] = v
	}
	return r
}

func guardRemote(ip string) map[string]any {
	return map[string]any{"ipAddressV4": ip, "country": map[string]any{"countryName": "Romania"}, "organization": map[string]any{"asnOrg": "Example Networks"}}
}

func guardLines(t *testing.T, recs ...map[string]any) []string {
	t.Helper()
	var out []string
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

// guardFixture is a morning's findings, and an ALB's logs of the clients
// 10.1.1.0 to .2, some of whom they name.
//
//	brute   low, then medium from 10:40, with 10.1.1.1
//	keys    high, by alice from 10.1.1.2 and 2001:db8::9
//	c2      high: a server of ours called 203.0.113.99, on a threat list
//	scan    medium: a server of ours scanned 10.1.1.0
//	file    high: a malicious file; sent as an EventBridge event
//	old     medium, made the day before and updated today; archived
//	sample  high, one of GuardDuty's samples, with 10.1.1.0
func guardFixture(t *testing.T, o Options) *Engine {
	t.Helper()
	dir := t.TempDir()
	conn := func(ip, direction string) map[string]any {
		return map[string]any{"connectionDirection": direction, "protocol": "TCP", "blocked": false, "remoteIpDetails": guardRemote(ip),
			"localIpDetails": map[string]any{"ipAddressV4": "10.0.0.5"}, "localPortDetails": map[string]any{"port": 22}, "remotePortDetails": map[string]any{"port": 50000}}
	}
	inst := func(role string, c map[string]any) map[string]any {
		return map[string]any{"resource.instanceDetails.instanceId": "i-1", "service.resourceRole": role, "service.action.actionType": "NETWORK_CONNECTION", "service.action.networkConnectionAction": c}
	}
	brute := inst("TARGET", conn("10.1.1.1", "INBOUND"))
	keys := map[string]any{"resource": map[string]any{"resourceType": "AccessKey", "accessKeyDetails": map[string]any{"userType": "AssumedRole", "userName": "App", "principalId": "AROA1:alice", "accessKeyId": "ASIA1"}},
		"service.action.actionType": "KUBERNETES_API_CALL", "service.action.kubernetesApiCallAction": map[string]any{"requestUri": "/api/v1/pods", "sourceIPs": []string{"10.1.1.2", "2001:db8::9"}, "userAgent": "curl/8"}}
	c2 := inst("ACTOR", conn("203.0.113.99", "OUTBOUND"))
	c2["service.evidence.threatIntelligenceDetails"] = []any{map[string]any{"threatListName": "Amazon"}}
	file := map[string]any{"resource": map[string]any{"resourceType": "S3Object", "s3BucketDetails": []any{map[string]any{"name": "uploads", "s3ObjectDetails": []any{map[string]any{"key": "reports/Jane_Roe.pdf"}}}}}}
	old := inst("TARGET", conn("10.1.1.2", "INBOUND"))
	old["service.archived"] = true
	sample := inst("TARGET", conn("10.1.1.0", "INBOUND"))
	sample["service.additionalInfo.sample"] = true
	name := func(h int, id string) string {
		return filepath.Join(dir, fmt.Sprintf("AWSLogs/111111111111/GuardDuty/us-east-1/2026/12/10/%02d/%s.jsonl.gz", h, id))
	}
	writeGz(t, name(10, "0b1c"), guardLines(t,
		guardRec("brute", "UnauthorizedAccess:EC2/SSHBruteForce", 2, 1, 1, 1, brute),
		guardRec("brute", "UnauthorizedAccess:EC2/SSHBruteForce", 2, 1, 20, 5, brute),
		guardRec("keys", "UnauthorizedAccess:IAMUser/MaliciousIPCaller", 8, 15, 15, 2, keys),
		guardRec("old", "Recon:EC2/PortProbeUnprotectedPort", 5, -1400, 30, 90, old),
		guardRec("brute", "UnauthorizedAccess:EC2/SSHBruteForce", 5, 1, 40, 9, brute))...)
	writeGz(t, name(11, "77aa"), append(guardLines(t,
		guardRec("scan", "Recon:EC2/Portscan", 5, 50, 50, 1, inst("ACTOR", conn("10.1.1.0", "OUTBOUND"))),
		guardRec("c2", "Backdoor:EC2/C&CActivity.B", 8, 45, 55, 3, c2),
		guardRec("sample", "UnauthorizedAccess:EC2/RDPBruteForce", 8, 58, 58, 1, sample)), `{"schemaVersion":"2.0","id":"broken"}`)...)
	writeGz(t, name(12, "99ff"), guardLines(t, map[string]any{"version": "0", "id": "ev-1", "detail-type": "GuardDuty Finding", "source": "aws.guardduty", "account": "111111111111",
		"time": "2026-12-10T10:59:30Z", "region": "us-east-1", "resources": []any{}, "detail": guardRec("file", "Object:S3/MaliciousFile", 8, 59, 59, 1, file)})...)
	var lines []string
	for m := range 60 {
		lines = append(lines, albLine(guardT0.Add(time.Duration(m)*time.Minute), 200, "10.0.0.1:80", "/", 0.01))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.1_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	o.Source = dir
	return load(t, o)
}

func TestGuardDutyTable(t *testing.T) {
	ctx := context.Background()
	e := guardFixture(t, Options{})
	rows := func(q string) string {
		t.Helper()
		res, err := e.Query(ctx, q, 100, "")
		if err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
		var out []string
		for _, r := range res.Rows {
			var vals []string
			for i, v := range r {
				vals = append(vals, TextValue(v, res.Types[i]))
			}
			out = append(out, strings.Join(vals, "|"))
		}
		return strings.Join(out, "\n")
	}
	for q, want := range map[string]string{
		"SELECT count(*), count(DISTINCT id) FROM guardduty_findings": "9|7",
		"SELECT time, created, first_seen, last_seen, severity_level, events, action_type, resource_role, resource_id, remote_ip, remote_ips, remote_country, remote_org, remote_port, local_ip, local_port, direction, blocked FROM guardduty_findings WHERE id = 'brute' ORDER BY time DESC LIMIT 1": "2026-12-10 10:40:00|2026-12-10 10:01:00|2026-12-10 09:56:00|2026-12-10 10:35:00|medium|9|NETWORK_CONNECTION|TARGET|i-1|10.1.1.1|[10.1.1.1]|Romania|Example Networks|50000|10.0.0.5|22|INBOUND|false",
		"SELECT actor, access_key, remote_ip, remote_ips, request_uri, user_agent, severity_level, resource_id FROM guardduty_findings WHERE id = 'keys'":                                                                                                                                              "App/alice|ASIA1|10.1.1.2|[10.1.1.2, 2001:db8::9]|/api/v1/pods|curl/8|high|",
		"SELECT type, resource_id, object_key, len(remote_ips), region FROM guardduty_findings WHERE id = 'file'":                                                                                                                                                                                      "Object:S3/MaliciousFile|uploads|reports/Jane_Roe.pdf|0|us-east-1",
		"SELECT threat_lists, resource->>'$.instanceDetails.instanceId', service->>'$.count' FROM guardduty_findings WHERE id = 'c2'":                                                                                                                                                                  "Amazon|i-1|3",
		"SELECT string_agg(id, ',' ORDER BY id) FROM guardduty_findings WHERE sample OR archived":                                                                                                                                                                                                      "old,sample",
		"SELECT line FROM guardduty_findings_unparsed": `{"schemaVersion":"2.0","id":"broken"}`,
	} {
		if got := rows(q); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", q, got, want)
		}
	}
}

func TestGuardDutyBoard(t *testing.T) {
	ctx := context.Background()
	e := guardFixture(t, Options{})
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "guardduty_findings", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z", Filter: f})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := board(DashboardFilter{})
	// Each finding once, at the level its newest row has.
	tot := d.Panels["totals"].Result
	for col1, want := range map[string]string{"findings": "6", "new_findings": "6", "critical": "0", "high": "4", "medium": "2", "low": "0", "types": "6", "resources": "3", "samples": "1", "closed": "1", "prev_findings": "0"} {
		if got := col(t, tot, 0, col1); got != want {
			t.Errorf("%s: %s, want %s", col1, got, want)
		}
	}
	list := func(d *Dashboard, panel string, cols ...string) string {
		t.Helper()
		res := d.Panels[panel].Result
		var out []string
		for i := range res.Rows {
			var vals []string
			for _, c := range cols {
				vals = append(vals, col(t, res, i, c))
			}
			out = append(out, strings.Join(vals, " "))
		}
		return strings.Join(out, "\n")
	}
	if got, want := list(d, "findings", "level", "event", "times", "note"), `high Object:S3/MaliciousFile 1 NULL
high UnauthorizedAccess:EC2/RDPBruteForce 1 a sample
high Backdoor:EC2/C&CActivity.B 3 NULL
high UnauthorizedAccess:IAMUser/MaliciousIPCaller 2 NULL
medium Recon:EC2/Portscan 1 NULL
medium UnauthorizedAccess:EC2/SSHBruteForce 9 NULL`; strings.ReplaceAll(got, "<nil>", "NULL") != want {
		t.Errorf("findings:\n%s\nwant\n%s", got, want)
	}
	if got, want := list(d, "closed", "level", "event", "closed_as", "id"), "medium Recon:EC2/PortProbeUnprotectedPort archived old"; got != want {
		t.Errorf("closed:\n%s\nwant\n%s", got, want)
	}
	// How many requests each made to the load balancer in the same hour.
	if got, want := list(d, "clients", "client_ip", "level", "findings", "requests_here"), `10.1.1.0 high 2 20
10.1.1.2 high 1 20
2001:db8::9 high 1 0
203.0.113.99 high 1 0
10.1.1.1 medium 1 20`; got != want {
		t.Errorf("clients:\n%s\nwant\n%s", got, want)
	}
	if got := len(d.Panels["requests"].Result.Rows); got != 7 { // without the low ones
		t.Errorf("latest: %d rows", got)
	}
	n := 0
	for i := range d.Panels["series"].Result.Rows {
		var x int
		fmt.Sscan(col(t, d.Panels["series"].Result, i, "new_findings"), &x)
		n += x
	}
	if n != 6 {
		t.Errorf("%d new findings in the series", n)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{ClientIP: "2001:db8::9"}, "1"}, // not the first of its addresses
		{DashboardFilter{ClientIP: "10.1.1.0/24"}, "4"},
		{DashboardFilter{Level: "High"}, "4"},
		{DashboardFilter{Resource: "i-1"}, "4"},
		{DashboardFilter{Level: "low"}, "0"}, // it was, and got worse
		{DashboardFilter{Actor: "App/alice"}, "1"},
		{DashboardFilter{Event: "Recon:EC2/Portscan"}, "1"},
		{DashboardFilter{Service: "S3Object"}, "1"},
		{DashboardFilter{Group: "111111111111"}, "6"},
	} {
		if got := col(t, board(c.f).Panels["totals"].Result, 0, "findings"); got != c.want {
			t.Errorf("%+v: %s findings, want %s", c.f, got, c.want)
		}
	}
}

func TestGuardDutyAlerts(t *testing.T) {
	ctx := context.Background()
	rules := []AlertRule{mustRule(t, "guardduty findings/24h"), mustRule(t, "guardduty high>3/1h"), mustRule(t, "guardduty medium>5/1h"), mustRule(t, "guardduty resource=i-1 findings/24h")}
	e := guardFixture(t, Options{})
	e.opts.Alerts = rules
	now := time.Now()
	changes := e.checkAlerts(ctx, now)
	text := map[string]string{}
	for _, c := range changes {
		text[c.Rule] = c.Message
	}
	// brute counts from when it became medium; what is archived or low isn't told.
	for rule, wants := range map[string][]string{
		"guardduty findings/24h": {"6 new findings", "high severity (`UnauthorizedAccess:IAMUser/MaliciousIPCaller` by `App/alice` from 10.1.1.2, 2 times)",
			"high severity (`Backdoor:EC2/C&CActivity.B` on `i-1` to 203.0.113.99, 3 times)", "and 3 more"},
		"guardduty high>3/1h":                 {"4 high or critical findings", "of 6 findings", "most of type `"},
		"guardduty resource=i-1 findings/24h": {"4 new findings", "(`UnauthorizedAccess:EC2/SSHBruteForce` on `i-1` from 10.1.1.1, 9 times)"},
	} {
		for _, w := range wants {
			if !strings.Contains(text[rule], w) {
				t.Errorf("%s: %q, want %q in it", rule, text[rule], w)
			}
		}
	}
	for _, m := range text {
		if strings.Contains(m, "Jane") {
			t.Errorf("an alert with what a finding says: %s", m)
		}
	}
	if len(text) != 3 {
		t.Errorf("%d alerts: %v", len(text), text)
	}
	// Told once: an update of a finding is no new one.
	if again := e.checkAlerts(ctx, now.Add(time.Minute)); len(again) != 0 {
		for _, c := range again {
			if c.Firing && strings.Contains(c.Rule, "findings") {
				t.Errorf("again: %s", c.Message)
			}
		}
	}
	res, err := e.Backtest(ctx, []AlertRule{mustRule(t, "guardduty findings/30m"), mustRule(t, "guardduty high>2/30m"), mustRule(t, "guardduty medium>5/30m")}, BacktestOptions{Table: "guardduty_findings"})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range res {
		if r.Error != "" || (i < 2) != (r.Fired > 0) {
			t.Errorf("%s: %+v", r.Rule, r)
		}
	}
	if _, err := ParseSLO("guardduty availability=99.9%"); err == nil || !strings.Contains(err.Error(), "guardduty findings") {
		t.Errorf("an objective: %v", err)
	}
	d, err := e.Digest(ctx, guardT0, guardT0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(d.Lines(), "\n")
	for _, w := range []string{"guardduty_findings: 6 findings · 4 high or critical · 2 medium", "Worth a look: high severity (`UnauthorizedAccess:IAMUser/MaliciousIPCaller`", "a sample"} {
		if !strings.Contains(got, w) {
			t.Errorf("digest: no %q in\n%s", w, got)
		}
	}
	if d, err = e.Digest(ctx, guardT0.Add(24*time.Hour), guardT0.Add(48*time.Hour)); err != nil || !strings.Contains(strings.Join(d.Lines(), "\n"), "guardduty_findings: no findings in this period") {
		t.Errorf("a quiet day: %v\n%s", err, strings.Join(d.Lines(), "\n"))
	}
}

func TestGuardDutyClient(t *testing.T) {
	ctx := context.Background()
	e := guardFixture(t, Options{})
	for ip, want := range map[string]string{
		"10.1.1.1":     "1 medium UnauthorizedAccess:EC2/SSHBruteForce victim=false own=false samples=0 closed=0",
		"10.1.1.2":     "2 high UnauthorizedAccess:IAMUser/MaliciousIPCaller victim=false own=false samples=0 closed=1",
		"2001:DB8::9":  "1 high UnauthorizedAccess:IAMUser/MaliciousIPCaller victim=false own=false samples=0 closed=0",
		"203.0.113.99": "1 high Backdoor:EC2/C&CActivity.B victim=false own=false samples=0 closed=0",
		"10.0.0.5":     "5 high UnauthorizedAccess:EC2/RDPBruteForce victim=false own=true samples=1 closed=1",
		"10.1.1.0":     "2 high UnauthorizedAccess:EC2/RDPBruteForce victim=false own=false samples=1 closed=0",
	} {
		v, err := e.ClientView(ctx, ClientRequest{Client: ip})
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Findings) != 1 {
			t.Errorf("%s: %d tables have findings", ip, len(v.Findings))
			continue
		}
		f := v.Findings[0]
		if got := fmt.Sprintf("%d %s %s victim=%v own=%v samples=%d closed=%d", f.Count, f.Level, f.Type, f.Victim, f.Own, f.Samples, f.Closed); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
		if s := v.Sources[0]; s.Table != "guardduty_findings" || s.Rows != f.Count || int64(len(s.Recent.Result.Rows)) != f.Count {
			t.Errorf("%s: %+v", ip, s)
		}
	}
	v, err := e.ClientView(ctx, ClientRequest{Client: "10.1.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Sources) != 2 || v.Sources[1].Rows != 20 || fmt.Sprint(v.Sources[0].As) != "[{remote_ips 1}]" {
		t.Errorf("%+v", v.Sources)
	}

	// Among the suspicious clients: who GuardDuty blames, not whom a server
	// of ours scanned, nor the samples' or an archived finding's.
	d, err := e.Dashboard(ctx, DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	res := d.Panels["suspects"].Result
	var got []string
	for i := range res.Rows {
		got = append(got, col(t, res, i, "client_ip")+" "+col(t, res, i, "risk")+" "+col(t, res, i, "why"))
	}
	want := "10.1.1.1 30 in a GuardDuty finding: UnauthorizedAccess:EC2/SSHBruteForce (medium, Dec 10)\n10.1.1.2 30 in a GuardDuty finding: UnauthorizedAccess:IAMUser/MaliciousIPCaller (high, Dec 10)"
	if strings.Join(got, "\n") != want {
		t.Errorf("suspects:\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
	list, err := e.suspectsIn(ctx, e.tableNamed("alb_logs"), guardT0, guardT0.Add(time.Hour), true)
	if err != nil || len(list) != 2 || list[1].String() != "10.1.1.2 (in a GuardDuty finding: UnauthorizedAccess:IAMUser/MaliciousIPCaller, high)" {
		t.Errorf("scan: %v %v", list, err)
	}
}

// Hidden file names and addresses are hidden in findings too, wherever a
// finding has them; a redacted copy has neither them nor what it says.
func TestGuardDutyHiddenAndRedacted(t *testing.T) {
	ctx := context.Background()
	all := func(e *Engine) string {
		t.Helper()
		res, err := e.Query(ctx, "SELECT * FROM guardduty_findings", 100, "")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res.Rows)
		return string(b)
	}
	if s := all(guardFixture(t, Options{})); !strings.Contains(s, "Jane_Roe.pdf") || !strings.Contains(s, "10.1.1.1") {
		t.Fatal("the fixture has neither")
	}
	e := guardFixture(t, Options{Hide: hideFile(t, nil, "files", "addresses all", "strict messages"), HideKey: hideKeyFor("k")})
	s := all(e)
	for _, w := range []string{"Jane", "10.1.1.", "2001:db8::9", "203.0.113.99"} {
		if strings.Contains(s, w) {
			t.Errorf("%s isn't hidden", w)
		}
	}
	// The same address has the same label in the load balancer's logs.
	var n int
	if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM alb_logs WHERE client_ip IN (SELECT remote_ip FROM guardduty_findings WHERE id = 'brute')").Scan(&n); err != nil || n != 20 {
		t.Errorf("%d requests of the hidden address, %v", n, err)
	}

	rd := redact.New([]byte(strings.Repeat("k", 32)))
	e = guardFixture(t, Options{Redactor: rd})
	var b strings.Builder
	if err := e.ExportRedactedCSV(ctx, "SELECT * FROM guardduty_findings", "", &b); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Jane", "10.1.1.", "10.0.0.5", "2001:db8::9", "alice", "ASIA1", "curl/8"} {
		if strings.Contains(b.String(), w) {
			t.Errorf("redacted, it still has %s", w)
		}
	}
	// A redacted link's label for an address that isn't a finding's first.
	d, err := e.Dashboard(ctx, DashboardRequest{Table: "guardduty_findings", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z",
		Filter: DashboardFilter{ClientIP: rd.Value(redact.Client, "2001:db8::9")}})
	if err != nil || col(t, d.Panels["totals"].Result, 0, "findings") != "1" {
		t.Errorf("by its label: %v", err)
	}
}
