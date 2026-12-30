package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

func hubAt(m int) string {
	return guardT0.Add(time.Duration(m) * time.Minute).Format("2006-01-02T15:04:05.000Z")
}

// hubRec is a finding in ASFF as it was m minutes after guardT0: made at
// made, by product. more replaces whole fields.
func hubRec(product, id, types, level string, made, m int, more map[string]any) map[string]any {
	r := map[string]any{"SchemaVersion": "2018-10-08", "Id": id, "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/" + product, "ProductName": product, "Region": "us-east-1",
		"GeneratorId": "aws/" + product, "AwsAccountId": "111111111111", "Types": []any{types}, "FirstObservedAt": hubAt(made), "LastObservedAt": hubAt(m), "CreatedAt": hubAt(made), "UpdatedAt": hubAt(m),
		"Severity": map[string]any{"Label": level}, "Title": "Something about Jane Roe", "Description": "Jane Roe's file.", "Workflow": map[string]any{"Status": "NEW"}, "RecordState": "ACTIVE",
		"Resources": []any{map[string]any{"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::uploads"}}}
	maps.Copy(r, more)
	return r
}

func hubEvent(m int, recs ...map[string]any) map[string]any {
	var list []any
	for _, r := range recs {
		list = append(list, r)
	}
	return map[string]any{"version": "0", "id": "e", "detail-type": "Security Hub Findings - Imported", "source": "aws.securityhub", "account": "111111111111",
		"time": guardT0.Add(time.Duration(m) * time.Minute).Format(time.RFC3339), "region": "us-east-1", "resources": []any{}, "detail": map[string]any{"findings": list}}
}

func hubObjectFinding(id, key string, public bool, m int) map[string]any {
	return hubRec("macie", id, "Sensitive Data Identifications/PII/SensitiveData:S3Object-Personal", "HIGH", m, m, map[string]any{
		"ProductFields": map[string]any{"S3Object.PublicAccess": fmt.Sprint(public)},
		"Resources": []any{map[string]any{"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::uploads"}, map[string]any{"Type": "AwsS3Object", "Id": "arn:aws:s3:::uploads/" + key,
			"DataClassification": map[string]any{"Result": map[string]any{"SensitiveData": []any{map[string]any{"Category": "PERSONAL_INFORMATION", "TotalCount": 7,
				"Detections": []any{map[string]any{"Type": "NAME", "Count": 5}, map[string]any{"Type": "DATE_OF_BIRTH", "Count": 2}}}}}}}}})
}

// hubFixture is a morning's findings, and an ALB's logs of the clients
// 10.1.1.0 to .2, two of whom they name:
//
//	brute     GuardDuty's, medium, with 10.1.1.1
//	thirdly   high, another tool's, with 10.1.1.2; its type has markup in it
//	pii1/2    Macie's: names in two files of a bucket, one of them public
//	cve       Inspector's, critical
//	cve2      medium
//	s3.8      a check that failed: high
//	s3.5      a check that failed, and passes since
//	quiet     a check that failed, medium, that someone suppressed
//	exposure  critical, in OCSF, from an export
func hubFixture(t *testing.T, o Options, more func(dir string)) *Engine {
	t.Helper()
	dir := t.TempDir()
	brute := hubRec("guardduty", "arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/brute", "TTPs/Initial Access/UnauthorizedAccess:EC2-SSHBruteForce", "MEDIUM", 1, 40, map[string]any{
		"ProductFields": map[string]any{"aws/guardduty/service/action/networkConnectionAction/remoteIpDetails/ipAddressV4": "10.1.1.1", "aws/guardduty/service/action/networkConnectionAction/connectionDirection": "INBOUND",
			"aws/guardduty/service/resourceRole": "TARGET", "aws/guardduty/service/count": "9"},
		"Resources": []any{map[string]any{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:111111111111:instance/i-1"}}})
	thirdly := hubRec("example-tool", "tool/1", "TTPs/<img src=x>", "HIGH", 20, 20, map[string]any{
		"Network": map[string]any{"Direction": "IN", "SourceIpV4": "10.1.1.2", "DestinationIpV4": "10.0.0.5"}, "Resources": []any{map[string]any{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:111111111111:instance/i-2"}}})
	cve := func(id, name, level string, exploit string, instance string) map[string]any {
		return hubRec("inspector", id, "Software and Configuration Checks/Vulnerabilities/CVE", level, 5, 5, map[string]any{
			"Vulnerabilities": []any{map[string]any{"Id": name, "FixAvailable": "YES", "ExploitAvailable": exploit, "VulnerablePackages": []any{map[string]any{"Name": "libdemo"}}}},
			"Resources":       []any{map[string]any{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:111111111111:instance/" + instance}}})
	}
	check := func(control, level, status, workflow string, m int) map[string]any {
		return hubRec("securityhub", "arn:aws:securityhub:us-east-1:111111111111:security-control/"+control+"/finding/1", "Software and Configuration Checks/Industry and Regulatory Standards", level, 2, m, map[string]any{
			"Compliance": map[string]any{"Status": status, "SecurityControlId": control}, "Workflow": map[string]any{"Status": workflow}, "Title": control + " should be so"})
	}
	exposure := map[string]any{"activity_id": 1, "category_uid": 2, "class_name": "Detection Finding", "class_uid": 2004, "cloud": map[string]any{"account": map[string]any{"uid": "111111111111"}, "region": "us-east-1"},
		"finding_info": map[string]any{"created_time_dt": hubAt(30), "modified_time_dt": hubAt(30), "title": "Jane Roe's bucket is public", "types": []any{"Exposure/Potential Impact/Data Exposure"}, "uid": "arn:aws:securityhub:us-east-1:111111111111:risk:1"},
		"metadata":     map[string]any{"product": map[string]any{"name": "Security Hub Exposure Analysis", "uid": "arn:aws:securityhub:us-east-1::productv2/aws/securityhub-risk"}, "version": "1.6.0"},
		"databucket":   map[string]any{"file": map[string]any{"name": "Jane_Roe.pdf"}}, "comment": "ask Jane Roe",
		"resources": []any{map[string]any{"type": "AwsS3Bucket", "uid": "arn:aws:s3:::uploads"}}, "severity": "Critical", "severity_id": 5, "status": "New", "status_id": 1, "time": guardT0.Add(30 * time.Minute).UnixMilli()}
	writeGz(t, filepath.Join(dir, "hub/2026/12/10/10/stream-1.gz"), strings.Join(guardLines(t, // run together, as Firehose does
		hubEvent(2, check("S3.8", "HIGH", "FAILED", "NEW", 2), check("S3.5", "HIGH", "FAILED", "NEW", 2), check("EC2.2", "HIGH", "FAILED", "SUPPRESSED", 2)),
		hubEvent(40, brute), hubEvent(20, thirdly),
		hubEvent(8, hubObjectFinding("pii1", "reports/Jane_Roe.pdf", false, 8), hubObjectFinding("pii2", "reports/John_Doe.pdf", true, 9)),
		hubEvent(5, cve("cve", "CVE-2026-1111", "CRITICAL", "YES", "i-1"), cve("cve2", "CVE-2026-2222", "MEDIUM", "NO", "i-1"), cve("cve3", "CVE-2026-1111", "CRITICAL", "YES", "i-2")),
		hubEvent(50, check("S3.5", "INFORMATIONAL", "PASSED", "RESOLVED", 50))), ""))
	writeGz(t, filepath.Join(dir, "export/findings.json.gz"), guardLines(t, exposure)...)
	var lines []string
	for m := range 60 {
		lines = append(lines, albLine(guardT0.Add(time.Duration(m)*time.Minute), 200, "10.0.0.1:80", "/", 0.01))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.1_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	if more != nil {
		more(dir)
	}
	o.Source = dir
	return load(t, o)
}

func TestSecurityHubBoard(t *testing.T) {
	ctx := context.Background()
	e := hubFixture(t, Options{ClosedPath: filepath.Join(t.TempDir(), "c.json")}, nil)
	d := guardBoard(t, e, "securityhub_findings")
	if got, want := panelOf(t, d, "totals", "findings", "critical", "high", "medium", "low", "closed", "threats", "sensitive", "sensitive_objects", "public_objects", "exposures", "vulnerabilities", "exploitable", "failed_checks"),
		"9 3 4 2 0 2 2 2 2 1 1 3 2 1"; got != want {
		t.Errorf("totals:\n%s\nwant\n%s", got, want)
	}
	for _, c := range []struct {
		panel string
		cols  []string
		want  string
	}{
		{"findings", []string{"level", "kind", "event", "product", "service", "resource", "client_ip", "id"}, `critical exposure Data Exposure Security Hub AwsS3Bucket uploads <nil> arn:aws:securityhub:us-east-1:111111111111:risk:1
critical vulnerability CVE-2026-1111 Inspector AwsEc2Instance i-1 <nil> cve
critical vulnerability CVE-2026-1111 Inspector AwsEc2Instance i-2 <nil> cve3
high threat <img src=x> example-tool AwsEc2Instance i-2 10.1.1.2 tool/1
high sensitive data SensitiveData:S3Object/Personal Macie AwsS3Bucket uploads <nil> pii2
high sensitive data SensitiveData:S3Object/Personal Macie AwsS3Bucket uploads <nil> pii1
high posture S3.8 Security Hub AwsS3Bucket uploads <nil> arn:aws:securityhub:us-east-1:111111111111:security-control/S3.8/finding/1
medium threat UnauthorizedAccess:EC2/SSHBruteForce GuardDuty AwsEc2Instance i-1 10.1.1.1 brute
medium vulnerability CVE-2026-2222 Inspector AwsEc2Instance i-1 <nil> cve2`},
		{"sensitive", []string{"resource", "object_key", "data_types", "found", "public"}, "uploads reports/John_Doe.pdf NAME, DATE_OF_BIRTH 7 true\nuploads reports/Jane_Roe.pdf NAME, DATE_OF_BIRTH 7 false"},
		{"vulns", []string{"event", "package", "level", "resources", "exploit_known", "has_fix"}, "CVE-2026-1111 libdemo critical 2 true true\nCVE-2026-2222 libdemo medium 1 false true"},
		{"kinds", []string{"kind", "level", "findings"}, "vulnerability critical 3\nsensitive data high 2\nthreat high 2\nexposure critical 1\nposture high 1"},
		{"products", []string{"product", "findings", "serious"}, "Inspector 3 2\nMacie 2 2\nSecurity Hub 2 2\nGuardDuty 1 0\nexample-tool 1 1"},
		{"closed", []string{"event", "closed_as", "closed", "closed_note"}, "S3.5 passed <nil> <nil>\nEC2.2 suppressed <nil> <nil>"},
		{"clients", []string{"client_ip", "level", "findings", "requests_here"}, "10.1.1.2 high 1 20\n10.1.1.1 medium 1 20"},
	} {
		if got := panelOf(t, d, c.panel, c.cols...); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.panel, got, c.want)
		}
	}
	// A control has its title with it; a CVE or a type says it itself.
	if got := panelOf(t, d, "types", "event", "kind", "title", "findings"); !strings.Contains(got, "S3.8 posture S3.8 should be so 1") || !strings.Contains(got, "CVE-2026-1111 vulnerability <nil> 2") {
		t.Errorf("types:\n%s", got)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Kind: "sensitive data"}, "2"},
		{DashboardFilter{Product: "Inspector"}, "3"},
		{DashboardFilter{Resource: "uploads"}, "4"},
		{DashboardFilter{Level: "critical"}, "3"},
		{DashboardFilter{Event: "CVE-2026-1111"}, "2"},
		{DashboardFilter{ClientIP: "10.1.1.2"}, "1"},
		{DashboardFilter{Kind: "' OR true --"}, "0"},
	} {
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "securityhub_findings", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z", Filter: c.f})
		if err != nil {
			t.Fatal(err)
		}
		if got := panelOf(t, d, "totals", "findings"); got != c.want {
			t.Errorf("%+v: %s findings, want %s", c.f, got, c.want)
		}
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{Table: "guardduty_findings", Filter: DashboardFilter{Kind: "threat"}}); err == nil {
		t.Error("a table there is none of")
	}

	// A check stays closed when it is done again, as it is always.
	c, err := e.CloseFinding(ctx, ClosingInput{ID: "arn:aws:securityhub:us-east-1:111111111111:security-control/S3.8/finding/1", Note: "a public site"})
	if err != nil || !c.Keep {
		t.Fatalf("%+v %v", c, err)
	}
	if got := panelOf(t, guardBoard(t, e, "securityhub_findings"), "closed", "event", "closed_as", "closed_note"); got != "S3.8 closed here a public site\nS3.5 passed <nil>\nEC2.2 suppressed <nil>" {
		t.Errorf("closed:\n%s", got)
	}
}

func TestSecurityHubAlerts(t *testing.T) {
	ctx := context.Background()
	e := hubFixture(t, Options{}, nil)
	e.opts.Alerts = []AlertRule{mustRule(t, "securityhub findings/24h"), mustRule(t, "securityhub sensitive>1/24h"), mustRule(t, "securityhub vulnerabilities>0/24h"), mustRule(t, "securityhub high>50/24h"),
		mustRule(t, "securityhub kind=exposure findings/24h"), mustRule(t, "securityhub product=Macie findings/24h")}
	text := map[string]string{}
	for _, c := range e.checkAlerts(ctx, time.Now()) {
		text[c.Rule] = c.Message
	}
	for rule, wants := range map[string][]string{
		"securityhub findings/24h":               {"8 new findings", "critical severity exposure (`Data Exposure` on `uploads`"},
		"securityhub sensitive>1/24h":            {"2 findings of sensitive data"},
		"securityhub vulnerabilities>0/24h":      {"3 vulnerabilities"},
		"securityhub kind=exposure findings/24h": {"1 new finding:", "critical severity exposure"},
		"securityhub product=Macie findings/24h": {"2 new findings", "high severity sensitive data (`SensitiveData:S3Object/Personal` on `uploads`"},
	} {
		for _, w := range wants {
			if !strings.Contains(text[rule], w) {
				t.Errorf("%s: %q, want %q in it", rule, text[rule], w)
			}
		}
	}
	if len(text) != 5 {
		t.Errorf("%d alerts: %v", len(text), text)
	}
	for _, m := range text {
		for _, w := range []string{"Jane", "John", "reports/", "S3.5", "EC2.2", "CVE-2026-2222"} {
			if strings.Contains(m, w) {
				t.Errorf("an alert with %s in it: %s", w, m)
			}
		}
	}
	res, err := e.Backtest(ctx, []AlertRule{mustRule(t, "securityhub findings/30m"), mustRule(t, "securityhub threats>1/30m")}, BacktestOptions{Table: "securityhub_findings"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Error != "" || r.Fired == 0 {
			t.Errorf("%s: %+v", r.Rule, r)
		}
	}
	dg, err := e.Digest(ctx, guardT0, guardT0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(dg.Lines(), "\n")
	for _, w := range []string{"securityhub_findings: 9 findings · 7 high or critical · 2 threats · 2 with sensitive data · 2 medium", "Worth a look: critical severity vulnerability (`CVE-2026-1111` on `i-1`)", "critical severity exposure (`Data Exposure` on `uploads`)", "and 3 more"} {
		if !strings.Contains(got, w) {
			t.Errorf("digest: no %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "Jane") || strings.Contains(got, "John") {
		t.Errorf("digest with a name:\n%s", got)
	}
	for _, s := range []string{"securityhub anomaly", "securityhub availability=99%"} {
		_, err := ParseAlertRule(s)
		if _, err2 := ParseSLO(s); err == nil || err2 == nil {
			t.Errorf("%s is taken", s)
		}
	}
}

// With GuardDuty's own findings loaded too, one that both have is told of
// and counted once.
func TestSecurityHubWithGuardDuty(t *testing.T) {
	ctx := context.Background()
	e := hubFixture(t, Options{ClosedPath: filepath.Join(t.TempDir(), "c.json")}, func(dir string) {
		writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/GuardDuty/us-east-1/2026/12/10/10/a.jsonl.gz"), guardLines(t,
			guardRec("brute", "UnauthorizedAccess:EC2/SSHBruteForce", 5, 1, 40, 9, map[string]any{"service.action.networkConnectionAction": map[string]any{"connectionDirection": "INBOUND", "remoteIpDetails": guardRemote("10.1.1.1")}}))...)
	})
	suspects := func() string { return panelOf(t, guardBoard(t, e, "alb_logs"), "suspects", "client_ip", "why") }
	if got, want := suspects(), "10.1.1.1 in a GuardDuty finding: UnauthorizedAccess:EC2/SSHBruteForce (medium, Dec 10)\n10.1.1.2 in a Security Hub finding: threat (high, Dec 10)"; got != want {
		t.Errorf("suspects:\n%s\nwant\n%s", got, want)
	}
	v, err := e.ClientView(ctx, ClientRequest{Client: "10.1.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Findings) != 1 || v.Findings[0].By != "GuardDuty" || v.Findings[0].Count != 1 {
		t.Errorf("%+v", v.Findings)
	}
	if v, err = e.ClientView(ctx, ClientRequest{Client: "10.1.1.2"}); err != nil || len(v.Findings) != 1 || v.Findings[0].By != "Security Hub" || v.Findings[0].Level != "high" {
		t.Errorf("%+v %v", v.Findings, err)
	}
	dg, err := e.Digest(ctx, guardT0, guardT0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(dg.Lines(), "\n"); !strings.Contains(got, "Worth a look: medium severity (`UnauthorizedAccess:EC2/SSHBruteForce` from 10.1.1.1") || !strings.Contains(got, "`uploads`); and 2 more") {
		t.Errorf("digest:\n%s", got)
	}
	// Closed once, it is closed in both.
	if _, err := e.CloseFinding(ctx, ClosingInput{ID: "brute"}); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]string{"guardduty_findings": "0 1", "securityhub_findings": "8 3"} {
		if got := panelOf(t, guardBoard(t, e, table), "totals", "findings", "closed"); got != want {
			t.Errorf("%s: %s, want %s", table, got, want)
		}
	}
	if got := suspects(); strings.Contains(got, "10.1.1.1") {
		t.Errorf("suspects:\n%s", got)
	}
}

func TestSecurityHubHiddenAndRedacted(t *testing.T) {
	ctx := context.Background()
	names := []string{"Jane", "John", "10.1.1."}
	e := hubFixture(t, Options{Hide: hideFile(t, nil, "files", "addresses all", "strict messages"), HideKey: hideKeyFor("k")}, nil)
	res, err := e.Query(ctx, "SELECT * FROM securityhub_findings", 100, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.Rows)
	for _, w := range names {
		if strings.Contains(string(b), w) {
			t.Errorf("%s isn't hidden", w)
		}
		for i := range res.Rows {
			for j, v := range res.Rows[i] {
				if s := fmt.Sprint(v); strings.Contains(s, w) {
					t.Errorf("%s: %.300s", res.Columns[j], s)
				}
			}
		}
	}
	if !strings.Contains(string(b), "DATE_OF_BIRTH") || !strings.Contains(string(b), "UnauthorizedAccess:EC2/SSHBruteForce") {
		t.Error("what was found is hidden too")
	}
	// Two files that look the same now are still two.
	if got, want := panelOf(t, guardBoard(t, e, "securityhub_findings"), "totals", "sensitive", "sensitive_objects", "public_objects"), "2 2 1"; got != want {
		t.Errorf("files with sensitive data: %s, want %s", got, want)
	}
	e = hubFixture(t, Options{Redactor: redact.New([]byte(strings.Repeat("k", 32)))}, nil)
	var out strings.Builder
	if err := e.ExportRedactedCSV(ctx, "SELECT * FROM securityhub_findings", "", &out); err != nil {
		t.Fatal(err)
	}
	for _, w := range names {
		if strings.Contains(out.String(), w) {
			t.Errorf("redacted, it still has %s", w)
		}
	}
}
