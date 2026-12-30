package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestCheckFindings(t *testing.T) {
	table := func(c cli) cli { c.format = "table"; return c }
	cve := engine.FindingPick{Type: "CVE-2026-1111"}
	for name, c := range map[string]struct {
		c    cli
		want string
	}{
		"list":             {table(cli{}), ""},
		"list some":        {table(cli{pick: cve, redact: true}), ""},
		"list closed":      {table(cli{closed: true, pick: engine.FindingPick{Batch: "3f2a91c0"}}), ""},
		"close":            {table(cli{findingsDo: "close", pick: cve, closeNote: "x", keepClosed: true, yes: true}), ""},
		"close by level":   {table(cli{findingsDo: "close", pickLevels: "low"}), ""},
		"reopen":           {table(cli{findingsDo: "reopen", pick: engine.FindingPick{Batch: "3f2a91c0"}}), ""},
		"close what":       {table(cli{findingsDo: "close", yes: true}), "--type, --resource"},
		"close no level":   {table(cli{findingsDo: "close", pickLevels: " , "}), "which findings?"},
		"close no ID":      {table(cli{findingsDo: "close", pickIDs: listFlag{" "}}), "which findings?"},
		"reopen what":      {table(cli{findingsDo: "reopen"}), "--batch for those"},
		"close closed":     {table(cli{findingsDo: "close", pick: cve, closed: true}), "closed already"},
		"close a batch":    {table(cli{findingsDo: "close", pick: engine.FindingPick{Batch: "x"}}), "closed already"},
		"list open batch":  {table(cli{pick: engine.FindingPick{Batch: "x"}}), "add --closed"},
		"list with note":   {table(cli{closeNote: "x"}), "for findings close"},
		"reopen with keep": {table(cli{findingsDo: "reopen", pick: cve, keepClosed: true}), "for findings close"},
		"list with yes":    {table(cli{yes: true}), "--yes is for"},
		"close redacted":   {table(cli{findingsDo: "close", pick: cve, redact: true}), "real names"},
		"follow":           {table(cli{follow: true}), "--follow"},
		"alert":            {table(cli{alerts: alertFlags{{}}}), "--alert"},
		"csv":              {cli{format: "csv"}, "--format"},
	} {
		if err := checkFindings(c.c); (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// findingLogs writes three findings of a CVE and one of GuardDuty's.
func findingLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var hub strings.Builder
	for i, level := range []string{"CRITICAL", "HIGH", "LOW"} {
		fmt.Fprintf(&hub, `{"version":"0","id":"e","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"111111111111","time":"2026-12-10T10:00:00Z","region":"us-east-1","resources":[],`+
			`"detail":{"findings":[{"SchemaVersion":"2018-10-08","Id":"cve/%d","ProductArn":"arn:aws:securityhub:us-east-1::product/aws/inspector","ProductName":"Inspector","Region":"us-east-1","GeneratorId":"g",`+
			`"AwsAccountId":"111111111111","Types":["Software and Configuration Checks/Vulnerabilities/CVE"],"CreatedAt":"2026-12-10T09:00:00.000Z","UpdatedAt":"2026-12-10T10:00:00.000Z","Severity":{"Label":"%s"},`+
			`"Title":"A \u001b[31mhole","Description":"d","Workflow":{"Status":"NEW"},"RecordState":"ACTIVE","Vulnerabilities":[{"Id":"CVE-2026-1111"}],"Resources":[{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:111111111111:instance/i-%d"}]}]}}`+"\n",
			i, level, i)
	}
	if err := os.WriteFile(filepath.Join(dir, "hub.json"), []byte(hub.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "guard.jsonl"), []byte(`{"schemaVersion":"2.0","accountId":"111111111111","region":"us-east-1","partition":"aws","id":"scan","arn":"arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/scan",`+
		`"type":"Recon:EC2/Portscan","severity":5,"createdAt":"2026-12-10T10:00:00Z","updatedAt":"2026-12-10T10:00:00Z","title":"A scan","description":"A scan.","resource":{"resourceType":"Instance","instanceDetails":{"instanceId":"i-0"}},`+
		`"service":{"serviceName":"guardduty","detectorId":"d1","archived":false,"count":1,"eventFirstSeen":"2026-12-10T09:00:00Z","eventLastSeen":"2026-12-10T09:59:00Z"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunFindings(t *testing.T) {
	ctx := context.Background()
	o := engine.Options{Source: findingLogs(t), ClosedPath: filepath.Join(t.TempDir(), "c.json")}
	open := func() *engine.Engine {
		t.Helper()
		e, err := engine.Open(o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Close() })
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := open()
	asked := ""
	run := func(c cli, answer bool) (out, rest string, err error) {
		t.Helper()
		if c.format == "" {
			c.format = "table"
		}
		if c.limit == 0 {
			c.limit = -1
		}
		var b bytes.Buffer
		asked = ""
		rest = stderrOf(t, func() {
			err = runFindings(ctx, &b, e, c, func(q string) (bool, error) { asked = q; return answer, nil })
		})
		return b.String(), rest, err
	}
	out, rest, err := run(cli{}, false)
	if err != nil || strings.Count(out, "│ ") < 4 || !strings.Contains(out, "CVE-2026-1111") || !strings.Contains(out, "Recon:EC2/Portscan") || asked != "" ||
		rest != "4 open findings (1 threat, 3 vulnerabilities; 2 high or critical) on 3 resources.\n" {
		t.Fatalf("%v %q\n%s", err, rest, out)
	}
	if out, _, err = run(cli{limit: 1}, false); err != nil || !strings.Contains(out, "… and 3 more\n") {
		t.Errorf("one: %v\n%s", err, out)
	}
	cve := cli{findingsDo: "close", pick: engine.FindingPick{Type: "CVE-2026-1111"}, closeNote: "patched"}
	// Asked, and no.
	if out, rest, err = run(cve, false); err != nil || out != "" || !strings.HasSuffix(rest, "Nothing was changed.\n") || !strings.Contains(rest, "i-2") ||
		asked != "Close 3 findings (3 vulnerabilities; 2 high or critical) on 3 resources? [y/N] " {
		t.Errorf("no: %v %q %q %q", err, asked, out, rest)
	}
	if n := len(e.Closings()); n != 0 {
		t.Fatalf("closed %d though the answer was no", n)
	}
	out, rest, err = run(cve, true)
	if err != nil || !strings.HasPrefix(out, "Closed 3 findings (3 vulnerabilities; 2 high or critical) on 3 resources, as batch ") || strings.Contains(rest, "opens again when") {
		t.Fatalf("yes: %v %q %q", err, out, rest)
	}
	batch := strings.TrimSuffix(out[strings.LastIndexByte(out, ' ')+1:], ".\n")
	if !strings.Contains(rest, "--batch "+batch+"\n") {
		t.Errorf("how to take it back: %q", rest)
	}
	if out, rest, err = run(cve, true); err != nil || out != "" || asked != "" || rest != "No open finding is like that. Nothing was changed.\n" {
		t.Errorf("again: %v %q %q", err, out, rest)
	}
	for _, id := range []string{"arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/scan", "scan"} {
		if out, rest, err = run(cli{findingsDo: "close", pickIDs: listFlag{id}}, false); err != nil || asked != "Close 1 finding (1 threat; none high or critical)? [y/N] " {
			t.Errorf("%s: %v %q %q", id, err, asked, rest)
		}
	}
	if _, _, err = run(cli{findingsDo: "close", pickIDs: listFlag{"scan", "gone"}}, true); err == nil || !strings.Contains(err.Error(), "the ID gone") {
		t.Errorf("an ID that isn't there: %v", err)
	}
	if out, rest, err = run(cli{findingsDo: "close", pickIDs: listFlag{"scan"}, format: "json"}, true); err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, `"batch": "`) {
		t.Errorf("JSON: %v %q", err, out)
	}
	e = open() // another run has them closed
	if out, rest, err = run(cli{closed: true, pick: engine.FindingPick{Batch: batch}}, false); err != nil || !strings.Contains(out, "patched") || rest != "3 closed findings (3 vulnerabilities; 2 high or critical) on 3 resources.\n" {
		t.Errorf("closed: %v %q\n%s", err, rest, out)
	}
	if out, _, err = run(cli{format: "json"}, false); err != nil || !strings.Contains(out, `"findings": 0`) || !strings.Contains(out, `"list": []`) {
		t.Errorf("none open: %v %q", err, out)
	}
	if out, rest, err = run(cli{}, false); err != nil || out != "" || rest != "No finding is open.\n" {
		t.Errorf("none open: %v %q %q", err, out, rest)
	}
	if out, _, err = run(cli{findingsDo: "reopen", pick: engine.FindingPick{Batch: batch}, pickLevels: "Low"}, true); err != nil || out != "Opened 1 finding (1 vulnerability; none high or critical) again.\n" ||
		asked != "Open 1 finding (1 vulnerability; none high or critical) again? [y/N] " {
		t.Errorf("reopen: %v %q %q", err, asked, out)
	}
	if n := len(e.Closings()); n != 3 {
		t.Errorf("%d are closed", n)
	}
	if _, _, err = run(cli{redact: true}, false); !errors.Is(err, engine.ErrNoRedact) {
		t.Errorf("redacted without a key: %v", err)
	}
}

func TestFindingsCommand(t *testing.T) {
	dir, cache := findingLogs(t), t.TempDir()
	findings := func(args ...string) (string, error) {
		return stdout(t, func() error { return runMain(append(args, "--cache-dir", cache), "findings") })
	}
	t.Setenv("LOCAL_ATHENA_YES", "true")
	if _, err := findings("close", dir, "--type", "CVE-2026-1111"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("closed without being asked: %v", err)
	}
	if out, err := findings("close", dir, "--type", "CVE-2026-1111", "--severity", "critical,high", "--yes"); err != nil || !strings.HasPrefix(out, "Closed 2 findings") {
		t.Fatalf("%v %q", err, out)
	}
	out, err := findings(dir, "--redact", "--format", "json")
	if err != nil || !strings.Contains(out, `"findings": 2`) || strings.Contains(out, "111111111111") || strings.Contains(out, "hole") {
		t.Errorf("%v\n%s", err, out)
	}
	// The ones closed with --encrypt-cache can't be told without it.
	events, err := filepath.Glob(filepath.Join(cache, "events", "*.closed.json"))
	if err != nil || len(events) != 1 {
		t.Fatal(err, events)
	}
	if err := os.WriteFile(strings.TrimSuffix(events[0], ".json")+".sealed", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := findings(dir); err == nil || !strings.Contains(err.Error(), "--encrypt-cache") {
		t.Errorf("with encrypted ones: %v", err)
	}
	// Logs without findings.
	none := t.TempDir()
	if err := os.WriteFile(filepath.Join(none, "access.log"), []byte(`203.0.113.9 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := findings(none); err == nil || !strings.Contains(err.Error(), "no findings of GuardDuty") {
		t.Errorf("no findings: %v", err)
	}
}
