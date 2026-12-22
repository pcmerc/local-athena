package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestParseCallRules(t *testing.T) {
	for in, want := range map[string]string{
		"":                                  fmt.Sprint(DefaultCallRules),
		"off":                               "[]",
		"ec2:Authorize*, ecs:UpdateService": "[ec2:Authorize* ecs:UpdateService]",
		"iam":                               "[iam:*]",
		"RDS.amazonaws.com:Modify*":         "[rds:Modify*]",
		"*:*":                               "[*:*]",
	} {
		r, err := ParseCallRules(in)
		if err != nil || fmt.Sprint(r) != want && !(want == "[]" && r == nil) {
			t.Errorf("%q: %v %v, want %s", in, r, err, want)
		}
	}
	r, err := ParseCallRules("+rds:Modify*,+s3:PutBucketPolicy")
	if err != nil || len(r) != len(DefaultCallRules)+2 || r[len(r)-1].String() != "s3:PutBucketPolicy" {
		t.Errorf("adding: %v %v", r, err)
	}
	for _, bad := range []string{"+rds:Modify*,s3:Put*", "ec2:Bad Name", "ec2:x'y", "ec2:%", ",", "a:b:c"} {
		if _, err := ParseCallRules(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if got := likePattern(`Put_Bucket*`); got != `Put\_Bucket%` {
		t.Errorf("likePattern: %s", got)
	}
}

func TestInfraChanges(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 120; i++ {
		lines = append(lines, albLine(at.Add(time.Duration(i)*time.Minute), 200, "10.0.0.1:80", "/", 0.01))
	}
	writePlain(t, filepath.Join(dir, "alb", "a.log"), lines...)
	writeGz(t, filepath.Join(dir, "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/01/111122223333_CloudTrail_us-east-1_20261201T1035Z_k.json.gz"), cloudTrailLines...)
	writePlain(t, filepath.Join(dir, "exports/trail.json"), cloudTrailOther...)
	ctx := context.Background()
	req := DashboardRequest{Table: "alb_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T12:00:00Z"}
	for _, c := range []struct {
		rules string
		want  string
	}{
		// Not the read, the sign-in or the call that was denied.
		{"", "10:30 AuthorizeSecurityGroupIngress (ec2) by Admin/alice on sg-0123456789abcdef0 in us-east-1 for 111122223333; " +
			"10:34 RenewCertificate (acm) by acm.amazonaws.com on  in us-east-1 for 111122223333; " +
			"10:35 ModifyTargetGroup (elasticloadbalancing) by deployer/gha-1234 on arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc in us-east-1 for 111122223333; " +
			"11:00 AttachRolePolicy (iam) by carol on web in us-east-1 for 111122223333"},
		{"ec2:Authorize*", "10:30 AuthorizeSecurityGroupIngress (ec2) by Admin/alice on sg-0123456789abcdef0 in us-east-1 for 111122223333"},
		{"ec2:Describe*,signin:*", ""},
		{"*:*", "4 changes"},
		{"off", "null"},
	} {
		rules, err := ParseCallRules(c.rules)
		if err != nil {
			t.Fatal(err)
		}
		e := open(t, Options{Source: dir, CallRules: rules})
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		d, err := e.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, ch := range d.Changes {
			got = append(got, fmt.Sprintf("%s %s by %s on %s in %s for %s", ch.Time[11:16], ch.Label, ch.Actor, ch.Target, ch.Region, ch.Account))
		}
		s := strings.Join(got, "; ")
		switch {
		case d.Changes == nil:
			s = "null"
		case strings.HasSuffix(c.want, " changes"):
			s = fmt.Sprintf("%d changes", len(got))
		}
		if s != c.want {
			t.Errorf("rules %q:\n got %s\nwant %s", c.rules, s, c.want)
		}
	}

	// Outside the range, none; without CloudTrail logs, null.
	e := open(t, Options{Source: filepath.Join(dir, "alb"), CallRules: DefaultCallRules})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if d, err := e.Dashboard(ctx, req); err != nil || d.Changes != nil {
		t.Errorf("no CloudTrail: %v %v", err, d.Changes)
	}
}

// A change made to a user says so, for a redacted copy to label the name.
func TestInfraChangeOnUser(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 4000, FilesPerDay: 2, Format: "cloudtrail"}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, CallRules: DefaultCallRules})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	users, others := 0, 0
	for _, c := range d.Changes {
		if want := strings.HasSuffix(c.Label, "(iam)") && c.Target == "backup-admin"; c.OnUser != want {
			t.Errorf("%s on %q: on a user: %v", c.Label, c.Target, c.OnUser)
		}
		if c.OnUser {
			users++
		} else {
			others++
		}
	}
	if users == 0 || others == 0 {
		t.Errorf("%d changes to users, %d others", users, others)
	}
}

func TestCloudTrailFiles(t *testing.T) {
	dir := t.TempDir()
	ct := "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/01/111122223333_CloudTrail_us-east-1_20261201T10"
	// Pretty-printed, as some exports are: the document still reads.
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, []byte(cloudTrailOther[0]), "", "  "); err != nil {
		t.Fatal(err)
	}
	writePlain(t, filepath.Join(dir, ct+"00Z_a.json"), pretty.String())
	writeGz(t, filepath.Join(dir, ct+"05Z_b.json.gz"), cloudTrailLines...)
	writeGz(t, filepath.Join(dir, ct+"10Z_c.json.gz"), `{"Records":[{"eventVersion":"1.09",`) // cut short
	for _, lazy := range []bool{false, true} {
		o := Options{Source: dir, Lazy: lazy}
		if !lazy {
			o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
		}
		e := open(t, o)
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.Rows != 7 || st.FilesSkipped != 1 || !strings.HasSuffix(st.Skipped[0].Path, "_c.json.gz") {
			t.Errorf("lazy=%v: %d rows, skipped %+v", lazy, st.Rows, st.Skipped)
		}
	}
}
