package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

var anyAddress = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

// A redacted comparison has the same figures and verdict as the plain one,
// and no address, name or SQL in its lists or its sentences.
func TestDeployCompareRedacted(t *testing.T) {
	ctx := context.Background()
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	const at = "2026-12-01T10:30:00Z"
	const bad = "203.0.113.50"

	t.Run("http", func(t *testing.T) {
		e := deployCmpFixtureRedacting(t, rd)
		req := DeployCompareRequest{At: "2026-12-10T10:00:00Z"}
		plain, err := e.DeployCompare(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		req.Redact = true
		red, err := e.DeployCompare(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if red.Verdict != plain.Verdict || red.Headline != plain.Headline || len(red.Findings) != len(plain.Findings) || len(red.NewTargets) == 0 {
			t.Errorf("%s: %s, plain %s: %s", red.Verdict, red.Headline, plain.Verdict, plain.Headline)
		}
		if p := rd.Value(redact.Target, plain.NewTargets[0]); red.NewTargets[0] != p || !strings.Contains(asJSON(t, red.Targets), p) {
			t.Errorf("new targets: %v, want %s first", red.NewTargets, p)
		}
		if s := asJSON(t, red); anyAddress.MatchString(s) || strings.Contains(s, "SELECT") {
			t.Errorf("an address or SQL is left: %s", s)
		}
	})

	t.Run("cloudtrail", func(t *testing.T) {
		var recs []map[string]any
		for m := range 60 {
			who, ok := "Mon/collector", true
			if m >= 30 {
				who, ok = "alice", false // denied, all of them
			}
			recs = append(recs, trailRec(m, who, "ec2", "DescribeInstances", bad, true, nil), trailRec(m, who, "ec2", "DescribeVolumes", bad, ok, nil))
			if !ok {
				recs[len(recs)-1]["errorCode"] = "AccessDenied"
			}
		}
		recs = append(recs, trailRec(40, "alice", "iam", "CreateAccessKey", bad, false, map[string]any{"requestParameters": map[string]any{"userName": "carol"}}))
		dir := t.TempDir()
		writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_a.json.gz"), trailDoc(t, recs...))
		e := open(t, Options{Source: dir, Redactor: rd})
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		plain, err := e.DeployCompare(ctx, DeployCompareRequest{At: at})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"alice", "carol", bad} {
			if s := strings.Join(plain.Findings, "\n"); !strings.Contains(s, want) {
				t.Fatalf("the plain one doesn't name %s, so this tests nothing:\n%s", want, s)
			}
		}
		red, err := e.DeployCompare(ctx, DeployCompareRequest{At: at, Redact: true})
		if err != nil {
			t.Fatal(err)
		}
		s := asJSON(t, red)
		for _, not := range []string{"alice", "carol", bad, "SELECT", `\x00`} {
			if strings.Contains(s, not) {
				t.Errorf("%s is in the redacted copy: %s", not, s)
			}
		}
		if alice := rd.Value(redact.Person, "alice"); red.Headline != plain.Headline || strings.Count(strings.Join(red.Findings, "\n"), alice) < 2 {
			t.Errorf("%s\n%s", red.Headline, strings.Join(red.Findings, "\n"))
		}
	})

	t.Run("no key", func(t *testing.T) {
		e := wafCmpFixture(t, nil)
		if _, err := e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T10:30:00Z", Redact: true}); !errors.Is(err, ErrNoRedact) {
			t.Errorf("without a key: %v", err)
		}
	})
}

// Each kind's sample logs, redacted: no address is left, and what it says
// goes by the same numbers.
func TestBoardCompareRedactedOnSamples(t *testing.T) {
	ctx := context.Background()
	for kind := range boardRules {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := boardSample(t, kind)
			e.opts.Redactor = redact.New(bytes.Repeat([]byte{7}, 32))
			name := e.tablesNow()[0].name
			var hi time.Time
			if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+name).Scan(&hi); err != nil {
				t.Fatal(err)
			}
			req := DeployCompareRequest{Table: name, At: hi.UTC().Truncate(24 * time.Hour).Add(14*time.Hour + 5*time.Minute).Format(time.RFC3339), Window: 120}
			plain, err := e.DeployCompare(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			req.Redact = true
			red, err := e.DeployCompare(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if red.Headline != plain.Headline || len(red.Findings) != len(plain.Findings) || len(red.Lists) != len(plain.Lists) {
				t.Errorf("%s, plain %s", red.Headline, plain.Headline)
			}
			if s := asJSON(t, red); anyAddress.MatchString(s) || strings.Contains(s, "SELECT") {
				t.Errorf("%q, or SQL, is left", anyAddress.FindString(s))
			}
		})
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
