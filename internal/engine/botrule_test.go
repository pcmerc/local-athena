package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBotRule(t *testing.T) {
	const chrome, stuffer, older = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1713h1_cccccccccccc_000000000003", "773906b0efdefa24a7f2b8eb6985bf37"
	var reqs []wafReq
	reqs = append(reqs, people(chrome, uaChrome, 2, 40, 12, 50)...)
	reqs = append(reqs, bots(stuffer, "/login", 100, 6, 6, 2, uaChrome)...)
	reqs = append(reqs, bots(stuffer, "/about", 102, 1, 5, 0, uaChrome)...) // elsewhere, and on the allowlist
	reqs = append(reqs, bots("ja3:"+older, "/login", 101, 7, 6, 3, "python-requests/2")...)
	e := load(t, Options{Source: wafLogsOf(t, reqs), Allowlist: allowOpen(t, "198.51.102.0/24")})
	ctx := context.Background()
	ask := func(f DashboardFilter, prints ...string) *BotRule {
		t.Helper()
		req := BotRuleRequest{DashboardRequest: DashboardRequest{Last: -1, Filter: f}}
		if prints != nil {
			req.Fingerprints = &prints
		}
		r, err := e.BotRule(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	list := func(r *BotRule) string {
		var out []string
		for _, p := range r.Fingerprints {
			out = append(out, fmt.Sprintf("%s %s %v %q %d %d %d %d", p.Fingerprint, p.Kind, p.In, p.LooksLike, p.Requests, p.Let, p.Addresses, p.Known))
		}
		return strings.Join(out, "\n")
	}

	// Those that look like a bot are in it; what it would match has the
	// known-good address in it too, as a rule would.
	r := ask(DashboardFilter{})
	want := stuffer + ` JA4 true "changes address" 41 29 7 1
` + older + ` JA3 true "changes address" 42 21 7 0
` + chrome + ` JA4 false "" 480 470 40 0`
	if got := list(r); got != want {
		t.Errorf("fingerprints:\n%s\nwant\n%s", got, want)
	}
	if r.Requests != 563 || r.Name != "local-athena-bots-2026-12-15" || r.More || len(r.WebACLs) != 1 || r.WebACLs[0] != (BotRuleACL{"shop", "us-east-1", 83}) {
		t.Errorf("%+v", r)
	}
	// A filter picks which there are; the rule has none, so it would match
	// as much.
	if got := list(ask(DashboardFilter{Fingerprint: stuffer, Path: "/login"})); got != strings.Split(want, "\n")[0] {
		t.Errorf("filtered:\n%s", got)
	}

	// The rule: two fingerprints, either of which matches, and only counts.
	var rule struct {
		Name      string
		Priority  int
		Action    map[string]map[string]any
		Statement struct {
			OrStatement *struct{ Statements []map[string]any }
		}
		VisibilityConfig struct{ MetricName string }
	}
	if err := json.Unmarshal([]byte(r.File.Text), &rule); err != nil {
		t.Fatal(err)
	}
	if len(rule.Action) != 1 || rule.Action["Count"] == nil || len(rule.Action["Count"]) != 0 || rule.Name != r.Name || rule.VisibilityConfig.MetricName != r.Name ||
		rule.Statement.OrStatement == nil || len(rule.Statement.OrStatement.Statements) != 2 || !regexp.MustCompile(`^[\w-]{1,128}$`).MatchString(r.Name) {
		t.Errorf("rule:\n%s", r.File.Text)
	}
	// One fingerprint is a statement of its own: an OrStatement takes two.
	r = ask(DashboardFilter{}, stuffer)
	const one = `{
  "Name": "local-athena-bots-2026-12-15",
  "Priority": 1,
  "Action": {
    "Count": {}
  },
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "local-athena-bots-2026-12-15"
  },
  "Statement": {
    "ByteMatchStatement": {
      "FieldToMatch": {
        "JA4Fingerprint": {
          "FallbackBehavior": "NO_MATCH"
        }
      },
      "SearchString": "t13d1713h1_cccccccccccc_000000000003",
      "PositionalConstraint": "EXACTLY",
      "TextTransformations": [
        {
          "Priority": 0,
          "Type": "NONE"
        }
      ]
    }
  }
}
`
	if r.File == nil || r.File.Text != one || r.File.Name != "local-athena-bot-rule.json" {
		t.Errorf("one:\n%+v", r.File)
	}
	if r = ask(DashboardFilter{}, older); !strings.Contains(r.File.Text, `"JA3Fingerprint": {`) || strings.Contains(r.File.Text, "JA4") {
		t.Errorf("JA3:\n%s", r.File.Text)
	}
	// People's browsers can be picked, but only by asking for them.
	if r = ask(DashboardFilter{}, chrome); !strings.Contains(r.File.Text, chrome) || strings.Contains(r.File.Text, stuffer) {
		t.Errorf("chrome's:\n%s", r.File.Text)
	}
	// Nothing asked for is written: only what the logs have.
	if r = ask(DashboardFilter{}, `x"}, "Action": {"Allow": {}}`, "t13d1713h1_cccccccccccc_00000000000f"); r.File != nil || strings.Contains(list(r), "true") {
		t.Errorf("not in the logs: %+v", r.File)
	}
	none := []string{}
	if r, err := e.BotRule(ctx, BotRuleRequest{DashboardRequest{Last: -1}, &none}); err != nil || r.File != nil {
		t.Errorf("none picked: %+v %v", r, err)
	}
	many := make([]string, MaxBotRule+1)
	if _, err := e.BotRule(ctx, BotRuleRequest{DashboardRequest{Last: -1}, &many}); err == nil {
		t.Error("too many: no error")
	}
}

// A log can say a fingerprint is anything: only what looks like one gets
// into a rule, and no more than a rule takes.
func TestBotRuleRefuses(t *testing.T) {
	odd := `"}},"Action":{"Allow":{}}`
	reqs := people("t13d1516h2_aaaaaaaaaaaa_000000000001", uaChrome, 2, 40, 12, 50)
	reqs = append(reqs, bots(odd, "/login", 99, 6, 6, 2, uaChrome)...)
	for i := range MaxBotRule + 2 {
		reqs = append(reqs, bots(fmt.Sprintf("t13d1713h1_cccccccccccc_%012d", i), "/login", 100+i, 24, 2, 0, uaChrome, uaFirefox)...)
	}
	e := load(t, Options{Source: wafLogsOf(t, reqs)})
	r, err := e.BotRule(context.Background(), BotRuleRequest{DashboardRequest: DashboardRequest{Last: -1}})
	if err != nil {
		t.Fatal(err)
	}
	in := 0
	for _, p := range r.Fingerprints {
		if p.In {
			in++
		}
		if p.Fingerprint == odd && (p.In || p.Kind != "" || p.LooksLike != "changes address") {
			t.Errorf("the odd one: %+v", p)
		}
	}
	if in != MaxBotRule || !r.More || strings.Contains(r.File.Text, "Allow") || strings.Count(r.File.Text, "SearchString") != MaxBotRule {
		t.Errorf("%d in it, more %v:\n%s", in, r.More, r.File.Text)
	}
	if r, err := e.BotRule(context.Background(), BotRuleRequest{DashboardRequest{Last: -1}, &[]string{odd}}); err != nil || r.File != nil {
		t.Errorf("the odd one asked for: %+v %v", r, err)
	}
	for _, s := range []string{"", "t13d1713h1_cccccccccccc_00000000000", "t13d1713h1_cccccccccccc_0000000000033", "t13d1713h1_cccccccccccc_000000000003\n", "T13d1713h1_cccccccccccc_000000000003", "773906b0efdefa24a7f2b8eb6985bf3", "773906B0efdefa24a7f2b8eb6985bf37"} {
		if k := kindOfPrint(s); k != "" {
			t.Errorf("%q: %s", s, k)
		}
	}
	// Logs of another kind have no fingerprints.
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), changeLine(time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC), "198.51.100.1", uaChrome, "10.0.0.1:80", "/", 200, 0.1))
	other := load(t, Options{Source: dir})
	if _, err := other.BotRule(context.Background(), BotRuleRequest{DashboardRequest: DashboardRequest{Last: -1}}); err == nil || !strings.Contains(err.Error(), "WAF") {
		t.Errorf("no WAF logs: %v", err)
	}
}
