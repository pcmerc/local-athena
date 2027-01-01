package engine

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// cloudflareMistakes are Cloudflare's logs of 15 December 2026, from 10:00:
// the same kinds of visitors as mistakenLogs has, as Cloudflare tells them.
func cloudflareMistakes(t *testing.T) string {
	t.Helper()
	var lines []string
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	const all = `"SecurityActions":["log","block"],"SecurityRuleIDs":["seen",%[1]q],"SecuritySources":["botManagement",%[2]q]`
	add := func(ip, ua, verb, uri string, status int, action, id, name, source string) {
		at = at.Add(time.Second)
		sec := ""
		if id != "" {
			sec = "," + fmt.Sprintf(`"SecurityRuleID":%[1]q,"SecurityRuleDescription":%[3]q,`+all, id, source, name)
		}
		path, _, _ := strings.Cut(uri, "?")
		lines = append(lines, fmt.Sprintf(`{"ClientIP":%q,"ClientRequestHost":"shop.example.com","ClientRequestMethod":%q,"ClientRequestPath":%q,"ClientRequestURI":%q,"ClientRequestUserAgent":%q,"EdgeEndTimestamp":%q,"EdgeStartTimestamp":%[6]q,"EdgeResponseBytes":300,"EdgeResponseStatus":%d,"OriginResponseStatus":200,"RayID":"r%d","SecurityAction":%q%s,"ZoneName":"example.com"}`,
			ip, verb, path, uri, ua, at.Format(time.RFC3339), status, len(lines), action, sec))
	}
	pages := func(ip, ua string, n int) {
		for i := range n {
			add(ip, ua, "GET", fmt.Sprintf("/pages/p%d", i%5), 200, "unknown", "", "", "")
		}
	}
	upload := func(ip, ua string, n int) {
		for range n {
			add(ip, ua, "POST", "/files/Zelda_Quimby/17", 403, "block", "d1f2", "SQLi - In a body", "firewallManaged")
		}
	}
	pages("203.0.113.1", uaEdge, 8)
	upload("203.0.113.1", uaEdge, 1)
	pages("203.0.113.1", uaEdge, 3)
	pages("203.0.113.2", uaCriOS, 9)
	upload("203.0.113.2", uaCriOS, 2)
	pages("203.0.113.3", uaFirefox, 6)
	upload("203.0.113.3", uaFirefox, 1)
	// A rule without a name of its own, and a product without a rule.
	add("203.0.113.3", uaFirefox, "GET", "/search?q=union+station", 403, "block", "77aa", "", "firewallCustom")
	pages("203.0.113.3", uaFirefox, 1)

	// Not they: who is over a rate limit, by its source or its answer, or was
	// only challenged,
	pages("198.51.100.2", uaEdge, 30)
	add("198.51.100.2", uaEdge, "GET", "/pages/p1", 403, "block", "lim", "Limit", "rateLimit")
	add("198.51.100.2", uaEdge, "GET", "/pages/p1", 429, "block", "lim2", "Limit", "unknown")
	pages("198.51.100.3", uaEdge, 9)
	add("198.51.100.3", uaEdge, "GET", "/pages/p1", 403, "managedChallenge", "bots", "Bots", "botManagement")
	// who looks for a way in, or sends an attack, next to pages,
	pages("198.51.100.4", uaEdge, 9)
	add("198.51.100.4", uaEdge, "GET", "/.env", 404, "unknown", "", "", "")
	upload("198.51.100.4", uaEdge, 1)
	pages("198.51.100.5", uaEdge, 9)
	add("198.51.100.5", uaEdge, "GET", "/search?q=1'+union+select+password+from+users--", 403, "block", "77aa", "", "firewallCustom")
	pages("198.51.100.5", uaEdge, 1)
	// and whom a list stopped for good.
	pages("198.51.100.6", uaEdge, 30)
	for range 5 {
		add("198.51.100.6", uaEdge, "GET", "/pages/p1", 403, "block", "blk", "local-athena-blocklist", "firewallCustom")
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "20261215T100000Z_20261215T110000Z_aabbccdd.log.gz"), lines...)
	return dir
}

func TestMistakenCloudflare(t *testing.T) {
	ctx := context.Background()
	dir := cloudflareMistakes(t)
	e := load(t, Options{Source: dir})
	rows := func(e *Engine, f DashboardFilter) string {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "cloudflare_logs", Last: -1, Filter: f})
		if err != nil {
			t.Fatal(err)
		}
		res := d.Panels["mistaken"].Result
		if res == nil {
			t.Fatal(d.Panels["mistaken"])
		}
		var out []string
		for i := range res.Rows {
			var r []string
			for _, c := range []string{"rule", "rule_id", "product", "visitors", "turned_away", "of all %", "paths", "top_path", "let_through", "software", "client_ip"} {
				r = append(r, col(t, res, i, c))
			}
			out = append(out, strings.Join(r, "|"))
		}
		return strings.Join(out, "\n")
	}
	const upload = "SQLi - In a body|d1f2|managed rules|3|4|80|1|/files/Zelda_Quimby/{n}|27|Chrome Mobile iOS|203.0.113.2"
	const search = "77aa|77aa|custom rules|1|1|50|1|/search|7|Firefox|203.0.113.3"
	if got := rows(e, DashboardFilter{}); got != upload+"\n"+search {
		t.Errorf("%s\nwant\n%s\n%s", got, upload, search)
	}
	if got := rows(e, DashboardFilter{Path: "/search"}); got != search {
		t.Errorf("one path: %s", got)
	}

	// The alert, its test on past logs, and the digest.
	for s, want := range map[string]string{"Mistaken": "mistaken|6h0m0s", "mistaken / 24H": "mistaken/24h|24h0m0s"} {
		if r, err := ParseAlertRule(s); err != nil || r.Text+"|"+r.Window.String() != want || r.Kind != "" {
			t.Errorf("%s: %+v, %v", s, r, err)
		}
	}
	tbl := e.tablesNow()[0]
	if !mustRule(t, "mistaken").watches(tbl) || mustRule(t, "waf mistaken").watches(tbl) {
		t.Error("which rule is for these logs")
	}
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	list, err := caughtRules["mistaken"].find(e, ctx, mustRule(t, "mistaken"), tbl, day, day.AddDate(0, 0, 1))
	const told = "`SQLi - In a body` of the managed rules (turned away 3 visitors 4 times, most at `/files/Zelda_Quimby/{n}`)"
	if err != nil || len(list) != 1 || list[0].text != told || list[0].key != "SQLi - In a body\nd1f2" {
		t.Errorf("%+v, %v; want %s", list, err, told)
	}
	bt, err := e.Backtest(ctx, []AlertRule{mustRule(t, "mistaken")}, BacktestOptions{})
	if err != nil || len(bt) != 1 || bt[0].Fired != 1 || bt[0].Error != "" {
		t.Errorf("tested: %+v, %v", bt, err)
	}
	if _, err := e.Backtest(ctx, []AlertRule{mustRule(t, "waf mistaken")}, BacktestOptions{}); err == nil {
		t.Error("the WAF's own, tested on these")
	}
	e = load(t, Options{Source: dir, Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
	for _, redacted := range []bool{false, true} {
		digest := e.Digest
		if redacted {
			digest = e.RedactedDigest
		}
		d, err := digest(ctx, day, day.AddDate(0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(d.Lines(), "\n")
		if !strings.Contains(got, "1 WAF rule that may block real visitors: `SQLi - In a body` of the managed rules (turned away 3 visitors 4 times, most at `/files/") || strings.Contains(got, "Quimby") == redacted {
			t.Errorf("redacted %v:\n%s", redacted, got)
		}
	}
	// What is hidden stays so.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/files/*", "addresses"), HideKey: hideKeyFor("k")})
	if got := rows(e, DashboardFilter{}); !strings.Contains(got, "|3|4|") || !strings.Contains(got, "/files/{hidden}") || strings.Contains(got, "Quimby") || strings.Contains(got, "203.0.113") {
		t.Errorf("hidden: %s", got)
	}
}
