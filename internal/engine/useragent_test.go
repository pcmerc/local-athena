package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
)

const (
	uaChrome    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.109 Safari/537.36"
	uaIPhone    = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1"
	uaGooglebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	uaCurl      = "curl/8.4.0"
	uaUnknown   = "zz-agent"
)

// uaFixture: 40 Chrome requests from 4 clients, 20 iPhone, 10 Googlebot
// (3 of them 404s), 6 curl (all 500s), 3 unknown and 1 with no user agent.
func uaFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	add := func(n int, ua string, status func(i int) int, client func(i int) string) {
		for i := 0; i < n; i++ {
			at := base.Add(time.Duration(len(lines)) * time.Second)
			s := status(i)
			lines = append(lines, fmt.Sprintf(`https %s app/lb-a/1 %s:1000 10.0.0.1:80 0.001 0.010 0.000 %d %d 10 100 "GET https://ex.com:443/p HTTP/1.1" "%s" - - arn:tg`,
				at.Format("2006-01-02T15:04:05.000000Z"), client(i), s, s, ua))
		}
	}
	ok := func(int) int { return 200 }
	from := func(ip string) func(int) string { return func(int) string { return ip } }
	add(40, uaChrome, ok, func(i int) string { return fmt.Sprintf("10.1.1.%d", i%4) })
	add(20, uaIPhone, ok, from("10.2.2.2"))
	add(10, uaGooglebot, func(i int) int { return map[bool]int{true: 404, false: 200}[i < 3] }, from("66.249.66.1"))
	add(6, uaCurl, func(int) int { return 500 }, from("10.3.3.3"))
	add(3, uaUnknown, ok, from("10.4.4.4"))
	add(1, "-", ok, from("10.5.5.5"))
	writeGz(t, filepath.Join(dir, "2026/12/10/ua.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", Lazy: true})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestUAFunctions(t *testing.T) {
	e := uaFixture(t)
	for _, c := range []struct{ ua, want string }{
		{uaChrome, "browser|Chrome|120.0.6099|Windows|Other"},
		{uaIPhone, "mobile|Mobile Safari|17.1|iOS|iPhone"},
		{uaGooglebot, "bot|Googlebot|2.1|Other|Spider"},
		{uaCurl, "script|curl|8.4.0|Other|Other"},
		{uaUnknown, "other|Other|NULL|Other|Other"},
		{"", "none|Other|NULL|Other|Other"},
	} {
		row := one(t, e, fmt.Sprintf("SELECT ua_kind(u), ua_family(u), ua_version(u), ua_os(u), ua_device(u) FROM (SELECT %s AS u)", alb.SQLString(c.ua)))
		var got []string
		for _, v := range row {
			if v == nil {
				v = "NULL"
			}
			got = append(got, fmt.Sprint(v))
		}
		if g := strings.Join(got, "|"); g != c.want {
			t.Errorf("%q: %s, want %s", c.ua, g, c.want)
		}
	}
	if row := one(t, e, "SELECT ua_kind(NULL), ua_family(NULL)"); row[0] != nil || row[1] != nil {
		t.Errorf("NULL: %v", row)
	}
	// Over the logs: each kind's requests.
	res, err := e.Query(context.Background(), "SELECT ua_kind(user_agent) AS k, count(*) AS n FROM alb_logs GROUP BY 1 ORDER BY n DESC, k", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(res.Rows); got != "[[browser 40] [mobile 20] [bot 10] [script 6] [other 3] [none 1]]" {
		t.Errorf("kinds: %s", got)
	}
}

func TestUAPanels(t *testing.T) {
	e := uaFixture(t)
	ctx := context.Background()
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	k := d.Panels["ua_kinds"].Result
	var got []string
	for i := range k.Rows {
		got = append(got, strings.Join([]string{col(t, k, i, "ua_kind"), col(t, k, i, "busiest"), col(t, k, i, "requests"),
			col(t, k, i, "clients"), col(t, k, i, "4xx"), col(t, k, i, "5xx")}, " "))
	}
	if g := strings.Join(got, "; "); g != "browser Chrome 40 4 0 0; mobile Mobile Safari 20 1 0 0; bot Googlebot 10 1 3 0; script curl 6 1 0 6; other zz-agent 3 1 0 0; none <nil> 1 1 0 0" {
		t.Errorf("ua_kinds: %s", g)
	}
	u := d.Panels["user_agents"].Result
	if col(t, u, 0, "user_agent") != uaChrome || col(t, u, 0, "kind") != "browser" || col(t, u, 0, "software") != "Chrome 120.0.6099 on Windows" {
		t.Errorf("user_agents: %v", u.Rows[0])
	}
	if col(t, u, 1, "software") != "Mobile Safari 17.1 on iOS" || col(t, u, 2, "software") != "Googlebot 2.1" ||
		col(t, u, 4, "software") != "zz-agent" || col(t, u, 5, "software") != "<nil>" {
		t.Errorf("user_agents: %v", u.Rows)
	}

	// The filter narrows every panel to one kind.
	for kind, want := range map[string]string{"browser": "40", "mobile": "20", "bot": "10", "script": "6", "other": "3", "none": "1", " BOT ": "10"} {
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{UAKind: kind}})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != want {
			t.Errorf("filter %q: %s requests, want %s", kind, got, want)
		}
	}
	for _, bad := range []string{"robot", "bot' OR 1=1 --", "browser,bot"} {
		_, err := e.Dashboard(ctx, DashboardRequest{Filter: DashboardFilter{UAKind: bad}})
		if err == nil || !strings.Contains(err.Error(), "kind-of-client filter") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if info := e.Info().UserAgents; !strings.HasPrefix(info.Rules, "uap-core v") || len(info.Functions) != 5 || len(info.Kinds) != 6 {
		t.Errorf("info: %+v", info)
	}
}
