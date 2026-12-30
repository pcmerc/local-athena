package engine

import (
	"context"
	"fmt"
	"testing"
)

func TestClientPrints(t *testing.T) {
	const chrome, stuffer, crew, office = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1713h1_cccccccccccc_000000000003", "t13d1311h1_dddddddddddd_000000000004", "t13d1715h2_bbbbbbbbbbbb_000000000002"
	var reqs []wafReq
	reqs = append(reqs, people(chrome, uaChrome, 2, 40, 12, 50)...)
	reqs = append(reqs, bots(stuffer, "/login", 100, 30, 6, 2, uaChrome)...)
	reqs = append(reqs, bots(stuffer, "/login", 102, 1, 6, 0, uaChrome)...) // on the allowlist
	reqs = append(reqs, bots(crew, "/a", 103, 3, 4, 0, "Go-http-client/2.0")...)
	reqs = append(reqs, bots(office, "/b", 104, 1, 3, 0, uaFirefox)...)
	reqs = append(reqs, wafReq{ip: "198.51.103.1", fp: chrome, ua: uaChrome, path: "/"}) // a browser at the crew's
	reqs = append(reqs, wafReq{ip: "192.0.9.1", ua: "curl/8", path: "/"})                // plain HTTP
	e := load(t, Options{Source: wafLogsOf(t, reqs), Allowlist: allowOpen(t, "198.51.102.0/24")})
	ctx := context.Background()
	view := func(ip string) []ClientPrint {
		t.Helper()
		v, err := e.ClientView(ctx, ClientRequest{Client: ip})
		if err != nil {
			t.Fatal(err)
		}
		return v.Prints
	}
	text := func(ps []ClientPrint) (out string) {
		for _, p := range ps {
			list := "not listed"
			if p.Others != nil {
				list = fmt.Sprintf("%d listed", len(p.Others))
			}
			out += fmt.Sprintf("%s %d %q, %d addresses %d+%d requests, %s, %d more\n", p.Fingerprint, p.Rows, p.LooksLike, p.Addresses, p.Stopped, p.Let, list, p.More)
		}
		return out
	}
	for _, c := range []struct{ ip, want string }{
		// A bot's other addresses, all but the known-good one.
		{"198.51.100.1", stuffer + " 6 \"changes address\", 31 addresses 60+126 requests, 25 listed, 4 more\n"},
		// Few enough to name, though nothing says it is a bot; and beside
		// it a browser everyone has, which names nobody.
		{"198.51.103.1", crew + " 4 \"\", 3 addresses 0+12 requests, 2 listed, 0 more\n" + chrome + " 1 \"\", 41 addresses 10+471 requests, not listed, 0 more\n"},
		{"198.51.104.1", office + " 3 \"\", 1 addresses 0+3 requests, 0 listed, 0 more\n"},
		{"192.0.2.1", chrome + " 12 \"\", 41 addresses 10+471 requests, not listed, 0 more\n"},
		{"192.0.9.1", ""},
		{"203.0.113.9", ""}, // in no log
	} {
		if got := text(view(c.ip)); got != c.want {
			t.Errorf("%s:\n%swant\n%s", c.ip, got, c.want)
		}
	}
	p := view("198.51.100.1")[0]
	for _, o := range p.Others {
		if o.Client == "198.51.100.1" || o.Client == "198.51.102.1" || o.Requests != 6 || o.Stopped != 2 || o.Let != 4 || o.Last == "" {
			t.Errorf("other: %+v", o)
		}
	}
	if p.From != "2026-12-14T10:00:00Z" || p.To[:10] != "2026-12-16" || p.Table != "waf_logs" {
		t.Errorf("range: %+v", p)
	}
	// In a range, only what is in it.
	v, err := e.ClientView(ctx, ClientRequest{Client: "198.51.103.1", From: "2026-12-15T10:00:00Z", To: "2026-12-15T10:02:00Z"})
	if err != nil || len(v.Prints) == 0 || v.Prints[0].From != "2026-12-15T10:00:00Z" || v.Prints[0].Requests >= 12 {
		t.Errorf("a range: %+v %v", v, err)
	}
}
