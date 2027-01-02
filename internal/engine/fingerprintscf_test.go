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

// cloudflareLogsOf are the requests as Cloudflare logs them for a zone with
// Bot Management, its rule in the WAF's place.
func cloudflareLogsOf(t *testing.T, reqs []wafReq) string {
	t.Helper()
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	lines := make([]string, len(reqs))
	for i, q := range reqs {
		do, ok := map[string]string{"": "unknown", "BLOCK": "block", "CHALLENGE": "managedChallenge", "COUNT": "log"}[q.do]
		if !ok {
			t.Fatal(q.do)
		}
		prints := `"JA3Hash":"","JA4":""` // over plain HTTP
		if ja3, ok := strings.CutPrefix(q.fp, "ja3:"); ok {
			prints = fmt.Sprintf(`"JA3Hash":%q`, ja3) // a job without JA4
		} else if q.fp != "" {
			prints = fmt.Sprintf(`"JA3Hash":"%032x","JA4":%q`, i, q.fp)
		}
		when := at.Add(time.Duration(q.min)*time.Minute + time.Duration(i)*time.Millisecond).Format("2006-01-02T15:04:05.000Z")
		lines[i] = fmt.Sprintf(`{"ClientIP":%q,"ClientRequestHost":"shop.example.com","ClientRequestMethod":"GET","ClientRequestPath":%q,"ClientRequestURI":%[2]q,"ClientRequestUserAgent":%q,"EdgeEndTimestamp":%q,"EdgeStartTimestamp":%[4]q,"EdgeResponseBytes":300,"EdgeResponseStatus":200,%s,"RayID":"r%d","SecurityAction":%q,"ZoneName":"example.com"}`,
			q.ip, q.path, q.ua, when, prints, i, do)
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "20261215T100000Z_20261215T110000Z_aabbccdd.log.gz"), lines...)
	return dir
}

// Cloudflare's logs tell of the same bots as the WAF's do of the same
// requests: the panel, the filter, the alert, the digest and the client page.
func TestFingerprintsCloudflare(t *testing.T) {
	const chrome, firefox, stuffer, reader = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1715h2_bbbbbbbbbbbb_000000000002", "t13d1713h1_cccccccccccc_000000000003", "t13d1311h1_dddddddddddd_000000000004"
	ctx := context.Background()
	var reqs []wafReq
	reqs = append(reqs, people(chrome, uaChrome, 2, 40, 12, 50)...)
	reqs = append(reqs, people(firefox, uaFirefox, 3, 12, 12, 40)...)
	reqs = append(reqs, bots(stuffer, "/login", 100, 6, 6, 2, uaChrome)...)
	reqs = append(reqs, bots(reader, "/items/1", 101, 24, 2, 0, uaChrome, uaSafari, uaFirefox)...)
	// A challenge turns one away too, and a rule that only logs nobody.
	reqs = append(reqs, wafReq{ip: "192.0.3.1", fp: firefox, ua: uaFirefox, path: "/p3", do: "CHALLENGE"}, wafReq{ip: "192.0.3.1", fp: firefox, ua: uaFirefox, path: "/p3", do: "COUNT"})
	reqs = append(reqs, wafReq{ip: "192.0.2.250", ua: "curl/8", path: "/"})
	dir := cloudflareLogsOf(t, reqs)
	e := load(t, Options{Source: dir, Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
	res := panel(t, e, DashboardRequest{Last: -1}, "fingerprints")
	want := reader + " | claims several browsers | 24 | 0 | 48 | 0 | 48 | Chrome, Firefox, Safari | /items/{n}\n" +
		stuffer + " | changes address | 6 | 6 | 36 | 12 | 24 | Chrome | /login\n" +
		chrome + " |  | 40 | 4 | 480 | 10 | 470 | Chrome | /p3\n" +
		firefox + " |  | 12 | 3 | 146 | 5 | 141 | Firefox | /p3"
	got := rowsText(t, res, "fingerprint", "looks_like", "addresses", "turned_away_at", "requests", "turned_away", "let_through", "says_it_is", "top_path")
	if got != want {
		t.Errorf("fingerprints:\n%s\nwant\n%s", got, want)
	}
	for _, c := range []struct{ v, want string }{{stuffer, "36"}, {fmt.Sprintf("%032x", 1), "1"}, {"x' OR 1=1 --", "0"}} {
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Fingerprint: c.v}})
		if err != nil {
			t.Fatal(err)
		}
		if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != c.want {
			t.Errorf("fingerprint %s: %s requests, want %s", c.v, got, c.want)
		}
	}

	// The alert, its test on past logs, and the digest.
	tbl := e.tablesNow()[0]
	for s, want := range map[string]string{"Rotating": "rotating|1h0m0s", "rotating / 6H": "rotating/6h|6h0m0s"} {
		if r, err := ParseAlertRule(s); err != nil || r.Text+"|"+r.Window.String() != want || r.Kind != "" || !r.watches(tbl) {
			t.Errorf("%s: %+v, %v", s, r, err)
		}
	}
	if mustRule(t, "waf rotating").watches(tbl) {
		t.Error("the WAF's rule is for these logs")
	}
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	list, err := caughtRules["rotating"].find(e, ctx, mustRule(t, "rotating"), tbl, day, day.AddDate(0, 0, 1))
	told := "`" + reader + "` (24 addresses with 48 requests in all, says it is Chrome, Firefox and Safari, most for `/items/{n}`)\n" +
		"`" + stuffer + "` (turned away or probing at 6 of 6 addresses, 24 requests let through, most for `/login`)"
	if err != nil || len(list) != 2 || list[0].text+"\n"+list[1].text != told {
		t.Errorf("%+v, %v; want %s", list, err, told)
	}
	bt, err := e.Backtest(ctx, []AlertRule{mustRule(t, "rotating")}, BacktestOptions{})
	if err != nil || len(bt) != 1 || bt[0].Fired != 1 || bt[0].Error != "" {
		t.Errorf("tested: %+v, %v", bt, err)
	}
	for _, redacted := range []bool{false, true} {
		digest := e.Digest
		if redacted {
			digest = e.RedactedDigest
		}
		d, err := digest(ctx, day, day.AddDate(0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		text := fmt.Sprintf("%+v", d)
		if !strings.Contains(text, "address") || strings.Contains(text, stuffer) == redacted || strings.Contains(text, "198.51.100.") && redacted {
			t.Errorf("digest, redacted %v: %s", redacted, text)
		}
	}

	// Its page lists a bot's other addresses.
	v, err := e.ClientView(ctx, ClientRequest{Client: "198.51.100.1"})
	if err != nil || len(v.Prints) != 1 {
		t.Fatal(v, err)
	}
	if p := v.Prints[0]; p.Table != "cloudflare_logs" || p.Fingerprint != stuffer || p.LooksLike != "changes address" || p.Addresses != 6 || p.Stopped != 12 || p.Let != 24 || len(p.Others) != 5 || p.Others[0].Stopped != 2 {
		t.Errorf("%+v", p)
	}
}

// Logs of zones without Bot Management have none of it, and other web logs
// neither: no error, and no filter that finds everything.
func TestFingerprintsNone(t *testing.T) {
	ctx := context.Background()
	e := load(t, Options{Source: cloudflareMistakes(t)})
	if got := looks(t, e, DashboardFilter{}); len(got) != 0 {
		t.Errorf("%v", got)
	}
	r, err := e.BotRule(ctx, BotRuleRequest{DashboardRequest: DashboardRequest{Last: -1}})
	if err != nil || r.Cloudflare != "" || r.File != nil || len(r.Fingerprints) != 0 || r.Requests == 0 {
		t.Errorf("%+v %v", r, err)
	}
	dir := t.TempDir()
	writePlain(t, filepath.Join(dir, "access.log"), webLines[0])
	e = load(t, Options{Source: dir})
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil || d.Panels["fingerprints"] != nil {
		t.Errorf("nginx: %+v %v", d, err)
	}
	if _, err = e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Fingerprint: "x"}}); err == nil || !strings.Contains(err.Error(), "don't have them") {
		t.Error(err)
	}
	if _, err = e.BotRule(ctx, BotRuleRequest{DashboardRequest: DashboardRequest{Last: -1}}); err == nil || !strings.Contains(err.Error(), "Cloudflare's") {
		t.Error(err)
	}
	if _, err := e.Backtest(ctx, []AlertRule{mustRule(t, "rotating")}, BacktestOptions{}); err == nil || !strings.Contains(err.Error(), "waf rotating") {
		t.Error(err)
	}
}

// For Cloudflare the rule is an expression, and again only what looks like a
// fingerprint gets into it.
func TestBotRuleCloudflare(t *testing.T) {
	const chrome, stuffer, older, odd = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1713h1_cccccccccccc_000000000003", "773906b0efdefa24a7f2b8eb6985bf37", `") or (ip.src ne 0.0.0.0) or (http.host eq "`
	var reqs []wafReq
	reqs = append(reqs, people(chrome, uaChrome, 2, 40, 12, 50)...)
	reqs = append(reqs, bots(stuffer, "/login", 100, 6, 6, 2, uaChrome)...)
	reqs = append(reqs, bots(stuffer, "/about", 102, 1, 5, 0, uaChrome)...) // elsewhere, and on the allowlist
	reqs = append(reqs, bots("ja3:"+older, "/login", 101, 7, 6, 3, "python-requests/2")...)
	reqs = append(reqs, people(odd, uaFirefox, 3, 12, 12, 40)...)
	e := load(t, Options{Source: cloudflareLogsOf(t, reqs), Allowlist: allowOpen(t, "198.51.102.0/24")})
	for _, c := range []struct {
		prints []string
		want   string
	}{
		{nil, `(cf.bot_management.ja4 eq "` + stuffer + `") or (cf.bot_management.ja3_hash eq "` + older + `")`},
		{[]string{stuffer}, `(cf.bot_management.ja4 eq "` + stuffer + `")`},
		{[]string{stuffer, chrome}, `(cf.bot_management.ja4 in {"` + stuffer + `" "` + chrome + `"})`},
		{[]string{odd}, ""},
		{[]string{"t13d1713h1_cccccccccccc_00000000000f"}, ""},
		{[]string{}, ""},
	} {
		req := BotRuleRequest{DashboardRequest: DashboardRequest{Last: -1}}
		if c.prints != nil {
			req.Fingerprints = &c.prints
		}
		r, err := e.BotRule(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if r.Cloudflare != c.want || r.For != "cloudflare" || r.File != nil || r.Terraform != nil || len(r.WebACLs) != 0 || r.Requests != 707 {
			t.Errorf("%q:\n%s\nwant\n%s\n%+v", c.prints, r.Cloudflare, c.want, r)
		}
		for _, p := range r.Fingerprints {
			if p.Fingerprint == stuffer && (p.Requests != 41 || p.Let != 29 || p.Addresses != 7 || p.Known != 1) {
				t.Errorf("%+v", p)
			}
		}
	}
}
