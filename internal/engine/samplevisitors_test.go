package engine

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

// The sample logs of nginx, of the proxies and of Cloudflare have the clients
// of the ALB's, so that what finds and stops them can be tried on each.
func TestSampleVisitors(t *testing.T) {
	ctx := context.Background()
	for format, by := range map[string]string{"web": blockNginx, "haproxy": blockHAProxy, "envoy": blockEnvoy, "traefik": blockTraefik, "cloudflare": blockCloudflare} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			plain, dir := t.TempDir(), t.TempDir()
			before, err := sample.Write(plain, sample.Options{Days: 2, Rows: 480, Format: format})
			if err != nil {
				t.Fatal(err)
			}
			files, err := sample.Write(dir, sample.Options{Days: 2, Rows: 480, Format: format, Scanners: true})
			if err != nil {
				t.Fatal(err)
			}
			// In files of their own, next to the same ones as without.
			names := func(dir string, files []string) (out []string) {
				for _, f := range files {
					rel, _ := filepath.Rel(dir, f)
					out = append(out, rel)
				}
				slices.Sort(out)
				return slices.Compact(out)
			}
			had, has := names(plain, before), names(dir, files)
			if len(has) != len(files) || len(has) != len(had)+2 || slices.ContainsFunc(had, func(f string) bool { return !slices.Contains(has, f) }) {
				t.Errorf("without:\n%s\nwith:\n%s", strings.Join(had, "\n"), strings.Join(has, "\n"))
			}
			e := load(t, Options{Source: dir})
			tbl := proxyTables[by]
			d, err := e.Dashboard(ctx, DashboardRequest{Table: tbl, Last: -1})
			if err != nil {
				t.Fatal(err)
			}
			for panel, want := range map[string]string{"suspects": "203.0.113.13", "got_in": "203.0.113.13", "walks": "198.51.100.77", "steady": "", "together": "", "attacks": "", "logins": ""} {
				res := d.Panels[panel].Result
				if res == nil || len(res.Rows) == 0 {
					t.Errorf("%s: %+v", panel, d.Panels[panel])
					continue
				}
				if want == "" {
					continue
				}
				var in []string
				for i := range res.Rows {
					in = append(in, col(t, res, i, "client_ip"))
				}
				if !slices.Contains(in, want) {
					t.Errorf("%s: no %s in %v", panel, want, in)
				}
			}
			b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: tbl, Last: -1}})
			if err != nil || b.For != by || !strings.Contains(b.Files[0].Text, "203.0.113.13") {
				t.Errorf("block: %+v, %v", b, err)
			}
			r, err := e.RateLimit(ctx, RateLimitRequest{DashboardRequest: DashboardRequest{Table: tbl, Last: -1}, Page: "/api/login"})
			if err != nil || r.For != by || r.File == nil {
				t.Errorf("limit: %+v, %v", r, err)
			}
			if by != blockCloudflare { // the only one that says which rule it was
				if d.Panels["mistaken"] != nil {
					t.Errorf("mistaken: %+v", d.Panels["mistaken"])
				}
				return
			}
			var got []string
			for i := range d.Panels["mistaken"].Result.Rows {
				for _, c := range []string{"rule", "product", "visitors", "top_path"} {
					got = append(got, col(t, d.Panels["mistaken"].Result, i, c))
				}
			}
			if s := strings.Join(got, "|"); s != "Anomaly:Body - Large|managed rules|7|/returns/photo" {
				t.Errorf("mistaken: %s", s)
			}
			// And the TLS fingerprints of the bots that change address.
			const rotates, reads = "t13d1713h1_5b57614c22b0_eca864cca44a", "t13d1311h1_f57a46bbacb6_ab7e3b40a677"
			if got := looks(t, e, DashboardFilter{}); got[rotates] != "changes address" || got[reads] != "claims several browsers" || len(got) < 5 {
				t.Errorf("fingerprints: %v", got)
			}
			if bot, err := e.BotRule(ctx, BotRuleRequest{DashboardRequest: DashboardRequest{Table: tbl, Last: -1}}); err != nil || bot.Cloudflare != `(cf.bot_management.ja4 in {"`+reads+`" "`+rotates+`"})` && bot.Cloudflare != `(cf.bot_management.ja4 in {"`+rotates+`" "`+reads+`"})` {
				t.Errorf("bot rule: %+v, %v", bot, err)
			}
		})
	}
}
