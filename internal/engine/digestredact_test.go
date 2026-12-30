package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

// A redacted digest of every kind of sample logs, with the intruders in
// them: the same figures and as many lines as the plain one, and nobody
// the logs name.
func TestRedactedDigest(t *testing.T) {
	ctx := context.Background()
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	who := map[string][]string{ // the columns that say who, by table
		"cloudtrail_logs": {"actor", "useridentity.username", "useridentity.accountid", "useridentity.accesskeyid", "sourceipaddress"},
		"waf_logs":        {"ja4fingerprint", "client_ip"},
	}
	for _, kinds := range [][]string{{"alb", "cloudwatch", "alb-health", "waf"}, {"cloudtrail", "vpc", "tgw", "resolver"}, {"netfw", "nlb", "alb-conn", "cloudfront"}} {
		t.Run(strings.Join(kinds, " "), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, k := range kinds {
				if _, err := sample.Write(dir+"/"+k, sample.Options{Days: 2, Rows: 4000, Seed: 3, FilesPerDay: 2, Format: k, Scanners: true}); err != nil {
					t.Fatal(err)
				}
			}
			slos := []SLO{mustSLO(t, "availability=99%")}
			e := load(t, Options{Source: dir, Redactor: rd, GeoIP: placesGeo(t), TrapPaths: []string{"/wp-login.php"}, Countries: []string{"DE"}, SLOs: slos})
			newest, err := e.NewestOf(ctx, e.DigestTables())
			if err != nil {
				t.Fatal(err)
			}
			to := newest.Add(time.Second)
			plain, err := e.Digest(ctx, to.Add(-24*time.Hour), to)
			if err != nil {
				t.Fatal(err)
			}
			red, err := e.RedactedDigest(ctx, to.Add(-24*time.Hour), to)
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(red)
			if err != nil {
				t.Fatal(err)
			}
			was, lines := strings.Join(plain.Lines(), "\n"), strings.Join(red.Lines(), "\n")
			if anyAddress.FindString(was) == "" && !slices.Contains(kinds, "netfw") {
				t.Fatalf("the plain one has no address, so this tests nothing:\n%s", was)
			}
			if !red.Redacted || !strings.HasPrefix(lines, "Redacted daily digest, ") || strings.Count(lines, "\n") != strings.Count(was, "\n") {
				t.Errorf("redacted:\n%s\nplain:\n%s", lines, was)
			}
			if a := anyAddress.FindString(lines + string(b)); a != "" {
				t.Errorf("%s is left", a)
			}
			named := 0
			for _, ts := range e.tablesNow() {
				for _, col := range who[ts.name] {
					rows, err := e.db.QueryContext(ctx, fmt.Sprintf("SELECT DISTINCT CAST(%s AS VARCHAR) FROM %s WHERE %s IS NOT NULL", col, ts.name, col))
					if err != nil {
						t.Fatal(err)
					}
					for rows.Next() {
						var v string
						if err := rows.Scan(&v); err != nil {
							t.Fatal(err)
						}
						v = v[strings.LastIndexByte(v, '/')+1:] // a role's session
						if v == "root" || v == "-" || strings.HasSuffix(v, ".amazonaws.com") {
							continue
						}
						if strings.Contains(was, v) {
							named++
						}
						if v == "console" && strings.Contains(lines, "console sign-in") { // the digest's own words
							v = "`console`"
						}
						if strings.Contains(lines, v) || strings.Contains(string(b), `"`+v) || strings.Contains(string(b), "`"+v) {
							t.Errorf("%s: %s %q is left in\n%s", ts.name, col, v, lines)
						}
					}
					rows.Close()
				}
			}
			if named == 0 && slices.Contains(kinds, "cloudtrail") {
				t.Error("the plain one names nobody, so this tests less than it should")
			}
			t.Log(lines)
		})
	}

	t.Run("no key", func(t *testing.T) {
		e := open(t, Options{Source: t.TempDir()})
		if _, err := e.RedactedDigest(ctx, time.Unix(0, 0), time.Unix(86400, 0)); !errors.Is(err, ErrNoRedact) {
			t.Errorf("without a key: %v", err)
		}
	})
}

// An objective names a part of the logs as it was given, a client's address
// or a path with an id in it say, and is redacted by what that is.
func TestRedactSLO(t *testing.T) {
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	s := mustSLO(t, "/orders/4711 availability=99.9%")
	redactSLO(rd, &s)
	if s.Name != "/orders/{n} availability 99.9%" || s.Route != "/orders/{n}" || strings.Contains(s.Text, "4711") {
		t.Errorf("a route: %+v", s)
	}
	s = SLO{Text: "target=10.0.0.9:443 availability=99.9%/30d", Name: "target 10.0.0.9:443 availability 99.9%", For: "target 10.0.0.9:443", Filter: DashboardFilter{Target: "10.0.0.9:443"}}
	redactSLO(rd, &s)
	label := rd.Value(redact.Target, "10.0.0.9:443")
	if b, _ := json.Marshal(s); strings.Contains(string(b), "10.0.0.9") || !strings.Contains(s.Name, label) || !strings.Contains(s.Text, "target="+label) {
		t.Errorf("a target: %s", b)
	}
}
