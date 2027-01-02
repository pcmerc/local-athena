package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"

	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// placesGeo has three countries and as many networks, and Amazon's under two
// names.
func placesGeo(t *testing.T) *geoip.DB {
	t.Helper()
	dir := t.TempDir()
	geoiptest.Write(t, filepath.Join(dir, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24":  geoiptest.Country("US", "United States"),
		"198.51.100.0/24": geoiptest.Country("DE", "Germany"),
		"3.88.0.0/16":     geoiptest.Country("US", "United States"),
		"3.120.0.0/16":    geoiptest.Country("DE", "Germany"),   // the sample logs' keyAwayIP
		"13.236.0.0/14":   geoiptest.Country("AU", "Australia"), // and their tripIP
	})
	geoiptest.Write(t, filepath.Join(dir, "asn.mmdb"), "DBIP-ASN-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/26":   geoiptest.ASN(64500, "Example Cable"),
		"203.0.113.64/26":  geoiptest.ASN(64501, "Example Mobile"),
		"203.0.113.128/26": geoiptest.ASN(16509, "Amazon.com, Inc."),
		"3.88.0.0/16":      geoiptest.ASN(14618, "Amazon Technologies Inc."),
		"198.51.100.0/24":  geoiptest.ASN(64502, "Example `Hosting`"),
	})
	db, err := geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// placesLogs: two days of calls, and who calls from elsewhere at their end.
func placesLogs(t *testing.T) string {
	t.Helper()
	var recs []map[string]any
	role := func(r map[string]any, name, session string) map[string]any {
		r["userIdentity"] = map[string]any{"type": "AssumedRole", "accountId": "111111111111", "arn": "arn:aws:sts::111111111111:assumed-role/" + name + "/" + session,
			"accessKeyId": "ASIAEXAMPLEEXAMPLE99", "sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "userName": name}}}
		return r
	}
	const day = 24 * 60
	for h := range 48 {
		m := h * 60
		recs = append(recs,
			trailRec(m, "alice", "s3", "ListBuckets", "203.0.113.5", true, nil),
			trailRec(m+1, "bob", "s3", "ListBuckets", "203.0.113.6", true, nil),
			role(trailRec(m+2, "x/y", "sqs", "ReceiveMessage", "203.0.113.130", true, nil), "Worker", fmt.Sprintf("task-%d", h)),
			role(trailRec(m+3, "x/y", "ec2", "DescribeInstances", "203.0.113.7", true, nil), "AWSReservedSSO_Admin_0123456789abcdef", "carol@example.com"),
			trailRec(m+4, "x", "ec2", "DescribeInstances", "autoscaling.amazonaws.com", true, map[string]any{"userIdentity": map[string]any{"type": "AWSService", "invokedBy": "autoscaling.amazonaws.com"}}),
		)
		// dave travels, on five networks: Mobile, Cable, no name, and abroad.
		recs = append(recs, trailRec(m+5, "dave", "s3", "ListBuckets", []string{"203.0.113.8", "203.0.113.70"}[h%2], true, nil))
	}
	key := func(k string) map[string]any {
		return map[string]any{"userIdentity": map[string]any{"type": "IAMUser", "userName": "alice", "accountId": "111111111111", "arn": "arn:aws:iam::111111111111:user/alice", "accessKeyId": k}}
	}
	end := 2 * day
	recs = append(recs,
		// alice's key, abroad.
		trailRec(end, "alice", "sts", "GetCallerIdentity", "198.51.100.20", true, key("AKIAEXAMPLEEXAMPL777")),
		trailRec(end+1, "alice", "iam", "CreateUser", "198.51.100.20", false, key("AKIAEXAMPLEEXAMPL777")),
		trailRec(end+2, "alice", "iam", "ListUsers", "198.51.100.21", true, func() map[string]any {
			m := key("AKIAEXAMPLEEXAMPL777")
			m["errorCode"], m["errorMessage"] = "AccessDenied", "no"
			return m
		}()),
		// bob on another network of the same country.
		trailRec(end+3, "bob", "s3", "ListBuckets", "203.0.113.71", true, nil),
		// The worker from another of Amazon's: nothing new.
		role(trailRec(end+4, "x/y", "sqs", "ReceiveMessage", "3.88.1.1", true, nil), "Worker", "task-99"),
		// Whoever signed in is known by their name, not their role.
		role(trailRec(end+5, "x/y", "ec2", "RunInstances", "198.51.100.30", false, nil), "AWSReservedSSO_Admin_0123456789abcdef", "carol@example.com"),
		// erin is new, and so is where they are.
		trailRec(end+6, "erin", "s3", "ListBuckets", "198.51.100.40", true, nil),
		// Nowhere known to GeoIP.
		trailRec(end+7, "bob", "s3", "ListBuckets", "192.0.2.9", true, nil),
	)
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_a.json.gz"), trailDoc(t, recs...))
	return dir
}

func TestNewPlaces(t *testing.T) {
	ctx := context.Background()
	dir := placesLogs(t)
	e := load(t, Options{Source: dir, GeoIP: placesGeo(t)})
	end := trailT0.Add(48 * time.Hour)
	req := DashboardRequest{From: end.Format(time.RFC3339), To: end.Add(time.Hour).Format(time.RFC3339)}
	cols := []string{"actor", "username", "account", "new", "country", "network", "client_ip", "usual", "access_key", "calls", "changes", "denied"}
	want := "alice | alice | 111111111111 | country | DE | Example `Hosting` | 198.51.100.20 | US | …L777 | 3 | 1 | 1\n" +
		"AWSReservedSSO_Admin_0123456789abcdef/carol@example.com | AWSReservedSSO_Admin_0123456789abcdef/carol@example.com | 111111111111 | country | DE | Example `Hosting` | 198.51.100.30 | US | <nil> | 1 | 1 | 0\n" +
		"bob | bob | 111111111111 | network | US | Example Mobile | 203.0.113.71 | Example Cable | <nil> | 1 | 0 | 0"
	if got := rowsText(t, panel(t, e, req, "new_places"), cols...); got != want {
		t.Errorf("panel:\n%s\nwant\n%s", got, want)
	}
	// All the logs: the first day has nothing before it, and dave's second
	// network comes an hour after the first.
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_places"), cols...); got != want {
		t.Errorf("all the logs:\n%s\nwant\n%s", got, want)
	}
	// A filter picks calls, and leaves what they are compared with.
	req.Filter = DashboardFilter{ClientIP: "198.51.100.21"}
	if got := rowsText(t, panel(t, e, req, "new_places"), "username", "client_ip", "calls", "usual"); got != "alice | 198.51.100.21 | 1 | US" {
		t.Errorf("filtered:\n%s", got)
	}

	rules := []string{"cloudtrail newplaces", "cloudtrail newplaces:countries"}
	e.opts.Alerts = signRules(t, rules...)
	got := map[string]string{}
	for _, c := range e.checkAlerts(ctx, end.Add(10*time.Minute)) {
		got[c.Rule] = c.Value + "; " + c.Detail
	}
	const alice, carol = "`alice` of account 111111111111 (3 calls from Germany, `Example 'Hosting'`, 198.51.100.20, with key `…L777`; 1 change; 1 denied; before mostly US)",
		"`AWSReservedSSO_Admin_0123456789abcdef/carol@example.com` of account 111111111111 (1 call from Germany, `Example 'Hosting'`, 198.51.100.30; 1 change; before mostly US)"
	for rule, want := range map[string]string{
		"cloudtrail newplaces": "3 new places accounts are used from: " + alice + ", " + carol +
			", `bob` of account 111111111111 (1 call from `Example Mobile` in United States, 203.0.113.71; before mostly `Example Cable`); 3 accounts used from a new place in the newest 1 h of logs",
		"cloudtrail newplaces:countries": "2 new countries accounts are used from: " + alice + ", " + carol + "; 2 accounts used from a new country in the newest 1 h of logs",
	} {
		if got[rule] != want {
			t.Errorf("%s:\n%s\nwant\n%s", rule, got[rule], want)
		}
	}
	for s, b := range backtest(t, e, BacktestOptions{}, rules...) {
		if b.Error != "" || b.Fired != 1 || b.Unknown == 0 || !strings.Contains(b.UnknownWhy, "the first 24 h") {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}

	// The address of the VPN's way out is no place to look into.
	e = load(t, Options{Source: dir, GeoIP: placesGeo(t), Allowlist: allowOpen(t, "198.51.100.20/30")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "new_places"), "username", "new"); got != "AWSReservedSSO_Admin_0123456789abcdef/carol@example.com | country\nbob | network" {
		t.Errorf("allowed:\n%s", got)
	}

	// Without GeoIP, and with the addresses hidden, there is no such panel.
	for name, o := range map[string]Options{"no GeoIP": {}, "hidden": {GeoIP: placesGeo(t), Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")}} {
		o.Source = dir
		e := load(t, o)
		if d, err := e.Dashboard(ctx, DashboardRequest{Last: -1}); err != nil || d.Panels["new_places"] != nil {
			t.Errorf("%s: %v, %v", name, err, d.Panels["new_places"])
		}
	}
}

// A place is told of once, also when the logs of it come hours at once, and
// not when there is too little before it to know.
func TestNewPlacesCatchUp(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	put := func(name string, recs ...map[string]any) {
		t.Helper()
		writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_"+name+".json.gz"), trailDoc(t, recs...))
	}
	call := func(m int, ip string) map[string]any { return trailRec(m, "alice", "s3", "ListBuckets", ip, true, nil) }
	var first []map[string]any
	for h := range 12 {
		first = append(first, call(h*60, "203.0.113.5"))
	}
	put("a", first...)
	var out []string
	e := open(t, Options{Source: dir, GeoIP: placesGeo(t), Alerts: signRules(t, "cloudtrail newplaces"), OnAlert: func(c AlertChange) {
		if c.Firing {
			out = append(out, c.Message)
		}
	}})
	check := func() string {
		t.Helper()
		out = nil
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, "\n")
	}
	if got := check(); got != "" {
		t.Errorf("first check: %s", got)
	}
	if a := e.Alerts(); len(a) != 1 || a[0].Firing || !strings.Contains(a[0].Detail+a[0].Error, "24 h before the newest") {
		t.Errorf("half a day of logs: %+v", a)
	}
	put("b", call(25*60, "203.0.113.5"))
	if got := check(); got != "" {
		t.Errorf("a day of logs: %s", got)
	}
	put("c", call(26*60, "198.51.100.20"), call(31*60, "203.0.113.5"))
	if got := check(); !strings.Contains(got, "`alice`") || !strings.Contains(got, "from Germany") || !strings.Contains(got, "in the newest 7 h of logs") {
		t.Errorf("after a gap: %q", got)
	}
	put("d", call(32*60, "198.51.100.21"), call(33*60, "203.0.113.5"))
	if got := check(); got != "" {
		t.Errorf("told again: %q", got)
	}
}
