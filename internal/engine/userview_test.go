package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// userText is a user's page in a few lines: their addresses, then the logs.
func userViewText(v *UserView) string {
	out := []string{fmt.Sprintf("%s %d failed %d worked, %d more", v.User, v.Failed, v.Worked, v.MoreAddresses)}
	for _, a := range v.Addresses {
		out = append(out, fmt.Sprintf("%s %s-%s %d lines %d/%d, %d others (%d failed), %d requests %d errors %d blocked", a.Client, a.First[11:19], a.Last[11:19], a.Lines, a.Failed, a.Worked, a.Others, a.OthersFailed, a.Requests, a.Errors, a.Blocked))
	}
	for _, s := range v.Sources {
		n := int64(0)
		for _, c := range s.Counts {
			n += c
		}
		out = append(out, fmt.Sprintf("%s %d=%d rows %d", s.Table, s.Rows, n, len(s.Recent.Result.Rows)))
	}
	return strings.Join(out, "\n")
}

// userLogs: jane is at home, then at an office where sam works too, and
// someone tries to be her from elsewhere.
func userLogs(t *testing.T) string {
	dir := t.TempDir()
	n := 0
	req := func(after time.Duration, client, path string, status int) string {
		n++
		s := traceALB(loginAt.Add(after), "lb-a", client+":4000", path, fmt.Sprintf("Root=1-67890000-%024x", n))
		if status != 200 {
			if s2 := strings.Replace(s, " 200 200 ", fmt.Sprintf(" %d %d ", status, status), 1); s2 != s {
				return s2
			}
			t.Fatalf("no status in %s", s)
		}
		return s
	}
	const home, office, away = "203.0.113.7", "203.0.113.90", "198.51.100.20"
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		req(-time.Hour, home, "/before", 200), // nobody was named there yet
		req(-time.Second, home, "/login", 200),
		req(time.Minute, home, "/reports", 200),
		req(2*time.Minute, home, "/missing", 404),
		req(13*time.Hour, home, "/long-after", 200),
		req(61*time.Minute, office, "/jane", 200),
		req(71*time.Minute, office, "/sam", 200),
		req(81*time.Minute, office, "/jane-again", 500),
		req(90*time.Minute, away, "/login", 401),
		req(91*time.Minute, away, "/login", 401),
		req(95*time.Minute, "192.0.2.50", "/else", 200))
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/11/30/1_waflogs_us-east-1_acl_20261210T1130Z_ab.log.gz"),
		traceWAF(loginAt.Add(90*time.Minute), away, "-", "ALLOW"),
		traceWAF(loginAt.Add(91*time.Minute), away, "-", "ALLOW"),
		traceWAF(loginAt.Add(92*time.Minute), away, "-", "BLOCK"))
	l := &loginLines{t: t}
	l.worked(0, "jane@example.com", home)
	l.say(3*time.Minute, "report opened user=Jane@example.com ip=%s", home)
	l.worked(60*time.Minute, "jane@example.com", office)
	l.worked(70*time.Minute, "sam", office)
	// A wrong password is no sign of who is there, when someone is.
	l.failed(72*time.Minute, "jane@example.com", office)
	l.worked(80*time.Minute, "Jane@example.com", office)
	l.failed(89*time.Minute, "kim", away) // whoever it is tries others too
	l.failed(90*time.Minute, "jane@example.com", away)
	l.failed(91*time.Minute, "jane@example.com", away)
	l.say(100*time.Minute, "password changed user=jane@example.com")
	l.worked(101*time.Minute, "jane@example.com.au", "192.0.2.50")
	l.say(102*time.Minute, "mail to jane@example.com sent, user=mailer")
	l.write(dir, "20261210T10_p1_000001")
	return dir
}

func TestUserView(t *testing.T) {
	ctx := context.Background()
	dir := userLogs(t)
	r := redact.New([]byte("0123456789abcdef0123456789abcdef"))
	e := load(t, Options{Source: dir, GeoIP: placesGeo(t), Redactor: r})
	want := "jane@example.com 3 failed 3 worked, 0 more\n" +
		"203.0.113.90 11:00:00-11:20:00 4 lines 1/2, 1 others (0 failed), 2 requests 1 errors 0 blocked\n" +
		"203.0.113.7 10:00:00-10:03:00 2 lines 0/1, 0 others (0 failed), 3 requests 1 errors 0 blocked\n" +
		"198.51.100.20 11:30:00-11:31:00 4 lines 2/0, 1 others (1 failed), 3 requests 2 errors 1 blocked\n" +
		"cloudwatch_logs 11=11 rows 11\n" +
		"alb_logs 7=7 rows 7\n" +
		"waf_logs 3=3 rows 3"
	v, err := e.UserView(ctx, UserRequest{User: " JANE@example.com "})
	if err != nil {
		t.Fatal(err)
	}
	if got := userViewText(v); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if v.Addresses[0].Geo == nil || v.Addresses[0].Geo.Country != "US" || len(v.Buckets) != len(v.FailedCounts) || v.First != "2026-12-10 09:59:59" {
		t.Errorf("first %s, geo %+v", v.First, v.Addresses[0].Geo)
	}
	if len(v.Travel) != 0 {
		t.Errorf("only someone else was in Germany: %+v", v.Travel)
	}
	paths := ""
	for _, row := range v.Sources[1].Recent.Result.Rows {
		paths += fmt.Sprint(row...) + "\n"
	}
	for _, p := range []string{"/reports", "/login", "/jane", "/jane-again", "/missing"} {
		if !strings.Contains(paths, p) {
			t.Errorf("no %s in\n%s", p, paths)
		}
	}
	for _, p := range []string{"/before", "/long-after", "/sam", "/else"} {
		if strings.Contains(paths, p) {
			t.Errorf("%s in\n%s", p, paths)
		}
	}
	// What the page opens in the editor runs, and says the same.
	for _, s := range v.Sources {
		res, err := e.Query(ctx, s.Recent.SQL, 100, "")
		if err != nil || fmt.Sprint(res.Rows) != fmt.Sprint(s.Recent.Result.Rows) {
			t.Errorf("%s: %v\n%s", s.Table, err, s.Recent.SQL)
		}
	}

	// A range, a label, and names that are no more than text.
	v, err = e.UserView(ctx, UserRequest{User: r.Value(redact.Person, "jane@example.com"), From: loginAt.Add(30 * time.Minute).Format(time.RFC3339), To: loginAt.Add(75 * time.Minute).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.ToLower(userViewText(v)), "jane@example.com 1 failed 1 worked, 0 more\n203.0.113.90 11:00:00-11:12:00 3 lines 1/1, 1 others (0 failed), 1 requests 0 errors 0 blocked\ncloudwatch_logs 3=3 rows 3\nalb_logs 1=1 rows 1"; got != want {
		t.Errorf("a range and a label:\n%s\nwant\n%s", got, want)
	}
	for name, similar := range map[string]string{"jane": "[jane@example.com jane@example.com.au]", "o'brien": "[]", "%": "[]", "'; DROP TABLE alb_logs; --": "[]"} {
		v, err := e.UserView(ctx, UserRequest{User: name})
		if err != nil || len(v.Sources) != 0 || strings.ToLower(fmt.Sprint(v.Similar)) != similar {
			t.Errorf("%s: %v, %+v", name, err, v)
		}
	}
	for name, want := range map[string]string{"": "give a user's name", "{hidden}": "hidden in these logs", "a\nb": "control character", strings.Repeat("a", 300): "too long", "user-00000000": "has the label"} {
		if _, err := e.UserView(ctx, UserRequest{User: name}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", name, err)
		} else if want == "has the label" && !errors.Is(err, ErrUnknownLabel) {
			t.Errorf("%q: %v is no ErrUnknownLabel", name, err)
		}
	}
}

// A name with a quote in it is found, and the SQL shown for it runs.
func TestUserViewQuote(t *testing.T) {
	l := &loginLines{t: t}
	l.worked(0, "o'brien", "203.0.113.7")
	l.failed(time.Minute, "O'Brien", "203.0.113.7")
	l.worked(30*time.Second, "obrien", "203.0.113.7")
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	e := load(t, Options{Source: dir})
	v, err := e.UserView(context.Background(), UserRequest{User: "O'BRIEN"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.ToLower(userViewText(v)), "o'brien 1 failed 1 worked, 0 more\n203.0.113.7 10:00:00-10:01:00 3 lines 1/1, 1 others (0 failed), 0 requests 0 errors 0 blocked\ncloudwatch_logs 3=3 rows 3"; got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	s := v.Sources[0].Recent
	if r := query(t, e, s.SQL); fmt.Sprint(r.Rows) != fmt.Sprint(s.Result.Rows) || fmt.Sprint(r.Columns, r.Types) != fmt.Sprint(s.Result.Columns, s.Result.Types) {
		t.Errorf("its SQL has %v %v, and the page %v %v", r.Columns, r.Rows, s.Result.Columns, s.Result.Rows)
	}
}

// Who was in two places is told of on their page too.
func TestUserViewTravel(t *testing.T) {
	e := load(t, Options{Source: travelLogins(t), GeoIP: placesGeo(t)})
	v, err := e.UserView(context.Background(), UserRequest{User: "jo@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Travel) != 1 || v.Travel[0].Country != "DE" || v.Travel[0].Client != "198.51.100.20" || v.Travel[0].UsualClient != "203.0.113.7" || v.Travel[0].MinutesApart != 30 || v.Travel[0].KmApart < 4000 || v.Travel[0].First != "2026-12-10 11:20:00" {
		t.Errorf("%+v", v.Travel)
	}
	if v, err = e.UserView(context.Background(), UserRequest{User: "max"}); err != nil || len(v.Travel) != 0 {
		t.Errorf("max: %v, %+v", err, v)
	}
}

// Many addresses, and many turns at one of them.
func TestUserViewMany(t *testing.T) {
	l := &loginLines{t: t}
	for i := range userAddresses + 30 {
		l.failed(time.Duration(i)*time.Second, "admin", fmt.Sprintf("198.51.%d.%d", 100+i/200, 1+i%200))
	}
	l.worked(time.Hour, "admin", "203.0.113.7")
	for i := range userStays + 5 {
		l.worked(2*time.Hour+time.Duration(i)*20*time.Second, "admin", "203.0.113.90")
		l.worked(2*time.Hour+time.Duration(i)*20*time.Second+10*time.Second, "sam", "203.0.113.90")
	}
	dir := t.TempDir()
	l.write(dir, "20261210T10_p1_000001")
	e := load(t, Options{Source: dir})
	v, err := e.UserView(context.Background(), UserRequest{User: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Addresses) != userAddresses || v.MoreAddresses != 32 || v.Addresses[0].Client != "203.0.113.90" || v.Addresses[1].Client != "203.0.113.7" || v.RequestsFrom == "" || v.Addresses[0].Others != 1 {
		t.Errorf("%d addresses and %d more, from %q: %+v", len(v.Addresses), v.MoreAddresses, v.RequestsFrom, v.Addresses[:2])
	}
	// Logs without an application's have no users.
	if _, err := load(t, Options{Source: filepath.Join(userLogs(t), "AWSLogs")}).UserView(context.Background(), UserRequest{User: "jane"}); err == nil || !strings.Contains(err.Error(), "name no users") {
		t.Errorf("no application's log: %v", err)
	}
}
