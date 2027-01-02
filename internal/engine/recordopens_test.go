package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

const (
	recOffice = "203.0.113.5"   // several people
	recHome   = "198.51.100.20" // jane alone
	recV6     = "2001:db8::7"   // kim, whom the application logs at 2001:0DB8:0000:...
	recNobody = "192.0.2.9"     // nobody is named there
)

// recordLogs are a day of requests for patients, and whom the application's
// log names at their addresses.
func recordLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var lines []string
	get := func(at time.Duration, client, agent, path string, status int) {
		lines = append(lines, sizedLine(loginAt.Add(at), client, agent, "10.0.0.1:80", path, status, 500))
	}
	l := &loginLines{t: t}
	in := func(at time.Duration, user, ip, ua string) { l.say(at, "User:%s\tIP Address: %s\t%s", user, ip, ua) }
	// Jane at home, alone.
	in(0, "Jane", recHome, winChrome)
	get(4*time.Minute, recHome, winChrome, "/patients/17", 200)
	get(5*time.Minute, recHome, winChrome, "/patients/17/", 200)
	get(6*time.Minute, recHome, winChrome, "/patients/17?tab=labs", 304)
	get(7*time.Minute, recHome, winChrome, "/patients/170", 200)
	get(8*time.Minute, recHome, winChrome, "/patients/17/labs", 200)
	// The office: bob's browser is his alone, lee and ann have the same.
	in(1*time.Minute, "bob", recOffice, linuxFirefox)
	in(2*time.Minute, "lee", recOffice, winChrome)
	in(3*time.Minute, "ann", recOffice, winChrome)
	get(10*time.Minute, recOffice, linuxFirefox, "/patients/17", 200)
	get(11*time.Minute, recOffice, winChrome, "/patients/17", 403)
	// Someone tries kim's password there later, and it is nobody's request.
	l.failed(12*time.Minute, "kim", recOffice)
	get(13*time.Minute, recOffice, winChrome, "/patients/18", 200)
	// The next day, longer after bob was named than a working day.
	get(26*time.Hour, recOffice, linuxFirefox, "/patients/17", 200)
	// An address of the other kind, written out by the application.
	in(20*time.Minute, "kim", "2001:0DB8:0000:0000:0000:0000:0000:0007", iPhoneSafari)
	get(21*time.Minute, "["+recV6+"]", iPhoneSafari, "/patients/17", 200)
	// Nobody is named, and then only a login that failed.
	get(30*time.Minute, recNobody, "curl/8.0", "/patients/17", 401)
	l.failed(31*time.Minute, "root", recNobody)
	get(32*time.Minute, recNobody, "curl/8.0", "/patients/17", 401)
	// The record in a parameter.
	get(40*time.Minute, recHome, winChrome, "/report?tab=2&patientId=17", 200)
	get(41*time.Minute, recHome, winChrome, "/report?patientId=18", 200)
	// Someone who isn't signed in is sent to where they can.
	get(41*time.Minute+10*time.Second, recNobody, winChrome, "/files/plan.pdf", 302)
	get(41*time.Minute+20*time.Second, recNobody, winChrome, "/files/plan.pdf", 403)
	get(41*time.Minute+30*time.Second, recNobody, winChrome, "/files/plan.pdf", 200)
	get(42*time.Minute, recHome, winChrome, "/files/Zelda%20Quimby.pdf", 200)
	for i, name := range []string{"O'Neil%20(1),%20a.pdf", "O'Neil%20(1)%2C%20a.pdf", "O%27Neil%20%281%29%2C%20a.pdf", "Z%C3%A9lie.pdf"} {
		get(43*time.Minute+time.Duration(i)*time.Second, recHome, winChrome, "/files/"+name, 200)
	}
	writeGz(t, filepath.Join(dir, "alb", "a.log.gz"), lines...)
	l.write(dir, "20261210T10_p1_000001")
	return dir
}

func opensText(v *RecordView) string {
	var b strings.Builder
	for _, o := range v.Opens {
		fmt.Fprintf(&b, "%s–%s %s %s | %s | %s (%s) | %s | %d, %d refused | %s %s/%d\n", o.First[5:16], o.Last[11:16], o.Table, o.Client, o.Browser, o.User, o.Sure, o.Says, o.Requests, o.Refused, o.Methods, o.Path, o.Paths)
	}
	return b.String()
}

func TestRecordOpens(t *testing.T) {
	ctx := context.Background()
	dir := recordLogs(t)
	const want = `12-11 12:00–12:00 alb_logs 203.0.113.5 | Firefox on Linux |  () |  | 1, 0 refused | GET 1 /0
12-10 10:32–10:32 alb_logs 192.0.2.9 | curl | root (doubt) | logins for them failed there, and nobody was in | 1, 1 refused | GET 1 /0
12-10 10:30–10:30 alb_logs 192.0.2.9 | curl |  () |  | 1, 1 refused | GET 1 /0
12-10 10:21–10:21 alb_logs 2001:db8::7 | Mobile Safari on iOS | kim (likely) | the only user named there, at most 1 min before | 1, 0 refused | GET 1 /0
12-10 10:11–10:11 alb_logs 203.0.113.5 | Chrome on Windows | ann (maybe) | of 3 users named there, 2 may have this browser: the last of those, at most 8 min before | 1, 1 refused | GET 1 /0
12-10 10:10–10:10 alb_logs 203.0.113.5 | Firefox on Linux | bob (likely) | of 3 users named there the only one with this browser, at most 9 min before | 1, 0 refused | GET 1 /0
12-10 10:04–10:06 alb_logs 198.51.100.20 | Chrome on Windows | Jane (likely) | the only user named there, at most 6 min before | 3, 0 refused | GET 3 /0
`
	shown := load(t, Options{Source: dir, Redactor: redact.New([]byte("k"))})
	hidden := load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*", "/files/*", "/report?*"), HideKey: hideKeyFor("k")})
	lazy := load(t, Options{Source: dir, Lazy: true, Hide: hideFile(t, nil, "/patients/*", "/files/*", "/report?*"), HideKey: hideKeyFor("k")})
	for name, e := range map[string]*Engine{"shown": shown, "hidden": hidden, "lazy": lazy} {
		v, err := e.RecordOpens(ctx, RecordRequest{Path: " https://app.example.com/patients/17?tab=x#top "})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := opensText(v); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
		if v.Hidden != (name != "shown") || v.Users != 4 || v.Clients != 4 || v.Requests != 9 {
			t.Errorf("%s: %+v", name, v)
		}
		t.Log(name, strings.Join(v.Says, "\n"))
		for _, o := range v.Opens {
			if (o.Other > 0) != v.Hidden || o.Other > 0.05 {
				t.Errorf("%s: %v likely to be another", name, o.Other)
			}
		}
		// By the parameter, and with a space in its name or not.
		for _, c := range []struct {
			path string
			n    int64
		}{{"/report?patientId=17", 1}, {"/report?x=1&patientId=18&y=2", 1}, {"/report?patientId=19", 0}, {"/files/Zelda%20Quimby.pdf", 1}, {"/files/Zelda Quimby.pdf", 1}, {"/files/zelda.pdf", 0}, {"/files/O'Neil (1), a.pdf", 3}, {"/files/O%27Neil%20(1)%2C%20a.pdf", 3}, {"/files/Zélie.pdf", 1}, {"/patients/18", 1}, {"/patients/99", 0}, {"/health", 0}} {
			v, err := e.RecordOpens(ctx, RecordRequest{Path: c.path})
			if err != nil {
				t.Errorf("%s: %s: %v", name, c.path, err)
				continue
			}
			if v.Requests != c.n {
				t.Errorf("%s: %s: %d requests, want %d", name, c.path, v.Requests, c.n)
			}
			b, _ := json.Marshal(v)
			for _, secret := range []string{"Zelda", "zelda", "Neil", "Zé", "Z%C3", "/17", "=17", "=18", "=19", "/18", "/99"} {
				if strings.Contains(string(b), secret) {
					t.Errorf("%s: %s: the answer has it: %s", name, c.path, b)
				}
			}
		}
		if v, err := e.RecordOpens(ctx, RecordRequest{Path: "/report?patientId=17"}); err != nil || v.Hidden != (name != "shown") || v.Hidden && v.Shown != "/report?{hidden}" {
			t.Errorf("%s: a hidden parameter: %+v, %v", name, v, err)
		}
		if v, err := e.RecordOpens(ctx, RecordRequest{Path: "/files/plan.pdf"}); err != nil || len(v.Opens) != 1 || v.Opens[0].Refused != 1 || v.Opens[0].Elsewhere != 1 ||
			v.Says[0] != "1 address asked for it in 3 requests: 1 got an error, and 1 was sent to another page, such as one to log in." {
			t.Errorf("%s: sent elsewhere: %+v, %v", name, v, err)
		}
		// Everything under a path.
		v, err = e.RecordOpens(ctx, RecordRequest{Path: "/patients/17/*", Table: "alb_logs"})
		if name != "shown" {
			if !errors.Is(err, errUnderHidden) {
				t.Errorf("%s: under a hidden path: %v", name, err)
			}
		} else if err != nil || v.Requests != 10 || v.Opens[len(v.Opens)-1].Path != "/patients/17" || v.Opens[len(v.Opens)-1].Paths != 2 {
			t.Errorf("under it: %+v, %v", v, err)
		}
		for _, bad := range []string{"", "/*", "/patients/{hidden}", "/pat*/17", "/a\x00b"} {
			if _, err := e.RecordOpens(ctx, RecordRequest{Path: bad}); err == nil {
				t.Errorf("%s: %q is fine", name, bad)
			}
		}
	}

	v, err := shown.RecordOpens(ctx, RecordRequest{Path: "/patients/17", Redact: true, Last: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if v.Requests != 1 || v.Opens[0].Client == recOffice {
		t.Errorf("the last hour, redacted: %+v", v.Opens)
	}
	v, err = shown.RecordOpens(ctx, RecordRequest{Path: "/patients/17", Redact: true, To: "2026-12-11T00:00:00Z"})
	if b, _ := json.Marshal(v); err != nil || v.Requests != 8 || strings.Contains(string(b), "bob") || strings.Contains(string(b), "Jane") || strings.Contains(string(b), "203.0.113") {
		t.Errorf("redacted: %s, %v", b, err)
	}
	nokey := load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*", "/report?*")})
	for _, path := range []string{"/patients/17", "/report?patientId=17"} {
		if _, err := nokey.RecordOpens(ctx, RecordRequest{Path: path}); !errors.Is(err, errNoCodes) {
			t.Errorf("no codes: %s: %v", path, err)
		}
	}
	if _, err := hidden.RecordOpens(ctx, RecordRequest{Path: "/patients/17", Redact: true}); !errors.Is(err, ErrNoRedact) {
		t.Errorf("without a key: %v", err)
	}
}

// clientDays are v's rows with those of all users together, by client and day.
func clientDays(v *RecordView) map[string]RecordOpen {
	out := map[string]RecordOpen{}
	for _, o := range v.Opens {
		k := o.Client + " " + o.First[:10]
		if have, ok := out[k]; ok {
			o.Requests += have.Requests
			o.First, o.Last, o.Other = min(o.First, have.First), max(o.Last, have.Last), max(o.Other, have.Other)
		}
		out[k] = o
	}
	return out
}

// In every log with paths, who opened a record that is hidden are those who
// did where it is shown, and about as many others as it says. With all paths
// hidden alike, that is as many as there ever are.
func TestRecordOpensEveryLog(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 600, Seed: 3, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	shown := load(t, Options{Source: dir})
	hiding := map[string]*Engine{}
	for name, rules := range map[string][]string{"every path": {"/*"}, "and addresses": {"/*", "addresses"}} {
		hiding[name] = load(t, Options{Source: dir, Hide: hideFile(t, nil, rules...), HideKey: hideKeyFor("k")})
	}
	tables, looked := 0, 0
	var opens, others, chance, doubt float64 // clients' days: found, of others, and how many were to be
	for _, tbl := range shown.requestTables() {
		d := tbl.format.Dash
		if d == nil || len(hideSpecs[tbl.format.Name].urls) == 0 {
			continue
		}
		tables++
		// Some with a number in them, and some of any other kind.
		r := query(t, shown, "SELECT path FROM (SELECT DISTINCT "+bareIn(d)+" AS path FROM "+tbl.name+") WHERE path <> '/' ORDER BY regexp_matches(path, '/[0-9]+') DESC, hash(path) LIMIT 6")
		if len(r.Rows) < 3 {
			t.Fatalf("%s: %d paths", tbl.name, len(r.Rows))
		}
		for i := range r.Rows {
			req := RecordRequest{Path: col(t, r, i, "path"), Table: tbl.name}
			want, err := shown.RecordOpens(ctx, req)
			if err != nil || want.Requests == 0 || want.Hidden {
				t.Fatalf("%s: %s: %+v, %v", tbl.name, req.Path, want, err)
			}
			looked++
			for name, e := range hiding {
				v, err := e.RecordOpens(ctx, req)
				if err != nil {
					t.Fatalf("%s: %s: %s: %v", name, tbl.name, req.Path, err)
				}
				if !v.Hidden {
					t.Errorf("%s: %s: %s isn't hidden", name, tbl.name, req.Path)
				}
				have, want := clientDays(v), clientDays(want)
				for _, o := range have {
					opens, doubt = opens+1, doubt+o.Other
				}
				for k, o := range want {
					client, day, _ := strings.Cut(k, " ")
					k = e.hide.Load().Value(hidepaths.Addr, "", client) + " " + day
					// A client can have asked for another with the same code too.
					if h := have[k]; h.Requests < o.Requests || h.First > o.First || h.Last < o.Last {
						t.Fatalf("%s: %s: %s: %s: %+v, want %+v", name, tbl.name, req.Path, k, h, o)
					}
				}
				others += float64(len(have) - len(want))
				chance += v.Logs[0].ByChance
			}
		}
	}
	t.Logf("%d logs, %d paths: %v clients' days, %v of others; %.1f were to be, and %.1f are said to be", tables, looked, opens, others, chance, doubt)
	if tables < 10 || math.Abs(others-chance) > 3*math.Sqrt(chance)+1 || math.Abs(others-doubt) > 3*math.Sqrt(chance)+1 {
		t.Error("that is not what chance gives")
	}
}

// The codes of requests whose files are deleted can't be made again, and it
// says so once what they are made from is another.
func TestRecordOpensOldCodes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	day := func(name string, n int) {
		writeGz(t, filepath.Join(dir, name), sizedLine(loginAt.AddDate(0, 0, n), recHome, winChrome, "10.0.0.1:80", "/patients/17", 200, 500))
	}
	day("a.log.gz", 0)
	_, o := fetched(t, dir, nil)
	look := func(key string, rules ...string) *RecordView {
		t.Helper()
		o.Hide, o.HideKey = hideFile(t, nil, rules...), hideKeyFor(key)
		e := load(t, o)
		defer e.Close()
		v, err := e.RecordOpens(ctx, RecordRequest{Path: "/patients/17"})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	old := func(v *RecordView) bool { return strings.Contains(strings.Join(v.Says, " "), "can't be found") }
	if v := look("k", "/patients/*"); v.Requests != 1 || old(v) {
		t.Errorf("%d requests, %q", v.Requests, v.Says)
	}
	// Other rules, and the same codes: each file is read once, then deleted.
	day("b.log.gz", 1)
	if v := look("k", "/patients/*", "/files/*"); v.Requests != 2 || old(v) {
		t.Errorf("other rules: %d requests, %q", v.Requests, v.Says)
	}
	day("c.log.gz", 2)
	for _, rules := range [][]string{{"/patients/*", "addresses"}, {"/patients/*", "/files/*", "addresses"}} {
		if v := look("k", rules...); v.Requests != 1 || !old(v) {
			t.Errorf("addresses hidden too: %d requests, %q", v.Requests, v.Says)
		}
	}
}
