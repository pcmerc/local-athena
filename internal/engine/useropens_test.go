package engine

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

func userOpensText(v *UserOpensView) string {
	var b strings.Builder
	for _, o := range v.Opens {
		fmt.Fprintf(&b, "%s–%s %s %s %s | %s | %s: %s | %d, %d refused | %s\n", o.First[5:16], o.Last[11:16], o.Table, o.Client, o.Path, o.Browser, o.Sure, o.Says, o.Requests, o.Refused, o.Methods)
	}
	return b.String()
}

func TestUserOpens(t *testing.T) {
	ctx := context.Background()
	dir := recordLogs(t)
	shown := load(t, Options{Source: dir, Redactor: redact.New([]byte("k"))})
	// A key with which no two of these have the same code.
	hidden := load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*", "/files/*", "/report?*"), HideKey: hideKeyFor("k1")})
	lazy := load(t, Options{Source: dir, Lazy: true, Hide: hideFile(t, nil, "/patients/*", "/files/*", "/report?*"), HideKey: hideKeyFor("k1")})
	look := func(e *Engine, req UserOpensRequest) *UserOpensView {
		t.Helper()
		v, err := e.UserOpens(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	jane := look(shown, UserOpensRequest{User: " JANE "})
	const want = `12-10 10:43–10:43 alb_logs 198.51.100.20 /files/Z%C3%A9lie.pdf | Chrome on Windows | likely: the only user named there, at most 44 min before | 1, 0 refused | GET 1
12-10 10:43–10:43 alb_logs 198.51.100.20 /files/O%27Neil%20%281%29%2C%20a.pdf | Chrome on Windows | likely: the only user named there, at most 44 min before | 1, 0 refused | GET 1
12-10 10:43–10:43 alb_logs 198.51.100.20 /files/O'Neil%20(1)%2C%20a.pdf | Chrome on Windows | likely: the only user named there, at most 44 min before | 1, 0 refused | GET 1
12-10 10:43–10:43 alb_logs 198.51.100.20 /files/O'Neil%20(1),%20a.pdf | Chrome on Windows | likely: the only user named there, at most 43 min before | 1, 0 refused | GET 1
12-10 10:42–10:42 alb_logs 198.51.100.20 /files/Zelda%20Quimby.pdf | Chrome on Windows | likely: the only user named there, at most 42 min before | 1, 0 refused | GET 1
12-10 10:41–10:41 alb_logs 198.51.100.20 /report?patientId=18 | Chrome on Windows | likely: the only user named there, at most 41 min before | 1, 0 refused | GET 1
12-10 10:40–10:40 alb_logs 198.51.100.20 /report?patientId=17 | Chrome on Windows | likely: the only user named there, at most 40 min before | 1, 0 refused | GET 1
12-10 10:08–10:08 alb_logs 198.51.100.20 /patients/17/labs | Chrome on Windows | likely: the only user named there, at most 8 min before | 1, 0 refused | GET 1
12-10 10:07–10:07 alb_logs 198.51.100.20 /patients/170 | Chrome on Windows | likely: the only user named there, at most 7 min before | 1, 0 refused | GET 1
12-10 10:04–10:06 alb_logs 198.51.100.20 /patients/17 | Chrome on Windows | likely: the only user named there, at most 6 min before | 3, 0 refused | GET 3
`
	if got := userOpensText(jane); got != want || jane.User != "Jane" || jane.Records != 10 || jane.Requests != 12 || jane.Hidden || jane.Says[0] != "10 records in 12 requests." {
		t.Errorf("%+v\n%s\nwant\n%s", jane, got, want)
	}
	// The office: whose browser it was, and the last of those with the same.
	// The one only logins failed for opened nothing, nor does a day later.
	for user, want := range map[string]string{
		"bob":  "12-10 10:10–10:10 alb_logs 203.0.113.5 /patients/17 | Firefox on Linux | likely: of 3 users named there the only one with this browser, at most 9 min before | 1, 0 refused | GET 1\n",
		"lee":  "",
		"root": "",
		"ann": `12-10 10:13–10:13 alb_logs 203.0.113.5 /patients/18 | Chrome on Windows | maybe: of 3 users named there, 2 may have this browser: the last of those, at most 10 min before | 1, 0 refused | GET 1
12-10 10:11–10:11 alb_logs 203.0.113.5 /patients/17 | Chrome on Windows | maybe: of 3 users named there, 2 may have this browser: the last of those, at most 8 min before | 1, 1 refused | GET 1
`,
		"kim": "12-10 10:21–10:21 alb_logs 2001:db8::7 /patients/17 | Mobile Safari on iOS | likely: the only user named there, at most 1 min before | 1, 0 refused | GET 1\n",
	} {
		v := look(shown, UserOpensRequest{User: user})
		if got := userOpensText(v); got != want {
			t.Errorf("%s: %q\n%s\nwant\n%s", user, v.Says, got, want)
		}
	}
	// The same where paths are hidden: each record apart, and none by name.
	for name, e := range map[string]*Engine{"hidden": hidden, "lazy": lazy} {
		v := look(e, UserOpensRequest{User: "jane"})
		if len(v.Opens) != len(jane.Opens) || !v.Hidden || v.Records != 10 || v.Requests != 12 {
			t.Fatalf("%s: %+v\n%s", name, v, userOpensText(v))
		}
		for i, o := range v.Opens {
			was := jane.Opens[i]
			if o.First != was.First || o.Last != was.Last || o.Requests != was.Requests || o.Sure != was.Sure || !strings.Contains(o.Path, "{hidden}") {
				t.Errorf("%s: %+v, want it as %+v", name, o, was)
			}
		}
	}

	// A part of the time, one log, and nobody.
	if v := look(shown, UserOpensRequest{User: "jane", From: "2026-12-10T10:40:00Z", To: "2026-12-10T10:42:00Z", Table: "ALB_logs"}); v.Records != 2 || len(v.Opens) != 2 {
		t.Errorf("a part: %+v", v)
	}
	if v := look(shown, UserOpensRequest{User: "jan"}); len(v.Opens) != 0 || !strings.Contains(v.Says[0], "names this user") {
		t.Errorf("nobody: %+v", v)
	}
	if v := look(shown, UserOpensRequest{User: "lee"}); !strings.Contains(v.Says[0], "no request for a record") {
		t.Errorf("none: %+v", v)
	}
	for want, req := range map[string]UserOpensRequest{
		"give a user's name": {}, "can be anyone": {User: "{hidden}"}, "no such log": {User: "jane", Table: "x; DROP TABLE alb_logs"},
		"must come after": {User: "jane", From: "2026-12-11T00:00:00Z", To: "2026-12-10T00:00:00Z"}, "has the label": {User: "user-00000000"},
	} {
		if _, err := shown.UserOpens(ctx, req); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", req, err, want)
		}
	}
	// A name is never part of the SQL.
	if v := look(shown, UserOpensRequest{User: `x') OR true --`}); len(v.Opens) != 0 {
		t.Errorf("quoted: %+v", v)
	}

	// With labels, for who gets a copy; the user's label opens it again here.
	v := look(shown, UserOpensRequest{User: "jane", Redact: true})
	f, err := v.File()
	if err != nil {
		t.Fatal(err)
	}
	for _, not := range []string{"jane", "Jane", recHome, "/170", "Quimby", "Neil", "=17"} {
		if strings.Contains(f.Text, not) || strings.Contains(fmt.Sprintf("%+v", v), not) {
			t.Errorf("redacted: it has %s:\n%s", not, f.Text)
		}
	}
	if again := look(shown, UserOpensRequest{User: v.User}); again.User != "Jane" || again.Records != 10 {
		t.Errorf("by the label %s: %+v", v.User, again)
	}
	if _, err := hidden.UserOpens(ctx, UserOpensRequest{User: "jane", Redact: true}); err == nil {
		t.Error("redacted without a key")
	}
	f, err = jane.File()
	if err != nil || !strings.Contains(f.Text, "first,last,record,sure,client,") || strings.Count(f.Text, "\n") != 11 {
		t.Errorf("%v\n%s", err, f.Text)
	}
}

// Whose each request is: the SQL for all of a log says the same as the Go for
// some requests, whoever shares an address, a browser or a moment.
func TestAskersSQL(t *testing.T) {
	ctx := context.Background()
	check := func(name string, e *Engine) {
		t.Helper()
		log, named, sures := e.logTable(), 0, 0
		for _, tbl := range e.requestTables() {
			if tbl.format.Dash == nil {
				continue
			}
			l := &recordLook{e: e, a: &recordAsked{}, out: &RecordView{}}
			var err error
			if l.from, l.to, err = e.recordSpan(ctx, RecordRequest{}, []*tableSet{tbl}); err != nil {
				t.Fatal(err)
			}
			rows, err := e.db.QueryContext(ctx, e.askersSQL(recordsAsked{t: tbl, log: log, from: l.from, to: l.to, sure: true})+
				"\nSELECT time, client, agent, signed, who, p, sure FROM whose")
			if err != nil {
				t.Fatalf("%s: %s: %v", name, tbl.name, err)
			}
			var hits []*recordHit
			said, sure := map[*recordHit]string{}, map[*recordHit]bool{}
			for rows.Next() {
				h := &recordHit{t: tbl}
				var client, agent, signed, who, p sql.NullString
				var s bool
				if err := rows.Scan(&h.at, &client, &agent, &signed, &who, &p, &s); err != nil {
					t.Fatal(err)
				}
				h.at, h.client, h.agent, h.named, h.path = h.at.UTC(), client.String, agent.String, signed.String, p.String
				said[h], sure[h] = who.String, s
				hits = append(hits, h)
			}
			rows.Close()
			if err := cmp.Or(rows.Err(), giveBrowsers(hits), l.users(ctx, log, hits)); err != nil {
				t.Fatal(err)
			}
			for _, h := range hits {
				want := ""
				switch {
				case !unsigned[strings.ToLower(h.named)]:
					want = strings.ToLower(h.named)
				case h.by != nil && !h.by.failed:
					want = h.by.who
					named++
				}
				if said[h] != want {
					t.Fatalf("%s: %s: %s %s %q: %q, want %q (%+v)", name, tbl.name, h.at, h.client, h.browser, said[h], want, h.by)
				}
				// Sure is never said of one of several, but for a line just before.
				if h.by == nil || !unsigned[strings.ToLower(h.named)] {
					continue
				}
				g := recordGroup{RecordOpen: RecordOpen{Browser: h.browser}, by: h.by}
				if how, says := g.how(); sure[h] && how != "likely" && h.by.before > sureWithin+whoSlack {
					t.Fatalf("%s: %s: %s %s %q is %s's for sure, but %s: %s (%+v)", name, tbl.name, h.at, h.client, h.browser, want, how, says, h.by)
				}
				if sure[h] {
					sures++
				}
			}
		}
		t.Logf("%s: %d requests of someone, %d for sure", name, named, sures)
		if named == 0 || sures == 0 {
			t.Errorf("%s: nobody is named", name)
		}
	}
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 600, Seed: 3, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	check("sample logs", load(t, Options{Source: dir}))

	r := rand.New(rand.NewSource(7))
	for run := range 4 {
		dir = t.TempDir()
		pick := func(list ...string) string { return list[r.Intn(len(list))] }
		ip := func() string { return pick("203.0.113.5", "203.0.113.6", "2001:db8::7", "2001:DB8:0:0:0:0:0:8") }
		agent := func() string { return pick(winChrome, linuxFirefox, iPhoneSafari, "ShopApp/3.1", "-") }
		// Seconds of two days, so that many are the same, or just 2 or 12 h apart.
		when := func() time.Duration { return time.Duration(r.Intn(48*120)) * 30 * time.Second }
		var lines []string
		for range 2500 {
			c := ip()
			if strings.Contains(c, ":") {
				c = "[" + c + "]"
			}
			lines = append(lines, sizedLine(loginAt.Add(when()), c, agent(), "10.0.0.1:80", fmt.Sprintf("/patients/%d", r.Intn(40)), 200, 500))
		}
		writeGz(t, filepath.Join(dir, "alb", "a.log.gz"), lines...)
		l := &loginLines{t: t}
		for range 500 {
			user, c, a := pick("ana", "Bob", "cleo", "dev", "{hidden}"), ip(), agent()
			if run > 1 { // everyone has an address or a browser of their own
				user = map[string]string{"203.0.113.5": "ana", "203.0.113.6": "Bob"}[c]
				if a == "-" && run == 2 {
					a = winChrome
				}
				if user == "" {
					user = map[string]string{winChrome: "cleo", linuxFirefox: "dev", "-": "ana"}[a]
				}
				if user == "" {
					user = "eve"
				}
			}
			at := when() + time.Duration(r.Intn(3))*time.Second
			switch {
			case r.Intn(5) == 0:
				l.failed(at, user, c)
			case a == "-":
				l.say(at, "User:%s\tIP Address: %s", user, c)
			default:
				l.say(at, "User:%s\tIP Address: %s\t%s", user, c, a)
			}
		}
		slices.Sort(l.lines)
		l.write(dir, "20261210T10_p1_000001")
		check("at random", load(t, Options{Source: dir}))
	}
}
