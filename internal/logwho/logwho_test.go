package logwho

import (
	"strings"
	"testing"
)

const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

func TestFind(t *testing.T) {
	for _, c := range []struct{ line, who, addr string }{
		{"2026-12-15T08:29:02.280Z\t5608:34\t\tUser:dana.reyes@example.com\tIP Address: 203.0.113.25\t" + ua, "dana.reyes@example.com", "203.0.113.25"},
		{"2026-12-15T08:29:02.280Z\t5608:34\t\tUser: Dana Reyes\tIP Address: 2001:db8::7\t" + ua, "Dana Reyes", "2001:db8::7"},
		{"User: dana logged in from 203.0.113.25", "dana", "203.0.113.25"},
		{"User: Dana logged in", "Dana", ""},
		{`level=info user=dana ip=203.0.113.25 msg="signed in"`, "dana", "203.0.113.25"},
		{`level=info user="Dana Reyes" remote_addr=10.0.0.7:51422`, "Dana Reyes", "10.0.0.7"},
		{`{"level":"info","user":"dana","client_ip":"203.0.113.25","msg":"login"}`, "dana", "203.0.113.25"},
		{`{"userId":42,"userName":"dana","ip":"203.0.113.25"}`, "dana", "203.0.113.25"},
		{`{"user_id":42,"ip":"203.0.113.25"}`, "42", "203.0.113.25"},
		{`{"user":{"id":7,"email":"dana@example.com"},"ip":"203.0.113.25"}`, "dana@example.com", "203.0.113.25"},
		{`{"user":{"id":7},"ip":"203.0.113.25"}`, "7", "203.0.113.25"},
		{"Accepted publickey for dana from 203.0.113.25 port 51422 ssh2", "dana", "203.0.113.25"},
		{"Failed password for invalid user admin from 198.51.100.9 port 4022 ssh2", "admin", "198.51.100.9"},
		{"dana@example.com: Signed in as dana@example.com.", "dana@example.com", ""},
		{"User 'dana' has logged in, X-Forwarded-For: 203.0.113.25, 10.0.0.7", "dana", "203.0.113.25"},
		{"Login failed for user dana (203.0.113.25)", "dana", "203.0.113.25"},
		{"remote_user=dana request from [2001:db8::7]:4431", "dana", "2001:db8::7"},
		{"GET /login?user=dana&next=%2F 10.0.0.7 203.0.113.25", "dana", "203.0.113.25"},
		// Nobody.
		{"User: null IP Address: 203.0.113.25", "", "203.0.113.25"},
		{"user=- ip=-", "", ""},
		{"User-Agent: " + ua, "", ""},
		{`{"userAgent":"` + ua + `","user_agent":"x","userIdentity":{"type":"Root"}}`, "", ""},
		{"Service started, version v1.2.3.4, build 1.2.3.4-rc1 at 08:29:02", "", ""},
		{"std::vector and a::b", "", ""},
		{"superuser: yes, super-user: yes", "", ""},
		{"", "", ""},
		// Hidden here.
		{"User:{hidden}\tIP Address: ip-7f3a9c21b04d\t" + ua, "{hidden}", "ip-7f3a9c21b04d"},
	} {
		who, ok := Find(c.line)
		if who != c.who || ok != (c.who != "") {
			t.Errorf("Find(%q) = %q, %v, want %q", c.line, who, ok, c.who)
		}
		if got := Addr(c.line); got != c.addr {
			t.Errorf("Addr(%q) = %q, want %q", c.line, got, c.addr)
		}
	}
}

// TestSpans: each place a line names someone in is found, so that a
// redacted copy leaves none, and long lines are cut, not read whole.
// TestApostrophe: one in a name is part of it, and what it ends isn't.
func TestApostrophe(t *testing.T) {
	for line, want := range map[string]string{
		"User:o'brien\tok":                "o'brien",
		"user o'brien logged in":          "o'brien",
		"signed in as d’arcy@example.com": "d’arcy@example.com",
		"user: jane's session ended":      "jane",
		"user='jane' ok":                  "jane",
	} {
		if got, _ := Find(line); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

func TestSpans(t *testing.T) {
	line := `{"userId":42,"userName":"dana","user":{"id":7,"name":"Dana Reyes"}}`
	var got []string
	for _, s := range Spans(line) {
		got = append(got, line[s.From:s.To])
	}
	if want := "42|dana|7|Dana Reyes"; strings.Join(got, "|") != want {
		t.Errorf("Spans = %q, want %q", strings.Join(got, "|"), want)
	}
	long := strings.Repeat("x ", maxLine) + "user=dana ip=203.0.113.25"
	if who, ok := Find(long); ok || Addr(long) != "" {
		t.Errorf("read past the limit: %q", who)
	}
}

func FuzzFind(f *testing.F) {
	f.Add("User:dana\tIP Address: 203.0.113.25")
	f.Add(`{"user":{"id":7,"email":"dana@example.com"`)
	f.Add("user='x ip=::")
	f.Fuzz(func(t *testing.T, line string) {
		for _, s := range Spans(line) {
			if s.From < 0 || s.To > len(line) || s.From >= s.To {
				t.Fatalf("span %v of %q", s, line)
			}
		}
		if who, ok := Find(line); ok && (who == "" || !strings.Contains(line, who)) {
			t.Fatalf("%q isn't in %q", who, line)
		}
		Addr(line)
	})
}

func TestReplace(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"login failed for jane.roe: no role for jane.roe", "login failed for X: no role for X"},
		// The name inside another word isn't the name; next to an _ it is.
		{"User: anna  hannas list, anna_2 and anna.", "User: X  hannas list, X_2 and X."},
		// What can be there by chance stays.
		{"user_id=4711 took 4711 ms", "user_id=X took 4711 ms"},
		{"user=al: al fine", "user=X: al fine"},
		// A name that is a part of another.
		{`{"user":{"name":"jane","login":"jane.roe"},"note":"jane.roe, then jane"}`, `{"user":{"name":"X","login":"X"},"note":"X, then X"}`},
		{"User: {hidden} came", "User: {hidden} came"},
		{"user zoé logged in, not zoé", "user X logged in, not X"},
		{"nobody here", "nobody here"},
	} {
		if got := Replace(c.in, func(string) string { return "X" }); got != c.want {
			t.Errorf("Replace(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
