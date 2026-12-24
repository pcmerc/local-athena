package hidepaths

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/routes"
)

func rulesOf(t testing.TB, lines ...string) *Rules {
	t.Helper()
	r, err := Parse([]byte(strings.Join(lines, "\n")), nil)
	if err != nil {
		t.Fatal(err)
	}
	k := redact.New([]byte("a key for the tests"))
	return r.WithLabels(k.StoredLabel, k.KeyID())
}

func TestParseLoose(t *testing.T) {
	r := rulesOf(t, `text MRN-\d+   # record numbers`, `TEXT patient ({name})`, `field patient_name, dob`, `field PatientName DOB`,
		`addresses`, `/search?*`, `/find?name&dob=*`, `/patients/*`, `text a\#b`)
	var got []string
	for _, l := range r.List() {
		got = append(got, l.Pattern+" => "+l.Shown)
	}
	want := `text MRN-\d+ => {hidden}
text patient ({name}) => {hidden}
field patient_name dob => patient_name: {hidden}
addresses => ip-7f3a9c21b04d
/search?* => /search?{hidden}
/find?name&dob=* => /find?dob={hidden}&name={hidden}
/patients/* => /patients/{hidden}
text a\#b => {hidden}`
	if g := strings.Join(got, "\n"); g != want {
		t.Errorf("got:\n%s\nwant:\n%s", g, want)
	}
	for _, c := range []struct{ in, want string }{
		{"text", "write what to hide"}, {"text (", "isn't a regular expression"}, {"text a*", "matches nothing at all"},
		{"text {mail}", "isn't one of {date}, {email}"}, {"text " + strings.Repeat("a", 1100), "at most 1024"},
		{"field", "write the names"}, {"field a.b", "letters, digits"}, {"field __", "letters, digits"},
		{"addresses some", "addresses all"}, {"/search?", "after the ?"}, {"/search?a?b", "after the ?"}, {"/a?b#c", "after the ?"},
		{"/search?name=jane", "after the ?"}, {"patients", "starts with /"}, {"/a b", "no spaces"}, {"/?x", "/* hides every path"},
	} {
		if err := CheckPattern(c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.30q: %v, want %q", c.in, err, c.want)
		}
	}
	if err := CheckPattern("field a\nstrict"); err == nil {
		t.Error("two lines taken for one")
	}
	if err := CheckPattern(`text \p{Lu}\w+`); err != nil {
		t.Error(err)
	}
	// What is hidden decides the signature: the key for the labels too.
	a, _ := Parse([]byte("addresses"), nil)
	k1, k2 := redact.New([]byte("1")), redact.New([]byte("2"))
	s0, s1, s2 := a.Signature(), a.WithLabels(k1.StoredLabel, k1.KeyID()).Signature(), a.WithLabels(k2.StoredLabel, k2.KeyID()).Signature()
	if s1 == s2 || s0 == s1 || s1 == "" {
		t.Error("signatures:", s0, s1, s2)
	}
	if s := rulesOf(t, "field a b").Signature(); s != rulesOf(t, "field B A").Signature() || s == rulesOf(t, "field a").Signature() {
		t.Error("the same fields in another order")
	}
	// Rules of a kind there was before hide the same as they did then.
	if s := rulesOf(t, "/patients/*").Signature(); s != "`" && s == "" {
		t.Error(s)
	}
}

func TestLoose(t *testing.T) {
	ip := redact.New([]byte("a key for the tests")).StoredLabel(netip.MustParseAddr("203.0.113.7"))
	for _, c := range []struct {
		rules, in string
		kind      Kind
		want      string
	}{
		// text
		{`text MRN-\d+`, "opened MRN-123 and mrn-77, twice", Text, "opened {hidden} and {hidden}, twice"},
		{`text patient ({name})`, "Patient Jane Doe was seen", Text, "Patient {hidden} was seen"},
		{`text patient ({name})`, "patient record not found", Text, "patient record not found"},
		{`text {email}`, "to jane.doe@example.com: 550", Text, "to {hidden}: 550"},
		{`text {ssn}`, "ssn 078-05-1120.", Text, "ssn {hidden}."},
		{`text {phone}`, "call (503) 555-0142 or +15035550142 or 503-555-0142 at 1733133010", Text, "call {hidden} or {hidden} or {hidden} at 1733133010"},
		{`text born ({date})`, "born 1971-03-11, seen 2026-12-24", Text, "born {hidden}, seen 2026-12-24"},
		{`text MRN-\d+`, "Clinic/1.0 (MRN-123)", Agent, "Clinic/1.0 ({hidden})"},
		{`text MRN-\d+`, "mrn-123.example.com", Word, "{hidden}.example.com"},
		{`text MRN-\d+`, "/files/MRN-123.pdf", Path, "/files/{hidden}.pdf"},
		{`text MRN-\d+`, "https://x.example/files/MRN%2D123.pdf?a=1&b=MRN%2d5#MRN-1", URL, "https://x.example/files/{hidden}.pdf?a=1&b={hidden}#{hidden}"},
		{`text {email}`, "a=1&to=jane%40x.example&jane%2540x.example", Query, "a=1&to={hidden}&{hidden}"},
		{`text Jane Doe`, "q=Jane+Doe&r=Jane%20Doe", Query, "q={hidden}&r={hidden}"},
		{`text name=([^&]+)`, "GET /s?name=Jane&x=1 HTTP/1.1", RequestLine, "GET /s?name={hidden}&x=1 HTTP/1.1"},
		{`text MRN-\d+`, "got /files/MRN%2D123 back", Text, "got /files/{hidden} back"},
		{`text Jane`, `{"a":"Jane \u004aane","n":1}`, JSON, `{"a":"{hidden} {hidden}","n":1}`},
		{`text \d{6,}`, `{"mrn":1234567,"n":12, "t":-1.5e3}`, JSON, `{"mrn":"{hidden}","n":12, "t":-1.5e3}`},
		{`text mrn\W+(\d+)`, `{"mrn": 1234567,"n":12}`, JSON, `{"mrn": "{hidden}","n":12}`},
		{`text "name":"([^"]+)"`, `{"name":"Jane Doe","host":"web-1"}`, Text, `{"name":"{hidden}","host":"web-1"}`},
		{`text patient ([^,]+)`, `{"msg":"patient Jane","level":"info"}`, Text, `{"msg":"patient {hidden}","level":"info"}`},
		{`text Jane`, `{"body":"{\"who\":\"Jane\"}"}`, Text, `{"body":"{\"who\":\"{hidden}\"}"}`},
		{`text h[a-z]+n`, "{hidden} hidden", Text, "{hidden} {hidden}"},
		// field
		{`field patient_name`, `{"patientName":"Jane Doe","n":{"PATIENT-NAME":["Jane",{"x":1}]},"ok":true}`, JSON, `{"patientName":"{hidden}","n":{"PATIENT-NAME":"{hidden}"},"ok":true}`},
		{`field mrn dob`, `{"mrn":123,"dob":null,"x":{"dob":""}}`, Message, `{"mrn":"{hidden}","dob":null,"x":{"dob":""}}`},
		{`field patient_name`, "saved patient_name=Jane Doe status=ok", Text, "saved patient_name={hidden} status=ok"},
		{`field patient_name`, "Patient name: Jane Doe, seen 10:30", Text, "Patient name: {hidden}, seen 10:30"},
		{`field patient_name`, `x "patient_name" : "Jane \"J\" Doe" y`, Text, `x "patient_name" : "{hidden}" y`},
		{`field patient_name`, `INFO body={\"patient_name\":\"Jane Doe\",\"n\":1}`, Text, `INFO body={\"patient_name\":\"{hidden}\",\"n\":1}`},
		{`field patient`, `got patient={"a":{"b":"Jane"}} in 3 ms`, Text, `got patient={hidden} in 3 ms`},
		{`field patient`, `patient => Jane | next`, Text, `patient => {hidden}| next`},
		{`field mrn`, "GET /x?mrn=12&page=2 HTTP/1.1", RequestLine, "GET /x?mrn={hidden}&page=2 HTTP/1.1"},
		{`field name`, "patient%5Bname%5D=Jane&hostname=web", Query, "patient%5Bname%5D={hidden}&hostname=web"},
		{`field name`, "hostname=web filename: a.txt", Text, "hostname=web filename: a.txt"},
		{`field sid`, "a=1; sid=abc; b=2", Text, "a=1; sid={hidden}; b=2"},
		// addresses
		{`addresses`, "203.0.113.7", Addr, ip},
		{`addresses`, "203.0.113.7:443, 10.0.0.1", Addr, ip + ":443, 10.0.0.1"},
		{`addresses`, "::ffff:203.0.113.7", Addr, ip},
		{`addresses`, "from 203.0.113.7 to 100.64.3.4", Text, "from " + ip + " to 100.64.3.4"},
		{`addresses`, "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36", Agent, "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36"},
		{`addresses`, "${jndi:ldap://203.0.113.7:1389/a} x/203.0.113.7 (+http://203.0.113.7/bot)", Agent, "${jndi:ldap://" + ip + ":1389/a} x/203.0.113.7 (+http://" + ip + "/bot)"},
		{`addresses`, `{"ip":"203.0.113.7","v":"1.2.3"}`, JSON, `{"ip":"` + ip + `","v":"1.2.3"}`},
		{`addresses`, "ec2-203-0-113-7.compute-1.amazonaws.com", Word, ip + ".compute-1.amazonaws.com"},
		{`addresses`, "http://203.0.113.7/a?ip=203.0.113.7", URL, "http://" + ip + "/a?ip=" + ip},
		{`/patients/*`, "203.0.113.7", Addr, "203.0.113.7"},
		// query strings
		{`/search?*`, "https://x.example/search?name=Jane#top", URL, "https://x.example/search?{hidden}#top"},
		{`/search?*`, "/other?name=Jane", URL, "/other?name=Jane"},
		{`/search?name&dob`, "/Search?Name=Jane&page=2&dob=1971", URL, "/Search?Name={hidden}&page=2&dob={hidden}"},
		{`/search?name`, "/a?next=%2Fsearch%3Fname%3DJane", URL, "/a?next=/search?name={hidden}"},
		{`/*?name`, "/?name=Jane", URL, "/?name={hidden}"},
		{`/**/find?name`, "/api/v2/find?name=Jane&x=1", URL, "/api/v2/find?name={hidden}&x=1"},
		{`/search?*`, "got GET https://x.example/search?name=Jane, 200", Text, "got GET https://x.example/search?{hidden}, 200"},
		{`/search?*`, "GET /search?name=Jane HTTP/1.1", RequestLine, "GET /search?{hidden} HTTP/1.1"},
		{`/files/*?token`, "GET /bucket/files/a?token=x&v=1 HTTP/1.1", RequestLine, "GET /bucket/files/a?token={hidden}&v=1 HTTP/1.1"},
	} {
		r := rulesOf(t, c.rules)
		row := ""
		if c.kind == URL || c.kind == Path {
			row = r.Row("GET", c.in)
		}
		got := r.Value(c.kind, row, c.in)
		if got != c.want {
			t.Errorf("%s on %q:\n got %s\nwant %s", c.rules, c.in, got, c.want)
		}
		if again := r.Value(c.kind, "", got); again != got && !strings.HasPrefix(c.rules, "field") {
			t.Errorf("%s on %q, twice: %s", c.rules, got, again)
		}
	}
}

// The query string is in a column of its own in some logs.
func TestQueryRow(t *testing.T) {
	r := rulesOf(t, "/search?name", "/find?*", "/patients/*", "/search/old?dob")
	for _, c := range [][3]string{
		{"/search", "name=Jane&page=2", "name={hidden}&page=2"}, {"/find/x", "Jane", "{hidden}"}, {"/patients/1", "a=1", "{hidden}"},
		{"/health", "name=Jane", "name=Jane"}, {"/search/old", "name=Jane&dob=1&x=1", "name={hidden}&dob={hidden}&x=1"}, {"/search", "-", "-"},
	} {
		row := r.Row("GET", c[0])
		if got := r.Value(Query, row, c[1]); got != c[2] {
			t.Errorf("%s?%s (row %q): %s", c[0], c[1], row, got)
		}
		if got := r.Value(URL, row, c[0]); strings.HasPrefix(row, "?") && got != c[0] {
			t.Errorf("%s reads as %s", c[0], got)
		}
	}
	// A request with only its query string hidden is not a hidden one.
	if got := r.Value(Rest, r.Row("GET", "/search"), "k=v"); got != "k=v" {
		t.Error(got)
	}
	if r.Hides("GET", "/search") || !r.Hides("GET", "/patients/1") {
		t.Error("Hides")
	}
	if got := r.Label("/search"); got != "" {
		t.Error(got)
	}
	if got := rulesOf(t, `text MRN-\d+`).Label("/files/MRN-1.pdf"); got != "/files/{hidden}.pdf" {
		t.Error(got)
	}
}

func TestHeaderField(t *testing.T) {
	r := rulesOf(t, `text MRN-\d+`, "field x-patient cookie", "addresses", "/search?*")
	for _, c := range [][3]string{
		{"X-Patient", "Jane", Hidden}, {"Cookie", "a=b", Hidden}, {"User-Agent", "curl/1 MRN-2", "curl/1 {hidden}"},
		{"Referer", "https://x.example/search?q=1", "https://x.example/search?{hidden}"}, {"Host", "MRN-2.example", "{hidden}.example"},
		{"X-Other", "10.0.0.1", "10.0.0.1"},
	} {
		if got := r.Header("?*", c[0], c[1]); got != c[2] {
			t.Errorf("%s: %s: %s", c[0], c[1], got)
		}
		if got := r.Field("", c[0], c[1]); got != c[2] && c[0] != "Referer" {
			t.Errorf("field %s: %s: %s", c[0], c[1], got)
		}
	}
	if got := r.Error(`could not read "/x MRN-55"`); strings.Contains(got, "55") {
		t.Error(got)
	}
}

func TestSuggestQuery(t *testing.T) {
	for in, want := range map[string]string{"/search": "/search?*", "/api/search": "/api/*?*", "/patients/123/notes": "/patients/*?*", "/12345": "", "/": ""} {
		if got := SuggestQuery(in); got != want || got != "" && CheckPattern(got) != nil {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// With strict, text that is in no path is hidden as it is without.
func TestStrictLoose(t *testing.T) {
	rs, err := routes.Parse([]byte("/health\n"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse([]byte("strict\ntext MRN-\\d+\nfield who"), rs)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Value(Text, "", "GET /x/1 by MRN-7, who=Jane, /health"); got != "GET /{hidden} by {hidden}, who={hidden}, /health" {
		t.Error(got)
	}
}

// Long lines take time in step with their length, whatever is in them.
func TestLooseLong(t *testing.T) {
	r := rulesOf(t, `text MRN-\d+`, "text {email}", "text {name}", "text {phone}", "field patient_name", "addresses", "/find?*", "/patients/*", "/**/x/*")
	for _, unit := range []string{"a:", "patient_name=", "patient name: ", `patient_name="`, "((((", `\\"`, "%25", "%41 ", "a=b&", "1:2:3:", "1.2.3.4.", "Aa Bb ", "a@b.", "555-", `{"a":`, `[`, "/x/a", " patient_name:{", "?a=", "{hidden}", "ip-1-2-3-4"} {
		s := strings.Repeat(unit, 256<<10/len(unit))
		for _, k := range []Kind{Text, Query, URL, Agent, JSON, Unparsed, Addr} {
			start := time.Now()
			r.Value(k, "", s)
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("%q as %d: %s", unit, k, d)
			} else if testing.Verbose() && d > 300*time.Millisecond {
				t.Logf("%q as %d: %s", unit, k, d)
			}
		}
	}
}

const looseMark = "zq7mark"

// FuzzLoose: however a marker is put under a name or in text that is to be
// hidden, it isn't in what comes out, and JSON stays JSON.
func FuzzLoose(f *testing.F) {
	r := rulesOf(f, `text `+looseMark, "field secret_name", "addresses", "/find?*")
	for _, s := range []string{`{"a":"b"}`, `x=1&y=2`, `GET /find?x=1 HTTP/1.1`, `{"secret_name":[1,{"a":2}]} `, `a "b\"c" %41%2541 \u0041`, "{hidden}{", `\\"secretName\\":`} {
		f.Add(s, s, uint8(3))
	}
	f.Fuzz(func(t *testing.T, a, b string, k uint8) {
		kind := Kind(int(k) % int(Data+1))
		in := a + looseMark + b
		for _, s := range []string{in, a + " secret_name=" + "other " + b, a + strings.ReplaceAll(looseMark, "m", "%6d") + b} {
			out := r.Value(kind, "", s)
			if kind != Addr && strings.Contains(strings.ToLower(out), looseMark) {
				t.Fatalf("kind %d: %q\n reads as %q", kind, s, out)
			}
			if again := r.Value(kind, "", out); kind != Addr && strings.Contains(again, looseMark) {
				t.Fatalf("twice: %q", again)
			}
		}
		// As a value in JSON, and under a name.
		q, _ := json.Marshal(map[string]any{a: in, "secret_name": b + "Jane77", "n": []any{b, 1.5, in}})
		for _, kind := range []Kind{JSON, Message, Data, Text} {
			out := r.Value(kind, "", string(q))
			if !json.Valid([]byte(out)) {
				t.Fatalf("kind %d: %s\n is no longer JSON: %s", kind, q, out)
			}
			if strings.Contains(out, looseMark) || !strings.Contains(a+b, "Jane77") && strings.Contains(out, "Jane77") {
				t.Fatalf("kind %d: %s\n reads as %s", kind, q, out)
			}
		}
	})
}
