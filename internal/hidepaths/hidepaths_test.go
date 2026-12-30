package hidepaths

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/routes"
)

func rules(t testing.TB, s string) *Rules {
	t.Helper()
	r, err := Parse([]byte(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func strict(t testing.TB, s, rs string) *Rules {
	t.Helper()
	set, err := routes.Parse([]byte(rs))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse([]byte("strict\n"+s), set)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLabel(t *testing.T) {
	r := rules(t, `# comment
/patients/*   # and beneath
/orgs/{org}/members/{id}
/reports/smith-family
/Files/scan-{id}.pdf
/**/ssn/*
`)
	for in, want := range map[string]string{
		// The path itself says nothing; its query string is hidden all the same.
		"/patients":                       "/patients",
		"/patients/":                      "/patients",
		"/patients/123":                   "/patients/{hidden}",
		"/patients/123/notes/psych?x=1#f": "/patients/{hidden}",
		"https://app.example.com:443/patients/123":  "/patients/{hidden}",
		"http://[::1]:80/patients/123":              "/patients/{hidden}",
		"/PATIENTS/123":                             "/patients/{hidden}",
		"//patients//123":                           "/patients/{hidden}",
		"/./patients/./123":                         "/patients/{hidden}",
		"/%70atients/123":                           "/patients/{hidden}",
		"/%2570atients/123":                         "/patients/{hidden}",
		"/patients%2F123":                           "/patients/{hidden}",
		"/patients%252F123":                         "/patients/{hidden}",
		`/patients\123`:                             "/patients/{hidden}",
		`/patients\x2f123`:                          "/patients/{hidden}",
		"/patients%5C123":                           "/patients/{hidden}",
		"/patients/123/../456":                      "/patients/{hidden}",
		"/health/../patients/123":                   "/patients/{hidden}",
		"/patients/123/../../health":                "/patients/{hidden}",
		"/patients;jsessionid=9/123":                "/patients/{hidden}",
		"/patients;name=smith":                      "/patients/{hidden}",
		"/Patients('123')":                          "/patients/{hidden}",
		"/patients(123)/notes":                      "/patients/{hidden}",
		"/patients%3Fname=smith":                    "/patients/{hidden}",
		"/patients&name=smith":                      "/patients/{hidden}",
		"/fetch/https://app.example.com/patients/1": "/patients/{hidden}",
		"/fetch/https%3A%2F%2Fapp%2Fpatients%2F1":   "/patients/{hidden}",
		"patients/123/scan.pdf":                     "/patients/{hidden}",
		"/patientsx/123":                            "",
		"/patients-list":                            "",
		"/api/patients/123":                         "",
		"/health":                                   "",
		"/":                                         "",
		"":                                          "",
		"*":                                         "",
		"/orgs/acme/members/bob":                    "/orgs/{hidden}/members/{hidden}",
		"/orgs/acme/members/bob/x/y":                "/orgs/{hidden}/members/{hidden}",
		"/orgs/acme/members":                        "",
		"/orgs/acme":                                "",
		"/orgs/acme/members('bob')":                 "/orgs/{hidden}/members/{hidden}",
		"/reports/smith-family":                     "/reports/{hidden}",
		"/reports/Smith-Family/2026":                "/reports/{hidden}",
		"/reports/other":                            "",
		"/files/scan-123.pdf":                       "/Files/{hidden}",
		"/files/SCAN-a%20b.PDF?download=1":          "/Files/{hidden}",
		"/files/scan-123.pdf;v=2":                   "/Files/{hidden}",
		"/files/other.pdf":                          "",
		"/ssn/123-45-6789":                          "/ssn/{hidden}",
		"/api/v1/ssn/123-45-6789":                   "/api/v1/ssn/{hidden}",
		"/a%20b/ssn/1":                              "/a_b/ssn/{hidden}",
		// Encoded over and over: nobody sends it, so nothing of it is shown.
		"/x%25252525252570": "/{hidden}",
	} {
		if got := r.Label(in); got != want {
			t.Errorf("Label(%q) = %q, want %q", in, got, want)
		}
	}
}

// Two rules for one path hide what either does.
func TestLabelMerged(t *testing.T) {
	r := rules(t, "/a/{x}/b/{id}\n/{who}/x/b/*\n/a/x/c")
	for in, want := range map[string]string{
		"/a/x/b/1":   "/{hidden}/{hidden}/b/{hidden}",
		"/a/y/b/1":   "/a/{hidden}/b/{hidden}",
		"/q/x/b/1/2": "/{hidden}/x/b/{hidden}",
		"/a/x/c":     "/a/x/{hidden}",
	} {
		if got := r.Label(in); got != want {
			t.Errorf("Label(%q) = %q, want %q", in, got, want)
		}
	}
	every := rules(t, "/*")
	for in, want := range map[string]string{"/": "", "/x": "/{hidden}", "/x/y?z": "/{hidden}"} {
		if got := every.Label(in); got != want {
			t.Errorf("/*: Label(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStrict(t *testing.T) {
	r := strict(t, "/users/{id}/ssn/*", "/users/{id}/orders\n/users/{id}/ssn/{n}\n/static/*\n/health")
	for in, want := range map[string]string{
		"/users/john/orders?q=x": "/users/{id}/orders",
		"/users/john/orders/":    "/users/{id}/orders",
		"/users/john":            "/{hidden}",
		"/USERS/john/orders":     "/{hidden}",
		"/users/john/ssn/123":    "/users/{hidden}/ssn/{hidden}",
		"/static/js/app.js":      "/static/*",
		"/health":                "/health",
		"/healthy":               "/{hidden}",
		"/":                      "/",
		"*":                      "*",
		"https://h/x":            "/{hidden}",
		"https://h":              "/",
		"smith/scan.pdf":         "/{hidden}",
	} {
		if got := r.Label(in); got != want {
			t.Errorf("Label(%q) = %q, want %q", in, got, want)
		}
	}
	if got := r.Row("GET"); got != "/{hidden}" {
		t.Errorf("a request with no path: %q", got)
	}
}

func TestValues(t *testing.T) {
	r := rules(t, "/patients/*\n/{org}/members/{id}")
	const row = "/patients/{hidden}"
	for _, c := range []struct {
		k            Kind
		row, in, out string
	}{
		{URL, row, "https://h:443/patients/12?name=smith#x", "https://h:443/patients/{hidden}"},
		{URL, row, "/patients/John Smith", "/patients/{hidden}"},
		{URL, row, "https://bob:pw@h/patients/12", "https://h/patients/{hidden}"},
		{URL, "", "https://h/search?q=a+b&page=2", "https://h/search?q=a+b&page=2"},
		{URL, "", "/login?next=/patients/12&x=1", "/login?next=/patients/{hidden}&x=1"},
		{URL, "", "/login?next=%2Fpatients%2FJohn%20Smith&x=1", "/login?next=/patients/{hidden}&x=1"},
		{URL, "", "/login?next=%252Fpatients%252FJohn%2520Smith", "/login?next=/patients/{hidden}"},
		{URL, "", "/login?next=patients/John+Smith", "/login?next=patients/{hidden}"},
		{URL, "", "/login?/patients/12=x", "/login?{hidden}"},
		{URL, "", "/login?a=/patients&b=/12", "/login?a=/patients&b=/12"},
		{URL, "", "/app#/patients/12", "/app#/patients/{hidden}"},
		{URL, row, "https://h/x", "https://h/patients/{hidden}"},
		{Path, row, "/patients/12", "/patients/{hidden}"},
		{Path, row, "patients/12/a.pdf", "patients/{hidden}"},
		{Path, row, "/other", "/patients/{hidden}"},
		{Path, "", "/other", "/other"},
		{Path, "", "-", "-"},
		{Query, row, "name=smith", "{hidden}"},
		{Query, "", "a=1&next=/patients/1", "a=1&next=/patients/{hidden}"},
		{Query, "", "prefix=patients%2F12&delimiter=%2F", "prefix=patients/{hidden}&delimiter=%2F"},
		{Link, "", "https://h/patients/12?x", "https://h/patients/{hidden}"},
		{Link, "", "https://h/search?q=1", "https://h/search?q=1"},
		{Link, row, "https://h/search?q=smith", "https://h/{hidden}"},
		{Link, row, "https://h/", "https://h/"},
		{Link, row, "https://h", "https://h"},
		{Link, row, "smith", "{hidden}"},
		{Link, "", "h.example.com/patients/12", "h.example.com/patients/{hidden}"},
		{RequestLine, "", "GET /bucket/patients/12 HTTP/1.1", "GET /patients/{hidden} HTTP/1.1"},
		{RequestLine, row, "GET /bucket/patients/John Smith?versionId=1 HTTP/1.1", "GET /patients/{hidden} HTTP/1.1"},
		{RequestLine, "", "GET /bucket?prefix=patients/12&x=1 HTTP/1.1", "GET /bucket?prefix=patients/{hidden}&x=1 HTTP/1.1"},
		{RequestLine, "", "GET /bucket/assets/a.js HTTP/1.1", "GET /bucket/assets/a.js HTTP/1.1"},
		{RequestLine, row, "nonsense", "{hidden}"},
		// GET /patients/John Smith HTTP/1.1, split at its spaces.
		{Protocol, row, "Smith", "{hidden}"},
		{Protocol, row, "HTTP/1.1", "HTTP/1.1"},
		{Protocol, "", "odd", "odd"},
		{Method, row, "GET", "GET"},
		{Method, row, "/patients/John", "{hidden}"},
		{Method, "", "/patients/John", "/patients/{hidden}"},
		{Rest, row, "anything", "{hidden}"},
		{Rest, "", `rt=0.1 up=/patients/12`, `rt=0.1 up=/patients/{hidden}`},
		{Agent, "", "Mozilla/5.0 (X11) Safari/537.36", "Mozilla/5.0 (X11) Safari/537.36"},
		{Unparsed, "", `1.2.3.4 "GET /patients/John Smith HTTP/1.1" 200`, `1.2.3.4 "GET /patients/{hidden} {hidden}`},
		{Unparsed, "", `1.2.3.4 "GET /health HTTP/1.1" 200`, `1.2.3.4 "GET /health HTTP/1.1" 200`},
	} {
		if got := r.Value(c.k, c.row, c.in); got != c.out {
			t.Errorf("Value(%d, %q, %q)\n got %q\nwant %q", c.k, c.row, c.in, got, c.out)
		}
	}
}

func TestText(t *testing.T) {
	r := rules(t, "/patients/*\n/{org}/members/{id}")
	for in, want := range map[string]string{
		"GET /patients/12 200 3ms":                      "GET /patients/{hidden} 200 3ms",
		"GET /patients/12, then":                        "GET /patients/{hidden}, then",
		"GET /api/v2/patients/12?x=/y":                  "GET /api/v2/patients/{hidden}",
		"see https://h.example.com/patients/12/a.":      "see https://h.example.com/patients/{hidden}.",
		`{"path":"/patients/12","ms":3}`:                `{"path":"/patients/{hidden}","ms":3}`,
		`{\"path\":\"/patients/12\",\"ms\":3}`:          `{\"path\":\"/patients/{hidden}\",\"ms\":3}`,
		`{"path":"\/patients\/12"}`:                     `{"path":"/patients/{hidden}"}`,
		"u=%2Fpatients%2FJohn%20Smith ok":               "u=/patients/{hidden} ok",
		"key='/patients/o'brien' x":                     "key='/patients/{hidden}' x",
		"'/patients/12' x":                              "'/patients/{hidden}' x",
		"arn:aws:s3:::records/patients/12/a.pdf denied": "arn:aws:s3:::records/patients/{hidden} denied",
		"patients/12/a.pdf":                             "patients/{hidden}",
		"the patients list, 3 patients. /patients":      "the patients list, 3 patients. /patients",
		"/patients?name=smith":                          "/patients",
		"/acme/members/bob":                             "/{hidden}/members/{hidden}",
		"https://h/acme/members/bob":                    "https://h/{hidden}/members/{hidden}",
		"text/html 12/25/2026 a/b/c":                    "text/html 12/25/2026 a/b/c",
		"/patients/{hidden}":                            "/patients/{hidden}",
		"at /patients/{hidden}, x":                      "at /patients/{hidden}, x",
		"route /patients/{id}":                          "route /patients/{hidden}",
		"no slash at all":                               "no slash at all",
		"x\u00a0/patients/12\u00a0y":                    "x\u00a0/patients/{hidden}\u00a0y",
		"100% /x 50%":                                   "100% /x 50%",
	} {
		got := r.Value(Text, "", in)
		if got != want {
			t.Errorf("text %q\n got %q\nwant %q", in, got, want)
		}
		if again := r.Value(Text, "", got); again != got {
			t.Errorf("text %q changes when hidden again: %q", got, again)
		}
	}
	s := strict(t, "", "/users/{id}/orders\n/health")
	for in, want := range map[string]string{
		"GET /users/bob/orders 200":       "GET /users/{id}/orders 200",
		"GET /users/bob 200":              "GET /{hidden} 200",
		"GET /health, ok":                 "GET /health, ok",
		"at (/var/task/index.js:10:5)":    "at (/{hidden})",
		"h.example.com/bob/x is up":       "h.example.com/{hidden} is up",
		"https://h/bob?x=1 is up":         "https://h/{hidden} is up",
		"10.0.0.5:8080/bob x":             "10.0.0.5:8080/{hidden} x",
		"10.0.0.0/16 text/html 1.5/2":     "10.0.0.0/16 text/html 1.5/2",
		"path=/bob,a=1":                   "path=/{hidden}",
		"arn:aws:s3:::records/bob.pdf no": "arn:aws:s3:::records/{hidden} no",
		"arn:aws:iam::1:role/web":         "arn:aws:iam::1:role/web",
	} {
		if got := s.Value(Text, "", in); got != want {
			t.Errorf("strict text %q\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestJSON(t *testing.T) {
	r := rules(t, "/patients/*")
	const row = "/patients/{hidden}"
	for _, c := range []struct {
		k            Kind
		row, in, out string
	}{
		{JSON, row, `{"status": 200, "requestId":"r-1","path":"/patients/12","myPath":"12","q":{"n":["smith",7]},"x":"-"}`,
			`{"status": 200, "requestId":"r-1","path":"{hidden}","myPath":"{hidden}","q":{"n":["{hidden}",7]},"x":"-"}`},
		{JSON, "", `{"a":1.50,"ref":"https:\/\/h\/patients\/12","ua":"a/b"}`, `{"a":1.50,"ref":"https://h/patients/{hidden}","ua":"a/b"}`},
		{JSON, "", `{"/patients/12":1}`, `{"/patients/{hidden}":1}`},
		{JSON, "", `{"a":"un`, `"{hidden}"`},
		{JSON, "", `/patients/12`, `"{hidden}"`},
		{JSON, "", `[]`, `[]`},
		{Message, "", `{"msg":"GET /patients/12","n":1}`, `{"msg":"GET /patients/{hidden}","n":1}`},
		{Call, "", `{"bucketName":"b","key":"patients/12/scan.pdf","arn":"arn:aws:iam::1:role/x"}`, `{"bucketName":"b","key":"patients/{hidden}","arn":"arn:aws:iam::1:role/x"}`},
		{Call, "", `not authorized on arn:aws:s3:::b/patients/12/scan.pdf`, `not authorized on arn:aws:s3:::b/patients/{hidden}`},
	} {
		got := r.Value(c.k, c.row, c.in)
		if got != c.out {
			t.Errorf("Value(%d, %q, %s)\n got %s\nwant %s", c.k, c.row, c.in, got, c.out)
		}
		if got != Hidden && !json.Valid([]byte(got)) && json.Valid([]byte(c.in)) {
			t.Errorf("not JSON any more: %s", got)
		}
	}
	s := strict(t, "", "/health")
	for in, want := range map[string]string{
		`{"key":"bob/scan.pdf","logGroupName":"/aws/lambda/x","url":"https://h/bob"}`: `{"key":"{hidden}","logGroupName":"/aws/lambda/x","url":"https://h/{hidden}"}`,
	} {
		if got := s.Value(Call, "", in); got != want {
			t.Errorf("strict call %s\n got %s\nwant %s", in, got, want)
		}
	}
	if got := s.Value(Message, "", `{"query":"name=bob","path":"bob","msg":"at /bob"}`); got != `{"query":"{hidden}","path":"{hidden}","msg":"at /{hidden}"}` {
		t.Errorf("strict message: %s", got)
	}
	if got := s.Value(Unparsed, "", "bob"); got != Hidden {
		t.Errorf("strict unparsed: %s", got)
	}
}

func TestRow(t *testing.T) {
	r := rules(t, "/patients/*")
	for _, c := range []struct {
		meth string
		urls []string
		want string
	}{
		{"GET", []string{"/x", "https://h/patients/1"}, "/patients/{hidden}"},
		{"GET", []string{"", "-"}, ""},
		{"/patients/JOHN", []string{"SMITH"}, "/patients/{hidden}"},
		{"GET", []string{"/x"}, ""},
	} {
		if got := r.Row(c.meth, c.urls...); got != c.want {
			t.Errorf("Row(%q, %q) = %q, want %q", c.meth, c.urls, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	for _, bad := range []string{"patients/*", "/", "/a b", "/a?x=1", "/a#b", "/a/**/b", "/a*", "/a/{b", "/a/%2F", "/" + strings.Repeat("a", 2000), "strict", "/a\xff"} {
		if r, err := Parse([]byte(bad), nil); err == nil {
			t.Errorf("%q was read as %v", bad, r.List())
		}
	}
	r := rules(t, "\uFEFF/a/*\r\n\r\n# x\n/A/*\n/b/{x}\n/b/{y}\n")
	if r.Len() != 2 {
		t.Errorf("rules: %v", r.List())
	}
	if l := r.List(); l[1].Shown != "/b/{hidden}" || l[1].Line != 5 || l[1].Pattern != "/b/{x}" {
		t.Errorf("listed: %+v", l)
	}
	same := rules(t, "/b/{z}\n/a/*")
	if same.Signature() != r.Signature() || r.Signature() == "" {
		t.Error("rules that hide the same have different signatures")
	}
	for _, other := range []string{"/a/*", "/a/*\n/b/{x}/c", "/a/*\n/b/*", "/a/*\n/b/x"} {
		if rules(t, other).Signature() == r.Signature() {
			t.Errorf("%q has the same signature", other)
		}
	}
	none := rules(t, "# nothing\n")
	if none.Active() || none.Signature() != "" || none.Label("/a") != "" || none.Value(Text, "", "/a") != "/a" {
		t.Error("an empty file hides something")
	}
	var nilRules *Rules
	if nilRules.Active() || nilRules.Label("/a") != "" || nilRules.Value(Path, "", "/a") != "/a" || nilRules.Row("", "/a") != "" {
		t.Error("nil rules hide something")
	}
	if a, b := strict(t, "", "/a"), strict(t, "", "/b"); a.Signature() == b.Signature() {
		t.Error("strict doesn't change with the routes")
	}
}

func TestSuggest(t *testing.T) {
	for in, want := range map[string]string{
		"/patients/{n}":                 "/patients/*",
		"/patients/123/notes":           "/patients/* /patients/{id}/notes",
		"/api/v2/patients/{uuid}/notes": "/api/v2/patients/* /api/v2/patients/{id}/notes /api/v2/* /api/*",
		"/patients/john-smith":          "/patients/*",
		"/john-smith":                   "", // SuggestNames has names
		"/clinics/John_Smith/scans":     "/clinics/* /clinics/{id}/scans",
		"/12345":                        "",
		"/12345/notes":                  "/{id}/notes",
		"/patients/John%20Smith":        "/patients/*",
		"/":                             "",
	} {
		got := Suggest(in)
		if strings.Join(got, " ") != want {
			t.Errorf("Suggest(%q) = %q, want %q", in, got, want)
		}
		for _, p := range got {
			if rules(t, p).Label(strings.NewReplacer("{n}", "7", "{uuid}", "x-1").Replace(in)) == "" {
				t.Errorf("Suggest(%q): %s doesn't hide it", in, p)
			}
		}
	}
}

// However a path is written, what a rule hides of it never comes back.
func FuzzHide(f *testing.F) {
	for _, s := range []string{"/", "%2F", `\/`, "?a=", " ", "'", ";", "/../", "//", "%25", "\x00", `"`, "://h/"} {
		f.Add(s, s, 0)
	}
	r, err := Parse([]byte("/patients/*\n/**/ssn/{n}\n/{org}/members/{id}"), nil)
	if err != nil {
		f.Fatal(err)
	}
	const secret = "zq7secret"
	f.Fuzz(func(t *testing.T, before, after string, k int) {
		if len(before)+len(after) > 200 || strings.Contains(before+after, secret) {
			return
		}
		for _, p := range []string{"/patients/" + secret + after, "/patients/" + before + "/" + secret, "https://h/patients/" + secret + after} {
			row := r.Row("GET", p)
			if row == "" {
				// The rest of the path starts with a ? or #: it is a query.
				if u := split(p); !strings.Contains(u.path, secret) {
					continue
				}
				t.Fatalf("%q isn't hidden", p)
			}
			for kind := Path; kind <= Unparsed; kind++ {
				if slices.Contains([]Kind{Text, Agent, Message, Call, Finding, Said, Refused, Unparsed}, kind) {
					continue
				}
				if got := r.Value(kind, row, p); strings.Contains(got, secret) {
					t.Fatalf("kind %d of %q: %q", kind, p, got)
				}
			}
		}
		// In text, a path without spaces or quotes in it.
		if strings.ContainsAny(before+after, " \t\r\n\"<>`'?#\x00") {
			return
		}
		for _, s := range []string{"x /patients/" + secret + after + " y", "GET https://h/patients/" + secret + " 200"} {
			for _, kind := range []Kind{Text, Message, Call, Finding, Said, Refused, Unparsed} {
				if got := r.Value(kind, "", s); strings.Contains(got, secret) {
					t.Fatalf("text kind %d of %q: %q", kind, s, got)
				}
			}
		}
	})
}

func BenchmarkRow(b *testing.B) {
	r := rules(b, "/patients/*\n/orgs/{org}/members/{id}\n/reports/*")
	for b.Loop() {
		r.Row("GET", "https://shop.example.com:443/api/items/42?q=shoes&page=2")
	}
}

func BenchmarkAgent(b *testing.B) {
	r := rules(b, "/patients/*\n/orgs/{org}/members/{id}\n/reports/*")
	for b.Loop() {
		r.Value(Agent, "", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36")
	}
}
