package hidepaths

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func lines(found []Found) []string {
	out := []string{}
	for _, f := range found {
		p := f.Line()
		l := p.Line
		if !p.Sure {
			l += " ?"
		}
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}

// Each value, and what is found in it: the line's start, with a ? at the
// end for one that isn't sure. What a line is found for, it hides.
func TestFind(t *testing.T) {
	const strict = "strict messages ?"
	for _, c := range []struct {
		kind    Kind
		col, in string
		want    []string
	}{
		// By their look.
		{Said, "message", "mail to zelda.quimby@example.org bounced", []string{"text {email}", strict}},
		{Text, "x", "npm install lodash@4.17.21, logo@2x.png, git@github.com:a/b, root@ip-10-0-0-1.ec2.internal", nil},
		{Said, "message", "ssn 219-09-9999 on file", []string{"text {ssn}", strict}},
		{Text, "x", "000-12-3456 666-12-3456 900-12-3456 a-219-09-9999 219-09-9999-1 219-09-99991", nil},
		{Text, "x", "call (617) 555-0142", []string{"text {phone}"}},
		{Text, "x", "call 617-555-0142.", []string{"text {phone}"}},
		{Text, "x", "call +16175550142", []string{"text {phone}"}},
		{Text, "x", "took 617 555 0142 us, 10.217.555.0142, 1734567890123, 217-555-0142-9, i-617-555-0142", nil},
		{Agent, "user_agent", "Bot/1.0 (+mailto:zelda@example.org; Zelda Quimby)", nil},
		{Agent, "user_agent", "Charts/2.1 (MRN 4471829)", []string{`text \bMRN`}},
		// After a word.
		{Text, "x", "born 03/11/1971", []string{`text \b(?:dob`}},
		{Text, "x", "Date of birth: March 11, 1971", []string{`text \b(?:dob`}},
		{Text, "x", "Date of birth: 1971-03-11", []string{"field date_of_birth"}},
		{Text, "x", "date of birth March 11, 1971", []string{`text \b(?:dob`}},
		{Text, "x", "updated 2026-12-01, date 2026-12-01", nil},
		{Text, "x", "saved chart for patient Zelda Quimby", []string{"names", `text \b(?:patient`}},
		{Text, "x", "saved chart for patient Zelda Qorbin", []string{`text \b(?:patient`}},
		{Text, "x", "seen by Dr. Tuttle", []string{`text \b(?-i:Mrs?`}},
		{Text, "x", "took 35 ms Connection closed, the Patient Portal Service is up", nil},
		{Text, "x", "opened MRN 4471829", []string{`text \bMRN`}},
		{Text, "x", "opened mrn number is AB-4471829", []string{`text \bMRN`}},
		{Text, "x", "opened MRN-4471829", []string{`text \bMRN`}},
		{Text, "x", "PATH1234 patch12345 pattern 12345 patient 1.5", nil},
		{Text, "x", "account 123456789012 is in use", nil},
		{Text, "x", "claim 8840217 denied", []string{`text \bclaim ?`}},
		// Under a name.
		{Text, "x", `mrn=4471829 user=root status=ok`, []string{"field mrn"}},
		{Text, "x", `Patient name: Zelda Quimby, status: ok`, []string{"field patient_name"}},
		{Text, "x", `name="Zelda Quimby" port=8080`, []string{"field name ?"}},
		{Text, "x", `name=checkout-service user=postgres name="Load Balancer" phone=null first_name=- dob={hidden}`, nil},
		{Text, "x", `phone=617-555-0142 fax=6175550142`, []string{"field fax", "text {phone}"}},
		{Message, "fields", `{"level":"info","patient":{"id":5512,"name":"Zelda Quimby"},"msg":"saved"}`, []string{"field patient", strict}},
		{Message, "fields", `{"mrn":4471829,"dateOfBirth":"1971-03-11","name":"checkout","note":"{\"lastName\":\"Quimby\"}"}`, []string{"field date_of_birth", "field last_name", "field mrn", strict}},
		{JSON, "record", `{"patient":{},"userName":"zquimby","address":"10.0.0.1:443","zip":"02139"}`, []string{"field username ?", "field zip ?"}},
		{JSON, "record", `{"address":"12 Elm Street","name":"Order","user":"admin"}`, []string{"field address ?"}},
		{Word, "remote_user", "zquimby", []string{"field remote_user ?"}},
		{Word, "remote_user", "admin", nil},
		{Word, "remote_user", "zelda@example.org", []string{"text {email}"}},
		// In URLs.
		{URL, "url", "https://h.example/api/patients/5512?tab=1", []string{"/**/patients/*"}},
		{URL, "url", "/patients/search?q=quimby", []string{"/*?q ?"}},
		{URL, "url", "/patients/search?q=recent", nil},
		{URL, "url", "/patients/zelda-quimby/chart", []string{"/**/patients/*", "names"}},
		{URL, "url", "/medical-records/5512", []string{"/**/medical-records/*"}},
		{URL, "url", "/users/5512/orders", []string{"/**/users/* ?"}},
		{URL, "url", "/users/{id}/orders", nil},
		{URL, "url", "/find?name=Zelda+Quimby&dob=1971-03-11", []string{"field dob", "field name ?"}},
		{URL, "url", "/find?who=zelda%40example.org", []string{"text {email}"}},
		{URL, "url", "/mrn/4471829", []string{`text \bMRN`}},
		{Path, "key", "exports/patients/5512.pdf", []string{"/**/patients/*"}},
		{RequestLine, "request_uri", "GET /patients/5512 HTTP/1.1", []string{"/**/patients/*"}},
		{Query, "query", "patient[dob]=1971-03-11", []string{"field patient_dob"}},
		{Said, "message", "GET /patients/5512 200", []string{"/**/patients/*", strict}},
		{Unparsed, "line", `1.2.3.4 - - "GET /patients/5512?mrn=88213 HTTP/1.1" 200`, []string{"/**/patients/*", "field mrn"}},
		// The names of files.
		{URL, "url", "/api/clinic/77/Documents/Zelda_Quimby_Monitoring%20Log%2012_17-24.pdf?v=1", []string{"files"}},
		{URL, "url", "/api/patients/5512/documents/quimby-overnight.edf", []string{"/**/patients/*", "files"}},
		{URL, "url", "/exports/4471829.pdf", []string{"files"}},
		{URL, "url", "/exports/Grant_Report.docx", []string{"files"}},
		{URL, "url", "/uploads/ZeldaQuimby", []string{"files"}},
		{URL, "url", "/x/Zelda%20Quimby%20EEG", []string{"files"}},
		{URL, "url", "/photos/Zelda_Quimby.jpg", []string{"files"}},
		{URL, "url", "/download?file=Zelda+Quimby.pdf&page=2", []string{"files"}},
		{Link, "referrer", "https://h.example/Documents/Zelda%2520Quimby.pdf", []string{"files"}},
		{Path, "key", "scans/zelda quimby/1.dcm", []string{"files"}},
		{Said, "message", "Failed to open Zelda Quimby EEG.pdf: denied", []string{"files", strict}},
		{Said, "message", "GET /uploads/Zelda%20Quimby.docx 500", []string{"files", strict}},
		{Message, "fields", `{"key":"Documents/Zelda Quimby.pdf","size":3}`, []string{"files", strict}},
		{Unparsed, "line", `x "PUT /Documents/Zelda%20Quimby.pdf HTTP/1.1" 200`, []string{"files"}},
		{URL, "url", "/files/user-guide.pdf", nil},
		{URL, "url", "/exports/report-20261217.csv", nil},
		{URL, "url", "/shop/acme-widget.png", nil},
		{URL, "url", "/static/js/app.4f3a9c21.js", nil},
		{Said, "message", "loading beans from [applicationContext.xml]", nil},
		// People's names.
		{URL, "url", "/clinics/77/Zelda_Quimby/3", []string{"names"}},
		{URL, "url", "/clinics/77/quimby-zelda/3", []string{"names"}},
		{URL, "url", "/clinics/77/ZeldaQuimby/3", []string{"names"}},
		{URL, "url", "/clinics/77/QUIMBY%5EZELDA/3", []string{"names"}},
		{URL, "url", "/clinics?of=quimby%2C+zelda", []string{"names"}},
		{Path, "key", "cases/Quimby_Zelda/1.txt", []string{"names"}},
		{Said, "message", "opened Zelda_Quimby", []string{"names", strict}},
		{Said, "message", "opened cases/Zelda_Quimby/1", []string{"names", strict}},
		{Said, "message", "GET /clinics/77/Zelda%5FQuimby/3 200", []string{"names", strict}},
		{Message, "fields", `{"key":"cases/Quimby_Zelda/1"}`, []string{"names", strict}},
		{Text, "x", "saved the chart of Zelda Quimby", []string{"names"}},
		{Text, "x", "saved the chart of QUIMBY, ZELDA", []string{"names"}},
		{URL, "url", "/clinics/77/Zelda_Qorbin/3", nil}, // hidden with names, but not sure
		{URL, "url", "/clinics/77/Quimby/3", nil},
		{URL, "url", "/api/order-items/line_details/OrderItems", nil},
		{Text, "x", "Content-Type: text/html X-Amzn-Trace-Id SageMaker blue-green", nil},
		// Of neither.
		{Text, "x", "saved the chart of Zelda Qorbin", []string{"text {name} ?"}},
		{Text, "x", "Internal Server Error, Elastic Load Balancer, Amazon CloudFront, Mozilla Firefox, RuntimeError Exception", nil},
		{Text, "x", "opened EP-0048213", []string{`text \bEP[-_#]?\d{5,} ?`}},
		{Text, "x", "ISO-88591 CVE-2026-12345 ORA-00942 EP-123 us-EAST-12345 EP-0048213-9 EP-00482.13", nil},
	} {
		got := lines(Find(c.kind, c.col, c.in))
		ok := len(got) == len(c.want)
		want := slices.Clone(c.want)
		slices.Sort(want)
		for i := 0; ok && i < len(got); i++ {
			w, unsure := strings.CutSuffix(want[i], " ?")
			ok = strings.HasPrefix(got[i], w) && strings.HasSuffix(got[i], " ?") == unsure
		}
		if !ok {
			t.Errorf("%s\n got %q\nwant %q", c.in, got, want)
		}
		checkHides(t, c.kind, c.col, c.in)
	}
}

// checkHides fails unless each line found hides something of v, and all of
// them together leave nothing to find.
func checkHides(t *testing.T, k Kind, col, v string) {
	t.Helper()
	found := Find(k, col, v)
	if len(found) == 0 {
		return
	}
	hide := func(r *Rules) string {
		if r.Named(col) {
			return Hidden
		}
		row := ""
		if k == Path || k == URL || k == Query {
			row = r.Row("GET", v, "")
		}
		return r.Value(k, row, v)
	}
	all := ""
	for _, f := range found {
		line := f.Line().Line
		r, err := Parse([]byte(line), nil)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			return
		}
		if got := hide(r); got == v {
			t.Errorf("%s hides nothing in %s", line, v)
		}
		if !strings.HasPrefix(line, "strict") {
			all += line + "\n"
		}
	}
	r, err := Parse([]byte(all), nil)
	if err != nil {
		t.Fatal(err)
	}
	if left := Find(k, col, hide(r)); len(left) > 0 {
		t.Errorf("%s\nreads as %s, which still has %q", v, hide(r), lines(left))
	}
}

// Every line it can suggest is one the file takes, once.
func TestFindLines(t *testing.T) {
	c := finds()
	seen := map[string]bool{}
	for i, p := range c.picks {
		if i == c.prefix {
			continue
		}
		en, err := parseLine(p.Line)
		if err != nil {
			t.Errorf("%s: %v", p.Line, err)
			continue
		}
		if seen[en.key()] {
			t.Errorf("%s is there twice", p.Line)
		}
		seen[en.key()] = true
		if w, _ := cutWord(p.Line); p.What == "" || en.text != p.Line && w != "strict" {
			t.Errorf("%s: %q, %q", p.Line, p.What, en.text)
		}
	}
	if err := CheckPattern(Found{Pick: c.prefix, Prefix: "EP"}.Line().Line); err != nil {
		t.Error(err)
	}
}

// Text that is none of it, in the shapes that logs have it, a second's
// worth: nothing is found where nothing is, nothing panics, and what is
// found is hidden by its line.
func TestFindAny(t *testing.T) {
	parts := []string{"patient", "Zelda Quimby", "name", "=", ":", " ", ": ", "mrn", "4471829", "\"", "{", "}", "[", "]", ",", "/patients/", "%40", "%", `\`, "&", "?", "dob", "1971-03-11", "Dr. ", "O'Brien", "é", "\xff", "{hidden}", "EP-0048213", "a@b.org", "617-555-0142", "null"}
	kinds := []Kind{Path, URL, Link, Query, RequestLine, Text, Rest, JSON, Message, Call, Finding, Said, Refused, Unparsed, Word, Data}
	seed := uint64(time.Now().UnixNano())
	rnd := rand.New(rand.NewPCG(seed, 0))
	odd := regexp.MustCompile(`Zelda|Quimby|O'Brien|4471829|0048213|1971|b\.org|0142`)
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		v := ""
		for range 1 + rnd.IntN(8) {
			v += parts[rnd.IntN(len(parts))]
		}
		for _, f := range Find(kinds[rnd.IntN(len(kinds))], "x", v) {
			if p := f.Line(); odd.MatchString(p.Line + p.What) {
				t.Fatalf("seed %d: %q suggests %q", seed, v, p.Line)
			}
		}
	}
}

// Whatever a log has in it, the lines suggested are the ones known here.
func FuzzFind(f *testing.F) {
	for _, s := range []string{"patient Zelda Quimby 617-555-0142", `{"patient":{"name":"Zelda"},"mrn":4471829}`, "/patients/5512?dob=1971-03-11&q=a%40b.org", "EP-0048213 born 03/11/1971 Dr. O'Brien"} {
		for k := range uint8(4) {
			f.Add(s, k*5)
		}
	}
	lines := map[string]bool{}
	for i, p := range finds().picks {
		lines[p.Line] = i != finds().prefix
	}
	letters := regexp.MustCompile(`^text \\b[A-Z]{2,6}\[-_#\]\?\\d\{5,\}$`)
	f.Fuzz(func(t *testing.T, v string, k uint8) {
		for _, x := range Find(Kind(k%32), "x", v) {
			if l := x.Line().Line; !lines[l] && !letters.MatchString(l) {
				t.Errorf("%q suggests %q", v, l)
			}
		}
	})
}

func BenchmarkFind(b *testing.B) {
	texts := []struct {
		k Kind
		v string
	}{
		{Said, "2026-12-21T09:00:00.130Z 0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d INFO GET /api/orders/18274 took 35 ms for user 991 at 10.0.12.4:8080"},
		{Message, `{"level":"info","time":"2026-12-21T09:00:00.130Z","msg":"order saved","order_id":18274,"duration_ms":35,"region":"us-east-1","service":"checkout"}`},
		{URL, "https://shop.example.com:443/api/v2/orders/18274/items?page=2&sort=price"},
	}
	for i, x := range texts {
		b.Run(fmt.Sprint(i), func(b *testing.B) {
			b.SetBytes(int64(len(x.v)))
			for b.Loop() {
				Find(x.k, "message", x.v)
			}
		})
	}
}
