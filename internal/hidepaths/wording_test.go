package hidepaths

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/routes"
)

const (
	testUUID = "11111111-2222-4333-8444-555555555555"
	testXRay = "1-5f84c7a9-1234567890abcdef12345678"
)

func TestWording(t *testing.T) {
	r := rulesOf(t, "strict messages")
	at := "2026-12-21T05:00:00.000Z\t" + testUUID + "\t"
	for _, c := range [][2]string{
		// Words are shown; names, numbers, quoted text, paths and values not.
		{"Patient Zelda Quimby (MRN-1234567) not found", "Patient {hidden} (MRN-{hidden}) not found"},
		{"Retrying database connection for order 5123 (attempt 2)", "Retrying database connection for order {hidden} (attempt {hidden})"},
		{"checkout failed: invocation of checkout timed out or failed", "checkout failed: invocation of checkout timed out or failed"},
		{`He said 'Patient O'Brien not found' and left`, `He said '{hidden}' and left`},
		{`"never closed Jane Doe`, `"{hidden}`},
		{"can't save patient's record for O'Brien", "can't save patient's record for {hidden}"},
		{"User jane.doe@example.com logged in from 10.0.0.1", "User {hidden} logged in from {hidden}"},
		{"GET /patients/123 HTTP/1.1 500", "GET {hidden} HTTP/1.1 {hidden}"},
		{"got http://x.example/a?name=Jane&b=2 back", "got {hidden}?name={hidden}&b={hidden} back"},
		{"content type text/html is not supported, and/or application/json", "content type text/html is not supported, and/or application/json"},
		{"name: Grace Long, dob: 1971-03-11, mrn: 12345678", "name: {hidden}, dob: {hidden}, mrn: {hidden}"},
		{"Ошибка: пациент Иван не найден", "{hidden}: {hidden}"},
		{"born 1971-03-11 10:30:00, weighs 81.5 kg", "born {hidden}, weighs {hidden}"},
		{"1971-03-11 is the birth date", "{hidden} is the birth date"},
		{"select * from patients where name = 'Jane' and id = 5", "select * from patients where name = '{hidden}' and id = {hidden}"},
		{"key: patient:jane:123 expired", "key: patient:{hidden}:{hidden} expired"},
		{"user=jane level=info status=200 took_ms=12 name=Grace Long next=1", "user={hidden} level=info status=200 took_ms=12 name={hidden} next={hidden}"},
		{`level=info msg="checkout started for Jane" user="jane" ok=true`, `level=info msg="checkout started for {hidden}" user="{hidden}" ok=true`},
		{"{ message: 'Card declined for Jane', code: 'E1', status: 402 }", "{ message: 'Card declined for {hidden}', code: '{hidden}', status: 402 }"},
		{"{'name': 'Jane', 'status': 'ok'}", "{'name': '{hidden}', 'status': '{hidden}'}"},

		// Words that are names too.
		{"Error: Card declined", "Error: Card declined"},
		{"Patient Grace Long admitted", "Patient {hidden} admitted"},
		{"patient grace long admitted", "patient {hidden} admitted"},
		{"Grace was admitted by Dr. Young", "{hidden} was admitted by Dr. {hidden}"},
		{"Dr. Banks saw patient Rose at noon", "Dr. {hidden} saw patient {hidden} at noon"},
		{"Order for Price shipped, price unchanged", "Order for {hidden} shipped, price unchanged"},
		{"May have failed. Will retry", "May have failed. Will retry"},
		{"Mark order 5 as done", "Mark order {hidden} as done"},
		{"Connection Refused; 502 Bad Gateway; Too Many Requests", "Connection Refused; {hidden} Bad Gateway; Too Many Requests"},
		{"saved Smith-Jones, Long and Young-Quimby", "saved {hidden}, {hidden} and {hidden}"},
		{"JANE DOE CHECKED IN", "{hidden} CHECKED IN"},

		// The code's own names, and what is an error of which kind.
		{"SQLException: ZQXException in DBError", "SQLException: {hidden}Exception in DBError"},
		{"saved by JSmith, JDSmith and ZQUIMBY", "saved by {hidden}, {hidden} and {hidden}"},
		{"com.quimby.shop.OrderNotFoundException: order 5", "com.{hidden}.shop.OrderNotFoundException: order {hidden}"},
		{"QuimbyFrobException: x1", "{hidden}Exception: {hidden}"},
		{"getPatientJane() failed for patient_jane and maxRetryCount", "{hidden}() failed for patient_{hidden} and maxRetryCount"},
		{"app.rb:3:in `pay': no card (CardError)", "app.rb:{hidden}:in `pay': no card (CardError)"},
		{"  at Object.<anonymous> (/var/task/index.js:10:5)", "  at Object.<anonymous> ({hidden}.js:{hidden})"},
		{"[ERROR] KeyError: 'id'\nTraceback (most recent call last):\n  File \"/var/task/app.py\", line 12, in handler",
			"[ERROR] KeyError: '{hidden}'\nTraceback (most recent call last):\n  File \"{hidden}\", line {hidden}, in handler"},

		// A line's own time, its request, and Lambda's own lines.
		{at + "ERROR\tError: connect ECONNREFUSED 10.0.4.12:5432", at + "ERROR\tError: connect ECONNREFUSED {hidden}"},
		{"2026-12-21T05:00:00.000Z " + testUUID + " Task timed out after 3.00 seconds", "2026-12-21T05:00:00.000Z " + testUUID + " Task timed out after {hidden} seconds"},
		{"RequestId: " + testUUID + " Error: Runtime exited with error: signal: killed\nRuntime.ExitError", "RequestId: " + testUUID + " Error: Runtime exited with error: signal: killed\nRuntime.ExitError"},
		{"patient " + testUUID + " saved", "patient {hidden} saved"},
		{"START RequestId: " + testUUID + " Version: $LATEST\n", "START RequestId: " + testUUID + " Version: $LATEST\n"},
		{"END RequestId: " + testUUID, "END RequestId: " + testUUID},
		{"REPORT RequestId: " + testUUID + "\tDuration: 3000.00 ms\tBilled Duration: 3000 ms\tMemory Size: 512 MB\tMax Memory Used: 90 MB\tInit Duration: 300.10 ms\t\nXRAY TraceId: " + testXRay + "\tSegmentId: 1234567890abcdef\tSampled: true\t\n", "="},
		{"REPORT RequestId: " + testUUID + "\tDuration: 12.00 ms\tBilled Duration: 12 ms\tMemory Size: 512 MB\tMax Memory Used: 90 MB\tStatus: error\tError Type: Runtime.OutOfMemory", "="},
		{"INIT_START Runtime Version: nodejs:22.v31\tRuntime Version ARN: arn:aws:lambda:us-east-1::runtime:0000", "="},
		{"START RequestId: " + testUUID + " Version: Jane 7", "START RequestId: " + testUUID + " Version: {hidden}"},
		{"got X-Amzn-Trace-Id: Root=" + testXRay + ";Parent=1234567890abcdef;Sampled=1", "got X-Amzn-Trace-Id: Root=" + testXRay + ";Parent=1234567890abcdef;Sampled=1"},
		{"E, [2026-12-21T05:00:00.000000 #1] ERROR -- : no card", "E, [2026-12-21T05:00:00.000000 #1] ERROR -- : no card"},

		// JSON stays JSON.
		{at + `INFO	{"msg":"done for Jane Doe","order_id":55,"patient_name":"Jane","ms":12,"ok":true}`,
			at + `INFO	{"msg":"done for {hidden}","order_id":"{hidden}","patient_name":"{hidden}","ms":12,"ok":true}`},
		{`{"level":30,"time":1733133010123,"req":{"id":7,"method":"GET","url":"/patients/7"},"msg":"request completed","hasCancer":true,"n":null}`,
			`{"level":30,"time":1733133010123,"req":{"id":"{hidden}","method":"GET","url":"{hidden}"},"msg":"request completed","{hidden}":true,"n":null}`},
		{`{"error":{"message":"Patient Jane not found","stack":["Error: no Jane","    at load (/var/task/a.js:1:2)"],"code":"NOT_FOUND"},"tags":["a",1]}`,
			`{"error":{"message":"Patient {hidden} not found","stack":["Error: no {hidden}","    at load ({hidden}.js:{hidden})"],"code":"NOT_FOUND"},"tags":["{hidden}","{hidden}"]}`},
		{`{"type":"platform.report","record":{"requestId":"` + testUUID + `","status":"error","errorType":"Runtime.ExitError","metrics":{"durationMs":12.5,"maxMemoryUsedMB":70}}}`, "="},
		{`{"body":"{\"who\":\"Jane\",\"msg\":\"saved\"}"}`, `{"body":"{\"who\":\"{hidden}\",\"msg\":\"saved\"}"}`},
		{`{"status":1234567,"dob":"1971-03-11","time":"1971-03-11"}`, `{"status":"{hidden}","dob":"{hidden}","time":"{hidden}"}`},
		{`{"requestId":"` + testUUID + `","trace_id":"` + strings.Repeat("0af7", 8) + `","correlationId":"smith-john-19710311","spanId":"1971031100001234","eventId":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}`,
			`{"requestId":"` + testUUID + `","trace_id":"` + strings.Repeat("0af7", 8) + `","correlationId":"{hidden}","spanId":"{hidden}","eventId":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}`},
		{`rejected [1, 2] and [{"mrn":5}]`, `rejected [{hidden}, {hidden}] and [{"mrn":"{hidden}"}]`},
	} {
		want := c[1]
		if want == "=" {
			want = c[0]
		}
		got := r.Value(Said, "", c[0])
		if got != want {
			t.Errorf("%q\n reads as %q\n     want %q", c[0], got, want)
		}
		if again := r.Value(Said, "", got); again != got {
			t.Errorf("%q\n   twice %q", got, again)
		}
	}
}

// Names of people, however they are written, but for those that are words.
func TestWordingNames(t *testing.T) {
	r := rulesOf(t, "strict messages")
	for _, n := range strings.Fields(`James Mary Robert Patricia John Jennifer Michael Linda David Elizabeth William Barbara Richard Susan Joseph Jessica Thomas Sarah Charles
		Karen Christopher Lisa Daniel Nancy Matthew Betty Anthony Sandra Donald Ashley Andrew Emily Paul Joshua Jules Jared Miles Giles Agnes
		Smith Johnson Williams Jones Garcia Miller Davis Rodriguez Martinez Hernandez Lopez Gonzalez Wilson Anderson Moore Lee Perez Thompson
		Harris Sanchez Clark Ramirez Lewis Robinson Allen Wright Scott Torres Nguyen Flores Adams Nelson Hall Rivera Campbell Mitchell Roberts
		Downing Manning Fanning Gaines Hayes Howes Downes Himes Mathes Givens Herring Patel Singh Kumar Wang Chen Zhang Kim Ali Khan Silva Müller Ångström Иванов 李`) {
		for _, s := range []string{"failed for " + n + " again", "patient " + n + " saved", "patient: " + n, "failed for " + n + ", " + n, "failed for " + strings.ToUpper(n) + " again", n + " Quimby was here", "saved user" + n + "Quimby"} {
			if got := r.Value(Said, "", s); strings.Contains(strings.ToLower(got), strings.ToLower(n)) {
				t.Errorf("%q reads as %q", s, got)
			}
		}
		if low := strings.ToLower(n); r.know(low)&isWordy != 0 && r.know(low)&isName == 0 {
			t.Errorf("%s is taken for a word", low)
		}
	}
	for w := range strings.FieldsSeq(namesTxt) {
		if w = strings.TrimLeft(w, "!~-"); len(w) > 1 && w != strings.ToLower(w) && !strings.ContainsAny(namesTxt, "#") {
			t.Errorf("names.txt: %q isn't in small letters", w)
		}
	}
}

func TestWordingLists(t *testing.T) {
	seen := map[string]bool{}
	for line := range strings.Lines(wordsTxt) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		for w := range strings.FieldsSeq(line) {
			switch {
			case seen[w]:
				t.Errorf("words.txt has %s twice", w)
			case w != strings.ToLower(w) || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz0123456789") != "" || len(w) > maxWord:
				t.Errorf("words.txt: %q isn't a word", w)
			}
			seen[w] = true
		}
	}
	// The kinds of name a value is shown under are shown themselves.
	r := rulesOf(t, "strict messages")
	for _, k := range []string{"statusCode", "http_status", "duration_ms", "billedDurationMs", "maxMemoryUsedMB", "initDurationMs", "memorySizeMB", "elapsed_ms", "tookMs", "response_time_ms", "retry_count",
		"requestId", "awsRequestId", "AWSRequestId", "x-amzn-RequestId", "correlationId", "traceId", "span_id", "xray_trace_id", "errorMessage", "errorType", "stackTrace", "loglevel", "severity", "loggerName", "timestamp"} {
		if got := r.ident(k); got != k {
			t.Errorf("%s reads as %s", k, got)
		}
	}
}

// Which columns' text is read as a message.
func TestWordingKinds(t *testing.T) {
	r := rulesOf(t, "strict messages", "words orbitdb Quimby", "text shard-\\w+", "addresses")
	ip := r.Value(Addr, "", "203.0.113.7")
	for _, c := range []struct {
		k        Kind
		in, want string
	}{
		{Said, "OrbitDB lost shard-a for Jane from 203.0.113.7", "OrbitDB lost {hidden} for {hidden} from " + ip},
		{Refused, "User: arn:aws:iam::123456789012:user/jane is not authorized to perform: s3:GetObject", "User: {hidden} is not authorized to perform: s3:GetObject"},
		{Text, "session=Jane; theme=dark", "session=Jane; theme=dark"},
		{URL, "/patients/Jane?x=1", "/patients/Jane?x=1"},
		{Agent, "Jane/1.0", "Jane/1.0"},
		{Word, "jane.example", "jane.example"},
		{Rest, "Jane", "Jane"},
		{Unparsed, "bad line of Jane 12", "bad line of {hidden}"},
		{JSON, `{"path":"/x/Jane","errorMessage":"no Jane","status":5}`, `{"path":"/x/Jane","errorMessage":"no {hidden}","status":5}`},
		{Call, `{"bucketName":"jane","reason":"asked by Jane"}`, `{"bucketName":"jane","reason":"asked by {hidden}"}`},
		{Finding, `{"Id":"jane","Title":"A file of Jane","Note":{"Text":"ask Jane","UpdatedBy":"jane"},"finding_info":{"desc":"made by Jane"},"comment":"for Jane"}`,
			`{"Id":"jane","Title":"A file of {hidden}","Note":{"Text":"ask {hidden}","UpdatedBy":"jane"},"finding_info":{"desc":"made by {hidden}"},"comment":"for {hidden}"}`},
		{Message, `{"user":"Jane","msg":"hi"}`, `{"user":"{hidden}","msg":"{hidden}"}`},
	} {
		if got := r.Value(c.k, "", c.in); got != c.want {
			t.Errorf("kind %d: %s\n reads as %s\n     want %s", c.k, c.in, got, c.want)
		}
	}
	if got := r.Field("", "error", "no Jane"); got != "no {hidden}" {
		t.Error("field:", got)
	}
	if got := r.Error(`can't read "Jane, 5"`); strings.Contains(got, "Jane") {
		t.Error(got)
	}
	// With the app's routes known, a path in a message reads as one.
	rs, err := routes.Parse([]byte("/orders/{id}\n"))
	if err != nil {
		t.Fatal(err)
	}
	r, err = Parse([]byte("strict\nstrict messages"), rs)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := r.Value(Said, "", "GET /orders/55 failed, not /patients/Jane"), "GET /orders/{id} failed, not /{hidden}"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestParseWording(t *testing.T) {
	r := rulesOf(t, "Strict  Messages # the wording only", "words orbitdb, shards2", "words Shards2 OrbitDB")
	if l := r.List(); len(l) != 2 || l[0].Pattern != "strict messages" || l[1].Pattern != "words orbitdb shards2" || !r.Messages || r.Strict || r.Paths() || r.Loose() || !r.InText() {
		t.Errorf("%+v", l)
	}
	only := rulesOf(t, "words orbitdb")
	if only.Active() || only.Signature() != "" {
		t.Error("words alone hide something")
	}
	a, b, c := rulesOf(t, "strict messages"), rulesOf(t, "strict messages", "words a1"), rulesOf(t, "text x")
	if a.Signature() == b.Signature() || a.Signature() == "" || c.Signature() != rulesOf(t, "text x", "words a1").Signature() {
		t.Error("signatures")
	}
	for in, want := range map[string]string{"strict": "strict messages", "strict text": "strict messages", "words": "write the words", "words a.b": "letters and digits", "words 123": "not only digits", "words jane_doe": "letters and digits"} {
		if err := CheckPattern(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", in, err)
		}
	}
	if _, err := Parse([]byte("strict paths"), nil); err == nil || !strings.Contains(err.Error(), "--routes") {
		t.Error(err)
	}
}

// Long messages take time in step with their length, whatever is in them.
func TestWordingLong(t *testing.T) {
	r := rulesOf(t, "strict messages")
	for _, unit := range []string{"a:", "grace ", "Grace Long ", "x", "'", "' ", `"`, "`", `\"`, "((((", "[", "{", `{"a":`, `["`, `[[1],`, "a=b&", "a=", "=", "patient: ", "Aa", "aB", "1,2", "..", "a.b", "/x", "/a.go:", "\u200b", "é", "{hidden}", "{hidden} ", "Root=1-", "\t", "\n", "{hidden}.go:"} {
		s := strings.Repeat(unit, 256<<10/len(unit))
		for _, k := range []Kind{Said, Message, Unparsed} {
			start := time.Now()
			r.Value(k, "", s)
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("%q as %d: %s", unit, k, d)
			} else if testing.Verbose() && d > 300*time.Millisecond {
				t.Logf("%q as %d: %s", unit, k, d)
			}
		}
	}
}

func BenchmarkWording(b *testing.B) {
	r := rulesOf(b, "strict messages")
	s := "2026-12-21T05:00:00.000Z\t" + testUUID + "\tERROR\tError: connect ECONNREFUSED 10.0.4.12:5432 for order 5512, retrying in 30s (attempt 2 of 5)"
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		r.Value(Said, "", s)
	}
}

// FuzzWording: a word that isn't known isn't shown, whatever is around it,
// and JSON stays JSON.
func FuzzWording(f *testing.F) {
	r := rulesOf(f, "strict messages")
	const mark = "quimbyish"
	for _, s := range []string{" ", "", "a=", "name: ", `"`, `'`, "`", "x.", "_", "/", `\`, ":", "=", "{hidden}", "Error", `{"msg":"`, `"}`, "[1,", "Grace ", "2026-12-21T05:00:00Z ", "\n", "\xff", "%", "&", "é", "\u200b", "-", "Root=1-", ".go:"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a)+len(b) > 400 || strings.Contains(strings.ToLower(a), "id") {
			return
		}
		for _, in := range []string{a + mark + b, a + " " + mark + " " + b, a + strings.ToUpper(mark[:1]) + mark[1:] + b, a + "/" + mark + b} {
			for _, k := range []Kind{Said, Refused, Message, Unparsed} {
				out := r.Value(k, "", in)
				if strings.Contains(strings.ToLower(out), mark) {
					t.Fatalf("kind %d: %q\n reads as %q", k, in, out)
				}
				if again := r.Value(k, "", out); strings.Contains(strings.ToLower(again), mark) || len(out) > 3*len(in)+64 {
					t.Fatalf("%q\n reads as %q\n and then %q", in, out, again)
				}
			}
		}
		q, _ := json.Marshal(map[string]any{a: mark + b, "msg": b + " " + mark, "n": []any{b + mark, 1.5}, "x" + mark: true})
		for _, k := range []Kind{Message, Said, JSON} {
			out := r.Value(k, "", string(q))
			if !json.Valid([]byte(out)) || k != JSON && strings.Contains(out, mark) {
				t.Fatalf("kind %d: %s\n reads as %s", k, q, out)
			}
		}
	})
}
