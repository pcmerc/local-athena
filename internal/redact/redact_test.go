package redact

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func testRedactor() *Redactor { return New(bytes.Repeat([]byte{7}, 32)) }

var labelRe = regexp.MustCompile(`^[a-z]+-[0-9a-f]{8}$`)

func TestLabels(t *testing.T) {
	r := testRedactor()
	c := r.Value(Client, "203.0.113.9")
	if !strings.HasPrefix(c, "client-") || !labelRe.MatchString(c) {
		t.Fatalf("client label %q", c)
	}
	// The same address, the same hex, whatever it is labelled as; a port
	// after a client goes, after a target stays.
	hex := strings.TrimPrefix(c, "client-")
	for _, x := range []struct {
		role Role
		in   string
		want string
	}{
		{Client, "203.0.113.9:51234", "client-" + hex},
		{Client, "::ffff:203.0.113.9", "client-" + hex},
		{Target, "203.0.113.9:8080", "target-" + hex + ":8080"},
		{Addr, "203.0.113.9", "ip-" + hex},
		{Text, "from 203.0.113.9.", "from ip-" + hex + "."},
		{Text, "203.0.113.9:443 refused", "ip-" + hex + ":443 refused"},
	} {
		if got := r.Value(x.role, x.in); got != x.want {
			t.Errorf("Value(%v, %q) = %q, want %q", x.role, x.in, got, x.want)
		}
	}
	if r.Value(Client, "203.0.113.10") == c {
		t.Error("two addresses, one label")
	}
	// Another key, other labels.
	if New(bytes.Repeat([]byte{8}, 32)).Value(Client, "203.0.113.9") == c {
		t.Error("the label does not depend on the key")
	}
	// Empty and "-" stay.
	for _, ro := range []Role{Client, Target, Path, Remove, Agent, Text} {
		for _, v := range []string{"", "-"} {
			if got := r.Value(ro, v); got != v {
				t.Errorf("Value(%v, %q) = %q", ro, v, got)
			}
		}
	}
	// A client that isn't an address: a list of them (X-Forwarded-For).
	if got := r.Value(Client, "198.51.100.7, 10.0.0.1"); !regexp.MustCompile(`^client-[0-9a-f]{8}, client-[0-9a-f]{8}$`).MatchString(got) {
		t.Errorf("forwarded list: %q", got)
	}
	if ua := r.Value(Agent, "curl/8.7.1"); !strings.HasPrefix(ua, "ua-") || !labelRe.MatchString(ua) {
		t.Errorf("agent label %q", ua)
	}
	for _, l := range []string{c, r.Value(Target, "10.0.1.5:8080"), r.Value(Addr, "10.0.1.5"), r.Value(Agent, "x")} {
		if !LabelRe.MatchString(l) {
			t.Errorf("LabelRe misses %q", l)
		}
	}
	// A network of clients: how many bits, not which.
	for in, want := range map[string]string{"198.51.100.0/24": r.Value(Client, "198.51.100.0") + "/24", "198.51.100.7/24": r.Value(Client, "198.51.100.0") + "/24",
		"2001:db8:1::/48": r.Value(Client, "2001:db8:1::") + "/48"} {
		got := r.Value(Client, in)
		if got != want || !LabelRe.MatchString(got) || !r.Matches(Client, in, got) {
			t.Errorf("network %s: %q, want %q", in, got, want)
		}
		if out := r.Batch([]Item{{Filter: "client_ip", Value: in}, {Value: "from " + in}}); out[0] != got || strings.Contains(out[1], "198.51") || strings.Contains(out[1], "2001:") {
			t.Errorf("network %s in a batch: %q", in, out)
		}
	}
	if !r.Matches(Client, "203.0.113.9", c) || r.Matches(Client, "203.0.113.10", c) || r.Matches(Client, "-", "-") {
		t.Error("Matches")
	}
}

func TestPaths(t *testing.T) {
	r := testRedactor()
	ip := r.Value(Addr, "192.0.2.1")
	for in, want := range map[string]string{
		"/api/orders/123?token=abc#x":                           "/api/orders/{n}",
		"/u/550e8400-e29b-41d4-a716-446655440000/avatar":        "/u/{uuid}/avatar",
		"/reset/aB3dE5gH7jK9mN1pQ3sT5vX7z":                      "/reset/{token}",
		"/files/5f2b8c9d0e1f2a3b4c5d6e7f8a9b0c1d":               "/files/{token}",
		"/verify/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig":      "/verify/{token}",
		"/users/alice%40example.com/settings":                   "/users/{email}/settings",
		"/how-to-configure-load-balancers-2024":                 "/how-to-configure-load-balancers-2024",
		"/static/app.4f3a9b2c.js":                               "/static/app.4f3a9b2c.js",
		"/api/items/{n}":                                        "/api/items/{n}",
		"https://user:pw@shop.example.com:443/cart/42?coupon=X": "https://shop.example.com:443/cart/{n}",
		"http://192.0.2.1/admin?x=1":                            "http://" + ip + "/admin",
		"GET https://shop.example.com/p/9?q=1 HTTP/1.1":         "GET https://shop.example.com/p/{n} HTTP/1.1",
		"/ping/192.0.2.1":                                       "/ping/{ip}",
		// The names of files.
		"/api/clinics/77/Documents/Jane_Roe_Monitoring%20Log%2012_17-24.pdf?v=2": "/api/clinics/{n}/Documents/{file}.pdf",
		"/Documents/Jane%2520Roe.PDF":                                            "/Documents/{file}.pdf",
		"/Documents/x%2FJane%20Roe.pdf":                                          "/Documents/{file}.pdf",
		"/Documents/Jane Roe EEG.pdf":                                            "/Documents/{file}.pdf",
		"/Documents/Jane Roe EEG":                                                "/Documents/{file}",
		"/scans/Jane%20Roe/3":                                                    "/scans/{file}/{n}",
		"/uploads/JaneRoe":                                                       "/uploads/{file}",
		"/exports/4471829.csv":                                                   "/exports/{file}.csv",
		"/exports/3f2c8b1a-1111-4222-8333-444455556666.pdf":                      "/exports/{file}.pdf",
		"https://h.example/v/Jane+Roe.docx":                                      "https://h.example/v/{file}.docx",
		"scans/Jane Roe/1.dcm":                                                   "scans/{file}/{file}.dcm",
		"/static/img/logo@2x.png":                                                "/static/img/logo@2x.png",
		"GET /Documents/Jane Roe EEG?x=1 HTTP/1.1":                               "GET /Documents/{file} HTTP/1.1",
		"PUT https://h.example/v/Jane%20Roe.docx":                                "PUT https://h.example/v/{file}.docx",
		"/documents/search":                                                      "/documents/search",
		"/documents/{hidden}.pdf":                                                "/documents/{hidden}.pdf",
		// People's names.
		"/clinics/77/Zelda_Quimby/3":                 "/clinics/{n}/{person}/{n}",
		"/clinics/77/quimby-zelda/3?x=1":             "/clinics/{n}/{person}/{n}",
		"/clinics/77/QUIMBY%5EZELDA":                 "/clinics/{n}/{person}",
		"/clinics/Quimby/Zelda":                      "/clinics/{person}/{person}",
		"https://h.example/v/ZeldaQuimby/x":          "https://h.example/v/{person}/x",
		"GET /clinics/77/Zelda_Quimby HTTP/1.1":      "GET /clinics/{n}/{person} HTTP/1.1",
		"/clinics/{person}/3":                        "/clinics/{person}/{n}",
		"/api/order-items/line_details/OrderHistory": "/api/order-items/line_details/OrderHistory",
	} {
		if got := r.Value(Path, in); got != want {
			t.Errorf("Path %q = %q, want %q", in, got, want)
		}
	}
}

func TestText(t *testing.T) {
	r := testRedactor()
	acct := r.Text("123456789012")
	if !strings.HasPrefix(acct, "account-") {
		t.Fatalf("account %q", acct)
	}
	for in, want := range map[string]string{
		"nuclei user agent · 48 probes, such as /.env, /admin?debug=1 · 100% answered 4xx": "nuclei user agent · 48 probes, such as /.env, /admin · 100% answered 4xx",
		"rollback, paged bob@example.com":                                         "rollback, paged " + r.label("email", "email", "bob@example.com"),
		"arn:aws:iam::123456789012:user/alice":                                    "arn:aws:iam::" + acct + ":user/" + r.label("user", "user", "alice"),
		"arn:aws:sts::123456789012:assumed-role/Admin/eve":                        "arn:aws:sts::" + acct + ":assumed-role/Admin/" + r.label("session", "session", "eve"),
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web/abc": "arn:aws:elasticloadbalancing:us-east-1:" + acct + ":targetgroup/web/abc",
		"key AKIAIOSFODNN7EXAMPLE used":                                           "key " + r.label("key", "key", "AKIAIOSFODNN7EXAMPLE") + " used",
		"std::vector and 12:34:56 and aa:bb:cc:dd:ee:ff":                          "std::vector and 12:34:56 and aa:bb:cc:dd:ee:ff",
		"Firefox/1.2.3.4.5 and Chrome/126.0.6478.126":                             "Firefox/1.2.3.4.5 and Chrome/126.0.6478.126",
		"Mozilla/5.0 (X11; Linux x86_64)":                                         Removed,
		"3 targets in: +10.0.1.52:8080 -10.0.1.15:8080":                           "3 targets in: +" + r.Value(Addr, "10.0.1.52") + ":8080 -" + r.Value(Addr, "10.0.1.15") + ":8080",
		"new finding: access key (`CreateAccessKey` for `bob` by `ops/alice` from 198.51.100.7), logging off (`StopLogging` on `main-trail` by `ali…": "new finding: access key (`CreateAccessKey` for `" + r.label("user", "user", "bob") + "` by `ops/" +
			r.label("session", "session", "alice") + "` from " + r.Value(Addr, "198.51.100.7") + "), logging off (`StopLogging` on `main-trail` by `" + r.label("user", "user", "ali…"),
		"root user, most by `root`; 9 blocked requests, most by rule `RateLimit`": "root user, most by `root`; 9 blocked requests, most by rule `RateLimit`",
		"plain words stay": "plain words stay",
		"opened Zelda_Quimby and quimby-zelda, not order-items":         "opened {person} and {person}, not order-items",
		"no answer from cases/Zelda_Quimby/1":                           "no answer from cases/{person}/1",
		"Failed to open Jane Roe EEG.pdf: denied":                       "Failed to open {file}.pdf: denied",
		"3 answers of 500 on `/documents/Jane%20Roe.pdf`, most by a.js": "3 answers of 500 on `/documents/{file}.pdf`, most by a.js",
		"see https://h.example/documents/Jane Roe.pdf?x=1":              "see https://h.example/documents/{file}.pdf",
		"arn:aws:s3:::acme/scans/Jane Roe.dcm":                          "arn:aws:s3:::acme/scans/{file}.dcm",
		// AWS joins a log file's name with _, which doesn't hide its parts.
		"123456789012_elasticloadbalancing_us-east-1_app.web_20261215T0000Z_10.0.0.10_f3af53d2.log.gz": acct + "_elasticloadbalancing_us-east-1_app.web_20261215T0000Z_" + r.Value(Addr, "10.0.0.10") + "_f3af53d2.log.gz",
		// Longer runs of digits, and ones inside words, are no account.
		"order 1234567890123 and x123456789012 and 123456789012y": "order 1234567890123 and x123456789012 and 123456789012y",
		"a1.2.3.4 and 1234.5.6.7 and v10.0.0.1":                   "a1.2.3.4 and 1234.5.6.7 and v10.0.0.1",
	} {
		if got := r.Text(in); got != want {
			t.Errorf("Text %q\n got %q\nwant %q", in, got, want)
		}
	}
	if got := r.Text("from 2001:db8::1 and [2001:db8::2]:443"); strings.Contains(got, "2001:db8") || strings.Count(got, "ip-") != 2 {
		t.Errorf("IPv6: %q", got)
	}
	for in, want := range map[string]string{
		"alice":                                r.label("user", "user", "alice"),
		"Admin/eve":                            "Admin/" + r.label("session", "session", "eve"),
		"root":                                 "root",
		"ecs.amazonaws.com":                    "ecs.amazonaws.com",
		"arn:aws:iam::123456789012:user/alice": "arn:aws:iam::" + acct + ":user/" + r.label("user", "user", "alice"),
	} {
		if got := r.Value(Person, in); got != want {
			t.Errorf("Person %q = %q, want %q", in, got, want)
		}
	}
	// A logged message: as text, and what looks like a secret in it hidden.
	if got, want := r.Value(Message, "login for bob@example.com from 198.51.100.7 failed: password=hunter2secret"),
		"login for "+r.Value(Person, "bob@example.com")+" from "+r.Value(Addr, "198.51.100.7")+" failed: password="; !strings.HasPrefix(got, want) || strings.Contains(got, "hunter2") {
		t.Errorf("Message: %q, want %q…", got, want)
	}
	// Whom a line names has one label in all of it, the one a column has.
	dana, sam := r.Value(Person, "dana.reyes"), r.Value(Person, "sam")
	for in, want := range map[string]string{
		"User: dana.reyes\tIP Address: 198.51.100.7\tMozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\tok": "User: " + dana + "\tIP Address: " + r.Value(Addr, "198.51.100.7") + "\t(redacted)\tok",
		"user=dana.reyes opened dana.reyes's report":               "user=" + dana + " opened " + dana + "'s report",
		`{"user":{"id":81,"name":"dana.reyes"},"to":"dana.reyes"}`: `{"user":{"id":` + r.Value(Person, "81") + `,"name":"` + dana + `"},"to":"` + dana + `"}`,
		"user=sam: the same sample":                                "user=" + sam + ": the same sample",
		"user={hidden} signed in":                                  "user={hidden} signed in",
		"user agent Mozilla/5.0":                                   "user agent (redacted)",
	} {
		if got := r.Value(Message, in); got != want {
			t.Errorf("Message %q = %q, want %q", in, got, want)
		}
	}
	if got := r.Value(Message, "Task timed out after # seconds"); got != "Task timed out after # seconds" {
		t.Errorf("a plain message: %q", got)
	}
	if got := r.Value(Source, "s3://logs-bucket/AWSLogs/123456789012/elasticloadbalancing, /Users/alice/logs/alb"); got != "s3://logs-bucket/AWSLogs/{n}/elasticloadbalancing, …/alb" {
		t.Errorf("Source: %q", got)
	}
	if got := r.Value(Source, "/Users/alice/logs/123456789012_elasticloadbalancing_us-east-1_app.web_20261215T0000Z_10.0.0.10_f3af53d2.log.gz"); strings.Contains(got, "123456789012") || strings.Contains(got, "10.0.0.10") || !strings.HasPrefix(got, "…/") {
		t.Errorf("Source file: %q", got)
	}
}

func TestColumnsAndBatch(t *testing.T) {
	for col, want := range map[string]Role{
		"client_ip": Client, "REMOTEIP": Client, "srcaddr": Client, "target": Target, "back_end": Target, "dstaddr": Addr,
		"request_url": Path, "top_path": Path, "user_agent": Remove, "query_string": Remove, "cookie": Remove,
		// HAProxy's captured cookies and headers (a user agent among them), and
		// a firewall event whole.
		"request_cookie": Remove, "response_cookie": Remove, "request_headers": Remove, "response_headers": Remove, "event_json": Remove,
		"httprequest": Remove, "status": Text, "requests": Text, "source_file": Source, "actor": Person,
		"fingerprint": Fingerprint, "certificate": Person, "top_certificate": Person, "top_client": Client, "message": Message, "pattern": Message, "warning_before": Message,
	} {
		if got := ColumnRole(col); got != want {
			t.Errorf("ColumnRole(%q) = %v, want %v", col, got, want)
		}
	}
	r := testRedactor()
	out := r.Batch([]Item{
		{Value: "deploy: +10.0.1.52:8080"}, // free text first: still labelled as the target below
		{Column: "target", Value: "10.0.1.52:8080"},
		{Column: "client_ip", Value: "198.51.100.7"},
		{Value: "198.51.100.7 scanned"},
		{Column: "user_agent", Value: "curl/8.7.1"},
		{Filter: "user_agent", Value: "curl/8.7.1"},
		{Filter: "path", Value: "/orders/7?x=1"},
		{Column: "status", Value: "502"},
		{Column: "fingerprint", Value: "t13d1713h1_5b57614c22b0_eca864cca44a"},
		{Filter: "fingerprint", Value: "t13d1713h1_5b57614c22b0_eca864cca44a"},
	})
	if fp := out[8]; !strings.HasPrefix(fp, "tls-") || out[9] != fp {
		t.Errorf("A fingerprint is %q, in a filter %q", fp, out[9])
	}
	tl := r.Value(Target, "10.0.1.52:8080")
	cl := r.Value(Client, "198.51.100.7")
	want := []string{"deploy: +" + tl, tl, cl, cl + " scanned", Removed, r.AgentLabel("curl/8.7.1"), "/orders/{n}", "502"}
	for i := range want {
		if out[i] != want[i] {
			t.Errorf("batch %d = %q, want %q", i, out[i], want[i])
		}
	}
}

func TestOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Several at once, as two local-athenas starting: one key.
	var wg sync.WaitGroup
	labels := make([]string, 8)
	errs := make([]error, 8)
	for i := range labels {
		wg.Go(func() {
			r, err := Open(dir)
			errs[i] = err
			if err == nil {
				labels[i] = r.Value(Client, "192.0.2.1")
			}
		})
	}
	wg.Wait()
	for i := range labels {
		if errs[i] != nil || labels[i] != labels[0] {
			t.Fatalf("open %d: %v, %q vs %q", i, errs[i], labels[i], labels[0])
		}
	}
	p := filepath.Join(dir, KeyFile)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", fi.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".redact-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	r, err := Open(dir)
	if err != nil || r.Value(Client, "192.0.2.1") != labels[0] {
		t.Fatalf("reopen: %v", err)
	}
	if runtime.GOOS != "windows" {
		// Anyone can read it: refused.
		os.Chmod(p, 0o644)
		if _, err := Open(dir); err == nil {
			t.Error("a key others can read was used")
		}
		os.Chmod(p, 0o666)
		if _, err := Open(dir); err == nil {
			t.Error("a key others can change was used")
		}
		os.Chmod(p, 0o600)
	}
	if err := os.WriteFile(p, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "remove it") {
		t.Errorf("a damaged key: %v", err)
	}
}

// The names EC2 makes of an instance's address say the address.
func TestDashedAddresses(t *testing.T) {
	r := New(bytes.Repeat([]byte{7}, 32))
	private, public := r.Text("10.0.1.23"), r.Text("203.0.113.25")
	for in, want := range map[string]string{
		"ip-10-0-1-23.ec2.internal":                  private + ".ec2.internal",
		"node IP-10-0-1-23.eu-west-1.compute":        "node " + private + ".eu-west-1.compute",
		"ec2-203-0-113-25.compute-1.amazonaws.com":   public + ".compute-1.amazonaws.com",
		"ip-10-0-1-999 ip-10-0-1 chip-10-0-1-23":     "ip-10-0-1-999 ip-10-0-1 chip-10-0-1-23",
		"checkout-7d9f8b6c5d-x2x4z on i-0a1b2c3d4e5": "checkout-7d9f8b6c5d-x2x4z on i-0a1b2c3d4e5",
	} {
		if got := r.Value(ColumnRole("eks_node_name"), in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// A record's code is the same for the same client and day, another for any
// other, and all of them are about as common: so it says nothing of which
// record it was, and counting the different ones counts the records.
func TestRecordCode(t *testing.T) {
	const n = 1024
	r := New([]byte("k"))
	code := func(client, day string, i int) int {
		return r.RecordCode(client, day, fmt.Sprintf("/patients/%d", i), n)
	}
	if code("192.0.2.1", "2026-12-10", 7) != code("192.0.2.1", "2026-12-10", 7) {
		t.Error("another code for the same record")
	}
	count := make([]int, n)
	same := map[string]int{}
	for i := range 40 * n {
		c := code("192.0.2.1", "2026-12-10", i)
		if c < 0 || c >= n {
			t.Fatalf("code %d", c)
		}
		count[c]++
		for name, o := range map[string]int{
			"another client": code("192.0.2.2", "2026-12-10", i), "another day": code("192.0.2.1", "2026-12-11", i),
			"another key": New([]byte("l")).RecordCode("192.0.2.1", "2026-12-10", fmt.Sprintf("/patients/%d", i), n),
		} {
			if o == c {
				same[name]++
			}
		}
	}
	for c, k := range count { // 40 each, give or take
		if k < 10 || k > 80 {
			t.Errorf("code %d is %d records'", c, k)
		}
	}
	for name, k := range same { // one in 1,024 by chance: 40
		if k > 80 {
			t.Errorf("%s has the same code for %d of %d records", name, k, 40*n)
		}
	}
	// What the client ends in and the day begins with isn't mixed up.
	if r.RecordCode("a", "b", "c", 1<<30) == r.RecordCode("ab", "", "c", 1<<30) {
		t.Error("the same code for other parts")
	}
}
