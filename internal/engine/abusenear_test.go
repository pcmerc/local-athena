package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/abusemail"
)

// networkLogs are a load balancer's logs in which, of 203.0.113.0/24, .60
// and .61 look for a way in, twelve others guess three passwords each, and
// .200 mistypes its own once and .201 asks for one page that isn't there.
// 198.51.100.9 is another network's scanner, and 2001:db8:7::9 one of IPv6.
func networkLogs(t *testing.T, o Options) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	add := func(verb, client, path string, status int) {
		lines = append(lines, verbLine(at.Add(time.Duration(len(lines))*time.Second), verb, client, "curl/8", path, status))
	}
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/patients/Zelda_Quimby/.env", "/.aws/credentials"} {
		add("GET", "203.0.113.60", p, 404)
		add("GET", "198.51.100.9", p, 404)
		add("GET", "2001:db8:7::9", p, 404)
	}
	for _, p := range []string{"/.env", "/.git/config", "/.git/HEAD"} {
		add("GET", "203.0.113.61", p, 200)
	}
	for i := range 36 {
		add("POST", fmt.Sprintf("203.0.113.%d", 100+i%12), "/api/login?user=zelda.quimby@example.com", 401)
	}
	add("POST", "203.0.113.200", "/api/login", 401)
	add("POST", "203.0.113.200", "/api/login", 200)
	add("GET", "203.0.113.201", "/old.bak", 404)
	writeGz(t, filepath.Join(dir, "AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/10/123456789012_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	o.Source = dir
	return load(t, o)
}

func nets(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func nearOf(t *testing.T, e *Engine, req AbuseNearRequest, in ...string) string {
	t.Helper()
	o, err := e.AbuseNear(context.Background(), req, nets(in...))
	if err != nil {
		t.Fatal(err)
	}
	if o.Total != len(o.Near) {
		t.Errorf("%d of %d", len(o.Near), o.Total)
	}
	var s []string
	for _, x := range o.Near {
		if x.Last.Year() != 2026 {
			t.Errorf("%s: last %s", x.Client, x.Last)
		}
		s = append(s, fmt.Sprintf("%s %s %v", x.Client, x.What, x.Together))
	}
	if look := o.Look(); look != "" {
		s = append(s, strings.Join(o.GotIn, " ")+" got in")
		if !strings.Contains(look, o.GotIn[0]) {
			t.Errorf("look: %s", look)
		}
	}
	return strings.Join(s, "\n")
}

func TestAbuseNear(t *testing.T) {
	e := networkLogs(t, Options{})
	got := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.60"}, "203.0.113.0/24")
	if !strings.HasPrefix(got, "203.0.113.61 3 probes false\n203.0.113.100 3 failed logins true\n203.0.113.101 ") || strings.Count(got, "\n") != 13 || !strings.HasSuffix(got, "\n203.0.113.200 got in") || strings.Contains(got, ".201 ") {
		t.Errorf("near .60:\n%s", got)
	}
	// The range counts, and so does what else is in the network.
	if got := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.61"}, "203.0.112.0/23", "198.51.100.0/24", "2001:db8::/32"); !strings.HasPrefix(got, "2001:db8:7::9 5 probes") && !strings.Contains(got, "198.51.100.9 5 probes") || !strings.Contains(got, "203.0.113.60 5 probes") {
		t.Errorf("in several:\n%s", got)
	}
	if got := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.61", From: "2026-12-10T10:00:00Z", To: "2026-12-10T10:00:15Z"}, "203.0.113.0/24"); got != "203.0.113.60 5 probes false" {
		t.Errorf("in a range:\n%s", got)
	}
	for _, none := range [][]string{nil, {"192.0.2.0/24"}} {
		if got := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.60"}, none...); got != "" {
			t.Errorf("in %v: %s", none, got)
		}
	}
	// Four guess too few passwords between them.
	if got := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.60"}, "203.0.113.100/30"); got != "" {
		t.Errorf("four of them:\n%s", got)
	}
	if _, err := e.AbuseNear(context.Background(), AbuseNearRequest{Client: "x' OR 1=1"}, nets("203.0.113.0/24")); err == nil {
		t.Error("no address, and no error")
	}

	e = networkLogs(t, Options{Allowlist: allowOpen(t, "203.0.113.61", "203.0.113.200")})
	if got := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.60"}, "203.0.113.0/24"); strings.Contains(got, "203.0.113.61 ") || strings.Contains(got, "got in") {
		t.Errorf("one on the allowlist:\n%s", got)
	}
	e = networkLogs(t, Options{Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if _, err := e.AbuseNear(context.Background(), AbuseNearRequest{Client: "203.0.113.60"}, nets("203.0.113.0/24")); !errors.Is(err, errAbuseHidden) {
		t.Errorf("hidden: %v", err)
	}
}

func TestAbuseReportOfSeveral(t *testing.T) {
	e := networkLogs(t, Options{})
	req := AbuseRequest{Client: "203.0.113.60", Also: []string{"203.0.113.61", " 203.0.113.60 ", "203.0.113.200", "2001:DB8:7:0::9"}, Sites: true}
	for i := range 12 {
		req.Also = append(req.Also, fmt.Sprintf("203.0.113.%d", 100+i))
	}
	r, err := e.AbuseReport(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Evidence) != 15 || r.Clients()[0] != "203.0.113.60" || r.Clients()[2] != "2001:db8:7::9" || r.Clients()[3] != "203.0.113.100" {
		t.Fatalf("about %v", r.Clients())
	}
	for _, ev := range r.Evidence {
		want := "logins 3"
		switch ev.Client {
		case "203.0.113.60", "2001:db8:7::9":
			want = "probes 5"
		case "203.0.113.61":
			want = "probes 3"
		}
		if got := abuseKindsOf(ev); got != want || ev.Together != (want == "logins 3") || len(ev.Lines) != 3 || fmt.Sprint(ev.Sites) != "[ex.com]" {
			t.Errorf("%s: %s, together %v, %d lines, sites %v", ev.Client, got, ev.Together, len(ev.Lines), ev.Sites)
		}
	}
	n := abusemail.Network{CIDR: "203.0.113.0/24"}
	text := abusemail.Subject(r.Evidence, n) + "\n" + abusemail.Text(r.Evidence, n, nil)
	if !strings.Contains(text, "15 addresses in 203.0.113.0/24") || !strings.Contains(text, "POST /api/login   (failed login)") || len(text) > 32<<10 {
		t.Errorf("text:\n%s", text)
	}
	for _, never := range []string{"quimby", "zelda", "123456789012", "lb-a", "2xx", ".200"} {
		if strings.Contains(strings.ToLower(text), never) {
			t.Errorf("%q is in\n%s", never, text)
		}
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"203.0.113.61: 3 of its probes and attacks were answered with a 2xx", "days old", "Left out, as it did nothing to report: 203.0.113.200."} {
		if strings.Count(notes, want) != 1 {
			t.Errorf("%q isn't once in the notes:\n%s", want, notes)
		}
	}

	// One of those that did little is enough of a report when the others
	// are written about as well, and not alone.
	if r, err := e.AbuseReport(context.Background(), AbuseRequest{Client: "203.0.113.100", Also: []string{"203.0.113.60"}}); err != nil || len(r.Evidence) != 2 || !r.Evidence[0].Together {
		t.Errorf("with one other: %+v, %v", r, err)
	}
	if _, err := e.AbuseReport(context.Background(), AbuseRequest{Client: "203.0.113.100"}); !errors.Is(err, ErrNoAbuse) {
		t.Errorf("alone: %v", err)
	}
	if _, err := e.AbuseReport(context.Background(), AbuseRequest{Client: "203.0.113.200", Also: []string{"203.0.113.201"}}); !errors.Is(err, ErrNoAbuse) {
		t.Errorf("two that did nothing: %v", err)
	}
	if _, err := e.AbuseReport(context.Background(), AbuseRequest{Client: "203.0.113.60", Also: []string{"x"}}); err == nil {
		t.Error("no address, and no error")
	}
	if _, err := e.AbuseReport(context.Background(), AbuseRequest{Client: "203.0.113.60", Also: make([]string, MaxAbuseClients)}); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("too many: %v", err)
	}
}

// The scans of several are each their own.
func TestAbuseReportOfScanners(t *testing.T) {
	e := load(t, Options{Source: scanLogs(t)})
	near := nearOf(t, e, AbuseNearRequest{Client: "203.0.113.1"}, "203.0.113.0/24")
	if !strings.Contains(near, "203.0.113.9 50 refused connections false") {
		t.Errorf("near:\n%s", near)
	}
	r, err := e.AbuseReport(context.Background(), AbuseRequest{Client: "203.0.113.9", Also: []string{"203.0.113.10"}})
	if err != nil || len(r.Evidence) != 1 || abuseKindsOf(r.Evidence[0]) != "refused 50" || len(r.Evidence[0].Lines) != abusePorts {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestAbuseSentList(t *testing.T) {
	o := Options{EventsPath: filepath.Join(t.TempDir(), "events.json")}
	e := networkLogs(t, o)
	list := func(e *Engine) string {
		t.Helper()
		got, newest, err := e.AbuseSentList(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(got) > 0 && newest.Format(time.RFC3339) != "2026-12-10T10:00:56Z" && !newest.IsZero() {
			t.Errorf("logs up to %s", newest)
		}
		var s []string
		for _, r := range got {
			s = append(s, r.At.Format("15:04:05")+" "+r.To+" "+r.By)
			for _, c := range r.Clients {
				last := ""
				if c.Last != nil {
					last = " " + c.Last.Format("15:04:05")
				}
				s = append(s, fmt.Sprintf("  %s %s %q %d%s", c.Client, c.State, c.What, c.Requests, last))
			}
		}
		return strings.Join(s, "\n")
	}
	if got := list(e); got != "" {
		t.Errorf("none sent: %s", got)
	}
	add := func(at string, to, by, reported string) Event {
		t.Helper()
		when, err := ParseEventTime("2026-12-10T" + at + "Z")
		if err != nil {
			t.Fatal(err)
		}
		ev, err := e.AddEvent(EventInput{Time: when, Label: "Abuse report", Author: by, Reported: reported, ReportedTo: to})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	add("10:00:00", "abuse@example.net", "alice", "203.0.113.60")
	add("10:00:04", "abuse@example.net", "", "203.0.113.60 2001:DB8:7::9 203.0.113.61 203.0.113.60 x")
	add("10:00:54", "", "", "203.0.113.201 203.0.113.200 192.0.2.1")
	add("11:00:00", "nobody\r\nBcc: x@example.com", "", "203.0.113.60")
	if ev := add("09:00:00", "abuse@example.net", "", "nobody"); ev.Reported != "" || ev.ReportedTo != "" {
		t.Errorf("about nobody: %+v", ev)
	}
	const want = `11:00:00  
  203.0.113.60 unknown "" 0
10:00:54  
  203.0.113.201 back "1 probe" 1 10:00:56
  203.0.113.200 seen "" 1 10:00:55
  192.0.2.1 quiet "" 0
10:00:04 abuse@example.net 
  203.0.113.60 back "3 probes" 3 10:00:12
  2001:db8:7::9 back "4 probes" 4 10:00:14
  203.0.113.61 back "3 probes" 3 10:00:17
10:00:00 abuse@example.net alice
  203.0.113.60 back "4 probes" 4 10:00:12`
	if got := list(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	for _, c := range []struct {
		client string
		n      int
	}{{"203.0.113.60", 3}, {"2001:db8:7:0::9", 1}, {"203.0.113.6", 0}, {"", 0}} {
		if got := e.AbuseReported(c.client); len(got) != c.n {
			t.Errorf("%q reported %d times, want %d", c.client, len(got), c.n)
		}
	}

	// A report on one that was reported says so, and has what it did since
	// even if that is little: all but a login that worked after a slip.
	for _, c := range []struct{ client, from, want string }{
		{"203.0.113.60", "2026-12-10T10:00:00Z", "probes 5; before 2026-12-10T10:00:04Z"},
		{"203.0.113.60", "2026-12-10T10:00:10Z", "probes 1; before 2026-12-10T10:00:04Z"},
		{"203.0.113.201", "2026-12-10T10:00:00Z", "probes 1; before 2026-12-10T10:00:54Z"},
		{"203.0.113.200", "2026-12-10T10:00:00Z", ErrNoAbuse.Error()},
		{"203.0.113.100", "2026-12-10T10:00:00Z", ErrNoAbuse.Error()},
	} {
		r, err := e.AbuseReport(context.Background(), AbuseRequest{Client: c.client, From: c.from, To: "2026-12-11T00:00:00Z"})
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			got = abuseKindsOf(r.Evidence[0]) + "; before " + r.Evidence[0].Before.Format(time.RFC3339)
		}
		if got != c.want {
			t.Errorf("%s from %s: %s, want %s", c.client, c.from, got, c.want)
		}
	}

	// It is all there after a restart, and an edit keeps it.
	evs, bad, err := readEvents(o.EventsPath, nil)
	if err != nil || bad != 0 || len(evs) != 5 || evs[1].Reported != "203.0.113.60 2001:db8:7::9 203.0.113.61" || evs[1].ReportedTo != "abuse@example.net" {
		t.Errorf("read again: %+v, %d, %v", evs, bad, err)
	}
	if ev, err := e.EditEvent(evs[1].ID, EventInput{Time: evs[1].t, Label: "Told them"}); err != nil || ev.Reported != evs[1].Reported || ev.ReportedTo != evs[1].ReportedTo {
		t.Errorf("edited: %+v, %v", ev, err)
	}

	// With the addresses hidden, what they did since can't be told.
	o.Hide, o.HideKey = hideFile(t, nil, "addresses all"), hideKeyFor("k")
	if got := list(networkLogs(t, o)); strings.Count(got, " unknown ") != 8 || strings.Contains(got, "back") {
		t.Errorf("hidden:\n%s", got)
	}
}
