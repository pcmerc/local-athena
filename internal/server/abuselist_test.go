package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
)

// fakeReports takes reports, and keeps them; those on addresses in refuse
// are answered with that.
type fakeReports struct {
	mu     sync.Mutex
	got    []string
	refuse map[string]int
}

func newFakeReports(t *testing.T) (*fakeReports, *abuseipdb.Client) {
	t.Helper()
	f := &fakeReports{refuse: map[string]int{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		ip := r.PostFormValue("ip")
		if code := f.refuse[ip]; code != 0 {
			w.WriteHeader(code)
			fmt.Fprint(w, `{"errors":[{"detail":"no"}]}`)
			return
		}
		f.got = append(f.got, strings.Join([]string{r.Method, r.URL.Path, ip, r.PostFormValue("categories"), r.PostFormValue("comment")}, " | "))
		fmt.Fprintf(w, `{"data":{"ipAddress":%q,"abuseConfidenceScore":37}}`, ip)
	}))
	t.Cleanup(srv.Close)
	return f, abuseipdb.New(abuseipdb.Options{Key: abuseKey, HTTP: srv.Client(), Base: srv.URL})
}

func TestAbuseListAPI(t *testing.T) {
	s, ts := setupWith(t, attackLog)
	const about = `{"client":"3.88.14.201"}`
	draft := func() map[string]any {
		t.Helper()
		code, out := do(t, ts, "POST", "/api/abuse/draft", s.Token, about)
		if code != 200 {
			t.Fatalf("draft: %d %v", code, out)
		}
		d, _ := out["abuseipdb"].(map[string]any)
		return d
	}
	if d := draft(); d != nil {
		t.Errorf("without a key: %v", d)
	}
	if code, out := do(t, ts, "POST", "/api/abuse/abuseipdb", s.Token, `{"id":"x"}`); code != 409 || out["kind"] != "abuseipdb_off" {
		t.Errorf("sent without a key: %d %v", code, out)
	}
	fake, c := newFakeReports(t)
	s.AbuseIPDB = c
	d := draft()
	if len(fake.got) != 0 {
		t.Fatalf("a draft was sent: %v", fake.got)
	}
	reps, _ := d["reports"].([]any)
	if len(reps) != 1 {
		t.Fatalf("%v", d)
	}
	rep := reps[0].(map[string]any)
	comment, _ := rep["comment"].(string)
	if rep["client"] != "3.88.14.201" || !strings.HasPrefix(comment, "4 requests for files and pages that only somebody looking for a way in asks for (") || fmt.Sprint(rep["categories"]) != "[map[id:21 name:Web App Attack]]" {
		t.Errorf("%v", rep)
	}
	for _, no := range []string{"Zelda", "Quimby", "shop.example.com", "/.env", ".git", "lb-a"} {
		if strings.Contains(comment, no) {
			t.Errorf("it has %s: %s", no, comment)
		}
	}

	// It isn't there for the taking, and what is sent is what was shown: the
	// page can't put anything in it.
	for _, bad := range []string{`{}`, `{"id":"nope"}`} {
		if code, out := do(t, ts, "POST", "/api/abuse/abuseipdb", s.Token, bad); code != 404 || out["kind"] != "no_draft" {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}
	send := func(id any) (int, map[string]any) {
		return do(t, ts, "POST", "/api/abuse/abuseipdb", s.Token, fmt.Sprintf(`{"id":%q,"client":"8.8.8.8","reports":[{"client":"8.8.8.8","comment":"x"}],"comment":"x"}`, id))
	}
	// One that isn't taken can be sent again.
	fake.refuse["3.88.14.201"] = 500
	code, out := send(d["id"])
	if code != 200 || out["noted"] != false || out["id"] == nil || out["id"] == d["id"] || !strings.Contains(fmt.Sprint(out["results"]), "500") {
		t.Fatalf("refused: %d %v", code, out)
	}
	if code, _ := send(d["id"]); code != 404 {
		t.Errorf("the old one: %d", code)
	}
	delete(fake.refuse, "3.88.14.201")
	code, out = send(out["id"])
	if code != 200 || out["noted"] != true || out["id"] != nil || fmt.Sprint(out["results"]) != "[map[client:3.88.14.201 score:37 sent:true]]" {
		t.Errorf("sent: %d %v", code, out)
	}
	if want := "POST | /report | 3.88.14.201 | 21 | " + comment; len(fake.got) != 1 || fake.got[0] != want {
		t.Errorf("AbuseIPDB got %q, want %q", fake.got, want)
	}

	// It is on the timeline, and in the list of those sent. The next mail
	// doesn't say the network was told.
	code, out = do(t, ts, "POST", "/api/abuse/sent", s.Token, `{}`)
	list, _ := out["reports"].([]any)
	if code != 200 || len(list) != 1 || list[0].(map[string]any)["to"] != "AbuseIPDB" || list[0].(map[string]any)["label"] != "Abuse report on 3.88.14.201 sent to AbuseIPDB" {
		t.Errorf("sent list: %d %v", code, out)
	}
	if code, out = do(t, ts, "POST", "/api/abuse/draft", s.Token, about); code != 200 || len(out["reported"].([]any)) != 1 || strings.Contains(fmt.Sprint(out["text"]), "We reported it") {
		t.Errorf("draft after it: %d %v", code, out)
	}
}

func TestAbuseListNetwork(t *testing.T) {
	s, ts := setupWith(t, networkAttackLog)
	fake, c := newFakeReports(t)
	s.AbuseIPDB = c
	_, out := do(t, ts, "POST", "/api/abuse/draft", s.Token, `{"client":"3.88.14.201","also":["3.88.14.202"]}`)
	d, _ := out["abuseipdb"].(map[string]any)
	if reps, _ := d["reports"].([]any); len(reps) != 2 {
		t.Fatalf("%v", out)
	}
	// The key's day is used up at the second: the first is noted, the other
	// can be sent later.
	fake.refuse["3.88.14.202"] = 429
	code, out := do(t, ts, "POST", "/api/abuse/abuseipdb", s.Token, fmt.Sprintf(`{"id":%q}`, d["id"]))
	res, _ := out["results"].([]any)
	if code != 200 || len(res) != 2 || res[0].(map[string]any)["sent"] != true || !strings.Contains(fmt.Sprint(res[1]), "used up") || out["noted"] != true || out["id"] == nil {
		t.Fatalf("%d %v", code, out)
	}
	delete(fake.refuse, "3.88.14.202")
	if code, out = do(t, ts, "POST", "/api/abuse/abuseipdb", s.Token, fmt.Sprintf(`{"id":%q}`, out["id"])); code != 200 || len(out["results"].([]any)) != 1 || len(fake.got) != 2 {
		t.Errorf("the other: %d %v %v", code, out, fake.got)
	}
}

func TestAbuseListDrafts(t *testing.T) {
	var l abuseList
	for i := range abuseListMost + 5 {
		l.keep(abuseListDraft{ID: fmt.Sprint(i), at: time.Now()})
	}
	if _, ok := l.take("4"); ok || len(l.drafts) != abuseListMost {
		t.Errorf("%d kept", len(l.drafts))
	}
	if _, ok := l.take("5"); !ok {
		t.Error("the 50th newest is gone")
	}
	if _, ok := l.take("5"); ok {
		t.Error("taken twice")
	}
	l.drafts[0].at = time.Now().Add(-abuseListKeep - time.Minute)
	if _, ok := l.take(l.drafts[0].ID); ok {
		t.Error("an old one was taken")
	}
}

// Only the owner sends reports; a teammate isn't even shown them.
func TestTeamAbuseList(t *testing.T) {
	f := newTeamFixture(t, attackLog)
	fake, c := newFakeReports(t)
	f.s.AbuseIPDB = c
	code, out := f.do(t, f.teamURL, "POST", "/api/abuse/draft", f.alice, `{"client":"3.88.14.201"}`)
	if code != 200 || out["abuseipdb"] != nil {
		t.Errorf("alice's draft: %d %v", code, out)
	}
	_, out = f.do(t, f.owner, "POST", "/api/abuse/draft", f.s.Token, `{"client":"3.88.14.201"}`)
	d, _ := out["abuseipdb"].(map[string]any)
	if d == nil {
		t.Fatalf("the owner's draft: %v", out)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/abuseipdb", f.alice, fmt.Sprintf(`{"id":%q}`, d["id"])); code != 403 || len(fake.got) != 0 {
		t.Errorf("alice sent it: %d %v", code, out)
	}
	// Making files is anyone's: nothing is sent.
	if code, out := f.do(t, f.teamURL, "POST", "/api/unblock", f.carol, `{"list":"3.88.14.201"}`); code == 403 {
		t.Errorf("carol, unblock: %d %v", code, out)
	}
}

func TestUnblockAPI(t *testing.T) {
	s, ts := setup(t)
	for _, path := range []string{"/api/unblock", "/api/blockcheck"} {
		if code, _ := do(t, ts, "POST", path, "", `{"list":"203.0.113.50"}`); code != 403 {
			t.Errorf("%s, no token: %d", path, code)
		}
	}
	for _, bad := range []string{`{}`, `{"list":"hello"}`, `{"list":"203.0.113.50","from":"x"}`, `{"list":"203.0.113.50","from":"b","to":"a"}`} {
		if code, out := do(t, ts, "POST", "/api/blockcheck", s.Token, bad); code != 400 || out["error"] == "" {
			t.Errorf("check %s: %d %v", bad, code, out)
		}
	}
	code, out := do(t, ts, "POST", "/api/blockcheck", s.Token, `{"list":"192.0.2.99","last":-1}`)
	if code != 200 || out["unseen"] != 1.0 || len(out["addresses"].([]any)) != 1 {
		t.Errorf("check: %d %v", code, out)
	}
	for _, k := range []string{"files", "fixes", "notes", "logs"} {
		if _, ok := out[k].([]any); !ok {
			t.Errorf("%s: %v", k, out[k])
		}
	}
	for _, bad := range []string{`{}`, `{"list":"hello"}`, `{"list":"203.0.113.50","days":-1}`, `{"list":"203.0.113.50","days":3000}`} {
		if code, out := do(t, ts, "POST", "/api/unblock", s.Token, bad); code != 400 || out["error"] == "" {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}
}
