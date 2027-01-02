package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/sample"
	"github.com/pcmerc/local-athena/internal/team"
)

// teamFixture serves the owner's address and a team address, as
// local-athena --team does, with alice (every right), bob (seeing only)
// and carol (notes).
type teamFixture struct {
	s                 *Server
	owner, teamURL    string
	alice, bob, carol string
	client            *http.Client // trusts the team certificate
	teamDir           string
}

func newTeamFixture(t *testing.T, mods ...func(*engine.Options)) *teamFixture {
	t.Helper()
	return newTeamFixtureWith(t, nil, mods...)
}

// newTeamFixtureWith is newTeamFixture, with setup run on the server
// before it serves.
func newTeamFixtureWith(t *testing.T, setup func(*teamFixture), mods ...func(*engine.Options)) *teamFixture {
	t.Helper()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 200, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	o := engine.Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json")}
	for _, m := range mods {
		m(&o)
	}
	e, err := engine.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Sandbox(ctx); err != nil {
		t.Fatal(err)
	}
	f := &teamFixture{teamDir: t.TempDir()}
	store, err := team.Open(f.teamDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, f.alice, err = store.Add("alice", team.Rights, ""); err != nil {
		t.Fatal(err)
	}
	if _, f.bob, err = store.Add("bob", nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, f.carol, err = store.Add("carol", []string{team.Notes}, ""); err != nil {
		t.Fatal(err)
	}
	log, err := team.OpenLog(f.teamDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := team.SelfSigned(f.teamDir, team.LocalNames(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := New(e)
	s.Team, s.TeamLog = store, log
	s.Queries = queries.New(t.TempDir())
	if err := s.Listen("127.0.0.1", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.ListenTeam("127.0.0.1:0", cert); err != nil {
		t.Fatal(err)
	}
	f.s, f.teamURL = s, strings.TrimSuffix(s.TeamURL(), "/")
	if setup != nil {
		setup(f)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		log.Close()
		e.Close()
	})
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.TLS.Certificate[0])
	pool.AddCert(leaf)
	f.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	f.s, f.owner, f.teamURL = s, strings.TrimSuffix(s.URL(), "/"), strings.TrimSuffix(s.TeamURL(), "/")
	return f
}

func (f *teamFixture) do(t *testing.T, base, method, path, token, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(res.Body)
	json.Unmarshal(b, &out)
	return res.StatusCode, out
}

// Only the owner adds to the allowlist, and only the owner learns where
// it is: a teammate who could add to it could hide clients from everyone.
func TestTeamAllowlist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	a, err := allowlist.Open(path, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f := newTeamFixture(t, func(o *engine.Options) { o.Allowlist = a })
	for _, tok := range []string{f.alice, f.bob} {
		if code, out := f.do(t, f.teamURL, "POST", "/api/allowlist", tok, `{"client":"203.0.113.7"}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("teammate added: %d %v", code, out)
		}
		if code, out := f.do(t, f.teamURL, "POST", "/api/allowlist/review", tok, `{}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("teammate reviewed: %d %v", code, out)
		}
		if code, out := f.do(t, f.teamURL, "POST", "/api/allowlist/remove", tok, `{"line":1,"text":"x"}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("teammate removed: %d %v", code, out)
		}
		// Nor silences alerts: that quiets them for everyone.
		if code, out := f.do(t, f.teamURL, "POST", "/api/silences", tok, `{"minutes":60}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("teammate silenced: %d %v", code, out)
		}
		if code, out := f.do(t, f.teamURL, "POST", "/api/silences/end", tok, `{"id":"x"}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("teammate ended a silence: %d %v", code, out)
		}
		// Nor closes a finding, which takes it out of everyone's alerts.
		for _, path := range []string{"/api/findings/close", "/api/findings/reopen", "/api/findings/pick"} {
			if code, out := f.do(t, f.teamURL, "POST", path, tok, `{"id":"x"}`); code != 403 || out["kind"] != "forbidden" {
				t.Errorf("a teammate at %s: %d %v", path, code, out)
			}
		}
		// Nor sees what a --keep would delete: setting one is the owner's.
		if code, out := f.do(t, f.teamURL, "POST", "/api/keep/preview", tok, `{"keep":"1h"}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("a teammate's keep preview: %d %v", code, out)
		}
		code, out := f.do(t, f.teamURL, "GET", "/api/info", tok, "")
		if info, _ := out["allowlist"].(map[string]any); code != 200 || info == nil || info["file"] != nil || info["can_add"] != false {
			t.Errorf("teammate's info: %d %v", code, out["allowlist"])
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a teammate's request made the file: %v", err)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/allowlist", f.s.Token, `{"client":"203.0.113.7"}`); code != 200 || out["added"] != true {
		t.Errorf("owner: %d %v", code, out)
	}
}

// TestTeamHiddenPaths: teammates learn that paths are hidden, not which
// nor where that is kept, and can't change them.
func TestTeamHiddenPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(path, []byte("/api/items/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hf, err := hidepaths.Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	f := newTeamFixture(t, func(o *engine.Options) { o.Hide = hf })
	info := func(base, token string) (map[string]any, string) {
		t.Helper()
		code, out := f.do(t, base, "GET", "/api/info", token, "")
		if code != 200 {
			t.Fatal(code, out)
		}
		h, _ := out["hide_paths"].(map[string]any)
		return h, fmt.Sprint(out)
	}
	if h, _ := info(f.owner, f.s.Token); h["file"] != path || h["count"] != 1.0 || h["can_add"] != true {
		t.Errorf("the owner's: %v", h)
	}
	if h, all := info(f.teamURL, f.alice); fmt.Sprint(h) != "map[active:true]" || strings.Contains(all, path) {
		t.Errorf("a teammate's: %v", h)
	}
	for _, p := range []string{"/api/hidden-paths", "/api/hidden-paths/add", "/api/hidden-paths/preview", "/api/hidden-paths/find", "/api/hidden-paths/change", "/api/hidden-paths/remove"} {
		if code, out := f.do(t, f.teamURL, "POST", p, f.alice, `{"line":1,"was":"/api/items/*","pattern":"/a/*"}`); code != 403 || strings.Contains(fmt.Sprint(out), path) {
			t.Errorf("%s: %d %v", p, code, out)
		}
	}
	if b, _ := os.ReadFile(path); string(b) != "/api/items/*\n" {
		t.Errorf("file: %q", b)
	}

	// A mistake in the file is the owner's to read of too.
	if err := os.WriteFile(path, []byte("/api/items/*\nno/jane-doe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/reload", f.s.Token, "{}"); code != 200 || !strings.Contains(fmt.Sprint(out["hide_problem"]), "line 2") {
		t.Errorf("reload with a mistake: %d %v", code, out["hide_problem"])
	}
	if _, all := info(f.owner, f.s.Token); !strings.Contains(all, "line 2") {
		t.Error("the owner isn't told of the mistake")
	}
	if _, all := info(f.teamURL, f.alice); strings.Contains(all, "line 2") || strings.Contains(all, "jane-doe") {
		t.Error("a teammate reads the mistake")
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/query", f.alice, `{"sql":"SELECT count(*) FROM alb_logs WHERE request_url ~ '/api/items/[0-9]'"}`); code != 200 || fmt.Sprint(out["rows"]) != "[[0]]" {
		t.Errorf("after a mistake in the file: %d %v", code, out)
	}
}

func TestTeamAddresses(t *testing.T) {
	f := newTeamFixture(t)
	if !strings.HasPrefix(f.teamURL, "https://127.0.0.1:") {
		t.Fatalf("team URL %s", f.teamURL)
	}
	// HTTPS only.
	plain := "http" + strings.TrimPrefix(f.teamURL, "https")
	if res, err := http.Get(plain + "/api/info"); err == nil {
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 400 || strings.Contains(string(b), "duckdb") {
			t.Errorf("plain HTTP: %d %s", res.StatusCode, b)
		}
	}
	// No one's link works without one.
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", "", ""); code != 403 || out["kind"] != "token" {
		t.Errorf("no link: %d %v", code, out)
	}
	// The owner's link works only on the owner's address.
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", f.s.Token, ""); code != 403 || !strings.Contains(out["error"].(string), "only on their own computer") {
		t.Errorf("owner's link on the team address: %d %v", code, out)
	}
	// And a teammate's only on the team address.
	if code, out := f.do(t, f.owner, "GET", "/api/info", f.alice, ""); code != 403 || !strings.Contains(out["error"].(string), "alice's team link") {
		t.Errorf("alice's link on the owner's address: %d %v", code, out)
	}
	code, info := f.do(t, f.teamURL, "GET", "/api/info", f.alice, "")
	if code != 200 {
		t.Fatalf("alice's info: %d %v", code, info)
	}
	if me, _ := info["me"].(map[string]any); me["name"] != "alice" || len(me["can"].([]any)) != 4 {
		t.Errorf("me: %v", info["me"])
	}
	if info["db_path"] != "" || info["team"] != nil || info["ask"] != nil {
		t.Errorf("alice sees db_path %v, team %v, ask %v", info["db_path"], info["team"], info["ask"])
	}
	code, info = f.do(t, f.owner, "GET", "/api/info", f.s.Token, "")
	if tm, _ := info["team"].(map[string]any); code != 200 || tm["url"] != f.teamURL+"/" || len(tm["fingerprint"].(string)) != 95 || info["me"] != nil {
		t.Errorf("owner's info: %d team %v me %v", code, info["team"], info["me"])
	}
	// No metrics and no team management on the team address.
	f.s.MetricsToken = "m"
	req, _ := http.NewRequest("GET", f.teamURL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer m")
	if res, err := f.client.Do(req); err != nil || res.StatusCode != 404 {
		t.Errorf("metrics on the team address: %v %v", res, err)
	}
	if code, _ := f.do(t, f.teamURL, "GET", "/api/team", f.alice, ""); code != 404 {
		t.Errorf("team list on the team address: %d", code)
	}
	// The page itself loads for anyone, and holds nothing.
	if res, err := f.client.Get(f.teamURL + "/"); err != nil || res.StatusCode != 200 || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("page: %v %v", res, err)
	}
	// A name the address does not answer to (DNS rebinding).
	req, _ = http.NewRequest("GET", f.teamURL+"/api/info", nil)
	req.Host = "evil.example"
	req.Header.Set(TokenHeader, f.alice)
	if res, err := f.client.Do(req); err != nil || res.StatusCode != 403 {
		t.Errorf("rebinding: %v %v", res, err)
	}
}

func TestTeamRights(t *testing.T) {
	f := newTeamFixture(t)
	dash := `{"table":"alb_logs"}`
	for _, tok := range []string{f.alice, f.bob, f.carol} {
		if code, out := f.do(t, f.teamURL, "POST", "/api/dashboard", tok, dash); code != 200 {
			t.Errorf("dashboard: %d %v", code, out)
		}
		if code, out := f.do(t, f.teamURL, "GET", "/api/queries", tok, ""); code != 200 || out["dir"] != nil {
			t.Errorf("saved queries: %d %v", code, out)
		}
	}
	// Seeing only: bob.
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/query", `{"sql":"SELECT 1"}`},
		{"GET", "/api/progress?id=x", ""},
		{"POST", "/api/cancel", `{"query_id":"x"}`},
		{"POST", "/api/events", `{"action":"add","time":"2026-12-15T14:05Z","label":"x"}`},
		{"PUT", "/api/queries/x", `{"sql":"SELECT 1"}`},
		{"DELETE", "/api/queries/x", ""},
		{"POST", "/api/reload", ""},
		{"POST", "/api/ask", `{"question":"x"}`},
		{"POST", "/api/replay", `{"last":-1,"base":"https://staging.example.com"}`},
	} {
		if code, out := f.do(t, f.teamURL, c.method, c.path, f.bob, c.body); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("bob %s %s: %d %v", c.method, c.path, code, out)
		}
	}
	// Owner only, whatever rights.
	for _, p := range []string{"/api/reload", "/api/ask", "/api/opened", "/api/user-opened", "/api/watched/add", "/api/watched/remove"} {
		if code, out := f.do(t, f.teamURL, "POST", p, f.alice, `{}`); code != 403 || !strings.Contains(out["error"].(string), "only the person running") {
			t.Errorf("alice %s: %d %v", p, code, out)
		}
	}
	if code, out := f.do(t, f.teamURL, "GET", "/api/watched", f.alice, ""); code != 403 {
		t.Errorf("alice's watched records: %d %v", code, out)
	}
	res, err := f.client.PostForm(f.teamURL+"/api/export", url.Values{"token": {f.bob}, "sql": {"SELECT 1"}})
	if err != nil || res.StatusCode != 403 {
		t.Errorf("bob's export: %v %v", res, err)
	}

	// alice, who can run SQL, can make a replay script; the owner too.
	for _, who := range []struct{ base, tok string }{{f.teamURL, f.alice}, {f.owner, f.s.Token}} {
		code, out := f.do(t, who.base, "POST", "/api/replay", who.tok, `{"last":-1,"base":"https://staging.example.com"}`)
		if code != 200 || !strings.Contains(out["script"].(string), `executor: "ramping-arrival-rate"`) || out["requests"].(float64) < 1 {
			t.Errorf("replay: %d %.300v", code, out)
		}
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/replay", f.alice, `{"last":-1,"base":"https://u:p@staging.example.com"}`); code != 400 || !strings.Contains(out["error"].(string), "password") {
		t.Errorf("replay with a password: %d %v", code, out)
	}

	// alice runs her own SQL, read-only.
	code, out := f.do(t, f.teamURL, "POST", "/api/query", f.alice, `{"sql":"SELECT count(*) AS n FROM alb_logs","query_id":"q1"}`)
	if code != 200 || out["query_id"] != "q1" {
		t.Fatalf("alice's query: %d %v", code, out)
	}
	for _, q := range []string{"CREATE TABLE x AS SELECT 1", "SELECT * FROM checkpoint()", "SELECT current_setting('allowed_directories')", "SELECT 1; DROP VIEW alb_logs"} {
		body, _ := json.Marshal(map[string]string{"sql": q})
		if code, out := f.do(t, f.teamURL, "POST", "/api/query", f.alice, string(body)); code != 400 || out["kind"] != "read_only" {
			t.Errorf("alice %s: %d %v", q, code, out)
		}
	}
	res, err = f.client.PostForm(f.teamURL+"/api/export", url.Values{"token": {f.alice}, "sql": {"SELECT 1 AS one"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(b) != "one\n1\n" {
		t.Errorf("alice's export: %d %q", res.StatusCode, b)
	}
	res, _ = f.client.PostForm(f.teamURL+"/api/export", url.Values{"token": {f.alice}, "sql": {"SELECT * FROM force_checkpoint()"}})
	b, _ = io.ReadAll(res.Body)
	if res.StatusCode != 400 || !strings.Contains(string(b), "force_checkpoint") {
		t.Errorf("alice's export of force_checkpoint(): %d %s", res.StatusCode, b)
	}
	// The owner is not held to read-only SQL.
	if code, out := f.do(t, f.owner, "POST", "/api/query", f.s.Token, `{"sql":"SELECT current_setting('TimeZone') AS tz"}`); code != 200 {
		t.Errorf("owner's query: %d %v", code, out)
	}
}

func TestTeamQueryIDs(t *testing.T) {
	f := newTeamFixture(t)
	f.s.Team.SetRights("carol", []string{team.SQL})
	started := make(chan struct{})
	result := make(chan int, 1)
	go func() {
		close(started)
		code, _ := f.do(t, f.teamURL, "POST", "/api/query", f.alice, `{"sql":"SELECT count(*) FROM range(100000000000) a","query_id":"slow"}`)
		result <- code
	}()
	<-started
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, p := f.do(t, f.teamURL, "GET", "/api/progress?id=slow", f.alice, "")
		if p["done"] == false {
			if p["query_id"] != "slow" {
				t.Errorf("progress id %v", p["query_id"])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow query never showed as running")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Someone else can neither see it nor stop it, the owner included (the
	// owner's IDs are their own).
	if _, p := f.do(t, f.teamURL, "GET", "/api/progress?id=slow", f.carol, ""); p["done"] != true {
		t.Errorf("carol sees alice's query: %v", p)
	}
	if _, out := f.do(t, f.teamURL, "POST", "/api/cancel", f.carol, `{"query_id":"slow"}`); out["cancelled"] != false {
		t.Errorf("carol stopped alice's query: %v", out)
	}
	if _, out := f.do(t, f.owner, "POST", "/api/cancel", f.s.Token, `{"query_id":"slow"}`); out["cancelled"] != false {
		t.Errorf("an owner's ID stopped alice's query: %v", out)
	}
	if _, out := f.do(t, f.teamURL, "POST", "/api/cancel", f.alice, `{"query_id":"slow"}`); out["cancelled"] != true {
		t.Errorf("alice could not stop her query: %v", out)
	}
	if code := <-result; code != 400 {
		t.Errorf("the stopped query: %d", code)
	}
}

func TestTeamQueryLimit(t *testing.T) {
	s := &Server{}
	alice := caller{Person: team.Person{Name: "Alice"}}
	var dones []func()
	for range maxTeamQueries {
		done, err := s.startQuery(alice)
		if err != nil {
			t.Fatal(err)
		}
		dones = append(dones, done)
	}
	if _, err := s.startQuery(caller{Person: team.Person{Name: "alice"}}); err == nil {
		t.Error("alice started one too many")
	}
	if done, err := s.startQuery(caller{Person: team.Person{Name: "bob"}}); err != nil {
		t.Error("bob was held up by alice's")
	} else {
		done()
	}
	if _, err := s.startQuery(caller{Owner: true}); err != nil {
		t.Error("the owner was limited")
	}
	dones[0]()
	if done, err := s.startQuery(alice); err != nil {
		t.Errorf("after one finished: %v", err)
	} else {
		done()
	}
}

func TestTeamNotes(t *testing.T) {
	f := newTeamFixture(t)
	code, ev := f.do(t, f.teamURL, "POST", "/api/events", f.carol, `{"action":"add","time":"2026-12-15T14:05Z","label":"Deploy","note":"from carol"}`)
	if code != 200 || ev["author"] != "carol" {
		t.Fatalf("carol's note: %d %v", code, ev)
	}
	id := ev["id"].(string)
	if code, out := f.do(t, f.teamURL, "POST", "/api/events", f.alice, `{"action":"edit","id":"`+id+`","time":"2026-12-15T14:05Z","label":"Mine now"}`); code != 403 {
		t.Errorf("alice edited carol's note: %d %v", code, out)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/events", f.alice, `{"action":"delete","id":"`+id+`"}`); code != 403 {
		t.Errorf("alice deleted carol's note: %d %v", code, out)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/events", f.carol, `{"action":"edit","id":"`+id+`","time":"2026-12-15T14:06Z","label":"Deploy v2"}`); code != 200 || out["author"] != "carol" {
		t.Errorf("carol's edit: %d %v", code, out)
	}
	// The owner's notes have no author, and the owner may change anyone's.
	code, own := f.do(t, f.owner, "POST", "/api/events", f.s.Token, `{"action":"add","time":"2026-12-15T15:00Z","label":"Owner's"}`)
	if code != 200 || own["author"] != nil {
		t.Errorf("owner's note: %d %v", code, own)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/events", f.carol, `{"action":"delete","id":"`+own["id"].(string)+`"}`); code != 403 {
		t.Errorf("carol deleted the owner's note: %d %v", code, out)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/events", f.s.Token, `{"action":"delete","id":"`+id+`"}`); code != 200 {
		t.Errorf("owner's delete of carol's note: %d %v", code, out)
	}
}

func TestTeamSavedQueries(t *testing.T) {
	f := newTeamFixture(t)
	f.s.Team.SetRights("carol", []string{team.Queries})
	put := func(base, tok, name, sql string, replace bool) (int, map[string]any) {
		body, _ := json.Marshal(map[string]any{"sql": sql, "replace": replace})
		return f.do(t, base, "PUT", "/api/queries/"+url.PathEscape(name), tok, string(body))
	}
	if code, out := put(f.teamURL, f.alice, "alice top", "SELECT request_url, count(*) FROM alb_logs GROUP BY 1", false); code != 200 || out["author"] != "alice" {
		t.Fatalf("alice's save: %d %v", code, out)
	}
	if code, out := put(f.teamURL, f.alice, "bad", "CREATE TABLE x AS SELECT 1", false); code != 400 || !strings.Contains(out["error"].(string), "read-only") {
		t.Errorf("alice saved a CREATE: %d %v", code, out)
	}
	if code, out := put(f.teamURL, f.alice, "bad", "SELECT * FROM query('SELECT 1')", false); code != 400 {
		t.Errorf("alice saved query(): %d %v", code, out)
	}
	if code, _ := put(f.owner, f.s.Token, "owner one", "CREATE TEMP TABLE t AS SELECT 1", false); code != 200 {
		t.Errorf("owner's save: %d", code)
	}
	_, list := f.do(t, f.owner, "GET", "/api/queries", f.s.Token, "")
	authors := map[string]any{}
	for _, q := range list["queries"].([]any) {
		m := q.(map[string]any)
		authors[m["name"].(string)] = m["author"]
	}
	if authors["alice top"] != "alice" || authors["owner one"] != nil || len(authors) != 2 {
		t.Errorf("authors: %v", authors)
	}
	if list["dir"] == nil {
		t.Error("the owner doesn't see the folder")
	}
	if _, q := f.do(t, f.teamURL, "GET", "/api/queries/alice%20top", f.carol, ""); q["author"] != "alice" {
		t.Errorf("get: %v", q)
	}
	// carol can neither replace nor delete alice's, or the owner's.
	for _, name := range []string{"alice top", "owner one"} {
		if code, _ := put(f.teamURL, f.carol, name, "SELECT 2", false); code != 409 {
			t.Errorf("carol's save over %q without replace: %d", name, code)
		}
		if code, out := put(f.teamURL, f.carol, name, "SELECT 2", true); code != 403 {
			t.Errorf("carol replaced %q: %d %v", name, code, out)
		}
		if code, out := f.do(t, f.teamURL, "DELETE", "/api/queries/"+url.PathEscape(name), f.carol, ""); code != 403 {
			t.Errorf("carol deleted %q: %d %v", name, code, out)
		}
	}
	if code, _ := f.do(t, f.teamURL, "DELETE", "/api/queries/nope", f.carol, ""); code != 404 {
		t.Errorf("carol's delete of nothing: %d", code)
	}
	// alice changes and deletes her own.
	if code, out := put(f.teamURL, f.alice, "alice top", "SELECT 3", true); code != 200 || out["author"] != "alice" {
		t.Errorf("alice's replace: %d %v", code, out)
	}
	// The owner replacing it makes it the owner's.
	if code, out := put(f.owner, f.s.Token, "alice top", "SELECT 4", true); code != 200 || out["author"] != nil {
		t.Errorf("owner's replace: %d %v", code, out)
	}
	if code, _ := f.do(t, f.teamURL, "DELETE", "/api/queries/alice%20top", f.alice, ""); code != 403 {
		t.Errorf("alice deleted what is now the owner's: %d", code)
	}
	if code, _ := put(f.teamURL, f.alice, "mine", "SELECT 5", false); code != 200 {
		t.Fatal("alice's second save")
	}
	if code, _ := f.do(t, f.teamURL, "DELETE", "/api/queries/mine", f.alice, ""); code != 200 {
		t.Errorf("alice's delete of her own")
	}
	if a := f.s.Team.QueryAuthor(f.s.Queries.Dir(), "mine"); a != "" {
		t.Errorf("author left behind: %q", a)
	}
	// A query alice pins shows on everyone's dashboard as hers. What it can
	// do is judged with its placeholders filled in.
	if code, out := put(f.teamURL, f.alice, "alice drops", "-- panel: table\nDROP TABLE {table}", false); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "read-only") {
		t.Errorf("alice's DROP: %d %v", code, out)
	}
	if code, out := put(f.teamURL, f.alice, "alice pin", "-- panel: table\nSELECT elb_status_code, count(*) AS n FROM {table} WHERE time >= {from} AND {filter} GROUP BY 1", false); code != 200 {
		t.Fatalf("alice's pin: %d %v", code, out)
	}
	code, out := f.do(t, f.teamURL, "POST", "/api/panels", f.bob, `{"last":-1}`)
	if code != 200 {
		t.Fatalf("bob's panels: %d %v", code, out)
	}
	var found bool
	for _, p := range out["panels"].([]any) {
		m := p.(map[string]any)
		if m["name"] == "alice pin" {
			found = true
			if m["author"] != "alice" || m["error"] != nil {
				t.Errorf("alice's panel: %v", m)
			}
		}
	}
	if !found {
		t.Errorf("no panel for alice's pin: %v", out)
	}
}

func TestTeamManage(t *testing.T) {
	f := newTeamFixture(t)
	code, info := f.do(t, f.owner, "GET", "/api/team", f.s.Token, "")
	if code != 200 || len(info["people"].([]any)) != 3 || info["url"] != f.teamURL+"/" || info["self_signed"] != true {
		t.Fatalf("team: %d %v", code, info)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/team", f.s.Token, `{"action":"add","name":"dave","can":["sql"]}`); code != 200 ||
		!strings.HasPrefix(out["link"].(string), f.teamURL+"/#token=") {
		t.Fatalf("add: %d %v", code, out)
	} else {
		dave := strings.TrimPrefix(out["link"].(string), f.teamURL+"/#token=")
		if code, me := f.do(t, f.teamURL, "GET", "/api/info", dave, ""); code != 200 || me["me"].(map[string]any)["name"] != "dave" {
			t.Errorf("dave's link: %d", code)
		}
	}
	for body, want := range map[string]int{
		`{"action":"add","name":"dave"}`:                409,
		`{"action":"add","name":"<script>"}`:            400,
		`{"action":"add","name":"eve","can":["admin"]}`: 400,
		`{"action":"link","name":"nobody"}`:             404,
		`{"action":"promote","name":"dave"}`:            400,
	} {
		if code, out := f.do(t, f.owner, "POST", "/api/team", f.s.Token, body); code != want {
			t.Errorf("%s: %d %v, want %d", body, code, out, want)
		}
	}
	// A new link for alice: the old one stops working at once.
	code, out := f.do(t, f.owner, "POST", "/api/team", f.s.Token, `{"action":"link","name":"alice"}`)
	if code != 200 {
		t.Fatalf("link: %d %v", code, out)
	}
	if code, _ := f.do(t, f.teamURL, "GET", "/api/info", f.alice, ""); code != 403 {
		t.Errorf("alice's old link: %d", code)
	}
	alice := strings.TrimPrefix(out["link"].(string), f.teamURL+"/#token=")
	if code, _ := f.do(t, f.teamURL, "GET", "/api/info", alice, ""); code != 200 {
		t.Errorf("alice's new link: %d", code)
	}
	// Revoking bob, and taking carol's notes away.
	if code, out := f.do(t, f.owner, "POST", "/api/team", f.s.Token, `{"action":"revoke","name":"bob"}`); code != 200 || out["person"].(map[string]any)["active"] != false {
		t.Errorf("revoke: %d %v", code, out)
	}
	if code, _ := f.do(t, f.teamURL, "GET", "/api/info", f.bob, ""); code != 403 {
		t.Errorf("bob after he was revoked: %d", code)
	}
	f.do(t, f.owner, "POST", "/api/team", f.s.Token, `{"action":"rights","name":"carol","can":[]}`)
	if code, _ := f.do(t, f.teamURL, "POST", "/api/events", f.carol, `{"action":"add","time":"2026-12-15T14:05Z","label":"x"}`); code != 403 {
		t.Errorf("carol's note after her rights went: %d", code)
	}
	// Teammates can't manage the team, on either address.
	if code, _ := f.do(t, f.owner, "GET", "/api/team", alice, ""); code != 403 {
		t.Errorf("alice's team list on the owner's address: %d", code)
	}

	// The access log: who did what, the SQL, and the refused links; not
	// the page's polls.
	f.do(t, f.teamURL, "POST", "/api/query", alice, `{"sql":"SELECT 42 AS answer","query_id":"q"}`)
	f.do(t, f.teamURL, "GET", "/api/status", alice, "")
	code, lg := f.do(t, f.owner, "GET", "/api/team/log?n=50", f.s.Token, "")
	if code != 200 {
		t.Fatalf("log: %d %v", code, lg)
	}
	entries := lg["entries"].([]any)
	first := entries[0].(map[string]any)
	if first["who"] != "alice" || first["sql"] != "SELECT 42 AS answer" || first["path"] != "/api/query" || first["status"] != 200.0 {
		t.Errorf("newest entry: %v", first)
	}
	var refused, polls int
	for _, e := range entries {
		m := e.(map[string]any)
		if m["who"] == nil && m["status"] == 403.0 {
			refused++
		}
		if m["path"] == "/api/status" {
			polls++
		}
	}
	if refused < 2 || polls != 0 {
		t.Errorf("%d refused, %d polls in %v", refused, polls, entries)
	}
	if code, lg := f.do(t, f.owner, "GET", "/api/team/log?who=carol", f.s.Token, ""); code != 200 || len(lg["entries"].([]any)) != 1 {
		t.Errorf("carol's log: %v", lg)
	}
	_, info = f.do(t, f.owner, "GET", "/api/team", f.s.Token, "")
	for _, p := range info["people"].([]any) {
		m := p.(map[string]any)
		if m["name"] == "alice" && m["last_seen"] == nil {
			t.Error("alice has no last seen")
		}
	}

	// A page with no link yet asks with none: that isn't a guess, and
	// doesn't count.
	for range maxBadLinks + 5 {
		f.do(t, f.teamURL, "GET", "/api/info", "", "")
	}
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", alice, ""); code != 200 {
		t.Errorf("after requests with no link: %d %v", code, out)
	}
	// An address that sends bad links is held off, good links and all.
	for range maxBadLinks {
		f.do(t, f.teamURL, "GET", "/api/info", "wrong", "")
	}
	if code, out := f.do(t, f.teamURL, "GET", "/api/info", alice, ""); code != 429 {
		t.Errorf("after %d bad links: %d %v", maxBadLinks, code, out)
	}
}

func TestBadLinkCounter(t *testing.T) {
	var b badLinkCounter
	t0 := time.Now()
	for i := range maxBadLinks {
		if b.held("10.0.0.1", t0) {
			t.Fatalf("held after %d", i)
		}
		b.add("10.0.0.1", t0)
	}
	if !b.held("10.0.0.1", t0.Add(30*time.Second)) || b.held("10.0.0.2", t0) {
		t.Error("held the wrong address")
	}
	if b.held("10.0.0.1", t0.Add(time.Minute)) {
		t.Error("still held after the minute")
	}
}
