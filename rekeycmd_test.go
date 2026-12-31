package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/team"
)

const testNewKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"

type memKeyring map[string]string

func (k memKeyring) Get(_, a string) (string, error) {
	if v, ok := k[a]; ok {
		return v, nil
	}
	return "", cachekey.ErrNotFound
}
func (k memKeyring) Set(_, a, v string) error { k[a] = v; return nil }
func (k memKeyring) Delete(_, a string) error {
	if _, ok := k[a]; !ok {
		return cachekey.ErrNotFound
	}
	delete(k, a)
	return nil
}

func useMemKeyring(t *testing.T, k memKeyring) {
	was := cachekey.Keyring
	cachekey.Keyring = k
	t.Cleanup(func() { cachekey.Keyring = was })
}

// rekeyRig is a cache folder with one of each thing that is encrypted.
type rekeyRig struct {
	t        *testing.T
	o        rekeyOptions
	logs, db string
}

func newRekeyRig(t *testing.T) *rekeyRig {
	t.Helper()
	ownConfig(t)
	r := &rekeyRig{t: t, logs: t.TempDir()}
	r.o.hide, r.o.allow, r.o.reportDir = hidepaths.DefaultPath(), allowlist.DefaultPath(), filepath.Join(t.TempDir(), "reports")
	r.o.cacheDir, r.o.teamDir, r.o.queries = filepath.Join(t.TempDir(), "cache"), filepath.Join(t.TempDir(), "team"), queries.DefaultDir()
	r.o.extDir = os.Getenv("LOCAL_ATHENA_TEST_EXT_DIR")
	if r.o.extDir == "" {
		r.o.extDir = filepath.Join(os.TempDir(), fmt.Sprintf("local-athena-test-extensions-%d", os.Getuid()))
	}
	r.o.fetch = (&duckext.Fetcher{}).Fetch
	r.db = filepath.Join(r.o.cacheDir, "db", "x.enc.duckdb")
	if err := os.MkdirAll(filepath.Dir(r.db), 0o700); err != nil {
		t.Fatal(err)
	}
	line := `h2 2026-12-01T10:00:00.000000Z app/web/50dc6c495c0c9188 203.0.113.9:4711 10.0.0.1:80 0.001 0.010 0.000 200 200 34 366 "GET https://shop.example.com:443/quimby HTTP/2.0" "curl/8" - - arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web/73e2d6bc24d8a067 "Root=1-58337262-36d228ad5d99923122bbe354" "-" "-" 0 2026-12-01T10:00:00.000000Z "forward" "-" "-" "10.0.0.1:80" "200" "-" "-"`
	finding := `{"schemaVersion":"2.0","accountId":"123456789012","region":"us-east-1","id":"f1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/f1","type":"Recon:EC2/Portscan","severity":5,` +
		`"createdAt":"2026-12-01T10:00:00Z","updatedAt":"2026-12-01T10:00:00Z","title":"quimby","description":"quimby","resource":{"resourceType":"Instance"},"service":{"count":1,"eventLastSeen":"2026-12-01T09:59:00Z"}}`
	for name, text := range map[string]string{"a.log": line, "finding.json": finding} {
		if err := os.WriteFile(filepath.Join(r.logs, name), []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// rigReport is what the report that it keeps is called.
const rigReport = "incident-alb_logs-quimby.html"

// run is a run with the key, or in plain text if that is "": it adds a note, a query, a line to the access
// log, someone to the team, a pattern to hide, a known-good client and a report
// when add is set, and otherwise finds them.
func (r *rekeyRig) run(key string, add bool) {
	t := r.t
	t.Helper()
	var enc *encryption
	db, ext := strings.TrimSuffix(r.db, ".enc.duckdb")+".duckdb", ".json"
	if key != "" {
		release, err := holdKey(r.o.cacheDir)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		enc, db, ext = &encryption{key: key}, r.db, ".sealed"
	}
	events := filepath.Join(r.o.cacheDir, "events")
	eventsWere, silencesWere, closedWere, blockedWere := "", "", "", ""
	if enc != nil {
		eventsWere, silencesWere, closedWere = filepath.Join(events, "x.json"), filepath.Join(events, "x.silences.json"), filepath.Join(events, "x.closed.json")
		blockedWere = filepath.Join(events, "x.blocklist.json")
	}
	ek, err := enc.sealer(eventsPurpose)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := engine.ParseAlertRule("5xx>2%")
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: r.logs, Alerts: []engine.AlertRule{rule}, DBPath: db, EncryptionKey: key, ExtensionDir: r.o.extDir, FetchExtension: r.o.fetch,
		EventsPath: filepath.Join(events, "x"+ext), SilencesPath: filepath.Join(events, "x.silences"+ext), ClosedPath: filepath.Join(events, "x.closed"+ext), EventsKey: ek,
		EventsWere: eventsWere, SilencesWere: silencesWere, ClosedWere: closedWere,
		BlockedPath: filepath.Join(events, "x.blocklist"+ext), BlockedWere: blockedWere})
	if errors.Is(err, engine.ErrNoHTTPFS) {
		t.Skipf("DuckDB's httpfs extension can't be had here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	st, err := e.Load(context.Background())
	if err != nil || st.Rows != 2 || (st.FilesLoadedNow == 2) != add && key != "" {
		t.Fatalf("%+v %v", st, err)
	}
	srv := server.New(nil)
	srv.AllowedHosts = []string{"athena.example.com"}
	if srv.Queries, err = openSaved(r.o.queries, r.o.cacheDir, r.o.teamDir, enc); err != nil {
		t.Fatal(err)
	}
	ts, err := startTeam(cli{teamAddr: ":8643", teamURL: "https://athena.example.com:8643/", teamDir: r.o.teamDir}, srv, nil, enc, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ts.close()
	k, err := enc.sealer(teamLogPurpose)
	if err != nil {
		t.Fatal(err)
	}
	if add {
		// These two were there before, in plain text.
		for path, text := range map[string]string{r.o.hide: "/quimby/*\n", r.o.allow: "203.0.113.9 # quimby\n"} {
			writeFile(t, path, text)
		}
	}
	c := cli{hidePaths: r.o.hide, allowlist: r.o.allow, cacheDir: r.o.cacheDir}
	hide, err := c.openHide(nil, enc)
	if err != nil || hide.Rules().Label("/quimby/1") != "/quimby/{hidden}" {
		t.Errorf("what to hide: %v", err)
	}
	allow, err := c.openAllowlist(allowlist.Options{}, enc)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := allow.Current(); err != nil || len(l.Entries) != 1 {
		t.Errorf("the allowlist: %+v %v", l, err)
	}
	if err := os.MkdirAll(r.o.reportDir, 0o700); err != nil {
		t.Fatal(err)
	}
	reports, err := openKept(r.o.reportDir, enc)
	if err != nil {
		t.Fatal(err)
	}
	if add {
		if _, err := reports.Save(rigReport, "quimby's"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ts.store.Add("quimby", nil, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := e.AddEvent(engine.EventInput{Time: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Label: "quimby moved"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.AddSilence(engine.SilenceInput{For: time.Hour, Note: "quimby"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.CloseFinding(context.Background(), engine.ClosingInput{ID: "f1", Note: "quimby"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.KeepBlocklist(context.Background(), engine.BlockCheckRequest{List: "203.0.113.99"}); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.Queries.Save("quimby", "SELECT 'quimby'", false); err != nil {
			t.Fatal(err)
		}
		if err := ts.store.SetQueryAuthor(srv.Queries.Dir(), srv.Queries.Ref("quimby"), "ann"); err != nil {
			t.Fatal(err)
		}
		ts.log.Write(team.Entry{Time: time.Now(), Who: "ann", Method: "POST", Path: "/api/query", Status: 200, SQL: "SELECT 'quimby'"})
		return
	}
	if evs := e.Events(time.Time{}, time.Time{}, 10); len(evs) != 1 || evs[0].Label != "quimby moved" {
		t.Errorf("events: %+v", evs)
	}
	if s := e.Silences(); len(s) != 1 || s[0].Note != "quimby" {
		t.Errorf("silences: %+v", s)
	}
	if c := e.Closings(); len(c) != 1 || c[0].ID != "f1" || c[0].Note != "quimby" {
		t.Errorf("closed findings: %+v", c)
	}
	if k, err := e.KeptBlocklist(); err != nil || k == nil || k.Addresses != 1 {
		t.Errorf("the block list: %+v %v", k, err)
	}
	if q, err := srv.Queries.Get("quimby"); err != nil || q.SQL != "SELECT 'quimby'\n" {
		t.Errorf("the query: %+v %v", q, err)
	}
	if l, locked, err := reports.List(context.Background()); err != nil || locked != 0 || len(l) != 1 || l[0].Name != rigReport {
		t.Errorf("the report: %+v, %d locked, %v", l, locked, err)
	}
	if _, err := ts.store.Get("quimby"); err != nil {
		t.Errorf("the team: %v", err)
	}
	if by := ts.store.QueryAuthor(srv.Queries.Dir(), srv.Queries.Ref("quimby")); by != "ann" {
		t.Errorf("who saved it: %q", by)
	}
	if list, locked, err := team.ReadLog(r.o.teamDir, k, 0, ""); err != nil || locked != 0 || len(list) != 1 || list[0].SQL != "SELECT 'quimby'" {
		t.Errorf("the access log: %+v, %d locked, %v", list, locked, err)
	}
}

func (r *rekeyRig) rekey() error { return rekeyCache(context.Background(), r.o) }

// noPlain fails if anything it keeps has the text in plain.
func (r *rekeyRig) noPlain() { r.t.Helper(); r.noPlainBut() }

// noPlainBut is noPlain with files, by name, that may.
func (r *rekeyRig) noPlainBut(but ...string) {
	r.t.Helper()
	for _, dir := range []string{r.o.cacheDir, r.o.teamDir, filepath.Dir(r.o.hide), r.o.reportDir} {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() && !slices.Contains(but, d.Name()) {
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				for _, s := range []string{"quimby", "203.0.113.99", testCacheKey, testNewKey} {
					if bytes.Contains(b, []byte(s)) || strings.Contains(p, s) {
						r.t.Errorf("%s has %q in it", p, s)
					}
				}
			}
			return nil
		})
	}
}

func TestCacheRekey(t *testing.T) {
	r := newRekeyRig(t)
	r.run(testCacheKey, true)
	t.Setenv("TEST_OLD_KEY", testCacheKey)
	t.Setenv("TEST_NEW_KEY", testNewKey)
	r.o.from = cachekey.Flag{On: true, From: "env:TEST_OLD_KEY"}
	r.o.to = &cachekey.Flag{On: true, From: "env:TEST_NEW_KEY"}
	useMemKeyring(t, memKeyring{})

	r.o.dryRun = true
	if err := r.rekey(); err != nil {
		t.Fatal(err)
	}
	r.o.dryRun = false
	r.run(testCacheKey, false)

	// Not while it runs.
	release, err := holdKey(r.o.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.rekey(); !errors.Is(err, errRekeyInUse) {
		t.Errorf("while another runs: %v", err)
	}
	release()

	// Not with a key it hasn't.
	from := r.o.from
	t.Setenv("TEST_WRONG_KEY", strings.Repeat("w", 40))
	r.o.from.From = "env:TEST_WRONG_KEY"
	if err := r.rekey(); err == nil || !strings.Contains(err.Error(), "opens nothing") {
		t.Errorf("from another key: %v", err)
	}
	r.o.from = from
	r.run(testCacheKey, false)

	// What a crash damaged is left, and the rest gets the new key.
	damaged := filepath.Join(r.o.cacheDir, "events", "y.sealed")
	if err := os.WriteFile(damaged, []byte("LA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.rekey(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(damaged); err != nil || string(b) != "LA" {
		t.Errorf("the damaged file: %q %v", b, err)
	}
	r.noPlain()
	r.run(testNewKey, false)
	if m, err := readRekeyMark(r.o.cacheDir); m != nil || err != nil {
		t.Errorf("the mark is still there: %+v %v", m, err)
	}
	if err := r.rekey(); err != nil {
		t.Errorf("again: %v", err)
	}
	r.run(testNewKey, false)
}

func TestCacheRekeyCutShort(t *testing.T) {
	r := newRekeyRig(t)
	r.run(testCacheKey, true)
	k := memKeyring{cachekey.Account: testCacheKey}
	useMemKeyring(t, k)

	// The access log can't be read, so the last step fails.
	path := filepath.Join(r.o.teamDir, "access.sealed.log")
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.rekey(); err == nil {
		t.Fatal("no error")
	}
	if len(k) != 1 {
		t.Errorf("nothing was changed, but the keychain has %d entries", len(k))
	}
	plan, err := cachekey.PlanChange(&r.o.from, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(plan.Start(), writeRekeyMark(r.o.cacheDir, plan)); err != nil {
		t.Fatal(err)
	}
	c, err := sealed.NewChange(plan.Old, plan.New, eventsPurpose)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(r.o.cacheDir, "events"))
	if err != nil {
		t.Fatal(err)
	}
	if st, err := engine.RekeyNotes(root, "x.sealed", c, false); st != sealed.Old || err != nil {
		t.Fatal(st, err)
	}
	root.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".away", path); err != nil {
		t.Fatal(err)
	}

	// Half of it has the new key: nothing runs until the rest has.
	if _, err := holdKey(r.o.cacheDir); err == nil || !strings.Contains(err.Error(), "was cut short") {
		t.Errorf("a run in between: %v", err)
	}
	if err := runQueries([]string{"export", "-", "--encrypt-cache", "--cache-dir", r.o.cacheDir}, new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "was cut short") {
		t.Errorf("an export in between: %v", err)
	}
	t.Setenv("TEST_OLD_KEY", testCacheKey)
	t.Setenv("TEST_NEW_KEY", testNewKey)
	other := r.o
	other.from = cachekey.Flag{On: true, From: "env:TEST_OLD_KEY"}
	other.to = &cachekey.Flag{On: true, From: "env:TEST_NEW_KEY"}
	if err := rekeyCache(context.Background(), other); err == nil || !strings.Contains(err.Error(), "between other keys") {
		t.Errorf("a change to a third key: %v", err)
	}
	if err := r.rekey(); err != nil {
		t.Fatal(err)
	}
	if k[cachekey.Account] != plan.New || k[cachekey.PreviousAccount] != testCacheKey || len(k) != 2 {
		t.Errorf("the keychain has %d entries, and not the new key", len(k))
	}
	r.run(plan.New, false)
	r.noPlain()

	// Another cache folder still has the one before.
	two := newRekeyRig(t)
	two.run(testCacheKey, true)
	two.o.to = &cachekey.Flag{On: true}
	if err := two.rekey(); err != nil {
		t.Fatal(err)
	}
	two.run(plan.New, false)
}

func TestCacheRekeyArgs(t *testing.T) {
	ownConfig(t)
	useMemKeyring(t, memKeyring{})
	dir := t.TempDir()
	t.Setenv("TEST_OLD_KEY", testCacheKey)
	for _, c := range []struct {
		args []string
		err  string
	}{
		{[]string{"./logs"}, "takes no sources"},
		{[]string{"--encrypt-cache", "env:TEST_OLD_KEY"}, "with an ="},
		{[]string{"--to", testNewKey}, "--to is the new key"},
		{[]string{"--to", "false"}, "--to is the new key"},
		{[]string{"--encrypt-cache=env:TEST_OLD_KEY"}, "say where the new key is"},
		{[]string{"--encrypt-cache=env:TEST_OLD_KEY", "--to", "env:TEST_OLD_KEY"}, "same as the old one"},
		{nil, "no key in this machine's keychain"},
		{[]string{"--cache-dir", filepath.Join(dir, "none")}, "no cache folder"},
	} {
		err := runCache(append([]string{"rekey", "--cache-dir", dir}, c.args...))
		if err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), testNewKey) {
			t.Errorf("%v: %v, want %q", c.args, err, c.err)
		}
	}
	// As Docker Compose gives the old one.
	t.Setenv("LOCAL_ATHENA_ENCRYPT_CACHE", "env:TEST_OLD_KEY")
	t.Setenv("LOCAL_ATHENA_TO", "env:TEST_OTHER")
	if err := runCache([]string{"rekey", "--cache-dir", dir}); err == nil || !strings.Contains(err.Error(), "say where the new key is") {
		t.Errorf("%v", err)
	}
	t.Setenv("TEST_NEW_KEY", testNewKey)
	if err := runCache([]string{"rekey", "--cache-dir", dir, "--to", "env:TEST_NEW_KEY"}); err != nil {
		t.Errorf("an empty cache: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 || ents[0].Name() != filelock.Name {
		t.Errorf("the empty cache has %v", ents)
	}
}
