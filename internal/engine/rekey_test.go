package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

const newKey = "another test key, of more than thirty-two characters"

// rekeyCache makes an encrypted cache with a few logs in it, and what people
// add to one.
func rekeyCache(t *testing.T) (Options, string) {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := range 300 {
		lines = append(lines, albLine(at.Add(time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/zebra/"+fmt.Sprint(i), 0.01))
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), append(lines, "not a log line of zebra")...)
	writeGz(t, filepath.Join(dir, "b.log.gz"), `{"timestamp":1764590400000,"message":"zebra said","logGroup":"/aws/lambda/x","logStream":"s","id":"1"}`)
	db := filepath.Join(t.TempDir(), "db", "c.enc.duckdb")
	o := withHTTPFS(t, Options{Source: dir, DBPath: db, EncryptionKey: testKey, RollupRows: 1})
	e, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"CREATE TABLE mine (id INTEGER PRIMARY KEY, said VARCHAR NOT NULL DEFAULT 'zebra', m MAP(VARCHAR, INTEGER))",
		"INSERT INTO mine VALUES (1, 'a', MAP {'k': 1}), (2, 'b', NULL)",
		"COMMENT ON TABLE mine IS 'a zebra''s'",
		"CREATE INDEX said ON mine (said)",
		"CREATE MACRO twice(x) AS x * 2",
		"CREATE MACRO first_few(n) AS TABLE SELECT * FROM mine LIMIT n",
		"CREATE VIEW b_view AS SELECT twice(id) AS d FROM mine",
		"CREATE VIEW a_view AS SELECT * FROM b_view",
	} {
		if err := e.exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	return o, db
}

func TestRekeyDatabase(t *testing.T) {
	o, db := rekeyCache(t)
	ctx := context.Background()
	used := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(db, used, used); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		t.Fatal(err)
	}
	was, err := os.Stat(db)
	if err != nil {
		t.Fatal(err)
	}
	r := &Rekeyer{Old: []string{"some third key of thirty-two characters", testKey}, New: newKey, ExtensionDir: o.ExtensionDir}
	if st, err := r.State(ctx, db); st != sealed.Old || err != nil {
		t.Fatalf("before: %v %v", st, err)
	}
	if st, err := r.Database(ctx, db); st != sealed.Old || err != nil {
		t.Fatalf("changing: %v %v", st, err)
	}
	if now, err := os.Stat(db); err != nil || !now.ModTime().Equal(used) || now.Mode() != was.Mode() {
		t.Errorf("the new file: %v %v, was %v", now, err, was)
	}
	if ents, _ := os.ReadDir(filepath.Dir(db)); len(ents) != 1 {
		t.Errorf("left behind: %v", ents)
	}
	noPlain(t, filepath.Dir(db), "zebra")
	if st, err := r.State(ctx, db); st != sealed.New || err != nil {
		t.Fatalf("after: %v %v", st, err)
	}
	if st, err := r.Database(ctx, db); st != sealed.New || err != nil {
		t.Fatalf("again: %v %v", st, err)
	}
	if _, err := Open(o); err == nil || !strings.Contains(err.Error(), "encrypted with another key") {
		t.Errorf("with the old key: %v", err)
	}
	o.EncryptionKey = newKey
	e, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesLoadedNow != 0 || st.Rebuilt != "" || st.Rows != 300 {
		t.Errorf("read again: %+v", st)
	}
	for q, want := range map[string]string{
		"SELECT count(*) FROM alb_logs WHERE request_url LIKE '%/zebra/%'": "300",
		"SELECT d FROM a_view ORDER BY d DESC LIMIT 1":                     "4",
		"SELECT count(*) FROM first_few(1)":                                "1",
	} {
		if got := rowString(t, e, q); got != want {
			t.Errorf("%s: %s", q, got)
		}
	}
	if err := e.exec(ctx, "INSERT INTO mine (id) VALUES (1)"); err == nil {
		t.Error("the primary key is gone")
	}
}

// What a crash leaves: a write-ahead log, and a copy that wasn't finished.
func TestRekeyAfterCrash(t *testing.T) {
	o, db := rekeyCache(t)
	ctx := context.Background()
	r := &Rekeyer{Old: []string{testKey}, New: newKey, ExtensionDir: o.ExtensionDir}

	// A database with rows in its log only, as a kill leaves it. It is closed
	// before it is copied, as Windows lets nobody read one that is open.
	c, err := r.open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{attach(db, "was", testKey, ""), "SET checkpoint_threshold = '1GB'", "PRAGMA disable_checkpoint_on_shutdown", "INSERT INTO was.mine VALUES (3, 'late', NULL)"} {
		if _, err := c.ExecContext(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	there := filepath.Join(t.TempDir(), "c.enc.duckdb")
	for _, end := range []string{"", ".wal"} {
		b, err := os.ReadFile(db + end)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(there+end, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(there+RekeyExt, []byte("half a copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(there+RekeyExt+".wal", []byte("and its log"), 0o600); err != nil {
		t.Fatal(err)
	}

	if st, err := r.State(ctx, there); st != sealed.Old || err != nil {
		t.Fatalf("before: %v %v", st, err)
	}
	// Stopped while it runs: the cache is as it was.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.Database(gone, there); err == nil {
		t.Error("no error when stopped")
	}
	if st, err := r.State(ctx, there); st != sealed.Old || err != nil {
		t.Fatalf("stopped: %v %v", st, err)
	}
	if st, err := r.Database(ctx, there); st != sealed.Old || err != nil {
		t.Fatalf("changing: %v %v", st, err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(there)); len(ents) != 1 {
		t.Errorf("left behind: %v", ents)
	}
	if c, err = r.open(ctx, ""); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var said string
	if _, err := c.ExecContext(ctx, attach(there, "now", newKey, "READ_ONLY")); err != nil {
		t.Fatal(err)
	}
	if err := c.QueryRowContext(ctx, "SELECT said FROM now.mine WHERE id = 3").Scan(&said); err != nil || said != "late" {
		t.Errorf("what was in the log only: %q %v", said, err)
	}
}

func TestRekeyOthers(t *testing.T) {
	o, db := rekeyCache(t)
	ctx := context.Background()
	third := "some third key, also of thirty-two characters"
	r := &Rekeyer{Old: []string{third}, New: newKey, ExtensionDir: o.ExtensionDir}
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := r.Database(ctx, db); st != sealed.Unknown || err != nil {
		t.Errorf("a database with another key: %v %v", st, err)
	}
	if after, _ := os.ReadFile(db); string(after) != string(before) {
		t.Error("a database with another key was changed")
	}

	plain := filepath.Join(t.TempDir(), "plain.duckdb")
	c, err := r.open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, "ATTACH '"+plain+"' AS p; CREATE TABLE p.t AS SELECT 1 AS a; DETACH p"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if st, err := r.State(ctx, plain); !errors.Is(err, sealed.ErrNotSealed) || st != sealed.Unknown {
		t.Errorf("a plain database: %v %v", st, err)
	}
	for _, text := range []string{"", "no database at all"} {
		if err := os.WriteFile(plain, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := r.Database(ctx, plain)
		t.Logf("%q: %v %v", text, st, err)
		if st == sealed.Old || err != nil && (strings.Contains(err.Error(), newKey) || strings.Contains(err.Error(), third)) {
			t.Errorf("%q: %v %v", text, st, err)
		}
	}
	// The second database's error doesn't have the first one's key either.
	if err := r.explain(db, fmt.Errorf("near '%s' and '%s'", third, newKey)); strings.Contains(err.Error(), "third") || strings.Contains(err.Error(), "another test") {
		t.Errorf("a key in an error: %v", err)
	}
}

func TestRekeyNotes(t *testing.T) {
	dir := t.TempDir()
	key := func(s string) *sealed.Key {
		k, err := sealed.NewKey(s, "events")
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	b, err := key(testKey).SealFor([]byte("deploy of zebra"), silencesName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.silences.sealed"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveEvents(filepath.Join(dir, "x.sealed"), []Event{{ID: "1", Time: "2026-12-01T10:00:00Z", Label: "zebra"}}, key(testKey)); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c, err := sealed.NewChange([]string{testKey}, newKey, "events")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"x.silences.sealed", "x.sealed"} {
		for i, want := range []sealed.State{sealed.Old, sealed.Old, sealed.New} {
			if st, err := RekeyNotes(root, f, c, i == 0); st != want || err != nil {
				t.Fatalf("%s, %d: %v %v", f, i, st, err)
			}
		}
	}
	if evs, _, err := readEvents(filepath.Join(dir, "x.sealed"), key(newKey)); err != nil || len(evs) != 1 || evs[0].Label != "zebra" {
		t.Errorf("events: %+v %v", evs, err)
	}
	if b, err = os.ReadFile(filepath.Join(dir, "x.silences.sealed")); err != nil {
		t.Fatal(err)
	}
	if b, err := key(newKey).OpenFor(b, silencesName); err != nil || string(b) != "deploy of zebra" {
		t.Errorf("silences: %q %v", b, err)
	}
	// One that a crash left empty is no reason to stop.
	if err := os.WriteFile(filepath.Join(dir, "y.sealed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, look := range []bool{true, false} {
		if st, err := RekeyNotes(root, "y.sealed", c, look); st != sealed.Unknown || err != nil {
			t.Errorf("an empty one: %v %v", st, err)
		}
	}
}
