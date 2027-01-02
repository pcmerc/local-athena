package engine

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

// The digest says what the security checks find over its day, as the
// alerts would, for each kind of log that has some.
func TestDigestFound(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for _, f := range []string{"alb", "vpc", "resolver", "waf", "cloudtrail"} {
		if _, err := sample.Write(dir+"/"+f, sample.Options{Days: 2, Rows: 6000, Seed: 3, Format: f, Scanners: true}); err != nil {
			t.Fatal(err)
		}
	}
	e := load(t, Options{Source: dir, TrapPaths: []string{"/wp-login.php"}})
	for _, ts := range e.tablesNow() {
		var hi time.Time
		if err := e.db.QueryRow("SELECT max(time) FROM " + ts.name).Scan(&hi); err != nil {
			t.Fatal(err)
		}
		to := hi.UTC().Add(time.Second)
		from := to.Add(-24 * time.Hour)
		d, err := e.Digest(ctx, from, to)
		if err != nil {
			t.Fatal(err)
		}
		var found []DigestFound
		for _, dt := range d.Tables {
			if dt.Table == ts.name {
				found = dt.Found
			}
		}
		for _, db := range d.Boards {
			if db.Table == ts.name {
				found = db.Found
			}
		}
		got := map[string]DigestFound{}
		for _, f := range found {
			got[f.Rule] = f
		}
		// The same as each rule finds by itself.
		for _, s := range securityRules {
			r := mustRule(t, s)
			c := caughtRules[r.Metric]
			if c == nil || !r.watches(ts) || c.needs != nil && c.needs(e) != nil {
				if _, ok := got[r.Text]; ok {
					t.Errorf("%s has %s", ts.name, r.Text)
				}
				continue
			}
			list, err := c.find(e, ctx, r, ts, from, to)
			if err != nil {
				t.Fatal(err)
			}
			f := got[r.Text]
			if f.Count != len(list) || f.Error != "" || len(f.Top) != min(len(list), 3) {
				t.Errorf("%s: %s: %+v; the rule finds %d", ts.name, r.Text, f, len(list))
			}
			for i, s := range f.Top {
				if s != list[i].text {
					t.Errorf("%s: %q, not %q", r.Text, s, list[i].text)
				}
			}
		}
		text := strings.Join(d.Lines(), "\n")
		want := map[string][]string{
			"alb_logs":          {"answered: `/.git/HEAD`", "after many failed: ", "that asked for a trap path: ", "walking through records: ", "acting together: "},
			"vpc_flow_logs":     {" scanning: "},
			"resolver_logs":     {"1 domain that may carry data out: `"},
			"waf_logs":          {"bots that change address: `"},
			"cloudtrail_logs":   nil, // no GeoIP database
			"no_such_table_yet": nil,
		}
		for _, w := range want[ts.name] {
			if !strings.Contains(text, w) {
				t.Errorf("%s: no %q in\n%s", ts.name, w, text)
			}
		}
		if t.Failed() {
			t.Log(text)
		}
	}
}

// What an account's new place is needs logs from before: none, nothing
// said. With a database that can't be read a digest says what it couldn't
// look for.
func TestDigestFoundNot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 2000, Seed: 3, Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir})
	ts := e.tablesNow()[0]
	var hi time.Time
	if err := e.db.QueryRow("SELECT max(time) FROM " + ts.name).Scan(&hi); err != nil {
		t.Fatal(err)
	}
	to := hi.Add(time.Second)
	// Out of time: each is said, none has figures.
	late, cancel := context.WithCancel(ctx)
	cancel()
	found := e.foundIn(late, ts, to.Add(-24*time.Hour), to, map[string]bool{})
	if len(found) != 9 {
		t.Errorf("found %+v", found)
	}
	for _, f := range found {
		if f.Error != digestLate || f.Count != 0 {
			t.Errorf("late: %+v", f)
		}
	}
	lines := foundLines(found)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "  Couldn't look for secret files or admin pages answered; clients whose attack was answered; ") || !strings.HasSuffix(lines[0], ": it took too long") {
		t.Errorf("lines: %q", lines)
	}
	// Its digest is cancelled as a whole.
	if _, err := e.Digest(late, to.Add(-24*time.Hour), to); err == nil {
		t.Error("a cancelled digest came back")
	}
	// With time left for the rest, the digest stands.
	d := &Digest{From: to.Add(-24 * time.Hour), To: to, Tables: []DigestTable{{Table: ts.name, Requests: 5}, {Table: "gone", Requests: 5}, {Table: ts.name}}}
	if err := e.addFound(ctx, d); err != nil || len(d.Tables[0].Found) == 0 || d.Tables[1].Found != nil || d.Tables[2].Found != nil {
		t.Errorf("%v: %+v", err, d.Tables)
	}
	// A lazy one keeps no record of who was flagged.
	if e = load(t, Options{Source: dir, Lazy: true}); len(e.foundIn(late, e.tablesNow()[0], to.Add(-24*time.Hour), to, map[string]bool{})) != 8 {
		t.Error("a lazy digest looks for repeat offenders")
	}
}

func TestDigestFoundLines(t *testing.T) {
	found := []DigestFound{
		{Rule: "walking", Count: 1, Top: []string{"203.0.113.9 (240 different records in `/patients/{n}`, 230 opened)"}},
		{Rule: "vpc scans", Count: 1204, Top: []string{"a", "b", "c"}},
		{Rule: "cloudtrail newplaces", Count: 1, Top: []string{"`alice` (3 calls)"}},
		{Rule: "cloudtrail newplaces", Count: 2, Top: []string{"x", "y"}},
		{Rule: "groups", Error: "some\nerror"},
		{Rule: "steady", Error: digestLate},
		{Rule: "bulk", Error: digestLate},
	}
	want := []string{
		"  1 client walking through records: 203.0.113.9 (240 different records in `/patients/{n}`, 230 opened)",
		"  1,204 or more clients scanning: a; b; c; and 1,201 more",
		"  1 new place an account is used from: `alice` (3 calls)",
		"  2 new places accounts are used from: x; y",
		"  Couldn't look for groups of clients acting together: some error",
		"  Couldn't look for clients at a steady pace for hours; clients taking far more than the others: it took too long",
	}
	if got := foundLines(found); !slices.Equal(got, want) {
		t.Errorf("lines:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// As data, for JSON webhooks.
	b, err := json.Marshal(DigestTable{Table: "alb_logs", Found: found[:1]})
	if err != nil || !strings.Contains(string(b), "\"found\":[{\"rule\":\"walking\",\"count\":1,\"top\":[\"203.0.113.9 (240 different records in `/patients/{n}`, 230 opened)\"]}]") {
		t.Errorf("%s %v", b, err)
	}
}
