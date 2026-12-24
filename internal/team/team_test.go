package team

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseRights(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"all", Rights},
		{"view", []string{}},
		{"", []string{}},
		{"queries,sql", []string{SQL, Queries}},
		{" SQL , notes,sql", []string{SQL, Notes}},
		{"view,notes", []string{Notes}},
	} {
		got, err := ParseRights(c.in)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %v %v, want %v", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"admin", "sql,reload", "sql;notes"} {
		if _, err := ParseRights(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"alice", "Ann Lee", "bob.smith@example", "Zoë", "o'neil", "dev-2"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " alice", "alice ", "-x", "a  b", "a<b>", "a\nb", "a\u202eb", strings.Repeat("a", MaxName+1)} {
		if err := CheckName(bad); err == nil {
			t.Errorf("%q: allowed", bad)
		}
	}
}

func TestStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "team")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("folder: %v %v", fi.Mode(), err)
		}
	}
	alice, tok, err := s.Add("alice", Rights, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) < 40 || alice.Hash == "" || strings.Contains(alice.Hash, tok) {
		t.Fatalf("token %q hash %q", tok, alice.Hash)
	}
	b, _ := os.ReadFile(filepath.Join(dir, peopleFile))
	if strings.Contains(string(b), tok) {
		t.Fatal("the token itself was saved")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, peopleFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("people.json is %v", fi.Mode().Perm())
		}
	}
	if _, _, err := s.Add("ALICE", nil, ""); err != ErrExists {
		t.Errorf("same name: %v", err)
	}
	bob, btok, err := s.Add("bob", []string{Notes}, "")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Lookup(tok); !ok || p.Name != "alice" || !p.Has(SQL) {
		t.Errorf("lookup alice: %+v %v", p, ok)
	}
	if p, ok := s.Lookup(btok); !ok || p.Name != "bob" || p.Has(SQL) || !p.Has(Notes) {
		t.Errorf("lookup bob: %+v %v", p, ok)
	}
	for _, bad := range []string{"", "x", tok + "x", alice.Hash, strings.ToUpper(tok)} {
		if _, ok := s.Lookup(bad); ok {
			t.Errorf("lookup %q worked", bad)
		}
	}

	// A second store on the same folder: the command line while the UI runs.
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Revoke("Bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(btok); ok {
		t.Error("bob's link still works after he was revoked elsewhere")
	}
	_, ntok, err := other.NewLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(tok); ok {
		t.Error("alice's old link still works")
	}
	if p, ok := s.Lookup(ntok); !ok || p.Name != "alice" {
		t.Error("alice's new link does not work")
	}
	if _, _, err := s.NewLink("bob"); err == nil {
		t.Error("a revoked person got a new link")
	}
	if _, _, err := s.NewLink("carol"); err != ErrNotFound {
		t.Errorf("new link for no one: %v", err)
	}
	// Adding someone revoked again gives them a new link.
	bob2, btok2, err := s.Add("bob", nil, "")
	if err != nil || !bob2.Active() || len(bob2.Can) != 0 {
		t.Fatalf("re-add: %+v %v", bob2, err)
	}
	if _, ok := s.Lookup(btok); ok {
		t.Error("bob's first link works again")
	}
	if _, ok := s.Lookup(btok2); !ok {
		t.Error("bob's second link does not work")
	}
	if p, err := s.SetRights("bob", []string{Queries, SQL}); err != nil || !reflect.DeepEqual(p.Can, []string{SQL, Queries}) {
		t.Errorf("set rights: %+v %v", p, err)
	}
	people, err := s.People()
	if err != nil || len(people) != 2 || people[0].Name != "alice" || people[1].Name != "bob" {
		t.Errorf("people: %+v %v", people, err)
	}
	_ = bob

	// Shared queries.
	qdir := t.TempDir()
	if err := s.SetQueryAuthor(qdir, "top paths", "alice"); err != nil {
		t.Fatal(err)
	}
	if a := other.QueryAuthor(qdir, "top paths"); a != "alice" {
		t.Errorf("author: %q", a)
	}
	if a := other.QueryAuthor(t.TempDir(), "top paths"); a != "" {
		t.Errorf("author in another folder: %q", a)
	}
	if m := s.QueryAuthors(qdir); !reflect.DeepEqual(m, map[string]string{"top paths": "alice"}) {
		t.Errorf("authors: %v", m)
	}
	if err := s.SetQueryAuthor(qdir, "top paths", ""); err != nil {
		t.Fatal(err)
	}
	if a := s.QueryAuthor(qdir, "top paths"); a != "" {
		t.Errorf("author after clearing: %q", a)
	}

	if err := s.SaveAddress("https://10.0.0.5:8643/"); err != nil {
		t.Fatal(err)
	}
	if a := other.Address(); a != "https://10.0.0.5:8643/" {
		t.Errorf("address %q", a)
	}
	if _, err := os.Stat(filepath.Join(dir, lockFile)); !os.IsNotExist(err) {
		t.Errorf("the lock was left: %v", err)
	}
}

func TestStoreUnsafe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Error("opened a folder everyone can change")
	}
	dir = t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := s.Add("alice", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, peopleFile), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(tok); ok {
		t.Error("a link worked from a team list everyone can change")
	}
}

func TestLog(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLog(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	l.Write(Entry{Time: t0, Who: "alice", IP: "10.0.0.2", Method: "POST", Path: "/api/query", Status: 200, SQL: strings.Repeat("é", maxLogText)})
	l.Write(Entry{Time: t0.Add(time.Minute), IP: "10.0.0.9", Method: "GET", Path: "/api/info", Status: 403, Note: "bad link"})
	l.Write(Entry{Time: t0.Add(2 * time.Minute), Who: "bob", IP: "10.0.0.3", Method: "GET", Path: "/api/info", Status: 200})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	all, _, err := ReadLog(dir, nil, 0, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("%d entries, %v", len(all), err)
	}
	if len(all[0].SQL) > maxLogText+len("…") || !strings.HasSuffix(all[0].SQL, "…") {
		t.Errorf("SQL kept: %d bytes", len(all[0].SQL))
	}
	if last, _, _ := ReadLog(dir, nil, 1, ""); len(last) != 1 || last[0].Who != "bob" {
		t.Errorf("last: %+v", last)
	}
	if a, _, _ := ReadLog(dir, nil, 0, "ALICE"); len(a) != 1 || a[0].Who != "alice" {
		t.Errorf("alice's: %+v", a)
	}
	seen, _ := LastSeen(dir, nil)
	if !seen["alice"].Equal(t0) || !seen["bob"].Equal(t0.Add(2*time.Minute)) || len(seen) != 2 {
		t.Errorf("last seen: %v", seen)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, logFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("access.log is %v", fi.Mode().Perm())
		}
	}

	// It moves aside when full.
	l, err = OpenLog(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.size = MaxLogSize - 10
	l.Write(Entry{Time: t0.Add(3 * time.Minute), Who: "carol", Status: 200})
	l.Close()
	if _, err := os.Stat(filepath.Join(dir, logFile+oldLog)); err != nil {
		t.Fatal(err)
	}
	all, _, _ = ReadLog(dir, nil, 0, "")
	if len(all) != 4 || all[3].Who != "carol" {
		t.Errorf("after moving: %+v", all)
	}
}

func TestSelfSigned(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c, err := SelfSigned(dir, []string{"localhost", "10.0.0.5", "Host.Local.", "0.0.0.0", "*"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Made || !c.SelfSigned || len(c.Fingerprint) != 95 {
		t.Fatalf("%+v", c)
	}
	if !reflect.DeepEqual(c.Names, []string{"host.local", "localhost", "10.0.0.5"}) {
		t.Errorf("names %v", c.Names)
	}
	leaf, err := x509.ParseCertificate(c.TLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("10.0.0.5"); err != nil {
		t.Error(err)
	}
	if leaf.IsCA {
		t.Error("the certificate can sign others")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, keyFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("key is %v", fi.Mode().Perm())
		}
	}
	// The same names again: the same certificate.
	c2, err := SelfSigned(dir, []string{"10.0.0.5", "localhost"}, now)
	if err != nil || c2.Made || c2.Fingerprint != c.Fingerprint {
		t.Errorf("again: made %v, %v", c2.Made, err)
	}
	// A new address: a new one, still good for the old names.
	c3, err := SelfSigned(dir, []string{"10.0.0.6"}, now)
	if err != nil || !c3.Made || c3.Fingerprint == c.Fingerprint {
		t.Fatalf("new address: %+v %v", c3, err)
	}
	if !covers(c3.Names, []string{"10.0.0.5", "10.0.0.6", "localhost"}) {
		t.Errorf("names %v", c3.Names)
	}
	// Close to running out: made again.
	c4, err := SelfSigned(dir, []string{"10.0.0.6"}, now.Add(certLife-certRenew+time.Hour))
	if err != nil || !c4.Made {
		t.Errorf("renewal: %v %v", c4.Made, err)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(filepath.Join(dir, keyFile), 0o644)
		if _, err := SelfSigned(dir, nil, now); err == nil {
			t.Error("used a key others can read")
		}
	}
}

func TestLoadCert(t *testing.T) {
	dir := t.TempDir()
	own, err := SelfSigned(dir, []string{"example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := LoadCert(filepath.Join(dir, certFile), filepath.Join(dir, keyFile), false)
	if err != nil {
		t.Fatal(err)
	}
	if c.SelfSigned || c.Fingerprint != own.Fingerprint || c.Warning != "" {
		t.Errorf("%+v", c)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(filepath.Join(dir, keyFile), 0o640)
		if c, err := LoadCert(filepath.Join(dir, certFile), filepath.Join(dir, keyFile), false); err != nil || c.Warning == "" {
			t.Errorf("no warning for a key others can read: %v", err)
		}
		// Shared with a container by its group: no warning, unless everyone
		// can read it.
		if c, err := LoadCert(filepath.Join(dir, certFile), filepath.Join(dir, keyFile), true); err != nil || c.Warning != "" {
			t.Errorf("a key its group reads: %v, %s", err, c.Warning)
		}
		os.Chmod(filepath.Join(dir, keyFile), 0o644)
		if c, err := LoadCert(filepath.Join(dir, certFile), filepath.Join(dir, keyFile), true); err != nil || !strings.Contains(c.Warning, "chmod 640") {
			t.Errorf("a key everyone reads: %v, %q", err, c.Warning)
		}
	}
	if _, err := LoadCert(filepath.Join(dir, "nope.pem"), filepath.Join(dir, keyFile), false); err == nil {
		t.Error("loaded a missing certificate")
	}
}

func TestSignIn(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "team"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "alice", "alice@localhost", "Alice <alice@example.com>", "a b@example.com", "alice@example.com.", "alice@@example.com", "alice@exa\x00mple.com", strings.Repeat("a", 65) + "@example.com"} {
		if _, err := CleanEmail(bad); err == nil {
			t.Errorf("CleanEmail(%q) took it", bad)
		}
	}
	alice, tok, err := s.Add("alice", Rights, " Alice@Example.COM ")
	if err != nil || tok != "" || alice.Email != "alice@example.com" || alice.Hash != "" || !alice.Active() || !alice.SignsIn() {
		t.Fatalf("add with email: %+v %q %v", alice, tok, err)
	}
	if _, _, err := s.Add("alice2", nil, "alice@example.com"); !errors.Is(err, ErrEmailTaken) || !strings.Contains(err.Error(), "alice signs in as") {
		t.Errorf("a second person with the address: %v", err)
	}
	if _, _, err := s.NewLink("alice"); err == nil || !strings.Contains(err.Error(), "signs in as alice@example.com") {
		t.Errorf("a link for someone who signs in: %v", err)
	}
	if p, ok := s.ByEmail("ALICE@example.com"); !ok || p.Name != "alice" {
		t.Errorf("by email: %+v %v", p, ok)
	}
	// The first account to sign in is the one that may.
	if _, err := s.SignedIn("alice", "alice@example.com", "https://idp.example.com 00u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignedIn("alice", "alice@example.com", "https://idp.example.com 00u1"); err != nil {
		t.Errorf("the same account again: %v", err)
	}
	if _, err := s.SignedIn("alice", "alice@example.com", "https://idp.example.com 00u2"); err != ErrOtherAccount {
		t.Errorf("another account: %v", err)
	}
	// bob has a link; an address replaces it.
	_, btok, err := s.Add("bob", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	bob, tok, err := s.SetEmail("bob", "bob@example.com")
	if err != nil || tok != "" || !bob.SignsIn() {
		t.Fatalf("set email: %+v %v", bob, err)
	}
	if _, ok := s.Lookup(btok); ok {
		t.Error("bob's link still works after he was given an address")
	}
	if _, _, err := s.SetEmail("bob", "alice@example.com"); !errors.Is(err, ErrEmailTaken) {
		t.Errorf("bob given alice's address: %v", err)
	}
	// Setting the address again lets a new account sign in as it.
	if _, _, err := s.SetEmail("alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignedIn("alice", "alice@example.com", "https://idp.example.com 00u2"); err != nil {
		t.Errorf("a new account after the address was set again: %v", err)
	}
	// Taking the address off gives a link.
	bob, tok, err = s.SetEmail("bob", "")
	if err != nil || tok == "" || bob.SignsIn() || !bob.Active() {
		t.Fatalf("take the address off: %+v %q %v", bob, tok, err)
	}
	if p, ok := s.Lookup(tok); !ok || p.Name != "bob" {
		t.Error("bob's new link doesn't work")
	}
	if _, ok := s.ByEmail("bob@example.com"); ok {
		t.Error("bob's old address still signs in")
	}
	// Revoked: no sign-in.
	if _, err := s.Revoke("alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ByEmail("alice@example.com"); ok {
		t.Error("alice signs in after she was revoked")
	}
	if _, err := s.SignedIn("alice", "alice@example.com", "https://idp.example.com 00u2"); err != ErrNotFound {
		t.Errorf("sign-in recorded for someone revoked: %v", err)
	}
	if _, _, err := s.Add("carol", nil, "alice@example.com"); err != nil {
		t.Errorf("a revoked person's address given to someone new: %v", err)
	}
}
