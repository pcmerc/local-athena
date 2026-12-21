package allowlist

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeLookup knows one crawler list and one network.
type fakeLookup struct{}

func (fakeLookup) InList(name string, a netip.Addr) bool {
	return name == "googlebot" && netip.MustParsePrefix("66.249.64.0/19").Contains(a)
}

func (fakeLookup) ASN(a netip.Addr) uint64 {
	if netip.MustParsePrefix("192.0.2.0/24").Contains(a) {
		return 64500
	}
	return 0
}

var allOn = Options{Lists: func(string) bool { return true }, ASN: true}

func TestParse(t *testing.T) {
	src := "\ufeff# offices\n" +
		"203.0.113.7\n" +
		"198.51.100.0/24   # NAT gateways\n" +
		"2001:db8::/32\n" +
		"::ffff:203.0.113.9\n" +
		"list:googlebot\n" +
		"asn:AS64500\r\n" +
		"ua:\"Uptime Robot/2.0\" 198.18.0.0/15  # the monitor\n" +
		"path:/health\n" +
		"path:/internal/* 10.0.0.0/8\n" +
		"\n   \t\n"
	l, err := Parse([]byte(src), allOn)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 9 || len(l.Partial) != 3 {
		t.Fatalf("entries %d, partial %d: %+v", len(l.Entries), len(l.Partial), l.Entries)
	}
	if e := l.Entries[6]; e.UA != "uptime robot/2.0" || e.Text != `ua:"Uptime Robot/2.0" 198.18.0.0/15` || e.Line != 8 {
		t.Errorf("ua entry: %+v", e)
	}
	if e := l.Entries[8]; e.Path != "/internal/" || !e.Under || !e.HasAddress() {
		t.Errorf("path entry: %+v", e)
	}
	for _, c := range []struct{ ip, want string }{
		{"203.0.113.7", "*2"},
		{"203.0.113.7:443", "*2"},
		{"198.51.100.200", "*3"},
		{"[2001:db8::1]:80", "*4"},
		{"203.0.113.9", "*5"},
		{"66.249.66.1", "*6"},
		{"192.0.2.10", "*7"},
		{"198.19.1.1", ",0,"},
		{"10.1.2.3", ",2,"},
		{"8.8.8.8", ""},
		{"not an address", ""},
	} {
		if got := l.Client(c.ip, fakeLookup{}); got != c.want {
			t.Errorf("Client(%s) = %q, want %q", c.ip, got, c.want)
		}
	}
	if got := l.Covers("198.19.1.1", fakeLookup{}); got != 8 {
		t.Errorf("Covers(monitor) = %d, want 8", got)
	}
	if got := l.Covers("8.8.8.8", fakeLookup{}); got != 0 {
		t.Errorf("Covers(other) = %d", got)
	}
	if !l.HasClientEntries() {
		t.Error("HasClientEntries")
	}
	if p, _ := Parse([]byte("path:/health\n"), Options{}); p.HasClientEntries() || p.Empty() {
		t.Error("a path alone needs no client lookups")
	}
}

func TestParseRefuses(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{"203.0.113", "not an address"},
		{"0.0.0.0/0", "more of the internet"},
		{"::/0", "more of the internet"},
		{"10.0.0.1/8", "bits set past /8: the range is 10.0.0.0/8"},
		{"::ffff:1.2.3.0/120", "write an IPv4 range as IPv4"},
		{"fe80::1%eth0", "zone"},
		{"list:aws", "anyone can rent"},
		{"list:google-cloud", "anyone can rent"},
		{"list:nosuch", "no crawler list"},
		{"asn:16509", "Amazon's network"},
		{"asn:x", "not an AS number"},
		{"ua:UptimeRobot", "a user agent alone"},
		{`ua:"" 10.0.0.0/8`, "needs some text"},
		{"ua:a ua:b 10.0.0.0/8", "two ua:"},
		{"203.0.113.7 198.51.100.7", "more than one address"},
		{"list:googlebot asn:64500", "more than one address"},
		{"path:health", "starts with /"},
		{"path:/a?b=1", "no ?query"},
		{"path:/a*/b", "a * goes only at the end"},
		{"path:/*", "covers every request"},
		{`path:"/a b"`, "only ua: takes a value in quotes"},
		{`ua:"open 10.0.0.0/8`, "a quote with no end"},
		{"203.0.113.7\u202e", "format character"},
		{"203.0.113.7\x00", "control"},
	} {
		_, err := Parse([]byte(c.line+"\n"), allOn)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.line, err, c.want)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "line 1: ") {
			t.Errorf("%q: %v doesn't name the line", c.line, err)
		}
	}
	// Without the data, entries that need it say how to get it.
	if _, err := Parse([]byte("list:googlebot\n"), Options{}); err == nil || !strings.Contains(err.Error(), "ipranges download") {
		t.Errorf("list without ranges: %v", err)
	}
	if _, err := Parse([]byte("asn:64500\n"), Options{}); err == nil || !strings.Contains(err.Error(), "geoip download") {
		t.Errorf("asn without GeoIP: %v", err)
	}
	// Many errors: the first few, and how many more.
	_, err := Parse([]byte(strings.Repeat("nope\n", 9)), allOn)
	if err == nil || !strings.Contains(err.Error(), "line 5:") || strings.Contains(err.Error(), "line 6:") || !strings.Contains(err.Error(), "and 4 more") {
		t.Errorf("many errors: %v", err)
	}
	// Limits.
	if _, err := Parse([]byte(strings.Repeat("path:/x\n", MaxPartial+1)), allOn); err == nil || !strings.Contains(err.Error(), "ua: or path:") {
		t.Errorf("too many partial entries: %v", err)
	}
	if _, err := Parse(make([]byte, MaxBytes+1), allOn); err == nil {
		t.Error("an over-large file was read")
	}
}

func TestFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "allowlist.txt")
	f, err := Open(path, allOn)
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.Current()
	if err != nil || !l.Empty() {
		t.Fatalf("missing file: %v %+v", err, l)
	}
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	line, added, err := f.Add(netip.MustParseAddr("203.0.113.7"), "office\nNAT # gw\u202e", 0, now)
	if err != nil || !added || line != 5 {
		t.Fatalf("Add: %d %v %v", line, added, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.HasSuffix(string(b), "203.0.113.7  # added in the web UI on 2026-12-21: office NAT # gw\n") {
		t.Errorf("file: %q", b)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}
	if line, added, err := f.Add(netip.MustParseAddr("::ffff:203.0.113.7"), "", 0, now); err != nil || added || line != 5 {
		t.Errorf("Add again: %d %v %v", line, added, err)
	}
	v1, _ := f.Current()
	// An edit by hand, without a final newline: the next add starts a line.
	if err := os.WriteFile(path, append(b, "198.51.100.0/24"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if line, added, err := f.Add(netip.MustParseAddr("198.51.100.9"), "", 0, now); err != nil || added || line != 6 {
		t.Errorf("Add in a range: %d %v %v", line, added, err)
	}
	if _, added, err := f.Add(netip.MustParseAddr("2001:db8::1"), "", 0, now); err != nil || !added {
		t.Errorf("Add v6: %v %v", added, err)
	}
	b, _ = os.ReadFile(path)
	if !strings.Contains(string(b), "198.51.100.0/24\n2001:db8::1  #") {
		t.Errorf("file: %q", b)
	}
	v2, err := f.Current()
	if err != nil || v2.Version == v1.Version || len(v2.Entries) != 3 {
		t.Fatalf("after edits: %v %+v", err, v2)
	}
	if f.Version(v1.Version) == nil || f.Version(v2.Version) != v2 {
		t.Error("Version lost a recent list")
	}
	// A broken file: no list, and the error names the line.
	if err := os.WriteFile(path, []byte("203.0.113.7\nnope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.checked = time.Time{}
	if l, err := f.Current(); l != nil || err == nil || !strings.Contains(err.Error(), "line 2:") {
		t.Errorf("broken: %+v %v", l, err)
	}
	if _, _, err := f.Add(netip.MustParseAddr("192.0.2.1"), "", 0, now); err == nil || !strings.Contains(err.Error(), "fix first") {
		t.Errorf("Add to a broken file: %v", err)
	}
	// Fixed: a new version.
	if err := os.WriteFile(path, []byte("203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.checked = time.Time{}
	if l, err := f.Current(); err != nil || l.Version <= v2.Version {
		t.Errorf("fixed: %+v %v", l, err)
	}
}

// A note is only ever a comment: whatever it holds, it can't add an entry
// to the list or break the file.
func TestAddNoteIsInert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	f, err := Open(path, allOn)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	notes := []string{
		`say "hi`,
		"x\u2028path:/health\u2029ua:\"a\" 10.0.0.0/8",
		"\r\n0.0.0.0/8\x00\x1b[2J",
		strings.Repeat("é", 500),
	}
	for i, note := range notes {
		a := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})
		if _, added, err := f.Add(a, note, 0, now); err != nil || !added {
			t.Fatalf("note %d: %v %v", i, added, err)
		}
	}
	l, err := f.Current()
	if err != nil || len(l.Entries) != len(notes) || len(l.Partial) != 0 {
		t.Fatalf("after notes: %v %+v", err, l)
	}
	for _, e := range l.Entries {
		if !e.Prefix.IsValid() || e.Prefix.Bits() != 32 {
			t.Errorf("line %d: %q", e.Line, e.Text)
		}
	}
	b, _ := os.ReadFile(path)
	if n := strings.Count(string(b), "\n"); n != 4+len(notes) {
		t.Errorf("%d lines: %q", n, b)
	}
	if strings.ContainsAny(string(b), "\x00\x1b\r\u2028\u2029") {
		t.Errorf("file: %q", b)
	}
}

func TestFileNotPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes say nothing about who may write on Windows")
	}
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(path, []byte("203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, allOn); err == nil || !strings.Contains(err.Error(), "can change") {
		t.Errorf("a file anyone can change was used: %v", err)
	}
	// Through a link, the file it leads to is what counts.
	link := filepath.Join(t.TempDir(), "link.txt")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, allOn); err == nil {
		t.Error("a link to a file anyone can change was used")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := Open(link, allOn)
	if err != nil {
		t.Fatal(err)
	}
	if _, added, err := f.Add(netip.MustParseAddr("192.0.2.1"), "", 0, time.Now()); err != nil || !added {
		t.Fatalf("Add through a link: %v %v", added, err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("Add replaced the link")
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "192.0.2.1") {
		t.Errorf("Add didn't write the file the link leads to: %q", b)
	}
}

func TestUntilAndRemove(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	o := allOn
	o.Now = clock
	src := "203.0.113.7 until:2026-12-21\n" + // through today
		"198.51.100.0/24 until:2026-12-20  # yesterday: run out\n" +
		"path:/health\n"
	l, err := Parse([]byte(src), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 2 || len(l.Expired) != 1 || l.Expired[0].Line != 2 || l.Expired[0].UntilDate() != "2026-12-20" {
		t.Fatalf("entries %+v expired %+v", l.Entries, l.Expired)
	}
	if !l.NextExpiry.Equal(time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("next expiry %v", l.NextExpiry)
	}
	if l.Client("198.51.100.9", nil) != "" || l.Client("203.0.113.7", nil) != "*1" {
		t.Error("an entry that ran out still counts, or one in effect doesn't")
	}
	for _, bad := range []string{"until:2027-01-01", "192.0.2.1 until:2027-13-01", "192.0.2.1 until:tomorrow",
		"192.0.2.1 until:2027-01-01 until:2027-02-01", "192.0.2.1 until:1999-12-31"} {
		if _, err := Parse([]byte(bad+"\n"), o); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}

	path := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(path, o)
	if err != nil {
		t.Fatal(err)
	}
	v1, _ := f.Current()
	// Midnight passes: the same bytes, but line 1 runs out.
	now = now.Add(15 * time.Hour)
	v2, err := f.Current()
	if err != nil || v2.Version == v1.Version || len(v2.Expired) != 2 || len(v2.Entries) != 1 {
		t.Fatalf("after midnight: %v %+v", err, v2)
	}

	// For 7 days, then for good: the longer entry is added.
	line, added, err := f.Add(netip.MustParseAddr("192.0.2.9"), "pen test", 7, now)
	if err != nil || !added || line != 4 {
		t.Fatalf("Add for 7 days: %d %v %v", line, added, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "192.0.2.9 until:2026-12-29  # added in the web UI on 2026-12-22: pen test\n") {
		t.Errorf("file: %q", b)
	}
	if line, added, _ := f.Add(netip.MustParseAddr("192.0.2.9"), "", 3, now); added || line != 4 {
		t.Errorf("a shorter add over a longer entry: %d %v", line, added)
	}
	if line, added, _ := f.Add(netip.MustParseAddr("192.0.2.9"), "", 0, now); !added || line != 5 {
		t.Errorf("for good over a timed entry: %d %v", line, added)
	}
	if _, _, err := f.Add(netip.MustParseAddr("192.0.2.10"), "", MaxDays+1, now); err == nil {
		t.Error("too many days taken")
	}

	// Remove: the line becomes a comment; the others keep their numbers.
	if err := f.Remove(3, "path:/elsewhere", now); !errors.Is(err, ErrChanged) {
		t.Errorf("remove with the wrong text: %v", err)
	}
	if err := f.Remove(3, "path:/health", now); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(2, "198.51.100.0/24 until:2026-12-20", now); err != nil {
		t.Fatalf("remove one that ran out: %v", err)
	}
	b, _ = os.ReadFile(path)
	want := "203.0.113.7 until:2026-12-21\n" +
		"# removed in the web UI on 2026-12-22: 198.51.100.0/24 until:2026-12-20  # yesterday: run out\n" +
		"# removed in the web UI on 2026-12-22: path:/health\n"
	if !strings.HasPrefix(string(b), want) {
		t.Errorf("file:\n%s", b)
	}
	l, err = f.Current()
	if err != nil || len(l.Entries) != 2 || l.Entries[0].Line != 4 || l.Entries[1].Line != 5 {
		t.Fatalf("after removes: %v %+v", err, l)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}
	if err := f.Remove(3, "path:/health", now); !errors.Is(err, ErrChanged) {
		t.Errorf("remove twice: %v", err)
	}
	// An edit by hand between reading and removing is not overwritten.
	if err := os.WriteFile(path, append(b, "192.0.2.77\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(4, "192.0.2.9 until:2026-12-29", now); err != nil {
		t.Fatalf("remove after an edit: %v", err)
	}
	b, _ = os.ReadFile(path)
	if !strings.HasSuffix(string(b), "192.0.2.77\n") {
		t.Errorf("hand edit lost: %q", b)
	}
	if runtime.GOOS != "windows" {
		// Through a link, the link stays and its target changes.
		dir := t.TempDir()
		target := filepath.Join(dir, "real.txt")
		link := filepath.Join(dir, "allowlist.txt")
		if err := os.WriteFile(target, []byte("192.0.2.1\n192.0.2.2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		lf, err := Open(link, o)
		if err != nil {
			t.Fatal(err)
		}
		if err := lf.Remove(1, "192.0.2.1", now); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link is gone: %v", err)
		}
		if b, _ := os.ReadFile(target); !strings.HasPrefix(string(b), "# removed") {
			t.Errorf("target: %q", b)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 2 {
			t.Errorf("left behind: %v", entries)
		}
	}
}
