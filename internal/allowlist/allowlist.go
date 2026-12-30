// Package allowlist reads the list of known-good clients (--allowlist):
// your offices, NAT gateways, uptime monitors and verified crawlers. The
// security views (suspicious clients, attack attempts, login abuse, the
// blocklist, the suspects alert and the digest) leave their requests out;
// everywhere else they count as before.
//
// One entry a line; # starts a comment:
//
//	203.0.113.7                      an address
//	198.51.100.0/24                  a range (IPv4 or IPv6)
//	list:googlebot                   a crawler list (local-athena ipranges download)
//	asn:64500                        a network, by GeoIP (AS64500 works too)
//	ua:"UptimeRobot/" 192.0.2.0/24   a user agent, from these addresses only
//	path:/health                     requests for this path
//	path:/internal/* 10.0.0.0/8      requests under it, from these addresses
//	198.51.100.9 until:2027-01-31    until the end of that day (UTC)
//
// Every condition on a line must hold. An entry past its until: date is
// left out, as if its line were gone. A user agent can't be an entry on
// its own, as anyone can send one, and the clouds' lists and networks
// (list:aws, asn:16509) are refused: anyone can rent an address there.
package allowlist

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/settings"
)

const (
	// MaxBytes is the largest allowlist file read.
	MaxBytes = 1 << 20
	// MaxEntries is the most entries a list holds.
	MaxEntries = 10_000
	// MaxPartial is the most entries with a user agent or a path: each
	// becomes a condition of its own in the queries.
	MaxPartial = 200
	maxLine    = 4096
	maxUA      = 256
	maxPath    = 1024
	maxNote    = 120
	// The shortest ranges taken: anything wider is more of the internet
	// than one organization's clients.
	minBits4 = 8
	minBits6 = 16
)

// hostingASNs are clouds' and hosting companies' networks, where anyone
// can rent an address: entries for them are refused.
var hostingASNs = map[uint64]string{
	16509: "Amazon", 14618: "Amazon", 15169: "Google", 396982: "Google Cloud",
	8075: "Microsoft", 31898: "Oracle Cloud", 14061: "DigitalOcean", 63949: "Akamai (Linode)",
	20473: "Vultr", 16276: "OVH", 24940: "Hetzner", 13335: "Cloudflare",
	45102: "Alibaba Cloud", 132203: "Tencent Cloud",
}

// Entry is one line of the list.
type Entry struct {
	Line int    // its line in the file
	Text string // as written, without its comment
	// What it matches. Every one set must hold.
	Prefix netip.Prefix // an address or range; not valid if none
	List   string       // a crawler list's name
	ASN    uint64       // a network
	UA     string       // text in the user agent, lower-cased
	Path   string       // the path; with Under, the start of the paths under it
	Under  bool         // Path ended in /*: Path is now that, up to the /
	// Until is when the entry stops counting: the start of the day after
	// its until: date, UTC. Zero for an entry with none.
	Until time.Time
}

// UntilDate is the until: date as written, "" for none.
func (e Entry) UntilDate() string {
	if e.Until.IsZero() {
		return ""
	}
	return e.Until.AddDate(0, 0, -1).Format(time.DateOnly)
}

// HasAddress reports whether e says which addresses it covers.
func (e Entry) HasAddress() bool { return e.Prefix.IsValid() || e.List != "" || e.ASN != 0 }

// Partial reports whether e covers only some of a client's requests: those
// with its user agent or path.
func (e Entry) Partial() bool { return e.UA != "" || e.Path != "" }

// Lookup answers what an entry needs to know about an address beyond the
// address itself.
type Lookup interface {
	// InList reports whether a is in the crawler list called name.
	InList(name string, a netip.Addr) bool
	// ASN is the network a is on, 0 if not known.
	ASN(a netip.Addr) uint64
}

// List is an allowlist read.
type List struct {
	// Version tells the lists a File has read apart: queries made from one
	// name it, so a change to the file between making a query and running
	// it can't mix two.
	Version int64
	Entries []Entry
	// Partial are the indexes in Entries of the partial entries.
	Partial []int
	// Expired are the entries past their until: date, which count no more.
	Expired []Entry
	// NextExpiry is when the next entry runs out, zero if none will.
	NextExpiry time.Time

	partialOnly bool // PartialOnly made it

	whole prefixes       // entries that are an address or range alone
	lists map[string]int // ... a list alone: its line
	asns  map[uint64]int // ... a network alone: its line
	sum   [sha256.Size]byte
}

// Empty reports whether the list has no entries.
func (l *List) Empty() bool { return l == nil || len(l.Entries) == 0 }

// PartialOnly is l without its entries for all of a client's requests, nil
// if it has no others: for what is kept about each client, to leave those
// clients out where it is read.
func (l *List) PartialOnly() *List {
	if l == nil || len(l.Partial) == 0 {
		return nil
	}
	c := *l
	c.partialOnly = true
	return &c
}

// HasWhole reports whether l counts the entries for all of a client's
// requests.
func (l *List) HasWhole() bool { return !l.partialOnly }

// HasClientEntries reports whether any entry says which addresses it
// covers: queries then look each client up once (Client).
func (l *List) HasClientEntries() bool {
	if l == nil {
		return false
	}
	for _, e := range l.Entries {
		if e.HasAddress() && (e.Partial() || !l.partialOnly) {
			return true
		}
	}
	return false
}

// Client is what the list says about the client at ip, for a query to
// finish per request: "*N" when line N covers every request of it; else
// ",i,j," naming the partial entries (by their place in Partial, from 0)
// whose addresses it is in; "" when no entry names its address.
func (l *List) Client(ip string, lk Lookup) string {
	a, ok := geoip.ParseIP(ip)
	if l == nil || !ok {
		return ""
	}
	if line := l.wholeLine(a, lk); line > 0 {
		return "*" + strconv.Itoa(line)
	}
	var b strings.Builder
	for i, idx := range l.Partial {
		e := l.Entries[idx]
		if e.HasAddress() && covers(e, a, lk) {
			if b.Len() == 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(i))
			b.WriteByte(',')
		}
	}
	return b.String()
}

// Covers returns the line of the first entry whose addresses include the
// client at ip, whether for all of its requests or for some, or 0. A
// blocklist leaves such an address off: a known-good client shouldn't be
// blocked for what some other software on its address did.
func (l *List) Covers(ip string, lk Lookup) int {
	a, ok := geoip.ParseIP(ip)
	if l == nil || !ok {
		return 0
	}
	for _, e := range l.Entries {
		if e.HasAddress() && covers(e, a, lk) {
			return e.Line
		}
	}
	return 0
}

func (l *List) wholeLine(a netip.Addr, lk Lookup) int {
	best := l.whole.lookup(a)
	if lk != nil {
		for name, line := range l.lists {
			if (best == 0 || line < best) && lk.InList(name, a) {
				best = line
			}
		}
		if len(l.asns) > 0 {
			if line, ok := l.asns[lk.ASN(a)]; ok && (best == 0 || line < best) {
				best = line
			}
		}
	}
	return best
}

func covers(e Entry, a netip.Addr, lk Lookup) bool {
	switch {
	case e.Prefix.IsValid():
		return e.Prefix.Contains(a)
	case lk == nil:
		return false
	case e.List != "":
		return lk.InList(e.List, a)
	case e.ASN != 0:
		return lk.ASN(a) == e.ASN
	}
	return false
}

// prefixes maps ranges to the line of the first entry for each, for
// longest-prefix lookups: a map per prefix length in use, longest first.
type prefixes struct{ v4, v6 []level }

type level struct {
	bits int
	m    map[netip.Addr]int
}

func (t *prefixes) add(p netip.Prefix, line int) {
	ls := &t.v4
	if p.Addr().Is6() {
		ls = &t.v6
	}
	i := slices.IndexFunc(*ls, func(l level) bool { return l.bits == p.Bits() })
	if i < 0 {
		*ls = append(*ls, level{bits: p.Bits(), m: map[netip.Addr]int{}})
		slices.SortFunc(*ls, func(x, y level) int { return y.bits - x.bits })
		i = slices.IndexFunc(*ls, func(l level) bool { return l.bits == p.Bits() })
	}
	if _, ok := (*ls)[i].m[p.Addr()]; !ok {
		(*ls)[i].m[p.Addr()] = line
	}
}

// lookup returns the line of the first entry covering a (the lowest
// line among the ranges that do), or 0.
func (t *prefixes) lookup(a netip.Addr) int {
	ls := t.v4
	if a.Is6() {
		ls = t.v6
	}
	best := 0
	for _, l := range ls {
		p, err := a.Prefix(l.bits)
		if err != nil {
			continue
		}
		if line, ok := l.m[p.Addr()]; ok && (best == 0 || line < best) {
			best = line
		}
	}
	return best
}

// Options say what entries can use.
type Options struct {
	// Lists reports whether the crawler list called name is loaded; nil
	// when none are.
	Lists func(name string) bool
	// ASN: GeoIP data with networks is loaded.
	ASN bool
	// Now is the time entries' until: dates are judged by; time.Now if nil.
	Now func() time.Time
	// Seal is how a File is kept: in plain text, unless it says so.
	Seal settings.Seal
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// LineError is what is wrong with a line.
type LineError struct {
	Line int
	Msg  string
}

func (e *LineError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// maxErrors is the most line errors Parse reports.
const maxErrors = 5

// Parse reads an allowlist. Its error names the lines that are wrong (the
// first few): a list with one is not used at all.
func Parse(b []byte, o Options) (*List, error) {
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("larger than %d KiB", MaxBytes>>10)
	}
	l := &List{lists: map[string]int{}, asns: map[uint64]int{}, sum: sha256.Sum256(b)}
	now := o.now()
	var errs []error
	more := 0
	fail := func(line int, msg string) {
		if len(errs) < maxErrors {
			errs = append(errs, &LineError{line, msg})
		} else {
			more++
		}
	}
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	for n, raw := range strings.Split(string(b), "\n") {
		line := n + 1
		raw = strings.TrimSuffix(raw, "\r")
		if len(raw) > maxLine {
			fail(line, fmt.Sprintf("longer than %d bytes", maxLine))
			continue
		}
		e, ok, err := parseLine(raw, o)
		if err != nil {
			fail(line, err.Error())
			continue
		}
		if !ok {
			continue
		}
		e.Line = line
		if !e.Until.IsZero() {
			if !now.Before(e.Until) {
				l.Expired = append(l.Expired, e)
				continue
			}
			if l.NextExpiry.IsZero() || e.Until.Before(l.NextExpiry) {
				l.NextExpiry = e.Until
			}
		}
		if len(l.Entries) == MaxEntries {
			fail(line, fmt.Sprintf("more than %d entries", MaxEntries))
			break
		}
		if e.Partial() {
			if len(l.Partial) == MaxPartial {
				fail(line, fmt.Sprintf("more than %d entries with ua: or path:", MaxPartial))
				continue
			}
			l.Partial = append(l.Partial, len(l.Entries))
		} else {
			switch {
			case e.Prefix.IsValid():
				l.whole.add(e.Prefix, line)
			case e.List != "":
				if _, ok := l.lists[e.List]; !ok {
					l.lists[e.List] = line
				}
			case e.ASN != 0:
				if _, ok := l.asns[e.ASN]; !ok {
					l.asns[e.ASN] = line
				}
			}
		}
		l.Entries = append(l.Entries, e)
	}
	if len(errs) > 0 {
		if more > 0 {
			errs = append(errs, fmt.Errorf("and %d more", more))
		}
		return nil, errors.Join(errs...)
	}
	return l, nil
}

// parseLine reads one line: ok is false for one with nothing on it.
func parseLine(raw string, o Options) (e Entry, ok bool, err error) {
	if !utf8.ValidString(raw) {
		return e, false, errors.New("not UTF-8 text")
	}
	for _, r := range raw {
		// Control and format characters (bidi overrides, zero widths)
		// could make a line read as something it isn't.
		if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029') {
			return e, false, fmt.Errorf("a control or format character (%U)", r)
		}
	}
	toks, err := split(raw)
	if err != nil || len(toks) == 0 {
		return e, false, err
	}
	e.Text = strings.Join(toks, " ")
	addresses := 0
	for _, tok := range toks {
		key, val, hasKey := strings.Cut(tok, ":")
		if !hasKey || !isKey(key) {
			key, val = "ip", tok
		}
		quoted := len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"'
		if quoted {
			val = val[1 : len(val)-1]
		}
		if strings.Contains(val, `"`) {
			return e, false, fmt.Errorf("%s: a quote goes around the whole value, as ua:\"…\"", tok)
		}
		if quoted && key != "ua" {
			return e, false, fmt.Errorf("%s: only ua: takes a value in quotes", tok)
		}
		switch key {
		case "ip":
			p, err := parsePrefix(val)
			if err != nil {
				return e, false, err
			}
			e.Prefix, addresses = p, addresses+1
		case "list":
			if err := checkList(val, o); err != nil {
				return e, false, err
			}
			e.List, addresses = val, addresses+1
		case "asn":
			n, err := parseASN(val, o)
			if err != nil {
				return e, false, err
			}
			e.ASN, addresses = n, addresses+1
		case "ua":
			if e.UA != "" {
				return e, false, errors.New("two ua: on one line; put each on its own")
			}
			switch {
			case strings.TrimSpace(val) == "":
				return e, false, errors.New("ua: needs some text to look for in the user agent")
			case len(val) > maxUA:
				return e, false, fmt.Errorf("ua: is longer than %d bytes", maxUA)
			}
			e.UA = strings.ToLower(val)
		case "path":
			if e.Path != "" {
				return e, false, errors.New("two path: on one line; put each on its own")
			}
			p, under, err := parsePath(val)
			if err != nil {
				return e, false, err
			}
			e.Path, e.Under = p, under
		case "until":
			if !e.Until.IsZero() {
				return e, false, errors.New("two until: on one line")
			}
			d, err := time.Parse(time.DateOnly, val)
			if err != nil || d.Year() < 2000 {
				return e, false, fmt.Errorf("until:%s is not a date, such as until:2027-01-31", val)
			}
			e.Until = d.AddDate(0, 0, 1)
		}
	}
	switch {
	case addresses == 0 && e.UA == "" && e.Path == "":
		return e, false, errors.New("until: needs an entry on its line, as 192.0.2.7 until:2027-01-31")
	case addresses > 1:
		return e, false, errors.New("more than one address, range, list: or asn: on one line; put each on its own line")
	case e.UA != "" && addresses == 0:
		return e, false, fmt.Errorf("a user agent alone can't vouch for a client, as anyone can send one: add the addresses it comes from, as ua:%q 192.0.2.0/24", e.UA)
	case e.Path == "/" && e.Under && addresses == 0 && e.UA == "":
		return e, false, errors.New("path:/* alone covers every request")
	}
	return e, true, nil
}

func isKey(k string) bool {
	switch k {
	case "ip", "list", "asn", "ua", "path", "until":
		return true
	}
	return false
}

// split cuts a line into its words, up to a # that starts one; a value in
// quotes (ua:"…") may hold spaces and #.
func split(line string) ([]string, error) {
	var out []string
	for i := 0; i < len(line); {
		if line[i] == ' ' || line[i] == '\t' {
			i++
			continue
		}
		if line[i] == '#' {
			break
		}
		j := i
		for j < len(line) && line[j] != ' ' && line[j] != '\t' {
			if line[j] == '"' {
				k := strings.IndexByte(line[j+1:], '"')
				if k < 0 {
					return nil, errors.New("a quote with no end")
				}
				j += k + 2
				continue
			}
			j++
		}
		out = append(out, line[i:j])
		i = j
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an address or range (and list:, asn:, ua: and path: are the other kinds)", s)
		}
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%s: an address with a zone (%%%s) is link-local", s, a.Zone())
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address range", s)
	}
	a := p.Addr()
	switch {
	case a.Is4In6():
		return netip.Prefix{}, fmt.Errorf("%s: write an IPv4 range as IPv4", s)
	case p.Masked() != p:
		return netip.Prefix{}, fmt.Errorf("%s has bits set past /%d: the range is %s", s, p.Bits(), p.Masked())
	case a.Is4() && p.Bits() < minBits4:
		return netip.Prefix{}, fmt.Errorf("%s is more of the internet than anyone's own clients: the widest IPv4 range taken is a /%d", s, minBits4)
	case a.Is6() && p.Bits() < minBits6 && !(a.IsPrivate() && p.Bits() >= 7):
		return netip.Prefix{}, fmt.Errorf("%s is more of the internet than anyone's own clients: the widest IPv6 range taken is a /%d (or fc00::/7)", s, minBits6)
	}
	return p, nil
}

func checkList(name string, o Options) error {
	if ipranges.CloudList(name) {
		return fmt.Errorf("list:%s is a cloud's: anyone can rent an address there, so it can't vouch for a client. List your own addresses instead", name)
	}
	names := ipranges.CrawlerLists()
	if !slices.Contains(names, name) {
		return fmt.Errorf("there is no crawler list called %q; there are %s", name, strings.Join(names, ", "))
	}
	if o.Lists == nil || !o.Lists(name) {
		return fmt.Errorf("list:%s isn't downloaded: run local-athena ipranges download, and leave --ipranges on", name)
	}
	return nil
}

func parseASN(s string, o Options) (uint64, error) {
	t := strings.TrimPrefix(strings.TrimPrefix(s, "AS"), "as")
	n, err := strconv.ParseUint(t, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("asn:%s is not an AS number, such as 64500", s)
	}
	if who, ok := hostingASNs[n]; ok {
		return 0, fmt.Errorf("asn:%d is %s's network: anyone can rent an address there, so it can't vouch for a client. List your own addresses, or list:NAME for a crawler", n, who)
	}
	if !o.ASN {
		return 0, fmt.Errorf("asn:%d needs GeoIP data with networks: run local-athena geoip download, and leave --geoip on", n)
	}
	return n, nil
}

// parsePath reads a path: /health, or /internal/* for what is under
// /internal/.
func parsePath(s string) (string, bool, error) {
	switch {
	case !strings.HasPrefix(s, "/"):
		return "", false, fmt.Errorf("path:%s: a path starts with /", s)
	case len(s) > maxPath:
		return "", false, fmt.Errorf("path: is longer than %d bytes", maxPath)
	case strings.ContainsAny(s, "?#"):
		return "", false, fmt.Errorf("path:%s: the logs' paths have no ?query or #fragment", s)
	}
	under := strings.HasSuffix(s, "/*")
	if under {
		s = strings.TrimSuffix(s, "*")
	}
	if strings.Contains(s, "*") {
		return "", false, fmt.Errorf("path:%s: a * goes only at the end, after a /, as /internal/*", s)
	}
	return s, under, nil
}

// File is an allowlist file, read again when it changes.
type File struct {
	path string
	opts Options

	mu       sync.Mutex
	cur      *List
	err      error
	sealed   bool // it is encrypted, or would be if it were there
	checked  time.Time
	versions []*List // the latest few, for queries made from them
	next     int64
}

// recheck is how often Current looks at the file again.
const recheck = 2 * time.Second

// keepVersions: how many lists Version can still find.
const keepVersions = 8

// Open reads the allowlist at path. A file that isn't there yet is an
// empty list (Add makes it). It fails when the file can't be trusted or
// has a line that's wrong.
func Open(path string, o Options) (*File, error) {
	f := &File{path: path, opts: o}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reload()
	if f.err != nil {
		return nil, f.err
	}
	return f, nil
}

// Path is the file's path.
func (f *File) Path() string { return f.path }

// Encrypt encrypts the file if it is in plain text and to be encrypted
// (Options.Seal): done says that it was. When it can't be, it goes on in plain
// text.
func (f *File) Encrypt() (done bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if done, err = f.opts.Seal.TakeOver(f.path); done {
		f.sealed = true
	}
	return done, err
}

// Sealed reports whether the file is encrypted, or would be if it were there.
func (f *File) Sealed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sealed
}

// Current returns the list as the file says now: it is read again (at most
// every few seconds) and used anew when it has changed. When the file has
// a problem, Current returns it and no list: the views then leave nobody
// out, rather than go on with what the file no longer says.
func (f *File) Current() (*List, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.checked) >= recheck || (f.cur != nil && !f.cur.NextExpiry.IsZero() && !f.opts.now().Before(f.cur.NextExpiry)) {
		f.reload()
	}
	return f.cur, f.err
}

// Reload reads the file now, rather than when Current next looks, and
// returns its problem, if it has one.
func (f *File) Reload() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reload()
	return f.err
}

// Version returns the list with that version, if it is one of the latest.
func (f *File) Version(v int64) *List {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, l := range f.versions {
		if l.Version == v {
			return l
		}
	}
	return nil
}

// reload reads the file, and keeps a new version when it has changed.
func (f *File) reload() {
	f.checked = time.Now()
	c, err := read(f.path, f.opts.Seal)
	var l *List
	if err == nil {
		l, err = Parse(c.text, f.opts)
	}
	if err != nil {
		f.cur, f.err = nil, fmt.Errorf("%s: %w", f.path, err)
		return
	}
	f.err, f.sealed = nil, c.sealed
	// The same bytes are the same list, unless an entry has run out since.
	if f.cur != nil && f.cur.sum == l.sum && len(f.cur.Expired) == len(l.Expired) {
		return
	}
	f.next++
	l.Version = f.next
	f.cur = l
	f.versions = append(f.versions, l)
	if len(f.versions) > keepVersions {
		f.versions = slices.Delete(f.versions, 0, len(f.versions)-keepVersions)
	}
}

// content is what was in the file: raw as it is on disk, and text as it reads.
type content struct {
	raw, text []byte
	sealed    bool // it is encrypted, or would be if it were there
}

// read returns what is in the file (nothing when there is none), once it is
// known to be the user's own: a list someone else can change could hide
// their clients from the security views.
func read(path string, seal settings.Seal) (c content, err error) {
	fh, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return content{sealed: seal.New()}, nil
	}
	if err != nil {
		return c, err
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return c, err
	}
	if err := trusted(path, fi); err != nil {
		return c, err
	}
	if c.raw, err = io.ReadAll(io.LimitReader(fh, MaxBytes+settings.Overhead)); err != nil {
		return c, err
	}
	c.text, c.sealed, err = seal.Open(c.raw)
	if err == nil && len(c.text) > MaxBytes {
		err = fmt.Errorf("larger than %d KiB", MaxBytes>>10)
	}
	return c, err
}

// trusted checks the file (fi, from the open file: after any link) and
// the folder it is in, which whoever can write could swap it out of.
func trusted(path string, fi fs.FileInfo) error {
	if err := private.CheckFileInfo(path, fi); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	return private.CheckDir(filepath.Dir(real))
}

// header starts a file Add makes.
const header = `# local-athena allowlist: known-good clients, whose requests the security
# views (suspicious clients, attacks, logins, blocklist, suspects alert,
# digest) leave out. One entry a line: an address or range, list:NAME,
# asn:N, path:/p, ua:"…" with an address, until:YYYY-MM-DD; # comments.
`

// MaxDays is the longest an entry Add makes can be for.
const MaxDays = 3650

// Add puts the address a on the list, on a line of its own at the end of
// the file with a comment saying when, and why if note says. For days > 0
// the entry has an until: date that many days from now: it counts through
// the end of that day (UTC). It makes the file (private to you) and its
// folder when there are none yet. It returns the line that covers a: the
// new one, or one that already did, at least as long (added is then false).
func (f *File) Add(a netip.Addr, note string, days int, now time.Time) (line int, added bool, err error) {
	if !a.IsValid() || a.Zone() != "" {
		return 0, false, errors.New("not an address that can go on the allowlist")
	}
	if days < 0 || days > MaxDays {
		return 0, false, fmt.Errorf("an entry can be for 1 to %d days, or for good", MaxDays)
	}
	a = a.Unmap()
	day := now.UTC().Truncate(24 * time.Hour)
	var until time.Time
	if days > 0 {
		until = day.AddDate(0, 0, days+1)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reload()
	if f.err != nil {
		return 0, false, fmt.Errorf("the allowlist has a problem to fix first: %w", f.err)
	}
	// An entry for every request from a, lasting at least as long.
	covered := func() int {
		for _, e := range f.cur.Entries {
			if e.Prefix.IsValid() && !e.Partial() && e.Prefix.Contains(a) &&
				(e.Until.IsZero() || (!until.IsZero() && !e.Until.Before(until))) {
				return e.Line
			}
		}
		return 0
	}
	if line := covered(); line > 0 {
		return line, false, nil
	}
	if len(f.cur.Entries) >= MaxEntries {
		return 0, false, fmt.Errorf("the allowlist has %d entries, the most it takes", MaxEntries)
	}
	text := a.String()
	if !until.IsZero() {
		text += " until:" + day.AddDate(0, 0, days).Format(time.DateOnly)
	}
	text += "  # added in the web UI on " + day.Format(time.DateOnly)
	if n := cleanNote(note); n != "" {
		text += ": " + n
	}
	if f.sealed {
		err = f.addSealed(text)
	} else {
		err = appendLine(f.path, text)
	}
	if err != nil {
		return 0, false, err
	}
	f.reload()
	if f.err != nil {
		return 0, false, f.err
	}
	if line := covered(); line > 0 {
		return line, true, nil
	}
	return 0, false, errors.New("the new line didn't read back")
}

// entryAt is the entry on line, if one is in effect there.
func (l *List) entryAt(line int) (Entry, bool) {
	if line <= 0 {
		return Entry{}, false
	}
	i, ok := slices.BinarySearchFunc(l.Entries, line, func(e Entry, line int) int { return e.Line - line })
	if !ok {
		return Entry{}, false
	}
	return l.Entries[i], true
}

// ErrChanged is returned by Remove when the line isn't what the caller saw.
var ErrChanged = errors.New("the allowlist changed since it was read: look again")

// Remove takes the entry on line out of the list by making the line a
// comment, which says when, so the other lines keep their numbers and the
// file keeps a record. text must be the entry as the list read it (Entry's
// Text), so a file edited by hand meanwhile isn't changed on a line that
// now says something else. The file is written whole, beside itself and
// then moved into place, so a link to it stays a link.
func (f *File) Remove(line int, text string, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reload()
	if f.err != nil {
		return fmt.Errorf("the allowlist has a problem to fix first: %w", f.err)
	}
	e, ok := f.cur.entryAt(line)
	if !ok {
		i := slices.IndexFunc(f.cur.Expired, func(e Entry) bool { return e.Line == line })
		if i < 0 {
			return ErrChanged
		}
		e = f.cur.Expired[i]
	}
	if e.Text != text {
		return ErrChanged
	}
	c, err := read(f.path, f.opts.Seal)
	if err != nil {
		return err
	}
	if sha256.Sum256(c.text) != f.cur.sum || c.sealed != f.sealed {
		return ErrChanged
	}
	lines := strings.Split(string(c.text), "\n")
	if line > len(lines) {
		return ErrChanged
	}
	raw := strings.TrimSuffix(lines[line-1], "\r")
	cr := len(raw) < len(lines[line-1])
	lines[line-1] = "# removed in the web UI on " + now.UTC().Format(time.DateOnly) + ": " + strings.TrimLeft(raw, " \t")
	if cr {
		lines[line-1] += "\r"
	}
	write := settings.WritePlain
	if c.sealed {
		write = f.opts.Seal.Write
	}
	if err := write(f.path, c.raw, []byte(strings.Join(lines, "\n"))); errors.Is(err, settings.ErrChanged) {
		return ErrChanged
	} else if err != nil {
		return err
	}
	f.reload()
	return f.err
}

// cleanNote makes a note one short line of plain text.
func cleanNote(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == maxNote {
			break
		}
		if !unicode.IsPrint(r) {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// addSealed is appendLine for an encrypted file, which is written whole: it
// makes the file where there is none.
func (f *File) addSealed(line string) error {
	for range settings.Tries {
		c, err := read(f.path, f.opts.Seal)
		if err != nil {
			return err
		}
		if !c.sealed {
			return ErrChanged // somebody put a plain one there just now
		}
		text := string(c.text)
		switch {
		case text == "":
			text = header
		case !strings.HasSuffix(text, "\n"):
			text += "\n"
		}
		text += line + "\n"
		if len(text) > MaxBytes {
			return fmt.Errorf("the allowlist would be larger than %d KiB", MaxBytes>>10)
		}
		if err := f.opts.Seal.Write(f.path, c.raw, []byte(text)); !errors.Is(err, settings.ErrChanged) {
			return err
		}
	}
	return ErrChanged
}

// appendLine writes text as the file's last line, in one write, so a file
// kept in git, or reached by a link, stays where and what it is.
func appendLine(path, text string) error {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if errors.Is(err, fs.ErrNotExist) {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := private.CheckDir(dir); err != nil {
			return err
		}
		fh, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := fh.WriteString(header + text + "\n"); err != nil {
			fh.Close()
			return err
		}
		return closeSynced(fh)
	}
	if err != nil {
		return err
	}
	fi, err := fh.Stat()
	if err == nil {
		err = trusted(path, fi)
	}
	if err == nil && fi.Size()+int64(len(text))+2 > MaxBytes {
		err = fmt.Errorf("the allowlist would be larger than %d KiB", MaxBytes>>10)
	}
	if err != nil {
		fh.Close()
		return err
	}
	if fi.Size() > 0 && !endsInNewline(path) {
		text = "\n" + text
	}
	if _, err := fh.WriteString(text + "\n"); err != nil {
		fh.Close()
		return err
	}
	return closeSynced(fh)
}

func endsInNewline(path string) bool {
	fh, err := os.Open(path)
	if err != nil {
		return true
	}
	defer fh.Close()
	b := make([]byte, 1)
	if _, err := fh.Seek(-1, io.SeekEnd); err != nil {
		return true
	}
	if _, err := fh.Read(b); err != nil {
		return true
	}
	return b[0] == '\n'
}

func closeSynced(fh *os.File) error {
	if err := fh.Sync(); err != nil {
		fh.Close()
		return err
	}
	return fh.Close()
}

// DefaultPath is where the allowlist lives unless --allowlist says: next
// to the saved queries, in the user's config folder.
func DefaultPath() string {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return ""
	}
	return filepath.Join(d, "local-athena", "allowlist.txt")
}
