// Package iplookup is what the lookups of a client's address over the
// internet share (whois, AbuseIPDB): which addresses may be sent at all,
// how many a minute, where answers are kept, and how what comes back is
// made fit to show.
package iplookup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// maxText is the most kept of a field, and maxFile of a kept file.
	maxText = 200
	maxFile = 2 << 20
)

// Public reports whether a is an address a registry has: not private,
// loopback, link-local, shared (CGNAT), multicast, documentation or
// otherwise reserved.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// ParseIP reads an address as a log or a person writes it: with a port,
// in brackets, or IPv4 in IPv6. It fails for anything else.
func ParseIP(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		return netip.Addr{}, errors.New("not an IP address")
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), nil
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, errors.New("not an IP address")
	}
	return a.Unmap(), nil
}

// A Limiter lets so many lookups out in a minute: whoever is asked limits
// how often they are, and so does this. It is safe for concurrent use.
type Limiter struct {
	PerMinute int

	mu   sync.Mutex
	sent []time.Time // the ones that went out in the last minute
}

// Take counts a lookup going out at now, or reports that there were too
// many.
func (l *Limiter) Take(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = slices.DeleteFunc(l.sent, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(l.sent) >= l.PerMinute {
		return false
	}
	l.sent = append(l.sent, now)
	return true
}

// A Store keeps answers in the folder Dir; with none it keeps nothing.
type Store struct{ Dir string }

// file is how a kept file is written: when it was fetched, and the body.
type file struct {
	Fetched time.Time       `json:"fetched"`
	Body    json.RawMessage `json:"body"`
}

// FileName is a kept answer's file: the address, with nothing in it a
// path could misread (key is an address netip wrote).
func FileName(key string) string {
	return "ip-" + strings.NewReplacer(":", "_", ".", "-").Replace(key) + ".json"
}

// Read is what was kept under name, and when it was fetched.
func (s Store) Read(name string) ([]byte, time.Time, bool) {
	if s.Dir == "" {
		return nil, time.Time{}, false
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, time.Time{}, false
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, time.Time{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return nil, time.Time{}, false
	}
	var kept file
	if json.Unmarshal(b, &kept) != nil {
		return nil, time.Time{}, false
	}
	return kept.Body, kept.Fetched, true
}

// Write keeps body under name, readable by this user alone. A failure
// only means it is fetched again next time.
func (s Store) Write(name string, body []byte, at time.Time) {
	if s.Dir == "" {
		return
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return
	}
	b, err := json.Marshal(file{at, body})
	if err != nil {
		return
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return
	}
	defer root.Close()
	tmp := fmt.Sprintf(".%s.%d.tmp", name, time.Now().UnixNano())
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil || root.Rename(tmp, name) != nil {
		root.Remove(tmp)
	}
}

// Text is s fit to show: printable, on one line, and not too long.
func Text(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case !unicode.IsPrint(r) || unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxText {
		cut := maxText
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}
