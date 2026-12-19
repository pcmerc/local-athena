// Package geoip looks IP addresses up in MaxMind DB (.mmdb) files on this
// machine: MaxMind GeoLite2 and GeoIP2, DB-IP Lite and IPinfo Lite. Every
// lookup is local; addresses are never sent anywhere.
package geoip

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pcmerc/local-athena/internal/termsafe"
)

// Info is what the databases know about one address. Empty fields are
// unknown (private and reserved addresses know nothing).
type Info struct {
	Country     string `json:"country,omitempty"`      // ISO 3166-1 code, such as US
	CountryName string `json:"country_name,omitempty"` // in English
	ASN         uint64 `json:"asn,omitempty"`          // autonomous system number
	Org         string `json:"org,omitempty"`          // who runs the network
}

// File describes one database in use.
type File struct {
	Name  string    `json:"name"` // file name, without its folder
	Type  string    `json:"type"` // the database's own name for its kind
	Built time.Time `json:"built"`
}

// DB is a set of databases, asked in order: the first to know a field wins,
// so a country database and an ASN database work as one.
type DB struct {
	files   []File
	readers []*maxminddb.Reader

	mu    sync.Mutex
	cache map[netip.Addr]Info
}

// maxCache bounds the lookup cache; it starts over when full.
const maxCache = 200_000

// maxFile is larger than any GeoIP database; anything bigger is a mistake.
const maxFile = 2 << 30

// Open opens the .mmdb files given, and the .mmdb files in any folder given.
func Open(paths ...string) (*DB, error) {
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		found, err := filepath.Glob(filepath.Join(p, "*.mmdb"))
		if err != nil {
			return nil, err
		}
		sort.Strings(found)
		files = append(files, found...)
	}
	if len(files) == 0 {
		return nil, errors.New("no .mmdb files found")
	}
	db := &DB{cache: map[netip.Addr]Info{}}
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			db.Close()
			return nil, err
		}
		if !st.Mode().IsRegular() || st.Size() > maxFile {
			db.Close()
			return nil, fmt.Errorf("%s: not a GeoIP database file", f)
		}
		r, err := maxminddb.Open(f)
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: not a MaxMind DB (.mmdb) file: %w", f, err)
		}
		db.readers = append(db.readers, r)
		db.files = append(db.files, File{Name: filepath.Base(f), Type: r.Metadata.DatabaseType, Built: r.Metadata.BuildTime().UTC()})
	}
	return db, nil
}

// Files lists the databases in use.
func (d *DB) Files() []File { return append([]File(nil), d.files...) }

// Attribution is the credit line the databases' licence asks for, or ""
// when none of them is DB-IP's.
func (d *DB) Attribution() string {
	for _, f := range d.files {
		if strings.HasPrefix(strings.ToUpper(f.Type), "DBIP") || strings.HasPrefix(strings.ToLower(f.Name), "dbip-") {
			return Attribution
		}
	}
	return ""
}

// Close releases the databases.
func (d *DB) Close() error {
	var err error
	for _, r := range d.readers {
		if e := r.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// ParseIP reads an address as the logs write it: plain, in brackets, or
// with a port.
func ParseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// Lookup returns what the databases know about the address in s.
func (d *DB) Lookup(s string) Info {
	a, ok := ParseIP(s)
	if !ok || !a.IsGlobalUnicast() || a.IsPrivate() {
		return Info{}
	}
	d.mu.Lock()
	info, hit := d.cache[a]
	d.mu.Unlock()
	if hit {
		return info
	}
	for _, r := range d.readers {
		var m map[string]any
		if err := r.Lookup(a).Decode(&m); err != nil || m == nil {
			continue
		}
		merge(&info, m)
	}
	d.mu.Lock()
	if len(d.cache) >= maxCache {
		clear(d.cache)
	}
	d.cache[a] = info
	d.mu.Unlock()
	return info
}

// merge fills the empty fields of info from a record, whichever of the
// common layouts it has: MaxMind and DB-IP ("country": {"iso_code", "names"},
// "autonomous_system_number") or IPinfo Lite ("country_code", "asn": "AS1").
func merge(info *Info, m map[string]any) {
	if info.Country == "" {
		for _, k := range []string{"country", "registered_country"} {
			if c, ok := m[k].(map[string]any); ok {
				info.Country = str(c["iso_code"])
				if names, ok := c["names"].(map[string]any); ok && info.CountryName == "" {
					info.CountryName = str(names["en"])
				}
				if info.Country != "" {
					break
				}
			}
		}
		if info.Country == "" {
			info.Country = str(m["country_code"])
		}
		info.Country = strings.ToUpper(info.Country)
		if len(info.Country) != 2 {
			info.Country, info.CountryName = "", ""
		}
	}
	if info.CountryName == "" && info.Country != "" {
		if s, ok := m["country"].(string); ok {
			info.CountryName = str(s)
		}
	}
	if info.ASN == 0 {
		info.ASN = asn(m["autonomous_system_number"])
		if info.ASN == 0 {
			info.ASN = asn(m["asn"])
		}
	}
	if info.Org == "" {
		info.Org = str(m["autonomous_system_organization"])
		if info.Org == "" {
			info.Org = str(m["as_name"])
		}
	}
}

// str reads a name from a database record. The file is whatever was put
// in the GeoIP folder, so a name is cut to 256 bytes (at a character
// boundary) and loses any control character, which would otherwise reach
// a terminal or a report with the query's results.
func str(v any) string {
	s, _ := v.(string)
	if len(s) > 256 {
		cut := 256
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return strings.TrimSpace(termsafe.Strip(s))
}

func asn(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case uint32:
		return uint64(x)
	case uint16:
		return uint64(x)
	case uint:
		return uint64(x)
	case int:
		if x > 0 {
			return uint64(x)
		}
	case int64:
		if x > 0 {
			return uint64(x)
		}
	case string:
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(x)), "AS"), 10, 32)
		if err == nil {
			return n
		}
	}
	return 0
}
