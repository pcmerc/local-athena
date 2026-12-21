// Package whois looks up who holds an IP address, over RDAP (RFC 9082,
// 9083): the regional internet registry (ARIN, RIPE NCC, APNIC, LACNIC or
// AFRINIC) that gave the address out says which network it is in, the
// organization that holds it, its country and where to send abuse reports.
//
// It is the one lookup local-athena makes over the internet about a
// client, so it is made only when asked, one address at a time: the
// address goes to IANA's list of registries (fetched once a week, and
// saying nothing about the address) and to the registry it names, over
// HTTPS, and nowhere else. Private, shared and reserved addresses are
// never sent. Answers are kept for a day.
package whois

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// BootstrapBase is where IANA publishes which registry answers for which
// addresses (RFC 9224): ipv4.json and ipv6.json.
const BootstrapBase = "https://data.iana.org/rdap/"

// Limits.
const (
	// TTL is how long an answer is kept; BootstrapTTL the registries' list.
	TTL          = 24 * time.Hour
	BootstrapTTL = 7 * 24 * time.Hour
	// PerMinute is how many lookups go out in a minute, at most: the
	// registries limit how often they are asked, and so does this.
	PerMinute = 20
	// maxBody is the most read of an answer, and maxText of a field.
	maxBody      = 1 << 20
	maxText      = 200
	maxAbuse     = 5
	maxEntities  = 60
	maxRedirects = 3
	timeout      = 15 * time.Second
)

// Errors.
var (
	ErrNotPublic = errors.New("not a public address: private, shared and reserved addresses aren't looked up, as no registry has them")
	ErrBusy      = fmt.Errorf("more than %d lookups in a minute: try again shortly", PerMinute)
	ErrNoRDAP    = errors.New("no registry serves RDAP for this address")
)

// A Result is what a registry says about an address's network.
type Result struct {
	IP       string   `json:"ip"`
	Network  string   `json:"network,omitempty"` // its name, such as AMAZON-IAD
	Handle   string   `json:"handle,omitempty"`  // the registry's ID for it
	Range    string   `json:"range,omitempty"`   // first - last address
	CIDR     string   `json:"cidr,omitempty"`    // the range as prefixes, comma-separated
	Type     string   `json:"type,omitempty"`    // as the registry calls it: DIRECT ALLOCATION, ASSIGNED PA, …
	Org      string   `json:"org,omitempty"`     // who holds it
	Country  string   `json:"country,omitempty"` // as the registry has it
	Abuse    []string `json:"abuse,omitempty"`   // abuse contacts' email addresses
	Registry string   `json:"registry"`          // the host that answered, such as rdap.arin.net
	// Registered and Changed are dates (YYYY-MM-DD) the registry gives.
	Registered string    `json:"registered,omitempty"`
	Changed    string    `json:"changed,omitempty"`
	Fetched    time.Time `json:"fetched"`
	Cached     bool      `json:"cached,omitempty"` // kept from an earlier lookup
}

// Options for a Client.
type Options struct {
	// Dir keeps answers and the registries' list; "" keeps them in memory.
	Dir string
	// HTTP is the client to use; nil for one with a timeout. Its redirects
	// are checked whatever it is.
	HTTP *http.Client
	// Bootstrap is where the registries' list is: BootstrapBase if "".
	Bootstrap string
	// UserAgent is sent with each request.
	UserAgent string
	Now       func() time.Time
}

// A Client looks addresses up. It is safe for concurrent use.
type Client struct {
	o    Options
	http *http.Client

	mu    sync.Mutex
	boot  map[int]*bootstrap // by IP version
	mem   map[string]Result  // with no Dir
	sent  []time.Time        // the lookups that went out in the last minute
	hosts map[string]bool    // the registries' hosts: the only ones asked
}

// New is a Client.
func New(o Options) *Client {
	if o.Bootstrap == "" {
		o.Bootstrap = BootstrapBase
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.UserAgent == "" {
		o.UserAgent = "local-athena"
	}
	c := &Client{o: o, boot: map[int]*bootstrap{}, mem: map[string]Result{}, hosts: map[string]bool{}}
	hc := http.Client{Timeout: timeout}
	if o.HTTP != nil {
		hc = *o.HTTP
		if hc.Timeout == 0 || hc.Timeout > timeout {
			hc.Timeout = timeout
		}
	}
	hc.CheckRedirect = c.checkRedirect
	c.http = &hc
	if u, err := url.Parse(o.Bootstrap); err == nil {
		c.hosts[strings.ToLower(u.Hostname())] = true
	}
	return c
}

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

// Lookup asks the registry for addr's network, or gives the answer kept
// from the last day.
func (c *Client) Lookup(ctx context.Context, addr netip.Addr) (Result, error) {
	addr = addr.Unmap()
	if !Public(addr) {
		return Result{}, ErrNotPublic
	}
	key := addr.String()
	if r, ok := c.cached(key); ok {
		return r, nil
	}
	if err := c.take(); err != nil {
		return Result{}, err
	}
	base, err := c.registry(ctx, addr)
	if err != nil {
		return Result{}, err
	}
	u := strings.TrimSuffix(base, "/") + "/ip/" + url.PathEscape(key)
	body, final, err := c.get(ctx, u, "application/rdap+json, application/json")
	if err != nil {
		return Result{}, err
	}
	var rec rdapNetwork
	if err := json.Unmarshal(body, &rec); err != nil {
		return Result{}, fmt.Errorf("%s answered something other than RDAP: %w", final, err)
	}
	if rec.ObjectClassName != "" && rec.ObjectClassName != "ip network" {
		return Result{}, fmt.Errorf("%s answered with a %q, not an IP network", final, text(rec.ObjectClassName))
	}
	r := rec.result(key, final, c.o.Now())
	c.keep(key, r)
	return r, nil
}

// take counts a lookup going out, or says there were too many.
func (c *Client) take() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.o.Now()
	c.sent = slices.DeleteFunc(c.sent, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(c.sent) >= PerMinute {
		return ErrBusy
	}
	c.sent = append(c.sent, now)
	return nil
}

// checkRedirect lets a redirect go to the registries alone, over HTTPS:
// a registry may send a question on to the one that holds the address now.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect to %s: not https", req.URL.Redacted())
	}
	c.mu.Lock()
	ok := c.hosts[strings.ToLower(req.URL.Hostname())]
	c.mu.Unlock()
	if !ok {
		return fmt.Errorf("refusing a redirect to %s: not a registry", req.URL.Hostname())
	}
	return nil
}

// get fetches u (https only) and returns its body and the host that sent it.
func (c *Client) get(ctx context.Context, u, accept string) ([]byte, string, error) {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" || pu.Host == "" {
		return nil, "", fmt.Errorf("refusing %s: not an https address", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", c.o.UserAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			err = ue.Err
		}
		return nil, pu.Hostname(), fmt.Errorf("asking %s: %w", pu.Hostname(), err)
	}
	defer resp.Body.Close()
	host := resp.Request.URL.Hostname()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, host, fmt.Errorf("reading %s's answer: %w", host, err)
	}
	if len(body) > maxBody {
		return nil, host, fmt.Errorf("%s's answer is over %d KiB", host, maxBody>>10)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, host, fmt.Errorf("%s has no record of it", host)
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, host, fmt.Errorf("%s says it was asked too often: try again later", host)
	case resp.StatusCode != http.StatusOK:
		return nil, host, fmt.Errorf("%s answered %s", host, resp.Status)
	}
	return body, host, nil
}

// ---- the registries' list (RFC 9224) ----

type bootstrap struct {
	Services [][][]string `json:"services"`
	prefixes []service
	fetched  time.Time
}

type service struct {
	p    netip.Prefix
	urls []string
}

func (b *bootstrap) parse() error {
	b.prefixes = nil
	for _, s := range b.Services {
		if len(s) < 2 {
			continue
		}
		var urls []string
		for _, u := range s[1] {
			if pu, err := url.Parse(u); err == nil && pu.Scheme == "https" && pu.Host != "" {
				urls = append(urls, u)
			}
		}
		if len(urls) == 0 {
			continue
		}
		for _, p := range s[0] {
			if pp, err := netip.ParsePrefix(p); err == nil {
				b.prefixes = append(b.prefixes, service{pp.Masked(), urls})
			}
		}
	}
	if len(b.prefixes) == 0 {
		return errors.New("IANA's list of registries names none")
	}
	// The longest prefix first, so the first match is the closest.
	slices.SortStableFunc(b.prefixes, func(x, y service) int { return y.p.Bits() - x.p.Bits() })
	return nil
}

// registry is the RDAP base URL of the registry that holds addr.
func (c *Client) registry(ctx context.Context, addr netip.Addr) (string, error) {
	v := 4
	if addr.Is6() {
		v = 6
	}
	b, err := c.bootstrapFor(ctx, v)
	if err != nil {
		return "", err
	}
	for _, s := range b.prefixes {
		if s.p.Contains(addr) {
			return s.urls[0], nil
		}
	}
	return "", ErrNoRDAP
}

func (c *Client) bootstrapFor(ctx context.Context, v int) (*bootstrap, error) {
	now := c.o.Now()
	c.mu.Lock()
	b := c.boot[v]
	c.mu.Unlock()
	if b != nil && now.Sub(b.fetched) < BootstrapTTL {
		return b, nil
	}
	name := fmt.Sprintf("ipv%d.json", v)
	if b == nil {
		if fb, ok := c.readBootstrap(name); ok && now.Sub(fb.fetched) < BootstrapTTL {
			b = fb
		}
	}
	if b == nil || now.Sub(b.fetched) >= BootstrapTTL {
		u := strings.TrimSuffix(c.o.Bootstrap, "/") + "/" + name
		body, _, err := c.get(ctx, u, "application/json")
		if err != nil {
			if b != nil { // an old list beats none
				return c.useBootstrap(v, b), nil
			}
			return nil, fmt.Errorf("IANA's list of registries: %w", err)
		}
		nb := &bootstrap{fetched: now}
		if err := json.Unmarshal(body, nb); err != nil {
			return nil, fmt.Errorf("IANA's list of registries: %w", err)
		}
		if err := nb.parse(); err != nil {
			return nil, err
		}
		c.writeFile("bootstrap-"+name, body, now)
		b = nb
	}
	return c.useBootstrap(v, b), nil
}

// useBootstrap keeps b as version v's list, and its hosts as the ones
// that may be asked.
func (c *Client) useBootstrap(v int, b *bootstrap) *bootstrap {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.boot[v] = b
	for _, s := range b.prefixes {
		for _, u := range s.urls {
			if pu, err := url.Parse(u); err == nil {
				c.hosts[strings.ToLower(pu.Hostname())] = true
			}
		}
	}
	return b
}

func (c *Client) readBootstrap(name string) (*bootstrap, bool) {
	body, at, ok := c.readFile("bootstrap-" + name)
	if !ok {
		return nil, false
	}
	b := &bootstrap{fetched: at}
	if json.Unmarshal(body, b) != nil || b.parse() != nil {
		return nil, false
	}
	return b, true
}

// ---- kept answers ----

// file is how a kept file is written: when it was fetched, and the body.
type file struct {
	Fetched time.Time       `json:"fetched"`
	Body    json.RawMessage `json:"body"`
}

func (c *Client) cached(key string) (Result, bool) {
	now := c.o.Now()
	c.mu.Lock()
	r, ok := c.mem[key]
	c.mu.Unlock()
	if !ok {
		body, _, found := c.readFile(cacheName(key))
		if !found || json.Unmarshal(body, &r) != nil || r.IP != key {
			return Result{}, false
		}
	}
	if age := now.Sub(r.Fetched); age < 0 || age >= TTL {
		return Result{}, false
	}
	r.Cached = true
	return r, true
}

func (c *Client) keep(key string, r Result) {
	c.mu.Lock()
	if c.o.Dir == "" {
		c.mem[key] = r
	}
	c.mu.Unlock()
	if b, err := json.Marshal(r); err == nil {
		c.writeFile(cacheName(key), b, r.Fetched)
	}
}

// cacheName is a kept answer's file: the address, with nothing in it a
// path could misread (key is an address netip wrote).
func cacheName(key string) string {
	return "ip-" + strings.NewReplacer(":", "_", ".", "-").Replace(key) + ".json"
}

func (c *Client) readFile(name string) ([]byte, time.Time, bool) {
	if c.o.Dir == "" {
		return nil, time.Time{}, false
	}
	root, err := os.OpenRoot(c.o.Dir)
	if err != nil {
		return nil, time.Time{}, false
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, time.Time{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 2*maxBody))
	if err != nil {
		return nil, time.Time{}, false
	}
	var kept file
	if json.Unmarshal(b, &kept) != nil {
		return nil, time.Time{}, false
	}
	return kept.Body, kept.Fetched, true
}

// writeFile keeps body under name, readable by this user alone. A failure
// only means it is fetched again next time.
func (c *Client) writeFile(name string, body []byte, at time.Time) {
	if c.o.Dir == "" {
		return
	}
	if err := os.MkdirAll(c.o.Dir, 0o700); err != nil {
		return
	}
	b, err := json.Marshal(file{at, body})
	if err != nil {
		return
	}
	root, err := os.OpenRoot(c.o.Dir)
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

// ---- the answer (RFC 9083) ----

type rdapNetwork struct {
	ObjectClassName string       `json:"objectClassName"`
	Handle          string       `json:"handle"`
	StartAddress    string       `json:"startAddress"`
	EndAddress      string       `json:"endAddress"`
	Name            string       `json:"name"`
	Type            string       `json:"type"`
	Country         string       `json:"country"`
	Entities        []rdapEntity `json:"entities"`
	Events          []rdapEvent  `json:"events"`
	CIDRs           []struct {
		V4 string `json:"v4prefix"`
		V6 string `json:"v6prefix"`
		N  int    `json:"length"`
	} `json:"cidr0_cidrs"`
}

type rdapEntity struct {
	Roles    []string        `json:"roles"`
	VCard    json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity    `json:"entities"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

func (n *rdapNetwork) result(ip, registry string, now time.Time) Result {
	r := Result{IP: ip, Network: text(n.Name), Handle: text(n.Handle), Type: text(n.Type), Country: text(n.Country),
		Registry: text(registry), Fetched: now.UTC()}
	if a, b := address(n.StartAddress), address(n.EndAddress); a != "" && b != "" {
		r.Range = a + " - " + b
	}
	var cidrs []string
	for _, c := range n.CIDRs {
		p := c.V4
		if p == "" {
			p = c.V6
		}
		if pp, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", p, c.N)); err == nil && len(cidrs) < 8 {
			cidrs = append(cidrs, pp.String())
		}
	}
	r.CIDR = strings.Join(cidrs, ", ")
	for _, e := range n.Events {
		d := date(e.Date)
		switch strings.ToLower(e.Action) {
		case "registration":
			r.Registered = d
		case "last changed":
			r.Changed = d
		}
	}
	// Who holds it: the registrant; abuse contacts, wherever they are.
	seen := 0
	var walk func(es []rdapEntity, depth int)
	walk = func(es []rdapEntity, depth int) {
		for _, e := range es {
			if seen++; seen > maxEntities || depth > 4 {
				return
			}
			name, emails := vcard(e.VCard)
			for _, role := range e.Roles {
				switch strings.ToLower(role) {
				case "registrant":
					if r.Org == "" {
						r.Org = name
					}
				case "abuse":
					for _, m := range emails {
						if len(r.Abuse) < maxAbuse && !slices.Contains(r.Abuse, m) {
							r.Abuse = append(r.Abuse, m)
						}
					}
				}
			}
			walk(e.Entities, depth+1)
		}
	}
	walk(n.Entities, 0)
	return r
}

// vcard reads a jCard (RFC 7095): its name (fn, else org) and emails.
func vcard(raw json.RawMessage) (name string, emails []string) {
	var v []json.RawMessage
	if json.Unmarshal(raw, &v) != nil || len(v) < 2 {
		return "", nil
	}
	var props [][]json.RawMessage
	if json.Unmarshal(v[1], &props) != nil {
		return "", nil
	}
	var org string
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var key, val string
		if json.Unmarshal(p[0], &key) != nil {
			continue
		}
		if json.Unmarshal(p[3], &val) != nil {
			var parts []string // org may be a list
			if json.Unmarshal(p[3], &parts) != nil || len(parts) == 0 {
				continue
			}
			val = parts[0]
		}
		switch strings.ToLower(key) {
		case "fn":
			if name == "" {
				name = text(val)
			}
		case "org":
			if org == "" {
				org = text(val)
			}
		case "email":
			if m := email(val); m != "" {
				emails = append(emails, m)
			}
		}
	}
	if name == "" {
		name = org
	}
	return name, emails
}

// text is s fit to show: printable, on one line, and not too long.
func text(s string) string {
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

// email is s if it is a plain email address, else "".
func email(s string) string {
	s = strings.TrimPrefix(strings.TrimSpace(s), "mailto:")
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at == len(s)-1 || len(s) > 254 {
		return ""
	}
	for _, r := range s {
		if r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(`<>()[]\,;:"`, r) {
			return ""
		}
	}
	return s
}

// address is s if it is an IP address, written as netip writes it.
func address(s string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return a.String()
	}
	return ""
}

// date is an RDAP event's date as YYYY-MM-DD, or "".
func date(s string) string {
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
		return t.UTC().Format(time.DateOnly)
	}
	return ""
}

// Hosts are the registries' hosts the client may ask, sorted: for tests
// and to say where lookups go.
func (c *Client) Hosts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for h := range c.hosts {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// Dir is where answers are kept, or "".
func (c *Client) Dir() string { return c.o.Dir }

// DefaultDir is the folder under a cache folder that answers are kept in.
func DefaultDir(cacheDir string) string { return filepath.Join(cacheDir, "whois") }
