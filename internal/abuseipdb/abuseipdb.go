// Package abuseipdb asks AbuseIPDB (https://www.abuseipdb.com) about IP
// addresses people have reported for attacks, spam and the like, with the
// API key of whoever runs local-athena.
//
// There are three ways, and the first of them sends nothing about the logs:
// AbuseIPDB's list of the addresses reported most is downloaded whole
// (see ipranges, which reads it) and compared with here. Check asks
// about one address, so it is made only when asked, one at a time, and
// Report reports one, for all to see (see report.go), only once whoever
// runs local-athena has read it and said so. The address and the key go to
// api.abuseipdb.com over HTTPS, and nowhere else: no redirect is followed,
// as the key would go along. Private, shared and reserved addresses are
// never sent. The answers to checks are kept for a day.
package abuseipdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/iplookup"
)

const (
	// Base is the API (version 2).
	Base = "https://api.abuseipdb.com/api/v2"
	// BlacklistURL is the list of the addresses reported most: for a free
	// key the 10,000 with the highest score, made anew every hour.
	BlacklistURL = Base + "/blacklist"
	// KeyHeader is the header the API key goes in.
	KeyHeader = "Key"
	// Name is what the list and the answers are called.
	Name = "AbuseIPDB"
	// Site is where people see what is reported of an address, and get a key.
	Site = "https://www.abuseipdb.com"
)

// Limits.
const (
	// TTL is how long an answer is kept.
	TTL = 24 * time.Hour
	// PerMinute is how many checks go out in a minute, at most: a free key
	// has 1,000 a day.
	PerMinute = 20
	// Days is how far back the reports counted go.
	Days    = 90
	maxBody = 1 << 20
	maxHost = 5
	timeout = 15 * time.Second
)

// Errors.
var (
	ErrNotPublic = errors.New("not a public address: private, shared and reserved addresses aren't sent, as nobody can report them")
	ErrBusy      = fmt.Errorf("more than %d checks in a minute: try again shortly", PerMinute)
	ErrKey       = errors.New("AbuseIPDB didn't take the API key: check it, or make another, under API on your account at " + Site)
	ErrPlan      = errors.New("your AbuseIPDB plan doesn't include that")
)

// LimitError is AbuseIPDB's answer when the key's requests for the day are
// used up.
type LimitError struct{ Wait time.Duration }

func (e *LimitError) Error() string {
	s := "the AbuseIPDB key's requests for today are used up"
	if e.Wait > 0 {
		s += ": there are more in " + wait(e.Wait)
	}
	return s
}

func wait(d time.Duration) string {
	switch n := int((d + time.Hour - 1) / time.Hour); {
	case d <= time.Minute:
		return "a minute"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int((d+time.Minute-1)/time.Minute))
	default:
		return fmt.Sprintf("%d hours", n)
	}
}

// key: AbuseIPDB's are 80 hexadecimal digits; anything of the kind is
// taken, and nothing that could be more than a header's value.
var key = regexp.MustCompile(`^[A-Za-z0-9_-]{20,256}$`)

// CheckKey says what is wrong with an API key, without repeating it.
func CheckKey(k string) error {
	if !key.MatchString(k) {
		return fmt.Errorf("that isn't an AbuseIPDB API key (80 letters and digits): copy it from API on your account at %s", Site)
	}
	return nil
}

// SetHeaders puts the key, and what the API needs to answer in JSON, on
// a request.
func SetHeaders(r *http.Request, k string) {
	r.Header.Set(KeyHeader, k)
	r.Header.Set("Accept", "application/json")
}

// NoRedirect is an http.Client's CheckRedirect for requests with the key:
// Go sends a header of this kind along to wherever a redirect leads.
func NoRedirect(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("refusing a redirect to %s, as the API key would go along", iplookup.Text(req.URL.Host))
}

// StatusError is what an answer that isn't 200 means; nil if it is.
func StatusError(res *http.Response) error {
	switch res.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrKey
	case http.StatusPaymentRequired:
		return ErrPlan
	case http.StatusTooManyRequests:
		e := &LimitError{}
		if n, err := strconv.Atoi(strings.TrimSpace(res.Header.Get("Retry-After"))); err == nil && n > 0 && n <= 48*3600 {
			e.Wait = time.Duration(n) * time.Second
		}
		return e
	}
	return fmt.Errorf("AbuseIPDB answered %s", iplookup.Text(res.Status))
}

// A Result is what AbuseIPDB has on an address.
type Result struct {
	IP string `json:"ip"`
	// Score is how sure AbuseIPDB is that the address is abusive, 0 to 100.
	Score int `json:"score"`
	// Reports in the last Days days, by how many Users, and the Last one.
	Reports int        `json:"reports"`
	Users   int        `json:"users"`
	Days    int        `json:"days"`
	Last    *time.Time `json:"last,omitempty"`
	// Allowed: on AbuseIPDB's own whitelist, such as a search engine's crawler.
	Allowed bool      `json:"allowed,omitempty"`
	Tor     bool      `json:"tor,omitempty"`
	Usage   string    `json:"usage,omitempty"` // Data Center/Web Hosting/Transit, …
	ISP     string    `json:"isp,omitempty"`
	Domain  string    `json:"domain,omitempty"`
	Hosts   []string  `json:"hosts,omitempty"`
	Country string    `json:"country,omitempty"`
	Fetched time.Time `json:"fetched"`
	Cached  bool      `json:"cached,omitempty"` // kept from an earlier check
	// Left is how many checks the key has left today, if AbuseIPDB said.
	Left *int `json:"left,omitempty"`
}

// Options for a Client.
type Options struct {
	// Key is the API key.
	Key string
	// Dir keeps answers; "" keeps them in memory.
	Dir string
	// HTTP is the client to use; nil for one with a timeout. It follows no
	// redirects whatever it is.
	HTTP *http.Client
	// Base is the API: Base if "".
	Base string
	// UserAgent is sent with each request.
	UserAgent string
	Now       func() time.Time
}

// A Client checks addresses, and reports them. It is safe for concurrent use.
type Client struct {
	o       Options
	http    *http.Client
	store   iplookup.Store
	limit   iplookup.Limiter
	reports iplookup.Limiter

	mu  sync.Mutex
	mem map[string]Result // with no Dir
}

// New is a Client.
func New(o Options) *Client {
	if o.Base == "" {
		o.Base = Base
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.UserAgent == "" {
		o.UserAgent = "local-athena"
	}
	hc := http.Client{Timeout: timeout}
	if o.HTTP != nil {
		hc = *o.HTTP
		if hc.Timeout == 0 || hc.Timeout > timeout {
			hc.Timeout = timeout
		}
	}
	hc.CheckRedirect = NoRedirect
	return &Client{o: o, http: &hc, store: iplookup.Store{Dir: o.Dir}, limit: iplookup.Limiter{PerMinute: PerMinute}, reports: iplookup.Limiter{PerMinute: MaxReports}, mem: map[string]Result{}}
}

// Check asks AbuseIPDB about addr, or gives the answer kept from the last
// day.
func (c *Client) Check(ctx context.Context, addr netip.Addr) (Result, error) {
	addr = addr.Unmap()
	if !iplookup.Public(addr) {
		return Result{}, ErrNotPublic
	}
	ip := addr.String()
	if r, ok := c.cached(ip); ok {
		return r, nil
	}
	if !c.limit.Take(c.o.Now()) {
		return Result{}, ErrBusy
	}
	res, err := c.send(ctx, http.MethodGet, "/check", url.Values{"ipAddress": {ip}, "maxAgeInDays": {strconv.Itoa(Days)}}, nil)
	if err != nil {
		return Result{}, err
	}
	defer res.Body.Close()
	if err := StatusError(res); err != nil {
		return Result{}, err
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return Result{}, fmt.Errorf("reading AbuseIPDB's answer: %w", err)
	}
	if len(body) > maxBody {
		return Result{}, fmt.Errorf("AbuseIPDB's answer is over %d KiB", maxBody>>10)
	}
	r, err := parse(body, addr)
	if err != nil {
		return Result{}, err
	}
	r.Fetched = c.o.Now().UTC()
	c.keep(r)
	if n, err := strconv.Atoi(res.Header.Get("X-RateLimit-Remaining")); err == nil && n >= 0 {
		r.Left = &n
	}
	return r, nil
}

// send makes a request to the API, with the key: a form if it has a body.
func (c *Client) send(ctx context.Context, method, path string, query url.Values, form io.Reader) (*http.Response, error) {
	u, err := url.Parse(strings.TrimSuffix(c.o.Base, "/") + path)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("AbuseIPDB's address isn't an https one")
	}
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), form)
	if err != nil {
		return nil, err
	}
	SetHeaders(req, c.o.Key)
	req.Header.Set("User-Agent", c.o.UserAgent)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			err = ue.Err
		}
		return nil, fmt.Errorf("asking %s: %w", u.Hostname(), err)
	}
	return res, nil
}

// answer is the API's to /check, and of /report the address and its score.
type answer struct {
	Data *struct {
		IP       string   `json:"ipAddress"`
		Score    *int     `json:"abuseConfidenceScore"`
		Reports  int      `json:"totalReports"`
		Users    int      `json:"numDistinctUsers"`
		Last     string   `json:"lastReportedAt"`
		Allowed  bool     `json:"isWhitelisted"`
		Tor      bool     `json:"isTor"`
		Usage    string   `json:"usageType"`
		ISP      string   `json:"isp"`
		Domain   string   `json:"domain"`
		Hosts    []string `json:"hostnames"`
		Country  string   `json:"countryCode"`
		CountryN string   `json:"countryName"`
	} `json:"data"`
}

func parse(body []byte, addr netip.Addr) (Result, error) {
	var a answer
	if err := json.Unmarshal(body, &a); err != nil || a.Data == nil || a.Data.Score == nil {
		return Result{}, errors.New("AbuseIPDB answered something other than a check of the address")
	}
	d := a.Data
	if got, err := netip.ParseAddr(d.IP); err != nil || got.Unmap() != addr {
		return Result{}, errors.New("AbuseIPDB answered about another address")
	}
	r := Result{IP: addr.String(), Score: min(max(*d.Score, 0), 100), Reports: max(d.Reports, 0), Users: max(d.Users, 0), Days: Days,
		Allowed: d.Allowed, Tor: d.Tor, Usage: iplookup.Text(d.Usage), ISP: iplookup.Text(d.ISP), Domain: iplookup.Text(d.Domain),
		Country: iplookup.Text(d.CountryN)}
	if r.Country == "" {
		r.Country = iplookup.Text(d.Country)
	}
	for _, h := range d.Hosts {
		if h = iplookup.Text(h); h != "" && len(r.Hosts) < maxHost {
			r.Hosts = append(r.Hosts, h)
		}
	}
	if t, err := time.Parse(time.RFC3339, d.Last); err == nil {
		t = t.UTC()
		r.Last = &t
	}
	return r, nil
}

func (c *Client) cached(ip string) (Result, bool) {
	c.mu.Lock()
	r, ok := c.mem[ip]
	c.mu.Unlock()
	if !ok {
		body, _, found := c.store.Read(iplookup.FileName(ip))
		if !found || json.Unmarshal(body, &r) != nil || r.IP != ip {
			return Result{}, false
		}
	}
	if age := c.o.Now().Sub(r.Fetched); age < 0 || age >= TTL {
		return Result{}, false
	}
	r.Cached = true
	return r, true
}

func (c *Client) keep(r Result) {
	if c.o.Dir == "" {
		c.mu.Lock()
		c.mem[r.IP] = r
		c.mu.Unlock()
		return
	}
	if b, err := json.Marshal(r); err == nil {
		c.store.Write(iplookup.FileName(r.IP), b, r.Fetched)
	}
}

// forget has an address asked about anew.
func (c *Client) forget(ip string) {
	c.mu.Lock()
	delete(c.mem, ip)
	c.mu.Unlock()
	if name := iplookup.FileName(ip); c.o.Dir != "" {
		if _, _, kept := c.store.Read(name); kept {
			c.store.Write(name, []byte("null"), c.o.Now())
		}
	}
}

// DefaultDir is the folder under a cache folder that answers are kept in.
func DefaultDir(cacheDir string) string { return filepath.Join(cacheDir, "abuseipdb") }
