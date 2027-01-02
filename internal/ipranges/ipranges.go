// Package ipranges answers, offline, whether an address is one a search or
// AI crawler is published to crawl from, which cloud and region it belongs
// to, whether it is on a list of known-bad addresses (Spamhaus DROP, the
// Feodo Tracker's botnet servers, AbuseIPDB's most reported) and whether it
// is a Tor exit. The lists are the ones Google, Microsoft (Bing), Apple,
// OpenAI, AWS, Google Cloud, Spamhaus, abuse.ch, AbuseIPDB and the Tor
// Project publish, downloaded when asked by Download into a folder and read
// from there: looking an address up never leaves the machine.
package ipranges

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
	"github.com/pcmerc/local-athena/internal/geoip"
)

// A Source is one published list.
type Source struct {
	Name string // its file name, without the extension
	// Kind: "crawler" (a company's crawlers, Group), "cloud", "bad" (known
	// to be bad: Group says whose list) or "tor" (the Tor exits).
	Kind  string
	Group string // crawlers: the company, as a claim names it; bad: the list's name
	URL   string
	parse func([]byte) ([]entry, time.Time, error)
	// minAge: a copy younger than this is not fetched again, as the
	// publisher asks.
	minAge time.Duration
}

// File is the list's file name in the folder: its name and the URL's
// extension.
func (s Source) File() string {
	if strings.HasSuffix(s.URL, ".json") || s.NeedsKey() {
		return s.Name + ".json"
	}
	return s.Name + ".txt"
}

// AbuseIPDB is the name of the list that takes an API key to download.
const AbuseIPDB = "abuseipdb"

// NeedsKey is whether the publisher gives the list only to those with an
// API key of its own.
func (s Source) NeedsKey() bool { return s.Name == AbuseIPDB }

// The kinds of list.
const (
	KindCrawler = "crawler"
	KindCloud   = "cloud"
	KindBad     = "bad"
	KindTor     = "tor"
)

// The known-bad lists, by Group.
const (
	DROP  = "Spamhaus DROP"
	Feodo = "Feodo Tracker"
)

// Sources are the lists Download fetches, in the order it does.
var Sources = []Source{
	{"googlebot", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/googlebot.json", parseCrawler, 0},
	{"google-special-crawlers", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json", parseCrawler, 0},
	{"google-user-fetchers", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json", parseCrawler, 0},
	{"google-user-fetchers-google", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json", parseCrawler, 0},
	{"bingbot", "crawler", "Bing", "https://www.bing.com/toolbox/bingbot.json", parseCrawler, 0},
	{"applebot", "crawler", "Apple", "https://search.developer.apple.com/applebot.json", parseCrawler, 0},
	{"openai-gptbot", "crawler", "OpenAI", "https://openai.com/gptbot.json", parseCrawler, 0},
	{"openai-searchbot", "crawler", "OpenAI", "https://openai.com/searchbot.json", parseCrawler, 0},
	{"openai-chatgpt-user", "crawler", "OpenAI", "https://openai.com/chatgpt-user.json", parseCrawler, 0},
	{"aws", "cloud", "", "https://ip-ranges.amazonaws.com/ip-ranges.json", parseAWS, 0},
	{"google-cloud", "cloud", "", "https://www.gstatic.com/ipranges/cloud.json", parseGoogleCloud, 0},
	// Netblocks hijacked or run by criminals: Spamhaus asks that the
	// files be fetched at most once an hour.
	{"spamhaus-drop-v4", KindBad, DROP, "https://www.spamhaus.org/drop/drop_v4.json", parseDROP, time.Hour},
	{"spamhaus-drop-v6", KindBad, DROP, "https://www.spamhaus.org/drop/drop_v6.json", parseDROP, time.Hour},
	// Botnet command-and-control servers that are online now: the
	// recommended list, which leaves out shared hosting and the like.
	{"feodo-tracker", KindBad, Feodo, "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", parseAddresses, 5 * time.Minute},
	// The addresses people reported most for attacks. A new one is made
	// every hour, but a free key may download 5 a day.
	{AbuseIPDB, KindBad, abuseipdb.Name, abuseipdb.BlacklistURL, parseAbuseIPDB, 5 * time.Hour},
	{"tor-exits", KindTor, "", "https://check.torproject.org/torbulkexitlist", parseAddresses, 30 * time.Minute},
}

// Groups are the names Download's callers pick lists by, and the kinds
// each takes in; and AbuseIPDB, which known-bad leaves out as it takes a key.
var Groups = map[string][]string{
	"crawlers":  {KindCrawler},
	"clouds":    {KindCloud},
	"known-bad": {KindBad},
	"tor":       {KindTor},
	"all":       {KindCrawler, KindCloud, KindBad, KindTor},
}

// DefaultGroups are what `ipranges download` fetches when told nothing:
// the known-bad and Tor lists only when asked for.
var DefaultGroups = []string{"crawlers", "clouds"}

// SourcesFor are the lists of the groups named, in Sources' order. With
// all, AbuseIPDB's is one of them if key, whether there is an API key for
// it, is true.
func SourcesFor(groups []string, key bool) ([]Source, error) {
	kinds, abuse := map[string]bool{}, false
	for _, g := range groups {
		g = strings.ToLower(strings.TrimSpace(g))
		if g == AbuseIPDB {
			abuse = true
			continue
		}
		ks, ok := Groups[g]
		if !ok {
			return nil, fmt.Errorf("%q is not a group of lists: use crawlers, clouds, known-bad, tor, abuseipdb or all", g)
		}
		abuse = abuse || g == "all" && key
		for _, k := range ks {
			kinds[k] = true
		}
	}
	var out []Source
	for _, src := range Sources {
		if src.NeedsKey() && abuse || !src.NeedsKey() && kinds[src.Kind] {
			out = append(out, src)
		}
	}
	return out, nil
}

// A claim is a crawler a user agent names, and the company whose lists
// say where it crawls from.
type claim struct {
	re    *regexp.Regexp
	name  string
	group string
}

// claims: the crawlers whose companies publish their addresses. Anyone can
// put these names in a user agent; only the companies' own addresses are
// the real thing.
var claims = []claim{
	{regexp.MustCompile(`(?i)googlebot`), "Googlebot", "Google"},
	{regexp.MustCompile(`(?i)adsbot-google`), "AdsBot-Google", "Google"},
	{regexp.MustCompile(`(?i)mediapartners-google`), "Mediapartners-Google", "Google"},
	{regexp.MustCompile(`(?i)storebot-google`), "Storebot-Google", "Google"},
	{regexp.MustCompile(`(?i)google-inspectiontool`), "Google-InspectionTool", "Google"},
	{regexp.MustCompile(`(?i)googleother`), "GoogleOther", "Google"},
	{regexp.MustCompile(`(?i)apis-google`), "APIs-Google", "Google"},
	{regexp.MustCompile(`(?i)feedfetcher-google`), "FeedFetcher-Google", "Google"},
	{regexp.MustCompile(`(?i)bingbot`), "bingbot", "Bing"},
	{regexp.MustCompile(`(?i)bingpreview`), "BingPreview", "Bing"},
	{regexp.MustCompile(`(?i)adidxbot`), "adidxbot", "Bing"},
	{regexp.MustCompile(`(?i)applebot`), "Applebot", "Apple"},
	{regexp.MustCompile(`(?i)gptbot`), "GPTBot", "OpenAI"},
	{regexp.MustCompile(`(?i)oai-searchbot`), "OAI-SearchBot", "OpenAI"},
	{regexp.MustCompile(`(?i)chatgpt-user`), "ChatGPT-User", "OpenAI"},
}

// ClaimPattern matches, in a lower-cased user agent, the crawlers Claim
// knows: SQL picks the claim out with it, so the check runs once per
// client rather than once per request.
const ClaimPattern = `(googlebot|adsbot-google|mediapartners-google|storebot-google|google-inspectiontool|googleother|apis-google|` +
	`feedfetcher-google|bingbot|bingpreview|adidxbot|applebot|gptbot|oai-searchbot|chatgpt-user)`

// Claim returns the crawler a user agent says it is, and its company; ""
// when it names none of them.
func Claim(ua string) (name, group string) {
	for _, c := range claims {
		if c.re.MatchString(ua) {
			return c.name, c.group
		}
	}
	return "", ""
}

// entry is one prefix of a list, with its label: the company for a
// crawler list, "AWS EC2 us-east-1" for a cloud one, Spamhaus's ID (SBL…)
// for DROP.
type entry struct {
	prefix netip.Prefix
	label  string
	rank   int // a cloud prefix in several services: the higher rank's label wins
}

// List is one list loaded: for the startup message and /api/info.
type List struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Prefixes int       `json:"prefixes"`
	Built    time.Time `json:"built"`   // when the publisher made it, if it says
	Fetched  time.Time `json:"fetched"` // when it was downloaded (the file's time)
}

// Set is the lists loaded, for lookups.
type Set struct {
	lists    []List
	crawlers table // label: the company
	clouds   table // label: provider, service and region
	groups   map[string]bool
	byList   map[string]*table // each crawler list on its own, for InList
	bad      []badList         // the known-bad lists, in Sources' order
	tor      table
	hasTor   bool
}

// badList is one known-bad list's addresses (DROP's IPv4 and IPv6 files
// are one list).
type badList struct {
	name string
	t    *table
}

// table maps prefixes to labels, for longest-prefix lookups: one map per
// prefix length in use, longest first.
type table struct {
	v4, v6 []level
}

type level struct {
	bits int
	m    map[netip.Addr]entry
}

func (t *table) add(e entry) {
	p := e.prefix.Masked()
	ls := &t.v4
	if p.Addr().Is6() {
		ls = &t.v6
	}
	var l *level
	for i := range *ls {
		if (*ls)[i].bits == p.Bits() {
			l = &(*ls)[i]
		}
	}
	if l == nil {
		*ls = append(*ls, level{bits: p.Bits(), m: map[netip.Addr]entry{}})
		sort.Slice(*ls, func(i, j int) bool { return (*ls)[i].bits > (*ls)[j].bits })
		for i := range *ls {
			if (*ls)[i].bits == p.Bits() {
				l = &(*ls)[i]
			}
		}
	}
	if old, ok := l.m[p.Addr()]; ok && old.rank >= e.rank {
		return
	}
	e.prefix = p
	l.m[p.Addr()] = e
}

func (t *table) lookup(a netip.Addr) string {
	ls := t.v4
	if a.Is6() {
		ls = t.v6
	}
	for _, l := range ls {
		p, err := a.Prefix(l.bits)
		if err != nil {
			continue
		}
		if e, ok := l.m[p.Addr()]; ok {
			return e.label
		}
	}
	return ""
}

// overlap returns the label of a prefix that has an address in p; of several,
// the first by label.
func (t *table) overlap(p netip.Prefix) string {
	ls := t.v4
	if p.Addr().Is6() {
		ls = t.v6
	}
	found := ""
	for _, l := range ls {
		for _, e := range l.m {
			if e.prefix.Overlaps(p) && (found == "" || e.label < found) {
				found = e.label
			}
		}
	}
	return found
}

// Load reads the lists Download saved in dir (the ones there: a missing
// list is left out). It returns nil, nil when there are none.
func Load(dir string) (*Set, error) {
	s := &Set{groups: map[string]bool{}, byList: map[string]*table{}}
	for _, src := range Sources {
		p := filepath.Join(dir, src.File())
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := s.add(src, b); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if fi, err := os.Stat(p); err == nil {
			s.lists[len(s.lists)-1].Fetched = fi.ModTime().UTC()
		}
	}
	if len(s.lists) == 0 {
		return nil, nil
	}
	return s, nil
}

func (s *Set) add(src Source, b []byte) error {
	es, built, err := src.parse(b)
	if err != nil {
		return err
	}
	own := &table{}
	if src.Kind == KindBad {
		if i := slices.IndexFunc(s.bad, func(b badList) bool { return b.name == src.Group }); i >= 0 {
			own = s.bad[i].t
		} else {
			s.bad = append(s.bad, badList{src.Group, own})
		}
	}
	for _, e := range es {
		switch src.Kind {
		case KindCrawler:
			e.label = src.Group
			s.crawlers.add(e)
			own.add(e)
		case KindCloud:
			s.clouds.add(e)
		case KindBad:
			if e.label == "" {
				e.label = src.Group
			} else {
				e.label = src.Group + " " + e.label
			}
			own.add(e)
		case KindTor:
			e.label = "Tor exit"
			s.tor.add(e)
			s.hasTor = true
		}
	}
	if src.Kind == "crawler" {
		s.groups[src.Group] = true
		s.byList[src.Name] = own
	}
	s.lists = append(s.lists, List{Name: src.Name, Kind: src.Kind, Prefixes: len(es), Built: built})
	return nil
}

// CrawlerLists are the names of the crawler lists Download fetches, the
// ones InList can answer for.
func CrawlerLists() []string {
	var out []string
	for _, src := range Sources {
		if src.Kind == "crawler" {
			out = append(out, src.Name)
		}
	}
	return out
}

// CloudList reports whether name is a cloud's list (aws, google-cloud).
func CloudList(name string) bool {
	for _, src := range Sources {
		if src.Name == name {
			return src.Kind == "cloud"
		}
	}
	return false
}

// InList reports whether a is in the crawler list called name (googlebot,
// bingbot, …). It is false for a list that isn't loaded, and for the
// clouds' lists: anyone can rent an address in those.
func (s *Set) InList(name string, a netip.Addr) bool {
	if s == nil {
		return false
	}
	t := s.byList[name]
	return t != nil && t.lookup(a.Unmap()) != ""
}

// Prefixes are the networks of the crawler list called name, none if it isn't
// loaded.
func (s *Set) Prefixes(name string) (out []netip.Prefix) {
	if s == nil || s.byList[name] == nil {
		return nil
	}
	t := s.byList[name]
	for _, l := range slices.Concat(t.v4, t.v6) {
		for _, e := range l.m {
			out = append(out, e.prefix)
		}
	}
	return out
}

// Loaded reports whether the crawler list called name is loaded.
func (s *Set) Loaded(name string) bool { return s != nil && s.byList[name] != nil }

// Lists returns the lists loaded.
func (s *Set) Lists() []List { return append([]List(nil), s.lists...) }

// HasCrawlers and HasClouds: whether any list of the kind is loaded.
func (s *Set) HasCrawlers() bool { return s != nil && len(s.groups) > 0 }
func (s *Set) HasClouds() bool {
	return s != nil && (len(s.clouds.v4) > 0 || len(s.clouds.v6) > 0)
}

// HasBad and HasTor: whether a known-bad list, and the Tor exits, are
// loaded.
func (s *Set) HasBad() bool { return s != nil && len(s.bad) > 0 }
func (s *Set) HasTor() bool { return s != nil && s.hasTor }

// Bad returns the known-bad lists the address in ip is on, each with what
// it says of it ("Spamhaus DROP SBL256894", "Feodo Tracker"), joined by
// "; "; "" when it is on none.
func (s *Set) Bad(ip string) string {
	if !s.HasBad() {
		return ""
	}
	a, ok := geoip.ParseIP(ip)
	if !ok {
		return ""
	}
	var on []string
	for _, b := range s.bad {
		if l := b.t.lookup(a); l != "" {
			on = append(on, l)
		}
	}
	return strings.Join(on, "; ")
}

// Tor reports whether the address in ip is a Tor exit.
func (s *Set) Tor(ip string) bool {
	if !s.HasTor() {
		return false
	}
	a, ok := geoip.ParseIP(ip)
	return ok && s.tor.lookup(a) != ""
}

// Crawler returns the company whose crawlers are published to use the
// address in ip ("Google", "Bing", …), or "".
func (s *Set) Crawler(ip string) string {
	a, ok := geoip.ParseIP(ip)
	if !ok {
		return ""
	}
	return s.crawlers.lookup(a)
}

// CrawlerIn returns a company whose crawlers are published to use an address
// in p, or "".
func (s *Set) CrawlerIn(p netip.Prefix) string {
	if s == nil || !p.IsValid() {
		return ""
	}
	return s.crawlers.overlap(p)
}

// Cloud returns the cloud, service and region of the address in ip, such
// as "AWS EC2 us-east-1" or "Google Cloud europe-west1", or "".
func (s *Set) Cloud(ip string) string {
	a, ok := geoip.ParseIP(ip)
	if !ok {
		return ""
	}
	return s.clouds.lookup(a)
}

// Fake returns the crawler a user agent claims to be when the address in
// ip is not one its company publishes. It returns "" for a real one, for a
// user agent that claims none, and when the company's lists aren't loaded
// (nothing to tell by).
func (s *Set) Fake(ua, ip string) string {
	name, group := Claim(ua)
	if name == "" || !s.groups[group] {
		return ""
	}
	a, ok := geoip.ParseIP(ip)
	if !ok {
		return name
	}
	if s.crawlers.lookup(a) == group {
		return ""
	}
	return name
}

// The published lists' formats.

// maxPrefixes: more than any list holds (AWS's has some ten thousand).
const maxPrefixes = 1 << 20

// label parts from a list are names like us-east-1 or EC2: anything else
// is left out rather than shown.
var safeWord = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func prefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, false
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func created(s string) time.Time {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02-15-04-05"} {
		if t, err := time.Parse(l, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// parseCrawler reads the crawler lists' format, which Google, Bing, Apple
// and OpenAI share: {"creationTime": …, "prefixes": [{"ipv4Prefix": …},
// {"ipv6Prefix": …}]}.
func parseCrawler(b []byte) ([]entry, time.Time, error) {
	var doc struct {
		CreationTime string `json:"creationTime"`
		Prefixes     []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, time.Time{}, fmt.Errorf("not a list of IP ranges: %w", err)
	}
	if len(doc.Prefixes) > maxPrefixes {
		return nil, time.Time{}, errors.New("more ranges than any list should have")
	}
	var out []entry
	for _, p := range doc.Prefixes {
		for _, v := range []string{p.V4, p.V6} {
			if v == "" {
				continue
			}
			if pf, ok := prefix(v); ok {
				out = append(out, entry{prefix: pf})
			}
		}
	}
	if len(out) == 0 {
		return nil, time.Time{}, errors.New("no IP ranges in it")
	}
	return out, created(doc.CreationTime), nil
}

// awsServices: how AWS's service names read; others are shown as they are.
var awsServices = map[string]string{
	"CLOUDFRONT": "CloudFront", "CLOUDFRONT_ORIGIN_FACING": "CloudFront", "ROUTE53": "Route 53",
	"ROUTE53_HEALTHCHECKS": "Route 53 health checks", "ROUTE53_HEALTHCHECKS_PUBLISHING": "Route 53 health checks",
	"ROUTE53_RESOLVER": "Route 53 Resolver", "API_GATEWAY": "API Gateway", "GLOBALACCELERATOR": "Global Accelerator",
	"CODEBUILD": "CodeBuild", "DYNAMODB": "DynamoDB", "EC2_INSTANCE_CONNECT": "EC2 Instance Connect",
	"WORKSPACES_GATEWAYS": "WorkSpaces", "AMAZON_CONNECT": "Connect", "AMAZON_APPFLOW": "AppFlow",
	"CHIME_MEETINGS": "Chime", "CHIME_VOICECONNECTOR": "Chime", "KINESIS_VIDEO_STREAMS": "Kinesis Video Streams",
	"MEDIA_PACKAGE_V2": "MediaPackage", "IVS_REALTIME": "IVS", "EBS": "EBS", "CLOUD9": "Cloud9",
}

// parseAWS reads ip-ranges.json. A prefix is listed once per service, and
// the wide AMAZON one under the others: a named service wins.
func parseAWS(b []byte) ([]entry, time.Time, error) {
	type item struct {
		V4      string `json:"ip_prefix"`
		V6      string `json:"ipv6_prefix"`
		Region  string `json:"region"`
		Service string `json:"service"`
	}
	var doc struct {
		CreateDate string `json:"createDate"`
		Prefixes   []item `json:"prefixes"`
		V6         []item `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, time.Time{}, fmt.Errorf("not AWS's ip-ranges.json: %w", err)
	}
	if len(doc.Prefixes)+len(doc.V6) > maxPrefixes {
		return nil, time.Time{}, errors.New("more ranges than any list should have")
	}
	var out []entry
	for _, it := range append(doc.Prefixes, doc.V6...) {
		v := it.V4
		if v == "" {
			v = it.V6
		}
		pf, ok := prefix(v)
		if !ok {
			continue
		}
		parts := []string{"AWS"}
		rank := 0
		if svc := strings.ToUpper(it.Service); safeWord.MatchString(svc) && svc != "AMAZON" {
			name, ok := awsServices[svc]
			if !ok {
				name = svc
			}
			parts = append(parts, name)
			rank = 1
		}
		if r := strings.ToLower(it.Region); safeWord.MatchString(r) && r != "global" {
			parts = append(parts, r)
		}
		out = append(out, entry{prefix: pf, label: strings.Join(parts, " "), rank: rank})
	}
	if len(out) == 0 {
		return nil, time.Time{}, errors.New("no IP ranges in it")
	}
	return out, created(doc.CreateDate), nil
}

// parseGoogleCloud reads cloud.json: {"creationTime": …, "prefixes":
// [{"ipv4Prefix": …, "service": "Google Cloud", "scope": "us-central1"}]}.
func parseGoogleCloud(b []byte) ([]entry, time.Time, error) {
	var doc struct {
		CreationTime string `json:"creationTime"`
		Prefixes     []struct {
			V4    string `json:"ipv4Prefix"`
			V6    string `json:"ipv6Prefix"`
			Scope string `json:"scope"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, time.Time{}, fmt.Errorf("not Google Cloud's cloud.json: %w", err)
	}
	if len(doc.Prefixes) > maxPrefixes {
		return nil, time.Time{}, errors.New("more ranges than any list should have")
	}
	var out []entry
	for _, p := range doc.Prefixes {
		label := "Google Cloud"
		if sc := strings.ToLower(p.Scope); safeWord.MatchString(sc) && sc != "global" {
			label += " " + sc
		}
		for _, v := range []string{p.V4, p.V6} {
			if v == "" {
				continue
			}
			if pf, ok := prefix(v); ok {
				out = append(out, entry{prefix: pf, label: label})
			}
		}
	}
	if len(out) == 0 {
		return nil, time.Time{}, errors.New("no IP ranges in it")
	}
	return out, created(doc.CreationTime), nil
}

// The known-bad and Tor lists' formats. They name addresses to flag, so an
// entry has to be a public address, and a range no wider than /8 (IPv4)
// or /16 (IPv6): a list that named private ones, or the whole internet,
// would flag your own clients.

const (
	minBadBits4 = 8
	minBadBits6 = 16
)

// listable is p as an entry of a known-bad or Tor list, if it can be one:
// not too wide, and clear of private and reserved space all through.
func listable(p netip.Prefix) (netip.Prefix, bool) {
	p = p.Masked()
	min := minBadBits4
	if p.Addr().Is6() {
		min = minBadBits6
	}
	if !p.IsValid() || p.Bits() < min || !p.Addr().IsGlobalUnicast() {
		return netip.Prefix{}, false
	}
	for _, r := range nonPublic {
		if r.Overlaps(p) {
			return netip.Prefix{}, false
		}
	}
	return p, true
}

// nonPublic is private, shared, reserved, documentation and multicast
// space: no address there is anyone's on the internet.
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/8", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
		"3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// sblID: Spamhaus's ID for a listing, as it writes it.
var sblID = regexp.MustCompile(`^SBL[0-9]{1,12}$`)

// maxLine: longer than any line of these lists.
const maxLine = 4096

// parseDROP reads a Spamhaus DROP file: one JSON object a line,
// {"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}, and a last
// one with "type":"metadata" and when it was made; or the older text,
// "1.10.16.0/20 ; SBL256894" with ; before comments.
func parseDROP(b []byte) ([]entry, time.Time, error) {
	var out []entry
	var built time.Time
	junk := 0
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		if len(line) > maxLine {
			return nil, time.Time{}, errors.New("a line longer than any DROP list has")
		}
		cidr, id := "", ""
		if line[0] == '{' {
			var rec struct {
				CIDR      string `json:"cidr"`
				SBLID     string `json:"sblid"`
				Type      string `json:"type"`
				Timestamp int64  `json:"timestamp"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				return nil, time.Time{}, fmt.Errorf("not a DROP list: %w", err)
			}
			if rec.Type == "metadata" {
				if rec.Timestamp > 0 {
					built = time.Unix(rec.Timestamp, 0).UTC()
				}
				continue
			}
			cidr, id = rec.CIDR, rec.SBLID
		} else {
			c, rest, _ := strings.Cut(line, ";")
			cidr, id = c, strings.TrimSpace(rest)
		}
		p, ok := prefix(cidr)
		if !ok {
			junk++
			continue
		}
		if p, ok = listable(p); !ok {
			continue
		}
		e := entry{prefix: p}
		if id = strings.TrimSpace(id); sblID.MatchString(id) {
			e.label = id
		}
		out = append(out, e)
		if len(out) > maxPrefixes {
			return nil, time.Time{}, errors.New("more ranges than any list should have")
		}
	}
	if junk > len(out) {
		return nil, time.Time{}, errors.New("not a DROP list")
	}
	if len(out) == 0 {
		return nil, time.Time{}, errors.New("no IP ranges in it")
	}
	return out, built, nil
}

// parseAbuseIPDB reads AbuseIPDB's list: {"meta":{"generatedAt":…},
// "data":[{"ipAddress":"1.2.3.4","abuseConfidenceScore":100}]}.
func parseAbuseIPDB(b []byte) ([]entry, time.Time, error) {
	var doc struct {
		Meta struct {
			Generated string `json:"generatedAt"`
		} `json:"meta"`
		Data []struct {
			IP    string `json:"ipAddress"`
			Score *int   `json:"abuseConfidenceScore"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, time.Time{}, errors.New("not AbuseIPDB's list")
	}
	if len(doc.Data) > maxPrefixes {
		return nil, time.Time{}, errors.New("more addresses than any list should have")
	}
	var out []entry
	for _, d := range doc.Data {
		a, err := netip.ParseAddr(strings.TrimSpace(d.IP))
		if err != nil || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		p, ok := listable(netip.PrefixFrom(a, a.BitLen()))
		if !ok {
			continue
		}
		e := entry{prefix: p}
		if d.Score != nil && *d.Score >= 0 && *d.Score <= 100 {
			e.label = fmt.Sprintf("score %d", *d.Score)
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, time.Time{}, errors.New("no addresses in it")
	}
	return out, created(doc.Meta.Generated), nil
}

// parseAddresses reads a list of addresses, one a line, with # before
// comments: the Feodo Tracker's and the Tor Project's. A range is taken
// too, and the Tor exit list's longer form ("ExitAddress 1.2.3.4 …").
func parseAddresses(b []byte) ([]entry, time.Time, error) {
	var out []entry
	comments, junk := 0, 0
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line[0] == '#' || line[0] == ';' {
			comments++
			continue
		}
		if len(line) > maxLine {
			return nil, time.Time{}, errors.New("a line longer than any list of addresses has")
		}
		f := strings.Fields(line)
		v := f[0]
		if strings.EqualFold(v, "ExitAddress") && len(f) > 1 {
			v = f[1]
		} else if len(f) > 1 && (f[0] == "ExitNode" || f[0] == "Published" || f[0] == "LastStatus") {
			continue // the other lines of the longer form
		}
		var p netip.Prefix
		if strings.Contains(v, "/") {
			var ok bool
			if p, ok = prefix(v); !ok {
				junk++
				continue
			}
		} else {
			a, err := netip.ParseAddr(v)
			if err != nil || a.Zone() != "" {
				junk++
				continue
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p, ok := listable(p)
		if !ok {
			continue
		}
		out = append(out, entry{prefix: p})
		if len(out) > maxPrefixes {
			return nil, time.Time{}, errors.New("more addresses than any list should have")
		}
	}
	// A page that isn't a list (an error page, a login page) is mostly
	// lines that aren't addresses. An empty list with its header is fine:
	// no botnet server may be online.
	switch {
	case junk > len(out):
		return nil, time.Time{}, errors.New("not a list of addresses")
	case len(out) == 0 && comments == 0:
		return nil, time.Time{}, errors.New("no addresses in it")
	}
	return out, time.Time{}, nil
}
