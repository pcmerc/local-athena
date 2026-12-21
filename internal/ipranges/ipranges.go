// Package ipranges answers, offline, whether an address is one a search or
// AI crawler is published to crawl from, and which cloud and region it
// belongs to. The lists are the ones Google, Microsoft (Bing), Apple,
// OpenAI, AWS and Google Cloud publish, downloaded once by Download into a
// folder and read from there: looking an address up never leaves the
// machine.
package ipranges

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/geoip"
)

// A Source is one published list.
type Source struct {
	Name string // its file name, without .json
	// Kind: "crawler" (a company's crawlers, Group) or "cloud".
	Kind  string
	Group string // crawlers: the company, as a claim names it
	URL   string
	parse func([]byte) ([]entry, time.Time, error)
}

// Sources are the lists Download fetches, in the order it does.
var Sources = []Source{
	{"googlebot", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/googlebot.json", parseCrawler},
	{"google-special-crawlers", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json", parseCrawler},
	{"google-user-fetchers", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json", parseCrawler},
	{"google-user-fetchers-google", "crawler", "Google", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json", parseCrawler},
	{"bingbot", "crawler", "Bing", "https://www.bing.com/toolbox/bingbot.json", parseCrawler},
	{"applebot", "crawler", "Apple", "https://search.developer.apple.com/applebot.json", parseCrawler},
	{"openai-gptbot", "crawler", "OpenAI", "https://openai.com/gptbot.json", parseCrawler},
	{"openai-searchbot", "crawler", "OpenAI", "https://openai.com/searchbot.json", parseCrawler},
	{"openai-chatgpt-user", "crawler", "OpenAI", "https://openai.com/chatgpt-user.json", parseCrawler},
	{"aws", "cloud", "", "https://ip-ranges.amazonaws.com/ip-ranges.json", parseAWS},
	{"google-cloud", "cloud", "", "https://www.gstatic.com/ipranges/cloud.json", parseGoogleCloud},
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
// crawler list, "AWS EC2 us-east-1" for a cloud one.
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
	Built    time.Time `json:"built"` // when the publisher made it, if it says
}

// Set is the lists loaded, for lookups.
type Set struct {
	lists    []List
	crawlers table // label: the company
	clouds   table // label: provider, service and region
	groups   map[string]bool
	byList   map[string]*table // each crawler list on its own, for InList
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

// Load reads the lists Download saved in dir (the ones there: a missing
// list is left out). It returns nil, nil when there are none.
func Load(dir string) (*Set, error) {
	s := &Set{groups: map[string]bool{}, byList: map[string]*table{}}
	for _, src := range Sources {
		b, err := os.ReadFile(filepath.Join(dir, src.Name+".json"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := s.add(src, b); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, src.Name+".json"), err)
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
	for _, e := range es {
		if src.Kind == "crawler" {
			e.label = src.Group
			s.crawlers.add(e)
			own.add(e)
		} else {
			s.clouds.add(e)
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

// Loaded reports whether the crawler list called name is loaded.
func (s *Set) Loaded(name string) bool { return s != nil && s.byList[name] != nil }

// Lists returns the lists loaded.
func (s *Set) Lists() []List { return append([]List(nil), s.lists...) }

// HasCrawlers and HasClouds: whether any list of the kind is loaded.
func (s *Set) HasCrawlers() bool { return s != nil && len(s.groups) > 0 }
func (s *Set) HasClouds() bool {
	return s != nil && (len(s.clouds.v4) > 0 || len(s.clouds.v6) > 0)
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
