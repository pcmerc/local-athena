// Package redact makes copies of log values safe to share: reports,
// downloads and links that leave this computer. Addresses become labels
// such as client-7f3a9c21, the same for the same address everywhere and
// every time, made with a key kept in the cache folder: without the key a
// label says nothing about the address (an unkeyed hash of an IPv4 address
// could be reversed by trying all four billion). Query strings and user
// agents are left out, paths become patterns ({n}, {uuid}, {token}), the
// names of the files people upload are left out of them and of any text
// ({file}.pdf), as are people's names in a path or joined with signs, such
// as Jane_Roe ({person}), and e-mail addresses, AWS account IDs, IAM user and session
// names and access key IDs in any text become labels too.
//
// Redaction is for what people see, not a promise: a value written into
// free text that matches none of the above (a surname alone in a path, say)
// is kept.
package redact

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/pcmerc/local-athena/internal/filenames"
	"github.com/pcmerc/local-athena/internal/logwho"
	"github.com/pcmerc/local-athena/internal/people"
	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/unescape"
	"github.com/pcmerc/local-athena/internal/urlsecrets"
)

// KeyFile is the key's file name in the cache folder.
const KeyFile = "redact.key"

// Removed stands in for a value left out whole.
const Removed = "(redacted)"

// Redactor redacts with one key.
type Redactor struct {
	key   []byte
	route func(string) (string, bool)
}

// WithRoutes is r writing a path that route matches as its route, such as
// /users/{id}/orders, rather than folding its ids.
func (r *Redactor) WithRoutes(route func(string) (string, bool)) *Redactor {
	c := *r
	c.route = route
	return &c
}

// New makes a Redactor with key, which should be 32 random bytes.
func New(key []byte) *Redactor {
	return &Redactor{key: append([]byte(nil), key...)}
}

// Open reads the key in dir, making one the first time. The file must be
// this user's alone: someone who could read it could tell which address a
// label stands for, by trying them; someone who could change it could make
// labels that match another's.
func Open(dir string) (*Redactor, error) {
	p := filepath.Join(dir, KeyFile)
	k, err := readKey(p)
	if errors.Is(err, fs.ErrNotExist) {
		if err = makeKey(dir, p); err == nil || errors.Is(err, fs.ErrExist) {
			k, err = readKey(p)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the key for redacted copies: %w", err)
	}
	return New(k), nil
}

func readKey(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if err := private.CheckFileInfo(p, fi); err != nil {
		return nil, err
	}
	// Windows has no such modes: its AppData is the user's own.
	if perm := fi.Mode().Perm(); runtime.GOOS != "windows" && perm&0o077 != 0 {
		return nil, fmt.Errorf("others can read %s (%v), and could tell which address a label stands for: run chmod 600 on it, or remove it to make a new key (labels change)", p, perm)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("%s is not a key local-athena made; remove it to make a new one (labels change)", p)
	}
	return k, nil
}

// makeKey writes a new key to p, never over one already there: written in
// full to a file of its own first, then linked into place, so another
// local-athena starting now reads either no key or the whole of one.
func makeKey(dir, p string) error {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	text := []byte(hex.EncodeToString(k) + "\n")
	f, err := os.CreateTemp(dir, ".redact-*.tmp") // 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(text)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Link(tmp, p); err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	// No hard links here: write it in place, refusing one already there.
	w, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = w.Write(text)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	return err
}

// label is kind-<8 hex digits>, from the key and what (with its kind, so
// that values of different kinds never share one by design).
func (r *Redactor) label(prefix, kind, what string) string {
	return prefix + "-" + hex.EncodeToString(r.mac(kind, what)[:4])
}

func (r *Redactor) mac(kind, what string) []byte {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(what))
	return m.Sum(nil)
}

// addrLabel labels an address: prefix-<hex>, the hex the same for the
// same address whatever the prefix.
func (r *Redactor) addrLabel(prefix string, a netip.Addr) string {
	return r.label(prefix, "ip", a.Unmap().WithZone("").String())
}

// AgentLabel labels a user agent, for a filter in a link.
func (r *Redactor) AgentLabel(ua string) string { return r.label("ua", "ua", ua) }

// Role says how a value is redacted.
type Role int

const (
	// Text is free text: addresses, e-mail addresses, account IDs and the
	// like in it become labels, and URLs and paths lose their query.
	Text Role = iota
	// Client is a client's address (a port after it is dropped).
	Client
	// Target is a server's address, often with a port, which is kept.
	Target
	// Addr is any other address.
	Addr
	// Path is a URL or path: it becomes a pattern, without its query.
	Path
	// Remove leaves the value out: user agents, query strings, cookies,
	// headers, user names.
	Remove
	// Agent is a user agent in a filter: it becomes a label, ua-<hex>, so a
	// link can still say which one.
	Agent
	// Fingerprint is a client's TLS fingerprint, which everyone with the
	// same software shares: it becomes a label, tls-<hex>.
	Fingerprint
	// Person is who made a call or request: a user name becomes a label,
	// user-<hex>; a role keeps its name and its session gets a label.
	Person
	// Source is where logs came from: an s3:// location keeps its bucket,
	// a folder on this computer only its last name.
	Source
	// Message is a line an application logged: as Text, and what looks like
	// a password, key or token in it is hidden, and the user it names gets
	// a label, as in a column of users; a browser's user agent is left out.
	Message
	// Keep keeps the value as it is.
	Keep
)

// columnRoles are the roles of the columns the log tables and the
// dashboard's panels have; any other column is Text.
var columnRoles = map[string]Role{}

func init() {
	for role, cols := range map[Role][]string{
		Client: {"client_ip", "client", "clientip", "top_client", "c_ip", "request_ip", "remoteip", "remote_ip", "remote_addr", "srcaddr", "remote_ips",
			"pkt_srcaddr", "src_nat_addr", "src_addr", "src_ip", "source_ip", "sourceipaddress", "top_source", "ip", "usual_ip", "log_ip(message)", "xforwarded_for", "x_forwarded_for", "xff"},
		Target: {"target", "target_ip", "target_addr", "back_end", "backend", "backend_ip", "upstream_addr"},
		Addr: {"dest", "dstaddr", "pkt_dstaddr", "dst_nat_addr", "dst_addr", "dest_ip", "node", "ip_address",
			"destination_ip", "gateway_ip", "resource_ip", "local_ip"},
		Path: {"path", "top_path", "uri", "url", "request_url", "request_uri", "key", "redirect_url", "referrer", "referer",
			"transformed_uri", "route", "cs_uri_stem", "object_key"},
		Remove: {"user_agent", "useragent", "cs_user_agent", "http_user_agent", "query", "query_string", "cs_uri_query", "args",
			"cookie", "cs_cookie", "request_cookie", "response_cookie", "request_headers", "response_headers", "useridentity", "httprequest", "requestheadersinserted", "headers", "authorization",
			"ja3fingerprint", "ja4fingerprint", "fields", "record", "event_json", "extra", "bucketowner",
			// The parts of a request a WAF rule matched, and what a call
			// was given and gave back: anything at all.
			"terminatingrulematchdetails", "nonterminatingmatchingrules", "requestparameters", "responseelements",
			"additionaleventdata", "serviceeventdetails",
			// A mutual-TLS client certificate's serial number names it, as an
			// access key's last characters do.
			"leaf_client_cert_serial_number", "access_key",
			// What GuardDuty says of a finding, with the names of people,
			// machines and files in it: its other columns have those.
			"title", "description", "remediation",
			// What someone wrote on closing one.
			"closed_note"},
		// And its subject, the client it was issued to: a label, the same
		// for the same certificate.
		Person: {"actor", "remote_user", "user", "caller", "username", "user_name", "leaf_client_cert_subject",
			"certificate", "top_certificate", "top_actor", "on_user", "resolved_user", "caller_principal", "got_in_as", "who", "log_user(message)"},
		Fingerprint: {"fingerprint"},
		Source:      {"source_file"},
		// What an application logged, which may be anything.
		Message: {"message", "pattern", "warning_before"},
	} {
		for _, c := range cols {
			columnRoles[c] = role
		}
	}
}

// ColumnRole is the role of the values in a column named name.
func ColumnRole(name string) Role {
	if r, ok := columnRoles[strings.ToLower(strings.TrimSpace(name))]; ok {
		return r
	}
	return Text
}

// FilterRole is the role of a dashboard filter's value, by its key: the
// filters a link carries.
func FilterRole(key string) Role {
	switch key {
	case "client_ip":
		return Client
	case "target":
		return Target
	case "dest", "node":
		return Addr
	case "path":
		return Path
	case "user_agent":
		return Agent
	case "fingerprint":
		return Fingerprint
	case "actor":
		return Person
	case "pattern":
		return Message
	}
	return Text
}

// Value redacts v as role says.
func (r *Redactor) Value(role Role, v string) string { return r.value(role, v, nil) }

// seen maps an address to the prefix it was labelled with as a client,
// target or address, so that in free text it gets the same label.
type seen map[netip.Addr]string

func (r *Redactor) value(role Role, v string, s seen) string {
	if v == "" || v == "-" {
		return v
	}
	switch role {
	case Keep:
		return v
	case Remove:
		return Removed
	case Agent:
		return r.AgentLabel(v)
	case Fingerprint:
		return r.label("tls", "tls", v)
	case Path:
		return r.path(v, s)
	case Person:
		return r.person(v, s)
	case Message:
		return r.text(browserRe.ReplaceAllString(logwho.Replace(urlsecrets.MaskText(v), func(name string) string { return r.person(name, s) }), Removed), s, "")
	case Source:
		parts := strings.Split(v, ", ")
		for i, p := range parts {
			parts[i] = r.source(p, s)
		}
		return strings.Join(parts, ", ")
	case Client, Target, Addr:
		prefix := map[Role]string{Client: "client", Target: "target", Addr: "ip"}[role]
		if a, port, ok := splitAddr(v); ok {
			if s != nil {
				s[a.Unmap()] = prefix
			}
			if port != "" && role != Client {
				return r.addrLabel(prefix, a) + ":" + port
			}
			return r.addrLabel(prefix, a)
		}
		if p, err := netip.ParsePrefix(v); err == nil {
			// A network of them: a filter can be one.
			a := p.Masked().Addr()
			if s != nil {
				s[a.Unmap()] = prefix
			}
			return r.addrLabel(prefix, a) + "/" + strconv.Itoa(p.Bits())
		}
		return r.text(v, s, prefix)
	}
	return r.text(v, s, "")
}

// splitAddr reads v as an address, with or without a port.
func splitAddr(v string) (netip.Addr, string, bool) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil {
		return a, "", true
	}
	if h, p, err := net.SplitHostPort(v); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			return a, p, true
		}
	}
	return netip.Addr{}, "", false
}

// Item is one value to redact in a batch: Column names its column, or
// Filter its dashboard filter; with neither it is free text.
type Item struct {
	Column string `json:"col,omitempty"`
	Filter string `json:"filter,omitempty"`
	Value  string `json:"value"`
}

// Batch redacts items, all from one report: an address labelled as a
// client or target is labelled the same in the free text.
func (r *Redactor) Batch(items []Item) []string {
	out := make([]string, len(items))
	s := seen{}
	role := func(it Item) Role {
		if it.Filter != "" {
			return FilterRole(it.Filter)
		}
		if it.Column != "" {
			return ColumnRole(it.Column)
		}
		return Text
	}
	for pass := 0; pass < 2; pass++ {
		for i, it := range items {
			ro := role(it)
			if (ro == Text) == (pass == 1) {
				out[i] = r.value(ro, it.Value, s)
			}
		}
	}
	return out
}

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	digitRe = regexp.MustCompile(`^[0-9]+$`)
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	// Tokens, such as a session or reset token, a JWT or a hash: hex, or a
	// mix of upper and lower case and digits, as words seldom are.
	hexRe  = regexp.MustCompile(`^[0-9a-fA-F]{24,}$`)
	b64Re  = regexp.MustCompile(`^[A-Za-z0-9_~+=%-]{24,}$`)
	jwtRe  = regexp.MustCompile(`^eyJ[A-Za-z0-9_=-]{10,}(\.[A-Za-z0-9_=-]*){0,2}$`)
	digits = regexp.MustCompile(`[0-9]`)
	upper  = regexp.MustCompile(`[A-Z]`)
	lower  = regexp.MustCompile(`[a-z]`)
)

// isToken reports whether a path segment looks like a secret or an id.
func isToken(seg string) bool {
	switch {
	case hexRe.MatchString(seg), jwtRe.MatchString(seg):
		return true
	case b64Re.MatchString(seg):
		return len(digits.FindAllStringIndex(seg, 3)) == 3 && upper.MatchString(seg) && lower.MatchString(seg)
	}
	return false
}

// file is what stands for a file's name.
func file(f filenames.File) string { return f.As("{file}") }

// person is what stands for someone's name in a path, or in a word joined
// with signs: Jane_Roe.
const person = "{person}"

// segment is one path segment as a pattern, if it is an id or a file's
// name; folder is the one before it.
func segment(folder, seg string) string {
	switch {
	case seg == "":
		return seg
	case digitRe.MatchString(seg):
		return "{n}"
	case uuidRe.MatchString(seg):
		return "{uuid}"
	}
	plain, whole := unescape.All(seg)
	folder, _ = unescape.All(folder)
	f, isFile := filenames.Part(folder, plain)
	switch {
	case isAddr(plain):
		return "{ip}"
	case isFile && f.Ext != "":
		return file(f)
	case emailRe.MatchString(plain) && !filenames.Ending(plain): // logo@2x.png
		return "{email}"
	case isToken(seg):
		return "{token}"
	case isFile, !whole:
		return file(filenames.File{})
	}
	if ext, ok := (people.Lists{}).Part(plain); ok {
		if ext != "" {
			return person + "." + ext
		}
		return person
	}
	return seg
}

func isAddr(s string) bool {
	_, _, ok := splitAddr(s)
	return ok
}

var requestLineRe = regexp.MustCompile(`^((?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|REPORT|SEARCH|PURGE)\s+)(\S.*?)(\s+HTTP/[0-9.]+)?$`)

// path makes a path or URL a pattern without its query or fragment.
func (r *Redactor) path(v string, s seen) string {
	v = strings.TrimSpace(v)
	if m := requestLineRe.FindStringSubmatch(v); m != nil { // GET https://… HTTP/1.1
		return m[1] + r.path(m[2], s) + m[3]
	}
	if i := strings.Index(v, "://"); i > 0 {
		return r.url(v, s)
	}
	return r.foldPath(v)
}

// foldPath folds the ids in a bare path, without its query or fragment.
func (r *Redactor) foldPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if r.route != nil {
		if rt, ok := r.route(p); ok {
			return rt
		}
	}
	segs, folder := strings.Split(p, "/"), ""
	for i, seg := range segs {
		segs[i] = segment(folder, seg)
		if seg != "" {
			folder = seg
		}
	}
	return people.Lists{}.Path(strings.Join(segs, "/"), person) // /Roe/Jane
}

// url redacts a URL: scheme, host (an address as a label) and the path as
// a pattern; no user name, password, query or fragment.
func (r *Redactor) url(v string, s seen) string {
	scheme, rest, _ := strings.Cut(v, "://")
	host, p := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, p = rest[:i], rest[i:]
	}
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:] // user:password@
	}
	if a, port, ok := splitAddr(strings.Trim(host, "[]")); ok {
		host = r.addrLabel(s.prefix(a, "ip"), a)
		if port != "" {
			host += ":" + port
		}
	} else if h, port, err := net.SplitHostPort(host); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			host = r.addrLabel(s.prefix(a, "ip"), a) + ":" + port
		}
	}
	return scheme + "://" + host + r.foldPath(p)
}

// person labels who made a call: alice, Admin/alice (a role and its
// session), root, or a service (elasticloadbalancing.amazonaws.com).
func (r *Redactor) person(v string, s seen) string {
	switch {
	case v == "root", strings.HasSuffix(v, ".amazonaws.com"):
		return v
	case strings.Contains(v, "arn:"):
		return r.text(v, s, "")
	}
	if role, session, ok := strings.Cut(v, "/"); ok {
		if i := strings.LastIndex(session, "/"); i >= 0 {
			role, session = role+"/"+session[:i], session[i+1:]
		}
		return r.text(role, s, "") + "/" + r.label("session", "session", session)
	}
	return r.label("user", "user", v)
}

// browserRe is a browser's user agent in a line, left out as a column of
// them is: Mozilla/5.0 (…) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/….
var browserRe = regexp.MustCompile(`Mozilla/\d+\.\d+(?: \([^()\n]{1,300}\)| [A-Za-z][\w.-]{0,40}/[\w.+-]{1,40})*`)

// source redacts one source: a URL as any, a folder or file here as its
// last name (the rest can name the user: /Users/alice/…).
func (r *Redactor) source(v string, s seen) string {
	if strings.Contains(v, "://") {
		return r.url(v, s)
	}
	t := strings.TrimRight(v, `/\`)
	if i := strings.LastIndexAny(t, `/\`); i >= 0 {
		return "…/" + r.words(t[i+1:], s, "ip")
	}
	return r.words(v, s, "ip")
}

func (s seen) prefix(a netip.Addr, def string) string {
	if p, ok := s[a.Unmap()]; ok {
		return p
	}
	return def
}

var (
	urlRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s"'<>]+`)
	// A path in text, from a slash at the start or after a space, quote,
	// bracket, = or comma.
	textPathRe = regexp.MustCompile(`(^|[\s"'(\[=,])(/[^\s"'<>,)\]]*)`)
	// byRe is a person an alert's text names, in a code span after "by" or
	// "for" (made by, done for); a label cut short may lack its end.
	byRe  = regexp.MustCompile("\\b(by|for) `([^`]+)(`|$)")
	arnRe = regexp.MustCompile(`\barn:(aws[a-z-]*):([a-z0-9-]*):([a-z0-9-]*):([0-9]{12})?:([^\s"',]+)`)
	// No \b around these two: Go counts _ as a word character, and AWS
	// joins the parts of its log files' names with _
	// (123456789012_elasticloadbalancing_…_10.0.0.10_….log.gz). Whole
	// words only is checked on each match (replaceWords).
	accountRe = regexp.MustCompile(`[0-9]{12,}`)
	accessRe  = regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|AGPA)[A-Z0-9]{16}\b`)
	ipv4Re    = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	// The names EC2 makes of an instance's address: ip-10-0-1-23.ec2.internal,
	// ec2-203-0-113-25.compute-1.amazonaws.com.
	dashedRe = regexp.MustCompile(`\b(?i:ip|ec2)((?:-[0-9]{1,3}){4})\b`)
	// An IPv4 address written as an IPv6 one.
	mappedRe = regexp.MustCompile(`(?i)::ffff:[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	ipv6Re   = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3})?(?:%[0-9a-z]+)?`)
)

// Text redacts free text.
func (r *Redactor) Text(v string) string { return r.text(v, nil, "") }

// text redacts free text; ipPrefix, if given, labels the addresses in it
// not labelled elsewhere in the batch (the client in a list of them).
func (r *Redactor) text(v string, s seen, ipPrefix string) string {
	if ipPrefix == "" {
		ipPrefix = "ip"
	}
	if strings.HasPrefix(v, "Mozilla/") {
		return Removed // a user agent, whatever the column's name
	}
	return r.words(filenames.Text(v, file), s, ipPrefix)
}

// Strays redacts, in text made of values redacted already, what still looks
// like an address, an e-mail address, an account or the like: Text, but for
// the names of people, whose labels would be labelled again.
func (r *Redactor) Strays(v string) string { return r.strays(filenames.Text(v, file), nil, "ip") }

// words is text for all but the names of files.
func (r *Redactor) words(v string, s seen, ipPrefix string) string {
	if strings.Contains(v, "`") {
		v = byRe.ReplaceAllStringFunc(v, func(m string) string {
			p := byRe.FindStringSubmatch(m)
			return p[1] + " `" + r.person(p[2], s) + p[3]
		})
	}
	return r.strays(v, s, ipPrefix)
}

func (r *Redactor) strays(v string, s seen, ipPrefix string) string {
	v = people.Lists{}.Joined(v, person)
	if strings.Contains(v, "://") {
		v = urlRe.ReplaceAllStringFunc(v, func(u string) string { return r.url(u, s) })
	}
	if strings.Contains(v, "/") {
		v = textPathRe.ReplaceAllStringFunc(v, func(m string) string {
			i := strings.IndexByte(m, '/')
			return m[:i] + r.foldPath(m[i:])
		})
	}
	if strings.Contains(v, "@") {
		v = emailRe.ReplaceAllStringFunc(v, func(e string) string { return r.label("email", "email", strings.ToLower(e)) })
	}
	if strings.Contains(v, "arn:") {
		v = arnRe.ReplaceAllStringFunc(v, func(a string) string {
			m := arnRe.FindStringSubmatch(a)
			acct := m[4]
			if acct != "" {
				acct = r.label("account", "account", acct)
			}
			return "arn:" + m[1] + ":" + m[2] + ":" + m[3] + ":" + acct + ":" + r.arnResource(m[2], m[5])
		})
	}
	if digitRun(v, 12) {
		v = replaceWords(accountRe, v, func(a string) (string, bool) {
			return r.label("account", "account", a), len(a) == 12
		})
	}
	if len(v) >= 20 && strings.Contains(v, "A") {
		v = accessRe.ReplaceAllStringFunc(v, func(k string) string { return r.label("key", "key", k) })
	}
	addr := func(a netip.Addr) string { return r.addrLabel(s.prefix(a, ipPrefix), a) }
	if strings.Count(v, ":") >= 2 {
		v = replaceAddrs(ipv6Re, v, true, addr)
	}
	if strings.Count(v, ".") >= 3 {
		v = replaceAddrs(ipv4Re, v, false, addr)
	}
	if strings.Count(v, "-") >= 4 {
		v = dashedRe.ReplaceAllStringFunc(v, func(n string) string {
			_, dashed, _ := strings.Cut(n, "-")
			a, err := netip.ParseAddr(strings.ReplaceAll(dashed, "-", "."))
			if err != nil {
				return n
			}
			return addr(a)
		})
	}
	return v
}

// arnResource labels the people in an IAM or STS ARN's resource: a user's
// name, a role session's name (often an e-mail address or a user name).
func (r *Redactor) arnResource(service, res string) string {
	if service != "iam" && service != "sts" {
		return res
	}
	parts := strings.Split(res, "/")
	switch {
	case parts[0] == "user" && len(parts) >= 2:
		last := len(parts) - 1
		parts[last] = r.label("user", "user", parts[last])
	case parts[0] == "assumed-role" && len(parts) >= 3:
		last := len(parts) - 1
		parts[last] = r.label("session", "session", parts[last])
	}
	return strings.Join(parts, "/")
}

// digitRun reports whether v has n digits in a row.
func digitRun(v string, n int) bool {
	run := 0
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			if run++; run >= n {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// Addresses is v with label's text in place of each address in it that
// label takes. In a user agent the four numbers after a name and a slash
// are a version (Chrome/120.0.0.0), but not those of a link's host.
func Addresses(v string, agent bool, label func(netip.Addr) (string, bool)) string {
	put := func(old string, a netip.Addr) string {
		if l, ok := label(a); ok {
			return l
		}
		return old
	}
	if strings.Count(v, ":") >= 2 {
		v = replaceEach(mappedRe, v, true, false, put)
		v = replaceEach(ipv6Re, v, true, false, put)
	}
	if strings.Count(v, ".") >= 3 {
		v = replaceEach(ipv4Re, v, false, agent, put)
	}
	if strings.Count(v, "-") >= 4 {
		v = dashedRe.ReplaceAllStringFunc(v, func(n string) string {
			_, dashed, _ := strings.Cut(n, "-")
			if a, err := netip.ParseAddr(strings.ReplaceAll(dashed, "-", ".")); err == nil {
				return put(n, a)
			}
			return n
		})
	}
	return v
}

// StoredLabel is what an address reads as in tables that aren't to hold
// any (--hide-paths): ip-7f3a9c21b04d. It is longer than a redacted copy's
// label, as it stands for the address in every count, where two that share
// one would be taken for one; and no redacted copy's label is like it.
func (r *Redactor) StoredLabel(a netip.Addr) string {
	return "ip-" + hex.EncodeToString(r.mac("stored ip", a.Unmap().WithZone("").String())[:6])
}

// RecordCode is a number under n for a record a client asked for on a day:
// a request's hidden path. The same record has another for another client,
// or on another day.
func (r *Redactor) RecordCode(client, day, record string, n int) int {
	sum := r.mac("hidden record", client+"\x00"+day+"\x00"+record)
	return int(binary.BigEndian.Uint32(sum)) % n
}

// WatchedCode is what a watched record is kept as, in place of its path.
func (r *Redactor) WatchedCode(record string) [16]byte {
	return [16]byte(r.mac("watched record", record))
}

// StoredRe matches StoredLabel's labels.
var StoredRe = regexp.MustCompile(`^ip-[0-9a-f]{12}$`)

// KeyID tells labels made with one key from another's, and says nothing
// of the key.
func (r *Redactor) KeyID() string { return r.label("key", "id", "") }

// replaceAddrs replaces the addresses re finds in v: only whole words, so
// not a version number's part (Firefox/1.2.3.4.5) nor std::vector's. A
// port after an IPv4 address stays. An _ next to one is a separator, as
// in a log file's name.
func replaceAddrs(re *regexp.Regexp, v string, v6 bool, label func(netip.Addr) string) string {
	return replaceEach(re, v, v6, false, func(_ string, a netip.Addr) string { return label(a) })
}

func replaceEach(re *regexp.Regexp, v string, v6, agent bool, label func(string, netip.Addr) string) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringIndex(v, -1) {
		i, j := m[0], m[1]
		if i > 0 && (alnum(v[i-1]) || v[i-1] == '.' || v6 && v[i-1] == ':' || agent && v[i-1] == '/' && i > 1 && alnum(v[i-2])) {
			continue
		}
		if j < len(v) && (alnum(v[j]) || (v[j] == '.' || v6 && v[j] == ':') && j+1 < len(v) && alnum(v[j+1])) {
			continue
		}
		a, err := netip.ParseAddr(v[i:j])
		if err != nil {
			continue
		}
		b.WriteString(v[last:i])
		b.WriteString(label(v[i:j], a))
		last = j
	}
	if last == 0 {
		return v
	}
	b.WriteString(v[last:])
	return b.String()
}

// replaceWords replaces what re finds in v that is a whole word (an _ next
// to it is a separator), if label says to.
func replaceWords(re *regexp.Regexp, v string, label func(string) (string, bool)) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringIndex(v, -1) {
		i, j := m[0], m[1]
		if i > 0 && alnum(v[i-1]) || j < len(v) && alnum(v[j]) {
			continue
		}
		l, ok := label(v[i:j])
		if !ok {
			continue
		}
		b.WriteString(v[last:i])
		b.WriteString(l)
		last = j
	}
	if last == 0 {
		return v
	}
	b.WriteString(v[last:])
	return b.String()
}

func alnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// LabelRe matches the labels Value makes for addresses and user agents, so
// a filter in a link can be told from a value: client-7f3a9c21, ua-…,
// target-…:8080, ip-….
var LabelRe = regexp.MustCompile(`^(client|target|ip|ua)-[0-9a-f]{8}(:[0-9]{1,5}|/[0-9]{1,3})?$`)

// PersonRe matches what Value makes of someone who made a call: user-…, or
// a role with its session's label, Admin/session-….
var PersonRe = regexp.MustCompile(`(^user|/session)-[0-9a-f]{8}$`)

// Matches reports whether v, a value in a column of the given role, has
// the label l: so a link's label can be turned back into the value, here,
// with this key.
func (r *Redactor) Matches(role Role, v, l string) bool {
	if v == "" || v == "-" {
		return false
	}
	return r.Value(role, v) == l
}
