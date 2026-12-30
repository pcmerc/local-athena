package hidepaths

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind says what a log's column holds, and so how a path in it is hidden.
type Kind int

const (
	// Path is the request's path, or an object's key.
	Path Kind = iota
	// URL is the request's URL, whole or from its path on.
	URL
	// Query is the request's query string.
	Query
	// Link is another URL: a referrer, a redirect.
	Link
	// RequestLine is a method, a URL and a protocol.
	RequestLine
	// Method and Protocol are the words before and after the URL in a
	// request line: a space in the path puts a piece of the path in them.
	Method
	Protocol
	// Text is free text: a cookie, a reason.
	Text
	// Agent is a user agent: text whose slashes aren't paths.
	Agent
	// Rest is what a format has no column for: anything may be in it.
	Rest
	// JSON is Rest as JSON.
	JSON
	// Message is an application's JSON, which isn't about one request.
	Message
	// Call is an AWS call's JSON or text (CloudTrail): object keys and
	// URLs in it are paths, and other names with slashes aren't.
	Call
	// Finding is Call for a security finding's JSON (Security Hub), which
	// says in sentences what was found where, and whose files.
	Finding
	// Said is what a program said, in free text: a log message, an error.
	Said
	// Refused is Said for why AWS refused a call (CloudTrail).
	Refused
	// Unparsed is a line that could not be read.
	Unparsed
	// Word is text no path is in: a host, a user's name. Addr is an
	// address, or several. Data is JSON no path is in.
	Word
	Addr
	Data
)

// cutRow tells a hidden request's label from what is hidden of its query
// string alone.
func cutRow(row string) (label, query string) {
	if strings.HasPrefix(row, "?") {
		return "", row[1:]
	}
	return row, ""
}

// Value is v, of the kind given, with what is hidden taken out. row is
// Label for the request the value is about, "" when that isn't hidden: a
// hidden request's query string and leftovers are hidden whole.
func (r *Rules) Value(k Kind, row, v string) string {
	if !r.Active() || v == "" {
		return v
	}
	said := k
	switch k {
	case Said:
		k = Text
	case Refused:
		k = Call
	}
	v = r.mask(k, row, v)
	if !r.Messages || v == Hidden {
		return v
	}
	switch said {
	case Said, Refused, Unparsed:
		return r.heard(func(r *Rules) string { return r.wording(v, 0) })
	case Message: // its row has the same as Said, and an ear heard that
		return r.jsonWords(v, "", 0)
	case JSON, Call:
		if t := strings.TrimSpace(v); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			return r.heard(func(r *Rules) string { return r.sayings(v, faultKey) })
		}
	case Finding:
		return r.heard(func(r *Rules) string { return r.sayings(v, findingSays) })
	}
	return v
}

// mask is Value for all but strict messages.
func (r *Rules) mask(k Kind, row, v string) string {
	switch k {
	case Addr:
		return r.addresses(v, false)
	case Word:
		return r.loose(v, false, 0)
	case Data:
		if !r.Loose() {
			return v
		}
		return r.data(v, 0)
	}
	row, query := cutRow(row)
	if v = r.value(k, row, query, v); !r.Loose() || v == Hidden {
		return v
	}
	switch k {
	case Path, URL, Link:
		return r.looseURL(v)
	case RequestLine:
		if meth, rest, ok := strings.Cut(v, " "); ok {
			url, proto := rest, ""
			if i := strings.LastIndexByte(rest, ' '); i >= 0 {
				url, proto = rest[:i], rest[i:]
			}
			return r.loose(meth, false, 0) + " " + r.looseURL(url) + r.loose(proto, true, 0)
		}
	case Query:
		return r.looseQuery(v)
	case JSON, Message, Finding:
		return r.data(v, 0)
	case Call:
		if t := strings.TrimSpace(v); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			return r.data(v, 0)
		}
	case Agent, Protocol:
		return r.loose(v, true, 0)
	}
	return r.loose(v, false, 0)
}

// value is Value for the paths, and the query strings, that are hidden.
func (r *Rules) value(k Kind, row, query, v string) string {
	if !r.Paths() {
		return v
	}
	switch k {
	case Path:
		if v == "-" {
			return v
		}
		l := r.Label(v)
		if l == "" {
			l = row
		}
		switch {
		case l == "":
			return v
		case strings.HasPrefix(v, "/") || strings.Contains(v, "://"):
			return l
		}
		return strings.TrimPrefix(l, "/")
	case URL:
		if query != "" {
			// The row knows of the path in another column too.
			if u := split(v); u.hasQuery && row == "" && !r.Strict {
				q := hideQuery(u.query, query)
				v = u.front + u.path + "?" + q
				if u.hasFrag {
					v += "#" + u.frag
				}
			}
		}
		return r.url(v, row, false)
	case Link:
		return r.url(v, row, true)
	case Query:
		if row != "" || r.Strict {
			return Hidden
		}
		return r.query(hideQuery(v, query))
	case RequestLine:
		return r.requestLine(v, row)
	case Method:
		return r.word1(v, row, method)
	case Protocol:
		return r.word1(v, row, protocol)
	case Text:
		return r.text(v, r.Strict)
	case Agent:
		return r.text(v, false)
	case Rest:
		if row != "" || r.Strict {
			return Hidden
		}
		return r.text(v, false)
	case JSON:
		return r.json(v, row != "" || r.Strict)
	case Message:
		return eachString(v, func(key, s string, isKey bool) string {
			if r.Strict && !isKey {
				switch n := name(key); {
				case queryKey[n]:
					return Hidden
				case urlKey[n]:
					return r.url(s, "", false)
				}
			}
			return r.text(s, r.Strict)
		})
	case Call:
		if t := strings.TrimSpace(v); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			return eachString(v, func(key, s string, isKey bool) string {
				if isKey {
					return s
				}
				return r.call(key, s)
			})
		}
		return r.call("", v)
	case Finding:
		return eachStringIn(v, func(in, key, s string, isKey bool) string {
			switch {
			case isKey:
				return s
			case name(key) == "name" && fileKey[name(in)]:
				return r.call("key", s)
			}
			return r.call(key, s)
		})
	case Unparsed:
		if r.Strict {
			return Hidden
		}
		return r.line(v)
	}
	return Hidden
}

// Error is an error's text, which can quote a line of a log.
func (r *Rules) Error(s string) string {
	switch {
	case !r.Active():
		return s
	case r.Strict:
		s = r.text(s, true)
	default:
		s = r.line(s)
	}
	if r.Loose() {
		s = r.loose(s, false, 0)
	}
	if r.Messages {
		s = r.wording(s, 0)
	}
	return s
}

// Hides says whether something of the request logged with this method and
// these URLs is hidden, or reads as a route, so that it can't be sent again.
func (r *Rules) Hides(meth string, urls ...string) bool {
	l := r.Row(meth, urls...)
	return strings.Contains(l, Hidden) || r.Active() && r.Strict && strings.ContainsAny(l, "{*")
}

// Field is Value for one of a request's leftovers, whose name says more.
func (r *Rules) Field(row, key, v string) string {
	if !r.Active() || v == "" {
		return v
	}
	row, _ = cutRow(row)
	if (row != "" || r.Strict) && !keep[name(key)] || r.named(key) {
		return Hidden
	}
	v = r.text(v, r.Strict)
	if r.Loose() {
		if r.crosses(key+"="+v, len(key)+1) {
			return Hidden
		}
		v = r.loose(v, false, 0)
	}
	if r.Messages && faultKey[name(key)] {
		return r.heard(func(r *Rules) string { return r.wording(v, 1) })
	}
	return v
}

// Header is Value for a request header.
func (r *Rules) Header(row, key, v string) string {
	if !r.Active() || v == "" {
		return v
	}
	row, _ = cutRow(row)
	if r.named(key) {
		return Hidden
	}
	v = r.header(row, key, v)
	if r.Loose() && v != Hidden {
		if r.crosses(key+": "+v, len(key)+2) {
			return Hidden
		}
		n := strings.ToLower(strings.TrimSpace(key))
		if n == "referer" || n == "referrer" {
			return r.looseURL(v)
		}
		return r.loose(v, n == "user-agent" || strings.HasPrefix(n, "sec-"), 0)
	}
	return v
}

func (r *Rules) header(row, key, v string) string {
	switch n := strings.ToLower(strings.TrimSpace(key)); {
	case n == "referer" || n == "referrer":
		return r.url(v, row, true)
	case n == "user-agent":
		return r.text(v, false)
	case strings.HasPrefix(n, "accept"), strings.HasPrefix(n, "sec-"), plainHeader[n]:
		// Slashes in these aren't paths (text/html).
		return r.text(v, false)
	case row != "" || r.Strict:
		return Hidden
	}
	return r.text(v, false)
}

// plainHeader are headers whose values say nothing of the path.
var plainHeader = map[string]bool{
	"host": true, "content-type": true, "content-length": true, "connection": true, "cache-control": true, "pragma": true,
	"x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-port": true, "x-forwarded-host": true, "x-real-ip": true,
	"x-amzn-trace-id": true, "x-amz-cf-id": true, "via": true, "upgrade": true, "upgrade-insecure-requests": true,
	"origin": true, "dnt": true, "te": true, "transfer-encoding": true, "priority": true, "range": true,
}

var (
	method   = regexp.MustCompile(`^(-|[A-Z][A-Z_-]{0,24})$`)
	protocol = regexp.MustCompile(`^(-|[A-Za-z]{1,9}/[0-9](\.[0-9])?|h2c?|h3)$`)
)

// word1 is a word of a request line that has to look like re when the
// request is hidden.
func (r *Rules) word1(v, row string, re *regexp.Regexp) string {
	switch {
	case re.MatchString(v):
		return v
	case row != "" || r.Strict:
		return Hidden
	}
	return r.text(v, false)
}

// Row is Label for a request logged with this method and these URLs, the
// first that has one: the URL asked for, and what it was rewritten to. A
// broken request line can have the path where the method goes. With only
// its query string to hide it is ? and what of that is: ?* or ?name,dob.
func (r *Rules) Row(meth string, urls ...string) string {
	if !r.Active() {
		return ""
	}
	first, query := "", ""
	for _, u := range urls {
		if u == "" || u == "-" {
			continue
		}
		if first == "" {
			first = u
		}
		if p := split(u).path; p != "" {
			if l, ok := r.path(p); ok {
				return l
			}
			if query == "" {
				query = r.queryFor(p)
			}
		}
	}
	if meth != "" && !method.MatchString(meth) {
		if l, ok := r.path(split(meth).path); ok {
			return l
		}
	}
	switch {
	case !r.Strict && query != "":
		return "?" + query
	case !r.Strict:
		return ""
	case first == "":
		return all
	}
	return r.route(split(first).path)
}

// ---- URLs ---------------------------------------------------------------

// A parsedURL is a URL's parts, as written; front is its scheme and host.
type parsedURL struct {
	front, path, query, frag string
	hasQuery, hasFrag        bool
}

// schemeEnd is how long the scheme:// a URL starts with is, 0 for none.
func schemeEnd(s string) int {
	i := strings.IndexByte(s, ':')
	if i <= 0 || i > 31 || len(s) < i+3 || s[i+1:i+3] != "//" && s[i+1:i+3] != `\\` {
		return 0
	}
	for j := range i {
		if c := s[j]; !(isWord(c) && c < 0x80 || c == '+') {
			return 0
		}
	}
	return i + 3
}

func split(raw string) parsedURL {
	var u parsedURL
	s := raw
	if n := schemeEnd(s); n > 0 {
		j := strings.IndexAny(s[n:], `/\?#`)
		if j < 0 {
			u.front = s
			return u
		}
		u.front, s = s[:n+j], s[n+j:]
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		u.frag, u.hasFrag, s = s[i+1:], true, s[:i]
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		u.query, u.hasQuery, s = s[i+1:], true, s[:i]
	}
	u.path = s
	return u
}

// url hides what is hidden in a URL. A link is another request's URL than
// the row's: with a row that is hidden, no more than its host is shown.
func (r *Rules) url(v, row string, link bool) string {
	if v == "-" {
		return v
	}
	u := split(v)
	if link && u.front == "" && !strings.HasPrefix(v, "/") {
		// Not a URL: a referrer can be anything its client sent.
		if row != "" || r.Strict {
			return Hidden
		}
		return r.text(v, false)
	}
	if i := strings.LastIndexByte(u.front, '@'); i >= 0 {
		// https://user:password@host
		u.front = u.front[:schemeEnd(u.front)] + u.front[i+1:]
	}
	l := ""
	if u.path != "" {
		l, _ = r.path(u.path)
	}
	switch {
	case l != "":
	case r.Strict:
		if l = r.route(u.path); link && u.path == "" {
			l = ""
		}
		if l == "" || u.path == "" {
			return u.front
		}
	case row != "" && link:
		if u.path == "" || u.path == "/" {
			return u.front + u.path
		}
		l = all
	case row != "":
		l = row
	}
	if l != "" {
		if u.front == "" && !strings.HasPrefix(v, "/") {
			l = strings.TrimPrefix(l, "/")
		}
		return u.front + l
	}
	if !u.hasQuery && !u.hasFrag {
		return v
	}
	out := u.front + u.path
	if u.hasQuery {
		out += "?" + r.query(hideQuery(u.query, r.queryFor(u.path)))
	}
	if u.hasFrag {
		out += "#" + r.text(u.frag, false)
	}
	return out
}

// query hides the values of a query string that a hidden path is in:
// next=%2Fpatients%2F1.
func (r *Rules) query(q string) string {
	if !strings.ContainsAny(q, `/%\`) {
		return q
	}
	changed := false
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			k, v = "", p
		} else if _, bad := r.word(strings.ReplaceAll(k, "+", "%20"), false); bad {
			return Hidden
		}
		// The value whole, spaces and all: it may be a path with some in it.
		if m, bad := r.word(strings.ReplaceAll(v, "+", "%20"), false); bad {
			changed = true
			if parts[i] = spaces.Replace(m); ok {
				parts[i] = k + "=" + parts[i]
			}
		}
	}
	if !changed {
		return q
	}
	return strings.Join(parts, "&")
}

var spaces = strings.NewReplacer(" ", "+", "&", "%26")

// requestLine is GET /path HTTP/1.1. S3 puts the bucket first in the path,
// so what follows it is looked at too.
func (r *Rules) requestLine(v, row string) string {
	meth, rest, ok := strings.Cut(v, " ")
	if !ok || !method.MatchString(meth) {
		if row != "" || r.Strict {
			return Hidden
		}
		return r.text(v, false)
	}
	proto := ""
	if i := strings.LastIndexByte(rest, ' '); i >= 0 && protocol.MatchString(rest[i+1:]) {
		rest, proto = rest[:i], rest[i:]
	}
	u := r.url(rest, row, false)
	if row == "" && !r.Strict && u == rest {
		p := split(rest).path
		if _, key, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/"); ok {
			if l, ok := r.path("/" + key); ok {
				u = l
			} else if p := split(rest); p.hasQuery {
				u = p.path + "?" + r.query(hideQuery(p.query, r.queryFor("/"+key)))
			}
		}
	}
	return meth + " " + u + proto
}

// ---- text ---------------------------------------------------------------

// text hides the paths in free text: from where one starts to the end of
// the word it is in. With strict, those no route matches too.
func (r *Rules) text(s string, strict bool) string {
	if !r.Paths() || !strings.ContainsAny(s, `/%\`) {
		return s
	}
	var b strings.Builder
	done := 0 // s up to here is written
	r.words(s, func(from, to int) bool {
		if m, ok := r.word(s[from:to], strict); ok {
			b.WriteString(s[done:from])
			b.WriteString(m)
			done = to
		}
		return true
	})
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

// line is text for a line that could not be read: nothing after the first
// hidden path in it is shown, as nothing says where the path ends.
func (r *Rules) line(s string) string {
	if !r.Paths() {
		return s
	}
	out := s
	r.words(s, func(from, to int) bool {
		m, ok := r.word(s[from:to], false)
		if !ok {
			return true
		}
		out = s[:from] + m
		if to < len(s) {
			out += " " + Hidden
		}
		return false
	})
	return out
}

// words calls fn for each word in s that could hold a path, until it
// returns false. Quotes and spaces end a word; an apostrophe only one it
// started.
func (r *Rules) words(s string, fn func(from, to int) bool) {
	from, apos, slash := 0, false, false
	flush := func(to int) bool {
		if to <= from || !slash {
			return true
		}
		end := to
		if to < len(s) && s[to] == '"' {
			// {\"path\":\"/x\"}: the backslash is the quote's.
			for end > from && s[end-1] == '\\' {
				end--
			}
		}
		return end == from || fn(from, end)
	}
	for i := 0; i < len(s); {
		c, n := rune(s[i]), 1
		if c >= utf8.RuneSelf {
			c, n = utf8.DecodeRuneInString(s[i:])
		}
		switch {
		case c == '/' || c == '%' || c == '\\':
			slash = true
		case c <= ' ' || c == '"' || c == '<' || c == '>' || c == '`' || c == 0x7f ||
			c == '\'' && (apos || i == from) || c >= utf8.RuneSelf && unicode.IsSpace(c):
			if !flush(i) {
				return
			}
			apos = c == '\'' && !apos
			from, slash = i+n, false
		}
		i += n
	}
	flush(len(s))
}

// closing is punctuation around a path rather than in it.
const closing = `.,;:!)]}'`

// word hides the path in one word of text; false when there is none to.
func (r *Rules) word(w string, strict bool) (string, bool) {
	d, whole := w, true
	if strings.IndexByte(w, '%') >= 0 || strings.IndexByte(w, '\\') >= 0 {
		d, whole = decode(w)
		d = strings.ReplaceAll(d, `\`, "/")
	}
	if !whole {
		return Hidden, true
	}
	at, l, found := r.find(d)
	if strict {
		if i := pathStart(d); i >= 0 && (!found || i < at) {
			p := strings.TrimRight(split(d[i:]).path, closing)
			at, l, found = i, r.route(p), true
		}
	}
	if !found && len(r.queries) > 0 && strings.IndexByte(d, '?') >= 0 {
		if i := pathStart(d); i >= 0 {
			if u := split(d[i:]); u.hasQuery {
				q := strings.TrimRight(u.query, closing)
				if q+"}" == Hidden || strings.HasSuffix(q+"}", "="+Hidden) {
					q += "}" // its own
				}
				if m := hideQuery(q, r.queryFor(u.path)); m != q {
					return printable(d[:i]+u.path) + "?" + printable(m) + u.query[len(q):], true
				}
			}
		}
	}
	if !found {
		return "", false
	}
	end := ""
	if after, ok := strings.CutPrefix(d[at:], l); ok && strings.Trim(after, closing) == "" {
		if d == w {
			return "", false // it reads so already
		}
		end = after
	} else if tail := d[at:]; !strings.HasSuffix(tail, "}") || !strings.Contains(tail, "{") {
		end = tail[len(strings.TrimRight(tail, closing)):]
	}
	return printable(d[:at]) + l + end, true
}

// printable is decoded text fit to stand in place of the text it was.
func printable(s string) string {
	return strings.Map(func(c rune) rune {
		if c != utf8.RuneError && (c == ' ' || unicode.IsPrint(c)) && c != '"' {
			return c
		}
		return '_'
	}, s)
}

// find is the first hidden path in a decoded word: where it starts, and
// how it reads from there. The path can start at any name that has a
// slash before or after it, as a word can have a host, a bucket or a
// parameter in front of it.
func (r *Rules) find(d string) (int, string, bool) {
	at, l, found := 0, "", false
	if len(r.inText) > 0 {
		for i := 0; i < len(d); {
			if !isWord(d[i]) {
				i++
				continue
			}
			n := wordRun(d[i:])
			slashed := i > 0 && d[i-1] == '/' || i+n < len(d) && d[i+n] == '/'
			if slashed {
				if rs := r.inText[strings.ToLower(d[i:i+n])]; rs != nil {
					pp := parsePath(d[i:])
					var m label
					for _, ru := range rs {
						if x, ok := ru.match(pp.low); ok {
							if found {
								x = merge(m, x)
							}
							m, found = x, true
						}
					}
					if found {
						s := strings.TrimPrefix(m.String(), "/")
						if s == strings.TrimRight(d[i:], "/") {
							found = false // /patients alone: nothing to hide
						} else {
							at, l = i, s
							break
						}
					}
				}
			}
			i += n
		}
	}
	if len(r.textAny) > 0 {
		if i := pathStart(d); i >= 0 && (!found || i < at) {
			if s, ok := r.path(split(d[i:]).path); ok && s != d[i:] {
				at, l, found = i, s, true
			}
		}
	}
	return at, l, found
}

var hostEnd = regexp.MustCompile(`(?:\.[A-Za-z]{2,}|localhost|\d+\.\d+\.\d+\.\d+)(?::\d+)?$|[A-Za-z0-9-]+:\d+$`)

// pathStart is where a path starts in a word of text: at a slash the word
// starts with, or one after punctuation, or after a host. A slash between
// words (text/html, 12/25) is none: -1.
func pathStart(d string) int {
	if i := strings.Index(d, ":s3:::"); i >= 0 { // arn:aws:s3:::bucket/key
		if j := strings.IndexByte(d[i:], '/'); j >= 0 {
			return i + j
		}
		return -1
	}
	run := 0 // where the name before a slash starts
	for i := 0; i < len(d); i++ {
		c := d[i]
		if c != '/' {
			if !isWord(c) && c != ':' {
				run = i + 1
			}
			continue
		}
		switch {
		case i == 0:
			return 0
		case d[i-1] == ':' && i+1 < len(d) && d[i+1] == '/':
			// A URL: its path is after the host.
			j := strings.IndexAny(d[i+2:], "/?#")
			if j < 0 {
				return -1
			}
			return i + 2 + j
		case !isWord(d[i-1]):
			return i
		case hostEnd.MatchString(d[run:i]) && !cidr.MatchString(d[run:]):
			return i
		}
		run = i + 1
	}
	return -1
}

var cidr = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+/\d{1,2}(?:\D|$)`)

// ---- JSON ---------------------------------------------------------------

// keep are the fields of a hidden request's entry that are shown all the
// same, by name without punctuation: what local-athena reads from them,
// and ones the log itself fills.
var keep = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(`
		apiId connectionId domainName eventType extendedRequestId httpMethod integrationRequestId requestId requestTime requestTimeEpoch
		resourcePath routeKey resource stage protocol status messageDirection
		responseLength responseLatency integrationLatency integrationStatus requestMethod responseCode method
		ip clientIp sourceIp sourceIpPort country region time timestamp startTime ts start_time date level
		StartUTC StartLocal Duration Overhead ClientAddr ClientHost ClientPort RequestHost RequestPort RequestMethod RequestProtocol RequestScheme
		RequestAddr RouterName ServiceName ServiceURL ServiceAddr entryPointName TLSVersion TLSCipher RequestContentSize
		OriginStatus OriginDuration OriginContentSize DownstreamStatus DownstreamContentSize RetryAttempts
		ClientASN ClientCountry ClientDeviceType ClientIP ClientRequestHost ClientRequestMethod ClientRequestProtocol ClientRequestScheme
		ClientSSLCipher ClientSSLProtocol EdgeColoCode EdgeStartTimestamp EdgeEndTimestamp EdgeResponseStatus OriginIP RayID ZoneName
		CacheCacheStatus SecurityAction SecurityRuleID SecuritySources
		hostHeader serverNameIndication sslCipher tlsVersion serviceArn serviceNetworkArn targetGroupArn targetIpPort sourceVpcId sourceVpcArn
		destinationVpcId targetVpcId resolvedUser callerPrincipal grpcResponseCode listenerType
		authority response_code response_flags upstream_cluster upstream_host upstream_local_address downstream_local_address
		downstream_remote_address downstream_direct_remote_address bytes_received bytes_sent duration x_request_id requested_server_name route_name
		ruleGroupId ruleId action overriddenAction conditionType matchedFieldName sensitivityLevel limitKey maxRateAllowed
		evaluationWindowSec rateBasedRuleId rateBasedRuleName exclusionType failureReason solveTimestamp
		flow_id event_type src_ip src_port dest_ip dest_port proto app_proto signature signature_id category severity rev
		tcp_flags firewall_name availability_zone event_timestamp hostname http_method sni version`) {
		m[name(n)] = true
	}
	return m
}()

// queryKey are names a query string goes by.
var queryKey = map[string]bool{"query": true, "querystring": true, "querystringparameters": true, "args": true, "params": true, "search": true, "rawquery": true, "rawquerystring": true}

// urlKey are names a request's URL or path goes by.
var urlKey = map[string]bool{"path": true, "url": true, "uri": true, "rawpath": true, "requestpath": true, "requesturi": true, "requesturl": true,
	"originalurl": true, "pathname": true, "referer": true, "referrer": true, "href": true, "endpoint": true}

func name(s string) string {
	return strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' {
			return c
		}
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return -1
	}, s)
}

// json hides what is hidden in an entry's leftovers. When the request is
// hidden, only the fields in keep are shown: the path can be under any
// other name, whole or in part.
func (r *Rules) json(v string, hidden bool) string {
	return eachString(v, func(key, s string, isKey bool) string {
		switch {
		case isKey:
			return r.text(s, false)
		case hidden && !keep[name(key)]:
			if s == "" || s == "-" {
				return s
			}
			return Hidden
		}
		return r.text(s, r.Strict)
	})
}

// hiddenJSON is what text that should be JSON and isn't reads as.
const hiddenJSON = `"` + Hidden + `"`

// eachString rewrites the strings in a JSON text: fn gets the name each is
// under, the string, and whether it is a name itself. Everything else
// stays as it is written. Text that isn't JSON is hidden whole.
func eachString(v string, fn func(key, s string, isKey bool) string) string {
	return eachStringIn(v, func(_, key, s string, isKey bool) string { return fn(key, s, isKey) })
}

// eachStringIn is eachString for a fn that also gets the name of the object
// each is in.
func eachStringIn(v string, fn func(in, key, s string, isKey bool) string) string {
	var b strings.Builder
	done, key := 0, ""
	var in []string // the names of the objects around it, outermost first
	for i := 0; i < len(v); i++ {
		if v[i] != '"' {
			switch v[i] {
			case '{':
				in = append(in, key)
			case '}':
				if n := len(in); n > 0 {
					key, in = in[n-1], in[:n-1]
				}
			}
			if strings.IndexByte("{}[]:, \t\r\n0123456789+-.eEtrufalsn", v[i]) < 0 {
				return hiddenJSON
			}
			continue
		}
		end := i + 1
		for end < len(v) && v[end] != '"' {
			if v[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(v) {
			return hiddenJSON
		}
		var s string
		if json.Unmarshal([]byte(v[i:end+1]), &s) != nil {
			return hiddenJSON
		}
		after := strings.TrimLeft(v[end+1:], " \t\r\n")
		isKey := strings.HasPrefix(after, ":")
		of := ""
		if n := len(in); n > 0 {
			of = in[n-1]
		}
		m := fn(of, key, s, isKey)
		if m != s {
			q, err := json.Marshal(m)
			if err != nil {
				return hiddenJSON
			}
			b.WriteString(v[done:i])
			b.Write(q)
			done = end + 1
		}
		if isKey {
			key = s
		}
		i = end
	}
	if done == 0 {
		return v
	}
	b.WriteString(v[done:])
	return b.String()
}

// objectKey are the names an S3 object's key, or the start of one, is
// under in CloudTrail.
var objectKey = map[string]bool{"key": true, "prefix": true, "objectkey": true, "xamzcopysource": true, "copysource": true, "startafter": true, "marker": true, "keymarker": true, "keyprefix": true, "s3key": true, "s3keyprefix": true}

// fileKey are what a finding has files under, whose "name" is a file's.
var fileKey = map[string]bool{"file": true, "files": true, "parentfile": true}

// call hides what is hidden in one value of an AWS call.
func (r *Rules) call(key, s string) string {
	if !strings.ContainsAny(s, `/%\`) && !objectKey[name(key)] {
		return s
	}
	if !r.Strict {
		return r.text(s, false)
	}
	if objectKey[name(key)] {
		return r.Value(Path, "", s)
	}
	if strings.Contains(s, "://") || strings.Contains(s, ":s3:::") {
		return r.text(s, true)
	}
	return r.text(s, false)
}
