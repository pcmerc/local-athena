package hidepaths

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Strict messages: of what a program wrote in its log only the wording is
// shown, "order {hidden} not found for {hidden}". Telling names from words
// can't be done by what a name looks like, so it goes the other way: a word
// is shown when it is one that logs use (words.txt, and the file's own words
// lines), and all else is hidden, with every number, path, quoted text and
// value.

//go:embed words.txt
var wordsTxt string

//go:embed names.txt
var namesTxt string

// wordingVersion changes when the code below shows more or less of the same
// text, as a change of the lists does by itself.
const wordingVersion = "1"

// What is known of a word.
const (
	isWordy = 1 << iota // logs use it
	isName              // it is a surname or a first name too
	isFirst             // it is a first name too
	isWeak              // as a name it is rare: only where it reads as one
	isNever             // it is a name, and only looks like a word
)

// vocabulary is the lists; its sum tells one version of them from another.
var vocabulary = sync.OnceValue(func() (v struct {
	flags map[string]byte
	sum   string
}) {
	v.flags = map[string]byte{}
	marks := map[byte]byte{'!': isName | isFirst, '~': isName | isWeak, '-': isNever}
	add := func(text string, plain byte) {
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") {
				continue
			}
			f := plain
			if line != "" && marks[line[0]] != 0 {
				f, line = marks[line[0]], line[1:]
			}
			for _, w := range strings.Fields(line) {
				v.flags[w] |= f
			}
		}
	}
	add(wordsTxt, isWordy)
	add(namesTxt, isName)
	h := sha256.Sum256([]byte(wordingVersion + "\n" + wordsTxt + "\n" + namesTxt))
	v.sum = hex.EncodeToString(h[:6])
	return v
})

// maxWord is the longest word looked up.
const maxWord = 32

// know is what is known of a word, whichever way it is written, and with
// an ending: failed, retries, stopping.
func (r *Rules) know(w string) byte {
	if len(w) > maxWord {
		return 0
	}
	w = strings.ToLower(w)
	if r.own[w] {
		return isWordy
	}
	flags := vocabulary().flags
	f := flags[w]
	switch {
	case f&isNever != 0:
		return 0
	case f&isWordy != 0 || len(w) < 4:
		return f
	}
	try := func(base string) bool {
		if len(base) < 3 && base != "go" && base != "do" {
			return false
		}
		if r.own[base] {
			f = isWordy
			return true
		}
		b := flags[base]
		if b&isWordy != 0 {
			if f&isName == 0 {
				f |= b &^ isFirst // Graces isn't one
			}
			f |= isWordy
		}
		return b&isWordy != 0
	}
	for _, end := range [...]string{"ing", "ed", "ly", "es", "s"} {
		base, ok := strings.CutSuffix(w, end)
		if !ok {
			continue
		}
		n := len(base)
		switch {
		case try(base):
			return f
		case end == "s" || n < 2:
		case (end == "es" || end == "ed") && base[n-1] == 'i' && try(base[:n-1]+"y"): // retries
			return f
		case end == "ly" && base[n-1] == 'i' && try(base[:n-1]+"y"): // temporarily
			return f
		case end == "ing" || end == "ed":
			if try(base+"e") || base[n-1] == base[n-2] && try(base[:n-1]) { // storing, stopped
				return f
			}
		}
	}
	return f
}

// Names that values are shown under, without punctuation and in small
// letters, when the value is one such a name should have.
var (
	metricKey = set(`status statuscode httpstatus httpstatuscode httpcode responsestatus responsestatuscode responsecode
		duration durationms durationmillis durationseconds durations elapsed elapsedms elapsedtime latency latencyms responsetime responsetimems took tookms ms millis timems processingtimems
		billeddurationms initdurationms restoredurationms billedrestoredurationms memorysizemb maxmemoryusedmb producedbytes
		attempt attempts retry retries retrycount maxretries retryattempts bytes size length contentlength count batchsize
		level severity severitynumber pid line lineno linenumber col column`)
	timeKey  = set(`time timestamp ts datetime eventtime eventtimestamp logtime loggedat starttime endtime asctime t`)
	levelKey = set(`level severity levelname loglevel lvl logleveltext severitytext`)
	idKey    = set(`requestid reqid awsrequestid xamznrequestid xrequestid lambdarequestid extendedrequestid invocationid correlationid xcorrelationid
		traceid xraytraceid xrayid xamzntraceid otelttraceid oteltraceid spanid parentid parentspanid segmentid xamzcfid traceparent eventid`)
	// sayKey are names of what a program says: its strings are read as a
	// message is.
	sayKey = set(`msg message text errormessage errormsg error err errors errortype errorname errorcode exception exceptionmessage exceptiontype exceptionclass exc excinfo exctype
		reason failurereason cause causedby stack stacktrace trace backtrace stacks description detail details warning warnings title summary hint note
		event eventname eventtype type kind category action operation op method verb httpmethod requestmethod status state result outcome code
		logger loggername logname component module service subsystem phase step stage handler function functionname func caller class package
		errorresponsemessage integrationerror integrationerrormessage authorizererror authorizererrormessage validationerrorstring authdeniedreason
		errormessagestring log body data statusmessage statustext initializationtype eventsource`)
	// person are words that what follows a colon is a name after.
	person = set(`name names firstname lastname surname fullname username user patient member customer client contact physician provider practitioner guardian
		dependent employee subscriber recipient sender author owner assignee dr mr mrs miss by`)
	// acts follow a name at the start of a sentence.
	acts = set(`is was has had and called said admitted discharged registered logged joined left booked arrived signed`)
	// titles go before a name, with a dot that ends no sentence.
	titles = set(`dr mr mrs ms prof st`)
	// verbs are HTTP methods, which are written in capitals.
	verbs = set(`GET POST PUT PATCH HEAD DELETE OPTIONS CONNECT TRACE`)
	// codeExt are the endings of files of code, which tell what an error is.
	codeExt = set(`go rb ru rake erb py pyx pl pm cgi psgi php js mjs cjs ts jsx tsx java kt scala groovy cs fs vb swift c cc cpp cxx h hpp rs zig ex exs erl clj lua r sh sql`)
)

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

const uuidRe = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

var (
	// lambdaLine is a line Lambda itself writes, which has nothing of the
	// function's in it but numbers of the run.
	lambdaLine = regexp.MustCompile(`^(?:(?:START|END) RequestId: ` + uuidRe + `(?: Version: (?:\$LATEST|\d{1,9}))?` +
		`|REPORT RequestId: ` + uuidRe + `(?:\s+(?:(?:Billed |Max |Init |Restore |Memory ){1,3})?(?:Duration|Size|Used): [\d.]{1,15} (?:ms|MB))+` +
		`(?:\s+XRAY TraceId: 1-[0-9a-f]{8}-[0-9a-f]{24}\s+SegmentId: [0-9a-f]{16}\s+Sampled: (?:true|false))?` +
		`(?:\s+Status: (?:timeout|error|failure|success))?(?:\s+Error Type: (?:Runtime|Function|Extension|Sandbox)\.[A-Za-z.]{1,64})?` +
		`|INIT_START Runtime Version: [a-z]{1,16}[0-9.a-z]{0,10}:[0-9.a-zA-Z]{1,24}\s+Runtime Version ARN: arn:aws[a-z-]{0,8}:lambda:[a-z0-9-]{0,24}::runtime:[0-9a-f]{1,64})\s*$`)

	// startTime is the time a line starts with, with what loggers write
	// around it: its own time, as the row has it too. A date alone isn't
	// one, nor one of long ago.
	startTime = regexp.MustCompile(`^\s*(?:[DIWEFA], )?(?:` +
		`\[?20[1-9]\d[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z| ?[+-]\d\d:?\d\d| UTC| GMT)?(?: #\d{1,9})?\]?` +
		`|\[\d\d[-/][A-Z][a-z]{2}[-/]20[1-9]\d[ :]\d\d:\d\d:\d\d(?: [+-]\d{4}| UTC| GMT)?\]` +
		`|\[[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d(?:\.\d{1,9})? 20[1-9]\d\]` +
		`|[IWEF]\d{4} \d\d:\d\d:\d\d\.\d{1,9}` +
		`|\[?\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?: [A-Z]{3})?\]?)(?:\s+` + uuidRe + `)?(?:[\s:|]|$)`)

	xrayRe  = regexp.MustCompile(`^(?:(?:Root|Self)=)?1-[0-9a-f]{8}-[0-9a-f]{24}(?:;(?:Root|Self)=1-[0-9a-f]{8}-[0-9a-f]{24}|;Parent=[0-9a-f]{16}|;Sampled=[01?])*`)
	isoTime = regexp.MustCompile(`^20[1-9]\d[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z| ?[+-]\d\d:?\d\d| UTC)?$`)
	unixAt  = regexp.MustCompile(`^1\d{9}(?:\.\d{1,9}|\d{3}|\d{6}|\d{9})?$`)
	number  = regexp.MustCompile(`^-?\d{1,12}(?:\.\d{1,12})?$`)
	idLike  = regexp.MustCompile(`^(?:` + uuidRe + `|[0-9a-f]{16}|[0-9a-f]{24}|[0-9a-f]{32}|00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}|0[0-7][0-9A-HJKMNP-TV-Z]{24})$`)
	labelRe = regexp.MustCompile(`^ip-[0-9a-f]{12}$`)
	// ofProcess is before what valgrind and the sanitizers say: ==12==.
	ofProcess = regexp.MustCompile(`^==\d+==`)
	httpRe    = regexp.MustCompile(`^HTTPS?/[0-9](?:\.[0-9])?$`)
)

// shownValue is whether a value is shown for the name it is under: a
// status, a time, a request's ID.
func (r *Rules) shownValue(key, v string) bool {
	switch v {
	case "true", "false", "null", "nil", "None", "True", "False", "undefined":
		return true
	}
	n := name(key)
	switch {
	case metricKey[n] && number.MatchString(v):
		return !strings.HasPrefix(n, "status") || len(v) <= 3
	case timeKey[n] && (isoTime.MatchString(v) || unixAt.MatchString(v)):
		return true
	case idKey[n] && idLike.MatchString(v):
		// One that was made up has letters among its digits: a number may be
		// anything's.
		return len(v) == 36 || strings.IndexFunc(v, unicode.IsLetter) >= 0
	}
	if r.addrs != noAddrs && labelRe.MatchString(v) {
		return true
	}
	if m := xrayRe.FindString(v); m != "" && m == v {
		return true
	}
	return r.Strict && strings.HasPrefix(v, "/") && r.route(v) == v
}

// ---- words --------------------------------------------------------------

// A bit is a piece of a message: a word, or what is between words.
type bit struct {
	text string
	kind bitKind
	know byte
	cap  bool // starts with a capital
	head bool // at the start of a sentence, as far as can be told
	// after is the name it is the value of, with a colon or = between.
	after bool
	// raw is the word that was hidden and as how it was written, for an Ear.
	raw string
	as  heardAs
}

type bitKind uint8

const (
	between bitKind = iota
	word
	gone    // hidden: a word that isn't known
	goneNum // hidden: a number, a path, quoted text
)

// A speech is a message being read.
type speech struct {
	r    *Rules
	deep int
	bits []bit
	sep  []byte // what is between the last of them and the next
	head bool   // the next word starts a sentence
	key  string // the name just read, with a colon or = after it
	eq   bool   // it was =
}

func (p *speech) put(kind bitKind, text string) {
	if kind == between {
		p.r.hears.place(len(p.bits), len(p.sep))
		p.sep = append(p.sep, text...)
	} else if text != "" {
		p.add(bit{text: text, kind: kind})
	}
}

func (p *speech) add(b bit) {
	p.flush()
	p.r.hears.place(len(p.bits), 0)
	p.bits = append(p.bits, b)
}

func (p *speech) flush() {
	if len(p.sep) > 0 {
		p.bits = append(p.bits, bit{text: string(p.sep)})
		p.sep = p.sep[:0]
	}
}

// wording is s with all but its words hidden.
func (r *Rules) wording(s string, deep int) string {
	if s == "" || s == Hidden || s == "-" || lambdaLine.MatchString(s) {
		return s
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	p := &speech{r: r, deep: deep, head: true}
	heard := r.hears.count()
	i := 0
	if at := startTime.FindString(s); at != "" {
		p.put(between, at)
		i = len(at)
	}
	p.read(s, i)
	p.flush()
	p.names()
	p.hear(heard)
	return p.String()
}

// openers are what a quote can come after.
const openers = " \t\r\n([{<,;:=|>+!&/"

func (p *speech) read(s string, i int) {
	tries := 0
	for i < len(s) {
		if strings.HasPrefix(s[i:], Hidden) {
			p.put(goneNum, Hidden)
			i += len(Hidden)
			p.head, p.key = false, ""
			continue
		}
		c := s[i]
		// JSON in the message.
		if (c == '{' || c == '[') && p.deep < maxDeep && tries < 8 && opensJSON(s[i:]) {
			tries++
			if end := valueEnd(s, i); json.Valid([]byte(s[i:end])) {
				p.put(between, p.r.jsonWords(s[i:end], p.key, p.deep+1))
				i, p.key, p.head = end, "", false
				continue
			}
		}
		// Quoted text, with its quotes escaped or not.
		q := i
		for q < len(s) && s[q] == '\\' {
			q++
		}
		if q < len(s) && (s[q] == '"' || s[q] == '`' || s[q] == '\'' && (i == 0 || strings.IndexByte(openers, s[i-1]) >= 0)) {
			i = p.quoted(s, i, q)
			continue
		}
		run := chunkEnd(s, i)
		if c == '/' && p.r.Strict && p.r.routes != nil {
			// A path reads as its route by now: /orders/{id}.
			at := s[i:]
			if j := strings.IndexAny(at, " \t\r\n\"'`<>"); j >= 0 {
				at = at[:j]
			}
			if at = strings.TrimRight(at, ".,;:!)]"); !strings.Contains(at, Hidden) && p.r.route(at) == at {
				p.put(between, at)
				i, p.head, p.key = i+len(at), false, ""
				continue
			}
		}
		if m := xrayRe.FindString(s[i:]); m != "" && (i+len(m) >= len(s) || strings.IndexByte(" \t\r\n,;)]}\"'", s[i+len(m)]) >= 0) {
			p.put(between, m)
			i, p.head, p.key = i+len(m), false, ""
			continue
		}
		if run > i {
			p.chunk(s[i:run])
			i = run
			continue
		}
		_, n := utf8.DecodeRuneInString(s[i:])
		p.put(between, s[i:i+n])
		switch c {
		case ' ', '\t':
			if c == '\t' {
				p.head = true
			}
			if p.eq {
				p.key = "" // a= b
			}
		case '\n', '\r', ']', '|', ';', '!', '?', '>':
			p.head, p.key = true, ""
		case ',', ')', '}':
			p.key = ""
		}
		i += n
	}
}

// opensJSON is whether an object or a list with something in quotes, or
// another one, starts s.
func opensJSON(s string) bool {
	t := strings.TrimLeft(s[1:min(len(s), 256)], " \t\r\n")
	if t == "" {
		return false
	}
	return t[0] == '"' || t[0] == '{' || t[0] == '['
}

// quoted hides the text in the quotes that open at q (from i with the
// backslashes before it), and returns where it ends. As the name of a value
// it is read as one, and as what an error says, as a message.
func (p *speech) quoted(s string, i, q int) int {
	mark, c := s[i:q+1], s[q]
	from := q + 1
	to, end := len(s), len(s)
	for j := from; j < len(s); j++ {
		if c != '"' && s[j] == '\n' {
			to, end = j, j // never closed
			break
		}
		if s[j] == '\\' && !strings.HasPrefix(s[j:], mark) {
			j++
			continue
		}
		n := 0
		switch {
		case strings.HasPrefix(s[j:], mark):
			n = len(mark)
		case c == '`' && s[j] == '\'':
			n = 1
		}
		if n == 0 {
			continue
		}
		if s[j+n-1] == '\'' && j+n < len(s) {
			if d, _ := utf8.DecodeRuneInString(s[j+n:]); unicode.IsLetter(d) || unicode.IsDigit(d) {
				continue // O'Brien
			}
		}
		to, end = j, j+n
		break
	}
	in := s[from:to]
	p.put(between, mark)
	key := p.key
	p.key = ""
	after := strings.TrimLeft(s[end:], " ")
	switch {
	case strings.TrimSpace(in) == "" || in == Hidden:
		p.put(between, in)
	case end > to && strings.HasPrefix(after, ":") && len(in) <= 128:
		p.put(between, p.r.ident(in))
		p.put(between, s[to:end])
		p.key, p.eq = in, false
		return end
	case key != "" && p.r.shownValue(key, in):
		p.put(between, in)
	case key != "" && (sayKey[name(key)] || levelKey[name(key)]) && p.deep < maxDeep:
		p.put(between, p.r.wording(in, p.deep+1))
	default:
		p.put(goneNum, Hidden)
	}
	p.put(between, s[to:end])
	p.head = false
	return end
}

// joins are the characters that can be inside a word, a number, a path or
// a name of the code's.
const joins = `_.-'/\@%+~&$#*^:=`

// chunkEnd is where the run of such text that starts at i ends.
func chunkEnd(s string, i int) int {
	for i < len(s) {
		c, n := rune(s[i]), 1
		if c >= utf8.RuneSelf {
			if c, n = utf8.DecodeRuneInString(s[i:]); !(unicode.IsLetter(c) || unicode.IsNumber(c) || unicode.IsMark(c) || c == '’') {
				return i
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			digits := c == ',' && i > 0 && i+1 < len(s) && digit(s[i-1]) && digit(s[i+1])
			if !digits && strings.IndexByte(joins, byte(c)) < 0 {
				return i
			}
			if (c == '\\' || c == '=' || c == ':') && i+1 < len(s) {
				if d := strings.TrimLeft(s[i+1:], `\`); d != "" && (d[0] == '"' || d[0] == '\'' || d[0] == '`') {
					if c == '\\' {
						return i // the quote's
					}
					return i + 1
				}
			}
		}
		i += n
	}
	return i
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// chunk reads a run of text with no spaces in it.
func (p *speech) chunk(s string) {
	if m := ofProcess.FindString(s); m != "" { // ==12==ERROR: AddressSanitizer
		p.put(between, "==")
		p.put(goneNum, Hidden)
		p.put(between, "==")
		p.head, p.key, p.eq = true, "", false
		if s = s[len(m):]; s == "" {
			return
		}
	}
	// What it ends with is the sentence's.
	body := strings.TrimRight(s, `.:-'+*&~^#%$\=’`)
	tail := s[len(body):]
	lead := len(body) - len(strings.TrimLeft(body, `.:-'+*&~^#%$=’`))
	p.put(between, body[:lead])
	if lead > 0 && strings.Contains(body[:lead], "=") {
		p.eq = true
	} else if lead > 0 {
		p.key = ""
	}
	body = body[lead:]
	if n := len(p.bits); lead == 1 && s[0] == '.' && len(p.sep) == 1 && n > 0 && p.bits[n-1].kind == goneNum {
		if ext, line, ok := strings.Cut(body, ":"); codeExt[ext] { // {hidden}.go:7
			p.put(between, ext)
			if body = line; ok {
				p.put(between, ":")
			}
		}
	}
	last := ""
	if body != "" {
		last = p.body(body)
	}
	p.put(between, tail)
	switch {
	case strings.HasSuffix(tail, ":") || strings.HasSuffix(tail, "="):
		p.key, p.eq = last, strings.HasSuffix(tail, "=")
		// "Error: Card declined" starts one, "Name: Grace" doesn't.
		p.head = p.eq == false && startsSentence(last)
	case strings.HasSuffix(tail, ".") && len(body) > 1 && !titles[strings.ToLower(body)] || body == "" && tail == "-":
		p.head, p.key = true, ""
	default:
		p.head, p.key = false, ""
	}
}

// startsSentence is whether what follows this name and a colon is a
// sentence: after an error's kind, or a level.
func startsSentence(key string) bool {
	k := strings.ToLower(key)
	for _, end := range [...]string{"error", "exception", "warning", "warn", "info", "debug", "fatal", "failure", "failed", "panic", "message", "msg", "severe", "notice", "critical", "reason", "fault", "trace"} {
		if strings.HasSuffix(k, end) {
			return true
		}
	}
	return false
}

// body reads a chunk without its punctuation, and returns the last name in
// it.
func (p *speech) body(s string) string {
	r := p.r
	hide := func() string { p.put(goneNum, Hidden); return "" }
	if p.key != "" {
		// A value: name=x, name: x.
		if r.shownValue(p.key, s) {
			p.put(between, s)
			return ""
		}
		if n := name(p.key); p.eq && !sayKey[n] && !levelKey[n] {
			if strings.IndexFunc(s, unicode.IsLetter) >= 0 && strings.IndexFunc(s, unicode.IsDigit) < 0 {
				p.put(gone, Hidden) // it may go on: name=Grace Long
				p.bits[len(p.bits)-1].after = true
				return ""
			}
			return hide()
		}
	}
	switch {
	case r.addrs != noAddrs && labelRe.MatchString(s):
		p.put(between, s)
		return ""
	case strings.Contains(s, "@") || strings.Contains(s, "://"):
		return hide()
	}
	// name=value, and more after an &.
	if k, v, ok := strings.Cut(s, "="); ok {
		if strings.ContainsAny(k, `/\`) {
			return hide() // a URL's query string
		}
		for {
			p.put(between, r.ident(k))
			p.put(between, "=")
			var more string
			var amp bool
			v, more, amp = strings.Cut(v, "&")
			if v = strings.Trim(v, "="); strings.Contains(v, "=") {
				p.put(goneNum, Hidden) // a=b=c
			} else if v != "" {
				p.key, p.eq = k, true
				p.body(v)
			}
			p.key = ""
			if !amp {
				return ""
			}
			p.put(between, "&")
			if k, v, ok = strings.Cut(more, "="); !ok {
				return p.body1(k)
			}
		}
	}
	return p.body1(s)
}

func (p *speech) body1(s string) string {
	r := p.r
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		if httpRe.MatchString(s) || r.Strict && s[0] == '/' && r.route(s) == s {
			p.put(between, s)
			return ""
		}
		// text/html, and/or
		if parts := strings.Split(s, "/"); len(parts) <= 3 {
			ok := true
			for _, w := range parts {
				k := r.know(w)
				ok = ok && letters(w) && k&isWordy != 0 && k&(isName|isWeak) != isName
			}
			if ok {
				p.put(between, s)
				return ""
			}
		}
		dir := strings.LastIndexByte(s, '/')
		if !p.code(Hidden, s[dir:]) {
			p.put(goneNum, Hidden)
		}
		return ""
	}
	if p.code("", s) {
		return ""
	}
	return p.colons(s)
}

// code reads s as a file of code, and maybe a line of it: pay.rb:3. The
// file's own name reads as is, or as what base says.
func (p *speech) code(base, s string) bool {
	file, line, more := strings.Cut(s, ":")
	i := strings.LastIndexByte(file, '.')
	if i <= 0 || !codeExt[file[i+1:]] {
		return false
	}
	if base == "" {
		base = p.r.ident(file[:i])
	}
	if base == Hidden {
		p.put(goneNum, base)
	} else {
		p.put(between, base)
	}
	p.put(between, file[i:])
	if more {
		p.put(between, ":")
		p.colons(line)
	}
	return true
}

// colons reads what may have colons in it: app.rb:3:in, php:error, 10:30.
func (p *speech) colons(s string) string {
	if strings.IndexFunc(s, unicode.IsLetter) < 0 {
		if strings.IndexFunc(s, unicode.IsNumber) >= 0 {
			p.put(goneNum, Hidden)
		} else {
			p.put(between, s)
		}
		return ""
	}
	parts := strings.Split(s, ":")
	last := ""
	for i, w := range parts {
		if i > 0 {
			p.put(between, ":")
			p.head = false
		}
		if w == "" {
			continue
		}
		p.word(w, i > 0)
		last = w
	}
	return last
}

func letters(s string) bool {
	return s != "" && strings.IndexFunc(s, func(c rune) bool { return c >= utf8.RuneSelf || !unicode.IsLetter(c) }) < 0
}

// word reads one word, or a name of the code's. As a value (a:b) one that
// is a person's name too is hidden however it is written.
func (p *speech) word(w string, value bool) {
	r := p.r
	known := r.know(w)
	if len(w) == 1 && w[0] >= 'a' && w[0] <= 'z' && known == 0 {
		known = isWordy | isName | isFirst // a variable, or an initial
	}
	plain := letters(w)
	if !plain && known&isWordy == 0 {
		// can't, patient's
		if a, b, ok := cutApostrophe(w); ok && letters(a) && letters(b) && r.know(b)&isWordy != 0 && r.know(a)&isWordy != 0 {
			known, plain = r.know(a), true
		}
	}
	if known&isWordy != 0 && (plain || known&isName == 0) {
		c := w[0]
		b := bit{text: w, kind: word, know: known, cap: c >= 'A' && c <= 'Z', head: p.head,
			after: p.key != "" && person[name(p.key)] || value && known&isWeak == 0}
		if verbs[w] {
			b.know = isWordy
		}
		if len(w) == 1 && b.cap && w != "A" && w != "I" {
			b.text, b.kind = Hidden, gone
		}
		p.add(b)
		return
	}
	if plain && !camel(w) || strings.IndexFunc(w, unicode.IsLetter) < 0 {
		k := gone
		if !plain {
			k = goneNum
		}
		raw, as := "", asWord
		if r.hears != nil && k == gone {
			raw = w
			if l := p.labelled(); l != 0 {
				as = l
			} else if capital(w) && p.head {
				as = asHead
			} else if capital(w) {
				as = asMaybe
			}
		}
		p.put(k, Hidden)
		b := &p.bits[len(p.bits)-1]
		b.after = p.key != "" && person[name(p.key)]
		b.raw, b.as = raw, as
		return
	}
	heard := r.hears.count()
	m := r.ident(w)
	if n := r.hears.count(); n > heard {
		for i, l := heard, p.labelled(); l != 0 && i < n; i++ {
			r.hears.parts[i].as = l
		}
	}
	if m == Hidden {
		k := gone
		if strings.IndexFunc(w, unicode.IsNumber) >= 0 {
			k = goneNum
		}
		p.put(k, m)
		return
	}
	p.put(between, m)
}

func cutApostrophe(w string) (string, string, bool) {
	if a, b, ok := strings.Cut(w, "'"); ok {
		return a, b, true
	}
	return strings.Cut(w, "’")
}

// camel is whether a word is several written as one, orderNotFound or
// SQLException. JSmith, with but one capital in front, is someone's.
func camel(w string) bool {
	upper := 0
	for i := 0; i < len(w); i++ {
		if w[i] >= 'A' && w[i] <= 'Z' {
			if i > 0 && w[i-1] >= 'a' && w[i-1] <= 'z' {
				return true
			}
			upper++
			continue
		}
		if upper > 2 {
			return true
		}
		upper = 0
	}
	return false
}

// ident is a name of the code's with the parts of it that aren't words
// hidden: com.{hidden}.OrderNotFoundException, patient_{hidden}.
func (r *Rules) ident(s string) string {
	if s == "" || r.know(s)&isWordy != 0 && r.know(s)&isFirst == 0 {
		return s
	}
	type part struct {
		sep, text string
		show      bool
		name      bool
	}
	var parts []part
	type unheard struct{ text, before string }
	var raw []unheard // for an Ear
	before := ""
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], Hidden) {
			parts = append(parts, part{text: Hidden})
			i += len(Hidden)
			continue
		}
		j := i
		for j < len(s) && !identChar(s[j]) && !strings.HasPrefix(s[j:], Hidden) {
			j++
		}
		k := j
		for k < len(s) && identChar(s[k]) && !strings.HasPrefix(s[k:], Hidden) {
			k++
		}
		pt := part{sep: s[i:j], text: s[j:k], show: true}
		if w := pt.text; w != "" {
			pt.show, pt.name = r.camelWords(w)
			if !pt.show {
				if r.hears != nil {
					raw = append(raw, unheard{w, before})
				}
				pt.text = Hidden
				// What kind of error it is still shows.
				for _, end := range [...]string{"Exception", "Error", "Warning", "Fault"} {
					if len(w) > len(end) && strings.HasSuffix(w, end) {
						pt.text = Hidden + end
					}
				}
			}
			before = w
		}
		parts = append(parts, pt)
		i = k
	}
	// A name beside a part that isn't known is one, as is what has nothing
	// but names in it.
	names, others, hidden := 0, 0, false
	for _, pt := range parts {
		switch {
		case pt.text == "":
		case !pt.show:
			hidden = true
		case pt.name:
			names++
		default:
			others++
		}
	}
	for _, w := range raw {
		r.hears.ident(r, w.text, w.before, others == 0 && len(parts) > 1)
	}
	if names > 0 && others == 0 && (hidden || names > 1) {
		return Hidden
	}
	var b strings.Builder
	last := false
	for _, pt := range parts {
		if strings.Contains(pt.sep, "-") && hidden && others == 0 {
			return Hidden // Smith-Jones
		}
		if pt.text == Hidden && last && len(pt.sep) <= 1 {
			continue // Jane.Doe is one
		}
		b.WriteString(printable(pt.sep))
		b.WriteString(pt.text)
		last = pt.text == Hidden
	}
	return b.String()
}

// identChar is whether a byte is one of a part's: a letter, a digit, or
// part of a letter that isn't ASCII, which no word has.
func identChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= utf8.RuneSelf
}

// camelWords is whether all the words of a part such as orderNotFound are
// known, and whether each is a person's name too.
func (r *Rules) camelWords(w string) (known, names bool) {
	if len(w) == 1 && (w[0] >= 'a' && w[0] <= 'z' || w == "X") {
		return true, false // an initial has a capital
	}
	if k := r.know(w); k&isWordy != 0 {
		return true, k&(isName|isWeak) == isName
	}
	names = true
	n := 0
	for i := 0; i < len(w); {
		j := camelEnd(w, i)
		k := r.know(w[i:j])
		if k&isWordy == 0 {
			return false, false
		}
		names = names && k&(isName|isWeak) == isName
		n++
		i = j
	}
	return n > 0, names && n > 0
}

// camelEnd is where the word of w that starts at i ends.
func camelEnd(w string, i int) int {
	j := i + 1
	if capital(w[i:]) && capital(w[j:]) {
		// HTTPServer: the last capital is the next word's.
		for capital(w[j:]) {
			j++
		}
		if j < len(w) && w[j] >= 'a' && w[j] <= 'z' && w[j:] != "s" {
			j--
		}
	}
	for j < len(w) && !capital(w[j:]) {
		j++
	}
	return j
}

// ---- names among the words ----------------------------------------------

// beside is whether two words are, with the text t between them.
func beside(t string) bool {
	return t == " " || t == ", " || t == "  " || t == ". "
}

// near is the word before the i'th bit (d is -1) or after it (1).
func (p *speech) near(i, d int) *bit {
	j := i + d
	if j >= 0 && j < len(p.bits) && p.bits[j].kind == between {
		if !beside(p.bits[j].text) {
			return nil
		}
		j += d
	}
	if j < 0 || j >= len(p.bits) || p.bits[j].kind == between {
		return nil
	}
	return &p.bits[j]
}

// names hides the words that are people's names here: with a capital in
// the middle of a sentence, or next to a word that isn't known.
func (p *speech) names() {
	some := false
	for _, b := range p.bits {
		some = some || b.kind == word && b.know&isName != 0
	}
	if !some {
		return
	}
	near := p.near
	check := func(i int) bool {
		b := &p.bits[i]
		if b.kind != word || b.know&isName == 0 {
			return false
		}
		prev, next := near(i, -1), near(i, 1)
		first := b.know&isFirst != 0
		weak := b.know&isWeak != 0
		person1 := prev != nil && prev.kind == word && person[strings.ToLower(prev.text)]
		is, of := false, b.after || prev != nil && prev.kind == gone && prev.after
		switch {
		case b.after, b.cap && !b.head && !weak:
			is = true
		case weak && b.cap && !b.head && !titled(prev) && !titled(next) || weak && b.cap && person1:
			is = true
		case prev != nil && prev.kind == gone && (first || prev.after || b.cap), next != nil && next.kind == gone && (first || b.cap):
			is = true
		case b.cap && next != nil && next.kind == word && next.cap && next.know&isName != 0:
			is = true
		case b.cap && first && next != nil && next.kind == word && acts[next.text]:
			is = true
		case first && person1:
			w := strings.ToLower(b.text)
			is = w != "may" && w != "will"
			of = is // patient grace long
		}
		if is {
			*b = bit{text: Hidden, kind: gone, after: of, as: asPerson}
		}
		return is
	}
	for i := range p.bits {
		if b := &p.bits[i]; b.kind == gone && !b.after {
			prev := near(i, -1)
			b.after = prev != nil && prev.kind == word && person[strings.ToLower(prev.text)]
		}
	}
	for range 8 {
		more := false
		for i := range p.bits {
			more = check(i) || more
		}
		for i := len(p.bits) - 1; i >= 0; i-- {
			more = check(i) || more
		}
		if !more {
			return
		}
	}
}

// titled is whether a word is one of a title's, All In Capitals.
func titled(b *bit) bool { return b != nil && b.kind == word && b.cap && b.know&isName == 0 }

// String is what is left, with what is hidden one after the other as one.
func (p *speech) String() string {
	var b strings.Builder
	for i := 0; i < len(p.bits); i++ {
		b.WriteString(p.bits[i].text)
		if p.bits[i].kind < gone {
			continue
		}
		for i+1 < len(p.bits) {
			if p.bits[i+1].kind >= gone {
				i++
			} else if i+2 < len(p.bits) && p.bits[i+2].kind >= gone && p.bits[i+1].kind == between && strings.Trim(p.bits[i+1].text, " ") == "" {
				i += 2
			} else {
				break
			}
		}
	}
	return b.String()
}

// ---- JSON ---------------------------------------------------------------

// jsonWords is wording for JSON, which stays JSON: the names in it that are
// words, what its messages say, and the numbers that are a status or a
// time. key is the name it is under itself.
func (r *Rules) jsonWords(v, key string, deep int) string {
	if !json.Valid([]byte(v)) {
		return hiddenJSON
	}
	var b strings.Builder
	done := 0
	put := func(from, to int, s string) {
		b.WriteString(v[done:from])
		b.WriteString(s)
		done = to
	}
	quoted := func(s string) string {
		q, err := json.Marshal(s)
		if err != nil {
			return hiddenJSON
		}
		return string(q)
	}
	keys := []string{key} // of the values at each depth
	heard := r.hears.count()
	for i := 0; i < len(v); {
		top := len(keys) - 1
		switch c := v[i]; {
		case c == '"':
			end := stringEnd(v, i)
			var s string
			if json.Unmarshal([]byte(v[i:end]), &s) != nil {
				return hiddenJSON
			}
			next := end
			for next < len(v) && strings.IndexByte(" \t\r\n", v[next]) >= 0 {
				next++
			}
			if next < len(v) && v[next] == ':' {
				keys[top] = s
				if m := r.ident(s); m != s {
					r.hears.place(0, b.Len()+i-done)
					put(i, end, quoted(m))
				}
				i = next + 1
				continue
			}
			if m := r.jsonString(keys[top], s, deep); m != s {
				put(i, end, quoted(m))
			}
			i = end
		case c == '-' || c >= '0' && c <= '9':
			end := valueEnd(v, i)
			if !r.shownValue(keys[top], v[i:end]) {
				put(i, end, hiddenJSON)
			}
			i = end
		case c == '[':
			keys = append(keys, keys[top]) // a list's are under its name
			i++
		case c == '{':
			keys = append(keys, "")
			i++
		case c == ']' || c == '}':
			keys = keys[:max(top, 1)]
			i++
		default:
			i++
		}
	}
	if done == 0 {
		return v
	}
	b.WriteString(v[done:])
	r.hears.around(heard, b.String(), func(p hiddenPart) int { return p.off })
	return b.String()
}

func (r *Rules) jsonString(key, s string, deep int) string {
	if s == "" || s == "-" || s == Hidden || r.shownValue(key, s) {
		return s
	}
	if deep < maxDeep {
		if t := strings.TrimSpace(s); len(t) > 1 && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)) {
			return r.jsonWords(s, key, deep+1)
		}
		if n := name(key); sayKey[n] || levelKey[n] {
			return r.wording(s, deep+1)
		}
	}
	return Hidden
}

// sayings is JSON that isn't a program's message, with what programs say
// in it (an error under "message") read as one is: what is under keys.
func (r *Rules) sayings(v string, keys map[string]bool) string {
	return eachString(v, func(key, s string, isKey bool) string {
		if isKey || !keys[name(key)] {
			return s
		}
		return r.wording(s, 1)
	})
}

// faultKey are the names of errors in the logs of requests.
var faultKey = set(`message msg errormessage errormsg error err errors exception reason failurereason cause stack stacktrace description detail details
	errorresponsemessage integrationerror integrationerrormessage authorizererror authorizererrormessage authenticateerror validationerrorstring authdeniedreason
	contexterrormessage contexterrorresponsetype errormessagestring wafresponse`)

// findingSays are the names of what a finding says in sentences: its own,
// what to do about it, and the notes people leave on it.
var findingSays = set(`title description desc text comment note message statusdetail reason reasoncodes statusreason explanation`)
