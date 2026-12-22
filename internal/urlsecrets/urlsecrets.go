// Package urlsecrets finds what in a URL looks like a credential or
// personal data: a password, token or key in a query parameter, a JWT or
// a cloud provider's key anywhere in it, an email address or a card
// number. Load balancers and CDNs log URLs whole, so whatever a client
// puts in one is in the logs, and wherever they are copied.
//
// It says what it found and where (which parameter), never the value; Mask
// writes a URL with what it found hidden.
package urlsecrets

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// Kinds of finding, as shown.
const (
	Password  = "password"
	Token     = "token"
	Secret    = "API key or secret"
	Session   = "session ID"
	JWT       = "JWT"
	AWSKey    = "AWS access key"
	GitHub    = "GitHub token"
	GitLab    = "GitLab token"
	Slack     = "Slack token"
	Stripe    = "Stripe secret key"
	GoogleKey = "Google API key"
	Signed    = "signed URL"
	Email     = "email address"
	Card      = "card number"
)

// Category is what a kind is: a credential, personal data, or a signed
// URL (a credential by design, that expires).
func Category(kind string) string {
	switch kind {
	case Email, Card:
		return "personal data"
	case Signed:
		return "signed URL"
	}
	return "credential"
}

// A Finding is one kind of thing found, and where: a parameter's name, or
// "" for the path.
type Finding struct {
	Kind  string
	Param string
}

// MaxURL is how much of a URL is read.
const MaxURL = 8 << 10

// maxParam is the longest parameter name kept; longer ones, and ones with
// characters a name seldom has, are shown as "?".
const maxParam = 40

var (
	jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	// Keys whose look says whose they are.
	// mask is what Mask writes for a match ("" for Masked alone).
	prefixed = []struct {
		re         *regexp.Regexp
		kind, mask string
	}{
		{regexp.MustCompile(`(^|[^A-Z0-9])(AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}([^A-Z0-9]|$)`), AWSKey, "${1}" + Masked + "${3}"},
		{regexp.MustCompile(`(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})`), GitHub, ""},
		{regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20}`), GitLab, ""},
		{regexp.MustCompile(`xox[abprs]-[A-Za-z0-9-]{10,}`), Slack, ""},
		{regexp.MustCompile(`[sr]k_live_[A-Za-z0-9]{20,}`), Stripe, ""},
		{regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), GoogleKey, ""},
	}
	jsessionRe = regexp.MustCompile(`(?i)(;jsessionid=)[^/?#;]*`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
)

// Prefilter is a regular expression (case-insensitive) that every URL Find
// finds something in matches: a query can skip the rest unread.
const Prefilter = `eyj|akia|asia|abia|acca|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|k_live_|aiza|@|%40|` +
	`([0-9]([ +-]|%20)?){13}|pass|pwd|token|auth|bearer|key|secret|sess|sid|sig`

// Names of parameters, lower-cased, by what their value is.
var (
	passwordNames = names("password", "passwd", "pass", "pwd", "passphrase", "user_password", "new_password", "old_password", "current_password")
	tokenNames    = names("token", "access_token", "refresh_token", "id_token", "auth_token", "authtoken", "bearer", "authorization", "auth", "oauth_token", "jwt", "apitoken", "api_token", "csrf_token")
	secretNames   = names("api_key", "apikey", "api-key", "x-api-key", "secret", "client_secret", "app_secret", "secret_key", "private_key", "access_key", "aws_secret_access_key", "consumer_secret", "license_key")
	sessionNames  = names("session", "sessionid", "session_id", "sid", "phpsessid", "jsessionid", "sess", "aspsessionid", "cfid", "cftoken")
	signedNames   = names("x-amz-signature", "x-goog-signature", "signature", "sig")
)

func names(n ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range n {
		m[s] = true
	}
	return m
}

// Find returns what in the URL (or path) looks like a credential or
// personal data, each kind and place once, in the order found.
func Find(raw string) []Finding {
	if len(raw) > MaxURL {
		raw = raw[:MaxURL]
	}
	var out []Finding
	seen := map[Finding]bool{}
	add := func(kind, param string) {
		f := Finding{kind, param}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	path, query, _ := strings.Cut(raw, "?")
	query, _, _ = strings.Cut(query, "#")
	// The path: a key or token in it, or a session ID after a ;.
	p := unescape(path)
	byLook(p, "", add)
	if i := strings.Index(strings.ToLower(path), ";jsessionid="); i >= 0 {
		add(Session, "")
	}
	signed := ""
	for _, kv := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(kv, "=")
		name := strings.ToLower(strings.TrimSuffix(unescape(k), "[]"))
		v = unescape(v)
		shown := paramName(name)
		if strings.TrimSpace(v) == "" {
			continue
		}
		switch {
		case passwordNames[name]:
			add(Password, shown)
			continue
		case signedNames[name]:
			if signed == "" {
				signed = shown
			}
			continue
		case secretNames[name] && len(v) >= 8:
			// A key whose look says whose it is is named for that.
			if !byLook(v, shown, add) {
				add(Secret, shown)
			}
			continue
		case tokenNames[name] && len(v) >= 8:
			if jwtRe.MatchString(v) {
				add(JWT, shown)
			} else {
				add(Token, shown)
			}
			continue
		case sessionNames[name] && len(v) >= 8:
			add(Session, shown)
			continue
		case name == "key" && looksRandom(v):
			if !byLook(v, shown, add) {
				add(Secret, shown)
			}
			continue
		}
		byLook(v, shown, add)
		if emailRe.MatchString(v) {
			add(Email, shown)
		}
		if isCard(v) {
			add(Card, shown)
		}
	}
	if signed != "" {
		add(Signed, signed)
	}
	return out
}

// Masked stands in for what Mask hides.
const Masked = "{secret}"

// Mask is raw (a URL, or a path) with what Find finds in it hidden: the
// value of each parameter it finds something in, and a key, token or
// session ID in the path. A path that still holds one, written in a way
// only Find's unescaping sees, is hidden whole. Past MaxURL, it is cut.
func Mask(raw string) string {
	if len(raw) > MaxURL {
		raw = raw[:MaxURL]
	}
	path, rest, hasQuery := strings.Cut(raw, "?")
	path = maskLook(jsessionRe.ReplaceAllString(path, "${1}"+Masked))
	if byLook(unescape(path), "", func(string, string) {}) {
		path = Masked
	}
	if !hasQuery {
		return path
	}
	query, frag, hasFrag := strings.Cut(rest, "#")
	var b strings.Builder
	b.WriteString(path)
	b.WriteByte('?')
	start := 0
	for i := 0; i <= len(query); i++ {
		if i < len(query) && query[i] != '&' && query[i] != ';' {
			continue
		}
		kv := query[start:i]
		if len(Find("?"+kv)) > 0 {
			if k, _, ok := strings.Cut(kv, "="); ok {
				kv = k + "=" + Masked
			} else {
				kv = Masked
			}
		}
		b.WriteString(kv)
		if i < len(query) {
			b.WriteByte(query[i])
		}
		start = i + 1
	}
	if hasFrag {
		b.WriteByte('#')
		b.WriteString(maskLook(frag))
	}
	return b.String()
}

var (
	// A credential named before its value, as messages and dumps write
	// one: password=…, "api_key": "…", Authorization: Bearer ….
	namedRe = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credentials?|cookie|session[_-]?id)["']?\s*[:=]\s*)` +
		`("[^"]*"?|'[^']*'?|(?:Bearer|Basic|Digest)\s+[^\s"',;]+|[^\s"',;&]+)`)
	bearerRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/_=.#-]{8,}`)
	userRe   = regexp.MustCompile(`(://[^\s/:@]*:)[^\s/@]+@`)
	awsRe    = regexp.MustCompile(`\b(AKIA|ASIA|ABIA|ACCA)[A-Z0-9#]{4,}`)
	wordRe   = regexp.MustCompile(`[A-Za-z0-9+=_#-]{20,}`)
)

// MaskText is a line of text, such as a log's message, with what looks like
// a credential in it hidden: a value after a name such as password or
// token, a URL's password, a key known by its look, and any long run of
// upper and lower case letters with digits among them. Numbers may have
// been written as # already.
func MaskText(s string) string {
	s = userRe.ReplaceAllString(s, "${1}"+Masked+"@")
	s = namedRe.ReplaceAllString(s, "${1}"+Masked)
	s = bearerRe.ReplaceAllString(s, "${1} "+Masked)
	s = awsRe.ReplaceAllLiteralString(maskLook(s), Masked)
	return wordRe.ReplaceAllStringFunc(s, func(w string) string {
		if strings.ContainsAny(w, "0123456789#") && strings.ContainsFunc(w, unicode.IsUpper) && strings.ContainsFunc(w, unicode.IsLower) {
			return Masked
		}
		return w
	})
}

// maskLook hides the keys and tokens s holds by their look.
func maskLook(s string) string {
	s = jwtRe.ReplaceAllLiteralString(s, Masked)
	for _, p := range prefixed {
		if p.mask != "" {
			s = p.re.ReplaceAllString(s, p.mask)
		} else {
			s = p.re.ReplaceAllLiteralString(s, Masked)
		}
	}
	return s
}

// byLook adds the keys and tokens s holds by their look alone, and
// reports whether it found any.
func byLook(s, param string, add func(kind, param string)) bool {
	found := false
	if jwtRe.MatchString(s) {
		add(JWT, param)
		found = true
	}
	for _, p := range prefixed {
		if p.re.MatchString(s) {
			add(p.kind, param)
			found = true
		}
	}
	return found
}

func unescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// paramName is a parameter's name to show: as it is when it is a plain
// one, else "?", so nothing odd from a log reaches a page or a report.
func paramName(name string) string {
	if name == "" || len(name) > maxParam {
		return "?"
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' || r == '[' || r == ']') {
			return "?"
		}
	}
	return name
}

// looksRandom: long, without spaces, with letters and digits mixed, as a
// key is and a word isn't.
func looksRandom(v string) bool {
	if len(v) < 20 || strings.ContainsAny(v, " /") {
		return false
	}
	var letters, digits int
	for _, r := range v {
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.IsDigit(r):
			digits++
		}
	}
	return letters >= 4 && digits >= 4
}

// isCard reports whether v is a card number: 13 to 19 digits (spaces and
// dashes between them allowed) that start as a card network's do and pass
// the Luhn check.
func isCard(v string) bool {
	var d []byte
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			d = append(d, c)
		case c == ' ' || c == '-':
		default:
			return false
		}
	}
	n := len(d)
	if n < 13 || n > 19 {
		return false
	}
	s := string(d)
	prefixOK := false
	switch {
	case s[0] == '4': // Visa
		prefixOK = n == 13 || n == 16 || n == 19
	case n == 15 && (strings.HasPrefix(s, "34") || strings.HasPrefix(s, "37")): // American Express
		prefixOK = true
	case n == 16 && s[:2] >= "51" && s[:2] <= "55": // Mastercard
		prefixOK = true
	case n == 16 && s[:4] >= "2221" && s[:4] <= "2720": // Mastercard
		prefixOK = true
	case n >= 16 && (strings.HasPrefix(s, "6011") || strings.HasPrefix(s, "65") || s[:3] >= "644" && s[:3] <= "649"): // Discover
		prefixOK = true
	}
	if !prefixOK {
		return false
	}
	sum := 0
	for i := n - 1; i >= 0; i-- {
		x := int(d[i] - '0')
		if (n-1-i)%2 == 1 {
			x *= 2
			if x > 9 {
				x -= 9
			}
		}
		sum += x
	}
	return sum%10 == 0
}

// Encode is findings as one string, a line each of kind, a tab and the
// parameter: what the SQL function returns. "" for none.
func Encode(fs []Finding) string {
	var b strings.Builder
	for i, f := range fs {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(f.Kind)
		b.WriteByte('\t')
		b.WriteString(f.Param)
	}
	return b.String()
}
