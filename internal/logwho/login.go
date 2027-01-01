package logwho

import (
	"regexp"
	"strings"
)

// What a line of an application's log tells of a login.
const (
	Failed = "failed" // one failed, for a wrong password or the like
	Worked = "worked" // one worked
	// Active: it says neither, but names a user as one at work there, who
	// so must be signed in: many programs write only that.
	Active = "active"
)

// maxLogin is how much of a line is read for what it says of a login.
const maxLogin = 4000

// What a word in a line makes of it, for the lists below.
type kind uint8

const (
	about    kind = 1 << iota // a login
	fails                     // it failed
	works                     // it worked
	notGuess                  // it failed for no wrong password
	notSaid                   // of someone who may not be in
	notIn                     // nor in a line about anything else
)

// A word is looked for in a line in lower case. open: no letter is before
// it; shut: none is after it.
type word struct {
	s          string
	open, shut bool
	kind       kind
}

// byStart are the words by their first two letters, so that a line is read
// once for them all.
var byStart [26 * 26][]word

// words adds a list of them, | for the side no letter may be at: "|auth|".
func words(k kind, list ...string) {
	for _, s := range list {
		w := word{s: s, kind: k}
		w.s, w.open = strings.CutPrefix(w.s, "|")
		w.s, w.shut = strings.CutSuffix(w.s, "|")
		i := int(w.s[0]-'a')*26 + int(w.s[1]-'a')
		byStart[i] = append(byStart[i], w)
	}
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' }

// read is the kinds of words low has, and where the first is that says a
// login failed, and that it worked: -1 for none.
func read(low string) (has kind, failed, worked int) {
	failed, worked = -1, -1
	for i := 0; i+1 < len(low); i++ {
		a, b := low[i]-'a', low[i+1]-'a'
		if a >= 26 || b >= 26 {
			continue
		}
		for _, w := range byStart[int(a)*26+int(b)] {
			to := i + len(w.s)
			if !strings.HasPrefix(low[i:], w.s) || w.open && i > 0 && letter(low[i-1]) || w.shut && to < len(low) && letter(low[to]) {
				continue
			}
			has |= w.kind
			if w.kind == fails && failed < 0 && !negated(low[:i]) && !noneRe.MatchString(low[to:]) {
				failed = i
			}
			if w.kind == works && worked < 0 && !negated(low[:i]) {
				worked = i
			}
		}
	}
	return has, failed, worked
}

func init() {
	words(about, "login", "logon", "authenticat", "|auth|", "passw", "passcode", "credential", "lockout", "locked out",
		"|log in|", "|log-in|", "|log_in|", "|logged in|", "|logged-in|", "|logged_in|", "|loggedin", "|logging in|", "|logged on|", "|log on|", "|log-on|",
		"|sign in|", "|sign-in|", "|sign_in|", "|signin", "|signed in|", "|signed-in|", "|signed_in|", "|signing in|", "|sign-on|")
	words(fails, "failed", "failure", "|fails|", "|fail|", "denied", "invalid", "incorrect", "rejected", "refused", "unauthoriz", "unauthoris", "unsuccess",
		"|wrong|", "bad password", "bad credential", "bad login", "bad username", "mismatch", "not match", "|locked|", "lockout",
		"no such user", "unknown user", "user not found", "not recogni", "not exist")
	words(works, "|success", "succeeded", "|accepted", "granted", "|authenticated", "|logged in|", "|logged-in|", "|logged_in|", "|loggedin", "|logged on|",
		"|signed in|", "|signed-in|", "|signed_in|", "login ok|", "login: ok|", "loginok")
	// With one of these a login that failed isn't for a wrong password: a
	// session that is over, or a server that doesn't answer.
	words(notGuess, "expire", "|reset", "forgot", "connection", "timeout", "timed out", "unavailable")
	// With one of these a line that names a user and a login can be of
	// someone who isn't in yet, or no longer.
	words(notSaid, "|trying|", "|tried|", "|tries|", "|start", "|begin", "request", "|page|", "prompt", "requir", "redirect", "challenge", "pending", "verif", "chang",
		"|not|", "|never|", "|must|", "cannot")
	// And with one of these, any line.
	words(notIn, "attempt", "exceed", "throttl", "blocked", "rate limit", "unknown", "not found", "no such", "logout", "logged out", "logged_out", "log out",
		"signout", "signed out", "sign out", "logoff", "logged off", "disconnect", "session closed", "session end", "session was closed")

	can := []string{noSuccessRe.String(), statusRe.String()}
	for _, l := range byStart {
		for _, w := range l {
			if w.kind == fails {
				can = append(can, regexp.QuoteMeta(w.s))
			}
		}
	}
	MayFail = "(?i)" + strings.Join(can, "|")
}

// MayFail is a pattern that every line has of which Login says Failed, and
// few others do. DuckDB reads it too, and much faster than it calls Login
// for each line.
var MayFail string

var (
	// sshd's "Accepted publickey for jane from …" has no word about a login.
	sshRe = regexp.MustCompile(`\b(?:accepted|failed) \S+ for (?:invalid user |user )?\S+ from `)
	// "success": false, and "POST /login 401".
	noSuccessRe = regexp.MustCompile(`\b(?:success|successful|succeeded|authenticated|logged_?in)["']?\s*[:=]\s*["']?(?:false|no|0)\b`)
	statusRe    = regexp.MustCompile(`(?:status|code|http|/log-?in\S*|/sign-?in\S*|/auth\S*)[^a-z0-9]{1,5}(?:http/[0-9.]+["']? )?40[13]\b`)
	// What a counter of failures reads as when there are none.
	noneRe = regexp.MustCompile(`^[a-z_ -]{0,24}["']?\s*[:=]\s*["']?(?:0|false|no|none|null)\b`)
)

// Login is what a line tells of a login: Failed, Worked, Active, or "" for
// one that tells nothing of who is in. It goes by the line's words, and by
// the first that says how it ended: "3 failed logins since" after "signed
// in" isn't a login that failed.
func Login(line string) string {
	did, _ := login(line)
	return did
}

// login is Login, and whom the line names if it has looked for that.
func login(line string) (did, who string) {
	said := line
	if len(said) > maxLogin {
		said = said[:maxLogin]
	}
	low := lower(said)
	has, failed, worked := read(low)
	if has&about == 0 && !(has&(fails|works) != 0 && strings.Contains(low, " from ") && sshRe.MatchString(low)) {
		if has&(fails|notGuess|notIn) != 0 {
			return "", ""
		}
		return active(line)
	}
	if has&notGuess != 0 {
		return "", ""
	}
	sooner := func(re *regexp.Regexp) {
		if m := re.FindStringIndex(low); m != nil && (failed < 0 || m[0] < failed) {
			failed = m[0]
		}
	}
	if has&works != 0 || strings.Contains(low, "logged") {
		sooner(noSuccessRe)
	}
	if strings.Contains(low, "40") {
		sooner(statusRe)
	}
	switch {
	case failed >= 0 && (worked < 0 || failed <= worked):
		return Failed, ""
	case worked >= 0:
		return Worked, ""
	case has&(notSaid|notIn) != 0 || strings.Contains(low, "n't "):
		return "", ""
	}
	return active(line)
}

func active(line string) (did, who string) {
	if who, ok := Find(line); ok {
		return Active, who
	}
	return "", ""
}

// negated tells whether s, what is before a word, takes it back: "not
// logged in", "must be logged in", "0 failed".
func negated(s string) bool {
	s = strings.TrimRight(s, " ")
	i := len(s)
	for i > 0 && s[i-1] != ' ' && s[i-1] != '"' && s[i-1] != '(' && s[i-1] != '\t' {
		i--
	}
	switch w := s[i:]; w {
	case "not", "never", "cannot", "be", "no", "0", "without":
		return true
	default:
		return strings.HasSuffix(w, "n't")
	}
}

// Seen is what a line tells of a login, from which address and of whom, each
// after the other with a \x1f between them; "" for a line that tells of none,
// or doesn't say whose or where.
func Seen(line string) string {
	did, who := login(line)
	if did == "" {
		return ""
	}
	if who == "" {
		who, _ = Find(line)
	}
	ip := Addr(line)
	if who == "" && ip == "" {
		return ""
	}
	return did + "\x1f" + ip + "\x1f" + who
}
