// Package abusemail writes the report on an address, or on several of one
// network, that goes to whoever holds it: what they did to these servers,
// when, and some of their requests, as an abuse desk needs them to find the
// customer.
//
// The report leaves the building, so it has what was tried and never what
// came of it, no account, no server's name (but when asked for), no name of
// a user or a file, and of a path only what Path shows. What the person who
// sends it should know besides is for the notes beside it (engine.AbuseReport).
package abusemail

import (
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/pcmerc/local-athena/internal/attacks"
)

// A Kind is one thing the address did, and how often.
type Kind struct {
	// Key names it: probes, attacks, logins, tool, fake, smuggling, flood,
	// blocked, refused, signins or finding.
	Key string `json:"key"`
	// What follows the count: "failed logins".
	What  string    `json:"what"`
	Count int64     `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// A Line is one request, or connection, as the report has it.
type Line struct {
	Time time.Time `json:"time"`
	// Port is the one it came from, 0 if the log doesn't say: behind an
	// address that many customers share, only that tells whose it was.
	Port int    `json:"port,omitempty"`
	What string `json:"what"` // GET /.env
	Why  string `json:"why,omitempty"`
}

// Evidence is what the logs have of an address that its network can act on.
type Evidence struct {
	Client string `json:"client"`
	Kinds  []Kind `json:"kinds"`
	Lines  []Line `json:"lines"`
	// Requests are all it sent, these and the others, and Peak the most in
	// a minute.
	Requests int64     `json:"requests"`
	Peak     int64     `json:"peak"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	// Sites are the hosts it asked for, if they are to be named.
	Sites []string `json:"sites,omitempty"`
	// Together: it did too little to be reported alone, but others in its
	// network did the same.
	Together bool `json:"together,omitempty"`
	// Before is when it was last reported, if it did more since.
	Before time.Time `json:"before,omitzero"`
}

// Network is who holds the address, as its registry says.
type Network struct{ Name, CIDR string }

// before says that it was reported before, if it was.
func (ev *Evidence) before() string {
	if ev.Before.IsZero() {
		return ""
	}
	return "We reported it on " + ev.Before.UTC().Format(day) + " as well, and it has gone on since."
}

// Unsigned stands in a draft for who sends it, when that isn't set: nothing
// is sent with it.
const Unsigned = "[your name, your organization and how to reach you]"

// Contact reads who the report is from: a name and an email address, or an
// address alone.
func Contact(s string) (*mail.Address, error) {
	a, err := mail.ParseAddress(strings.TrimSpace(s))
	if err != nil || strings.ContainsFunc(a.Name+a.Address, unicode.IsControl) || !strings.Contains(a.Address[strings.LastIndexByte(a.Address, '@')+1:], ".") {
		return nil, fmt.Errorf("give a name and an email address, such as Example Security <security@example.com>")
	}
	return a, nil
}

const day, clock = "2006-01-02", "15:04:05"

// Subject is the subject line of the mail on what evs have, one address or
// several.
func Subject(evs []*Evidence, n Network) string {
	has := map[string]bool{}
	first, last := span(evs)
	for _, ev := range evs {
		for _, k := range ev.Kinds {
			has[k.Key] = true
		}
	}
	var what []string
	for _, w := range []struct {
		keys string
		name string
	}{{"attacks probes smuggling tool", "web attacks"}, {"logins signins", "password guessing"}, {"refused", "port scanning"}, {"flood", "flooding"}} {
		for _, k := range strings.Fields(w.keys) {
			if has[k] {
				what = append(what, w.name)
				break
			}
		}
	}
	if len(what) == 0 {
		what = []string{"unwanted traffic"}
	}
	when := first.Format(day)
	if last := last.Format(day); last != when {
		when += " to " + last
	}
	from := evs[0].Client
	if len(evs) > 1 {
		from = fmt.Sprintf("%d addresses", len(evs))
		if c := oneLine(n.CIDR, 60); c != "" {
			from += " in " + c
		}
	}
	return fmt.Sprintf("Abuse report: %s from %s, %s", list(what), from, when)
}

// span is from the first of the evidence to the last.
func span(evs []*Evidence) (first, last time.Time) {
	first, last = evs[0].First, evs[0].Last
	for _, ev := range evs[1:] {
		if ev.First.Before(first) {
			first = ev.First
		}
		if ev.Last.After(last) {
			last = ev.Last
		}
	}
	return first.UTC(), last.UTC()
}

// mostText is about as long as a report gets, in bytes.
const mostText = 30 << 10

// Text is the mail on what evs have: plain text, its evidence in columns. from
// is who sends it, nil if that isn't known.
func Text(evs []*Evidence, n Network, from *mail.Address) string {
	most := 0
	for _, ev := range evs {
		most = max(most, len(ev.Lines))
	}
	for {
		s := text(evs, n, from, most)
		if len(s) <= mostText || most == 0 {
			return s
		}
		most /= 2
	}
}

// text is Text with at most so many requests of each address.
func text(evs []*Evidence, n Network, from *mail.Address, most int) string {
	var b strings.Builder
	p := func(s string) { b.WriteString(wrap(s, "", "") + "\n\n") }
	where := "in your network"
	if name := oneLine(n.Name, 60); name != "" {
		where += " " + name
	}
	if c := oneLine(n.CIDR, 60); c != "" {
		where += " (" + c + ")"
	}
	row := func(k, v string) { fmt.Fprintf(&b, "  %-9s %s\n", k+":", v) }
	one := len(evs) == 1
	masked, ports, together := false, false, false
	var sites []string
	for _, ev := range evs {
		together = together || ev.Together
		for _, s := range ev.Sites {
			if masked = masked || strings.Contains(s, Masked); len(sites) < 5 && !slices.Contains(sites, s) {
				sites = append(sites, s)
			}
		}
		for _, l := range ev.Lines[:min(len(ev.Lines), most)] {
			ports, masked = ports || l.Port > 0, masked || strings.Contains(l.What, Masked)
		}
	}

	p("Hello,")
	if one {
		p("The address " + evs[0].Client + ", " + where + ", attacked servers of ours. Please look into it and stop it.")
		if s := evs[0].before(); s != "" {
			p(s)
		}
		row("Address", evs[0].Client)
		row("First", stamp(evs[0].First)+" UTC")
		row("Last", stamp(evs[0].Last)+" UTC")
		if len(sites) > 0 {
			row("Target", strings.Join(sites, ", "))
		}
		b.WriteString("\n")
		p("What our logs have of it:")
		evs[0].kinds(&b)
	} else {
		p(fmt.Sprintf("%d addresses %s attacked servers of ours. Please look into them and stop it.", len(evs), where))
		if together {
			p("Some of them did only a little each. We report them as they did it together, as somebody does who spreads an attack over many addresses.")
		}
		p("The addresses, and when we saw this of them (UTC):")
		wide := 0
		for _, ev := range evs {
			wide = max(wide, len(ev.Client))
		}
		for _, ev := range evs {
			fmt.Fprintf(&b, "  %-*s  %s\n", wide, ev.Client, between(ev.First, ev.Last))
		}
		b.WriteString("\n")
		if len(sites) > 0 {
			row("Target", strings.Join(sites, ", "))
			b.WriteString("\n")
		}
		s := "What our logs have of each follows"
		if ports {
			s += ", with some of its requests: the time, the source port and what was asked for"
		} else if most > 0 {
			s += ", with some of its requests"
		}
		p(s + ". All times are UTC.")
	}
	for _, ev := range evs {
		if !one {
			b.WriteString(ev.Client + "\n" + strings.Repeat("-", len(ev.Client)) + "\n")
			if s := ev.before(); s != "" {
				p(s)
			}
			ev.kinds(&b)
		}
		b.WriteString("\n")
		if ev.Requests > 0 {
			s := "In all it sent us " + thousands(ev.Requests) + " requests"
			if ev.Requests == 1 {
				s = "In all it sent us 1 request"
			}
			if ev.Peak > 1 {
				s += ", up to " + thousands(ev.Peak) + " in a minute"
			}
			s += "."
			if one && len(ev.Kinds) > 1 {
				s += " One request can count in more than one of the lines above."
			}
			p(s)
		}
		lines := ev.Lines[:min(len(ev.Lines), most)]
		if len(lines) == 0 {
			continue
		}
		if one && ports {
			p("Some of it, with the source port. All times are UTC.")
		} else if one {
			p("Some of it. All times are UTC.")
		}
		for _, l := range lines {
			b.WriteString("  " + stamp(l.Time))
			switch {
			case l.Port > 0:
				fmt.Fprintf(&b, "  %5d", l.Port)
			case ports:
				b.WriteString("      -")
			}
			b.WriteString("  " + l.What)
			if l.Why != "" {
				b.WriteString("   (" + l.Why + ")")
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if !one {
		p("One request can count in more than one of the lines on an address.")
	}
	if masked {
		p(Masked + " stands for parts that we don't share, as they may be about somebody.")
	}
	if one {
		p("If your customer knows nothing of this, their machine may have been broken into. If you need more from us to find it, please answer this mail.")
	} else {
		p("If your customers know nothing of this, their machines may have been broken into. If you need more from us to find them, please answer this mail.")
	}
	b.WriteString("Regards,\n")
	switch {
	case from == nil:
		b.WriteString(Unsigned + "\n")
	case from.Name != "":
		b.WriteString(oneLine(from.Name, 100) + "\n" + from.Address + "\n")
	default:
		b.WriteString(from.Address + "\n")
	}
	return b.String()
}

// kinds writes what an address did, a line or two for each kind.
func (ev *Evidence) kinds(b *strings.Builder) {
	for _, k := range ev.Kinds {
		b.WriteString(wrap(k.Say(), "  * ", "    ") + "\n")
	}
}

// Say is what it did, how often and when (UTC): "3 failed logins (2026-12-10
// 10:00:00 to 10:05:00)".
func (k Kind) Say() string {
	when := " (" + between(k.First, k.Last) + ")"
	switch {
	case k.Key == "finding":
		return k.What + when
	case k.Count == 1:
		return "1 " + one.Replace(k.What) + when
	}
	return thousands(k.Count) + " " + k.What + when
}

// brief are the kinds in a few words, for one and for more.
var brief = []struct{ key, one, more string }{
	{"attacks", "attack attempt", "attack attempts"},
	{"probes", "probe", "probes"},
	{"logins", "failed login", "failed logins"},
	{"signins", "failed AWS sign-in", "failed AWS sign-ins"},
	{"refused", "refused connection", "refused connections"},
	{"smuggling", "smuggling attempt", "smuggling attempts"},
	{"flood", "request in a flood", "requests in a flood"},
	{"tool", "request with a scanning tool", "requests with a scanning tool"},
	{"fake", "request as a crawler it isn't", "requests as a crawler it isn't"},
	{"blocked", "blocked request", "blocked requests"},
	{"finding", "AWS finding", "AWS findings"},
}

// Brief is what kinds are, in a few words: "12 probes, 1 failed login".
func Brief(kinds []Kind) string {
	var out []string
	for _, w := range brief {
		n := int64(0)
		for _, k := range kinds {
			if k.Key == w.key {
				n += k.Count
			}
		}
		switch {
		case n == 1:
			out = append(out, "1 "+w.one)
		case n > 1:
			out = append(out, thousands(n)+" "+w.more)
		}
	}
	return strings.Join(out, ", ")
}

// one makes what a Kind says be about one of them.
var one = strings.NewReplacer("requests", "request", "attack attempts", "attack attempt", "failed logins", "failed login", "failed sign-ins", "failed sign-in", "connections", "connection")

func stamp(t time.Time) string { return t.UTC().Format(day + " " + clock) }

// between is a stretch of time, the day once if it is one.
func between(a, b time.Time) string {
	a, b = a.UTC().Truncate(time.Second), b.UTC().Truncate(time.Second)
	switch {
	case a.Equal(b):
		return stamp(a)
	case a.Format(day) == b.Format(day):
		return stamp(a) + " to " + b.Format(clock)
	}
	return stamp(a) + " to " + stamp(b)
}

func thousands(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func list(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// oneLine is what somebody else wrote, as printable text on one line of at
// most n characters.
func oneLine(s string, n int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r) || unicode.Is(unicode.Bidi_Control, r)
	}), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return s
}

// wrap breaks s into lines of at most 76 characters, the first after first
// and the others after rest.
func wrap(s, first, rest string) string {
	var out strings.Builder
	line := first
	empty := true
	for _, w := range strings.Fields(s) {
		if !empty && len([]rune(line))+1+len([]rune(w)) > 76 {
			out.WriteString(line + "\n")
			line, empty = rest, true
		}
		if !empty {
			line += " "
		}
		line, empty = line+w, false
	}
	return out.String() + line
}

// attackWords are the words the rules of package attacks go by: the
// attacker's, whatever site they are sent to.
var attackWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`union all distinct select or and like sleep benchmark pg_sleep waitfor delay drop truncate alter insert update delete exec declare shutdown
		information_schema xp_cmdshell sysobjects pg_catalog load_file into outfile dumpfile extractvalue updatexml ne gt gte lt lte regex where exists nin in
		cat id whoami uname wget curl nc ncat bash sh ping nslookup powershell cmd exe python python3 perl config self request http https gopher dict localhost metadata google internal fd00 ec2
		php expect phar zip file data text html base64 etc passwd shadow windows win ini boot proc c script iframe svg object embed javascript onerror onload onmouseover onfocus onclick onbegin
		ontoggle onanimationstart document cookie domain alert set location content x type length`) {
		m[w] = true
	}
	return m
}()

var word = regexp.MustCompile(`[\pL\pN_]+`)

// dotted matches a host, a port or a word of a Log4Shell attack, and
// lookupWords are those that make it one.
var dotted = regexp.MustCompile(`[\pL\pN_]+(?:[.-]+[\pL\pN_]+)*`)

var lookupWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("jndi ldap ldaps rmi dns iiop http https nis corba lower upper env sys java date main ctx hostname basic command base64 exploit") {
		m[w] = true
	}
	return m
}()

// callback is what is shown of w, a word of a Log4Shell attack. Where it
// has a server call is the attacker's, and helps to find them: an address, or
// the domain of a host. What is in front of that is left out, as attackers put
// the name of the site they try it on there.
func callback(w string) string {
	if _, err := netip.ParseAddr(w); err == nil || lookupWords[strings.ToLower(w)] || len([]rune(w)) == 1 || len(w) <= 5 && strings.Trim(w, "0123456789") == "" {
		return w
	}
	front, domain := splitHost(w)
	switch {
	case len(domain) == 0:
		return "…"
	case len(front) > 0:
		return "…." + strings.Join(domain, ".")
	}
	return w
}

// Attack is what a report says of an attack: its kind, and the text that
// gives it away, without a word in it that isn't an attacker's. An address
// in it is written so that no program makes a link of it.
func Attack(h attacks.Hit) string {
	t := h.Text
	if h.Kind == attacks.Log4Shell {
		t = dotted.ReplaceAllStringFunc(t, callback)
	} else {
		t = word.ReplaceAllStringFunc(t, func(w string) string {
			if attackWords[w] || strings.Trim(w, "0123456789") == "" {
				return w
			}
			return "…"
		})
	}
	t = strings.ReplaceAll(oneLine(t, 80), "://", "[:]//")
	if t == "" {
		return h.Kind
	}
	return h.Kind + ": " + t
}
