// Package abusemail writes the report on an address that goes to whoever
// holds its network: what it did to these servers, when, and some of its
// requests, as an abuse desk needs them to find the customer.
//
// The report leaves the building, so it has what was tried and never what
// came of it, no account, no server's name (but when asked for), no name of
// a user or a file, and of a path only what Path shows. What the person who
// sends it should know besides is in Evidence.Notes.
package abusemail

import (
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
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
	// Notes are for the person who sends the report, and not in it.
	Notes []string `json:"notes,omitempty"`
}

// Network is who holds the address, as its registry says.
type Network struct{ Name, CIDR string }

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

// Subject is the mail's subject line.
func (ev *Evidence) Subject() string {
	has := map[string]bool{}
	for _, k := range ev.Kinds {
		has[k.Key] = true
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
	when := ev.First.UTC().Format(day)
	if last := ev.Last.UTC().Format(day); last != when {
		when += " to " + last
	}
	return fmt.Sprintf("Abuse report: %s from %s, %s", list(what), ev.Client, when)
}

// Text is the mail: plain text, its evidence in columns. from is who sends
// it, nil if that isn't known.
func (ev *Evidence) Text(n Network, from *mail.Address) string {
	var b strings.Builder
	p := func(s string) { b.WriteString(wrap(s, "", "") + "\n\n") }
	where := "in your network"
	if name := oneLine(n.Name, 60); name != "" {
		where += " " + name
	}
	if c := oneLine(n.CIDR, 60); c != "" {
		where += " (" + c + ")"
	}
	p("Hello,")
	p("The address " + ev.Client + ", " + where + ", attacked servers of ours. Please look into it and stop it.")

	row := func(k, v string) { fmt.Fprintf(&b, "  %-9s %s\n", k+":", v) }
	row("Address", ev.Client)
	row("First", stamp(ev.First)+" UTC")
	row("Last", stamp(ev.Last)+" UTC")
	masked := false
	if len(ev.Sites) > 0 {
		masked = strings.Contains(strings.Join(ev.Sites, ""), Masked)
		row("Target", strings.Join(ev.Sites, ", "))
	}
	b.WriteString("\n")
	p("What our logs have of it:")
	for _, k := range ev.Kinds {
		what := k.What
		if k.Count == 1 {
			what = one.Replace(what)
		}
		s := fmt.Sprintf("%s %s (%s)", thousands(k.Count), what, between(k.First, k.Last))
		if k.Key == "finding" {
			s = fmt.Sprintf("%s (%s)", k.What, between(k.First, k.Last))
		}
		b.WriteString(wrap(s, "  * ", "    ") + "\n")
	}
	b.WriteString("\n")
	if ev.Requests > 0 {
		s := "In all it sent us " + thousands(ev.Requests) + " requests"
		if ev.Peak > 1 {
			s += ", up to " + thousands(ev.Peak) + " in a minute"
		}
		s += "."
		if len(ev.Kinds) > 1 {
			s += " One request can count in more than one of the lines above."
		}
		p(s)
	}
	if len(ev.Lines) > 0 {
		ports := false
		for _, l := range ev.Lines {
			ports, masked = ports || l.Port > 0, masked || strings.Contains(l.What, Masked)
		}
		if ports {
			p("Some of it, with the source port. All times are UTC.")
		} else {
			p("Some of it. All times are UTC.")
		}
		for _, l := range ev.Lines {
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
	if masked {
		p(Masked + " stands for parts that we don't share, as they may be about somebody.")
	}
	p("If your customer knows nothing of this, their machine may have been broken into. If you need more from us to find it, please answer this mail.")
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
