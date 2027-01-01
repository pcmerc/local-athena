package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/whois"
)

// Abuse reports: a mail to whoever holds a client's address about what it
// did here, and what others of the same network did if they are to be in it
// (see the abusemail package). Everyone who may look addresses up
// can have it written, to copy or to open in their own mail program. Only
// the owner can have local-athena send it, and only:
//
//   - through the mail server that is set up for alerts;
//   - to an abuse contact that the address's own registry gives, so that
//     it is no way to send mail to anyone else, and about no address
//     outside the range that the registry says is theirs;
//   - as plain text, as it was shown, signed by whoever sends it;
//   - so many an hour.
//
// The owner can have it reported to AbuseIPDB as well (see abuselist.go).

const (
	maxAbuseText    = 32 << 10 // bytes
	maxAbuseSubject = 200      // characters
	maxAbuseSends   = 20       // an hour
	abuseSendTime   = time.Minute
)

// abuseMail counts what is sent, one at a time.
type abuseMail struct {
	mu   sync.Mutex
	sent []time.Time
}

// abuseContacts are the addresses of res that mail can go to.
func abuseContacts(res *whois.Result) []string {
	out := []string{}
	if res == nil {
		return out
	}
	for _, s := range res.Abuse {
		a, err := mail.ParseAddress(s)
		if err != nil || a.Name != "" || !strings.Contains(a.Address[strings.LastIndexByte(a.Address, '@')+1:], ".") ||
			strings.ContainsFunc(a.Address, func(r rune) bool { return r <= ' ' || r > '~' }) || slices.Contains(out, a.Address) {
			continue
		}
		out = append(out, a.Address)
	}
	return out
}

// abuseHolder looks up who holds an address, for its abuse contacts.
func (s *Server) abuseHolder(ctx context.Context, client string) (*whois.Result, error) {
	if s.Whois == nil {
		return nil, &apiError{http.StatusConflict, "whois lookups are off (--whois off), so who to write to isn't known", "whois_off"}
	}
	res, _, err := AbuseHolder(ctx, s.Whois, client)
	return res, err
}

// AbuseHolder looks up who holds an address, and the abuse contacts its
// registry gives, if any.
func AbuseHolder(ctx context.Context, look *whois.Client, client string) (*whois.Result, []string, error) {
	addr, err := whois.ParseIP(client)
	if err != nil {
		return nil, nil, badRequest("give an IP address")
	}
	res, err := look.Lookup(ctx, addr)
	switch {
	case errors.Is(err, whois.ErrNotPublic):
		return nil, nil, &apiError{http.StatusBadRequest, "it isn't an address on the internet, so nobody outside holds it", "not_public"}
	case errors.Is(err, whois.ErrBusy):
		return nil, nil, &apiError{http.StatusTooManyRequests, err.Error(), "busy"}
	case err != nil:
		return nil, nil, &apiError{http.StatusBadGateway, "who holds it couldn't be looked up: " + err.Error(), "whois"}
	}
	return &res, abuseContacts(&res), nil
}

// AbuseNets are the networks that whoever holds an address has, as its
// registry gives them: every address in them is theirs.
func AbuseNets(res *whois.Result) []netip.Prefix {
	const most = 16 // a range takes few, unless it is odd
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		// Wider than any registry hands out: a mistake, or none's.
		if a := p.Addr(); len(out) < most && (a.Is4() && p.Bits() >= 8 || a.Is6() && !a.Is4In6() && p.Bits() >= 16) {
			out = append(out, p.Masked())
		}
	}
	for _, c := range strings.Split(res.CIDR, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			add(p)
		}
	}
	if len(out) > 0 {
		return out
	}
	lo, hi, _ := strings.Cut(res.Range, " - ")
	a, err1 := netip.ParseAddr(strings.TrimSpace(lo))
	z, err2 := netip.ParseAddr(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || a.BitLen() != z.BitLen() {
		return nil
	}
	for a.IsValid() && a.Compare(z) <= 0 && len(out) < most {
		// The widest network that starts here and ends by z.
		p := netip.PrefixFrom(a, a.BitLen())
		for p.Bits() > 0 {
			q := netip.PrefixFrom(a, p.Bits()-1)
			if q.Masked().Addr() != a || lastAddr(q).Compare(z) > 0 {
				break
			}
			p = q
		}
		n := len(out)
		if add(p); len(out) == n {
			return nil
		}
		a = lastAddr(p).Next()
	}
	return out
}

// lastAddr is the last address of a network.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// inNets reports whether an address is in one of the networks.
func inNets(nets []netip.Prefix, client string) bool {
	a, err := whois.ParseIP(client)
	return err == nil && slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// narrow is what of nets is in a network.
func narrow(nets []netip.Prefix, in netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range nets {
		switch {
		case !p.Overlaps(in):
		case p.Bits() > in.Bits():
			out = append(out, p)
		default:
			out = append(out, in)
		}
	}
	return out
}

// AbuseNetwork is who holds the addresses of a report, as it names them: with
// the networks that they are in.
func AbuseNetwork(res *whois.Result, clients []string) abusemail.Network {
	var in []string
	for _, p := range AbuseNets(res) {
		if slices.ContainsFunc(clients, func(c string) bool { return inNets([]netip.Prefix{p}, c) }) {
			in = append(in, p.String())
		}
	}
	return abusemail.Network{Name: res.Network, CIDR: strings.Join(in[:min(len(in), 3)], ", ")}
}

// AbuseSameNet says which networks the others of an address's network are in:
// what its holder has or, when that isn't known (res is nil, or doesn't say),
// its /24, or /48 of IPv6. It is an error if one of also isn't in them.
func AbuseSameNet(res *whois.Result, client string, also []string) ([]netip.Prefix, error) {
	var nets []netip.Prefix
	if res != nil {
		nets = AbuseNets(res)
	}
	if !inNets(nets, client) {
		p, ok := engine.AbuseNet(client)
		if !ok {
			return nil, badRequest("give an IP address")
		}
		nets = []netip.Prefix{p}
	}
	for _, c := range also {
		if !inNets(nets, c) {
			return nil, badRequest(fmt.Sprintf("%.60q isn't in the same network as %s, so it takes a report of its own", c, client))
		}
	}
	return nets, nil
}

// abuseQuery runs f as one of the caller's queries.
func (s *Server) abuseQuery(r *http.Request, f func(ctx context.Context) error) error {
	c := callerOf(r)
	done, err := s.startQuery(c)
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	switch err := f(ctx); {
	case errors.Is(err, engine.ErrNoAbuse):
		return &apiError{http.StatusNotFound, err.Error(), "no_abuse"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil:
		return &apiError{http.StatusRequestTimeout, "gathering the evidence took too long: give a shorter range", "timeout"}
	default:
		return err
	}
}

// abuseNear finds the others of an address's network that a report could be
// about too.
func (s *Server) abuseNear(r *http.Request) (any, error) {
	var req struct {
		engine.AbuseNearRequest
		// Network narrows it to one of the address's networks, such as the
		// /24 of a group.
		Network string `json:"network"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	addr, err := whois.ParseIP(req.Client)
	if err != nil {
		return nil, badRequest("give an IP address")
	}
	res, _ := s.abuseHolder(r.Context(), req.Client)
	nets, err := AbuseSameNet(res, req.Client, nil)
	if err != nil {
		return nil, err
	}
	if req.Network != "" {
		in, err := netip.ParsePrefix(req.Network)
		if err != nil || !in.Contains(addr) {
			return nil, badRequest("give the network of the address, such as 203.0.113.0/24")
		}
		nets = narrow(nets, in.Masked())
	}
	out := struct {
		// Networks are where they were looked for; Holder says that they
		// are what the registry gives.
		Networks []string `json:"networks"`
		Holder   bool     `json:"holder"`
		*engine.AbuseOthers
		// Look is what to look into yourself, if anything.
		Look string `json:"look,omitempty"`
		// Most is how many of them one report can be about.
		Most int `json:"most"`
	}{Holder: res != nil && inNets(AbuseNets(res), req.Client), Most: engine.MaxAbuseClients - 1}
	for _, n := range nets {
		out.Networks = append(out.Networks, n.String())
	}
	err = s.abuseQuery(r, func(ctx context.Context) (err error) {
		out.AbuseOthers, err = s.Engine.AbuseNear(ctx, req.AbuseNearRequest, nets)
		return err
	})
	if err != nil {
		return nil, err
	}
	out.Look = out.AbuseOthers.Look()
	return out, nil
}

// abuseDraft writes the report on an address, or on several of its network,
// for whoever is to send it.
func (s *Server) abuseDraft(r *http.Request) (any, error) {
	var req engine.AbuseRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := callerOf(r)
	if len(req.Also) > 0 && len(req.Also) < engine.MaxAbuseClients {
		res, _ := s.abuseHolder(r.Context(), req.Client)
		if _, err := AbuseSameNet(res, req.Client, req.Also); err != nil {
			return nil, err
		}
	}
	var rep *engine.AbuseReport
	err := s.abuseQuery(r, func(ctx context.Context) (err error) {
		rep, err = s.Engine.AbuseReport(ctx, req)
		return err
	})
	if err != nil {
		return nil, err
	}
	type sent struct {
		At string `json:"at"`
		By string `json:"by,omitempty"`
		// Label is what the note says.
		Label string `json:"label"`
	}
	clients := rep.Clients()
	out := struct {
		Client string `json:"client"`
		// Also are the others it is about, if any.
		Also    []string `json:"also"`
		To      []string `json:"to"`
		Holder  string   `json:"holder,omitempty"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
		Notes   []string `json:"notes"`
		// NoContact says why To is empty.
		NoContact string `json:"no_contact,omitempty"`
		// Unsigned: whoever sends it has to say who they are first.
		Unsigned string `json:"unsigned,omitempty"`
		// CanSend: this caller can have it sent from here, as From.
		CanSend bool   `json:"can_send"`
		From    string `json:"from,omitempty"`
		CopyTo  string `json:"copy_to,omitempty"`
		// Reported are the reports on them that were noted.
		Reported []sent `json:"reported"`
		CanNote  bool   `json:"can_note"`
		// AbuseIPDB is what this caller can have sent there.
		AbuseIPDB *abuseListDraft `json:"abuseipdb,omitempty"`
	}{Client: clients[0], Also: clients[1:], Notes: rep.Notes, Reported: []sent{},
		CanNote: s.Engine.Info().Events.Editable && (c.Owner || c.Person.Has(team.Notes))}
	var holder abusemail.Network
	res, err := s.abuseHolder(r.Context(), clients[0])
	if err != nil {
		_, out.NoContact, _ = errorReply(err)
	} else {
		holder = AbuseNetwork(res, clients)
		out.Holder = res.Org
		if out.Holder == "" {
			out.Holder = res.Network
		}
		if out.NoContact = ""; len(abuseContacts(res)) == 0 {
			out.NoContact = res.Registry + " gives no abuse contact for it"
		}
	}
	out.To = abuseContacts(res)
	out.Subject, out.Text = abusemail.Subject(rep.Evidence, holder), abusemail.Text(rep.Evidence, holder, s.AbuseContact)
	if s.AbuseContact == nil {
		out.Unsigned = abusemail.Unsigned
	}
	if c.Owner && s.Mailer != nil {
		out.CanSend, out.From = true, s.Mailer.From().Address
		if out.CopyTo = out.From; s.AbuseContact != nil {
			out.CopyTo = s.AbuseContact.Address
		}
	}
	if c.Owner && s.AbuseIPDB != nil {
		out.AbuseIPDB = s.abuseListDraft(rep.Evidence)
	}
	for _, e := range AbuseReportedOf(s.Engine, clients) {
		out.Reported = append(out.Reported, sent{At: e.Time, By: e.Author, Label: e.Label})
	}
	if out.Notes == nil {
		out.Notes = []string{}
	}
	return out, nil
}

// AbuseReportedOf are the reports on any of clients that were noted, the
// newest first, each once.
func AbuseReportedOf(e *engine.Engine, clients []string) []engine.Event {
	var out []engine.Event
	for _, c := range clients {
		for _, ev := range e.AbuseReported(c) {
			if !slices.ContainsFunc(out, func(x engine.Event) bool { return x.ID == ev.ID }) {
				out = append(out, ev)
			}
		}
	}
	slices.SortStableFunc(out, func(x, y engine.Event) int { return strings.Compare(y.Time, x.Time) })
	return out
}

// abuseSent lists the reports that were noted, and what became of the
// addresses since.
func (s *Server) abuseSent(r *http.Request) (any, error) {
	out := struct {
		Reports []engine.AbuseSent `json:"reports"`
		// Through is up to when there are logs.
		Through *time.Time `json:"through,omitempty"`
	}{}
	err := s.abuseQuery(r, func(ctx context.Context) error {
		list, through, err := s.Engine.AbuseSentList(ctx)
		if out.Reports = list; !through.IsZero() {
			out.Through = &through
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// abuseBlocklist makes the files to block the reported addresses with that
// attacked again. As with the suspicious clients', nothing here calls AWS
// or anything else.
func (s *Server) abuseBlocklist(r *http.Request) (any, error) {
	var req struct {
		For   string `json:"for"` // both as engine.BlocklistRequest has them
		Scope string `json:"scope"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	var b *engine.Blocklist
	err := s.abuseQuery(r, func(ctx context.Context) (err error) {
		b, err = s.Engine.ReportedBlocklist(ctx, req.For, req.Scope)
		return err
	})
	if err != nil {
		return nil, err
	}
	return b, nil
}

// abuseLetter is a report as whoever sends it left it.
type abuseLetter struct {
	Client  string   `json:"client"`
	Also    []string `json:"also"`
	To      string   `json:"to"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
}

// clean checks what comes from the page, and tidies it: one line for the
// subject, and plain text.
func (l *abuseLetter) clean() error {
	if !utf8.ValidString(l.Subject) || !utf8.ValidString(l.Text) {
		return badRequest("the report isn't text")
	}
	l.Subject = strings.Join(strings.FieldsFunc(l.Subject, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
	}), " ")
	l.Text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, l.Text)) + "\n"
	switch {
	case l.Subject == "" || l.Text == "\n":
		return badRequest("the report needs a subject and a text")
	case utf8.RuneCountInString(l.Subject) > maxAbuseSubject:
		return badRequest(fmt.Sprintf("the subject is longer than %d characters", maxAbuseSubject))
	case len(l.Text) > maxAbuseText:
		return badRequest(fmt.Sprintf("the report is longer than %d KB", maxAbuseText>>10))
	}
	return nil
}

func (s *Server) letter(l abuseLetter, to string) notify.Letter {
	out := notify.Letter{ReplyTo: s.AbuseContact, Subject: l.Subject, Text: l.Text, At: time.Now()}
	if to != "" {
		out.To = &mail.Address{Address: to}
	}
	return out
}

// abuseFile is the report as a file that a mail program opens, to be sent
// from there.
func (s *Server) abuseFile(r *http.Request) (any, error) {
	var l abuseLetter
	if err := decode(r, &l); err != nil {
		return nil, err
	}
	if err := l.clean(); err != nil {
		return nil, err
	}
	if l.To != "" && !slices.Contains(abuseContacts(&whois.Result{Abuse: []string{l.To}}), l.To) {
		return nil, badRequest("that is no email address")
	}
	return map[string]string{"name": "abuse-report-" + sanitizeFilename(l.Client) + ".eml", "mail": string(s.letter(l, l.To).Bytes(nil))}, nil
}

// abuseSend sends the report, as it was shown, to the address's own abuse
// contact, and notes on the timeline that it did.
func (s *Server) abuseSend(r *http.Request) (any, error) {
	if s.Mailer == nil {
		return nil, &apiError{http.StatusConflict, "no mail server is set up (" + notify.EnvSMTPHost + ")", "no_mail"}
	}
	var l abuseLetter
	if err := decode(r, &l); err != nil {
		return nil, err
	}
	if err := l.clean(); err != nil {
		return nil, err
	}
	if strings.Contains(l.Text, abusemail.Unsigned) {
		return nil, badRequest("say who you are first: put your name and how to reach you in place of " + abusemail.Unsigned)
	}
	res, err := s.abuseHolder(r.Context(), l.Client)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(abuseContacts(res), l.To) {
		return nil, &apiError{http.StatusForbidden, "reports are sent only to an abuse contact that the address's registry gives", "forbidden"}
	}
	clients := []string{res.IP}
	if len(l.Also) > 0 {
		if clients, err = abuseClients(res.IP, l.Also); err != nil {
			return nil, err
		}
		// Not its /24 this time: only what the registry says is theirs.
		if nets := AbuseNets(res); slices.ContainsFunc(clients, func(c string) bool { return !inNets(nets, c) }) {
			return nil, &apiError{http.StatusForbidden, "the registry doesn't say that all of these addresses are in the same network: send a report on each", "forbidden"}
		}
	}
	for _, c := range clients {
		if !names(l.Text, c) {
			return nil, badRequest("the report doesn't name " + c + " any more, which it is about")
		}
	}
	s.abuseMail.mu.Lock()
	defer s.abuseMail.mu.Unlock()
	now := time.Now()
	s.abuseMail.sent = slices.DeleteFunc(s.abuseMail.sent, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if len(s.abuseMail.sent) >= maxAbuseSends {
		return nil, &apiError{http.StatusTooManyRequests, fmt.Sprintf("%d reports were sent in the last hour, which is as many as local-athena sends: wait, or send it from your own mail program", maxAbuseSends), "busy"}
	}
	s.abuseMail.sent = append(s.abuseMail.sent, now)
	// Closing the page doesn't stop it halfway.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), abuseSendTime)
	defer cancel()
	if err := s.Mailer.Send(ctx, s.letter(l, l.To)); errors.Is(err, notify.ErrMaybeSent) {
		return nil, &apiError{http.StatusBadGateway, "The connection to the mail server broke: " + notify.ErrMaybeSent.Error(), "mail"}
	} else if err != nil {
		return nil, &apiError{http.StatusBadGateway, "It wasn't sent: " + err.Error(), "mail"}
	}
	out := map[string]any{"sent": true, "to": l.To, "noted": false}
	if _, err := s.noteAbuse(r, clients, l.To); err == nil {
		out["noted"] = true
	}
	return out, nil
}

// abuseNote notes on the timeline that a report was sent, by whoever sent it
// from their own mail program.
func (s *Server) abuseNote(r *http.Request) (any, error) {
	var req struct {
		Client string   `json:"client"`
		Also   []string `json:"also"`
		To     string   `json:"to"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	clients, err := abuseClients(req.Client, req.Also)
	if err != nil {
		return nil, err
	}
	if req.To != "" && len(abuseContacts(&whois.Result{Abuse: []string{req.To}})) == 0 {
		return nil, badRequest("that is no email address")
	}
	ev, err := s.noteAbuse(r, clients, req.To)
	if err != nil {
		return nil, badRequest(err.Error())
	}
	return ev, nil
}

// abuseClients are the addresses a report is about, each once.
func abuseClients(client string, also []string) ([]string, error) {
	if len(also) >= engine.MaxAbuseClients {
		return nil, badRequest(fmt.Sprintf("a report is about at most %d addresses", engine.MaxAbuseClients))
	}
	var out []string
	for _, c := range append([]string{client}, also...) {
		a, err := whois.ParseIP(c)
		if err != nil {
			return nil, badRequest("give an IP address")
		}
		if s := a.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// names reports whether a text has an address as a word of its own: not
// 10.0.0.1 in 10.0.0.12.
func names(text, addr string) bool {
	part := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == ':' }
	for i := 0; ; {
		j := strings.Index(text[i:], addr)
		if j < 0 {
			return false
		}
		j += i
		before, _ := utf8.DecodeLastRuneInString(text[:j])
		rest := text[j+len(addr):]
		// A colon or a full stop after it ends it, but for one inside a
		// longer address.
		if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, ":") && strings.Contains(addr, ":") {
			rest = rest[1:]
		}
		after, _ := utf8.DecodeRuneInString(rest)
		if !part(before) && before != '.' && (!part(after) || after == ':') {
			return true
		}
		i = j + len(addr)
	}
}

// noteAbuse notes on the timeline that a report on clients was sent. All of
// them are in its text, for whoever reads the events' file.
func (s *Server) noteAbuse(r *http.Request, clients []string, to string) (engine.Event, error) {
	return NoteAbuse(s.Engine, clients, to, callerOf(r).author())
}

// NoteAbuse is noteAbuse for any author, "" for whoever runs local-athena.
func NoteAbuse(e *engine.Engine, clients []string, to, author string) (engine.Event, error) {
	label, note := "Abuse report on "+clients[0], ""
	if n := len(clients); n > 1 {
		label += fmt.Sprintf(" and %d more", n-1)
		note = "The addresses: " + strings.Join(clients, ", ")
	}
	if to != "" && len(label)+len(to) < engine.MaxEventLabel-10 {
		label += " sent to " + to
	} else {
		label += " sent"
	}
	return e.AddEvent(engine.EventInput{Time: time.Now(), Label: label, Note: note, Author: author, Reported: strings.Join(clients, " "), ReportedTo: to})
}
