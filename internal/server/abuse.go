package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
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
// did here (see the abusemail package). Everyone who may look addresses up
// can have it written, to copy or to open in their own mail program. Only
// the owner can have local-athena send it, and only:
//
//   - through the mail server that is set up for alerts;
//   - to an abuse contact that the address's own registry gives, so that
//     it is no way to send mail to anyone else;
//   - as plain text, as it was shown, signed by whoever sends it;
//   - so many an hour.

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

// AbuseNetwork is who holds an address, as the report names it.
func AbuseNetwork(res *whois.Result) abusemail.Network {
	first, _, _ := strings.Cut(res.CIDR, ",")
	return abusemail.Network{Name: res.Network, CIDR: strings.TrimSpace(first)}
}

// abuseDraft writes the report on an address, for whoever is to send it.
func (s *Server) abuseDraft(r *http.Request) (any, error) {
	var req engine.AbuseRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := callerOf(r)
	done, err := s.startQuery(c)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	ev, err := s.Engine.AbuseEvidence(ctx, req)
	switch {
	case errors.Is(err, engine.ErrNoAbuse):
		return nil, &apiError{http.StatusNotFound, err.Error(), "no_abuse"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil:
		return nil, &apiError{http.StatusRequestTimeout, "gathering the evidence took too long: give a shorter range", "timeout"}
	case err != nil:
		return nil, err
	}
	type sent struct {
		At string `json:"at"`
		By string `json:"by,omitempty"`
		// Label is what the note says.
		Label string `json:"label"`
	}
	out := struct {
		Client  string   `json:"client"`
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
		// Reported are the reports on it that were noted.
		Reported []sent `json:"reported"`
		CanNote  bool   `json:"can_note"`
	}{Client: ev.Client, Notes: ev.Notes, Subject: ev.Subject(), Reported: []sent{},
		CanNote: s.Engine.Info().Events.Editable && (c.Owner || c.Person.Has(team.Notes))}
	var holder abusemail.Network
	res, err := s.abuseHolder(ctx, ev.Client)
	if err != nil {
		_, out.NoContact, _ = errorReply(err)
	} else {
		holder = AbuseNetwork(res)
		out.Holder = res.Org
		if out.Holder == "" {
			out.Holder = res.Network
		}
		if out.NoContact = ""; len(abuseContacts(res)) == 0 {
			out.NoContact = res.Registry + " gives no abuse contact for it"
		}
	}
	out.To = abuseContacts(res)
	out.Text = ev.Text(holder, s.AbuseContact)
	if s.AbuseContact == nil {
		out.Unsigned = abusemail.Unsigned
	}
	if c.Owner && s.Mailer != nil {
		out.CanSend, out.From = true, s.Mailer.From().Address
		if out.CopyTo = out.From; s.AbuseContact != nil {
			out.CopyTo = s.AbuseContact.Address
		}
	}
	for _, e := range s.Engine.AbuseReported(ev.Client) {
		out.Reported = append(out.Reported, sent{At: e.Time, By: e.Author, Label: e.Label})
	}
	if out.Notes == nil {
		out.Notes = []string{}
	}
	return out, nil
}

// abuseLetter is a report as whoever sends it left it.
type abuseLetter struct {
	Client  string `json:"client"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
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
	if !strings.Contains(l.Text, res.IP) {
		return nil, badRequest("the report doesn't name " + res.IP + " any more, which it is about")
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
	if _, err := s.noteAbuse(r, res.IP, l.To); err == nil {
		out["noted"] = true
	}
	return out, nil
}

// abuseNote notes on the timeline that a report was sent, by whoever sent it
// from their own mail program.
func (s *Server) abuseNote(r *http.Request) (any, error) {
	var req struct {
		Client string `json:"client"`
		To     string `json:"to"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	addr, err := whois.ParseIP(req.Client)
	if err != nil {
		return nil, badRequest("give an IP address")
	}
	if req.To != "" && len(abuseContacts(&whois.Result{Abuse: []string{req.To}})) == 0 {
		return nil, badRequest("that is no email address")
	}
	ev, err := s.noteAbuse(r, addr.String(), req.To)
	if err != nil {
		return nil, badRequest(err.Error())
	}
	return ev, nil
}

func (s *Server) noteAbuse(r *http.Request, client, to string) (engine.Event, error) {
	label := "Abuse report on " + client
	if to != "" && len(label)+len(to) < engine.MaxEventLabel-10 {
		label += " sent to " + to
	} else {
		label += " sent"
	}
	return s.Engine.AddEvent(engine.EventInput{Time: time.Now(), Label: label, Author: callerOf(r).author(), Reported: client})
}
