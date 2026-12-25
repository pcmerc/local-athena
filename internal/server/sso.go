package server

import (
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/sso"
	"github.com/pcmerc/local-athena/internal/team"
)

// Single sign-on (--sso-issuer), on the team address only. Someone on the
// team list with an email address signs in with the identity provider, as
// that address, which the provider must say is verified; their link, if
// they had one, stops working. People without an address keep using
// links.
//
//   - GET /sso/login starts a sign-in: a state in a cookie of its own
//     (HttpOnly, Secure, SameSite=Lax, for /sso/ only, ten minutes), and
//     the browser sent to the provider with PKCE and a nonce. POST does the
//     same for a page that can't keep the link it was opened with meanwhile
//     (see pagekey.go): it says where to send the browser, and the link is
//     what the page opens with afterwards;
//   - GET /sso/callback finishes it, once, in the browser that started it:
//     the ID token is checked (see package sso), its address looked up on
//     the team list, and the first account that signs in as an address is
//     the only one that may until the address is set again. The page then
//     gets a session token as it would a link's (#token=…). Only its hash
//     is kept, in memory, for twelve hours;
//   - every request with a session looks the person up on the team list
//     again, so revoking them, or changing their address or rights, takes
//     effect at once;
//   - POST /api/signout ends the session.
//
// Sign-ins, and the ones refused, go to the access log; refused ones count
// towards holding an address off, as bad links do.

const ssoCookie = "__Secure-local-athena-sso"

// sessions are the teammates signed in.
func (s *Server) sessions() *sso.Sessions {
	s.ssoOnce.Do(func() {
		if s.ssoSessions == nil {
			s.ssoSessions = sso.NewSessions(nil)
		}
	})
	return s.ssoSessions
}

// sessionCaller is who the session with token is, if it is one and still
// stands: ended says there was one, but it ran out or no longer matches
// the team list.
func (s *Server) sessionCaller(token string) (c caller, ok, ended bool) {
	if s.SSO == nil || s.Team == nil || token == "" {
		return caller{}, false, false
	}
	ss, ok, ended := s.sessions().Get(token)
	if !ok {
		return caller{}, false, ended
	}
	p, err := s.Team.Get(ss.Name)
	if err != nil || !p.Active() || p.Email == "" || p.Email != ss.Email || p.Subject != ss.Subject {
		s.sessions().End(token)
		return caller{}, false, true
	}
	return caller{Person: p, SignedIn: true}, true, false
}

// ssoLogin starts a sign-in.
func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request) {
	authURL, bad := s.beginSSO(w, r, "")
	if bad != nil {
		ssoPage(w, bad.status, bad.title, bad.msg)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

// ssoLoginBack starts a sign-in after which the page opens the link that
// came with it, and answers with where to send the browser.
func (s *Server) ssoLoginBack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Back string `json:"back"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	authURL, bad := s.beginSSO(w, r, cleanBack(req.Back))
	if bad != nil {
		writeError(w, bad.status, bad.msg, "error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
}

// ssoProblem is why a sign-in can't start.
type ssoProblem struct {
	status     int
	title, msg string
}

// beginSSO starts a sign-in that ends at back: its cookie is set, and
// authURL is where the browser goes.
func (s *Server) beginSSO(w http.ResponseWriter, r *http.Request, back string) (authURL string, bad *ssoProblem) {
	ip, now := clientIP(r), time.Now()
	if s.badLinks.held(ip, now) || s.ssoStarts.held(ip, now) {
		return "", &ssoProblem{http.StatusTooManyRequests, "Too many sign-ins", "Too many sign-ins, or bad links, from your address: wait a minute and try again."}
	}
	s.ssoStarts.add(ip, now)
	state, authURL, err := s.SSO.Begin(r.Context(), back)
	if err != nil {
		if s.Verbose {
			log.Printf("single sign-on: %v", err)
		}
		return "", &ssoProblem{http.StatusBadGateway, "Single sign-on isn't working", "Single sign-on isn't working right now: " + err.Error() + ". Tell the person running local-athena."}
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: state, Path: "/sso/", MaxAge: int(sso.LoginTimeout / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	return authURL, nil
}

// ssoCallback finishes a sign-in.
func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	ent := infoOf(r).entry
	if ent == nil {
		ent = &team.Entry{}
	}
	ip := clientIP(r)
	// The cookie is for this sign-in only.
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: "", Path: "/sso/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	refuse := func(status int, note, msg string) {
		s.badLinks.add(ip, time.Now())
		ent.Note = note
		ssoPage(w, status, "You're not signed in", msg)
	}
	if s.badLinks.held(ip, time.Now()) {
		ent.Note = "held off after too many bad links"
		ssoPage(w, http.StatusTooManyRequests, "Too many sign-ins", "Too many sign-ins, or bad links, from your address: wait a minute and try again.")
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		said := clip(e, 100)
		if d := q.Get("error_description"); d != "" {
			said += ": " + clip(d, 300)
		}
		refuse(http.StatusForbidden, "sign-in refused by the identity provider: "+said, "The identity provider didn't sign you in ("+said+").")
		return
	}
	cookie := ""
	if c, err := r.Cookie(ssoCookie); err == nil {
		cookie = c.Value
	}
	id, err := s.SSO.Finish(r.Context(), q.Get("state"), cookie, q.Get("code"))
	if err != nil {
		var se *sso.Error
		if errors.As(err, &se) {
			refuse(http.StatusForbidden, "sign-in failed: "+err.Error(), sentenceOf(err.Error()))
			return
		}
		if s.Verbose {
			// The provider's answer may be in it: one line, so it can't
			// forge lines of its own.
			log.Printf("single sign-on: %s", strings.NewReplacer("\n", " ", "\r", " ").Replace(clip(err.Error(), 500)))
		}
		refuse(http.StatusBadGateway, "sign-in failed: "+err.Error(), "The sign-in didn't work: "+err.Error()+". Try again; if it keeps failing, tell the person running local-athena.")
		return
	}
	p, ok := s.Team.ByEmail(id.Email)
	if !ok {
		refuse(http.StatusForbidden, "sign-in as "+id.Email+": not on the team",
			id.Email+" isn't on the team list, or was revoked. Ask the person running local-athena to add you with this address.")
		return
	}
	p, err = s.Team.SignedIn(p.Name, p.Email, id.Subject)
	switch {
	case errors.Is(err, team.ErrOtherAccount):
		refuse(http.StatusForbidden, "sign-in as "+id.Email+" from another account ("+id.Subject+") than the one that signed in as it before",
			"Another account signed in as "+id.Email+" before this one. If the address is now yours, ask the person running local-athena to set it again (local-athena team email NAME ADDRESS).")
		return
	case err != nil:
		refuse(http.StatusForbidden, "sign-in as "+id.Email+": "+err.Error(), id.Email+" can't sign in: "+err.Error()+".")
		return
	}
	tok := s.sessions().Start(sso.Session{Name: p.Name, Email: p.Email, Subject: id.Subject})
	ent.Who, ent.Note = p.Name, "signed in as "+p.Email
	// The token goes after #, which browsers don't send on: the page takes
	// it from there, as it does a link's. What follows it is where the page
	// opens.
	to := "/#token=" + tok
	if back := cleanBack(id.Back); back != "" {
		to += "&" + back[1:]
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// signOut ends the caller's session.
func (s *Server) signOut(r *http.Request) (any, error) {
	if !callerOf(r).SignedIn {
		return nil, badRequest("you are not signed in: your link stays yours until the person running local-athena revokes it")
	}
	s.sessions().End(r.Header.Get(TokenHeader))
	return map[string]bool{"signed_out": true}, nil
}

// ssoPage answers a sign-in with a page of its own, saying what happened.
func ssoPage(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>local-athena: %s</title><link rel="icon" href="/favicon.svg"><link rel="stylesheet" href="/style.css"></head>
<body class="sso-page"><main><h1>%s</h1><p>%s</p><p><a class="btn" href="/sso/login">Sign in</a></p></main></body></html>
`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg))
}

// clip is s cut to n characters, with no control characters.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n]) + "…"
	}
	return s
}

// sentenceOf is msg with a capital letter and a full stop.
func sentenceOf(msg string) string {
	if msg == "" {
		return msg
	}
	r := []rune(msg)
	s := strings.ToUpper(string(r[0])) + string(r[1:])
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
