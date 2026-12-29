package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/team"
)

// Team mode (--team): the UI is also served on a second address, over
// HTTPS only, to the people on the team list, each with a link of their
// own and the rights they were given. On that address:
//
//   - only a teammate's link works: the owner's (the per-run token) is
//     refused, and so is a teammate's link on the owner's address;
//   - everyone can see the dashboards, boards, traces, saved queries and the
//     reports kept for alerts;
//     running their own SQL (read-only SQL only: one SELECT, safe
//     functions), adding timeline notes, saving queries for everyone and
//     whois lookups and AbuseIPDB checks (which send an address to its
//     registry, or to AbuseIPDB) are rights
//     given person by person; reloading the logs, asking
//     Claude and managing the team are the owner's alone;
//   - a teammate's running queries are theirs: the IDs they pick are kept
//     apart from everyone else's, so one can't watch or stop another's;
//   - every API request is written to the access log (who, from where,
//     what, the SQL they ran), and so is every refused link; an address
//     that sends many bad links is held off for a minute;
//   - /metrics is not served.

// need is what a request needs of whoever sends it.
type need int

const (
	anyone     need = iota // everyone with a working link: the dashboards and the like
	canSQL                 // their own SQL, and its downloads
	canNotes               // timeline notes
	canQueries             // saved queries for everyone
	canWhois               // whois lookups and AbuseIPDB checks, which send an address out
	ownerOnly              // the person running local-athena
)

// caller is whoever sent a request: the owner, or someone on the team.
type caller struct {
	Owner  bool
	Person team.Person
	// SignedIn: they signed in with single sign-on, not a link.
	SignedIn bool
}

// author is the caller as the author of a note or a saved query: "" for
// the owner.
func (c caller) author() string {
	if c.Owner {
		return ""
	}
	return c.Person.Name
}

// reqInfo travels with a request in its context.
type reqInfo struct {
	team  bool        // it came in on the team address
	entry *team.Entry // its line in the access log (team address only)
	who   *caller     // set once its link is checked
}

type reqKey struct{}

// infoOf is what travels with r. A request that came in some other way
// (none should) counts as one on the owner's address.
func infoOf(r *http.Request) *reqInfo {
	if ri, ok := r.Context().Value(reqKey{}).(*reqInfo); ok {
		return ri
	}
	return &reqInfo{}
}

// callerOf is who sent r; it is only called once api has checked.
func callerOf(r *http.Request) caller {
	if c := infoOf(r).who; c != nil {
		return *c
	}
	return caller{}
}

const (
	teamTokenMessage = "missing, bad or revoked link: open the link you were given (it ends in #token=…), or ask the person running local-athena for a new one"
	// With single sign-on, the page offers to sign in.
	teamSignInMessage  = "sign in to see this. Or, if you were given a link (it ends in #token=…), open it"
	signInEndedMessage = "your sign-in has ended (they last twelve hours, end when local-athena restarts, and end when the team list changes for you): sign in again"
)

// identify checks the token a request came with, for the address it came
// in on.
func (s *Server) identify(r *http.Request, token string) (caller, error) {
	ri := infoOf(r)
	if !ri.team {
		if s.tokenOK(token) {
			c := caller{Owner: true}
			ri.who = &c
			return c, nil
		}
		if s.Team != nil {
			if p, ok := s.Team.Lookup(token); ok {
				return caller{}, &apiError{http.StatusForbidden,
					fmt.Sprintf("this is %s's team link: it works on the team address (%s), not on this one", p.Name, s.TeamURL()), "token"}
			}
		}
		return caller{}, &apiError{http.StatusForbidden, s.tokenMessage(), "token"}
	}
	ip := clientIP(r)
	if s.badLinks.held(ip, time.Now()) {
		ri.entry.Note = "held off after too many bad links"
		return caller{}, &apiError{http.StatusTooManyRequests, "too many requests with a bad link from your address: wait a minute and open the link you were given", "token"}
	}
	if s.Team != nil {
		if p, ok := s.Team.Lookup(token); ok {
			c := caller{Person: p}
			ri.who, ri.entry.Who = &c, p.Name
			return c, nil
		}
		if c, ok, ended := s.sessionCaller(token); ok {
			ri.who, ri.entry.Who = &c, c.Person.Name
			return c, nil
		} else if ended {
			// Not a guess: it was a session, which ran out or which the
			// team list no longer backs.
			ri.entry.Note = "sign-in ended"
			return caller{}, &apiError{http.StatusForbidden, signInEndedMessage, "sso"}
		}
	}
	// No token isn't a guess (a page opened before signing in asks with
	// none), so only a wrong one counts towards holding the address off.
	if token != "" {
		s.badLinks.add(ip, time.Now())
	}
	if s.tokenOK(token) {
		ri.entry.Note = "the owner's link, on the team address"
		return caller{}, &apiError{http.StatusForbidden,
			"this is the link of the person running local-athena, which works only on their own computer; ask them for a team link of your own", "token"}
	}
	if token == "" {
		ri.entry.Note = "no link"
	} else {
		ri.entry.Note = "bad link"
	}
	if s.SSO != nil {
		return caller{}, &apiError{http.StatusForbidden, teamSignInMessage, "sso"}
	}
	return caller{}, &apiError{http.StatusForbidden, teamTokenMessage, "token"}
}

// allow reports why c may not do what n says, or nil.
func allow(c caller, n need) error {
	if c.Owner || n == anyone {
		return nil
	}
	refuse := func(what string) error {
		return &apiError{http.StatusForbidden, "your link doesn't allow " + what + "; the person running local-athena can change that", "forbidden"}
	}
	switch n {
	case canSQL:
		if c.Person.Has(team.SQL) {
			return nil
		}
		return refuse("running your own SQL")
	case canNotes:
		if c.Person.Has(team.Notes) {
			return nil
		}
		return refuse("adding timeline notes")
	case canQueries:
		if c.Person.Has(team.Queries) {
			return nil
		}
		return refuse("saving queries")
	case canWhois:
		if c.Person.Has(team.Whois) {
			return nil
		}
		return refuse("whois lookups and AbuseIPDB checks")
	}
	return &apiError{http.StatusForbidden, "only the person running local-athena can do that", "forbidden"}
}

// clientIP is the address a request came from (not a header: there is no
// proxy in front that could be trusted to set one).
func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// scopeID keeps a teammate's query IDs apart from everyone else's: theirs
// are prefixed with who they are, so Progress and Cancel find only their
// own.
func scopeID(c caller, id string) string {
	if c.Owner || id == "" {
		return id
	}
	return "team:" + strings.ToLower(c.Person.Name) + ":" + id
}

// badLinks counts requests with a bad link, by address, a minute at a
// time; an address over maxBadLinks is held off until its minute is up.
type badLinkCounter struct {
	mu  sync.Mutex
	ips map[string]*badLinkCount
}

type badLinkCount struct {
	start time.Time
	n     int
}

const maxBadLinks = 20

func (b *badLinkCounter) held(ip string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.ips[ip]
	return c != nil && now.Sub(c.start) < time.Minute && c.n >= maxBadLinks
}

func (b *badLinkCounter) add(ip string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ips == nil {
		b.ips = map[string]*badLinkCount{}
	}
	if len(b.ips) > 10000 {
		for k, c := range b.ips {
			if now.Sub(c.start) >= time.Minute {
				delete(b.ips, k)
			}
		}
	}
	c := b.ips[ip]
	if c == nil || now.Sub(c.start) >= time.Minute {
		c = &badLinkCount{start: now}
		b.ips[ip] = c
	}
	c.n++
}

// maxTeamQueries is how many queries of their own a teammate can have
// running at once, and teamQueryTimeout how long each may run.
const (
	maxTeamQueries   = 2
	teamQueryTimeout = 10 * time.Minute
)

// startQuery counts one of c's queries as running, or says why it may not
// start; done ends it.
func (s *Server) startQuery(c caller) (done func(), err error) {
	if c.Owner {
		return func() {}, nil
	}
	k := strings.ToLower(c.Person.Name)
	s.teamMu.Lock()
	defer s.teamMu.Unlock()
	if s.teamRunning == nil {
		s.teamRunning = map[string]int{}
	}
	if s.teamRunning[k] >= maxTeamQueries {
		return nil, &apiError{http.StatusTooManyRequests, fmt.Sprintf("you have %d queries running already: wait for one to finish, or stop it", maxTeamQueries), "busy"}
	}
	s.teamRunning[k]++
	return func() {
		s.teamMu.Lock()
		s.teamRunning[k]--
		if s.teamRunning[k] <= 0 {
			delete(s.teamRunning, k)
		}
		s.teamMu.Unlock()
	}, nil
}

// teamContext bounds a teammate's query; the owner's run as long as they
// take.
func teamContext(ctx context.Context, c caller) (context.Context, context.CancelFunc) {
	if c.Owner {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, teamQueryTimeout)
}

// logSQL puts sql on the request's line in the access log.
func logSQL(r *http.Request, sql string) {
	if e := infoOf(r).entry; e != nil {
		e.SQL = sql
	}
}

// ListenTeam binds the team address, addr (host:port, or :port for every
// address), serving cert over HTTPS only.
func (s *Server) ListenTeam(addr string, cert *team.Cert) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--team takes an address such as :8643 or 192.168.1.20:8643: %w", err)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("--team %s: the port is not a number", addr)
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot listen on the team address: %w", err)
	}
	s.teamListener, s.teamCert, s.teamHost = l, cert, strings.ToLower(strings.Trim(host, "[]"))
	return nil
}

// TeamURL is the address teammates open (with their token after #token=),
// or "" without team mode: TeamAddress, or else, on every address, this
// computer's first private network address.
func (s *Server) TeamURL() string {
	if s.teamListener == nil {
		return ""
	}
	if s.TeamAddress != "" {
		return s.TeamAddress
	}
	return teamURL(s.teamHost, strconv.Itoa(s.teamListener.Addr().(*net.TCPAddr).Port))
}

// TeamAddressURL is what TeamURL will be once it listens on addr, or ""
// if that can't be said yet (port 0, any free one).
func TeamAddressURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if n, aerr := strconv.Atoi(port); err != nil || aerr != nil || n <= 0 {
		return ""
	}
	return teamURL(strings.ToLower(strings.Trim(host, "[]")), port)
}

func teamURL(host, port string) string {
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = team.LANAddress()
		if host == "" {
			host = "localhost"
		}
	}
	return "https://" + net.JoinHostPort(host, port) + "/"
}

// TeamLink is a teammate's link, made of the team address and their token.
func (s *Server) TeamLink(token string) string {
	return TeamLink(s.TeamURL(), token)
}

// TeamLink is the link to base (the team address) with token.
func TeamLink(base, token string) string {
	if base == "" {
		return "#token=" + token
	}
	return base + "#token=" + token
}

// TeamHandler is the team address's routes: the owner's, less /metrics,
// each request checked against the team list and written to the access
// log.
func (s *Server) TeamHandler() http.Handler {
	mux := s.mux(false)
	return s.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ent := &team.Entry{Time: started.UTC(), IP: clientIP(r), Method: r.Method, Path: r.URL.Path}
		ri := &reqInfo{team: true, entry: ent}
		sw := &statusWriter{ResponseWriter: w}
		mux.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), reqKey{}, ri)))
		if !strings.HasPrefix(r.URL.Path, "/api/") && !(s.SSO != nil && r.URL.Path == "/sso/callback") {
			return
		}
		ent.Status, ent.MS = sw.code(), time.Since(started).Milliseconds()
		// The page asks for these every few seconds; the log keeps only
		// the ones that were refused.
		if ent.Status < 400 && r.Method == http.MethodGet && (r.URL.Path == "/api/progress" || r.URL.Path == "/api/status") {
			return
		}
		s.TeamLog.Write(*ent)
	}))
}

// statusWriter notes the status a handler answers with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

// serveTeam serves the team address until ctx is done.
func (s *Server) serveTeam(ctx context.Context) error {
	s.teamHTTP = &http.Server{
		Handler:           s.TeamHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{s.teamCert.TLS},
		},
	}
	if !s.Verbose {
		// A browser that hasn't accepted the certificate yet, or a plain
		// HTTP request to this port, is not worth a line each time.
		s.teamHTTP.ErrorLog = log.New(io.Discard, "", 0)
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.teamHTTP.Shutdown(sctx)
	}()
	err := s.teamHTTP.ServeTLS(s.teamListener, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// teamPerson is a person as the owner's Team dialog shows them.
type teamPerson struct {
	Name     string    `json:"name"`
	Can      []string  `json:"can"`
	Email    string    `json:"email,omitempty"` // they sign in as this
	Active   bool      `json:"active"`
	Added    time.Time `json:"added"`
	Linked   time.Time `json:"linked"`
	Revoked  time.Time `json:"revoked,omitzero"`
	LastSeen time.Time `json:"last_seen,omitzero"`
}

func showPerson(p team.Person, seen map[string]time.Time) teamPerson {
	return teamPerson{Name: p.Name, Can: p.Can, Email: p.Email, Active: p.Active(), Added: p.Added, Linked: p.Linked,
		Revoked: p.Revoked, LastSeen: seen[strings.ToLower(p.Name)]}
}

func (s *Server) teamOff() error {
	return &apiError{http.StatusNotFound, "team mode is off: start local-athena with --team :8643 (say) to share the UI", "team_off"}
}

// teamInfo is the owner's Team dialog: the address, the certificate, and
// everyone on the list.
func (s *Server) teamInfo(r *http.Request) (any, error) {
	if s.Team == nil || s.teamListener == nil {
		return nil, s.teamOff()
	}
	people, err := s.Team.People()
	if err != nil {
		return nil, err
	}
	seen := s.TeamLog.LastSeen()
	out := struct {
		URL         string       `json:"url"`
		Fingerprint string       `json:"fingerprint"`
		SelfSigned  bool         `json:"self_signed"`
		NotAfter    time.Time    `json:"not_after"`
		Rights      []string     `json:"rights"`
		People      []teamPerson `json:"people"`
		// SSO: single sign-on is on, with this provider.
		SSO *ssoInfo `json:"sso,omitempty"`
	}{URL: s.TeamURL(), Fingerprint: s.teamCert.Fingerprint, SelfSigned: s.teamCert.SelfSigned,
		NotAfter: s.teamCert.NotAfter, Rights: team.Rights, People: []teamPerson{}}
	if s.SSO != nil {
		out.SSO = &ssoInfo{Issuer: s.SSO.Issuer(), RedirectURL: s.SSO.RedirectURL(), Signins: s.sessions().Count()}
	}
	for _, p := range people {
		out.People = append(out.People, showPerson(p, seen))
	}
	return out, nil
}

// ssoInfo is single sign-on, as the owner's Team dialog shows it.
type ssoInfo struct {
	Issuer      string `json:"issuer"`
	RedirectURL string `json:"redirect_url"`
	Signins     int    `json:"signed_in"` // sessions open
}

// teamChange adds someone ({"action":"add","name":…,"can":[…]}, and
// "email" for someone who signs in), gives them a new link ("link"),
// changes their rights ("rights") or address ("email": "" gives them a
// link instead) or revokes them ("revoke"). A link comes back once.
func (s *Server) teamChange(r *http.Request) (any, error) {
	if s.Team == nil || s.teamListener == nil {
		return nil, s.teamOff()
	}
	var req struct {
		Action string   `json:"action"`
		Name   string   `json:"name"`
		Can    []string `json:"can"`
		Email  string   `json:"email"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	var p team.Person
	var token string
	var err error
	if s.SSO == nil && strings.TrimSpace(req.Email) != "" && (req.Action == "add" || req.Action == "email") {
		return nil, badRequest("single sign-on is off, so no one could sign in as an address: start local-athena with --sso-issuer and the rest (see the README's Single sign-on), or make them a link")
	}
	switch req.Action {
	case "add":
		p, token, err = s.Team.Add(req.Name, req.Can, req.Email)
	case "link":
		p, token, err = s.Team.NewLink(req.Name)
	case "rights":
		p, err = s.Team.SetRights(req.Name, req.Can)
	case "email":
		p, token, err = s.Team.SetEmail(req.Name, req.Email)
	case "revoke":
		p, err = s.Team.Revoke(req.Name)
	default:
		return nil, badRequest(`action must be "add", "link", "rights", "email" or "revoke"`)
	}
	if err == nil && (req.Action == "email" || req.Action == "revoke") {
		s.sessions().EndFor(p.Name)
	}
	switch {
	case errors.Is(err, team.ErrNotFound):
		return nil, &apiError{http.StatusNotFound, err.Error(), "not_found"}
	case errors.Is(err, team.ErrExists):
		return nil, &apiError{http.StatusConflict, err.Error() + `: give them a new link instead`, "exists"}
	case errors.Is(err, team.ErrEmailTaken):
		return nil, &apiError{http.StatusConflict, err.Error(), "exists"}
	case err != nil:
		return nil, badRequest(err.Error())
	}
	out := struct {
		Person teamPerson `json:"person"`
		Link   string     `json:"link,omitempty"`
	}{Person: showPerson(p, s.TeamLog.LastSeen())}
	if token != "" {
		out.Link = s.TeamLink(token)
	}
	return out, nil
}

// teamLog is the newest lines of the access log, newest first:
// ?n=200&who=NAME.
func (s *Server) teamLog(r *http.Request) (any, error) {
	if s.Team == nil {
		return nil, s.teamOff()
	}
	q := r.URL.Query()
	n, _ := strconv.Atoi(q.Get("n"))
	if n <= 0 || n > 2000 {
		n = 200
	}
	list, err := s.TeamLog.Read(n, q.Get("who"))
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	if list == nil {
		list = []team.Entry{}
	}
	return map[string]any{"entries": list}, nil
}

// teamHostAllowed reports whether host is the team address's own.
func (s *Server) teamHostAllowed(host string) bool {
	return s.teamListener != nil && s.teamHost != "" && host == s.teamHost
}
