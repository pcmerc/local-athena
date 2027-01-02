// Package server serves the query UI and a small JSON API over the engine.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/ask"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/iplookup"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sso"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/whois"
)

//go:embed static
var static embed.FS

const (
	maxBody  = 8 << 20
	maxLimit = 100000
	// TokenHeader carries the per-run token on API calls.
	TokenHeader = "X-Local-Athena-Token"
)

// Server is the HTTP front end.
type Server struct {
	Engine *engine.Engine
	// Token is the owner's link token as the server starts; SetToken
	// changes it while it runs.
	Token string
	// TokenKept: the token is kept from run to run (--keep-token), which
	// the message for a bad link says.
	TokenKept bool
	Verbose   bool
	// AllowedHosts are extra names the UI may be reached by (the Host
	// header), on top of localhost, IP addresses, the bind address and this
	// machine's hostname. "*" allows any name.
	AllowedHosts []string
	// Queries is the saved queries folder; nil turns saving off.
	Queries *queries.Store
	// MetricsToken, if set, serves /metrics to a scraper that sends it as
	// a bearer token (see metrics); Version is reported there.
	MetricsToken string
	Version      string
	// Asker, if set, turns questions into SQL with Claude (--ask).
	Asker *ask.Asker
	// Team, if set, is the team list (--team; see team.go), and TeamLog
	// its access log.
	Team    *team.Store
	TeamLog *team.Log
	// Whois looks up who holds a client's address, on request; nil turns
	// it off (--whois off).
	Whois *whois.Client
	// AbuseIPDB asks AbuseIPDB about a client's address, and sends the
	// owner's reports to it, on request; nil without an API key for it
	// (--abuseipdb-key).
	AbuseIPDB *abuseipdb.Client
	// Mailer sends the owner's abuse reports; nil without a mail server.
	// AbuseContact is who they are from (--abuse-contact); nil if it isn't
	// said.
	Mailer       *notify.Mailer
	AbuseContact *mail.Address
	abuseMail    abuseMail
	abuseList    abuseList
	// ParseKeep reads a --keep as the command line does (an age, a size,
	// or both), for the owner's Preview a --keep; nil turns it off.
	ParseKeep func(string) (age time.Duration, bytes int64, err error)
	// Reports, if set, is where the reports sent with alerts are kept, for
	// the page to list and open them (--alert-report-dir; see reports.go). ReportKeep is how long each stays there, 0 for good
	// (--alert-report-keep), and ReportRule, if set, the rule whose reports'
	// names end in slug, "" for none now.
	Reports    *kept.Store
	ReportKeep time.Duration
	ReportRule func(slug string) string
	// TeamAddress, if set, is where browsers reach the team address
	// (https://host:port/, --team-url), when this computer's own address
	// and the port it listens on don't say.
	TeamAddress string
	// SSO, if set, signs teammates in with an identity provider on the
	// team address (--sso-issuer; see sso.go).
	SSO *sso.Provider
	// PageKey, if set, has the page encrypt what it keeps in the browser
	// (--encrypt-cache; see pagekey.go): it gives the 32 bytes of the key,
	// the owner's for "" and else the teammate's of that name.
	PageKey func(who string) ([]byte, error)

	token    atomic.Pointer[string] // set by SetToken, in place of Token
	bindHost string
	http     *http.Server
	listener net.Listener

	teamListener net.Listener
	teamCert     *team.Cert
	teamHost     string
	teamHTTP     *http.Server
	badLinks     badLinkCounter
	teamMu       sync.Mutex
	teamRunning  map[string]int // queries running, by teammate
	ssoStarts    badLinkCounter // sign-ins started, by address
	ssoOnce      sync.Once
	ssoSessions  *sso.Sessions
	// savingQueries: a teammate's save or delete is checked against who
	// saved the query, then done, with nothing in between.
	savingQueries sync.Mutex
	// backtesting: a rule is being tested against the logs; one at a time,
	// since a test reads every minute of them.
	backtesting sync.Mutex
	// finding: the logs are being looked through for what to hide, as above.
	finding sync.Mutex
}

// New creates a server with a fresh random token.
func New(e *engine.Engine) *Server {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return &Server{Engine: e, Token: base64.RawURLEncoding.EncodeToString(b)}
}

func isLoopback(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	return false
}

// Listen binds host:port, or the next free port if it is taken (0 = any).
func (s *Server) Listen(host string, port int) error {
	s.bindHost = strings.ToLower(host)
	tries := 20
	if port == 0 {
		tries = 1
	}
	var last error
	for p := port; p < port+tries; p++ {
		l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p)))
		if err == nil {
			s.listener = l
			return nil
		}
		last = err
	}
	return fmt.Errorf("no free port in %d-%d: %w", port, port+tries-1, last)
}

// URL is where the UI is served. Without the token (see OpenURL) the page
// loads but cannot query anything.
func (s *Server) URL() string {
	addr := s.listener.Addr().(*net.TCPAddr)
	host := s.bindHost
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(addr.Port)) + "/"
}

// OpenURL is the link to open the UI with: URL plus the token, after the
// "#" so that it never reaches a server, a log or a Referer header. The
// page takes it from there and removes it from the address bar.
func (s *Server) OpenURL() string { return s.URL() + "#token=" + s.currentToken() }

// SetToken makes t the owner's token from now on: the one before it stops
// working at once.
func (s *Server) SetToken(t string) { s.token.Store(&t) }

func (s *Server) currentToken() string {
	if t := s.token.Load(); t != nil {
		return *t
	}
	return s.Token
}

// Serve handles requests until ctx is done, on the team address too if
// there is one.
func (s *Server) Serve(ctx context.Context) error {
	if s.teamListener == nil {
		return s.serve(ctx)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- s.serve(ctx) }()
	go func() { errs <- s.serveTeam(ctx) }()
	err := <-errs
	cancel()
	if err2 := <-errs; err == nil {
		err = err2
	}
	return err
}

func (s *Server) serve(ctx context.Context) error {
	s.http = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// Reading a request (an export form included) takes seconds; this
		// stops a client that trickles one in from holding a connection.
		// It covers reading only: long queries and downloads are unaffected.
		ReadTimeout: 2 * time.Minute,
		IdleTimeout: 2 * time.Minute,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.http.Shutdown(sctx)
	}()
	err := s.http.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler returns the HTTP routes of the owner's address.
func (s *Server) Handler() http.Handler {
	mux := s.mux(true)
	return s.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reqKey{}, &reqInfo{})))
	}))
}

// mux is the routes, each with what it needs of the caller (see team.go);
// /metrics and the team's management only on the owner's address.
func (s *Server) mux(owner bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /index.html", s.index)
	mux.HandleFunc("GET /app.js", s.asset("static/app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /boot.js", s.asset("static/boot.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /style.css", s.asset("static/style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /favicon.svg", s.asset("static/favicon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /world.json", s.asset("static/world.json", "application/json"))
	mux.HandleFunc("GET /api/info", s.api(anyone, s.info))
	mux.HandleFunc("GET /api/page-key", s.api(anyone, s.pageKey))
	mux.HandleFunc("GET /api/schema", s.api(anyone, s.schema))
	mux.HandleFunc("GET /api/progress", s.api(canSQL, s.progress))
	mux.HandleFunc("GET /api/status", s.api(anyone, s.status))
	mux.HandleFunc("POST /api/query", s.api(canSQL, s.query))
	mux.HandleFunc("POST /api/cancel", s.api(canSQL, s.cancel))
	mux.HandleFunc("POST /api/reload", s.api(ownerOnly, s.reload))
	mux.HandleFunc("POST /api/dashboard", s.api(anyone, s.dashboard))
	mux.HandleFunc("POST /api/dashboard/stream", s.dashboardStream)
	mux.HandleFunc("POST /api/panels", s.api(anyone, s.panels))
	mux.HandleFunc("POST /api/cost", s.api(anyone, s.cost))
	mux.HandleFunc("POST /api/blocklist", s.api(anyone, s.blocklist))
	mux.HandleFunc("POST /api/unblock", s.api(anyone, s.unblock))
	mux.HandleFunc("POST /api/blockcheck", s.api(anyone, s.blockCheck))
	mux.HandleFunc("GET /api/blocklist/kept", s.api(anyone, s.blockKept))
	mux.HandleFunc("POST /api/blocklist/keep", s.api(ownerOnly, s.blockKeep))
	mux.HandleFunc("POST /api/blocklist/forget", s.api(ownerOnly, s.blockForget))
	mux.HandleFunc("POST /api/botrule", s.api(anyone, s.botRule))
	mux.HandleFunc("POST /api/countryrule", s.api(anyone, s.countryRule))
	mux.HandleFunc("POST /api/ratelimit", s.api(anyone, s.rateLimit))
	mux.HandleFunc("POST /api/ratecheck", s.api(anyone, s.rateCheck))
	mux.HandleFunc("POST /api/allowlist", s.api(ownerOnly, s.allowlistAdd))
	mux.HandleFunc("POST /api/allowlist/review", s.api(ownerOnly, s.allowlistReview))
	mux.HandleFunc("POST /api/allowlist/remove", s.api(ownerOnly, s.allowlistRemove))
	// And the IP sets in AWS that are to say the same as it.
	mux.HandleFunc("POST /api/allowlist/compare", s.api(ownerOnly, s.allowlistCompare))
	mux.HandleFunc("GET /api/allowlist/known", s.api(ownerOnly, s.allowlistKnown))
	mux.HandleFunc("POST /api/allowlist/known/keep", s.api(ownerOnly, s.allowlistKnownKeep))
	mux.HandleFunc("POST /api/allowlist/known/forget", s.api(ownerOnly, s.allowlistKnownForget))
	// Which paths are hidden: the patterns can say what they hide.
	mux.HandleFunc("POST /api/hidden-paths", s.api(ownerOnly, s.hiddenPaths))
	mux.HandleFunc("POST /api/hidden-paths/preview", s.api(ownerOnly, s.hiddenPathsPreview))
	mux.HandleFunc("POST /api/hidden-paths/find", s.api(ownerOnly, s.hiddenPathsFind))
	mux.HandleFunc("POST /api/hidden-paths/add", s.api(ownerOnly, s.hiddenPathsAdd))
	mux.HandleFunc("POST /api/hidden-paths/change", s.api(ownerOnly, s.hiddenPathsChange))
	mux.HandleFunc("POST /api/hidden-paths/remove", s.api(ownerOnly, s.hiddenPathsRemove))
	// A silence quiets everyone's alerts: the owner's call.
	mux.HandleFunc("POST /api/silences", s.api(ownerOnly, s.silenceAdd))
	mux.HandleFunc("POST /api/silences/end", s.api(ownerOnly, s.silenceEnd))
	// So does closing a finding: it is out of the alerts too.
	mux.HandleFunc("POST /api/findings/pick", s.api(ownerOnly, s.findingPick))
	mux.HandleFunc("POST /api/findings/close", s.api(ownerOnly, s.findingClose))
	mux.HandleFunc("POST /api/findings/reopen", s.api(ownerOnly, s.findingReopen))
	// What a --keep would delete: the owner's, as setting one is.
	mux.HandleFunc("POST /api/keep/preview", s.api(ownerOnly, s.keepPreview))
	mux.HandleFunc("POST /api/deploy-compare", s.api(anyone, s.deployCompare))
	mux.HandleFunc("POST /api/explain", s.api(anyone, s.explain))
	mux.HandleFunc("POST /api/routes/suggest", s.api(anyone, s.suggestRoutes))
	mux.HandleFunc("POST /api/trace", s.api(anyone, s.trace))
	mux.HandleFunc("POST /api/client", s.api(anyone, s.client))
	mux.HandleFunc("POST /api/user", s.api(anyone, s.user))
	// A search for a record finds what --hide-paths hides too, for whoever
	// has its path: the owner's.
	mux.HandleFunc("POST /api/opened", s.api(ownerOnly, s.recordOpened))
	mux.HandleFunc("POST /api/user-opened", s.api(ownerOnly, s.userOpened))
	mux.HandleFunc("GET /api/watched", s.api(ownerOnly, s.watched))
	mux.HandleFunc("POST /api/watched/add", s.api(ownerOnly, s.watchedAdd))
	mux.HandleFunc("POST /api/watched/remove", s.api(ownerOnly, s.watchedRemove))
	mux.HandleFunc("POST /api/map", s.api(anyone, s.clientMap))
	mux.HandleFunc("POST /api/digest", s.api(anyone, s.digest))
	mux.HandleFunc("POST /api/whois", s.api(canWhois, s.whoisLookup))
	mux.HandleFunc("POST /api/abuseipdb", s.api(canWhois, s.abuseLookup))
	mux.HandleFunc("POST /api/abuse/draft", s.api(canWhois, s.abuseDraft))
	mux.HandleFunc("POST /api/abuse/near", s.api(canWhois, s.abuseNear))
	mux.HandleFunc("POST /api/abuse/sent", s.api(canWhois, s.abuseSent))
	mux.HandleFunc("POST /api/abuse/blocklist", s.api(canWhois, s.abuseBlocklist))
	mux.HandleFunc("POST /api/abuse/file", s.api(canWhois, s.abuseFile))
	mux.HandleFunc("POST /api/abuse/note", s.api(canNotes, s.abuseNote))
	// It goes out in the owner's name.
	mux.HandleFunc("POST /api/abuse/send", s.api(ownerOnly, s.abuseSend))
	mux.HandleFunc("POST /api/abuse/abuseipdb", s.api(ownerOnly, s.abuseListSend))
	mux.HandleFunc("POST /api/curl", s.api(anyone, s.curl))
	mux.HandleFunc("POST /api/redact", s.api(anyone, s.redact))
	// A replay script holds a range's paths and user agents in bulk: as SQL
	// would, so it takes the right to run SQL.
	mux.HandleFunc("POST /api/replay", s.api(canSQL, s.replay))
	mux.HandleFunc("POST /api/ask", s.api(ownerOnly, s.ask))
	mux.HandleFunc("POST /api/events", s.api(canNotes, s.events))
	mux.HandleFunc("POST /api/backtest", s.api(anyone, s.backtest))
	mux.HandleFunc("POST /api/export", s.export)
	mux.HandleFunc("GET /api/reports", s.api(anyone, s.reportList))
	mux.HandleFunc("GET /api/reports/{name}", s.api(anyone, s.reportInfo))
	mux.HandleFunc("POST /api/reports/{name}", s.reportFile)
	// The links in everyone's messages stop working with it: the owner's call.
	mux.HandleFunc("DELETE /api/reports/{name}", s.api(ownerOnly, s.reportDelete))
	mux.HandleFunc("GET /api/queries", s.api(anyone, s.listQueries))
	mux.HandleFunc("GET /api/queries/{name}", s.api(anyone, s.getQuery))
	mux.HandleFunc("PUT /api/queries/{name}", s.api(canQueries, s.saveQuery))
	mux.HandleFunc("DELETE /api/queries/{name}", s.api(canQueries, s.deleteQuery))
	if !owner && s.SSO != nil {
		mux.HandleFunc("GET /sso/login", s.ssoLogin)
		mux.HandleFunc("POST /sso/login", s.ssoLoginBack)
		mux.HandleFunc("GET /sso/callback", s.ssoCallback)
		mux.HandleFunc("POST /api/signout", s.api(anyone, s.signOut))
	}
	if owner {
		mux.HandleFunc("GET /api/team", s.api(ownerOnly, s.teamInfo))
		mux.HandleFunc("POST /api/team", s.api(ownerOnly, s.teamChange))
		mux.HandleFunc("GET /api/team/log", s.api(ownerOnly, s.teamLog))
		mux.HandleFunc("GET /metrics", s.metrics)
	}
	return mux
}

// hostAllowed reports whether a request's Host header names this server.
//
// This stops DNS rebinding: a site that points its own name at 127.0.0.1
// (or at a published container port) could otherwise script the page and
// the API as if it were the same site. Such an attack always uses a DNS
// name, so IP addresses are safe to accept; other names must be localhost,
// the bind address, this machine's hostname or one given in AllowedHosts.
// The check applies whatever address we listen on.
func (s *Server) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return false
	}
	if isLoopback(host) || net.ParseIP(host) != nil || host == s.bindHost || s.teamHostAllowed(host) {
		return true
	}
	if hn, err := os.Hostname(); err == nil {
		hn = strings.ToLower(hn)
		if host == hn || host == hn+".local" {
			return true
		}
	}
	for _, a := range s.AllowedHosts {
		a = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".")
		if a == "*" || a == host {
			return true
		}
	}
	return false
}

// guard blocks DNS rebinding (see hostAllowed) and sets safe headers.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Verbose {
			// Quoted: the path is the client's, and may hold newlines or
			// terminal escape sequences.
			log.Printf("%s %q", r.Method, r.URL.Path)
		}
		if !s.hostAllowed(r.Host) {
			name := r.Host
			if h, _, err := net.SplitHostPort(name); err == nil {
				name = h
			}
			writeError(w, http.StatusForbidden,
				fmt.Sprintf("this server does not answer to the name %q; to allow it, restart local-athena with --allow-host %s", name, name), "error")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Other sites can neither keep a handle on a window of the UI
		// they opened nor embed its responses.
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.PageKey != nil {
			w.Header().Set(keepHeader, "sealed")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(t string) bool {
	cur := s.currentToken()
	return t != "" && cur != "" && subtle.ConstantTimeCompare([]byte(t), []byte(cur)) == 1
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	b, err := static.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if s.PageKey != nil {
		b = marked(b)
	}
	// The page holds no token: anyone who can reach the port can load it.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Write(b)
}

func (s *Server) asset(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := static.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Write(b)
	}
}

// tokenMessage is what a page with a missing or bad owner's link is told.
func (s *Server) tokenMessage() string {
	if s.TokenKept {
		return "missing or bad token: open the link local-athena printed (it ends in #token=…). With --keep-token it stays the same from run to run, until local-athena token reset makes a new one"
	}
	return "missing or bad token: open the link local-athena printed when it started (it ends in #token=…). It makes a new one each time it starts; with --keep-token it keeps one from run to run"
}

type apiError struct {
	status int
	msg    string
	kind   string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(msg string) error { return &apiError{http.StatusBadRequest, msg, "error"} }

// api answers with fn's result as JSON, once the caller's link is checked
// and allows what n says.
func (s *Server) api(n need, fn func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.check(r, r.Header.Get(TokenHeader), n); err != nil {
			writeErr(w, err)
			return
		}
		out, err := fn(r)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// check checks the link a request came with (token), and that it allows
// what n says.
func (s *Server) check(r *http.Request, token string, n need) error {
	c, err := s.identify(r, token)
	if err != nil {
		return err
	}
	return allow(c, n)
}

// writeErr answers with err, as errorReply puts it.
func writeErr(w http.ResponseWriter, err error) {
	status, msg, kind := errorReply(err)
	writeError(w, status, msg, kind)
}

// errorReply is err as an API's reply: its status, message and kind.
func errorReply(err error) (status int, msg, kind string) {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		return ae.status, ae.msg, ae.kind
	case errors.Is(err, engine.ErrCancelled):
		return http.StatusBadRequest, "Query cancelled", "cancelled"
	case errors.Is(err, engine.ErrUnknownLabel):
		return http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), engine.ErrUnknownLabel.Error()+": "), "unknown_label"
	case errors.Is(err, engine.ErrExplainRange):
		return http.StatusBadRequest, strings.TrimPrefix(err.Error(), engine.ErrExplainRange.Error()+": "), "explain_range"
	case errors.Is(err, engine.ErrNoRedact):
		return http.StatusServiceUnavailable, "Redacted copies are off: " + err.Error() + ".", "no_redact"
	case errors.Is(err, engine.ErrNotSelect), errors.Is(err, engine.ErrNotAllowed):
		return http.StatusBadRequest, "Your team link runs read-only SQL: " + err.Error() + ".", "read_only"
	}
	return http.StatusBadRequest, err.Error(), "sql"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg, kind string) {
	writeJSON(w, status, map[string]string{"error": msg, "kind": kind})
}

func decode(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return badRequest(err.Error())
	}
	if len(body) > maxBody {
		return &apiError{http.StatusRequestEntityTooLarge, "request too large", "error"}
	}
	if len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return badRequest("bad JSON: " + err.Error())
	}
	return nil
}

func (s *Server) info(r *http.Request) (any, error) {
	type askInfo struct {
		Model string `json:"model"`
	}
	type meInfo struct {
		Name string   `json:"name"`
		Can  []string `json:"can"`
		// Email: they signed in, as this address (not with a link).
		Email string `json:"email,omitempty"`
	}
	type teamInfo struct {
		URL         string `json:"url"`
		Fingerprint string `json:"fingerprint"`
	}
	v := struct {
		engine.Info
		Ask *askInfo `json:"ask,omitempty"` // nil unless --ask
		// Redact: reports, downloads, links and curl commands can be
		// redacted (the key is there).
		Redact bool `json:"redact"`
		// Me: who a teammate is and what they can do; nil for the owner.
		Me *meInfo `json:"me,omitempty"`
		// Team: the team address, for the owner, in team mode.
		Team *teamInfo `json:"team,omitempty"`
		// Allowlist: there is one (nil when it is off).
		Allowlist *allowInfo `json:"allowlist,omitempty"`
		// HidePaths: some paths are hidden, or the caller can hide some.
		HidePaths *hideInfo `json:"hide_paths,omitempty"`
		// Whois: lookups are on (--whois), whether or not this caller may.
		Whois bool `json:"whois"`
		// AbuseIPDB: as whois, for checks there (--abuseipdb-key).
		AbuseIPDB bool `json:"abuseipdb"`
		// KeepPreview: this caller may preview a --keep.
		KeepPreview bool `json:"keep_preview"`
		// Reports: reports sent with alerts are kept, and can be listed.
		Reports bool `json:"reports"`
	}{Info: s.Engine.Info(), Redact: s.Engine.Redactor() != nil, Whois: s.Whois != nil, AbuseIPDB: s.AbuseIPDB != nil, Reports: s.Reports != nil}
	c := callerOf(r)
	v.KeepPreview = c.Owner && s.ParseKeep != nil && !v.Lazy
	if s.allowFile() != nil {
		v.Allowlist = &allowInfo{}
		if c.Owner {
			v.Allowlist.File, v.Allowlist.CanAdd = s.allowFile().Path(), true
		}
	}
	v.HidePaths = s.hideInfo(c.Owner)
	if s.Asker != nil && c.Owner {
		v.Ask = &askInfo{Model: s.Asker.Model()}
	}
	if !c.Owner {
		// Where things are kept on this computer is no one else's business.
		v.DBPath, v.Stats.HideProblem = "", ""
		v.Me = &meInfo{Name: c.Person.Name, Can: c.Person.Can}
		if c.SignedIn {
			v.Me.Email = c.Person.Email
		}
	} else if s.teamListener != nil {
		v.Team = &teamInfo{URL: s.TeamURL(), Fingerprint: s.teamCert.Fingerprint}
	}
	return v, nil
}

// ask asks Claude for a query that answers a question, sending it the
// question and the schema (names, types and descriptions), never a row.
// The answer goes in the editor; nothing runs until the person runs it.
func (s *Server) ask(r *http.Request) (any, error) {
	if s.Asker == nil {
		return nil, &apiError{http.StatusNotFound, "asking Claude is off: start local-athena with --ask to turn it on", "ask_off"}
	}
	var req struct {
		Question string `json:"question"`
		Table    string `json:"table"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	tables, err := s.Engine.Schema(r.Context())
	if err != nil {
		return nil, err
	}
	info := s.Engine.Info()
	q := ask.Request{Question: req.Question, Dialect: "DuckDB " + info.DuckDBVersion}
	for _, t := range tables {
		at := ask.Table{Name: t.Name, Kind: t.Kind}
		for _, c := range t.Columns {
			at.Columns = append(at.Columns, ask.Column{Name: c.Name, Type: c.Type, Doc: c.Doc})
		}
		q.Tables = append(q.Tables, at)
		if t.Name == req.Table {
			q.Focus = t.Name
		}
	}
	fns := slices.Concat(info.SecurityFunctions, info.NetFunctions, info.LogFunctions)
	if info.GeoIP != nil {
		fns = append(fns, info.GeoIP.Functions...)
	}
	if info.IPRanges != nil {
		fns = append(fns, info.IPRanges.Functions...)
	}
	for _, f := range fns {
		q.Functions = append(q.Functions, ask.Function{Name: f.Name, Doc: f.Doc})
	}
	for _, m := range info.Functions {
		q.Functions = append(q.Functions, ask.Function{Name: m, Doc: "as in Athena"})
	}
	ans, err := s.Asker.Ask(r.Context(), q)
	var ae *ask.Error
	if errors.As(err, &ae) {
		return nil, &apiError{ae.Status, ae.Msg, "ask"}
	}
	return ans, err
}

// status is what the page polls to see whether new logs came in.
func (s *Server) status(r *http.Request) (any, error) { return s.Engine.Status(), nil }

func (s *Server) schema(r *http.Request) (any, error) { return s.Engine.Schema(r.Context()) }

func (s *Server) progress(r *http.Request) (any, error) {
	id := r.URL.Query().Get("id")
	p := s.Engine.Progress(scopeID(callerOf(r), id))
	p.QueryID = id
	return p, nil
}

func (s *Server) query(r *http.Request) (any, error) {
	var req struct {
		SQL     string `json:"sql"`
		Limit   int    `json:"limit"`
		QueryID string `json:"query_id"`
		// Dashboard is the one whose range, filters and table go in place
		// of {from}, {to}, {filter}, {table} and {bucket} in SQL.
		Dashboard engine.DashboardRequest `json:"dashboard"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if engine.CleanSQL(req.SQL) == "" {
		return nil, badRequest("Query is empty")
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 1000
	}
	limit = min(limit, maxLimit)
	c := callerOf(r)
	logSQL(r, req.SQL)
	done, err := s.startQuery(c)
	if err != nil {
		return nil, err
	}
	defer done()
	// The request's context: closing the tab or aborting the fetch stops the query.
	qctx, qcancel := teamContext(r.Context(), c)
	defer qcancel()
	filled, err := s.Engine.FillIn(qctx, req.SQL, req.Dashboard)
	if err != nil {
		return nil, badRequest(err.Error())
	}
	if filled != nil {
		req.SQL = filled.SQL
		logSQL(r, req.SQL)
	}
	var res *engine.Result
	if c.Owner && !s.Engine.HidePaths().Active() {
		res, err = s.Engine.Query(qctx, req.SQL, limit, req.QueryID)
	} else {
		// Hidden paths are in the log files, which other SQL can read.
		res, err = s.Engine.QueryReadOnly(qctx, req.SQL, limit, scopeID(c, req.QueryID))
	}
	if err != nil {
		if errors.Is(err, engine.ErrCancelled) && errors.Is(qctx.Err(), context.DeadlineExceeded) {
			return nil, &apiError{http.StatusServiceUnavailable, fmt.Sprintf("the query took over %d minutes, the most a team link's can", int(teamQueryTimeout.Minutes())), "timeout"}
		}
		return nil, err
	}
	res.QueryID, res.Filled = req.QueryID, filled
	// What it would cost on Athena: a guide, so a failure leaves it out.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if c, err := s.Engine.AthenaCost(ctx, req.SQL); err == nil {
		res.Athena = c
	}
	return res, nil
}

func (s *Server) cancel(r *http.Request) (any, error) {
	var req struct {
		QueryID string `json:"query_id"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return map[string]bool{"cancelled": s.Engine.Cancel(scopeID(callerOf(r), req.QueryID))}, nil
}

func (s *Server) dashboard(r *http.Request) (any, error) {
	var req engine.DashboardRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	// The request's context: a newer range from the UI aborts this one.
	d, err := s.Engine.Dashboard(r.Context(), req)
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	if d != nil {
		forCaller(callerOf(r), d)
	}
	return d, err
}

// forCaller leaves out of d what is the owner's business alone: where the
// allowlist is kept, which its problems name.
func forCaller(c caller, d *engine.Dashboard) {
	if !c.Owner && d.Allowlist != nil && d.Allowlist.Error != "" {
		d.Allowlist.Error = "the allowlist has a problem, so nobody is left out until the person running local-athena fixes it"
	}
}

// dashboardStream is the dashboard as it comes, one JSON object a line
// (NDJSON): {"dashboard": …} with the figures and charts; then
// {"panel": name, …} for each list as it is done; then {"done": true,
// "elapsed_ms": …}. An error before the first line is an error reply, as
// from any API; after it, an {"error": …, "kind": …} line ends the stream.
func (s *Server) dashboardStream(w http.ResponseWriter, r *http.Request) {
	if err := s.check(r, r.Header.Get(TokenHeader), anyone); err != nil {
		writeErr(w, err)
		return
	}
	started := time.Now()
	var req engine.DashboardRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	rc := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	var sent bool
	var wrote error // the page went away
	send := func(v any) error {
		if wrote = enc.Encode(v); wrote == nil {
			if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
				wrote = err
			}
		}
		return wrote
	}
	// The request's context: a newer range from the UI aborts this one.
	err := s.Engine.DashboardStream(r.Context(), req, func(d *engine.Dashboard) error {
		forCaller(callerOf(r), d)
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		sent = true
		return send(map[string]any{"dashboard": d})
	}, func(p engine.PanelUpdate) error { return send(p) })
	switch {
	case !sent:
		if errors.Is(err, engine.ErrNoDashboard) {
			err = &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
		}
		writeErr(w, err)
	case wrote != nil:
	case err != nil:
		_, msg, kind := errorReply(err)
		_ = send(map[string]string{"error": msg, "kind": kind})
	default:
		_ = send(map[string]any{"done": true, "elapsed_ms": float64(time.Since(started).Microseconds()) / 1000})
	}
}

// blocklist makes the files to block the dashboard's suspicious clients
// with, or a network. They come back as text for the page to save: nothing
// is sent to AWS, a server or Cloudflare, by this or anything else in
// local-athena.
func (s *Server) blocklist(r *http.Request) (any, error) {
	var req engine.BlocklistRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	look := func(ctx context.Context) (any, error) {
		b, err := s.Engine.Blocklist(ctx, req)
		if errors.Is(err, engine.ErrNoDashboard) {
			return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
		}
		return b, err
	}
	if req.Network != "" { // who else is in it is looked up in all of the logs
		return s.throughAll(r, look)
	}
	return look(r.Context())
}

// unblock says which addresses of a block list went quiet, and makes the
// files that take them off it: text for the page to save, as the
// blocklist's.
func (s *Server) unblock(r *http.Request) (any, error) {
	var req engine.UnblockRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return s.throughAll(r, func(ctx context.Context) (any, error) { return notSpare(s.Engine.Unblock(ctx, req)) })
}

// blockCheck says which addresses of a block list still get through.
func (s *Server) blockCheck(r *http.Request) (any, error) {
	var req engine.BlockCheckRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return s.throughAll(r, func(ctx context.Context) (any, error) { return notSpare(s.Engine.BlockCheck(ctx, req)) })
}

// notSpare is what was made of a block list, or an error the page knows when it
// was the known-good addresses of a rule on countries: it asks whether to
// compare them with the allowlist.
func notSpare(out any, err error) (any, error) {
	if errors.Is(err, engine.ErrSpareList) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "known_good"}
	}
	return out, err
}

// blockKept sums up the block list that is kept for the blocklist alert, and
// the rule on countries kept for those on that.
func (s *Server) blockKept(*http.Request) (any, error) {
	out := map[string]any{"kept": nil, "rule": nil}
	if k, err := s.Engine.KeptBlocklist(); err != nil {
		out["problem"] = err.Error()
	} else {
		out["kept"] = k
	}
	if r, err := s.Engine.KeptCountryRule(); err != nil {
		out["rule_problem"] = err.Error()
	} else {
		out["rule"] = r
	}
	return out, nil
}

// blockKeep keeps a block list for the alert, or a rule on countries, in place
// of the one there was. Only the owner can.
func (s *Server) blockKeep(r *http.Request) (any, error) {
	var req engine.BlockCheckRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	unread := 0
	if engine.IsCountryRule(req.List) {
		if _, err := s.Engine.KeepCountryRule(r.Context(), req); err != nil {
			return nil, keptError(err)
		}
	} else if k, err := s.Engine.KeepBlocklist(r.Context(), req); err != nil {
		return nil, keptError(err)
	} else if k != nil {
		unread = k.Unread
	}
	out, err := s.blockKept(r)
	if k, _ := out.(map[string]any)["kept"].(*engine.BlockKept); k != nil && unread > 0 {
		k.Unread = unread
	}
	return out, err
}

// blockForget keeps none any more: no list, or with countries no rule on them.
func (s *Server) blockForget(r *http.Request) (any, error) {
	var req struct {
		Countries bool `json:"countries"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	forget := s.Engine.ForgetBlocklist
	if req.Countries {
		forget = s.Engine.ForgetCountryRule
	}
	if err := forget(); err != nil {
		return nil, keptError(err)
	}
	return s.blockKept(r)
}

func keptError(err error) error {
	if errors.Is(err, engine.ErrBlockedFromFile) || errors.Is(err, engine.ErrRuleFromFlag) || errors.Is(err, engine.ErrKnownFromFile) {
		return &apiError{http.StatusConflict, err.Error(), "blocklist"}
	}
	return err
}

// throughAll runs what looks for addresses in all of the logs, which counts
// as a query of the person's and has a query's time.
func (s *Server) throughAll(r *http.Request, look func(ctx context.Context) (any, error)) (any, error) {
	c := callerOf(r)
	done, err := s.startQuery(c)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	v, err := look(ctx)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "looking for the addresses in all of the logs took too long", "timeout"}
	}
	return v, err
}

// botRule makes an AWS WAF rule that counts the requests with the TLS
// fingerprints picked. It comes back as text, as the blocklist's files do.
func (s *Server) botRule(r *http.Request) (any, error) {
	var req engine.BotRuleRequest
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
	b, err := s.Engine.BotRule(ctx, req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "counting what the rule would match took too long: pick a shorter range", "timeout"}
	}
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	return b, err
}

// countryRule makes an AWS WAF rule that counts the requests from the
// countries picked, as botRule does of those with a fingerprint.
func (s *Server) countryRule(r *http.Request) (any, error) {
	var req engine.CountryRuleRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := callerOf(r)
	// The files of a rule that leaves known-good addresses alone have those
	// in them, and the allowlist is the owner's.
	if req.Shared = !c.Owner; req.Shared && req.KnownGood != nil && *req.KnownGood {
		return nil, &apiError{http.StatusForbidden, "a rule that leaves the known-good addresses alone has the allowlist in it, which only the person running local-athena sees", "owner_only"}
	}
	done, err := s.startQuery(c)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	b, err := s.Engine.CountryRule(ctx, req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "counting what the rule would match took too long: pick a shorter range", "timeout"}
	}
	return b, err
}

// rateLimit works out a rate limit for a page, and writes the rule for it, for
// AWS WAF or what wrote the logs; it changes nothing there.
func (s *Server) rateLimit(r *http.Request) (any, error) {
	var req engine.RateLimitRequest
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
	l, err := s.Engine.RateLimit(ctx, req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "working out the limit took too long: pick a shorter range", "timeout"}
	}
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	return l, err
}

// rateCheck says whom the rate limits in place turned away, and who of them
// looks like a real visitor.
func (s *Server) rateCheck(r *http.Request) (any, error) {
	var req engine.RateCheckRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	caller := callerOf(r)
	done, err := s.startQuery(caller)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), caller)
	defer cancel()
	c, err := s.Engine.RateCheck(ctx, req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "checking the limit took too long: pick a shorter range", "timeout"}
	}
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	return c, err
}

// allowFile is the known-good clients' file (--allowlist), nil when it
// is off.
func (s *Server) allowFile() *allowlist.File { return s.Engine.AllowlistFile() }

// allowInfo says there is an allowlist, and to the owner where it is.
type allowInfo struct {
	File   string `json:"file,omitempty"`
	CanAdd bool   `json:"can_add"`
}

// maxAllowNote bounds the note a client goes on the allowlist with (it is
// cut to a short line).
const maxAllowNote = 1000

// allowlistAdd puts a client on the allowlist: the dashboard's Mark as
// known good. Only the owner can, as a teammate who could would hide
// clients from everyone's security views.
func (s *Server) allowlistAdd(r *http.Request) (any, error) {
	if s.allowFile() == nil {
		return nil, &apiError{http.StatusConflict, "the allowlist is off (--allowlist off)", "no_allowlist"}
	}
	var req struct {
		Client string `json:"client"`
		Note   string `json:"note"`
		// Days: for this many days (an until: date), 0 for good.
		Days int `json:"days"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Days < 0 || req.Days > allowlist.MaxDays {
		return nil, badRequest(fmt.Sprintf("days must be 0 (for good) to %d", allowlist.MaxDays))
	}
	a, ok := geoip.ParseIP(req.Client)
	if !ok {
		return nil, badRequest("only an IP address can be marked as known good here; edit the allowlist for ranges and the rest")
	}
	if len(req.Note) > maxAllowNote {
		return nil, badRequest("the note is too long")
	}
	line, added, err := s.allowFile().Add(a, req.Note, req.Days, time.Now())
	if err != nil {
		return nil, &apiError{http.StatusConflict, err.Error(), "allowlist"}
	}
	entries := 0
	if l, err := s.allowFile().Current(); err == nil {
		entries = len(l.Entries)
	}
	return map[string]any{"address": a.Unmap().String(), "line": line, "added": added,
		"file": s.allowFile().Path(), "entries": entries}, nil
}

// hideInfo says that paths are hidden, and to the owner where the patterns
// are.
type hideInfo struct {
	Active bool `json:"active"`
	Strict bool `json:"strict,omitempty"`
	// Addresses: the logs' IP addresses read as labels, ip-7f3a9c21b04d.
	Addresses bool   `json:"addresses,omitempty"`
	CanAdd    bool   `json:"can_add,omitempty"`
	Count     int    `json:"count,omitempty"`
	File      string `json:"file,omitempty"`
	// Downloads is what becomes of the logs downloaded from S3 and
	// CloudWatch, which have what is hidden: see engine.Downloaded.
	Downloads string `json:"downloads,omitempty"`
}

func (s *Server) hideInfo(owner bool) *hideInfo {
	r, f := s.Engine.HidePaths(), s.Engine.HideFile()
	h := &hideInfo{Active: r.Active(), Strict: r.Active() && r.Strict, Addresses: r.Addresses()}
	if owner && f != nil {
		h.CanAdd, h.Count, h.File, h.Downloads = true, r.Len(), f.Path(), s.Engine.Downloaded()
	}
	if !h.Active && !h.CanAdd {
		return nil
	}
	return h
}

func (s *Server) hideFile() (*hidepaths.File, error) {
	if f := s.Engine.HideFile(); f != nil {
		return f, nil
	}
	return nil, &apiError{http.StatusConflict, "hiding paths is off (--hide-paths off)", "no_hide_paths"}
}

// maxHidePath bounds the path patterns are suggested for.
const maxHidePath = 8 << 10

// hiddenPaths lists the patterns of the paths to hide, and, for a path of
// the dashboard, patterns that would hide it.
func (s *Server) hiddenPaths(r *http.Request) (any, error) {
	f, err := s.hideFile()
	if err != nil {
		return nil, err
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if len(req.Path) > maxHidePath {
		return nil, badRequest("the path is too long")
	}
	rules := f.Rules()
	type pick struct {
		Pattern string `json:"pattern"`
		Shown   string `json:"shown"`
	}
	suggest := []pick{}
	for _, p := range append(hidepaths.Suggest(req.Path), hidepaths.SuggestFiles(req.Path), hidepaths.SuggestNames(req.Path), hidepaths.SuggestQuery(req.Path)) {
		if p != "" {
			suggest = append(suggest, pick{p, hidepaths.Shown(p)})
		}
	}
	return map[string]any{"file": f.Path(), "strict": rules.Active() && rules.Strict, "downloads": s.Engine.Downloaded(), "rules": append([]hidepaths.Rule{}, rules.List()...), "suggest": suggest}, nil
}

// hiddenPathsPreview counts what a line would hide in the logs here,
// before it is in the file. Only the owner sees it, as it has some of the
// text that would be hidden.
func (s *Server) hiddenPathsPreview(r *http.Request) (any, error) {
	if _, err := s.hideFile(); err != nil {
		return nil, err
	}
	var req struct {
		Pattern string `json:"pattern"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if err := hidepaths.CheckPattern(strings.TrimSpace(req.Pattern)); err != nil {
		return nil, badRequest(err.Error())
	}
	return s.Engine.PreviewHide(r.Context(), req.Pattern)
}

// hiddenPathsFind looks through the logs for what looks like personal data
// and isn't hidden: the lines that would hide it, and in how many rows. The
// text itself isn't told, but which columns have some is the owner's to know.
func (s *Server) hiddenPathsFind(r *http.Request) (any, error) {
	if _, err := s.hideFile(); err != nil {
		return nil, err
	}
	if err := decode(r, &struct{}{}); err != nil {
		return nil, err
	}
	if !s.finding.TryLock() {
		return nil, &apiError{http.StatusConflict, "the logs are being looked through already: wait for that to end", "busy"}
	}
	defer s.finding.Unlock()
	return s.Engine.FindHide(r.Context(), false)
}

// maxHideAdd bounds how many patterns are added at once.
const maxHideAdd = 200

// hiddenPathsAdd hides more paths: the dashboard's Hide. The pattern, or
// several, goes in the file, and the logs are read again, as what was read
// before has the paths in it.
func (s *Server) hiddenPathsAdd(r *http.Request) (any, error) {
	f, err := s.hideFile()
	if err != nil {
		return nil, err
	}
	var req struct {
		Pattern  string   `json:"pattern"`
		Patterns []string `json:"patterns"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	lines := req.Patterns
	if len(lines) == 0 || req.Pattern != "" {
		lines = append(lines, req.Pattern)
	}
	if len(lines) > maxHideAdd {
		return nil, badRequest(fmt.Sprintf("at most %d patterns at a time", maxHideAdd))
	}
	for _, p := range lines {
		if err := hidepaths.CheckPattern(strings.TrimSpace(p)); err != nil {
			return nil, badRequest(err.Error())
		}
	}
	added, err := f.Add(lines...)
	if err != nil {
		return nil, &apiError{http.StatusConflict, err.Error(), "hide_paths"}
	}
	out, err := s.hiddenPathsLoad(r, f)
	if err != nil {
		return nil, err
	}
	out["added"], out["lines"] = added > 0, added
	return out, nil
}

// hiddenPathsLoad reads the logs again after the file of patterns changed.
func (s *Server) hiddenPathsLoad(r *http.Request, f *hidepaths.File) (map[string]any, error) {
	// Not the request's context: a page closed meanwhile leaves the tables
	// filled all the same.
	st, err := s.Engine.Load(context.WithoutCancel(r.Context()))
	if err != nil && !errors.Is(err, engine.ErrNoLogs) {
		return nil, &apiError{http.StatusInternalServerError, f.Path() + " is changed, but reading the logs again failed: " + err.Error(), "error"}
	}
	rules := f.Rules()
	return map[string]any{"file": f.Path(), "patterns": rules.Len(), "active": rules.Active(), "stats": st}, nil
}

// hiddenPathsChange writes another pattern in place of one, which can show
// what only the old one hid. Only the owner can, as with all of these.
func (s *Server) hiddenPathsChange(r *http.Request) (any, error) {
	return s.hiddenPathsEdit(r, true)
}

// hiddenPathsRemove takes a pattern out: what only it hid is shown again,
// here and on the team address.
func (s *Server) hiddenPathsRemove(r *http.Request) (any, error) {
	return s.hiddenPathsEdit(r, false)
}

// hiddenPathsEdit changes or removes the pattern on a line. The page says
// what the line had, so a file edited since it was read isn't changed on
// the wrong one.
func (s *Server) hiddenPathsEdit(r *http.Request, change bool) (any, error) {
	f, err := s.hideFile()
	if err != nil {
		return nil, err
	}
	var req struct {
		Line    int    `json:"line"`
		Was     string `json:"was"`
		Pattern string `json:"pattern"` // change's: what is to be there
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Line < 1 || req.Was == "" {
		return nil, badRequest("say which line, and what is on it")
	}
	to := strings.TrimSpace(req.Pattern)
	switch {
	case !change && to != "":
		return nil, badRequest("a pattern to remove has none in its place")
	case change:
		// None, or a mistake, must not turn into taking the old one out.
		if err := hidepaths.CheckPattern(to); err != nil {
			return nil, badRequest(err.Error())
		}
	}
	switch err := f.Change(req.Line, req.Was, to); {
	case errors.Is(err, hidepaths.ErrChanged):
		return nil, &apiError{http.StatusConflict, err.Error(), "hide_changed"}
	case err != nil:
		return nil, &apiError{http.StatusConflict, err.Error(), "hide_paths"}
	}
	return s.hiddenPathsLoad(r, f)
}

// allowlistReview says what each allowlist entry covered in the
// dashboard's range, and which cover nothing any more. Only the owner sees
// it, as the entries are the addresses the security views trust.
func (s *Server) allowlistReview(r *http.Request) (any, error) {
	if s.allowFile() == nil {
		return nil, &apiError{http.StatusConflict, "the allowlist is off (--allowlist off)", "no_allowlist"}
	}
	var req engine.DashboardRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	rv, err := s.Engine.ReviewAllowlist(r.Context(), req)
	switch {
	case errors.Is(err, engine.ErrNoDashboard):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	case err != nil:
		return nil, &apiError{http.StatusConflict, err.Error(), "allowlist"}
	}
	return map[string]any{"file": s.allowFile().Path(), "review": rv}, nil
}

// allowlistCompare says how the allowlist and the IP sets differ that the rule
// on countries leaves alone. Only the owner can, as with the review.
func (s *Server) allowlistCompare(r *http.Request) (any, error) {
	if s.allowFile() == nil {
		return nil, &apiError{http.StatusConflict, "the allowlist is off (--allowlist off)", "no_allowlist"}
	}
	var req engine.AllowDriftRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return s.throughAll(r, func(ctx context.Context) (any, error) { return s.Engine.AllowDrift(ctx, req) })
}

// allowlistKnown sums up the IP sets that are kept for the digest to compare
// the allowlist with.
func (s *Server) allowlistKnown(*http.Request) (any, error) {
	out := map[string]any{"kept": nil}
	if k, err := s.Engine.KeptKnownSets(); err != nil {
		out["problem"] = err.Error()
	} else {
		out["kept"] = k
	}
	return out, nil
}

// allowlistKnownKeep keeps IP sets in place of those there were.
func (s *Server) allowlistKnownKeep(r *http.Request) (any, error) {
	var req struct {
		Sets string `json:"sets"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if _, err := s.Engine.KeepKnownSets(req.Sets); err != nil {
		return nil, keptError(err)
	}
	return s.allowlistKnown(r)
}

// allowlistKnownForget keeps none any more.
func (s *Server) allowlistKnownForget(r *http.Request) (any, error) {
	if err := s.Engine.ForgetKnownSets(); err != nil {
		return nil, keptError(err)
	}
	return s.allowlistKnown(r)
}

// allowlistRemove takes an entry off the allowlist, by making its line a
// comment. The caller says what the line held, so a file edited since the
// page read it isn't changed on the wrong line. Only the owner can.
func (s *Server) allowlistRemove(r *http.Request) (any, error) {
	if s.allowFile() == nil {
		return nil, &apiError{http.StatusConflict, "the allowlist is off (--allowlist off)", "no_allowlist"}
	}
	var req struct {
		Line int    `json:"line"`
		Text string `json:"text"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Line < 1 || req.Text == "" || len(req.Text) > allowlist.MaxBytes {
		return nil, badRequest("say which line to remove, and what it holds")
	}
	err := s.allowFile().Remove(req.Line, req.Text, time.Now())
	switch {
	case errors.Is(err, allowlist.ErrChanged):
		return nil, &apiError{http.StatusConflict, err.Error(), "changed"}
	case err != nil:
		return nil, &apiError{http.StatusConflict, err.Error(), "allowlist"}
	}
	return map[string]any{"removed": req.Line, "file": s.allowFile().Path()}, nil
}

// silenceAdd holds back an alert rule's notifications for a while: one
// rule or all (""), on one table or all.
func (s *Server) silenceAdd(r *http.Request) (any, error) {
	var req struct {
		Rule    string `json:"rule"`
		Table   string `json:"table"`
		Minutes int    `json:"minutes"`
		Note    string `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if len(req.Rule) > 4096 || len(req.Table) > 256 || len(req.Note) > 4*engine.MaxSilenceNote {
		return nil, badRequest("that is too long for a silence")
	}
	if req.Minutes < 1 || req.Minutes > int(engine.MaxSilence/time.Minute) {
		return nil, badRequest(fmt.Sprintf("silence for 1 to %d minutes", int(engine.MaxSilence/time.Minute)))
	}
	sl, err := s.Engine.AddSilence(engine.SilenceInput{Rule: req.Rule, Table: req.Table, For: time.Duration(req.Minutes) * time.Minute, Note: req.Note})
	if err != nil {
		return nil, &apiError{http.StatusConflict, err.Error(), "silence"}
	}
	return sl, nil
}

// silenceEnd ends a silence now.
func (s *Server) silenceEnd(r *http.Request) (any, error) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.ID == "" || len(req.ID) > 64 {
		return nil, badRequest("say which silence to end")
	}
	switch err := s.Engine.EndSilence(req.ID); {
	case errors.Is(err, engine.ErrNoSilence):
		return nil, &apiError{http.StatusNotFound, "that silence is over already", "no_silence"}
	case err != nil:
		return nil, &apiError{http.StatusConflict, err.Error(), "silence"}
	}
	return map[string]any{"ended": req.ID}, nil
}

// findingRequest is one finding, by its ID, or several: Pick says which, and
// Check that they are the ones the page showed the number of.
type findingRequest struct {
	ID    string             `json:"id"`
	Pick  engine.FindingPick `json:"pick"`
	Check string             `json:"check"`
	Note  string             `json:"note"`
	Keep  bool               `json:"keep"`
	// Closed counts the closed ones that Pick means, not the open ones.
	Closed bool `json:"closed"`
}

func findingError(err error) error {
	switch {
	case errors.Is(err, engine.ErrNoFinding):
		return &apiError{http.StatusNotFound, err.Error(), "no_finding"}
	case errors.Is(err, engine.ErrNotClosed):
		return &apiError{http.StatusNotFound, err.Error(), "not_closed"}
	case errors.Is(err, engine.ErrClosingNote), errors.Is(err, engine.ErrPick):
		return badRequest(err.Error())
	case errors.Is(err, engine.ErrPickHidden):
		return &apiError{http.StatusBadRequest, err.Error(), "hidden"}
	case errors.Is(err, engine.ErrPickChanged):
		return &apiError{http.StatusConflict, err.Error(), "changed"}
	}
	return &apiError{http.StatusConflict, err.Error(), "finding"}
}

// findingPick counts the findings of a type, on a resource and so on, for
// whoever is about to close them all. It doesn't list them.
func (s *Server) findingPick(r *http.Request) (any, error) {
	var req findingRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	p, err := s.Engine.PickFindings(r.Context(), req.Pick, req.Closed)
	if err != nil {
		return nil, findingError(err)
	}
	p.List = []engine.PickedFinding{}
	return p, nil
}

// findingClose closes findings of GuardDuty's or Security Hub's here: AWS
// isn't told.
func (s *Server) findingClose(r *http.Request) (any, error) {
	var req findingRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if len(req.ID) > 4096 || len(req.Note) > 4*engine.MaxSilenceNote || req.ID == "" && req.Check == "" {
		return nil, badRequest("say which finding to close, with a note that isn't too long")
	}
	if req.ID == "" {
		p, err := s.Engine.CloseFindings(r.Context(), req.Pick, req.Check, req.Note, req.Keep)
		if err != nil {
			return nil, findingError(err)
		}
		p.List = []engine.PickedFinding{}
		return p, nil
	}
	c, err := s.Engine.CloseFinding(r.Context(), engine.ClosingInput{ID: req.ID, Note: req.Note, Keep: req.Keep})
	if err != nil {
		return nil, findingError(err)
	}
	return c, nil
}

// findingReopen opens findings that were closed here again.
func (s *Server) findingReopen(r *http.Request) (any, error) {
	var req findingRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if len(req.ID) > 4096 || req.ID == "" && req.Check == "" {
		return nil, badRequest("say which finding to open again")
	}
	if req.ID == "" {
		p, err := s.Engine.ReopenFindings(r.Context(), req.Pick, req.Check)
		if err != nil {
			return nil, findingError(err)
		}
		p.List = []engine.PickedFinding{}
		return p, nil
	}
	if err := s.Engine.ReopenFinding(r.Context(), req.ID); err != nil {
		return nil, findingError(err)
	}
	return map[string]any{"open": req.ID}, nil
}

// keepPreview says where a --keep would cut the logs as they are, and what
// it would delete, deleting nothing.
func (s *Server) keepPreview(r *http.Request) (any, error) {
	if s.ParseKeep == nil {
		return nil, &apiError{http.StatusNotFound, "previewing a --keep is off in this run", "keep_off"}
	}
	var req struct {
		Keep string `json:"keep"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Keep) == "" || len(req.Keep) > 64 {
		return nil, badRequest("give a --keep to preview: an age such as 14d, a size such as 20GB, or both, as 14d,20GB")
	}
	age, bytes, err := s.ParseKeep(req.Keep)
	if err != nil {
		return nil, badRequest("--keep " + err.Error())
	}
	if age <= 0 && bytes <= 0 {
		return nil, badRequest("off keeps every log: there is nothing to preview")
	}
	// A preview waits for a load that is running; not for ever.
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	p, err := s.Engine.KeepPreview(ctx, age, bytes)
	switch {
	case errors.Is(err, engine.ErrKeepLazy):
		return nil, &apiError{http.StatusConflict, err.Error(), "lazy"}
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil:
		return nil, &apiError{http.StatusRequestTimeout, "the logs are still loading: try again once they are in", "timeout"}
	}
	return p, err
}

// whoisLookup says who holds a client's address, asking its registry
// (see the whois package): only on request, one address at a time.
func (s *Server) whoisLookup(r *http.Request) (any, error) {
	if s.Whois == nil {
		return nil, &apiError{http.StatusConflict, "whois lookups are off (--whois off)", "whois_off"}
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	addr, err := whois.ParseIP(req.IP)
	if err != nil {
		return nil, badRequest("give an IP address to look up")
	}
	res, err := s.Whois.Lookup(r.Context(), addr)
	switch {
	case errors.Is(err, whois.ErrNotPublic):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "not_public"}
	case errors.Is(err, whois.ErrBusy):
		return nil, &apiError{http.StatusTooManyRequests, err.Error(), "busy"}
	case err != nil:
		return nil, &apiError{http.StatusBadGateway, "whois: " + err.Error(), "whois"}
	}
	return res, nil
}

// abuseLookup asks AbuseIPDB about a client's address (see the abuseipdb
// package): only on request, one address at a time.
func (s *Server) abuseLookup(r *http.Request) (any, error) {
	if s.AbuseIPDB == nil {
		return nil, &apiError{http.StatusConflict, "AbuseIPDB checks need an API key: start local-athena with --abuseipdb-key", "abuseipdb_off"}
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	addr, err := iplookup.ParseIP(req.IP)
	if err != nil {
		return nil, badRequest("give an IP address to look up")
	}
	res, err := s.AbuseIPDB.Check(r.Context(), addr)
	var limit *abuseipdb.LimitError
	switch {
	case errors.Is(err, abuseipdb.ErrNotPublic):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "not_public"}
	case errors.Is(err, abuseipdb.ErrBusy), errors.As(err, &limit):
		return nil, &apiError{http.StatusTooManyRequests, err.Error(), "busy"}
	case err != nil:
		return nil, &apiError{http.StatusBadGateway, err.Error(), "abuseipdb"}
	}
	return res, nil
}

// deployCompare compares the requests before and after a moment.
func (s *Server) deployCompare(r *http.Request) (any, error) {
	var req engine.DeployCompareRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c, err := s.Engine.DeployCompare(r.Context(), req)
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	return c, err
}

// explain compares a stretch of the dashboard's range with the rest of it.
func (s *Server) explain(r *http.Request) (any, error) {
	var req engine.ExplainRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	x, err := s.Engine.Explain(r.Context(), req)
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	return x, err
}

// backtestTimeout bounds a test of a rule against the logs.
const backtestTimeout = 2 * time.Minute

// backtest tests an alert rule, or an objective's burn alerts, against the
// logs: when it would have fired, for how long, and how often.
func (s *Server) backtest(r *http.Request) (any, error) {
	var req struct {
		Rule  string `json:"rule"`
		Table string `json:"table"`
		// From and To: the stretch to replay (RFC 3339); empty for all.
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	rules, err := s.Engine.ParseBacktestRule(req.Rule)
	if err != nil {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "rule"}
	}
	o := engine.BacktestOptions{Table: req.Table}
	for _, f := range []struct {
		in  string
		out *time.Time
	}{{req.From, &o.From}, {req.To, &o.To}} {
		if f.in == "" {
			continue
		}
		if *f.out, err = time.Parse(time.RFC3339Nano, f.in); err != nil {
			return nil, badRequest(fmt.Sprintf("cannot read the time %q", f.in))
		}
	}
	if !s.backtesting.TryLock() {
		return nil, &apiError{http.StatusTooManyRequests, "another test of a rule is running; try again once it's done", "busy"}
	}
	defer s.backtesting.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), backtestTimeout)
	defer cancel()
	res, err := s.Engine.Backtest(ctx, rules, o)
	switch {
	case errors.Is(err, engine.ErrBacktestTable), errors.Is(err, engine.ErrBacktestCostTable):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	case errors.Is(err, engine.ErrBacktestRange):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "range"}
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, &apiError{http.StatusServiceUnavailable, "the test took over 2 minutes: try it on a shorter stretch of logs", "timeout"}
	case err != nil:
		return nil, err
	}
	return struct {
		Results      []engine.Backtest `json:"results"`
		QuietSeconds float64           `json:"quiet_seconds"`
	}{res, s.Engine.AlertQuiet().Seconds()}, nil
}

// suggestRoutes drafts a routes file from the paths on the dashboard.
func (s *Server) suggestRoutes(r *http.Request) (any, error) {
	var req engine.DashboardRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	d, err := s.Engine.SuggestRoutesFor(r.Context(), req)
	if errors.Is(err, engine.ErrNoDashboard) || errors.Is(err, engine.ErrNoHTTPLogs) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	return d, err
}

// cost is what the dashboard range's traffic cost on AWS, for the tables
// that get an estimate (engine.CostLogs): {"cost": null} for the others.
func (s *Server) cost(r *http.Request) (any, error) {
	var req engine.DashboardRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c, err := s.Engine.Cost(r.Context(), req)
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"cost": c}, nil
}

// panels runs the saved queries pinned to the dashboard over its table,
// range and filters.
func (s *Server) panels(r *http.Request) (any, error) {
	var req engine.DashboardRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if s.Queries == nil {
		return &engine.CustomPanels{Panels: []engine.CustomPanel{}, Max: engine.MaxPanels}, nil
	}
	list, err := s.Queries.List()
	if err != nil {
		return nil, err
	}
	var pinned []engine.PinnedQuery
	more := 0
	for _, q := range list {
		if q.Panel == "" {
			continue
		}
		if len(pinned) == engine.MaxPanels {
			more++
			continue
		}
		full, err := s.Queries.Get(q.Name)
		p := engine.PinnedQuery{Name: q.Name, Description: q.Description, Show: q.Panel, SQL: full.SQL}
		switch {
		case errors.Is(err, queries.ErrNotFound):
			continue // deleted since it was listed
		case err != nil:
			p.Err = err.Error()
		default:
			if p.Show = queries.PanelOf(full.SQL); p.Show == "" {
				continue // unpinned since it was listed
			}
		}
		pinned = append(pinned, p)
	}
	out, err := s.Engine.Panels(r.Context(), req, pinned)
	if errors.Is(err, engine.ErrNoDashboard) {
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	}
	if out != nil {
		out.More += more
		if s.Team != nil {
			authors := s.Team.QueryAuthors(s.Queries.Dir())
			for i := range out.Panels {
				out.Panels[i].Author = authors[s.Queries.Ref(out.Panels[i].Name)]
			}
		}
	}
	return out, err
}

func (s *Server) trace(r *http.Request) (any, error) {
	var req struct {
		engine.TraceRequest
		// Redact: as a copy to share, for a report on it.
		Redact bool `json:"redact"`
	}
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
	find := s.Engine.Trace
	if req.Redact {
		find = s.Engine.RedactedTrace
	}
	t, err := find(ctx, req.TraceRequest)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "looking it up took too long", "timeout"}
	}
	if errors.Is(err, engine.ErrNotFound) {
		if req.ID == "" || req.ID == "-" {
			return nil, &apiError{http.StatusNotFound, "No request in these logs at that time by that client, and no log line that names it then.", "not_found"}
		}
		return nil, &apiError{http.StatusNotFound, "No request with that ID in these logs, and no log line that names it.", "not_found"}
	}
	return t, err
}

// client is everything the logs say about one address, from every source:
// as the trace view is about one request.
func (s *Server) client(r *http.Request) (any, error) {
	var req engine.ClientRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := callerOf(r)
	req.Owner = c.Owner
	done, err := s.startQuery(c)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	out, err := s.Engine.ClientView(ctx, req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "looking it up took too long: give a shorter range", "timeout"}
	}
	return out, err
}

// user is everything the logs say about one user of an application.
func (s *Server) user(r *http.Request) (any, error) {
	var req engine.UserRequest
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
	out, err := s.Engine.UserView(ctx, req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
		return nil, &apiError{http.StatusRequestTimeout, "looking it up took too long: give a shorter range", "timeout"}
	}
	return out, err
}

// recordOpened is who opened a record, with it as a file. The path asked for
// is in neither, and in no log of this server's.
func (s *Server) recordOpened(r *http.Request) (any, error) {
	var req engine.RecordRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return s.throughAll(r, func(ctx context.Context) (any, error) {
		v, err := s.Engine.RecordOpens(ctx, req)
		if err != nil {
			return nil, err
		}
		f, err := v.File()
		return struct {
			*engine.RecordView
			File *engine.BlocklistFile `json:"file"`
		}{v, f}, err
	})
}

// userOpened is what a user opened, with it as a file.
func (s *Server) userOpened(r *http.Request) (any, error) {
	var req engine.UserOpensRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return s.throughAll(r, func(ctx context.Context) (any, error) {
		v, err := s.Engine.UserOpens(ctx, req)
		if err != nil {
			return nil, err
		}
		f, err := v.File()
		return struct {
			*engine.UserOpensView
			File *engine.BlocklistFile `json:"file"`
		}{v, f}, err
	})
}

// watched lists the records that are watched, which have numbers and no paths.
func (s *Server) watched(*http.Request) (any, error) { return s.Engine.WatchedRecords() }

// watchedAdd watches a record, whose path is kept nowhere.
func (s *Server) watchedAdd(r *http.Request) (any, error) {
	var req struct {
		Path string `json:"path"`
		Note string `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	rec, was, err := s.Engine.WatchRecord(req.Path, req.Note)
	if err != nil {
		return nil, err
	}
	list, err := s.Engine.WatchedRecords()
	return struct {
		*engine.WatchedRecords
		Number int  `json:"number"`
		Was    bool `json:"was"` // it was watched already
	}{list, rec.Number, was}, err
}

func (s *Server) watchedRemove(r *http.Request) (any, error) {
	var req struct {
		Number int `json:"number"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if err := s.Engine.UnwatchRecord(req.Number); err != nil {
		return nil, err
	}
	return s.Engine.WatchedRecords()
}

// clientMap is where the clients of a log are, by country.
func (s *Server) clientMap(r *http.Request) (any, error) {
	var req engine.MapRequest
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
	out, err := s.Engine.ClientMap(ctx, req)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil:
		return nil, &apiError{http.StatusRequestTimeout, "drawing the map took too long: pick a shorter range", "timeout"}
	case errors.Is(err, engine.ErrNoMap), errors.Is(err, engine.ErrNoDashboard):
		return nil, &apiError{http.StatusBadRequest, engine.ErrNoMap.Error(), "no_map"}
	}
	return out, err
}

// digest sums up a day of the logs, as the daily digest does, with labels in
// place of who it names if asked.
func (s *Server) digest(r *http.Request) (any, error) {
	var req engine.DigestRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := callerOf(r)
	req.Team = !c.Owner
	done, err := s.startQuery(c)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	d, err := s.Engine.DigestPage(ctx, req, time.Now())
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil:
		return nil, &apiError{http.StatusRequestTimeout, "summing up that day took too long: pick one of the logs", "timeout"}
	case errors.Is(err, engine.ErrNoDashboard):
		return nil, &apiError{http.StatusBadRequest, "none of these logs has a digest: it sums up those with a dashboard", "no_dashboard"}
	}
	return d, err
}

// replay writes a k6 script or vegeta targets that send a range's requests
// again; it sends nothing itself.
func (s *Server) replay(r *http.Request) (any, error) {
	var req engine.ReplayRequest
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
	out, err := s.Engine.Replay(ctx, req)
	switch {
	case errors.Is(err, engine.ErrNoDashboard):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_dashboard"}
	case errors.Is(err, engine.ErrNoReplay), errors.Is(err, engine.ErrReplayEmpty):
		return nil, &apiError{http.StatusBadRequest, err.Error(), "no_replay"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil:
		return nil, &apiError{http.StatusRequestTimeout, "making the script took too long: pick a shorter range", "timeout"}
	}
	return out, err
}

// curl builds a curl command that sends a logged request again.
func (s *Server) curl(r *http.Request) (any, error) {
	var req struct {
		engine.TraceRequest
		Redact bool `json:"redact"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	var c *engine.Curl
	var err error
	if req.Redact {
		c, err = s.Engine.RedactedCurl(r.Context(), req.TraceRequest)
	} else {
		c, err = s.Engine.Curl(r.Context(), req.TraceRequest)
	}
	switch {
	case errors.Is(err, engine.ErrNotFound):
		return nil, &apiError{http.StatusNotFound, "No request with that ID in these logs.", "not_found"}
	case errors.Is(err, engine.ErrHidden):
		return nil, &apiError{http.StatusUnprocessableEntity, "This request's path is hidden, so there is no telling what was asked for.", "hidden"}
	case errors.Is(err, engine.ErrNoCurl):
		return nil, &apiError{http.StatusUnprocessableEntity, "These logs don't record enough of the request to send it again.", "no_curl"}
	}
	return c, err
}

// maxRedactItems is the most values one redact call takes.
const maxRedactItems = 100000

// redact redacts the values of a report, a link or a curl command before
// they leave this computer: {"items":[{"col":"client_ip","value":…},
// {"filter":"user_agent","value":…}, {"value":"free text"}]} gives
// {"values":[…]} in the same order. The key stays here.
func (s *Server) redact(r *http.Request) (any, error) {
	rd := s.Engine.Redactor()
	if rd == nil {
		return nil, engine.ErrNoRedact
	}
	var req struct {
		Items []redact.Item `json:"items"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if len(req.Items) > maxRedactItems {
		return nil, badRequest(fmt.Sprintf("too many values to redact at once: at most %d", maxRedactItems))
	}
	return map[string][]string{"values": rd.Batch(req.Items)}, nil
}

// events adds ({"action":"add","time":…,"label":…,"note":…}), edits
// ({"action":"edit","id":…,"time":…,"label":…,"note":…}) or deletes
// ({"action":"delete","id":…}) an event marked on the charts, with its
// timeline note.
func (s *Server) events(r *http.Request) (any, error) {
	var req struct {
		Action string `json:"action"`
		Time   string `json:"time"`
		Label  string `json:"label"`
		Note   string `json:"note"`
		ID     string `json:"id"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	notFound := &apiError{http.StatusNotFound, "No such event; it may have been deleted already.", "not_found"}
	refused := func(err error) error {
		switch {
		case errors.Is(err, engine.ErrEventLabel), errors.Is(err, engine.ErrEventTime), errors.Is(err, engine.ErrEventNote):
			return badRequest(err.Error())
		case errors.Is(err, engine.ErrNotFound):
			return notFound
		case errors.Is(err, engine.ErrNotYours):
			return &apiError{http.StatusForbidden, "That event is someone else's: " + err.Error() + ".", "forbidden"}
		}
		return err
	}
	switch req.Action {
	case "add", "edit":
		t, err := engine.ParseEventTime(req.Time)
		if err != nil {
			return nil, badRequest(err.Error())
		}
		in := engine.EventInput{Time: t, Label: req.Label, Note: req.Note, Author: callerOf(r).author()}
		var ev engine.Event
		if req.Action == "add" {
			ev, err = s.Engine.AddEvent(in)
		} else {
			ev, err = s.Engine.EditEvent(req.ID, in)
		}
		if err != nil {
			return nil, refused(err)
		}
		return ev, nil
	case "delete":
		if err := s.Engine.DeleteEvent(req.ID, callerOf(r).author()); err != nil {
			return nil, refused(err)
		}
		return map[string]bool{"deleted": true}, nil
	}
	return nil, badRequest(`action must be "add", "edit" or "delete"`)
}

func (s *Server) reload(r *http.Request) (any, error) {
	st, err := s.Engine.Load(r.Context())
	if err != nil && !errors.Is(err, engine.ErrNoLogs) {
		return nil, &apiError{http.StatusInternalServerError, err.Error(), "error"}
	}
	return st, nil
}

// export is a plain form POST, so the browser streams the download to disk.
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := s.check(r, r.PostForm.Get("token"), canSQL); err != nil {
		status, msg, _ := errorReply(err)
		http.Error(w, msg, status)
		return
	}
	query := r.PostForm.Get("sql")
	if engine.CleanSQL(query) == "" {
		http.Error(w, "Export failed: query is empty", http.StatusBadRequest)
		return
	}
	c := callerOf(r)
	logSQL(r, query)
	done, err := s.startQuery(c)
	if err != nil {
		_, msg, _ := errorReply(err)
		http.Error(w, msg, http.StatusTooManyRequests)
		return
	}
	defer done()
	ctx, cancel := teamContext(r.Context(), c)
	defer cancel()
	name := sanitizeFilename(r.PostForm.Get("filename"))
	cw := &lazyWriter{w: w, start: func() {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}}
	redacted := r.PostForm.Get("redact") == "1"
	export := s.Engine.ExportCSV
	switch {
	case !c.Owner || s.Engine.HidePaths().Active():
		export = func(ctx context.Context, query, id string, w io.Writer) error {
			return s.Engine.ExportCSVReadOnly(ctx, query, id, w, redacted)
		}
	case redacted:
		export = s.Engine.ExportRedactedCSV
	}
	err = export(ctx, query, "", cw)
	if err != nil && !cw.started {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "Export failed: %v", err)
	}
}

func sanitizeFilename(n string) string {
	var b strings.Builder
	for _, c := range n {
		if c < 128 && (c == '.' || c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "results.csv"
	}
	return b.String()
}

// lazyWriter sets download headers only once the first bytes arrive, so a
// query that fails up front can still answer with an error page.
type lazyWriter struct {
	w       http.ResponseWriter
	start   func()
	started bool
}

func (l *lazyWriter) Write(p []byte) (int, error) {
	if !l.started {
		l.started = true
		l.start()
	}
	n, err := l.w.Write(p)
	_ = http.NewResponseController(l.w).Flush()
	return n, err
}

// savedList is what the Saved pane shows.
type savedList struct {
	Enabled bool            `json:"enabled"`
	Dir     string          `json:"dir,omitempty"`
	Queries []queries.Query `json:"queries"`
	// Encrypted: they are, in Dir (--encrypt-cache). Locked is how many more
	// there are that can't be read, encrypted with a key this run hasn't.
	Encrypted bool `json:"encrypted,omitempty"`
	Locked    int  `json:"locked,omitempty"`
}

func (s *Server) listQueries(r *http.Request) (any, error) {
	if s.Queries == nil {
		return savedList{Queries: []queries.Query{}}, nil
	}
	qs, locked, err := s.Queries.ListAll()
	if err != nil {
		return nil, queryError(err)
	}
	if s.Team != nil {
		authors := s.Team.QueryAuthors(s.Queries.Dir())
		for i := range qs {
			qs[i].Author = authors[s.Queries.Ref(qs[i].Name)]
		}
	}
	out := savedList{Enabled: true, Dir: s.Queries.Dir(), Queries: qs, Encrypted: s.Queries.Sealed(), Locked: locked}
	if !callerOf(r).Owner {
		out.Dir, out.Encrypted, out.Locked = "", false, 0 // where it is on this computer, and how
	}
	return out, nil
}

// queryAuthor is who on the team saved the query name: "" for the owner.
func (s *Server) queryAuthor(name string) string {
	if s.Team == nil || s.Queries == nil {
		return ""
	}
	return s.Team.QueryAuthor(s.Queries.Dir(), s.Queries.Ref(name))
}

// notYourQuery is the refusal for a teammate's change to a saved query
// someone else saved.
func notYourQuery(author string) error {
	whose := "the person running local-athena"
	if author != "" {
		whose = author
	}
	return &apiError{http.StatusForbidden, "that saved query is " + whose + "'s: you can change or delete only the ones you saved; save yours under another name", "forbidden"}
}

func (s *Server) savedStore() (*queries.Store, error) {
	if s.Queries == nil {
		return nil, &apiError{http.StatusNotFound, "saved queries are off (local-athena was started with --queries off)", "error"}
	}
	return s.Queries, nil
}

func (s *Server) getQuery(r *http.Request) (any, error) {
	st, err := s.savedStore()
	if err != nil {
		return nil, err
	}
	q, err := st.Get(r.PathValue("name"))
	if err != nil {
		return nil, queryError(err)
	}
	q.Author = s.queryAuthor(q.Name)
	return q, nil
}

func (s *Server) saveQuery(r *http.Request) (any, error) {
	st, err := s.savedStore()
	if err != nil {
		return nil, err
	}
	var req struct {
		SQL     string `json:"sql"`
		Replace bool   `json:"replace"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if err := queries.ValidName(name); err != nil {
		return nil, badRequest(err.Error())
	}
	c := callerOf(r)
	if !c.Owner {
		// The owner may open it in the SQL view, where SQL can do more. One
		// with placeholders is SQL once they are filled in.
		query := req.SQL
		if filled, err := s.Engine.FillIn(r.Context(), query, engine.DashboardRequest{}); err != nil {
			return nil, badRequest(err.Error())
		} else if filled != nil {
			query = filled.SQL
		}
		if err := s.Engine.CheckReadOnly(r.Context(), query); err != nil {
			return nil, badRequest("A query you save for everyone must be read-only SQL: " + err.Error() + ".")
		}
	}
	s.savingQueries.Lock()
	defer s.savingQueries.Unlock()
	author := s.queryAuthor(name)
	if !c.Owner {
		_, err := st.Get(name)
		switch {
		case err == nil && !strings.EqualFold(author, c.Person.Name):
			if !req.Replace {
				return nil, queryError(queries.ErrExists)
			}
			return nil, notYourQuery(author)
		case err != nil && !errors.Is(err, queries.ErrNotFound):
			return nil, queryError(err)
		}
	}
	q, err := st.Save(name, req.SQL, req.Replace)
	if err != nil {
		return nil, queryError(err)
	}
	// It is the caller's now: the owner's (no author), or the teammate's.
	if s.Team != nil && !strings.EqualFold(author, c.author()) {
		if err := s.Team.SetQueryAuthor(st.Dir(), st.Ref(name), c.author()); err != nil {
			return nil, err
		}
	}
	q.Author = c.author()
	return q, nil
}

func (s *Server) deleteQuery(r *http.Request) (any, error) {
	st, err := s.savedStore()
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	c := callerOf(r)
	s.savingQueries.Lock()
	defer s.savingQueries.Unlock()
	author := s.queryAuthor(name)
	if !c.Owner && !strings.EqualFold(author, c.Person.Name) {
		if _, err := st.Get(name); err != nil {
			return nil, queryError(err)
		}
		return nil, notYourQuery(author)
	}
	if err := st.Delete(name); err != nil {
		return nil, queryError(err)
	}
	if author != "" {
		if err := s.Team.SetQueryAuthor(st.Dir(), st.Ref(name), ""); err != nil {
			return nil, err
		}
	}
	return map[string]bool{"deleted": true}, nil
}

// queryError gives a saved-query error its status. None of them are SQL
// errors, which is what api assumes otherwise.
func queryError(err error) error {
	switch {
	case errors.Is(err, queries.ErrNotFound):
		return &apiError{http.StatusNotFound, err.Error(), "not_found"}
	case errors.Is(err, queries.ErrExists):
		return &apiError{http.StatusConflict, err.Error(), "exists"}
	}
	return badRequest(err.Error())
}
