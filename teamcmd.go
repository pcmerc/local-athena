package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/sso"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const teamUsage = `Usage: local-athena team <command> [flags]

Who the web UI is shared with in team mode (local-athena ./logs --team :8643).
Each person gets a link of their own, shown once when it is made: send it
to them privately, as it is how local-athena knows them. Only a hash of it
is kept. Everyone can see the dashboards, boards, traces, saved queries and
the reports kept for alerts; --can gives more, as some of:

  sql      run their own SQL in the SQL view, read-only (one SELECT, under
           the same lockdown as yours: no files but the logs, no network,
           no settings), and download it
  notes    add timeline notes, and change or delete their own
  queries  save queries everyone sees, and change or delete their own
  whois    look up who holds a client's address, which sends the address
           to its internet registry; and with --abuseipdb-key what is
           reported of it, which sends it to AbuseIPDB; and write an abuse
           report on it, which only you can send from here, or publish
           on AbuseIPDB

or all (the default) or view (none). Someone added before a right existed
keeps the rights they had: team rights NAME --can all gives the new one. Reloading the logs, the Ask box and
the team list are yours alone. Changes reach a running local-athena at
once: a revoked link stops working at its next request.

With single sign-on (local-athena --team :8643 --sso-issuer …; see the
README), someone given an email address (--email) signs in with your
identity provider as that address, which it must say is verified, instead
of using a link; they have no link. The first account that signs in as an
address is the only one that can, until the address is set again.
Revoking them, or changing their address or rights, ends their sign-in.

Commands:
  local-athena team add NAME [--can RIGHTS] [--email ADDRESS]
                                                put NAME on the team and make their link, or,
                                                with --email, have them sign in as ADDRESS
  local-athena team list                        everyone, their rights and when they were last seen
  local-athena team link NAME                   a new link for NAME; their old one stops working
  local-athena team rights NAME --can RIGHTS    change what NAME can do
  local-athena team email NAME ADDRESS|none     have NAME sign in as ADDRESS (their link stops
                                                working), or, with none, give them a link instead
  local-athena team revoke NAME                 NAME's link, or sign-in, stops working
  local-athena team log [--who NAME] [-n 50]    the newest requests on the team address

With --encrypt-cache the team list and the access log are encrypted: give these
commands the same --encrypt-cache as local-athena --team.

Flags:
`

func runTeam(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("local-athena team", flag.ContinueOnError)
	defDir := team.DefaultDir()
	if d := os.Getenv(envPrefix + "TEAM_DIR"); d != "" {
		defDir = d // as local-athena --team takes it
	}
	dir := fs.String("team-dir", defDir, "`folder` the team list and its access log are kept in")
	can := fs.String("can", "all", "what they can do on top of seeing: some of sql, notes, queries and whois (comma-separated), all, or view for none")
	who := fs.String("who", "", "log: only this person's requests")
	n := fs.Int("n", 50, "log: how many of the newest requests")
	email := fs.String("email", "", "add: the `address` they sign in as with single sign-on, in place of a link")
	var encrypt cachekey.Flag
	fs.Var(&encrypt, "encrypt-cache", "the key of the team list and the access log, as local-athena --team was given it: alone (the key in this machine's keychain), =env:NAME or =file:PATH")
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "with --encrypt-cache: the cache folder local-athena runs with")
	for _, name := range []string{"encrypt-cache", "cache-dir"} {
		if v := os.Getenv(envName(name)); v != "" {
			if err := fs.Set(name, v); err != nil {
				return fmt.Errorf("%s: %w", envName(name), err)
			}
		}
	}
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), teamUsage)
		printFlags(fs)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		fs.Usage()
		return errors.New("give a command: add, list, link, rights, email, revoke or log")
	}
	canSet, emailSet := false, false
	fs.Visit(func(f *flag.Flag) {
		canSet = canSet || f.Name == "can"
		emailSet = emailSet || f.Name == "email"
	})
	cmd, rest := pos[0], pos[1:]
	name, address := "", ""
	switch cmd {
	case "add", "link", "rights", "revoke":
		if len(rest) != 1 {
			return fmt.Errorf("team %s takes one name (in quotes if it has spaces)", cmd)
		}
		name = rest[0]
	case "email":
		if len(rest) != 2 {
			return errors.New("team email takes a name and an address, or none: local-athena team email NAME ADDRESS|none")
		}
		name, address = rest[0], rest[1]
		if strings.EqualFold(address, "none") {
			address = ""
		} else if address == "" {
			return errors.New("team email: give an address, or none to give them a link instead")
		}
	case "list", "log":
		if len(rest) != 0 {
			return fmt.Errorf("team %s takes no names: %s", cmd, strings.Join(rest, " "))
		}
	default:
		fs.Usage()
		return fmt.Errorf("unknown team command %q", cmd)
	}
	if canSet && cmd != "add" && cmd != "rights" {
		return fmt.Errorf("--can is for team add and team rights")
	}
	if cmd == "rights" && !canSet {
		return errors.New("team rights needs --can: what they can do now")
	}
	if emailSet && cmd != "add" {
		return fmt.Errorf("--email is for team add; local-athena team email %s ADDRESS changes someone's address", quoteName(name))
	}
	enc, release, err := heldKey(&encrypt, *cacheDir)
	if err != nil {
		return err
	}
	defer release()
	listKey, err := enc.sealer(teamPurpose)
	if err != nil {
		return err
	}
	logKey, err := enc.sealer(teamLogPurpose)
	if err != nil {
		return err
	}
	store, err := team.OpenSealed(*dir, listKey)
	if err != nil {
		return err
	}
	switch cmd {
	case "add":
		rights, err := team.ParseRights(*can)
		if err != nil {
			return err
		}
		p, token, err := store.Add(name, rights, *email)
		if errors.Is(err, team.ErrExists) {
			return fmt.Errorf("%s is on the team already; local-athena team link %q makes them a new link", name, name)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "Added %s, who can %s.\n", p.Name, rightsText(p.Can))
		if p.SignsIn() {
			printSignIn(w, store, p)
			return nil
		}
		printLink(w, store, token)
	case "link":
		p, token, err := store.NewLink(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "A new link for %s; the old one no longer works.\n", p.Name)
		printLink(w, store, token)
	case "rights":
		rights, err := team.ParseRights(*can)
		if err != nil {
			return err
		}
		p, err := store.SetRights(name, rights)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "%s can now %s.\n", p.Name, rightsText(p.Can))
	case "email":
		p, token, err := store.SetEmail(name, address)
		if err != nil {
			return err
		}
		if p.SignsIn() {
			fmt.Fprintf(w, "%s now signs in as %s; their link, if they had one, no longer works.\n", p.Name, p.Email)
			printSignIn(w, store, p)
			return nil
		}
		fmt.Fprintf(w, "%s no longer signs in; they have a link instead.\n", p.Name)
		printLink(w, store, token)
	case "revoke":
		p, err := store.Revoke(name)
		if err != nil {
			return err
		}
		if p.Email != "" {
			fmt.Fprintf(w, "Revoked %s: they can no longer sign in as %s, and are signed out. The access log keeps what they did.\n", p.Name, p.Email)
			return nil
		}
		fmt.Fprintf(w, "Revoked %s: their link no longer works. The access log keeps what they did.\n", p.Name)
	case "list":
		return listTeam(w, store, logKey, time.Now())
	case "log":
		return printTeamLog(w, store.Dir(), logKey, *n, *who)
	}
	return nil
}

// rightsText says what someone with rights can do.
func rightsText(rights []string) string {
	words := map[string]string{team.SQL: "run their own SQL", team.Notes: "add timeline notes", team.Queries: "save queries for everyone",
		team.Whois: "look up or report an address (whois, AbuseIPDB)"}
	parts := []string{"see the dashboards"}
	for _, r := range rights {
		parts = append(parts, words[r])
	}
	if len(parts) == 1 {
		return parts[0] + " (and nothing more)"
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// printSignIn says how p, who signs in, reaches the team address.
func printSignIn(w io.Writer, store *team.Store, p team.Person) {
	addr := teamAddressOf(store)
	if addr == "" {
		addr = "the team address (local-athena prints it when started with --team)"
	}
	fmt.Fprintf(w, "They sign in at %s with single sign-on, as %s, which the identity provider must say is verified.\n", addr, p.Email)
	fmt.Fprintln(w, "(local-athena --team needs --sso-issuer and the rest for that: see the README's Single sign-on.)")
}

// quoteName is name quoted for a command line, or NAME if there is none.
func quoteName(name string) string {
	if name == "" {
		return "NAME"
	}
	return fmt.Sprintf("%q", name)
}

// envTeamAddress is the team address the environment gives a local-athena
// started in it, such as this container's web UI.
func envTeamAddress() string {
	return teamAddress(cli{teamURL: os.Getenv(envPrefix + "TEAM_URL"), ssoURL: os.Getenv(envPrefix + "SSO_URL")})
}

// teamAddressOf is the team address, for links: the environment's, or the
// one last served on; "" before the first.
func teamAddressOf(store *team.Store) string {
	if a := envTeamAddress(); a != "" {
		return a
	}
	return store.Address()
}

func printLink(w io.Writer, store *team.Store, token string) {
	fmt.Fprintln(w, "Their link, shown this once (send it to them privately: whoever has it is them):")
	if addr := teamAddressOf(store); addr != "" {
		fmt.Fprintf(w, "  %s\n", server.TeamLink(addr, token))
		if envTeamAddress() == "" {
			fmt.Fprintln(w, "(That is the address local-athena --team last served on; if it has changed, put the new one before #token=.)")
		}
		return
	}
	fmt.Fprintf(w, "  https://THIS-COMPUTER:8643/#token=%s\n", token)
	fmt.Fprintln(w, "(Put the team address before #token=: local-athena prints it when started with --team.)")
}

func listTeam(w io.Writer, store *team.Store, key *sealed.Key, now time.Time) error {
	people, err := store.People()
	if err != nil {
		return err
	}
	if len(people) == 0 {
		fmt.Fprintln(w, "No one is on the team yet: local-athena team add NAME puts someone on it.")
		return nil
	}
	seen, locked := team.LastSeen(store.Dir(), key)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCAN\tADDED\tLAST SEEN\tLINK OR SIGN-IN")
	for _, p := range people {
		can := "view"
		if len(p.Can) > 0 {
			can = strings.Join(p.Can, ",")
		}
		last := "never"
		if t, ok := seen[strings.ToLower(p.Name)]; ok {
			last = ago(now, t)
		} else if locked > 0 {
			last = "?"
		}
		link := "works (made " + p.Linked.Local().Format("2006-01-02") + ")"
		switch {
		case !p.Active():
			link = "revoked " + p.Revoked.Local().Format("2006-01-02")
		case p.SignsIn() && p.Subject == "":
			link = "signs in as " + p.Email + " (not yet)"
		case p.SignsIn():
			link = "signs in as " + p.Email
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, can, p.Added.Local().Format("2006-01-02"), last, link)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if locked > 0 {
		eprintln(lockedLines(locked, key))
	}
	return nil
}

// lockedLines says that n lines of the access log can't be read.
func lockedLines(n int, key *sealed.Key) string {
	if key == nil {
		return "note: " + plural(n, "line") + " of the access log can't be read, being encrypted: give the --encrypt-cache that local-athena --team has."
	}
	return "note: " + plural(n, "line") + " of the access log can't be read: encrypted with another key, or damaged."
}

// teamLogPurpose is what the key for the access log is made for.
const teamLogPurpose = "access log"

// ago is how long before now t was, roughly.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return t.Local().Format("2006-01-02")
}

func printTeamLog(w io.Writer, dir string, key *sealed.Key, n int, who string) error {
	list, locked, err := team.ReadLog(dir, key, n, who)
	if err != nil {
		return err
	}
	if locked > 0 {
		defer eprintln(lockedLines(locked, key))
	}
	if len(list) == 0 && locked > 0 {
		return nil
	}
	if len(list) == 0 {
		fmt.Fprintln(w, "Nothing in the access log yet.")
		return nil
	}
	for _, e := range list {
		whoText := e.Who
		if whoText == "" {
			whoText = "-"
		}
		// The path and SQL are what the client sent: shown so that no
		// escape sequence in them reaches the terminal.
		line := fmt.Sprintf("%s  %-12s %-15s %s %s  %d  %dms", e.Time.Local().Format("2006-01-02 15:04:05"), whoText, e.IP,
			e.Method, termsafe.Line(e.Path), e.Status, e.MS)
		if e.Note != "" {
			line += "  (" + termsafe.Line(e.Note) + ")"
		}
		if e.SQL != "" {
			line += "  " + termsafe.Line(e.SQL)
		}
		fmt.Fprintln(w, line)
	}
	return nil
}

// teamStart is team mode as local-athena starts it.
type teamStart struct {
	srv   *server.Server
	store *team.Store
	log   *team.Log
	cert  *team.Cert
	addr  string
	// ssoSecretFile: the client secret's file is readable by others.
	ssoSecretFile bool
	inContainer   bool
}

// startTeam opens the team folder, its access log and the certificate,
// for srv to serve the team address with.
func startTeam(c cli, srv *server.Server, sources []engine.Source, enc *encryption, inContainer bool) (*teamStart, error) {
	listKey, err := enc.sealer(teamPurpose)
	if err != nil {
		return nil, err
	}
	store, err := team.OpenSealed(c.teamDir, listKey)
	if err != nil {
		return nil, err
	}
	if listKey != nil {
		if done, err := store.Encrypt(); err != nil {
			eprintf("warning: the team list in %s stays in plain text: %v\n", store.Dir(), err)
		} else if done {
			eprintf("Encrypted the team list in %s; the plain one is gone. The local-athena team commands take the same --encrypt-cache from now on.\n", store.Dir())
		}
	}
	// The served folders are what SQL on the web UI can read, teammates'
	// included: the access log, the team list and a key are not to be.
	keep := []string{store.Dir()}
	if c.teamKey != "" {
		keep = append(keep, c.teamKey)
	}
	for _, p := range keep {
		if err := outsideSources(p, sources); err != nil {
			return nil, err
		}
	}
	var cert *team.Cert
	if c.teamCert != "" {
		cert, err = team.LoadCert(c.teamCert, c.teamKey, inContainer)
	} else {
		names := team.LocalNames()
		if inContainer {
			// The container's own name and address are new with each
			// container, and nobody outside uses them: with them in it, the
			// certificate, which teammates check, would be new each time too.
			names = []string{"localhost", "127.0.0.1", "::1"}
		}
		if host, _, err := net.SplitHostPort(c.teamAddr); err == nil && host != "" {
			names = append(names, host)
		}
		names = append(names, srv.AllowedHosts...)
		cert, err = team.SelfSigned(store.Dir(), names, time.Now())
	}
	if err != nil {
		return nil, err
	}
	key, err := enc.sealer(teamLogPurpose)
	if err != nil {
		return nil, err
	}
	if key != nil {
		// What runs without --encrypt-cache left. The log goes on without it.
		if n, err := team.SealLog(store.Dir(), key); err != nil {
			eprintf("warning: the team's access log from before --encrypt-cache stays in plain text: %v\n", err)
		} else if n > 0 {
			eprintf("Encrypted the team's access log from before (%s); the plain one is deleted.\n", plural(n, "line"))
		}
	}
	log, err := team.OpenLog(store.Dir(), key)
	if err != nil {
		return nil, fmt.Errorf("cannot open the team's access log: %w", err)
	}
	if q := srv.Queries; q != nil && q.Sealed() {
		// The list says who saved which query, by its name before it was
		// encrypted: openSaved changed that for those it took over. Any other
		// is of a query that is gone, and must not name whose another is.
		err := store.RenameQueries(q.Dir(), func(name string) string {
			if queries.IsRef(name) || q.HasPlain(name) {
				return name
			}
			return ""
		})
		if err != nil {
			return nil, fmt.Errorf("the team list: %w", err)
		}
	}
	srv.Team, srv.TeamLog = store, log
	return &teamStart{srv: srv, store: store, log: log, cert: cert, inContainer: inContainer}, nil
}

// outsideSources returns an error if path is in one of the served folders.
func outsideSources(path string, sources []engine.Source) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	abs = resolveLinks(abs)
	for _, s := range sources {
		src := resolveLinks(s.Path)
		rel, err := filepath.Rel(src, abs)
		if err != nil {
			continue
		}
		if rel == "." || !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
			return fmt.Errorf("%s is inside %s, which SQL on the web UI can read, teammates' included: keep it elsewhere (--team-dir, --team-key)", path, s.Path)
		}
	}
	return nil
}

// resolveLinks is path with its links followed, as far as it exists: a
// file not made yet, in a folder reached through a link, is still found.
func resolveLinks(path string) string {
	rest := ""
	for p := path; ; {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

func (t *teamStart) listen(addr string) error {
	if err := t.srv.ListenTeam(addr, t.cert); err != nil {
		return err
	}
	t.addr = addr
	// For links made on the command line.
	return t.store.SaveAddress(t.srv.TeamURL())
}

// claimName is the name of a claim in an ID token.
var claimName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$`)

// startSSO turns on single sign-on for the team address, as the --sso
// flags say. The provider is asked for its keys at the first sign-in, so
// local-athena starts while it can't be reached.
func (t *teamStart) startSSO(c cli, getenv func(string) string) error {
	if c.ssoIssuer == "" {
		return nil
	}
	secret := ""
	if c.ssoClientSecret != "" {
		var err error
		if secret, err = secretFrom("--sso-client-secret", c.ssoClientSecret, "client secret", getenv); err != nil {
			return err
		}
	}
	base := c.ssoURL
	if base == "" {
		base = t.srv.TeamURL()
	}
	p, err := sso.New(sso.Config{Issuer: c.ssoIssuer, ClientID: c.ssoClientID, ClientSecret: secret,
		RedirectURL: strings.TrimSuffix(base, "/") + "/sso/callback", VerifiedClaim: c.ssoClaim})
	if err != nil {
		return err
	}
	t.srv.SSO = p
	t.ssoSecretFile = c.ssoClientSecret != "" && !strings.HasPrefix(strings.TrimSpace(c.ssoClientSecret), "env:") && tokenFileReadable(strings.TrimSpace(c.ssoClientSecret))
	return nil
}

func (t *teamStart) report() {
	url := t.srv.TeamURL()
	eprintf("\nTeam address: %s (HTTPS only; access log in %s)\n", url, t.log.Path())
	kind := "from --team-cert"
	if t.cert.SelfSigned {
		kind = "self-signed"
	}
	eprintf("  Certificate (%s), SHA-256 fingerprint:\n    %s\n", kind, t.cert.Fingerprint)
	if t.cert.SelfSigned {
		eprintln("  Browsers warn about a self-signed certificate: have teammates check that the fingerprint theirs shows is this one before they go on.")
		if t.cert.Made {
			eprintln("  The certificate was just made (the first run, a new address, or the old one ran out), so browsers ask about it anew.")
		}
	}
	if t.cert.Warning != "" {
		eprintln("  warning: " + t.cert.Warning)
	}
	if host, port, err := net.SplitHostPort(t.addr); err == nil && t.srv.TeamAddress == "" {
		switch {
		case t.inContainer:
			eprintln("  note: that is the container's own address: say where teammates reach it with --team-url https://…, for their links and the certificate to go by")
		case isLoopbackHost(host):
			eprintln("  note: the team address is on loopback, so only this computer can reach it")
		case host == "" || host == "0.0.0.0" || host == "::":
			if hn, err := os.Hostname(); err == nil && hn != "" {
				eprintf("  On every address: teammates can also use https://%s/ where their computers find this one by that name.\n", net.JoinHostPort(strings.ToLower(hn), port))
			}
		}
	}
	if p := t.srv.SSO; p != nil {
		eprintf("  Single sign-on with %s, as the email address on the team list. The redirect URI to give the provider:\n    %s\n", p.Issuer(), p.RedirectURL())
		if t.ssoSecretFile {
			eprintln("  warning: other users on this machine can read the client secret's file; run chmod o-r on it")
		}
	}
	people, err := t.store.People()
	if err != nil {
		eprintln("  warning: " + err.Error())
		return
	}
	var active, signIn []string
	for _, p := range people {
		if p.Active() {
			active = append(active, p.Name)
			if p.SignsIn() {
				signIn = append(signIn, p.Name)
			}
		}
	}
	switch {
	case t.srv.SSO == nil && len(signIn) > 0:
		eprintf("  note: %s sign in with single sign-on, which is off (no --sso-issuer), so can't reach the team address; local-athena team email NAME none gives one a link instead\n", strings.Join(signIn, ", "))
	case t.srv.SSO != nil && len(signIn) == 0:
		eprintln("  note: no one on the team has an email address, so no one signs in yet: local-athena team email NAME ADDRESS, or team add NAME --email ADDRESS")
	}
	if len(active) == 0 {
		eprintln("  No one is on the team yet: add someone with the Team button, or local-athena team add NAME, which makes their link.")
		return
	}
	eprintf("  On the team: %s. Add someone with the Team button, or local-athena team add NAME.\n", strings.Join(active, ", "))
}

func (t *teamStart) close() {
	if t != nil && t.log != nil {
		t.log.Close()
	}
}
