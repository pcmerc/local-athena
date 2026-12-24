package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// The incident reports that go with alerts and the daily digest
// (--alert-report): attached to mail, and kept in a folder that the other
// messages name (--alert-report-dir) and the web UI lists, for as long as
// --alert-report-keep says.

const (
	// alertReportWait is the longest an alert waits for its report.
	alertReportWait = time.Minute
	// digestReportWait is the longest the digest waits for all of its.
	digestReportWait = 10 * time.Minute
	// maxAttached bounds the reports attached to one mail, before the
	// third that base64 adds: many servers take 25 MB, some only 10 or so.
	maxAttached = 7 << 20
	// minReportKeep is the least --alert-report-keep takes: a message's link
	// should open for whoever sees it.
	minReportKeep = time.Hour
	// clearEvery is how often the reports past their time are looked for.
	clearEvery = time.Hour
)

// alertReportSpec is what --alert-report asks for.
type alertReportSpec struct {
	on, redact, markdown bool
	keep                 time.Duration // how long one stays in the folder, 0 for good
}

func parseAlertReport(v string) (alertReportSpec, error) {
	s := alertReportSpec{}
	full, html := false, false
	for w := range strings.SplitSeq(strings.ToLower(v), ",") {
		switch w = strings.TrimSpace(w); w {
		case "":
		case "full":
			full = true
		case "redacted":
			s.redact = true
		case "html":
			html = true
		case "md", "markdown":
			s.markdown = true
		default:
			return s, fmt.Errorf("--alert-report %s: give full or redacted, and md after a comma for Markdown instead of a page", termsafe.Line(w))
		}
	}
	s.on = full || s.redact || html || s.markdown
	switch {
	case s.on && full == s.redact:
		// What leaves this machine is the user's to say.
		return s, errors.New("--alert-report: say what the reports show: full (addresses, user names and the rest as logged) or redacted (as the page's redacted reports are)")
	case html && s.markdown:
		return s, errors.New("--alert-report: give html or md, not both")
	}
	return s, nil
}

// parseReportKeep reads --alert-report-keep: an age, or off.
func parseReportKeep(v string) (time.Duration, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "off" || v == "0" {
		return 0, nil
	}
	d, err := parseAge(v)
	if err != nil {
		return 0, fmt.Errorf("--alert-report-keep: %w", err)
	}
	if d < minReportKeep {
		return 0, fmt.Errorf("--alert-report-keep %s: at least %s, or off to keep every report", v, humanDuration(minReportKeep))
	}
	return d, nil
}

// checkAlertReport is --alert-report, --alert-report-dir and
// --alert-report-keep, checked against the rest.
func checkAlertReport(c cli, targets []notify.Target) (alertReportSpec, error) {
	s, err := parseAlertReport(c.alertReport)
	if err == nil {
		s.keep, err = parseReportKeep(c.alertReportKeep)
	}
	mail := slices.ContainsFunc(targets, func(t notify.Target) bool { return t.Kind == notify.Email })
	switch {
	case err != nil:
		return s, err
	case !s.on && c.alertReportDir != "":
		return s, errors.New("--alert-report-dir keeps the reports --alert-report makes: give --alert-report full or redacted with it")
	case s.keep > 0 && c.alertReportDir == "":
		return s, errors.New("--alert-report-keep clears the folder --alert-report-dir keeps reports in: give that too")
	case !s.on:
		return s, nil
	case !c.follow || len(c.alerts) == 0 && len(c.slos) == 0 && c.digest == "":
		return s, errors.New("--alert-report goes with --follow and --alert, --slo or --digest; to write a report now, run local-athena report")
	case !mail && c.alertReportDir == "":
		return s, errors.New("--alert-report: only mail can carry a report (--notify email:…); for the other destinations, give --alert-report-dir a folder to keep them in, which their messages name")
	}
	return s, nil
}

// alertReports makes the reports, one at a time, and sends the alerts that
// wait for one.
type alertReports struct {
	alertReportSpec
	dir string // where they are kept, "" for nowhere
	// links are to the page that opens the ones kept, if there is one.
	links alertLinks
	mail  bool // some go by mail
	n     *notify.Notifier

	page  report.Page
	stats func() engine.LoadStats
	ready chan struct{} // closed once the two above are set

	queue  chan alertJob
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	clears sync.WaitGroup // clearing the folder, until ctx ends
	mu     sync.Mutex     // guards closed, and sending to queue
	closed bool
	// made are the reports of the alerts that came at the same time: two
	// rules on one table often want the same one. run's.
	made map[string]*report.Report
}

type alertJob struct {
	a  engine.AlertChange
	m  notify.Message
	at time.Time
}

// newAlertReports is nil when none are asked for. The folder is made, and
// tried, so that a wrong one is known now rather than at the first alert.
func newAlertReports(s alertReportSpec, folder string, targets []notify.Target, n *notify.Notifier, links alertLinks) (*alertReports, error) {
	if !s.on {
		return nil, nil
	}
	dir := ""
	if folder != "" {
		var err error
		// Whole, as the messages are read elsewhere.
		if dir, err = filepath.Abs(folder); err == nil {
			err = os.MkdirAll(dir, 0o700)
		}
		if err != nil {
			return nil, fmt.Errorf("--alert-report-dir: %w", err)
		}
		f, err := os.CreateTemp(dir, ".local-athena-*")
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("--alert-report-dir %s: local-athena can't write there (it runs as user %d): %w", termsafe.Line(dir), os.Getuid(), err)
		}
		if err != nil {
			return nil, fmt.Errorf("--alert-report-dir: %w", err)
		}
		f.Close()
		os.Remove(f.Name())
	}
	r := &alertReports{alertReportSpec: s, dir: dir, links: links, n: n, ready: make(chan struct{}), queue: make(chan alertJob, 64), done: make(chan struct{}),
		mail: slices.ContainsFunc(targets, func(t notify.Target) bool { return t.Kind == notify.Email })}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	go r.run()
	return r, nil
}

// served is the folder the web UI lists and opens kept reports from, "" for
// none.
func (r *alertReports) served() string {
	if r == nil {
		return ""
	}
	return r.dir
}

// start lets it make reports, from the web UI's own pages in this process,
// and clear the old ones.
func (r *alertReports) start(e *engine.Engine, saved *queries.Store, origin string) {
	if r == nil {
		return
	}
	r.page, r.stats = reportPage(e, saved, origin), e.Stats
	close(r.ready)
	if r.dir != "" && r.keep > 0 {
		r.clears.Go(r.clear)
	}
}

// clear removes the reports past their time, now and every so often.
func (r *alertReports) clear() {
	every := time.NewTicker(clearEvery)
	defer every.Stop()
	said := ""
	for {
		n, err := clearReports(r.dir, r.keep, time.Now())
		stamp := time.Now().Format("15:04:05")
		if n > 0 {
			eprintf("%s %s over %s old removed from %s\n", stamp, plural(n, "report"), humanDuration(r.keep), termsafe.Line(r.dir))
		}
		if err != nil && err.Error() != said { // once, not every hour
			said = err.Error()
			eprintf("%s old reports not removed: %s\n", stamp, termsafe.Line(said))
		}
		select {
		case <-every.C:
		case <-r.ctx.Done():
			return
		}
	}
}

// halfReport is the name of a report still being written: one that is as
// old as those to remove was never finished.
var halfReport = regexp.MustCompile(`^\.local-athena-[0-9]+$`)

// clearReports removes the reports in dir made over age ago, and says how
// many. Only what has a report's name goes, a file straight in the folder:
// the folder may hold other things too. The error is the first one's.
func clearReports(dir string, age time.Duration, now time.Time) (int, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	names, first := d.Readdirnames(-1)
	d.Close()
	n := 0
	for _, name := range names {
		half := halfReport.MatchString(name)
		if !half && !server.IsReportName(name) {
			continue
		}
		fi, err := root.Lstat(name)
		if err != nil || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) <= age {
			continue
		}
		switch err := root.Remove(name); {
		case err == nil && !half:
			n++
		case err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil:
			first = err
		}
	}
	return n, first
}

// reportPage is the web UI for reports to be taken from, by calling it: it
// listens on no port.
func reportPage(e *engine.Engine, saved *queries.Store, origin string) report.Page {
	srv := server.New(e)
	srv.Queries, srv.Version = saved, version
	return report.Page{Handler: srv.Handler(), Token: srv.Token, Origin: origin}
}

// close sends what waits as it is, without reports.
func (r *alertReports) close() {
	if r == nil {
		return
	}
	r.cancel()
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
	<-r.done
	r.clears.Wait()
}

// carries is whether messages to k have a report, or name one. A page to
// PagerDuty or Opsgenie goes at once, without.
func (r *alertReports) carries(k notify.Kind) bool {
	return k.TakesDigest() && (k == notify.Email || r.dir != "")
}

// send sends m, and what goes with a, to where it goes.
func (r *alertReports) send(a engine.AlertChange, m notify.Message) {
	r.n.SendTo(func(k notify.Kind) bool { return !r.carries(k) }, m)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		select {
		case r.queue <- alertJob{a, m, time.Now()}:
			return
		default:
			m.NoFile = "too many alerts came at once"
		}
	}
	r.n.SendTo(r.carries, m)
}

func (r *alertReports) run() {
	defer close(r.done)
	select {
	case <-r.ready:
	case <-r.ctx.Done():
	}
	for j := range r.queue {
		m := j.m
		if req, ok := r.request(j.a); ok {
			r.add(&m, j, req)
		}
		r.n.SendTo(r.carries, m)
		if len(r.queue) == 0 {
			r.made = nil
		}
	}
}

// add makes j's report and puts it with m, or says there why not.
func (r *alertReports) add(m *notify.Message, j alertJob, req report.Request) {
	ctx, cancel := context.WithDeadline(r.ctx, j.at.Add(alertReportWait))
	defer cancel()
	rep, err := r.make(ctx, req)
	if err != nil {
		m.NoFile = r.why(ctx, "the report for "+j.a.Rule+" on "+j.a.Table, err)
		return
	}
	ext := filepath.Ext(rep.Name)
	r.put(m, j.a.Table, notify.File{Name: strings.TrimSuffix(rep.Name, ext) + "-" + r.ruleName(j.a) + ext, Text: rep.Text})
}

// ruleName is an alert's rule in its report's name: two may fire on one
// stretch of a table, and each report explains its own. Of a redacted one it
// is the rule's number and what it measures: the page redacts a path such as
// /users/1234 in what it writes, and the name must not have it either.
func (r *alertReports) ruleName(a engine.AlertChange) string {
	if r.redact {
		return fmt.Sprintf("alert-%d-%s", a.Nth, slug(a.Metric))
	}
	return ruleSlug(a.Rule)
}

// ruleSlug is a rule as its reports' names have it: 5xx-over-2.
func ruleSlug(rule string) string {
	return slug(strings.NewReplacer(">", " over ", "<", " under ").Replace(rule))
}

// reportRules turns a rule in a report's name back into the one of rules it
// is, for the list of reports: "" when it is none of them, or could be two.
func reportRules(rules []engine.AlertRule) func(string) string {
	by := map[string]string{}
	for _, r := range rules {
		s := ruleSlug(r.Text)
		if old, ok := by[s]; ok && old != r.Text {
			by[s] = ""
		} else {
			by[s] = r.Text
		}
	}
	return func(s string) string { return by[s] }
}

// make is the report for req, without its explanation if it has none.
func (r *alertReports) make(ctx context.Context, req report.Request) (*report.Report, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	key, _ := json.Marshal(req)
	if rep := r.made[string(key)]; rep != nil {
		return rep, nil
	}
	rep, err := report.Make(ctx, r.page, req)
	if err != nil && ctx.Err() == nil && req.ExplainFrom != "" {
		plain := req
		plain.ExplainFrom, plain.ExplainTo = "", ""
		rep, err = report.Make(ctx, r.page, plain)
	}
	if err != nil {
		return nil, err
	}
	if r.made == nil {
		r.made = map[string]*report.Report{}
	}
	r.made[string(key)] = rep
	return rep, nil
}

// put attaches f, on table, to m, and keeps it in the folder.
func (r *alertReports) put(m *notify.Message, table string, f notify.File) {
	f.Type = "text/html"
	if r.markdown {
		f.Type = "text/markdown"
	}
	if r.mail {
		size := len(f.Text)
		for _, o := range m.Files {
			size += len(o.Text)
		}
		if size <= maxAttached {
			m.Files = append(m.Files, f)
		} else {
			m.NoFile = "some are too large together to attach"
		}
	}
	if r.dir == "" {
		return
	}
	path, err := saveReport(r.dir, f.Name, f.Text)
	stamp := time.Now().Format("15:04:05")
	if err != nil {
		eprintf("%s report not kept: %v\n", stamp, err)
		if !slices.ContainsFunc(m.Files, func(o notify.File) bool { return o.Name == f.Name }) {
			m.NoFile = "it could not be written (local-athena's terminal says why)"
		}
		return
	}
	link := r.links.report(filepath.Base(path))
	m.Saved = append(m.Saved, notify.Kept{Path: path, Link: link, Table: table})
	if link != "" {
		link = "\n  " + link
	}
	eprintf("%s report: %s%s\n", stamp, termsafe.Line(path), link)
}

// why says on the terminal what went wrong with what, and is what the
// message says of it: nothing that may have come from the logs.
func (r *alertReports) why(ctx context.Context, what string, err error) string {
	switch {
	case r.ctx.Err() != nil:
		return "local-athena stopped before it was made"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		eprintf("%s %s took too long, and was left out\n", time.Now().Format("15:04:05"), termsafe.Line(what))
		return "it took too long"
	}
	eprintf("%s %s could not be made: %s\n", time.Now().Format("15:04:05"), termsafe.Line(what), termsafe.Line(err.Error()))
	return "it could not be made (local-athena's terminal says why)"
}

// request is the report an alert gets: its stretch of the logs, explained
// against what came before.
func (r *alertReports) request(a engine.AlertChange) (report.Request, bool) {
	if a.Metric == "unhidden" {
		// A report shows the logs, and these have what nobody should send on.
		return report.Request{}, false
	}
	select {
	case <-r.ready:
	default:
		return report.Request{}, false // stopped before the web UI was up
	}
	if !slices.ContainsFunc(r.stats().Tables, func(t engine.TableStats) bool { return t.Table == a.Table && t.Dashboard }) {
		return report.Request{}, false
	}
	req := alertView(a)
	req.Redact, req.Markdown = r.redact, r.markdown
	return req, true
}

// sendDigest sends m, the digest d, with a report on each table that has
// something in it.
func (r *alertReports) sendDigest(ctx context.Context, d *engine.Digest, m notify.Message) {
	r.n.SendTo(func(k notify.Kind) bool { return !r.carries(k) }, m)
	ctx, cancel := context.WithTimeout(ctx, digestReportWait)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	for _, t := range digestTables(d) {
		rep, err := report.Make(ctx, r.page, report.Request{Table: t, From: at(d.From), To: at(d.To), Redact: r.redact, Markdown: r.markdown})
		if err != nil {
			m.NoFile = t + "'s: " + r.why(ctx, "the digest's report on "+t, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		r.put(&m, t, notify.File{Name: rep.Name, Text: rep.Text})
	}
	r.n.SendTo(r.carries, m)
}

// slug is a rule as part of a file's name.
func slug(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' {
			b.WriteRune(c)
		} else if n := b.Len(); n > 0 && b.String()[n-1] != '-' {
			b.WriteByte('-')
		}
		if b.Len() >= 60 {
			break
		}
	}
	return strings.Trim(b.String(), "-.")
}

// saveReport writes a report to name in dir, whole or not at all: a name
// that is there already is replaced, a link not followed.
func saveReport(dir, name, text string) (string, error) {
	f, err := os.CreateTemp(dir, ".local-athena-*") // 0600: it holds what the logs do
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, filepath.Base(name))
	_, err = io.WriteString(f, text)
	// A folder made for a group to share (chmod 2770: it writes there, and
	// what is made there is the group's) has reports it can read: how
	// someone reads what a container, another user, keeps for them.
	if fi, serr := os.Stat(dir); serr == nil && fi.Mode()&fs.ModeSetgid != 0 && fi.Mode().Perm()&0o020 != 0 {
		err = errors.Join(err, f.Chmod(0o640))
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return path, nil
}

// text says what --alert-report does, for the terminal.
func (r *alertReports) text() string {
	what := "in full"
	if r.redact {
		what = "redacted"
	}
	var to []string
	if r.mail {
		to = append(to, "attached to the mail")
	}
	if r.dir != "" {
		kept := "kept in " + termsafe.Line(r.dir)
		if r.keep > 0 {
			kept += " for " + humanDuration(r.keep)
		}
		if r.links.base != "" {
			kept += ", each with a link that opens it"
		}
		to = append(to, kept)
	}
	return fmt.Sprintf("Each comes with an incident report, %s, %s.", what, strings.Join(to, " and "))
}

// originOf is a page's address without what follows the host.
func originOf(page string) string {
	u, err := url.Parse(page)
	if err != nil || u.Host == "" {
		return "http://127.0.0.1:8642"
	}
	return u.Scheme + "://" + u.Host
}
