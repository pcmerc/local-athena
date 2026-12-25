package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestParseAlertReport(t *testing.T) {
	for v, want := range map[string]alertReportSpec{
		"":               {},
		"full":           {on: true},
		"Redacted":       {on: true, redact: true},
		"redacted, md":   {on: true, redact: true, markdown: true},
		"html,full":      {on: true},
		"markdown,full":  {on: true, markdown: true},
		"full,link":      {on: true, byMail: mailLink},
		"LINK,redacted":  {on: true, redact: true, byMail: mailLink},
		"full,md,attach": {on: true, markdown: true, byMail: mailAttach},
	} {
		if got, err := parseAlertReport(v); err != nil || got != want {
			t.Errorf("%q: %+v %v", v, got, err)
		}
	}
	// What leaves the machine is never a default.
	for _, v := range []string{"on", "md", "html", "full,redacted", "full,md,html", "pdf,full", "link", "attach", "full,link,attach"} {
		if got, err := parseAlertReport(v); err == nil {
			t.Errorf("%q: %+v", v, got)
		}
	}
}

func testTargets(t *testing.T, specs ...string) []notify.Target {
	t.Helper()
	var out []notify.Target
	for _, s := range specs {
		tg, err := notify.Parse(s, func(k string) string {
			return map[string]string{notify.EnvSMTPHost: "127.0.0.1", notify.EnvSMTPFrom: "a@example.com"}[k]
		})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tg)
	}
	return out
}

func TestCheckAlertReport(t *testing.T) {
	mail, hook := testTargets(t, "email:ops@example.com"), testTargets(t, "https://hooks.example.com/x")
	watch := cli{follow: true, alerts: alertFlags{engine.AlertRule{}}}
	with := func(c cli, report, dir string) cli { c.alertReport, c.alertReportDir = report, dir; return c }
	for name, c := range map[string]struct {
		c  cli
		to []notify.Target
		ok bool
	}{
		"none":              {watch, hook, true},
		"mail":              {with(watch, "full", ""), mail, true},
		"mail and a hook":   {with(watch, "redacted", ""), append(hook, mail...), true},
		"a hook, a folder":  {with(watch, "full", "reports"), hook, true},
		"a folder only":     {with(watch, "full", "reports"), nil, true},
		"digest":            {with(cli{follow: true, digest: "09:00"}, "full", ""), mail, true},
		"a link":            {with(watch, "full,link", "reports"), mail, true},
		"a link, a hook":    {with(watch, "full,link", "reports"), hook, true},
		"a link, no folder": {with(watch, "full,link", ""), mail, false},
		"attached":          {with(watch, "full,attach", ""), mail, true},
		"objective":         {with(cli{follow: true, slos: sloFlags{engine.SLO{}}}, "full", ""), mail, true},
		"a hook alone":      {with(watch, "full", ""), hook, false},
		"no destination":    {with(watch, "full", ""), nil, false},
		"a folder, unsaid":  {with(watch, "", "reports"), mail, false},
		"nothing watched":   {with(cli{follow: true}, "full", ""), mail, false},
		"no follow":         {with(cli{check: true, alerts: watch.alerts}, "full", ""), mail, false},
	} {
		if _, err := checkAlertReport(c.c, c.to); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReportKeep(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "off": 0, "OFF": 0, "0": 0, "30d": 30 * 24 * time.Hour, " 12h ": 12 * time.Hour, "1h": time.Hour} {
		if got, err := parseReportKeep(in); err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"30", "5m", "-3d", "0d", "a week", "30d,5GB"} {
		if got, err := parseReportKeep(in); err == nil {
			t.Errorf("%q: %v", in, got)
		}
	}
	c := cli{follow: true, alerts: alertFlags{engine.AlertRule{}}, alertReport: "full", alertReportDir: "reports", alertReportKeep: "30d"}
	if s, err := checkAlertReport(c, nil); err != nil || s.keep != 30*24*time.Hour || !s.on {
		t.Errorf("%+v, %v", s, err)
	}
	c.alertReportDir = ""
	if _, err := checkAlertReport(c, testTargets(t, "email:ops@example.com")); err == nil || !strings.Contains(err.Error(), "--alert-report-dir") {
		t.Errorf("no folder: %v", err)
	}
}

// Clearing the folder takes the reports past their time, and nothing else
// that is in it.
func TestClearReports(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	outside := filepath.Join(t.TempDir(), "incident-outside.html")
	write := func(path string, age time.Duration) {
		t.Helper()
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	day := 24 * time.Hour
	for name, age := range map[string]time.Duration{
		"incident-alb_logs-old.html": 31 * day, "incident-alb_logs-old.md": 400 * day, ".local-athena-123456": 31 * day,
		"incident-alb_logs-new.html": 29 * day, "incident-alb_logs-ahead.html": -day, ".local-athena-654321": time.Minute,
		"notes.html": 400 * day, "incident-alb_logs-old.html.bak": 400 * day, ".local-athena-key": 400 * day, "incident-photos.zip": 400 * day,
	} {
		write(filepath.Join(dir, name), age)
	}
	write(outside, 400*day)
	sub := filepath.Join(dir, "incident-dir.html")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(sub, "incident-in.html"), 400*day)
	if err := os.Chtimes(sub, now.Add(-400*day), now.Add(-400*day)); err != nil {
		t.Fatal(err)
	}
	links := 0
	if runtime.GOOS != "windows" {
		links = 1
		if err := os.Symlink(outside, filepath.Join(dir, "incident-link.html")); err != nil {
			t.Fatal(err)
		}
	}
	n, err := kept.New(dir, nil).Clear(30*day, now)
	if n != 2 || err != nil {
		t.Errorf("removed %d, %v", n, err)
	}
	var left []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		left = append(left, e.Name())
	}
	for _, gone := range []string{"incident-alb_logs-old.html", "incident-alb_logs-old.md", ".local-athena-123456"} {
		if slices.Contains(left, gone) {
			t.Errorf("%s is still there", gone)
		}
	}
	if len(left) != 8+links {
		t.Errorf("left: %q", left)
	}
	for _, p := range []string{outside, filepath.Join(sub, "incident-in.html")} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	if n, err := kept.New(filepath.Join(dir, "none"), nil).Clear(day, now); n != 0 || err != nil {
		t.Errorf("no folder: %d, %v", n, err)
	}

	// Asked for, it is done as the web UI starts; and not otherwise.
	for _, keep := range []time.Duration{0, day} {
		old := filepath.Join(dir, "incident-alb_logs-new.html")
		r, err := newAlertReports(alertReportSpec{on: true, keep: keep}, dir, nil, nil, nil, alertLinks{})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(r.text(), "for 1 day"); got != (keep > 0) {
			t.Errorf("keep %v: %s", keep, r.text())
		}
		e, err := engine.Open(engine.Options{Source: dir})
		if err != nil {
			t.Fatal(err)
		}
		r.start(e, nil, "http://127.0.0.1:8642")
		gone := false
		for range 200 {
			if _, err := os.Stat(old); err != nil {
				gone = true
				break
			}
			if keep == 0 && r.keep == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		r.close()
		e.Close()
		if gone != (keep > 0) {
			t.Errorf("keep %v: the old report is gone: %v", keep, gone)
		}
	}
}

func TestReportRules(t *testing.T) {
	rule := reportRules([]engine.AlertRule{{Text: "5xx>2%/15m"}, {Text: "/api/{n} p95>800ms"}, {Text: "/api/n p95>800ms"}})
	if got := rule(ruleSlug("5xx>2%/15m")); got != "5xx>2%/15m" {
		t.Errorf("%q", got)
	}
	// Two that look the same in a name, and one that is gone.
	for _, s := range []string{ruleSlug("/api/n p95>800ms"), "requests-under-5", ""} {
		if got := rule(s); got != "" {
			t.Errorf("%s: %q", s, got)
		}
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"5xx>2%/15m": "5xx-2-15m", "5xx[/api/{n}]>0.5%": "5xx-api-n-0.5", "../../etc/passwd": "etc-passwd", "…": "",
		strings.Repeat("ab ", 40): strings.TrimSuffix(strings.Repeat("ab-", 20), "-"),
	} {
		if got := slug(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// mailSink is a mail server on this machine that keeps what it is sent.
type mailSink struct {
	addr string
	mu   sync.Mutex
	got  []string
}

func newMailSink(t *testing.T) *mailSink {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &mailSink{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *mailSink) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	io.WriteString(c, "220 sink\r\n")
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.ToUpper(strings.Fields(l + " .")[0]) {
		case "DATA":
			io.WriteString(c, "354 go\r\n")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			s.mu.Lock()
			s.got = append(s.got, b.String())
			s.mu.Unlock()
			io.WriteString(c, "250 ok\r\n")
		case "QUIT":
			io.WriteString(c, "221 bye\r\n")
			return
		default:
			io.WriteString(c, "250 ok\r\n")
		}
	}
}

// attachments are a mail's text and its files, by name.
func attachments(t *testing.T, raw string) (string, map[string]string) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if p["boundary"] == "" {
		b, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
		return string(b), nil
	}
	text, files := "", map[string]string{}
	for r := multipart.NewReader(m.Body, p["boundary"]); ; {
		part, err := r.NextPart()
		if err == io.EOF {
			return text, files
		}
		if err != nil {
			t.Fatal(err)
		}
		if part.FileName() == "" {
			b, _ := io.ReadAll(part)
			text = string(b)
			continue
		}
		b, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
		if err != nil {
			t.Fatal(err)
		}
		files[part.FileName()] = string(b)
	}
}

func TestAlertReports(t *testing.T) {
	logs, folders := t.TempDir(), t.TempDir()
	if _, err := sample.Write(logs, sample.Options{Days: 1, Rows: 3000, Seed: 3, FilesPerDay: 2}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var posted []map[string]any
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		json.NewDecoder(r.Body).Decode(&v)
		mu.Lock()
		posted = append(posted, v)
		mu.Unlock()
	}))
	defer hook.Close()
	sink := newMailSink(t)
	targets := testTargets(t, "json:"+hook.URL+"/x")
	tg, err := notify.Parse("email:ops@example.com", func(k string) string {
		return map[string]string{notify.EnvSMTPHost: sink.addr, notify.EnvSMTPFrom: "a@example.com"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	targets = append(targets, tg)
	var rules alertFlags
	if err := rules.Set("p95>1ms/1h,p99>1ms/2h"); err != nil {
		t.Fatal(err)
	}
	rd, err := redact.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for i, spec := range []struct {
		alertReportSpec
		enc *encryption
	}{{alertReportSpec: alertReportSpec{on: true}}, {alertReportSpec: alertReportSpec{on: true, redact: true, markdown: true}},
		{alertReportSpec{on: true}, &encryption{key: strings.Repeat("k", 32)}}} {
		folder := filepath.Join(folders, fmt.Sprint(i), "reports")
		n := notify.New(targets, notify.Options{Client: hook.Client(), PerMinute: 100})
		// With somewhere to open them, the messages link to the reports.
		var links alertLinks
		if spec.redact {
			links.base = "https://athena.example.com:8643"
		}
		reports, err := newAlertReports(spec.alertReportSpec, folder, spec.enc, targets, n, links)
		if err != nil {
			t.Fatal(err)
		}
		if got := reports.served(); got == nil || got.Dir() != folder { // with or without links to them
			t.Errorf("%+v: serves %+v", spec, got)
		}
		e, err := engine.Open(engine.Options{Source: logs, Alerts: rules, Redactor: rd, OnAlert: func(a engine.AlertChange) {
			reports.send(a, alertMessage(a, "the logs", time.Now()))
		}})
		if err != nil {
			t.Fatal(err)
		}
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		reports.start(e, nil, "http://127.0.0.1:8642")
		// Let the alerts through before the digest.
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			sink.mu.Lock()
			got := len(sink.got)
			sink.mu.Unlock()
			if got == 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d mails", got)
			}
		}
		newest, err := engine.ParseTime(st.Tables[0].MaxTime.(string))
		if err != nil {
			t.Fatal(err)
		}
		d, err := e.Digest(context.Background(), newest.Add(-24*time.Hour), newest)
		if err != nil {
			t.Fatal(err)
		}
		reports.sendDigest(context.Background(), d, digestMessage(d, d.Lines(), "the logs", time.Now()))
		reports.close()
		n.Close(context.Background())
		e.Close()

		sink.mu.Lock()
		mails := sink.got
		sink.got = nil
		sink.mu.Unlock()
		mu.Lock()
		hooks := posted
		posted = nil
		mu.Unlock()
		if len(mails) != 3 || len(hooks) != 3 {
			t.Fatalf("%+v: %d mails, %d posts", spec, len(mails), len(hooks))
		}
		ext, starts, suffixes := ".html", "<!DOCTYPE html>", []string{"-p95-over-1ms-1h", "-p99-over-1ms-2h", ""}
		if spec.markdown {
			ext, starts, suffixes = ".md", "# Incident report: ", []string{"-alert-1-p95", "-alert-2-p99", ""}
		}
		for i, suffix := range suffixes {
			text, files := attachments(t, mails[i])
			if len(files) != 1 {
				t.Fatalf("mail %d: %d files: %s", i, len(files), text)
			}
			for name, body := range files {
				path := filepath.Join(folder, name)
				_, f, err := reports.served().Open(name)
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(f)
				f.Close()
				if _, serr := os.Stat(path); (serr == nil) != (spec.enc == nil) {
					t.Errorf("%s in plain text: %v", name, serr)
				}
				if spec.enc != nil {
					path = name // nobody can do anything with the file
				}
				if err != nil || string(b) != body || !strings.HasPrefix(body, starts) || !strings.HasSuffix(name, suffix+ext) {
					t.Errorf("mail %d: %s: %v, %.60q", i, name, err, body)
				}
				if got, _ := hooks[i]["reports"].([]any); !slices.Equal(got, []any{path}) {
					t.Errorf("post %d names %v, not %s", i, got, path)
				}
				link := "https://athena.example.com:8643/#report=" + name
				if got, _ := hooks[i]["report_links"].([]any); spec.redact != slices.Equal(got, []any{link}) || !spec.redact && got != nil {
					t.Errorf("post %d links to %v, not %s", i, got, link)
				}
				said := "\nReport: `" + path + "`"
				if spec.enc != nil {
					said = "\nReport (encrypted; it opens in the web UI): `" + path + "`"
				}
				if strings.Contains(text, "\nReport: "+link) != spec.redact || strings.Contains(text, said) == spec.redact {
					t.Errorf("mail %d: %s", i, text)
				}
				// Redacted, it has none of the clients' addresses, nor the
				// folder.
				if full := strings.Contains(body, "TestAlertReports"); full == spec.redact {
					t.Errorf("mail %d: the logs' folder is there: %v", i, full)
				}
				if explained := strings.Contains(body, "Explain "); explained == (suffix == "") {
					t.Errorf("mail %d: explained: %v", i, explained)
				}
			}
		}
	}
}

// Mail links to a report that is kept encrypted, as a mailbox isn't, and has
// the others attached, unless it is told otherwise.
func TestMailLinks(t *testing.T) {
	sink := newMailSink(t)
	tg, err := notify.Parse("email:ops@example.com", func(k string) string {
		return map[string]string{notify.EnvSMTPHost: sink.addr, notify.EnvSMTPFrom: "a@example.com"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	enc, web := &encryption{key: strings.Repeat("k", 32)}, alertLinks{"https://athena.example.com"}
	f := notify.File{Name: "incident-alb_logs-x.html", Text: "<!DOCTYPE html>Jane Doe"}
	for name, c := range map[string]struct {
		byMail         mailReport
		folder         bool
		enc            *encryption
		links          alertLinks
		attached, note bool
	}{
		"plain":                    {folder: true, links: web, attached: true},
		"encrypted":                {folder: true, enc: enc, links: web},
		"encrypted, no address":    {folder: true, enc: enc, attached: true, note: true},
		"encrypted, no folder":     {enc: enc, links: web, attached: true, note: true},
		"plain, a link":            {byMail: mailLink, folder: true, links: web},
		"encrypted, a link":        {byMail: mailLink, folder: true, enc: enc, links: web},
		"encrypted, attached":      {byMail: mailAttach, folder: true, enc: enc, links: web, attached: true},
		"plain, attached, no link": {byMail: mailAttach, attached: true},
	} {
		folder := ""
		if c.folder {
			folder = filepath.Join(t.TempDir(), "reports")
		}
		n := notify.New([]notify.Target{tg}, notify.Options{PerMinute: 100})
		r, err := newAlertReports(alertReportSpec{on: true, byMail: c.byMail}, folder, c.enc, []notify.Target{tg}, n, c.links)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := r.plainMail(c.enc != nil); (got != "") != c.note {
			t.Errorf("%s: %q", name, got)
		}
		if got := r.text(); strings.Contains(got, "attached to the mail") != c.attached || strings.Contains(got, "Mail has the link") == c.attached {
			t.Errorf("%s: %s", name, got)
		}
		if !r.carries(notify.Email) {
			t.Errorf("%s: mail doesn't wait for it", name)
		}
		m := notify.Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs"}
		r.put(&m, "alb_logs", f)
		n.Send(m)
		// One that can't be kept isn't sent in full instead.
		if c.folder {
			if err := os.RemoveAll(folder); err != nil {
				t.Fatal(err)
			}
		}
		lost := notify.Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs"}
		r.put(&lost, "alb_logs", f)
		n.Send(lost)
		r.close()
		n.Close(context.Background())

		sink.mu.Lock()
		mails := sink.got
		sink.got = nil
		sink.mu.Unlock()
		if len(mails) != 2 {
			t.Fatalf("%s: %d mails", name, len(mails))
		}
		text, files := attachments(t, mails[0])
		if want := map[bool]int{true: 1}[c.attached]; len(files) != want || c.attached && files[f.Name] != f.Text {
			t.Errorf("%s: %d files: %s", name, len(files), text)
		}
		if linked := strings.Contains(text, "https://athena.example.com/#report="+f.Name); linked != (c.folder && c.links.base != "") {
			t.Errorf("%s: linked: %v: %s", name, linked, text)
		}
		text, files = attachments(t, mails[1])
		if !c.attached && (len(files) > 0 || !strings.Contains(text, "No report: it could not be written") || strings.Contains(text, "#report=")) {
			t.Errorf("%s, not kept: %d files: %s", name, len(files), text)
		}
	}
	// Asked for a link, with nowhere for one to go.
	if _, err := newAlertReports(alertReportSpec{on: true, byMail: mailLink}, t.TempDir(), enc, []notify.Target{tg}, nil, alertLinks{}); err == nil || !strings.Contains(err.Error(), "--alert-link") {
		t.Errorf("no address: %v", err)
	}
}

// Alerts go out without a report when there's no time to make one, and in
// the order they came.
func TestAlertReportsStopped(t *testing.T) {
	sink := newMailSink(t)
	tg, err := notify.Parse("email:ops@example.com", func(k string) string {
		return map[string]string{notify.EnvSMTPHost: sink.addr, notify.EnvSMTPFrom: "a@example.com"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	targets := []notify.Target{tg}
	n := notify.New(targets, notify.Options{PerMinute: 100})
	r, err := newAlertReports(alertReportSpec{on: true}, "", nil, targets, n, alertLinks{"https://athena.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"one", "two"} {
		r.send(engine.AlertChange{}, notify.Message{State: "firing", Rule: rule, Table: "t"})
	}
	r.close()
	r.close()
	r.send(engine.AlertChange{}, notify.Message{State: "firing", Rule: "three", Table: "t"})
	n.Close(context.Background())
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.got) != 3 {
		t.Fatalf("%d mails", len(sink.got))
	}
	for i, rule := range []string{"one", "two", "three"} {
		if !strings.Contains(sink.got[i], "Alert "+rule+" on t") {
			t.Errorf("mail %d isn't %s", i, rule)
		}
	}
	(*alertReports)(nil).start(nil, nil, "")
	if (*alertReports)(nil).served() != nil || r.served() != nil {
		t.Error("no folder, yet it serves one")
	}
	(*alertReports)(nil).close()

	if _, err := newAlertReports(alertReportSpec{on: true}, filepath.Join(sinkFile(t), "sub"), nil, targets, n, alertLinks{}); err == nil {
		t.Error("a folder in a file: no error")
	}
}

func sinkFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAlertReportRequest(t *testing.T) {
	e, err := engine.Open(engine.Options{Source: sampleLogs(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := &alertReports{alertReportSpec: alertReportSpec{on: true, redact: true}, ready: make(chan struct{})}
	at := func(s string) time.Time { x, _ := time.Parse(time.RFC3339, s); return x }
	a := engine.AlertChange{Alert: engine.Alert{Rule: "x", Table: "alb_logs"}, Metric: "5xx", Window: 5 * time.Minute, About: engine.DashboardFilter{Path: "/api/{n}"},
		From: at("2026-12-10T14:00:30Z"), To: at("2026-12-10T14:05:30Z")}
	if _, ok := r.request(a); ok {
		t.Error("a request before the web UI is up")
	}
	r.stats = e.Stats
	close(r.ready)
	q, ok := r.request(a)
	if !ok || q.From != "2026-12-10T13:05:00Z" || q.To != "2026-12-10T14:06:00Z" || q.ExplainFrom != "2026-12-10T14:00:00Z" || q.ExplainTo != q.To ||
		q.Filter["path"] != "/api/{n}" || !q.Redact || q.Markdown || q.Table != "alb_logs" {
		t.Errorf("%+v %v", q, ok)
	}
	a.Window, a.About.Path = 6*time.Hour, ""
	if q, _ = r.request(a); q.From != "2026-12-09T15:00:00Z" || q.Filter != nil {
		t.Errorf("a long window: %+v", q)
	}
	a.Metric = "stale"
	if q, _ = r.request(a); q.ExplainFrom != "" || q.From == "" {
		t.Errorf("stale: %+v", q)
	}
	a.From, a.To = time.Time{}, time.Time{}
	if q, ok = r.request(a); !ok || q.From != "" || q.Last != 0 {
		t.Errorf("no times: %+v", q)
	}
	// What looks like a patient's data isn't sent on in a report.
	a.Metric = "unhidden"
	if q, ok = r.request(a); ok {
		t.Errorf("unhidden: %+v", q)
	}
	a.Metric = "5xx"
	a.Table = "events"
	if _, ok = r.request(a); ok {
		t.Error("a table with no dashboard")
	}
	// What a message says went wrong has nothing from the logs in it.
	r.ctx = context.Background()
	if s := r.why(context.Background(), "x", errors.New("secret")); strings.Contains(s, "secret") {
		t.Error(s)
	}
}

func sampleLogs(t *testing.T) string {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 200, Seed: 3, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	return dir
}
