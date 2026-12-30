package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/termsafe"
	"github.com/pcmerc/local-athena/internal/whois"
)

const abuseUsage = `Usage: local-athena abuse <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --client ADDRESS [flags]

Writes a report on a client's address to the abuse contact of the network it
is in: what it did here, when, and some of its requests. It is the web UI's
Report… on a suspicious client. It sends nothing: read it, and send it from
your own mail program.

It looks up who holds the address, which sends the address, and nothing
else, to its internet registry; --whois off leaves that, and the contact,
out.

The report has what the address tried: probes for secrets and admin pages,
attacks, guessed logins, scanning tools, scans, floods. It never says
whether any of it worked: that is printed beside it, on stderr, for you
alone. Of paths it shows what scanners look for and everyday words, and
{masked} for all else, as that can be somebody's name or number. It has no
query values, account numbers or names of servers, and names your sites only
with --name-sites.

It is printed, unless --out names a file: one that ends in .eml opens in a
mail program, ready to send.

Examples:
  local-athena abuse ./logs --client 198.51.100.23
  local-athena abuse ./logs --client 198.51.100.23 --abuse-contact 'Example Security <security@example.com>' --out report.eml
  local-athena abuse ./logs --client 198.51.100.23 --from 2026-12-10T00:00Z --to 2026-12-11T00:00Z --name-sites

Flags:
`

// abuseFlags are the abuse command's own flags.
func (c *cli) abuseFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.traceClient, "client", "", "the `address` to report")
	fs.StringVar(&c.replayFrom, "from", "", "only what it did from this UTC `time` on, such as 2026-12-10T14:00Z (with --to)")
	fs.StringVar(&c.replayTo, "to", "", "only what it did before this UTC `time` (with --from)")
	fs.BoolVar(&c.nameSites, "name-sites", false, "name the hosts it asked for: some abuse desks want them, and they say whose logs these are")
	fs.StringVar(&c.replayOut, "out", "", "the `file` to write: a mail if it ends in .eml, else its text (default: print it)")
}

func checkAbuse(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("abuse writes one report and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("abuse doesn't watch anything, and sends nothing: leave out --alert, --slo, --notify and --digest")
	case c.format != "table":
		return errors.New("abuse writes a mail: leave out --format")
	case strings.TrimSpace(c.traceClient) == "":
		return errors.New("which address? Give it with --client")
	case c.replayOut != "" && reportFolder(c.replayOut):
		return errors.New("--out: give a file, such as report.eml")
	}
	_, err := abuseRequest(c)
	return err
}

// abuseRequest is what the abuse command's flags ask for.
func abuseRequest(c cli) (req engine.AbuseRequest, err error) {
	req = engine.AbuseRequest{Client: strings.TrimSpace(c.traceClient), Sites: c.nameSites}
	if (c.replayFrom == "") != (c.replayTo == "") {
		return req, errors.New("--from and --to go together")
	}
	for _, f := range []struct {
		flag, v string
		to      *string
	}{{"--from", c.replayFrom, &req.From}, {"--to", c.replayTo, &req.To}} {
		if f.v == "" {
			continue
		}
		t, err := engine.ParseTime(f.v)
		if err != nil {
			return req, fmt.Errorf("%s: %w; write it as 2026-12-10T14:00Z", f.flag, err)
		}
		*f.to = t.UTC().Format(time.RFC3339)
	}
	return req, nil
}

// abuseSigner is --abuse-contact, nil if it isn't given.
func (c cli) abuseSigner() (*mail.Address, error) {
	if strings.TrimSpace(c.abuseContact) == "" {
		return nil, nil
	}
	a, err := abusemail.Contact(c.abuseContact)
	if err != nil {
		return nil, fmt.Errorf("--abuse-contact: %w", err)
	}
	return a, nil
}

// whoisOn is what --whois says.
func (c cli) whoisOn() (bool, error) {
	switch strings.ToLower(strings.TrimSpace(c.whois)) {
	case "", "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, fmt.Errorf("--whois %q: give on or off", c.whois)
}

// runAbuse writes the report on an address to w, or to a file whose name goes
// to w, and what only its sender should know to stderr. look is nil with
// --whois off.
func runAbuse(ctx context.Context, w io.Writer, e *engine.Engine, look *whois.Client, c cli) error {
	req, err := abuseRequest(c)
	if err != nil {
		return err
	}
	from, err := c.abuseSigner()
	if err != nil {
		return err
	}
	ev, err := e.AbuseEvidence(ctx, req)
	if err != nil {
		return err
	}
	var holder abusemail.Network
	to := ""
	if look != nil {
		res, contacts, err := server.AbuseHolder(ctx, look, ev.Client)
		if err != nil {
			eprintf("Who to write to isn't known: %s\n", termsafe.Line(err.Error()))
		} else {
			holder = server.AbuseNetwork(res)
			if len(contacts) > 0 {
				to = contacts[0]
			} else {
				eprintf("Who to write to isn't known: %s gives no abuse contact for it\n", termsafe.Line(res.Registry))
			}
			if len(contacts) > 1 {
				eprintf("It gives more than one abuse contact: %s\n", termsafe.Line(strings.Join(contacts, ", ")))
			}
		}
	}
	for _, r := range e.AbuseReported(ev.Client) {
		eprintf("Noted on %s: %s\n", termsafe.Line(r.Time), termsafe.Line(r.Label))
	}
	for i, n := range ev.Notes {
		if i == 0 {
			eprintln("For you, and not in the report:")
		}
		eprintln("  - " + termsafe.Line(n))
	}
	text := ev.Text(holder, from)
	if from == nil {
		eprintf("Put your name and how to reach you in place of %s, or give it with --abuse-contact.\n", abusemail.Unsigned)
	}
	letter := notify.Letter{ReplyTo: from, Subject: ev.Subject(), Text: text, At: time.Now()}
	head := "Subject: " + letter.Subject + "\n\n"
	if to != "" {
		letter.To = &mail.Address{Address: to}
		head = "To: " + to + "\n" + head
	}
	if c.replayOut == "" || c.replayOut == "-" {
		if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			lines := strings.Split(text, "\n")
			for i, l := range lines {
				lines[i] = termsafe.Line(l)
			}
			head, text = strings.ReplaceAll(head, "\x1b", ""), strings.Join(lines, "\n")
		}
		_, err := io.WriteString(w, head+text)
		return err
	}
	rep := &report.Report{Text: head + text}
	if strings.HasSuffix(strings.ToLower(c.replayOut), ".eml") {
		rep.Text = string(letter.Bytes(nil))
	}
	name, err := writeReport(c.replayOut, rep)
	if err != nil {
		return err
	}
	eprintln("The report is in this file. Read it, then send it from your mail program:")
	fmt.Fprintln(w, termsafe.Line(name))
	return nil
}

// whoisClient looks up who holds an address, and is nil with --whois off.
// With an encrypted cache, what it learns isn't kept: the addresses are the
// logs' clients.
func (c cli) whoisClient(encrypted bool) *whois.Client {
	if on, err := c.whoisOn(); err != nil || !on {
		return nil
	}
	dir := whois.DefaultDir(c.cacheDir)
	if encrypted {
		dir = ""
	}
	return whois.New(whois.Options{Dir: dir, UserAgent: "local-athena/" + version})
}
