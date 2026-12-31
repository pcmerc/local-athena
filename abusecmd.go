package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/termsafe"
	"github.com/pcmerc/local-athena/internal/whois"
)

const abuseUsage = `Usage: local-athena abuse <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --client ADDRESS[,ADDRESS…] [flags]
       local-athena abuse <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --sent

Writes a report on a client's address to the abuse contact of the network it
is in: what it did here, when, and some of its requests. It is the web UI's
Report… on a suspicious client. It sends no mail: read it, and send it from
your own mail program.

One report can be about up to 20 addresses of the same network: give them
with commas between, or --network for all that did something to report.
Without it, stderr says how many more there are.

--abuseipdb reports them to AbuseIPDB instead, with your API key
(--abuseipdb-key): how often each did what, and when, and no path, site or
name. AbuseIPDB shows its reports to everybody, so it prints them and asks
first, and notes on the timeline that they were sent.

--sent lists the reports that were noted as sent on the dashboard's
timeline, and what each address did since: whether it came back.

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
  local-athena abuse ./logs --client 198.51.100.23 --network --out report.eml
  local-athena abuse ./logs --client 198.51.100.23 --abuseipdb --abuseipdb-key env:ABUSEIPDB_API_KEY
  local-athena abuse ./logs --sent

Flags:
`

// abuseFlags are the abuse command's own flags.
func (c *cli) abuseFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.traceClient, "client", "", "the `address` to report, or several of the same network with commas between")
	fs.BoolVar(&c.abuseNetwork, "network", false, "put the others of its network that did something to report in the same report")
	fs.BoolVar(&c.abuseList, "abuseipdb", false, "report it to AbuseIPDB, where everybody can read it, instead of writing a mail: it shows what it sends and asks first")
	fs.BoolVar(&c.yes, "yes", false, "with --abuseipdb: don't ask first")
	fs.BoolVar(&c.abuseSent, "sent", false, "list the reports that were sent, and what each address did since, instead of writing one")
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
		return errors.New("abuse doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table":
		return errors.New("abuse writes a mail: leave out --format")
	case c.abuseSent:
		if c.traceClient != "" || c.abuseNetwork || c.nameSites || c.replayOut != "" || c.replayFrom != "" || c.replayTo != "" || c.abuseList || c.yes {
			return errors.New("--sent lists the reports sent, and goes with no other flag of the abuse command")
		}
		return nil
	case strings.Trim(c.traceClient, " ,") == "":
		return errors.New("which address? Give it with --client")
	case c.replayOut != "" && reportFolder(c.replayOut):
		return errors.New("--out: give a file, such as report.eml")
	case c.abuseList && (c.replayOut != "" || c.nameSites):
		return errors.New("--abuseipdb writes no mail, and a report there names no site: leave out --out and --name-sites")
	case c.abuseList && strings.TrimSpace(c.abuseKey) == "":
		return errors.New("--abuseipdb takes your API key: give --abuseipdb-key env:NAME, or a file that holds it")
	case c.yes && !c.abuseList:
		return errors.New("--yes is for --abuseipdb: nothing else is asked, as nothing else is sent")
	}
	_, err := abuseRequest(c)
	return err
}

// abuseRequest is what the abuse command's flags ask for.
func abuseRequest(c cli) (req engine.AbuseRequest, err error) {
	req.Sites = c.nameSites
	for _, a := range strings.Split(c.traceClient, ",") {
		switch a = strings.TrimSpace(a); {
		case a == "":
		case req.Client == "":
			req.Client = a
		default:
			req.Also = append(req.Also, a)
		}
	}
	if len(req.Also) >= engine.MaxAbuseClients {
		return req, fmt.Errorf("--client: a report is about at most %d addresses", engine.MaxAbuseClients)
	}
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

// runAbuse writes the report on an address, or on several of its network, to
// w, or to a file whose name goes to w, and what only its sender should know
// to stderr. look is nil with --whois off. With --abuseipdb they go to list
// instead, once ask, if there is one, says yes.
func runAbuse(ctx context.Context, w io.Writer, e *engine.Engine, look *whois.Client, list *abuseipdb.Client, ask func(string) (bool, error), c cli) error {
	if c.abuseSent {
		return listAbuse(ctx, w, e)
	}
	req, err := abuseRequest(c)
	if err != nil {
		return err
	}
	from, err := c.abuseSigner()
	if err != nil {
		return err
	}
	var res *whois.Result
	var contacts []string
	if c.abuseList && !c.abuseNetwork && len(req.Also) == 0 {
		look = nil // who holds it isn't asked for one report there
	}
	if look != nil {
		var err error
		if res, contacts, err = server.AbuseHolder(ctx, look, req.Client); err != nil {
			res = nil
			if !c.abuseList {
				eprintf("Who to write to isn't known: %s\n", termsafe.Line(err.Error()))
			}
		}
	}
	nets, err := server.AbuseSameNet(res, req.Client, req.Also)
	if err != nil {
		return err
	}
	if req, err = abuseOthers(ctx, e, req, nets, c.abuseNetwork); err != nil {
		return err
	}
	rep, err := e.AbuseReport(ctx, req)
	if err != nil {
		return err
	}
	clients := rep.Clients()
	var holder abusemail.Network
	to := ""
	if res != nil {
		holder = server.AbuseNetwork(res, clients)
		if len(contacts) > 0 {
			to = contacts[0]
		} else if !c.abuseList {
			eprintf("Who to write to isn't known: %s gives no abuse contact for it\n", termsafe.Line(res.Registry))
		}
		if len(contacts) > 1 && !c.abuseList {
			eprintf("It gives more than one abuse contact: %s\n", termsafe.Line(strings.Join(contacts, ", ")))
		}
	}
	for _, r := range server.AbuseReportedOf(e, clients) {
		eprintf("Noted on %s: %s\n", termsafe.Line(r.Time), termsafe.Line(r.Label))
	}
	for i, n := range rep.Notes {
		if i == 0 {
			eprintln("For you, and not in the report:")
		}
		eprintln("  - " + termsafe.Line(n))
	}
	if c.abuseList {
		return abuseToList(ctx, w, e, list, rep, ask)
	}
	text := abusemail.Text(rep.Evidence, holder, from)
	if from == nil {
		eprintf("Put your name and how to reach you in place of %s, or give it with --abuse-contact.\n", abusemail.Unsigned)
	}
	letter := notify.Letter{ReplyTo: from, Subject: abusemail.Subject(rep.Evidence, holder), Text: text, At: time.Now()}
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
	file := &report.Report{Text: head + text}
	if strings.HasSuffix(strings.ToLower(c.replayOut), ".eml") {
		file.Text = string(letter.Bytes(nil))
	}
	name, err := writeReport(c.replayOut, file)
	if err != nil {
		return err
	}
	eprintln("The report is in this file. Read it, then send it from your mail program:")
	fmt.Fprintln(w, termsafe.Line(name))
	return nil
}

// abuseToList reports what rep has to AbuseIPDB, once ask says yes to just
// what is sent, and notes on the timeline that it did.
func abuseToList(ctx context.Context, w io.Writer, e *engine.Engine, list *abuseipdb.Client, rep *engine.AbuseReport, ask func(string) (bool, error)) error {
	reports := server.AbuseListReports(rep.Evidence)
	if len(reports) == 0 {
		return abuseipdb.ErrNotPublic
	}
	eprintln("This is all that is sent to AbuseIPDB, where everybody can read it:")
	for _, r := range reports {
		var cats []string
		for _, x := range r.Categories {
			cats = append(cats, x.Name)
		}
		eprintf("\n%s  %s; last at %s UTC\n  %s\n", termsafe.Line(r.Client), strings.Join(cats, ", "), r.At.UTC().Format("2006-01-02 15:04:05"), termsafe.Line(r.Comment))
	}
	eprintln("")
	if ask != nil {
		question := "Publish this report? [y/N] "
		if n := len(reports); n > 1 {
			question = fmt.Sprintf("Publish these %d reports? [y/N] ", n)
		}
		ok, err := ask(question)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("nothing was sent")
		}
	}
	results, sent := server.AbuseListSend(ctx, list, reports)
	for _, r := range results {
		if r.Sent {
			fmt.Fprintf(w, "%s: reported; AbuseIPDB's score for it is now %d of 100\n", termsafe.Line(r.Client), r.Score)
		} else {
			eprintf("%s: not reported: %s\n", termsafe.Line(r.Client), termsafe.Line(r.Error))
		}
	}
	if len(sent) > 0 {
		if _, err := server.NoteAbuse(e, sent, engine.ToAbuseIPDB, ""); err != nil {
			eprintf("It isn't noted on the timeline: %s\n", termsafe.Line(err.Error()))
		}
	}
	if n := len(reports) - len(sent); n > 0 {
		return fmt.Errorf("%d of %s to AbuseIPDB %s not sent", n, plural(len(reports), "report"), map[bool]string{true: "was", false: "were"}[n == 1])
	}
	return nil
}

// askAbuse is how to ask whether to publish, nil with --yes.
func (c cli) askAbuse() func(string) (bool, error) {
	if c.yes {
		return nil
	}
	return func(question string) (bool, error) {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return false, errors.New("nothing was sent, as there is nobody here to ask: --yes sends it without asking")
		}
		eprint(question)
		return askYes(os.Stdin)
	}
}

// abuseOthers finds the others of the network that did something to report:
// they are in the report with --network, and else told of on stderr.
func abuseOthers(ctx context.Context, e *engine.Engine, req engine.AbuseRequest, nets []netip.Prefix, all bool) (engine.AbuseRequest, error) {
	o, err := e.AbuseNear(ctx, engine.AbuseNearRequest{Client: req.Client, From: req.From, To: req.To}, nets)
	if err != nil {
		return req, err
	}
	have := map[string]bool{}
	for _, a := range req.Also {
		if ip, err := whois.ParseIP(a); err == nil {
			have[ip.String()] = true
		}
	}
	if s := o.Look(); s != "" {
		eprintln(termsafe.Line(s))
	}
	left, total := 0, o.Total
	for _, n := range o.Near {
		switch {
		case have[n.Client]:
			total--
		case all && len(req.Also) < engine.MaxAbuseClients-1:
			req.Also = append(req.Also, n.Client)
			total--
		default:
			left++
		}
	}
	if left == 0 {
		return req, nil
	}
	in := make([]string, 0, 3)
	for _, n := range nets[:min(len(nets), 3)] {
		in = append(in, n.String())
	}
	where := strings.Join(in, ", ")
	if len(nets) > 3 {
		where += ", …"
	}
	others := fmt.Sprintf("%d more addresses", total)
	if total == 1 {
		others = "1 more address"
	}
	if all {
		eprintf("%s in its network (%s) did something to report too, and aren't in this one: it is about at most %d.\n", others, where, engine.MaxAbuseClients)
	} else {
		eprintf("%s in its network (%s) did something to report too: --network puts them in the same report.\n", others, where)
	}
	return req, nil
}

// listAbuse lists the reports that were sent, and what each address did
// since.
func listAbuse(ctx context.Context, w io.Writer, e *engine.Engine) error {
	list, through, err := e.AbuseSentList(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		eprintln("No report is noted as sent: the web UI's Report… notes those it sends, and those you say you sent.")
		return nil
	}
	const at = "2006-01-02 15:04"
	if !through.IsZero() {
		eprintf("The logs go up to %s UTC.\n", through.UTC().Format(at))
	}
	var b strings.Builder
	for i, r := range list {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(r.At.UTC().Format(at) + " UTC  ")
		if r.To != "" {
			b.WriteString("to " + termsafe.Line(r.To))
		} else {
			b.WriteString(termsafe.Line(r.Label))
		}
		if r.By != "" {
			b.WriteString("  by " + termsafe.Line(r.By))
		}
		b.WriteByte('\n')
		for _, c := range r.Clients {
			state := map[string]string{
				engine.AbuseBack:    "came back",
				engine.AbuseSeen:    "still sends requests, none of them an attack",
				engine.AbuseQuiet:   "not seen since",
				engine.AbuseUnknown: "can't tell: no logs from after it",
			}[c.State]
			if c.What != "" {
				state += ": " + c.What
			}
			if c.Last != nil {
				state += ", last at " + c.Last.UTC().Format(at) + " UTC"
			}
			fmt.Fprintf(&b, "  %-15s  %s\n", termsafe.Line(c.Client), termsafe.Line(state))
		}
	}
	_, err = io.WriteString(w, b.String())
	return err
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
