package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/repl"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const findingsUsage = `Usage: local-athena findings <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags]
       local-athena findings close <source>... --type TYPE | --resource NAME | --kind KIND | --severity LEVEL | --id ID [flags]
       local-athena findings reopen <source>... --batch BATCH | --type TYPE | --resource NAME | ... [flags]

Lists the findings of Amazon GuardDuty and AWS Security Hub that are still
open, the most serious first, each once however often it was updated. With
--closed, the ones that were closed here. The table cuts long IDs short:
--format json has them whole, and the titles. --redact puts labels in place
of account numbers and the names of people.

findings close closes all that meet every one of --type, --resource, --kind,
--severity and --id, with one --note: the web UI's Close… for many at once.
They are then out of the alerts, the digest, the suspicious clients and the
figures. It shows what it is about to close and asks first; --yes doesn't
ask. findings with the same flags lists them and changes nothing.

What is closed opens again by itself when it gets more serious, and a threat
when it is seen again, unless you give --keep-closed. findings reopen undoes
it: closing prints the --batch that takes back just those.

AWS isn't told: local-athena only reads the logs. Archive or suppress them
there too, so that others see they are dealt with.

It counts all the logs it reads, so give it the same sources as the web UI:
what is closed is kept for those. A web UI that is open has it within moments.

Examples:
  local-athena findings ./logs
  local-athena findings ./logs --kind vulnerability --severity critical,high
  local-athena findings close ./logs --type CVE-2026-12345 --note 'patched on Monday'
  local-athena findings close ./logs --resource i-0abc123 --note 'our own pen test' --keep-closed
  local-athena findings close ./logs --severity low --yes
  local-athena findings reopen ./logs --batch 3f2a91c0
  local-athena findings ./logs --closed --format json

Flags:
`

// findingsFlags are the findings command's own flags.
func (c *cli) findingsFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.pick.Type, "type", "", "only findings of this `type`, as it is listed: a GuardDuty type, a control such as S3.8, a CVE-… number")
	fs.StringVar(&c.pick.Resource, "resource", "", "only findings on this `resource`, as it is listed: an instance, a bucket, a user")
	fs.StringVar(&c.pick.Kind, "kind", "", "only this `kind`: "+strings.Join(logformat.HubKinds, ", "))
	fs.StringVar(&c.pickLevels, "severity", "", "only these `levels`, comma-separated: critical, high, medium, low, informational")
	fs.Var(&c.pickIDs, "id", "only the finding with this `ID`; repeatable")
	fs.StringVar(&c.pick.Batch, "batch", "", "with --closed or reopen: only those that were closed together, by the `batch` that closing them printed")
	fs.BoolVar(&c.closed, "closed", false, "list the findings that were closed here, instead of the open ones")
	fs.StringVar(&c.closeNote, "note", "", "with close: why, for whoever looks later (one `line`)")
	fs.BoolVar(&c.keepClosed, "keep-closed", false, "with close: leave a threat closed when it is seen again")
	fs.BoolVar(&c.yes, "yes", false, "with close or reopen: don't ask first")
}

func checkFindings(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("findings answers once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("findings doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for findings")
	case c.findingsDo != "close" && (c.closeNote != "" || c.keepClosed):
		return errors.New("--note and --keep-closed are for findings close")
	case c.findingsDo == "" && c.yes:
		return errors.New("--yes is for findings close and findings reopen")
	case c.findingsDo != "" && c.redact:
		return errors.New("--redact is for listing findings: closing them takes their real names")
	case c.findingsDo == "close" && (c.closed || c.pick.Batch != ""):
		return errors.New("--closed and --batch are for findings that are closed already")
	case c.findingsDo == "" && !c.closed && c.pick.Batch != "":
		return errors.New("--batch is for closed findings: add --closed")
	}
	p := c.findingPick()
	if c.findingsDo != "" && len(p.IDs) == 0 && p.Type == "" && p.Resource == "" && p.Kind == "" && len(p.Levels) == 0 && p.Batch == "" {
		what := "--type, --resource, --kind, --severity or --id"
		if c.findingsDo == "reopen" {
			what += ", or --batch for those that were closed together"
		}
		return fmt.Errorf("which findings? Give %s", what)
	}
	return nil
}

// findingPick is which findings the flags mean.
func (c cli) findingPick() engine.FindingPick {
	p := c.pick
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	for _, l := range strings.Split(c.pickLevels, ",") {
		if l = strings.ToLower(strings.TrimSpace(l)); l != "" {
			p.Levels = append(p.Levels, l)
		}
	}
	for _, id := range c.pickIDs {
		if id = strings.TrimSpace(id); id != "" {
			p.IDs = append(p.IDs, id)
		}
	}
	return p
}

// shownFindings are how many findings are listed in the terminal, unless
// --limit says, and before the question whether to close them.
const (
	shownFindings = 50
	askedFindings = 10
)

// runFindings lists the findings, or closes some or opens them again once
// ask, if there is one, says yes. What changed goes to w, the rest to
// stderr.
func runFindings(ctx context.Context, w io.Writer, e *engine.Engine, c cli, ask func(string) (bool, error)) error {
	if !e.HasFindings() {
		return errors.New("there are no findings of GuardDuty or Security Hub in these logs; the README says how to have AWS write them to S3")
	}
	pick, do := c.findingPick(), c.findingsDo
	closed := c.closed || do == "reopen"
	p, err := e.PickFindings(ctx, pick, closed)
	if err != nil {
		return err
	}
	state := "open"
	if closed {
		state = "closed"
	}
	if gone := missingIDs(pick.IDs, p); len(gone) > 0 && do != "" {
		return fmt.Errorf("none of the %s findings asked for has the ID %s: nothing was changed", state, termsafe.Line(strings.Join(gone, ", ")))
	}
	if p.Findings == 0 {
		if c.format == "json" {
			return findingsJSON(w, p)
		}
		what := "No finding is " + state + "."
		if pick.Type != "" || pick.Resource != "" || pick.Kind != "" || len(pick.Levels) > 0 || pick.Batch != "" || len(pick.IDs) > 0 {
			what = "No " + state + " finding is like that."
		}
		if do != "" {
			what += " Nothing was changed."
		}
		eprintln(what)
		return nil
	}
	if do == "" {
		if c.redact {
			if err := e.RedactFindings(p); err != nil {
				return err
			}
		}
		if c.format == "json" {
			return findingsJSON(w, p)
		}
		limit := c.limit
		if limit < 0 {
			limit = shownFindings
		}
		if err := printFindings(w, p, limit); err != nil {
			return err
		}
		eprintln(findingsLine(p, state) + ".")
		return nil
	}

	verb := map[string]string{"close": "Close", "reopen": "Open"}[do]
	again := map[string]string{"close": "", "reopen": " again"}[do]
	if ask != nil {
		if err := printFindings(os.Stderr, p, askedFindings); err != nil {
			return err
		}
		q := fmt.Sprintf("%s %s%s? [y/N] ", verb, findingsLine(p, ""), again)
		if ok, err := ask(q); err != nil {
			return err
		} else if !ok {
			eprintln("Nothing was changed.")
			return nil
		}
	}
	if do == "close" {
		p, err = e.CloseFindings(ctx, pick, p.Check, c.closeNote, c.keepClosed)
	} else {
		p, err = e.ReopenFindings(ctx, pick, p.Check)
	}
	if err != nil {
		return err
	}
	if c.format == "json" {
		return findingsJSON(w, p)
	}
	if do == "reopen" {
		_, err := fmt.Fprintf(w, "Opened %s again.\n", findingsLine(p, ""))
		return err
	}
	if _, err := fmt.Fprintf(w, "Closed %s, as batch %s.\n", findingsLine(p, ""), p.Batch); err != nil {
		return err
	}
	if p.Threats > 0 && !c.keepClosed {
		eprintln("A threat opens again when it is seen again; --keep-closed leaves it closed.")
	}
	eprintf("To take it back: local-athena findings reopen <the same sources> --batch %s\n", p.Batch)
	return nil
}

// missingIDs are those of ids that p has no finding for.
func missingIDs(ids []string, p *engine.PickedFindings) (gone []string) {
	for _, id := range ids {
		if !slices.ContainsFunc(p.List, func(f engine.PickedFinding) bool { return f.Is(id) }) {
			gone = append(gone, id)
		}
	}
	return gone
}

// findingsLine is how many findings there are, and of what: "14 open
// findings (1 threat, 13 vulnerabilities; 2 high or critical) on 9 resources".
func findingsLine(p *engine.PickedFindings, state string) string {
	if state != "" {
		state += " "
	}
	var kinds []string
	for _, k := range p.Kinds {
		one, many := k.Kind, k.Kind+"s"
		switch k.Kind {
		case logformat.HubVulnerability:
			many = "vulnerabilities"
		case logformat.HubPosture:
			one, many = "failed check", "failed checks"
		case logformat.HubSensitive, logformat.HubOther:
			many = one
		}
		if k.Findings == 1 {
			many = one
		}
		kinds = append(kinds, commas(k.Findings)+" "+many)
	}
	s := commas(p.Findings) + " " + state + "finding"
	if p.Findings != 1 {
		s += "s"
	}
	serious := "none high or critical"
	if p.Serious > 0 {
		serious = commas(p.Serious) + " high or critical"
	}
	s += " (" + strings.Join(kinds, ", ") + "; " + serious + ")"
	if p.Resources > 1 {
		s += fmt.Sprintf(" on %s resources", commas(p.Resources))
	}
	if p.Accounts > 1 {
		s += fmt.Sprintf(" in %s accounts", commas(p.Accounts))
	}
	return s
}

func findingsJSON(w io.Writer, p *engine.PickedFindings) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b = termsafe.JSON(b)
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// printFindings writes a table of the first limit findings, or of all.
func printFindings(w io.Writer, p *engine.PickedFindings, limit int) error {
	width := 0
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if n, _, err := term.GetSize(int(f.Fd())); err == nil {
			width = n
		}
	}
	list := p.List
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	cols := []string{"severity", "kind", "type", "resource", "last_seen"}
	closed := slices.ContainsFunc(list, func(f engine.PickedFinding) bool { return f.Closed != "" })
	if closed {
		cols = append(cols, "closed", "note", "batch")
	}
	cols = append(cols, "id")
	types := slices.Repeat([]string{"VARCHAR"}, len(cols))
	rows := make([][]any, len(list))
	or := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	for i, f := range list {
		rows[i] = []any{f.Level, f.Kind, f.Type, or(f.Resource), f.LastSeen.Format("2006-01-02 15:04")}
		if closed {
			rows[i] = append(rows[i], or(minuteOf(f.Closed)), or(f.Note), or(f.Batch))
		}
		rows[i] = append(rows[i], f.ID)
	}
	if err := repl.WriteTable(w, cols, types, rows, width); err != nil {
		return err
	}
	if n := len(p.List) - len(list); n > 0 {
		_, err := fmt.Fprintf(w, "… and %s more\n", commas(n))
		return err
	}
	return nil
}

// minuteOf is an RFC 3339 time as the table has times: to the minute.
func minuteOf(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// askFinding asks before findings are closed or opened again.
func (c cli) askFinding() func(string) (bool, error) {
	if c.yes || c.findingsDo == "" {
		return nil
	}
	return func(question string) (bool, error) {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return false, errors.New("nothing was changed, as there is nobody here to ask: --yes does it without asking")
		}
		eprint(question)
		return askYes(os.Stdin)
	}
}
