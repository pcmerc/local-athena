package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const hideUsage = `Usage: local-athena hide <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags] > hide-paths.txt
       local-athena hide words <folder | file | s3://... | cloudwatch:GROUP>... [flags]

Drafts a --hide-paths file: looks through every column of the logs for what
looks like personal data and isn't hidden yet, and writes a pattern for each
kind of it. It knows e-mail addresses, phone and Social Security numbers,
dates of birth, record and member numbers, patients in paths, names under
such fields as patient_name, and words that look like a person's name.

What is likely personal data is a line of its own. What may be something
else (a product's name, a build's number) is commented out: take the # off
the ones you want. Above each is how many rows have some, and where. No text
from the logs is copied into the draft, except the letters in front of
numbers, when many numbers share them (EP in EP-0048213).

Finding nothing isn't proof that there is none: it knows common forms, not
every one. Read the draft through, try a pattern with Preview under Hide… in
the web UI, then: local-athena --hide-paths hide-paths.txt ./logs

To add to a file in use, write >> and not >: with > the shell empties it
first. It reads the logs as local-athena always does, through the same
cache, so --since, --until and --log-format work here too.

hide words is for a file that says strict messages, which shows only the words
it knows. It lists the ones that were hidden and may be your own (services,
products, names in your code), each as a words line that is commented out,
with how many messages have it. A person's name can be among them: read the
list where you may read the logs, copy the lines you want into the file
without the #, and don't keep the rest. It reads the logs afresh into a
folder of its own in --cache-dir, and deletes that when it ends. Logs from S3
and CloudWatch are downloaded again for it, as only masked ones were kept, so
give it a day or two with --since.

Examples:
  local-athena hide ./logs > hide-paths.txt
  local-athena hide 'cloudwatch:/aws/lambda/*' --region us-east-1 --since 2d > hide-paths.txt
  local-athena hide ./logs --hide-paths hide-paths.txt >> hide-paths.txt
  local-athena hide ./logs --format json
  local-athena hide words 'cloudwatch:/aws/lambda/*' --since 1d --hide-paths hide-paths.txt

To be told when some turns up in new logs: local-athena ./logs --follow --alert unhidden

Flags:
`

func checkHide(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("hide writes the draft once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("hide doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json":
		return errors.New("hide writes a --hide-paths file, or --format json")
	}
	return nil
}

// runHide writes the drafted file to w, and what it is to stderr.
func runHide(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	eprintf("Looking through %s for personal data…\n", plural(int(e.Stats().Rows), "row"))
	r, err := e.FindHide(ctx, true)
	if err != nil {
		return err
	}
	if c.format == "json" {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	left := ""
	if e.HidePaths().Active() {
		left = " that isn't hidden already"
	}
	if len(r.Finds) == 0 {
		eprintf("Found nothing%s that looks like personal data. It knows common forms, not every one, so that isn't proof there is none.\n", left)
		return nil
	}
	if _, err := io.WriteString(w, hideDraft(r, e.HidePaths().Addresses())); err != nil {
		return err
	}
	sure := 0
	for _, f := range r.Finds {
		if f.Sure {
			sure++
		}
	}
	msg := plural(sure, "pattern")
	if n := len(r.Finds) - sure; n > 0 {
		msg += fmt.Sprintf(", and %d commented out that may be about something else", n)
	}
	eprintln(msg + ".")
	if term.IsTerminal(int(os.Stdout.Fd())) {
		eprintln("Save it to a file (local-athena hide ... > hide-paths.txt), read it through, then run with --hide-paths hide-paths.txt.")
	}
	return nil
}

// hideDraft is the file: the patterns that are likely about personal data,
// then the others, commented out. addresses: those are hidden already.
func hideDraft(r *engine.HideFinds, addresses bool) string {
	var b strings.Builder
	b.WriteString(`# What local-athena hide found in the logs that looks like personal data: a
# draft for --hide-paths. Read it through first. The counts are rows.
`)
	part := func(title, off string, sure bool) {
		first := true
		for _, f := range r.Finds {
			if f.Sure != sure {
				continue
			}
			if first {
				b.WriteString("\n" + title)
				first = false
			}
			var at []string
			for _, c := range f.Columns {
				at = append(at, c.Table+"."+c.Column)
			}
			more := ""
			if n := len(at) - 4; n > 0 {
				at, more = slices.Clip(at[:4]), fmt.Sprintf(" and %d more", n)
			}
			what := strings.ToUpper(f.What[:1]) + f.What[1:]
			fmt.Fprintf(&b, "\n# %s: %s in %s%s\n%s%s\n", termsafe.Line(what), humanInt(f.Rows), strings.Join(at, ", "), more, off, f.Pattern)
		}
	}
	part("# Likely personal data.\n", "", true)
	part("# May be personal data, or something else: take the # off a pattern to use it.\n", "#", false)
	if !addresses {
		b.WriteString(`
# Client IP addresses weren't looked for: every log of requests has them. With
# this line each public one is a label, and whois, countries and networks, the
# crawler, cloud and known-bad lists and the blocklist stop working.
#addresses
`)
	}
	return b.String()
}
