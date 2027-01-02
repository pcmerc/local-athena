package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/repl"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const watchUsage = `Usage: local-athena watch <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags]
       local-athena watch add <source>... [--path PATH] [--note NOTE] [flags]
       local-athena watch remove <source>... --number N [flags]

Records to be told about when somebody opens one, such as a well-known
patient's page: the alert rule watched (security has it too) tells within the
hour, and the daily digest lists who it was. This lists the records that are
watched, adds one or removes one. It reads no logs.

Everything under the path counts as well, so /patients/17 is for
/patients/17/labs too, and capitals make no difference. A query is left out,
but for a parameter that says which record it is: /report?patientId=17.

The path is kept nowhere. Each record gets a number, which is what alerts and
digests call it by, and a code made from its path with the key in the cache
folder. Who has both that key and the list can try out paths, so keep the
folder to yourself, or use --encrypt-cache. The note is for you to know which
is which. Alerts, digests and reports never have it, but write a ticket's
number there rather than a name.

A path can say whom it is about, and your shell keeps what you type: leave
--path out to be asked for it, or give --path - to read it from standard
input.

Where --hide-paths hides paths, a request is marked with the record's number
when its log is read. So only logs read after a record was added can tell; for
those before, give its path to local-athena opened.

Give the same sources as the web UI: the list is kept for those. A web UI that
is open has it within moments.

Examples:
  local-athena watch add ./logs --note 'ticket 4711'
  local-athena watch ./logs
  local-athena opened ./logs --watched 1
  local-athena watch remove ./logs --number 1
  local-athena check ./logs --alert watched

Flags:
`

// watchFlags are the watch command's own flags.
func (c *cli) watchFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.recordPath, "path", "", "with add: the record's `path`, as your application's URLs have it; - reads it from standard input, and without this you are asked for it")
	fs.StringVar(&c.recordNote, "note", "", "with add: a `note` for you, such as a ticket's number (one line)")
	fs.IntVar(&c.recordNumber, "number", 0, "with remove: the record's `number`, as it is listed")
}

// checkWatch checks the flags, and asks for the path where there is none.
func checkWatch(c *cli, in *os.File) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("watch answers once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("watch only keeps the list: give --alert watched, --notify and --digest to the web UI, or --alert watched to check")
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for watch")
	case c.watchDo != "add" && (c.recordPath != "" || c.recordNote != ""):
		return errors.New("--path and --note are for watch add")
	case c.watchDo != "remove" && c.recordNumber != 0:
		return errors.New("--number is for watch remove")
	case c.watchDo == "remove" && c.recordNumber < 1:
		return errors.New("which record? Give its --number: local-athena watch lists them")
	case c.watchDo != "add":
		return nil
	}
	if err := c.askRecord(in); err != nil {
		return err
	}
	return engine.CheckWatched(c.recordPath, c.recordNote)
}

// askRecord asks for the record's path, unless --path gives it.
func (c *cli) askRecord(in *os.File) error {
	if c.recordPath == "" || c.recordPath == "-" {
		if term.IsTerminal(int(in.Fd())) {
			eprint("Which record? Its path, such as /patients/17: ")
		}
		line, err := readLine(in)
		if err != nil {
			return err
		}
		c.recordPath = line
	}
	c.recordPath = strings.TrimSpace(c.recordPath)
	return nil
}

// runWatch lists the watched records of the logs with these ids, or adds one
// or removes one.
func runWatch(w io.Writer, c cli, specs []sourceSpec, ids []string, hidden bool, enc *encryption) error {
	for _, sp := range specs {
		if s3sync.IsS3(sp.Source) || cwlogs.IsCloudWatch(sp.Source) {
			continue
		}
		if _, err := os.Stat(sp.Source); err != nil {
			return err // a list for it would never be looked at
		}
	}
	kept := filepath.Join(c.cacheDir, "events", sourcesKey(ids)) + ".blocklist"
	opts := engine.Options{BlockedPath: kept + ".json", BlockedSealed: enc == nil && isFile(kept+".sealed"),
		HideKey: sync.OnceValues(func() (*redact.Redactor, error) { return redact.Open(c.cacheDir) })}
	if enc != nil {
		opts.BlockedPath = kept + ".sealed"
		var err error
		if opts.EventsKey, err = enc.sealer(eventsPurpose); err != nil {
			return err
		}
	}
	e := engine.OpenWatched(opts)
	var did string
	switch c.watchDo {
	case "add":
		r, was, err := e.WatchRecord(c.recordPath, c.recordNote)
		if err != nil {
			return err
		}
		did = fmt.Sprintf("It is watched, as record %d. The path isn't kept, so note which one that is.", r.Number)
		if was {
			did = fmt.Sprintf("It was watched already, as record %d.", r.Number)
		}
	case "remove":
		if err := e.UnwatchRecord(c.recordNumber); err != nil {
			return err
		}
		did = fmt.Sprintf("Record %d isn't watched any more.", c.recordNumber)
	}
	list, err := e.WatchedRecords()
	if err != nil {
		return err
	}
	if list.Problem != "" {
		eprintln("warning: " + list.Problem)
	}
	list.Hidden = hidden
	if c.format == "json" {
		b, err := json.MarshalIndent(struct {
			Records []engine.WatchedRecord `json:"records"`
			Problem string                 `json:"problem,omitempty"`
			Hidden  bool                   `json:"hidden,omitempty"`
		}{list.Records, list.Problem, list.Hidden}, "", "  ")
		if err != nil {
			return err
		}
		if did != "" {
			eprintln(did)
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err
	}
	if did != "" {
		if _, err := fmt.Fprintln(w, did); err != nil {
			return err
		}
	} else if err := printWatched(w, list); err != nil {
		return err
	}
	if len(list.Records) == 0 || c.watchDo == "remove" {
		return nil
	}
	if hidden {
		eprintln("Paths are hidden here, so this works for logs that are read from when a record was added. For those before: local-athena opened, with its path.")
	}
	eprintln("To be told when one is opened, run the web UI with --follow --alert watched (--alert security has it too).")
	return nil
}

func printWatched(w io.Writer, list *engine.WatchedRecords) error {
	if len(list.Records) == 0 {
		_, err := fmt.Fprintln(w, "No record is watched. Add one with local-athena watch add.")
		return err
	}
	var rows [][]any
	for _, r := range list.Records {
		added := r.Added
		if t, err := time.Parse(time.RFC3339, r.Added); err == nil {
			added = t.UTC().Format("2006-01-02 15:04")
		}
		rows = append(rows, []any{int64(r.Number), added, termsafe.Line(r.Note)})
	}
	return repl.WriteLongTable(w, []string{"record", "added (UTC)", "note"}, []string{"BIGINT", "VARCHAR", "VARCHAR"}, rows, 0, 120)
}
