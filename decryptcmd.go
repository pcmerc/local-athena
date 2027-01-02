package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const cacheDecryptUsage = `Usage:
  local-athena cache decrypt                                      with the key in this machine's keychain
  local-athena cache decrypt --encrypt-cache=env:NAME             with a key of your own
  local-athena cache decrypt --encrypt-cache=file:/run/secrets/key
  local-athena cache decrypt --dry-run ...                        say what there is, and change nothing

Turns --encrypt-cache off for good: what it encrypted is written to disk in
plain text, readable by you alone, where local-athena without it looks for it.
That is the patterns to hide, the allowlist, the team list, whose links go on
working, and its access log, saved queries, dashboard events, notes, silences
and closed findings, the block list and the country rule that are watched, the
watched records, the events pulled from CloudWatch, and the reports kept with
alerts, if --alert-report-dir names their folder.

It says what there is and asks first; --yes doesn't ask. Each file is written
and read back before the encrypted one goes, and nothing that is there in plain
text already is lost. If it is cut short, run it again, and it goes on from
there.

The encrypted cache databases stay as they are, as the next run without
--encrypt-cache reads the logs into one of its own. "local-athena cache clear"
removes them. Stop local-athena first, and start it without --encrypt-cache
from then on: with it, all of this is encrypted again.

Flags:
`

// decryptOptions are what cache decrypt goes by.
type decryptOptions struct {
	cacheDir, queries, teamDir string
	reportDir, hide, allow     string
	from                       cachekey.Flag
	dryRun                     bool
}

func runCacheDecrypt(args []string) error {
	fs := flag.NewFlagSet("local-athena cache decrypt", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), cacheDecryptUsage)
		printFlags(fs)
	}
	var o decryptOptions
	fs.StringVar(&o.cacheDir, "cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	fs.StringVar(&o.queries, "queries", queries.DefaultDir(), "the `folder` queries are saved in, as local-athena runs with")
	fs.StringVar(&o.teamDir, "team-dir", team.DefaultDir(), "the `folder` the team list and its access log are kept in, as local-athena runs with")
	fs.StringVar(&o.reportDir, "alert-report-dir", "", "also the reports kept in this `folder`, if local-athena runs with one")
	fs.StringVar(&o.hide, "hide-paths", hidepaths.DefaultPath(), "the `file` of what to hide, as local-athena runs with")
	fs.StringVar(&o.allow, "allowlist", allowlist.DefaultPath(), "the allowlist `file`, as local-athena runs with")
	fs.Var(&o.from, "encrypt-cache", "the key everything has: alone or left out (the key in this machine's keychain), =env:NAME or =file:PATH")
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	// That it goes ahead is said on the command line, or not at all.
	fs.BoolVar(&o.dryRun, "dry-run", false, "say what would be decrypted, and change nothing")
	yes := fs.Bool("yes", false, "decrypt it without asking")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		for _, p := range pos {
			if strings.HasPrefix(p, "env:") || strings.HasPrefix(p, "file:") {
				return fmt.Errorf("write --encrypt-cache=%s, with an =, for the key everything has", termsafe.Line(p))
			}
		}
		return errors.New("cache decrypt takes no sources: it decrypts everything that is kept")
	}
	var ask func(string) (bool, error)
	if !*yes {
		ask = func(question string) (bool, error) {
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return false, errors.New("nothing was decrypted, as there is nobody here to ask: --yes decrypts it without asking")
			}
			eprint(question)
			return askYes(os.Stdin)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return decryptCache(ctx, os.Stdout, o, ask)
}

// decryptPart is something that is encrypted, in a file or several.
type decryptPart struct {
	kind string // its line in the list
	name string // for messages
	// do decrypts it, or with look only says what of it can be.
	do func(look bool) (sealed.Unsealed, error)

	n sealed.Unsealed // what do(true) said
}

var errDecryptInUse = errors.New("a local-athena is running with this cache: stop it first, then run this again. Nothing was changed")

// decryptCache decrypts what is encrypted once ask, if there is one, says yes.
func decryptCache(ctx context.Context, w io.Writer, o decryptOptions, ask func(question string) (bool, error)) error {
	err := aloneWithKey(o.cacheDir, func() error { return decryptAlone(ctx, w, o, ask) })
	if errors.Is(err, errRekeyInUse) {
		err = errDecryptInUse
	}
	return err
}

func decryptAlone(ctx context.Context, w io.Writer, o decryptOptions, ask func(question string) (bool, error)) error {
	if mark, err := readRekeyMark(o.cacheDir); err != nil {
		return err
	} else if mark != nil {
		return fmt.Errorf("a change of the key in %s was cut short: run the same local-athena cache rekey command again to finish it, then this", o.cacheDir)
	}
	// Runs without the key don't say that they are there but for the
	// database they have open. One has the notes in memory, and would write
	// them over those that are put next to them.
	encrypted, size, err := databasesHere(o.cacheDir)
	if err != nil {
		return err
	}
	keys, err := o.from.Keys()
	if err != nil {
		return err
	}
	parts, err := decryptParts(ctx, o, keys)
	if err != nil {
		return err
	}
	var total sealed.Unsealed
	for i := range parts {
		p := &parts[i]
		if p.n, err = p.do(true); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		total.Done += p.n.Done
		total.Locked += p.n.Locked
	}
	if total.Locked > 0 && total.Done == 0 {
		return fmt.Errorf("the key in %s opens nothing of what is encrypted here, so it is not the one it has. Nothing was changed", o.from.Where())
	}
	for _, line := range decryptList(parts) {
		fmt.Fprintln(w, line)
	}
	if total.Done == 0 {
		eprintln("Nothing here is encrypted that local-athena would need without --encrypt-cache.")
		for _, line := range decryptDone(o, encrypted, size, false) {
			eprintln(line)
		}
		return nil
	}
	if o.dryRun {
		eprintln("Would write this to disk in plain text.")
		return nil
	}
	if ask != nil {
		if ok, err := ask("Write this to disk in plain text? [y/N] "); err != nil {
			return err
		} else if !ok {
			eprintln("Nothing was decrypted.")
			return nil
		}
	}

	var left []string
	for _, p := range parts {
		err := ctx.Err()
		var u sealed.Unsealed
		if err == nil {
			u, err = p.do(false)
		}
		if err != nil {
			if ctx.Err() != nil {
				err = errors.New("stopped")
			} else {
				err = fmt.Errorf("%s: %w", p.name, err)
			}
			return fmt.Errorf("%w\n\nIt isn't finished: some of what is here may be in plain text now, and the rest is still encrypted. Nothing is lost: run the same command again to go on from here", err)
		}
		if u.Locked > 0 {
			eprintf("warning: left as it is, as the key doesn't open it: %s", termsafe.Line(p.name))
			if u.Locked > 1 {
				eprintf(" (%d of them)", u.Locked)
			}
			eprintln("")
		}
		left = append(left, u.Left...)
	}
	for _, l := range left {
		eprintf("warning: still encrypted: %s\n", termsafe.Line(l))
	}
	for _, line := range decryptDone(o, encrypted, size, true) {
		eprintln(line)
	}
	if len(left) > 0 {
		return errors.New("not all of it could be decrypted: see the warnings above, then run this again")
	}
	return nil
}

// databasesHere lists the encrypted cache databases, and how large they are
// together. It is an error if any database of the cache folder, encrypted or
// not, is open in another program.
func databasesHere(cacheDir string) (encrypted []string, size int64, err error) {
	dir := filepath.Join(cacheDir, "db")
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, 0, err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".duckdb") {
			continue
		}
		free, err := filelock.Free(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, 0, err
		}
		if !free {
			return nil, 0, errDecryptInUse
		}
		if strings.HasSuffix(e.Name(), ".enc.duckdb") {
			encrypted = append(encrypted, e.Name())
			if fi, err := e.Info(); err == nil {
				size += fi.Size()
			}
		}
	}
	return encrypted, size, nil
}

// decryptParts lists all that is encrypted, but for the databases. The
// settings come first: a run without the key doesn't start while they are.
func decryptParts(ctx context.Context, o decryptOptions, cacheKeys []string) (out []decryptPart, err error) {
	keys := map[string]sealed.Keys{}
	for _, purpose := range []string{hidePurpose, allowPurpose, teamPurpose, queriesPurpose, teamLogPurpose, eventsPurpose, reportsPurpose, cwlogs.KeyPurpose} {
		if keys[purpose], err = sealed.NewKeys(cacheKeys, purpose); err != nil {
			return nil, err
		}
	}
	files, err := sealedSettings(o.hide, o.allow, o.cacheDir)
	if err != nil {
		return nil, err
	}
	for _, s := range files {
		out = append(out, decryptPart{kind: s.kind, name: s.path, do: func(look bool) (sealed.Unsealed, error) {
			return settings.Unseal(s.path, keys[s.purpose], look)
		}})
	}
	if o.teamDir != "" && team.HasSealedList(o.teamDir) {
		out = append(out, decryptPart{kind: "team list", name: "the team list in " + o.teamDir, do: func(look bool) (sealed.Unsealed, error) {
			return team.UnsealList(o.teamDir, keys[teamPurpose], look)
		}})
	}
	if dir := strings.TrimSpace(o.queries); dir != "" && !strings.EqualFold(dir, "off") && queries.HasSealed(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		out = append(out, decryptPart{kind: "saved query", name: "saved queries in " + abs, do: func(look bool) (sealed.Unsealed, error) {
			return queries.Unseal(abs, keys[queriesPurpose], look, func(moved []queries.Moved) error {
				// The list is in plain text by now, or it couldn't be.
				return moveRefs(o.teamDir, append(sealed.Keys{nil}, keys[teamPurpose]...), abs, moved)
			})
		}})
	}
	if o.teamDir != "" && team.HasSealedLog(o.teamDir) {
		out = append(out, decryptPart{kind: "line of the team's access log", name: "the team's access log in " + o.teamDir, do: func(look bool) (sealed.Unsealed, error) {
			return team.UnsealLog(o.teamDir, keys[teamLogPurpose], look)
		}})
	}
	notes, err := sealedNotes(o.cacheDir)
	if err != nil {
		return nil, err
	}
	for _, f := range notes {
		out = append(out, decryptPart{kind: f.kind, name: f.path, do: func(look bool) (sealed.Unsealed, error) {
			return engine.UnsealNotes(f.path, keys[eventsPurpose], look, time.Now())
		}})
	}
	if dir := strings.TrimSpace(o.reportDir); dir != "" && kept.HasSealed(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		out = append(out, decryptPart{kind: "kept report", name: "the reports in " + abs, do: func(look bool) (sealed.Unsealed, error) {
			return kept.Unseal(ctx, abs, keys[reportsPurpose], look)
		}})
	}

	groups, err := cwlogs.SealedGroups(o.cacheDir)
	if err != nil || len(groups) == 0 {
		return out, err
	}
	// They go where a run without the key has its own, which none may be
	// reading.
	top := filepath.Join(o.cacheDir, "cloudwatch")
	if isDir(top) {
		if err := alone(top, func() error { return nil }); err != nil {
			return nil, err
		}
	}
	for _, dir := range groups {
		out = append(out, decryptPart{kind: "log group's events", name: dir, do: func(look bool) (u sealed.Unsealed, err error) {
			do := func() (err error) {
				u, err = cwlogs.Unseal(ctx, o.cacheDir, dir, keys[cwlogs.KeyPurpose], look)
				return err
			}
			if look {
				err = do()
				return u, err
			}
			if err := os.MkdirAll(top, 0o700); err != nil {
				return u, err
			}
			err = alone(top, do)
			return u, err
		}})
	}
	return out, nil
}

// alone runs do while no other local-athena uses what is in dir.
func alone(dir string, do func() error) error {
	l, err := filelock.Use(dir, 0)
	if errors.Is(err, filelock.ErrBusy) {
		return errDecryptInUse
	}
	if err != nil {
		return err
	}
	defer l.Close()
	ok, err := l.Alone(do)
	if err == nil && !ok {
		err = errDecryptInUse
	}
	return err
}

// decryptList is a line for each kind of thing that is encrypted.
func decryptList(parts []decryptPart) []string {
	var kinds []string
	n := map[string]*sealed.Unsealed{}
	for _, p := range parts {
		if n[p.kind] == nil {
			n[p.kind] = &sealed.Unsealed{}
			kinds = append(kinds, p.kind)
		}
		done, locked := p.n.Done, p.n.Locked
		if p.kind == "log group's events" { // which are in many files
			done, locked = min(done, 1), min(locked, 1)
		}
		n[p.kind].Done += done
		n[p.kind].Locked += locked
	}
	var out []string
	for _, k := range kinds {
		var has []string
		if c := n[k].Done; c > 0 {
			has = append(has, humanInt(int64(c)))
		}
		if c := n[k].Locked; c > 0 {
			has = append(has, humanInt(int64(c))+" that the key doesn't open")
		}
		if len(has) > 0 {
			out = append(out, fmt.Sprintf("%-32s %s", kindOf(k, n[k].Done+n[k].Locked), strings.Join(has, ", ")))
		}
	}
	return out
}

// decryptDone says what there is still, and what to do from now on: did is
// whether anything was decrypted.
func decryptDone(o decryptOptions, encrypted []string, size int64, did bool) []string {
	var out []string
	if did {
		// docker-compose.yml sets the one from the other.
		set := "LOCAL_ATHENA_ENCRYPT_CACHE"
		if o.from.From == "env:LOG_CACHE_KEY" && os.Getenv("LOCAL_ATHENA_CONTAINER") != "" {
			set = "LOG_CACHE_KEY"
		}
		out = append(out, "Start local-athena without --encrypt-cache from now on, and take "+set+" out where it is set: with it, all of this is encrypted again.")
	}
	if len(encrypted) > 0 {
		what, them := "The encrypted cache database stays as it is ("+s3sync.HumanBytes(size)+"): without --encrypt-cache the logs are read again, into one that isn't.", "it"
		if len(encrypted) > 1 {
			what, them = fmt.Sprintf("The %d encrypted cache databases stay as they are (%s): without --encrypt-cache the logs are read again, into ones that aren't.", len(encrypted), s3sync.HumanBytes(size)), "them"
		}
		names := encrypted
		if len(names) > 3 {
			names = append(slices.Clone(names[:3]), "…")
		}
		out = append(out, what, "To remove "+them+": local-athena cache clear "+termsafe.Line(strings.Join(names, " ")))
	}
	if strings.TrimSpace(o.reportDir) == "" {
		out = append(out, "If local-athena keeps reports with alerts, they are encrypted still: run this again with --alert-report-dir and their folder.")
	}
	if !did {
		return out
	}
	if hidesSomething(o) && isDir(filepath.Join(o.cacheDir, "cloudwatch")) {
		out = append(out, "The events pulled from CloudWatch have what you hide in them, in plain text now, until the next run has read them: it deletes them then.")
	}
	return append(out, "What browsers kept of the page encrypted, its SQL tabs, the queries that were run and the filters, starts afresh.")
}

// hidesSomething reports whether there are patterns to hide, in plain text by
// now.
func hidesSomething(o decryptOptions) bool {
	_, path, _, err := hidePath(o.hide, o.cacheDir, os.Getenv("LOCAL_ATHENA_CONTAINER") != "")
	if err != nil || path == "" {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	rules, err := hidepaths.Parse(b, nil)
	return err != nil || rules.Active()
}
