package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const cacheRekeyUsage = `Usage:
  local-athena cache rekey                          change the key in this machine's keychain to a new one
  local-athena cache rekey --encrypt-cache=env:OLD_KEY --to env:NEW_KEY
  local-athena cache rekey --encrypt-cache=file:/run/secrets/old --to file:/run/secrets/new
                                                    from a key of your own to another
  local-athena cache rekey --dry-run ...            say what has which key, and change nothing

Changes the key of what --encrypt-cache encrypted: the cache databases, events
pulled from CloudWatch, dashboard events, notes, silences, closed findings, the
block list and the records that are watched, saved queries, the patterns to
hide, the allowlist, the team list and its access log, and the reports kept
with alerts, if --alert-report-dir names their folder.
Nothing is read from the logs again, and nothing is lost.

--encrypt-cache is the key it has now, as local-athena was given it, and --to
the new one, of 32 characters or more (openssl rand -base64 32 makes one). Put
the new key where you keep passwords first: local-athena doesn't store it.
Without --to, the key in this machine's keychain is changed to one made for it.

Stop every local-athena that runs with --encrypt-cache first. A database is
copied to change its key, so it takes as much free disk space as the largest
one has. Each file is written anew and read back before it takes the old one's
place. If it is cut short, run the same command again, and it goes on from
there; until then local-athena won't start with --encrypt-cache.

The old key opens nothing here afterwards. Backups and disk snapshots from
before still open with it.

Flags:
`

// rekeyOptions are what cache rekey goes by.
type rekeyOptions struct {
	cacheDir, db, queries, teamDir string
	reportDir, hide, allow         string
	from                           cachekey.Flag
	to                             *cachekey.Flag // nil: a new one in the keychain
	dryRun                         bool
	extDir                         string
	fetch                          func(ctx context.Context, version, platform, name, dir string) (string, error)
}

func runCacheRekey(args []string) error {
	fs := flag.NewFlagSet("local-athena cache rekey", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), cacheRekeyUsage)
		printFlags(fs)
	}
	var o rekeyOptions
	fs.StringVar(&o.cacheDir, "cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	fs.StringVar(&o.db, "db", "", "also the cache database at this path, if local-athena runs with --db")
	fs.StringVar(&o.queries, "queries", queries.DefaultDir(), "the `folder` queries are saved in, as local-athena runs with")
	fs.StringVar(&o.teamDir, "team-dir", team.DefaultDir(), "the `folder` the team list and its access log are kept in, as local-athena runs with")
	fs.StringVar(&o.reportDir, "alert-report-dir", "", "also the reports kept in this `folder`, if local-athena runs with one")
	fs.StringVar(&o.hide, "hide-paths", hidepaths.DefaultPath(), "the `file` of what to hide, as local-athena runs with")
	fs.StringVar(&o.allow, "allowlist", allowlist.DefaultPath(), "the allowlist `file`, as local-athena runs with")
	fs.Var(&o.from, "encrypt-cache", "the key everything has now: alone or left out (the key in this machine's keychain), =env:NAME or =file:PATH")
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	// The new key is named on the command line, or not at all.
	to := fs.String("to", "", "the new `key`: env:NAME, file:PATH, or keychain for the one this machine's keychain has; without it, a new one in the keychain")
	fs.BoolVar(&o.dryRun, "dry-run", false, "say what would get the new key, and change nothing")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		for _, p := range pos {
			if strings.HasPrefix(p, "env:") || strings.HasPrefix(p, "file:") {
				return fmt.Errorf("write --encrypt-cache=%s, with an =, for the key everything has now, and --to for the new one", termsafe.Line(p))
			}
		}
		return errors.New("cache rekey takes no sources: it changes the key of everything in the cache")
	}
	if *to != "" {
		o.to = &cachekey.Flag{}
		if err := o.to.Set(*to); err != nil || !o.to.On || *to == "true" {
			return errors.New("--to is the new key: --to env:NAME, --to file:PATH, or --to keychain")
		}
	}
	o.extDir = filepath.Join(o.cacheDir, "duckdb-extensions")
	o.fetch = func(ctx context.Context, version, platform, name, dir string) (string, error) {
		eprintf("Downloading DuckDB's %s extension (signed by DuckDB), which writing an encrypted cache needs…\n", name)
		return (&duckext.Fetcher{}).Fetch(ctx, version, platform, name, dir)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return rekeyCache(ctx, o)
}

// ---------------------------------------------------------------- the mark

// rekeyMark is a file in the cache folder that says a change of the key was
// begun and not finished: which keys, by their cachekey.Print.
const rekeyMark = ".rekey"

type rekeyMarked struct {
	V    int      `json:"v"`
	To   string   `json:"to"`
	Keys []string `json:"keys"` // To among them
}

// readRekeyMark is the mark in the cache folder, nil for none.
func readRekeyMark(cacheDir string) (*rekeyMarked, error) {
	path := filepath.Join(cacheDir, rekeyMark)
	if err := private.CheckFile(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m rekeyMarked
	if err := json.Unmarshal(b, &m); err != nil || m.V != 1 || m.To == "" {
		return nil, fmt.Errorf("%s, which says that a change of the key was cut short, can't be read", path)
	}
	return &m, nil
}

func writeRekeyMark(cacheDir string, plan *cachekey.Change) error {
	m := rekeyMarked{V: 1, To: cachekey.Print(plan.New)}
	for _, k := range append([]string{plan.New}, plan.Old...) {
		m.Keys = append(m.Keys, cachekey.Print(k))
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(cacheDir, rekeyMark+"-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(cacheDir, rekeyMark))
}

// holdKey says that this run has the key of what is encrypted in the cache
// folder, for as long as release isn't called: cache rekey won't change it
// meanwhile. It is an error while that runs, or if it was cut short.
func holdKey(cacheDir string) (release func(), err error) {
	l, err := filelock.Use(cacheDir, 2*time.Second)
	if errors.Is(err, filelock.ErrBusy) {
		return nil, fmt.Errorf("--encrypt-cache: another local-athena is changing the key of what is in %s, or decrypting it: start again once it is done", cacheDir)
	}
	if err != nil {
		return nil, err
	}
	m, err := readRekeyMark(cacheDir)
	if err == nil && m != nil {
		err = fmt.Errorf("--encrypt-cache: a change of the key in %s was cut short, so some of it has the old key and some the new one: run the same local-athena cache rekey command again to finish it. If you don't have both keys any more, delete %s: what has the one you lost can't be read then", cacheDir, filepath.Join(cacheDir, rekeyMark))
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return func() { l.Close() }, nil
}

// --------------------------------------------------------------- the change

// rekeyPart is something that is encrypted, in a file or several.
type rekeyPart struct {
	kind  string // its line in the list
	name  string // for messages
	bytes int64
	// do gives it the new key, or with look only says which it has.
	do func(look bool) (map[sealed.State]int, error)

	n map[sealed.State]int // what do(true) said
}

var errRekeyInUse = errors.New("a local-athena that has --encrypt-cache is running with this cache: stop it first, then run this again. Nothing was changed")

func rekeyCache(ctx context.Context, o rekeyOptions) error {
	return aloneWithKey(o.cacheDir, func() error { return rekeyAlone(ctx, o) })
}

// aloneWithKey runs do while no other local-athena has the key of what is
// encrypted in the cache folder: errRekeyInUse if one does.
func aloneWithKey(cacheDir string, do func() error) error {
	if _, err := os.Stat(cacheDir); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("there is no cache folder at %s: say which one local-athena runs with, with --cache-dir", cacheDir)
	}
	if err := useCacheDir(cacheDir, false); err != nil {
		return err
	}
	l, err := filelock.Use(cacheDir, 0)
	if errors.Is(err, filelock.ErrBusy) {
		return errors.New("another local-athena is changing the key here, or decrypting, already")
	}
	if err != nil {
		return err
	}
	defer l.Close()
	run := do
	// Earlier versions say that they use the events only.
	if top := filepath.Join(cacheDir, "cloudwatch-enc"); isDir(top) {
		cw, err := filelock.Use(top, 0)
		if err != nil {
			return err
		}
		defer cw.Close()
		run = func() error {
			ok, err := cw.Alone(do)
			if err == nil && !ok {
				err = errRekeyInUse
			}
			return err
		}
	}
	ok, err := l.Alone(run)
	if err == nil && !ok {
		err = errRekeyInUse
	}
	return err
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func rekeyAlone(ctx context.Context, o rekeyOptions) error {
	mark, err := readRekeyMark(o.cacheDir)
	if err != nil {
		return err
	}
	target := ""
	if mark != nil {
		target = mark.To
	}
	plan, err := cachekey.PlanChange(&o.from, o.to, target, o.dryRun)
	if err != nil {
		return err
	}
	if mark != nil {
		have := []string{cachekey.Print(plan.New)}
		for _, k := range plan.Old {
			have = append(have, cachekey.Print(k))
		}
		if slices.ContainsFunc(mark.Keys, func(k string) bool { return !slices.Contains(have, k) }) && !knowsBoth(mark, have, o) {
			return fmt.Errorf("an earlier change of the key in %s was cut short, and it was between other keys: finish that one first, with the command it was started with", o.cacheDir)
		}
		eprintln("Going on with the change that was cut short.")
	}
	parts, err := rekeyParts(ctx, o, plan)
	if err != nil {
		return err
	}
	total := map[sealed.State]int{}
	var bytes int64
	for i := range parts {
		p := &parts[i]
		if p.n, err = p.do(true); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		for st, n := range p.n {
			total[st] += n
		}
		if p.n[sealed.Old] > 0 {
			bytes += p.bytes
		}
	}
	if total[sealed.Unknown] > 0 && total[sealed.Old]+total[sealed.New] == 0 {
		return fmt.Errorf("the key in %s opens nothing of what is encrypted here, so it is not the one it has. Nothing was changed", o.from.Where())
	}
	if o.dryRun {
		for _, line := range rekeyList(parts) {
			fmt.Println(line)
		}
		switch {
		case total[sealed.Old] > 0:
			eprintf("Would change the key of %s.\n", s3sync.HumanBytes(bytes))
		case len(parts) == 0:
			eprintln("Nothing here is encrypted.")
		default:
			eprintln("Nothing here has the old key.")
		}
		return nil
	}

	// From here on there may be some with either key.
	if err := plan.Start(); err != nil {
		return fmt.Errorf("%w\n\nNothing was changed", err)
	}
	if err := writeRekeyMark(o.cacheDir, plan); err != nil {
		return err
	}
	changed, left, err := rekeyEach(ctx, o, parts)
	if err != nil {
		if changed == 0 && mark == nil {
			return errors.Join(fmt.Errorf("%w\n\nNothing was changed: everything still has the old key", err), os.Remove(filepath.Join(o.cacheDir, rekeyMark)))
		}
		return fmt.Errorf("%w\n\nThe change isn't finished: some of what is here has the old key and some the new one, and nothing is lost. Run the same command again to go on from here; keep both keys until then, as local-athena won't start with --encrypt-cache", err)
	}
	if err := plan.Done(); err != nil {
		return fmt.Errorf("%w\n\nEverything has the new key, but the keychain doesn't say so yet: run the same command again to finish", err)
	}
	if err := os.Remove(filepath.Join(o.cacheDir, rekeyMark)); err != nil {
		return err
	}
	for _, name := range left {
		eprintf("warning: left as it is, as neither key opens it: %s\n", termsafe.Line(name))
	}
	for _, line := range rekeyDone(o, len(parts) > 0) {
		eprintln(line)
	}
	return nil
}

// knowsBoth is for a change the other way round, or on to the keychain's
// key: any of the keys the keychain has had is known there, so all that
// counts is that where the change was going to is.
func knowsBoth(mark *rekeyMarked, have []string, o rekeyOptions) bool {
	return !o.from.Own() && slices.Contains(have, mark.To)
}

// rekeyEach gives every part the new key: changed is how many files got it,
// left names those that neither key opens.
func rekeyEach(ctx context.Context, o rekeyOptions, parts []rekeyPart) (changed int, left []string, err error) {
	// Copies that commands which ended badly left: the old key's, and of no
	// use to anybody.
	if err := cache.RemoveCopies(o.cacheDir); err != nil {
		return 0, nil, err
	}
	for _, p := range parts {
		if err := ctx.Err(); err != nil {
			return changed, left, errors.New("stopped")
		}
		if p.bytes > 64<<20 {
			eprintf("Changing the key of %s (%s)…\n", termsafe.Line(p.name), s3sync.HumanBytes(p.bytes))
		}
		n, err := p.do(false)
		changed += n[sealed.Old]
		if err != nil {
			if ctx.Err() != nil {
				err = errors.New("stopped")
			}
			return changed, left, fmt.Errorf("%s: %w", p.name, err)
		}
		if k := n[sealed.Unknown]; k > 1 {
			left = append(left, fmt.Sprintf("%s (%d of them)", p.name, k))
		} else if k == 1 {
			left = append(left, p.name)
		}
	}
	return changed, left, nil
}

// rekeyParts lists all that is encrypted.
func rekeyParts(ctx context.Context, o rekeyOptions, plan *cachekey.Change) ([]rekeyPart, error) {
	change := func(purpose string) (*sealed.Change, error) { return sealed.NewChange(plan.Old, plan.New, purpose) }
	one := func(st sealed.State, err error) (map[sealed.State]int, error) {
		if err != nil {
			return nil, err
		}
		return map[sealed.State]int{st: 1}, nil
	}
	var out []rekeyPart

	// The databases first: they take the disk space.
	dbs, err := rekeyDatabases(o)
	if err != nil {
		return nil, err
	}
	r := &engine.Rekeyer{Old: plan.Old, New: plan.New, ExtensionDir: o.extDir, FetchExtension: o.fetch}
	if len(dbs) > 0 {
		if err := r.Prepare(ctx); err != nil {
			return nil, err
		}
	}
	for _, path := range dbs {
		p := rekeyPart{kind: "cache database", name: path}
		for _, f := range []string{path, path + ".wal"} {
			if fi, err := os.Stat(f); err == nil {
				p.bytes += fi.Size()
			}
		}
		p.do = func(look bool) (map[sealed.State]int, error) {
			if look {
				return one(r.State(ctx, path))
			}
			return one(r.Database(ctx, path))
		}
		if _, err := p.do(true); errors.Is(err, sealed.ErrNotSealed) {
			continue // a plain one that --db names
		}
		out = append(out, p)
	}

	groups, err := cwlogs.SealedGroups(o.cacheDir)
	if err != nil {
		return nil, err
	}
	c, err := change(cwlogs.KeyPurpose)
	if err != nil {
		return nil, err
	}
	for _, dir := range groups {
		out = append(out, rekeyPart{kind: "log group's events", name: dir, bytes: folderSize(dir), do: func(look bool) (map[sealed.State]int, error) {
			return cwlogs.Rekey(ctx, dir, c, look)
		}})
	}

	if c, err = change(eventsPurpose); err != nil {
		return nil, err
	}
	notes, err := sealedNotes(o.cacheDir)
	if err != nil {
		return nil, err
	}
	for _, f := range notes {
		out = append(out, rekeyPart{kind: f.kind, name: f.path, bytes: f.size, do: func(look bool) (map[sealed.State]int, error) {
			root, err := os.OpenRoot(filepath.Dir(f.path))
			if err != nil {
				return nil, err
			}
			defer root.Close()
			return one(engine.RekeyNotes(root, filepath.Base(f.path), c, look))
		}})
	}

	// The settings files that are encrypted. The team list comes before the
	// queries, whose new names go into it.
	files, err := sealedSettings(o.hide, o.allow, o.cacheDir)
	if err != nil {
		return nil, err
	}
	for _, s := range files {
		c, err := change(s.purpose)
		if err != nil {
			return nil, err
		}
		out = append(out, rekeyPart{kind: s.kind, name: s.path, do: func(look bool) (map[sealed.State]int, error) {
			root, err := os.OpenRoot(filepath.Dir(s.path))
			if err != nil {
				return nil, err
			}
			defer root.Close()
			return one(c.File(root, filepath.Base(s.path), "", look))
		}})
	}
	if o.teamDir != "" && team.HasSealedList(o.teamDir) {
		c, err := change(teamPurpose)
		if err != nil {
			return nil, err
		}
		out = append(out, rekeyPart{kind: "team list", name: "the team list in " + o.teamDir, do: func(look bool) (map[sealed.State]int, error) {
			return one(team.RekeyList(o.teamDir, c, look))
		}})
	}

	if dir := strings.TrimSpace(o.queries); dir != "" && !strings.EqualFold(dir, "off") && queries.HasSealed(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		c, err := change(queriesPurpose)
		if err != nil {
			return nil, err
		}
		out = append(out, rekeyPart{kind: "saved query", name: "saved queries in " + abs, do: func(look bool) (map[sealed.State]int, error) {
			return queries.Rekey(abs, c, look, func(moved []queries.Moved) error {
				k, err := sealed.NewKey(plan.New, teamPurpose)
				if err != nil {
					return err
				}
				return moveRefs(o.teamDir, sealed.Keys{k}, abs, moved)
			})
		}})
	}

	if o.teamDir != "" && team.HasSealedLog(o.teamDir) {
		c, err := change(teamLogPurpose)
		if err != nil {
			return nil, err
		}
		out = append(out, rekeyPart{kind: "line of the team's access log", name: "the team's access log in " + o.teamDir, do: func(look bool) (map[sealed.State]int, error) {
			return team.RekeyLog(o.teamDir, c, look)
		}})
	}

	if dir := strings.TrimSpace(o.reportDir); dir != "" && kept.HasSealed(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		c, err := change(reportsPurpose)
		if err != nil {
			return nil, err
		}
		out = append(out, rekeyPart{kind: "kept report", name: "the reports in " + abs, bytes: folderSize(abs), do: func(look bool) (map[sealed.State]int, error) {
			return kept.Rekey(ctx, abs, c, look)
		}})
	}
	return out, nil
}

// sealedFile is a file that is encrypted, whole, for one purpose.
type sealedFile struct {
	kind, path, purpose string
	size                int64
}

// sealedNotes lists the encrypted events and notes, silences, and closed
// findings.
func sealedNotes(cacheDir string) (out []sealedFile, err error) {
	dir := filepath.Join(cacheDir, "events")
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range ents {
		file := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(file, ".") || !strings.HasSuffix(file, ".sealed") {
			continue
		}
		f := sealedFile{kind: "file of events and notes", path: filepath.Join(dir, file), purpose: eventsPurpose}
		switch {
		case strings.HasSuffix(file, ".silences.sealed"):
			f.kind = "file of silences"
		case strings.HasSuffix(file, ".closed.sealed"):
			f.kind = "file of closed findings"
		case strings.HasSuffix(file, ".blocklist.sealed"):
			f.kind = "file of what is watched"
		}
		if fi, err := e.Info(); err == nil {
			f.size = fi.Size()
		}
		out = append(out, f)
	}
	return out, nil
}

// sealedSettings lists those of the files that --hide-paths and --allowlist
// name that are encrypted.
func sealedSettings(hide, allow, cacheDir string) (out []sealedFile, err error) {
	if _, hide, _, err = hidePath(hide, cacheDir, os.Getenv("LOCAL_ATHENA_CONTAINER") != ""); err != nil {
		return nil, err
	}
	if _, allow, err = allowlistPath(allow); err != nil {
		return nil, err
	}
	for _, f := range []sealedFile{{kind: "list of what to hide", path: hide, purpose: hidePurpose}, {kind: "allowlist", path: allow, purpose: allowPurpose}} {
		if f.path != "" && settings.IsSealed(f.path) {
			f.path = resolveLinks(f.path)
			out = append(out, f)
		}
	}
	return out, nil
}

// moveRefs has the team list say who saved the queries by what they are called
// now. The list has one of keys: nil for none, if it is in plain text.
func moveRefs(teamDir string, keys sealed.Keys, dir string, moved []queries.Moved) error {
	if teamDir == "" || !team.Exists(teamDir) {
		return nil
	}
	var list *team.Store
	err := sealed.ErrKey
	for _, key := range keys {
		if list, err = team.OpenSealed(teamDir, key); !errors.Is(err, sealed.ErrKey) && !errors.Is(err, settings.ErrLocked) {
			break
		}
	}
	if errors.Is(err, sealed.ErrKey) || errors.Is(err, settings.ErrLocked) {
		return nil // which is said of it at the end
	}
	if err != nil {
		return err
	}
	now := map[string]string{}
	for _, m := range moved {
		now[m.Was] = m.Now
	}
	return list.RenameQueries(dir, func(name string) string {
		if to, ok := now[name]; ok {
			return to
		}
		return name
	})
}

// rekeyDatabases lists the encrypted cache databases, and the one --db names.
// None may be open in another program.
func rekeyDatabases(o rekeyOptions) ([]string, error) {
	dir := filepath.Join(o.cacheDir, "db")
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".enc.duckdb") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	if o.db != "" {
		abs, err := filepath.Abs(o.db)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(out, func(p string) bool { return resolveLinks(p) == resolveLinks(abs) }) {
			if _, err := os.Stat(abs); err != nil {
				return nil, fmt.Errorf("--db: %w", err)
			}
			out = append(out, resolveLinks(abs)) // the file, not a link to it, is replaced
		}
	}
	for _, p := range out {
		free, err := filelock.Free(p)
		if err != nil {
			return nil, err
		}
		if !free {
			return nil, errRekeyInUse
		}
	}
	return out, nil
}

func folderSize(dir string) (n int64) {
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// rekeyList is a line for each kind of thing that is encrypted, with which
// key it has.
func rekeyList(parts []rekeyPart) []string {
	var kinds []string
	n := map[string]map[sealed.State]int{}
	for _, p := range parts {
		if n[p.kind] == nil {
			n[p.kind] = map[sealed.State]int{}
			kinds = append(kinds, p.kind)
		}
		for st, k := range p.n {
			if p.kind == "log group's events" {
				k = 1 // its state's file, which is one or none
			}
			n[p.kind][st] += k
		}
	}
	var out []string
	for _, k := range kinds {
		var has []string
		all := 0
		for _, s := range []struct {
			st   sealed.State
			text string
		}{{sealed.Old, "with the old key"}, {sealed.New, "with the new key already"}, {sealed.Unknown, "that neither key opens"}} {
			if c := n[k][s.st]; c > 0 {
				all += c
				has = append(has, fmt.Sprintf("%s %s", humanInt(int64(c)), s.text))
			}
		}
		if len(has) > 0 {
			out = append(out, fmt.Sprintf("%-32s %s", kindOf(k, all), strings.Join(has, ", ")))
		}
	}
	return out
}

func kindOf(kind string, n int) string {
	if n != 1 {
		switch {
		case kind == "saved query":
			kind = "saved queries"
		case strings.HasPrefix(kind, "list of "):
			kind = "lists" + kind[4:]
		case strings.HasPrefix(kind, "file of "):
			kind = "files" + kind[4:]
		case strings.HasPrefix(kind, "line of "):
			kind = "lines" + kind[4:]
		case kind == "log group's events":
			kind = "log groups' events"
		default:
			kind += "s"
		}
	}
	return kind
}

// rekeyDone says what to do from now on.
func rekeyDone(o rekeyOptions, some bool) []string {
	did := "Everything that was encrypted here has the new key now."
	if !some {
		did = "Nothing here was encrypted yet."
	}
	browsers := "What browsers kept of the page, its SQL tabs and the queries that were run, has the old key: a page that is open takes it over once local-athena runs again, and otherwise it starts afresh."
	if o.to == nil {
		return []string{did + " It is in this machine's keychain, so go on using --encrypt-cache as before.", browsers,
			"The key before it stays in the keychain until the next change, for another cache folder that still has it: local-athena cache rekey --cache-dir FOLDER --to keychain"}
	}
	flag := "--encrypt-cache"
	if o.to.Own() {
		flag += "=" + o.to.From
	}
	out := []string{did + " Start local-athena with " + flag + " from now on, or put the new key where the old one was."}
	if some {
		out = append(out, browsers)
	}
	if o.to.Own() {
		out = append(out, "Keep a copy of the new key: nothing here can be read without it. The old one is only needed for backups made before.")
	}
	return out
}
