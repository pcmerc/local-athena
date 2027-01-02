package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// encryption is what --encrypt-cache gives a run: the key.
type encryption struct{ key string }

// sealer is the key for the small files of one kind next to the cache: nil
// for a nil encryption, which keeps them in plain text.
func (enc *encryption) sealer(purpose string) (*sealed.Key, error) {
	if enc == nil {
		return nil, nil
	}
	return sealed.NewKey(enc.key, purpose)
}

// What the keys made from the cache's are for, besides teamLogPurpose and
// cwlogs.KeyPurpose.
const (
	eventsPurpose  = "events"
	queriesPurpose = "queries"
	reportsPurpose = "kept reports"
	hidePurpose    = "what to hide"
	allowPurpose   = "allowlist"
	teamPurpose    = "team list"
)

// pageKeys gives the web page the keys that it encrypts what it keeps in the
// browser with, one for the owner ("") and one for each teammate, by name:
// nil without encryption.
func (enc *encryption) pageKeys() func(who string) ([]byte, error) {
	if enc == nil {
		return nil
	}
	return func(who string) ([]byte, error) {
		if who == "" {
			return sealed.Derive(enc.key, "the owner's browser")
		}
		return sealed.Derive(enc.key, "a teammate's browser: "+who)
	}
}

// checkEncrypt refuses what --encrypt-cache can't go with.
func checkEncrypt(c *cli, pos []string) error {
	if !c.encrypt.On {
		return nil
	}
	for _, p := range pos {
		if strings.HasPrefix(p, "env:") || strings.HasPrefix(p, "file:") {
			return fmt.Errorf("%s reads as a log source here: write --encrypt-cache=%s, with an = (after a space the flag stands alone, and takes its key from the keychain)", p, p)
		}
	}
	if c.lazy {
		return errors.New("--encrypt-cache encrypts the imported logs, and --lazy imports nothing: drop one of them")
	}
	return nil
}

// cacheKey finds the key, for --encrypt-cache; nil without it.
func (c *cli) cacheKey() (*encryption, error) {
	enc, err := keyFor(&c.encrypt)
	if enc != nil {
		eprintf("The cache is encrypted, with the key in %s\n", c.encrypt.Where())
	}
	return enc, err
}

// keyFor finds the key f names; nil if it is off.
func keyFor(f *cachekey.Flag) (*encryption, error) {
	if !f.On {
		return nil, nil
	}
	key, created, err := f.Key()
	if err != nil {
		return nil, err
	}
	if created {
		eprintf("Made a key for --encrypt-cache and put it in this machine's keychain (%s / %s). The encrypted cache can't be read without it, and it is kept nowhere else.\n",
			cachekey.Service, cachekey.Account)
	}
	return &encryption{key: key}, nil
}

// takenLines says what was taken over of the events, notes, silences, closed
// findings, block list and watched records that runs without --encrypt-cache kept.
func takenLines(t engine.TakenOver) []string {
	var what, lines []string
	if t.Events > 0 {
		what = append(what, plural(t.Events, "event"))
	}
	if t.Silences > 0 {
		what = append(what, plural(t.Silences, "silence"))
	}
	if t.Closed > 0 {
		what = append(what, plural(t.Closed, "closed finding"))
	}
	if t.Blocked > 0 {
		what = append(what, "the block list or country rule that is watched")
	}
	if t.Watched > 0 {
		what = append(what, plural(t.Watched, "watched record"))
	}
	if n := len(what); n > 0 {
		if n > 2 {
			what = []string{strings.Join(what[:n-1], ", "), what[n-1]}
		}
		lines = append(lines, "Encrypted "+strings.Join(what, " and ")+" added before; the plain copies are deleted.")
	}
	if t.Problem != "" {
		lines = append(lines, "warning: "+t.Problem)
	}
	return lines
}

// savedIn is the store of saved queries in the folder dir, "" or off for
// none. With a key they are encrypted if the folder is one local-athena
// keeps for itself: its own in the user's config folder, or one in the cache
// folder. Any other is the user's (say, a project's, in git).
func savedIn(dir, cacheDir string, enc *encryption) (*queries.Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" || strings.EqualFold(dir, "off") {
		return nil, nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("--queries %s: %w", dir, err)
	}
	if enc == nil || !ownFolder(abs, cacheDir) {
		return queries.New(abs), nil
	}
	key, err := enc.sealer(queriesPurpose)
	if err != nil {
		return nil, err
	}
	return queries.NewSealed(abs, key), nil
}

// openSaved is savedIn for a run, which takes over the plain ones where they
// are to be encrypted.
func openSaved(dir, cacheDir, teamDir string, enc *encryption) (*queries.Store, error) {
	st, err := savedIn(dir, cacheDir, enc)
	if err != nil || st == nil || !st.Sealed() {
		return st, err
	}
	abs := st.Dir()
	taken, left, err := st.TakePlain()
	if n := len(taken); n > 0 {
		eprintf("Encrypted %s in %s; the plain copies are deleted. Runs without --encrypt-cache don't have them any more. To get plain copies: local-athena queries export FOLDER --encrypt-cache\n", savedCount(n), abs)
	}
	for _, t := range taken {
		if t.Now != t.Was {
			eprintf("  %s is %s now, as there is an encrypted one of that name\n", t.Was, t.Now)
		}
	}
	if len(taken) > 0 && team.Exists(teamDir) {
		if err := moveAuthors(teamDir, enc, st, taken); err != nil {
			eprintf("warning: who on the team saved the queries isn't known any more, so only you can change them: %v\n", err)
		}
	}
	for _, l := range left {
		eprintf("warning: in %s, this stays in plain text: %s\n", abs, termsafe.Line(l))
	}
	if err != nil {
		eprintf("warning: the saved queries in %s from before --encrypt-cache stay in plain text: %s\n", abs, termsafe.Line(err.Error()))
	}
	return st, nil
}

// moveAuthors has the team list say who saved the queries that were taken
// over by what they are called now. One that was there already, encrypted, is
// whoever's it was.
func moveAuthors(teamDir string, enc *encryption, st *queries.Store, taken []queries.Taken) error {
	key, err := enc.sealer(teamPurpose)
	if err != nil {
		return err
	}
	list, err := team.OpenSealed(teamDir, key)
	if err != nil {
		return err
	}
	now := map[string]string{}
	for _, t := range taken {
		if !t.There {
			now[t.Was] = st.Ref(t.Now)
		} else {
			now[t.Was] = ""
		}
	}
	return list.RenameQueries(st.Dir(), func(name string) string {
		if to, ok := now[name]; ok {
			return to
		}
		return name
	})
}

func savedCount(n int) string {
	if n == 1 {
		return "1 saved query"
	}
	return fmt.Sprintf("%d saved queries", n)
}

// ownFolder is whether local-athena keeps the folder dir for itself.
func ownFolder(dir, cacheDir string) bool {
	dir = resolveLinks(dir)
	if def := queries.DefaultDir(); def != "" && dir == resolveLinks(def) {
		return true
	}
	return inFolder(dir, cacheDir)
}

// inFolder is whether path, with its links followed, is folder or in it.
func inFolder(path, folder string) bool {
	abs, err := filepath.Abs(folder)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(resolveLinks(abs), path)
	return err == nil && filepath.IsLocal(rel)
}

// isFile is whether there is a file at path.
func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// lockedNote says that some of the saved queries can't be read.
func lockedNote(st *queries.Store) string {
	if st == nil {
		return ""
	}
	_, n, err := st.ListAll()
	switch {
	case err != nil || n == 0:
		return ""
	case st.Sealed():
		return "note: " + savedCount(n) + " here can't be read: encrypted with another key, or damaged."
	}
	return "note: " + savedCount(n) + " here can't be read, being encrypted: start with --encrypt-cache to have them, or put them in plain text for good with local-athena cache decrypt."
}

// apply sets the engine up to encrypt. The cleanup removes the folder an
// in-memory run spills to.
func (enc *encryption) apply(o *engine.Options, cacheDir string) (func(), error) {
	o.EncryptionKey = enc.key
	o.ExtensionDir = filepath.Join(cacheDir, "duckdb-extensions")
	o.FetchExtension = func(ctx context.Context, version, platform, name, dir string) (string, error) {
		eprintf("Downloading DuckDB's %s extension (signed by DuckDB), which writing an encrypted cache needs…\n", name)
		return (&duckext.Fetcher{}).Fetch(ctx, version, platform, name, dir)
	}
	k, err := enc.sealer(eventsPurpose)
	if err != nil {
		return nil, err
	}
	o.EventsKey = k
	if o.DBPath != "" {
		return func() {}, nil // it spills next to the cache file
	}
	// --no-cache: a folder of this run's own, as another run may spill too.
	dir, err := os.MkdirTemp(cacheDir, ".tmp-")
	if err != nil {
		return nil, err
	}
	o.TempDir = dir
	return func() { os.RemoveAll(dir) }, nil
}

// warnPlain says that what an earlier run without --encrypt-cache left
// at path is still there, in plain text: it is not this run's to delete.
// source is what "cache clear" is given to do it.
func warnPlain(path, what, source string) {
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	if st.IsDir() {
		if ents, err := os.ReadDir(path); err != nil || len(ents) == 0 {
			return
		}
	}
	if strings.Contains(source, "*") {
		source = "'" + source + "'"
	}
	eprintf("%s, in plain text, are still at %s. To remove them: local-athena cache clear --plain %s (--cache-max-age does once no run has used them for that long)\n", what, path, source)
}
