package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// With --encrypt-cache the settings files that can say something of the logs,
// the patterns to hide and the allowlist, are encrypted where they are
// local-athena's own: its default ones, and any in the cache folder. A file
// elsewhere, that --hide-paths or --allowlist names, is the user's (in git,
// say) and stays as it is. The team list always is: the team folder is
// local-athena's.

const settingsUsage = `Usage:
  local-athena settings print hide-paths|allowlist              print what the file says
  local-athena settings replace hide-paths|allowlist FILE|-     have it say what FILE does (- for stdin)

For the two settings files that --encrypt-cache encrypts, the patterns to hide
and the allowlist, so that you can still read and edit them by hand:

  local-athena settings print hide-paths --encrypt-cache > patterns.txt
  local-athena settings replace hide-paths patterns.txt --encrypt-cache

The copy you edit is plain text: delete it once you are done. What it says is
checked first, and a problem in it changes nothing. A local-athena that is
running has the new allowlist within seconds, and the new patterns when it next
looks for new logs.

Flags:
`

// hidePath is the file --hide-paths v names: abs is "" for none, and def the
// default, which v is when it says nothing.
func hidePath(v, cacheDir string, mounted bool) (path, abs, def string, err error) {
	path, def = strings.TrimSpace(v), hidepaths.DefaultPath()
	if strings.EqualFold(path, "off") {
		return path, "", def, nil
	}
	if path == "" || path == def {
		if mounted { // a container keeps only its cache folder
			def = filepath.Join(cacheDir, "hide-paths.txt")
		}
		if path = def; path == "" {
			return "", "", "", nil // no config folder
		}
	}
	if abs, err = filepath.Abs(path); err != nil {
		return "", "", "", fmt.Errorf("--hide-paths %s: %w", path, err)
	}
	return path, abs, def, nil
}

// allowlistPath is the file --allowlist v names: abs is "" for none.
func allowlistPath(v string) (path, abs string, err error) {
	path = strings.TrimSpace(v)
	if path == "" || strings.EqualFold(path, "off") {
		return path, "", nil
	}
	if abs, err = filepath.Abs(path); err != nil {
		return "", "", fmt.Errorf("--allowlist %s: %w", path, err)
	}
	return path, abs, nil
}

// settings is how the settings file at path is kept: def is the default one.
func (enc *encryption) settings(path, def, cacheDir, purpose string) (settings.Seal, error) {
	key, err := enc.sealer(purpose)
	if err != nil || key == nil {
		return settings.Seal{}, err
	}
	return settings.Seal{Key: key, Own: ownFile(path, def, cacheDir)}, nil
}

// ownFile is whether local-athena keeps the settings file at path for itself:
// it is the default one, or in the cache folder. A default one that is a link
// to somewhere else (say, to a folder of dotfiles) is the user's.
func ownFile(path, def, cacheDir string) bool {
	real := resolveLinks(path)
	if def != "" && real == filepath.Join(resolveLinks(filepath.Dir(def)), filepath.Base(def)) {
		return true
	}
	return inFolder(real, cacheDir)
}

// settingsProblem is the error for a settings file, given with flagName, that
// can't be used; off is what flagName off does.
func settingsProblem(flagName, off, path string, err error) error {
	name := strings.TrimPrefix(flagName, "--")
	switch {
	case errors.Is(err, settings.ErrLocked):
		return fmt.Errorf("%s: %w. Or, to %s, %s off. To have it in plain text again, print it to a file and put that in its place: local-athena settings print %s --encrypt-cache", flagName, err, off, flagName, name)
	case errors.Is(err, sealed.ErrKey):
		return fmt.Errorf("%s: %w: give the --encrypt-cache that it was encrypted with. Or, to %s, %s off", flagName, err, off, flagName)
	case settings.IsSealed(path):
		return fmt.Errorf("%s: %w. It is encrypted: to change it by hand, local-athena settings print %s, and settings replace %s", flagName, err, name, name)
	}
	return fmt.Errorf("%s: %w", flagName, err)
}

// settingsFile is a hidepaths.File or an allowlist.File.
type settingsFile interface {
	Path() string
	Sealed() bool
	Encrypt() (done bool, err error)
}

// encryptSettings encrypts the settings file f, called name on the command
// line, if it is local-athena's own and still in plain text, and says so; and
// that it stays in plain text if it is the user's.
func (c *cli) encryptSettings(f settingsFile, name string, enc *encryption) {
	if enc == nil {
		return
	}
	done, err := f.Encrypt()
	switch {
	case done:
		eprintf("Encrypted %s, the plain copy is gone. To read or change it by hand: local-athena settings print %s\n", f.Path(), name)
	case err != nil:
		eprintf("warning: %s stays in plain text: %s\n", f.Path(), termsafe.Line(err.Error()))
	case !f.Sealed() && isFile(f.Path()) && !c.command() && c.execute == "":
		eprintf("note: %s stays in plain text, as it is a file of your own (--%s).\n", f.Path(), name)
	}
}

func runSettings(args []string, in io.Reader, w io.Writer) error {
	fset := flag.NewFlagSet("local-athena settings", flag.ContinueOnError)
	fset.Usage = func() {
		fmt.Fprint(fset.Output(), settingsUsage)
		printFlags(fset)
	}
	hide := fset.String("hide-paths", hidepaths.DefaultPath(), "the `file` of what to hide, as local-athena runs with")
	allow := fset.String("allowlist", allowlist.DefaultPath(), "the allowlist `file`, as local-athena runs with")
	cacheDir := fset.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	var encrypt cachekey.Flag
	fset.Var(&encrypt, "encrypt-cache", "the key, as local-athena was given it: alone (the key in this machine's keychain), =env:NAME or =file:PATH")
	if err := flagsFromEnv(fset, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fset, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0:
		fset.Usage()
		return errors.New("give a command: print or replace")
	case pos[0] != "print" && pos[0] != "replace":
		fset.Usage()
		return fmt.Errorf("unknown settings command %q", pos[0])
	case len(pos) == 1 || pos[1] != "hide-paths" && pos[1] != "allowlist":
		return fmt.Errorf("settings %s takes which file: hide-paths or allowlist", pos[0])
	case pos[0] == "print" && len(pos) != 2:
		return errors.New("settings print takes only which file: local-athena settings print " + pos[1])
	case pos[0] == "replace" && len(pos) != 3:
		return fmt.Errorf("settings replace takes the file to read it from: local-athena settings replace %s FILE, or - for stdin", pos[1])
	}
	enc, release, err := heldKey(&encrypt, *cacheDir)
	if err != nil {
		return err
	}
	defer release()

	var path, def, purpose string
	if pos[1] == "hide-paths" {
		_, path, def, err = hidePath(*hide, *cacheDir, os.Getenv("LOCAL_ATHENA_CONTAINER") != "")
		purpose = hidePurpose
	} else {
		_, path, err = allowlistPath(*allow)
		def, purpose = allowlist.DefaultPath(), allowPurpose
	}
	if err != nil {
		return err
	}
	if path == "" {
		return fmt.Errorf("there is no such file: --%s is off", pos[1])
	}
	seal, err := enc.settings(path, def, *cacheDir, purpose)
	if err != nil {
		return err
	}
	// What the file says now, with a problem in it or not.
	raw, err := os.ReadFile(path)
	there := !errors.Is(err, fs.ErrNotExist)
	if err != nil && there {
		return err
	}
	b, was := raw, seal.New()
	if there {
		if b, was, err = seal.Open(raw); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	if pos[0] == "print" {
		if !there {
			return fmt.Errorf("there is nothing at %s yet", path)
		}
		if w == io.Writer(os.Stdout) && term.IsTerminal(int(os.Stdout.Fd())) {
			b = []byte(termsafe.Text(string(b)))
		}
		_, err := w.Write(b)
		return err
	}
	return replaceSettings(in, w, pos[1], pos[2], path, b, func(b []byte) (bool, error) {
		if was || seal.New() {
			return true, seal.Write(path, raw, b)
		}
		return false, settings.WritePlain(path, raw, b)
	})
}

// replaceSettings writes what from says, or in for -, in place of the settings
// file at path, called name, which says old. write says whether it encrypted it.
func replaceSettings(in io.Reader, w io.Writer, name, from, path string, old []byte, write func([]byte) (bool, error)) error {
	most := int64(allowlist.MaxBytes)
	if name == "hide-paths" {
		most = hidepaths.MaxBytes
	}
	if from != "-" {
		f, err := os.Open(from)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, most+1))
	if err != nil {
		return err
	}
	what := from
	if from == "-" {
		what = "stdin"
	}
	if len(bytes.TrimSpace(b)) == 0 {
		// Say, of a command before the | that failed.
		return fmt.Errorf("there is nothing in %s, so nothing was changed", what)
	}
	if int64(len(b)) > most {
		return fmt.Errorf("%s: larger than %d KiB", what, most>>10)
	}
	count, less := "", "" // less: there were more, which may have been added since the file was printed
	if name == "hide-paths" {
		r, err := hidepaths.Parse(b, nil)
		if err != nil {
			return fmt.Errorf("%s: %w. Nothing was changed", what, err)
		}
		// strict alone hides something too, which Active asks routes about.
		if n, had := r, patternsIn(old); !n.Active() && !n.Strict && had {
			return fmt.Errorf("%s has no patterns, so nothing would be hidden any more, and nothing was changed: to stop hiding, start local-athena with --hide-paths off", what)
		}
		count = plural(r.Len(), "pattern")
		if had, err := hidepaths.Parse(old, nil); err == nil && had.Len() > r.Len() {
			less = fmt.Sprintf(" There were %d before.", had.Len())
		}
	} else {
		// Which lists and networks there are is known only where they are used.
		all := allowlist.Options{Lists: func(string) bool { return true }, ASN: true}
		l, err := allowlist.Parse(b, all)
		if err != nil {
			return fmt.Errorf("%s: %w. Nothing was changed", what, err)
		}
		if had, err := allowlist.Parse(old, all); err == nil && len(had.Entries) > len(l.Entries) {
			less = fmt.Sprintf(" There were %d before.", len(had.Entries))
		}
		count = fmt.Sprintf("%d entries", len(l.Entries))
		if len(l.Entries) == 1 {
			count = "1 entry"
		}
	}
	encrypted, err := write(b)
	if err != nil {
		return fmt.Errorf("nothing was changed: writing %s: %w", path, err)
	}
	how := "in plain text"
	if encrypted {
		how = "encrypted"
	}
	fmt.Fprintf(w, "Wrote %s to %s, %s.%s\n", count, path, how, less)
	if from != "-" && encrypted {
		fmt.Fprintf(w, "%s is still there, in plain text: delete it if you don't need it.\n", from)
	}
	return nil
}

// patternsIn is whether a hide patterns file that says b hides anything, or
// may, having a line that can't be read.
func patternsIn(b []byte) bool {
	r, err := hidepaths.Parse(b, nil)
	return err != nil || r.Active() || r.Strict
}

// heldKey finds the key f names, nil if it is off, for a command that isn't a
// run of its own: it makes none. The key isn't changed until release is called.
func heldKey(f *cachekey.Flag, cacheDir string) (enc *encryption, release func(), err error) {
	release = func() {}
	if !f.On {
		return nil, release, nil
	}
	if isDir(cacheDir) {
		if release, err = holdKey(cacheDir); err != nil {
			return nil, nil, err
		}
	}
	key, err := f.Find()
	if err != nil {
		release()
		return nil, nil, err
	}
	return &encryption{key: key}, release, nil
}
