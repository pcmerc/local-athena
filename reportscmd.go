package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const reportsUsage = `Usage:
  local-athena reports list                      the reports kept, the newest first
  local-athena reports export FOLDER [NAME...]   write them, or only these, into FOLDER
  local-athena reports export - NAME             print one

For the incident reports that --alert-report-dir keeps, which --encrypt-cache
encrypts: they open in the web UI, and this reads them with the same key. They
stay where they are kept as well.

What it writes is as readable as the logs are, and only you can read the files.
One that is there already isn't replaced.

To write a new report, run local-athena report.

Flags:
`

func runReports(args []string, w io.Writer) error {
	fset := flag.NewFlagSet("local-athena reports", flag.ContinueOnError)
	fset.Usage = func() {
		fmt.Fprint(fset.Output(), reportsUsage)
		printFlags(fset)
	}
	dir := fset.String("alert-report-dir", "", "the `folder` they are kept in, as local-athena runs with")
	cacheDir := fset.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	var encrypt cachekey.Flag
	fset.Var(&encrypt, "encrypt-cache", "read the encrypted ones with this key, as local-athena was given it: alone (the key in this machine's keychain), =env:NAME or =file:PATH")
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
		return errors.New("give a command: list or export")
	case pos[0] != "list" && pos[0] != "export":
		fset.Usage()
		return fmt.Errorf("unknown reports command %q (to write a report, run local-athena report)", pos[0])
	case pos[0] == "list" && len(pos) != 1:
		return errors.New("reports list takes no names")
	case pos[0] == "export" && len(pos) < 2:
		return errors.New("reports export takes the folder to write to: local-athena reports export FOLDER")
	case pos[0] == "export" && pos[1] == "-" && len(pos) != 3:
		return errors.New("reports export - prints one report: local-athena reports export - NAME (reports list has the names)")
	case strings.TrimSpace(*dir) == "":
		return errors.New("say which folder the reports are kept in: --alert-report-dir FOLDER, as local-athena runs with")
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	if !isDir(abs) {
		return fmt.Errorf("--alert-report-dir: there is no folder at %s", abs)
	}
	enc, release, err := heldKey(&encrypt, *cacheDir)
	if err != nil {
		return err
	}
	defer release()
	key, err := enc.sealer(reportsPurpose)
	if err != nil {
		return err
	}
	st := kept.New(abs, key)
	list, locked, err := st.List(context.Background())
	if err != nil {
		return err
	}
	if locked > 0 {
		msg := plural(locked, "report") + " here can't be read, being encrypted: give the --encrypt-cache that local-athena runs with"
		if key != nil {
			msg = plural(locked, "report") + " here can't be read: encrypted with another key, or damaged"
		}
		if len(list) == 0 {
			return errors.New(msg)
		}
		eprintln("warning: " + msg)
	}
	if pos[0] == "export" {
		return exportReports(w, st, list, pos[1], pos[2:])
	}
	if len(list) == 0 {
		fmt.Fprintf(w, "No reports are kept in %s yet.\n", abs)
	}
	for _, r := range list {
		fmt.Fprintf(w, "%s  %10s  %s\n", r.At.Local().Format("2006-01-02 15:04"), s3sync.HumanBytes(r.Size), r.Name)
	}
	return nil
}

// exportReports writes the reports of st called names, or all of list, into the
// folder dir, or prints the one for -.
func exportReports(w io.Writer, st *kept.Store, list []kept.Report, dir string, names []string) error {
	read := func(name string) (string, error) {
		_, f, err := st.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("there is no report called %s here: local-athena reports list has the names", termsafe.Line(name))
		}
		if err != nil {
			return "", err
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		return string(b), err
	}
	if dir == "-" {
		text, err := read(names[0])
		if err != nil {
			return err
		}
		if w == io.Writer(os.Stdout) && term.IsTerminal(int(os.Stdout.Fd())) {
			text = termsafe.Text(text)
		}
		_, err = io.WriteString(w, text)
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if resolveLinks(abs) == resolveLinks(st.Dir()) {
		return fmt.Errorf("%s is where they are kept: give another folder", dir)
	}
	if len(names) == 0 {
		for _, r := range list {
			names = append(names, r.Name)
		}
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return err
	}
	defer root.Close()
	n, there := 0, 0
	for _, name := range names {
		text, err := read(name) // which says that it is a report's name
		if err != nil {
			return err
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			there++
			fmt.Fprintf(w, "%s is there already: not replaced\n", name)
			continue
		}
		if err != nil {
			return err
		}
		_, err = io.WriteString(f, text)
		if err := errors.Join(err, f.Close()); err != nil {
			root.Remove(name)
			return err
		}
		n++
	}
	fmt.Fprintf(w, "Wrote %s to %s, in plain text.\n", plural(n, "report"), abs)
	if there > 0 {
		return fmt.Errorf("%s not written, as there is a file of that name", plural(there, "report"))
	}
	return nil
}
