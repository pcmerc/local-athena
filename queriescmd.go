package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const queriesUsage = `Usage: local-athena queries export FOLDER|- [flags]

Writes your saved queries into FOLDER, one .sql file each, to keep in git or
to take out of an encrypted cache: with --encrypt-cache they are encrypted,
and this reads them with the same key. They stay saved as well. With - for
the folder, it prints them all as one script, each under a comment with its
name.

The files are plain text, and only you can read them. One that is there
already isn't replaced.

To have local-athena use that folder from then on: --queries FOLDER.

Flags:
`

func runQueries(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("local-athena queries", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), queriesUsage)
		printFlags(fs)
	}
	dir := fs.String("queries", queries.DefaultDir(), "the `folder` they are saved in, as local-athena runs with")
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	var encrypt cachekey.Flag
	fs.Var(&encrypt, "encrypt-cache", "read the encrypted ones with this key, as local-athena was given it: alone (the key in this machine's keychain), =env:NAME or =file:PATH")
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0:
		fs.Usage()
		return errors.New("give a command: export")
	case pos[0] != "export":
		fs.Usage()
		return fmt.Errorf("unknown queries command %q", pos[0])
	case len(pos) != 2:
		return errors.New("queries export takes the folder to write to: local-athena queries export FOLDER, or - to print them")
	}
	var enc *encryption
	if encrypt.On {
		if isDir(*cacheDir) {
			release, err := holdKey(*cacheDir)
			if err != nil {
				return err
			}
			defer release()
		}
		key, err := encrypt.Find()
		if err != nil {
			return err
		}
		enc = &encryption{key: key}
	}
	st, err := savedIn(*dir, *cacheDir, enc)
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("saved queries are off (--queries off)")
	}
	return exportQueries(w, st, pos[1])
}

// exportQueries writes the queries of st into the folder dir.
func exportQueries(w io.Writer, st *queries.Store, dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if dir == "-" {
		abs = ""
	}
	if abs != "" && resolveLinks(abs) == resolveLinks(st.Dir()) {
		return fmt.Errorf("%s is where they are saved: give another folder", dir)
	}
	list, locked, err := st.ListAll()
	if err != nil {
		return err
	}
	if locked > 0 {
		msg := savedCount(locked) + " can't be read, being encrypted: give the --encrypt-cache that local-athena runs with"
		if st.Sealed() {
			msg = savedCount(locked) + " can't be read: encrypted with another key, or damaged"
		}
		if len(list) == 0 {
			return errors.New(msg)
		}
		eprintln("warning: " + msg)
	}
	to, n, there := queries.New(abs), 0, 0
	for i, q := range list {
		full, err := st.Get(q.Name)
		if err != nil {
			return fmt.Errorf("%s: %w", q.Name, err)
		}
		if abs == "" {
			if i > 0 {
				fmt.Fprintln(w)
			}
			sql := strings.TrimRight(full.SQL, "; \t\r\n")
			if w == io.Writer(os.Stdout) && term.IsTerminal(int(os.Stdout.Fd())) { // someone on the team may have written it
				sql = termsafe.Text(sql)
			}
			// A last line that is a comment would take the ; with it.
			fmt.Fprintf(w, "-- saved query: %s\n%s\n;\n", q.Name, sql)
			continue
		}
		switch _, err := to.Save(q.Name, full.SQL, false); {
		case errors.Is(err, queries.ErrExists):
			there++
			fmt.Fprintf(w, "%s.sql is there already: not replaced\n", q.Name)
		case err != nil:
			return fmt.Errorf("%s: %w", q.Name, err)
		default:
			n++
		}
	}
	if abs == "" {
		return nil
	}
	fmt.Fprintf(w, "Wrote %s to %s, in plain text.\n", savedCount(n), abs)
	if there > 0 {
		return fmt.Errorf("%s not written, as there is a file of that name", savedCount(there))
	}
	return nil
}
