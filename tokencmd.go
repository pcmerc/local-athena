package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/pcmerc/local-athena/internal/uitoken"
)

const tokenUsage = `Usage: local-athena token reset [--cache-dir DIR]

The token after #token= in the web UI's link is what lets a page query.
local-athena makes a new one each time it starts; with --keep-token it
keeps one in the cache folder (readable by you alone) and uses it again
on every run, so a page left open, or a refresh, keeps working after a
restart.

reset makes a new one: the old link stops working, in every browser tab
that holds it. A local-athena running with --keep-token takes the new
token within a few seconds and prints its link; otherwise the link is the
one printed at the next start with --keep-token.

Flags:
`

func runToken(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("local-athena token", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), tokenUsage)
		printFlags(fs)
	}
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "reset" {
		fs.Usage()
		if len(pos) == 0 {
			return errors.New("give a command: reset")
		}
		return fmt.Errorf("unknown token command %q", pos[0])
	}
	if err := useCacheDir(*cacheDir, true); err != nil {
		return err
	}
	if err := uitoken.Reset(*cacheDir); err != nil {
		return fmt.Errorf("cannot make a new token: %w", err)
	}
	fmt.Fprintln(w, "Made a new link token: the old link no longer works.")
	fmt.Fprintln(w, "A local-athena running with --keep-token takes it within a few seconds and prints its new link;")
	fmt.Fprintln(w, "otherwise the link is printed at the next start with --keep-token.")
	return nil
}
