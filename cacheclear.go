package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const cacheClearUsage = `Usage:
  local-athena cache clear <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>...
                                            remove what is cached of these sources
  local-athena cache clear --all            remove all of it
  local-athena cache clear --plain ...      only what isn't encrypted, from before --encrypt-cache

Removes the cache database of each source given, and of all of them read
together, with what was downloaded from S3 and CloudWatch for them, however
lately it was used. Give sources as local-athena takes them, or a database's
name as "local-athena cache" lists it. It says what would go and asks first;
--yes doesn't ask.

Your own log files are never touched. The next run reads, downloads or pulls
the logs again, except events that CloudWatch no longer keeps. What a running
local-athena is using stays, and it says so: stop that one first. GeoIP
databases, dashboard events, saved queries, kept reports, the REPL history and
the redaction key are not part of it.

Flags:
`

// runCacheClear is the cache clear command.
func runCacheClear(args []string) error {
	fs := flag.NewFlagSet("local-athena cache clear", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), cacheClearUsage)
		printFlags(fs)
	}
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	// What goes is said on the command line, or not at all.
	all := fs.Bool("all", false, "remove everything in the cache: every source's database, S3 downloads and log groups' events")
	file := fs.String("sources", "", "take the sources from this file, as the main command does")
	dryRun := fs.Bool("dry-run", false, "list what would go, and remove nothing")
	plain := fs.Bool("plain", false, "only what isn't encrypted: what is left of runs before --encrypt-cache")
	yes := fs.Bool("yes", false, "remove it without asking")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *file != "" {
		more, err := readSourcesFile(*file)
		if err != nil {
			return err
		}
		pos = append(pos, more...)
	}
	switch {
	case *all && len(pos) > 0:
		return errors.New("--all removes the cache of every source: leave it out to clear those given, or the sources to clear all")
	case !*all && len(pos) == 0:
		fs.Usage()
		return errors.New("say which source's cache to clear, or --all")
	}
	if err := useCacheDir(*cacheDir, false); err != nil {
		return err
	}
	var ask func(string) (bool, error)
	if !*yes {
		ask = func(question string) (bool, error) {
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return false, errors.New("nothing was removed, as there is nobody here to ask: --yes removes it without asking")
			}
			eprint(question)
			return askYes(os.Stdin)
		}
	}
	return clearCache(os.Stdout, *cacheDir, pos, cache.ClearOptions{All: *all, Plain: *plain, DryRun: *dryRun}, ask)
}

// askYes reads an answer: only y or yes is one to go on.
func askYes(in io.Reader) (bool, error) {
	line, err := bufio.NewReader(io.LimitReader(in, 1000)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes", nil
}

// clearCache removes what is cached of sources, or all of it, once ask, if
// there is one, says yes.
func clearCache(w io.Writer, cacheDir string, sources []string, o cache.ClearOptions, ask func(question string) (bool, error)) error {
	dryRun := o.DryRun
	if !o.All {
		found, err := whatToClear(cacheDir, sources)
		if err != nil {
			return err
		}
		o.Databases, o.S3, o.Groups = found.Databases, found.S3, found.Groups
	}
	o.DryRun = true
	list, err := cache.Clear(cacheDir, o)
	if err != nil {
		return err
	}
	if len(list) == 0 && o.All && !dryRun {
		// There may be odds and ends that nothing lists.
		o.DryRun = false
		_, err = cache.Clear(cacheDir, o)
	}
	if len(list) == 0 {
		if o.Plain {
			eprintln("Nothing cached that isn't encrypted.")
		} else {
			eprintln("Nothing cached.")
		}
		return err
	}
	n, bytes := printCleared(w, list)
	used := inUse(list)
	if dryRun {
		eprintf("Would remove %s (%s).\n", entries(n), s3sync.HumanBytes(bytes))
		if used != "" {
			eprintf("A running local-athena is using %s, which would stay.\n", used)
		}
		return nil
	}
	if n > 0 && ask != nil {
		stays, lost := "", ""
		if used != "" {
			stays = "A running local-athena is using " + used + ", which stays.\n"
		}
		if slices.ContainsFunc(list, func(c cache.Cleared) bool { return c.Kind == "cloudwatch" && !c.InUse }) {
			lost = " Events that CloudWatch no longer keeps can't be pulled again."
		}
		if ok, err := ask(fmt.Sprintf("%sThe logs are read, downloaded or pulled again when they are next opened.%s\nRemove %s (%s)? [y/N] ", stays, lost, entries(n), s3sync.HumanBytes(bytes))); err != nil {
			return err
		} else if !ok {
			eprintln("Nothing was removed.")
			return nil
		}
	}
	o.DryRun = false
	if list, err = cache.Clear(cacheDir, o); err != nil {
		return fmt.Errorf("not all of it could be removed: %w", err)
	}
	n, bytes = printCleared(io.Discard, list)
	eprintf("Removed %s (%s).\n", entries(n), s3sync.HumanBytes(bytes))
	if used := inUse(list); used != "" {
		return fmt.Errorf("a running local-athena is using %s, which stays: stop it, and run this again", used)
	}
	if o.All {
		return nil
	}
	if left := others(cacheDir); left != "" {
		eprintln(left)
	}
	return nil
}

// printCleared lists what goes, and adds it up.
func printCleared(w io.Writer, list []cache.Cleared) (n int, bytes int64) {
	for _, c := range list {
		note := ""
		if c.InUse {
			note = "  (in use: stays)"
		} else {
			n++
			bytes += c.Bytes
		}
		fmt.Fprintf(w, "%-10s  %9s  %s%s\n", c.Kind, s3sync.HumanBytes(c.Bytes), termsafe.Line(c.Name), note)
	}
	return n, bytes
}

// inUse names what stays, "" for nothing.
func inUse(list []cache.Cleared) string {
	var names []string
	for _, c := range list {
		if c.InUse {
			names = append(names, termsafe.Line(c.Name))
		}
	}
	if len(names) > 3 {
		names = append(names[:3], fmt.Sprintf("%d more", len(names)-3))
	}
	return strings.Join(names, ", ")
}

// others says that other databases are left, one of which may have the same
// logs: their names don't tell.
func others(cacheDir string) string {
	list, err := cache.List(cacheDir)
	if err != nil {
		return ""
	}
	n := 0
	for _, en := range list {
		if en.Kind == "database" {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return "note: not removed: " + plural(n, "other cache database") + ". One made from a source that these logs are part of, from a part of them, or from several sources read together, has them too: \"local-athena cache\" lists what there is."
}

// whatToClear finds what is cached of sources, each of which must have
// something: a slip in one would otherwise look like its logs were gone.
func whatToClear(cacheDir string, sources []string) (cache.ClearOptions, error) {
	var o cache.ClearOptions
	list, err := cache.List(cacheDir)
	if err != nil {
		return o, err
	}
	has := map[string]bool{} // the databases there are
	for _, en := range list {
		if en.Kind == "database" {
			has[en.Name] = true
		}
	}
	places, err := cache.LogGroupPlaces(cacheDir)
	if err != nil {
		return o, err
	}
	found := func(ids ...string) (any bool) {
		for _, name := range []string{sourcesKey(ids) + ".duckdb", sourcesKey(ids) + ".enc.duckdb"} {
			if has[name] {
				any = true
				if !slices.Contains(o.Databases, name) {
					o.Databases = append(o.Databases, name)
				}
			}
		}
		return any
	}
	var named []string
	for _, s := range sources {
		if has[s] {
			o.Databases = append(o.Databases, s)
		} else {
			named = append(named, s)
		}
	}
	specs, err := parseSourceSpecs(named)
	if err != nil {
		return o, err
	}
	together := len(specs) > 1 && slices.ContainsFunc(identities(specs, places), func(ids []string) bool { return len(ids) > 1 && found(ids...) })
	var none []string
	for _, sp := range specs {
		any := together
		for _, ids := range identities([]sourceSpec{sp}, places) {
			any = found(ids...) || any
		}
		one := cache.ClearOptions{DryRun: true}
		switch {
		case cwlogs.IsCloudWatch(sp.Source):
			spec, err := cwlogs.ParseSpec(sp.Source)
			if err != nil {
				return o, err
			}
			one.Groups = []cache.GroupMatch{{Region: sp.Region, Folder: spec.InFolder}}
		case s3sync.IsS3(sp.Source):
			u, err := s3sync.ParseURI(sp.Source)
			if err != nil {
				return o, err
			}
			one.S3 = []string{u.Bucket + "/" + u.Prefix}
		}
		there, err := cache.Clear(cacheDir, one) // a dry run
		if err != nil {
			return o, err
		}
		o.S3, o.Groups = append(o.S3, one.S3...), append(o.Groups, one.Groups...)
		if !any && len(there) == 0 {
			none = append(none, sp.Source)
		}
	}
	if len(none) > 0 {
		return o, fmt.Errorf("nothing is cached of %s, so nothing was removed. Give a source just as local-athena was started with it, or a database's name: \"local-athena cache\" lists what there is", strings.Join(none, ", "))
	}
	return o, nil
}

// maxPlaces is how many ways of placing log groups are tried.
const maxPlaces = 10000

// identities are what specs' caches may be named after (sourcesKey). Which
// account and region a cloudwatch: source is in, only AWS says: every one
// that log groups are cached of is tried, the same for sources with the same
// credentials.
func identities(specs []sourceSpec, places []string) [][]string {
	who := func(sp sourceSpec) string { return sp.Profile + "\x00" + sp.Role + "\x00" + sp.Region }
	var creds []string
	for _, sp := range specs {
		if cwlogs.IsCloudWatch(sp.Source) && !slices.Contains(creds, who(sp)) {
			creds = append(creds, who(sp))
		}
	}
	ways := []map[string]string{{}}
	for _, c := range creds {
		var next []map[string]string
		for _, w := range ways {
			for _, p := range places {
				_, region, _ := strings.Cut(p, "/")
				if want := c[strings.LastIndex(c, "\x00")+1:]; want != "" && want != region || len(next) >= maxPlaces {
					continue
				}
				m := map[string]string{c: p}
				for k, v := range w {
					m[k] = v
				}
				next = append(next, m)
			}
		}
		ways = next
	}
	var out [][]string
	for _, w := range ways {
		var ids []string
		for _, sp := range specs {
			id := sp.Source
			if cwlogs.IsCloudWatch(id) {
				spec, err := cwlogs.ParseSpec(id)
				if err != nil {
					return nil
				}
				id = "cloudwatch://" + w[who(sp)] + "/" + strings.TrimPrefix(spec.String(), cwlogs.Scheme)
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		out = append(out, ids)
	}
	return out
}
