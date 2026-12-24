package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// clearLine ends a progress line on a terminal, so that a note can go in
// its place.
func clearLine(tty bool) {
	if tty {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
}

// openCloudWatchSources opens the cloudwatch: sources among specs: out[i]
// is specs[i]'s, nil for another kind of source, and for log groups another
// source reads already (the same groups by another profile, say). With
// groups from more than one account or region, their labels say which.
// closeAll stops the relays they read sealed files through.
func openCloudWatchSources(ctx context.Context, c *cli, specs []sourceSpec, enc *encryption, dates engine.DateRange, tty bool) ([]*cwlogs.Client, func(), error) {
	out := make([]*cwlogs.Client, len(specs))
	closeAll := func() {
		for _, cw := range out {
			if cw != nil {
				cw.Close()
			}
		}
	}
	done := false
	defer func() {
		if !done {
			closeAll() // those opened before one failed
		}
	}()
	first := map[string]int{}
	where := map[string]bool{}
	for i, sp := range specs {
		if !cwlogs.IsCloudWatch(sp.Source) {
			continue
		}
		cw, err := openCloudWatch(ctx, c, sp, enc, dates, tty)
		if err != nil {
			return nil, nil, err
		}
		if j, ok := first[cw.Identity()]; ok {
			cw.Close()
			if specs[j].Label != sp.Label {
				return nil, nil, fmt.Errorf("%s and %s are the same log groups (in account %s, %s), with other labels: give them once", specs[j], sp, cw.Account(), cw.Region())
			}
			continue
		}
		first[cw.Identity()] = i
		where[cw.Account()+"/"+cw.Region()] = true
		out[i] = cw
	}
	if len(where) > 1 {
		// The same group name in two accounts is two groups.
		for _, cw := range out {
			if cw != nil {
				cw.Qualify()
			}
		}
	}
	done = true
	return out, closeAll, nil
}

// asWho says which profile and role a source of its own reads with, in
// messages on this machine.
func asWho(sp sourceSpec) string {
	var w []string
	if sp.Profile != "" {
		w = append(w, "profile "+sp.Profile)
	}
	if sp.Role != "" {
		w = append(w, "role "+sp.Role)
	}
	if len(w) == 0 {
		return ""
	}
	return " as " + strings.Join(w, ", ")
}

// openCloudWatch finds the log groups a cloudwatch: source names, in its
// region (?region=, --region or the AWS profile's), and says what it found.
func openCloudWatch(ctx context.Context, c *cli, sp sourceSpec, enc *encryption, dates engine.DateRange, tty bool) (*cwlogs.Client, error) {
	spec, err := cwlogs.ParseSpec(sp.Source)
	if err != nil {
		return nil, err
	}
	profile, region := c.profile, c.region
	if sp.Profile != "" {
		profile = sp.Profile
	}
	if sp.Region != "" {
		region = sp.Region
	}
	o := cwlogs.Options{
		Spec: spec, Profile: profile, Role: sp.Role, Region: region, Endpoint: c.cwEndpoint,
		CacheDir: c.cacheDir, Since: dates.Since,
		Progress: pullProgress(tty),
		Logf: func(f string, a ...any) {
			clearLine(tty)
			eprintf(f+"\n", a...)
		},
	}
	if enc != nil {
		o.Key = enc.key
	}
	cw, err := cwlogs.Open(ctx, o)
	if err != nil {
		return nil, err
	}
	if spec.Prefix {
		var names []string
		for i, g := range cw.Groups() {
			if i == 5 {
				names = append(names, fmt.Sprintf("and %d more", len(cw.Groups())-5))
				break
			}
			names = append(names, g.Name)
		}
		eprintf("%s is %s in %s%s: %s\n", spec, plural(len(cw.Groups()), "log group"), cw.Region(), asWho(sp), strings.Join(names, ", "))
	}
	if enc != nil {
		plain := filepath.Join(c.cacheDir, "cloudwatch", cw.Account(), cw.Region())
		for _, dir := range cw.Dirs() {
			if st, err := os.Stat(filepath.Join(plain, filepath.Base(dir))); err == nil && st.IsDir() {
				warnPlain(plain, "Events pulled from "+spec.String()+" by runs without --encrypt-cache", spec.String())
				break
			}
		}
	}
	return cw, nil
}

// pullCloudWatch pulls the events the cache doesn't have yet. Once --follow
// has taken over (quiet), it says something only when there were some.
func pullCloudWatch(ctx context.Context, cw *cwlogs.Client, src string, dates engine.DateRange, quiet bool) error {
	in := cw.Region()
	if cw.Qualified() {
		in = "account " + cw.Account() + ", " + in // groups of one name in several
	}
	what := src + " in " + in
	if n := len(cw.Groups()); n > 1 {
		what = fmt.Sprintf("%s (%s in %s)", src, plural(n, "log group"), in)
	}
	if !quiet {
		eprintf("Pulling new events from %s…\n", what)
	}
	started := time.Now()
	res, err := cw.Pull(ctx, dates, quiet)
	if err != nil {
		return err
	}
	if quiet && res.Events == 0 {
		return nil
	}
	line := fmt.Sprintf("%s new %s (%s) from %s", humanInt(res.Events), pluralWord(res.Events, "event"), s3sync.HumanBytes(res.Bytes), what)
	if !res.Through.IsZero() {
		line += ", up to " + res.Through.UTC().Format("2006-01-02 15:04:05") + " UTC"
	}
	eprintf("%s, in %.1fs\n", line, time.Since(started).Seconds())
	return nil
}

func pluralWord(n int64, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// pullProgress shows how a pull is going: on a terminal a line that keeps
// changing, and elsewhere (Docker, say) a line every 30 seconds.
func pullProgress(tty bool) func(cwlogs.Progress) {
	var last time.Time
	return func(p cwlogs.Progress) {
		if p.Done {
			clearLine(tty)
			last = time.Time{}
			return
		}
		every := 150 * time.Millisecond
		if !tty {
			every = 30 * time.Second
			if last.IsZero() {
				last = time.Now() // the first line comes once a pull has taken a while
				return
			}
		}
		if time.Since(last) < every {
			return
		}
		last = time.Now()
		msg := "Pulling " + cwlogs.Scheme + p.Group
		if p.Groups > 1 {
			msg += fmt.Sprintf(" (%d/%d)", p.Index, p.Groups)
		}
		msg += fmt.Sprintf(": %s %s (%s)", humanInt(p.Events), pluralWord(p.Events, "event"), s3sync.HumanBytes(p.Bytes))
		if !p.Through.IsZero() {
			msg += ", up to " + p.Through.UTC().Format("2006-01-02 15:04") + " UTC"
		}
		if p.Left > 0 {
			left := p.Left.Round(time.Second)
			if left > 10*time.Minute {
				left = left.Round(time.Minute)
			}
			msg += fmt.Sprintf(", about %s left", left)
		}
		msg = termsafe.Line(msg)
		if tty {
			fmt.Fprintf(os.Stderr, "\r\033[K%s", msg)
		} else {
			fmt.Fprintln(os.Stderr, msg)
		}
	}
}
