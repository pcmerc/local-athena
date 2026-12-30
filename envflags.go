package main

import (
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/notify"
)

const envPrefix = "LOCAL_ATHENA_"

// envName is the environment variable flag name can be set in.
func envName(name string) string {
	return envPrefix + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// flagsFromEnv sets each flag found in the environment as LOCAL_ATHENA_<NAME>
// (upper case, dashes as underscores), before the command line is parsed so
// that flags given there still win. The Docker image sets its defaults so.
func flagsFromEnv(fs *flag.FlagSet, getenv func(string) string) error {
	_, err := setFromEnv(fs, getenv, nil)
	return err
}

// setFromEnv sets the flags found in the environment that skip, if given,
// doesn't leave out, and returns their names. Single-letter aliases and
// --version are left out: LOCAL_ATHENA_VERSION is too likely to mean
// something else (say, which image tag to run). So is --overwrite: replacing
// files is asked for on the command line or not at all.
func setFromEnv(fs *flag.FlagSet, getenv func(string) string, skip func(string) bool) (map[string]bool, error) {
	set := map[string]bool{}
	var err error
	fs.VisitAll(func(f *flag.Flag) {
		if err != nil || len(f.Name) == 1 || f.Name == "version" || f.Name == "overwrite" || skip != nil && skip(f.Name) {
			return
		}
		name := envName(f.Name)
		v := getenv(name)
		if v == "" {
			return
		}
		vals := []string{v}
		if f.Name == "notify" {
			vals = notify.Split(v) // one variable, any number of them
		}
		for _, v := range vals {
			if e := fs.Set(f.Name, v); e != nil {
				err = fmt.Errorf("%s=%q: %v", name, v, e)
				return
			}
		}
		set[f.Name] = true
	})
	return set, err
}

// uiSettings are the flags of a web UI that goes on running. A command run
// with the same environment (in its container, say) leaves them to it.
var uiSettings = []string{"follow", "follow-every", "notify", "digest", "alert-report", "alert-report-dir", "alert-report-keep", "alert-link",
	"team", "team-url", "team-cert", "team-key", "sso-issuer", "sso-client-id", "sso-client-secret", "sso-url", "sso-verified-claim", "ask", "metrics", "metrics-token"}

// fromEnv adds to c, whose command line has been read into fs, what the
// environment says and the command line doesn't.
func (c *cli) fromEnv(fs *flag.FlagSet, getenv func(string) string) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		switch f.Value.(type) {
		case *listFlag, *alertFlags, *sloFlags, *maintFlags:
			// Repeated ones add to the environment's.
		default:
			given[f.Name] = true
		}
	})
	given["execute"] = given["execute"] || given["e"]
	c.hideGiven = given["hide-paths"]
	// What kind of run this is comes first: it decides on the others.
	kind := []string{"execute", "repl", "keep-preview"}
	if _, err := setFromEnv(fs, getenv, func(n string) bool { return given[n] || !slices.Contains(kind, n) }); err != nil {
		return err
	}
	set, err := setFromEnv(fs, getenv, func(n string) bool { return given[n] || slices.Contains(kind, n) || !c.takesFromEnv(n) })
	if err != nil {
		return err
	}
	// Someone who sets alerts up in the environment wants them sent: the
	// logs are followed, unless it says not to.
	if (set["alert"] || set["digest"] || set["notify"]) && !c.once() && !set["follow"] && !given["follow"] {
		c.follow = true
	}
	return nil
}

// takesFromEnv is whether this run has a use for flag name found in the
// environment. On the command line, one it has none for is an error.
func (c *cli) takesFromEnv(name string) bool {
	if !c.once() {
		return true
	}
	switch name {
	case "yes": // only the one who asks for it says not to be asked
		return false
	case "alert", "maintenance":
		return c.check || c.backtest
	case "slo":
		return c.check || c.backtest || c.report || c.digestNow
	}
	return !slices.Contains(uiSettings, name)
}
