package main

import (
	"errors"
	"flag"
	"strings"
	"testing"
)

func TestFromEnv(t *testing.T) {
	// What the Compose file sets up for alerts.
	alerts := map[string]string{
		"LOCAL_ATHENA_ALERT":            "5xx>2%, waf blocked>10%",
		"LOCAL_ATHENA_SLO":              "availability=99.9%",
		"LOCAL_ATHENA_MAINTENANCE":      "Sun 02:00-04:00",
		"LOCAL_ATHENA_NOTIFY":           "https://hooks.slack.com/services/x email:a@example.com, b@example.com",
		"LOCAL_ATHENA_DIGEST":           "09:00 Europe/Berlin",
		"LOCAL_ATHENA_ALERT_REPORT":     "redacted",
		"LOCAL_ATHENA_ALERT_REPORT_DIR": "/reports",
		"LOCAL_ATHENA_ALERT_LINK":       "https://athena.example.com/",
		"LOCAL_ATHENA_TEAM":             ":8643",
		"LOCAL_ATHENA_TEAM_URL":         "https://athena.example.com:8643/",
		"LOCAL_ATHENA_METRICS":          "true",
	}
	read := func(c *cli, env map[string]string, args ...string) *cli {
		t.Helper()
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		c.flags(fs)
		if _, err := parseArgs(fs, args); err != nil {
			t.Fatal(err)
		}
		if err := c.fromEnv(fs, func(k string) string { return env[k] }); err != nil {
			t.Fatal(err)
		}
		return c
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for k, v := range alerts {
			m[k] = v
		}
		m["LOCAL_ATHENA_"+k] = v
		return m
	}

	c := read(&cli{}, alerts)
	if !c.follow || len(c.alerts) != 2 || len(c.slos) != 1 || len(c.maintenance) != 1 || c.digest == "" || c.alertReport == "" || c.teamAddr == "" {
		t.Errorf("the web UI: %+v", c)
	}
	if len(c.notify) != 2 || c.notify[1] != "email:a@example.com, b@example.com" {
		t.Errorf("notify: %q", c.notify)
	}
	// Someone who says not to follow isn't overruled, nor is one who only
	// has objectives, which the dashboard shows.
	if c := read(&cli{}, with("FOLLOW", "false")); c.follow {
		t.Error("LOCAL_ATHENA_FOLLOW=false: following")
	}
	if c := read(&cli{}, alerts, "--follow=false"); c.follow {
		t.Error("--follow=false: following")
	}
	if c := read(&cli{}, map[string]string{"LOCAL_ATHENA_SLO": "availability=99.9%"}); c.follow || len(c.slos) != 1 {
		t.Error("an objective alone: following")
	}
	// On the command line, --alert still asks for --follow.
	if c := read(&cli{}, nil, "--alert", "5xx>2%"); c.follow {
		t.Error("--alert: following")
	}
	// Repeated flags add up; the others are the command line's.
	if c := read(&cli{}, alerts, "--alert", "4xx>9%", "--digest", "10:00"); len(c.alerts) != 3 || c.digest != "10:00" {
		t.Errorf("both: %d rules, digest %q", len(c.alerts), c.digest)
	}

	// A command run beside it has no use for them, and checks what is left.
	for name, m := range map[string]struct {
		c             cli
		alerts, slos  int
		check         func(cli) error
		args          []string
		env, envValue string
	}{
		"check":    {c: cli{check: true}, alerts: 2, slos: 1, check: checkCheck},
		"backtest": {c: cli{backtest: true}, alerts: 2, slos: 1, check: checkBacktest},
		"report":   {c: cli{report: true}, slos: 1, check: checkReport},
		"cost":     {c: cli{cost: true}, check: checkCost},
		"trace":    {c: cli{trace: true, traceID: "x"}, check: checkTrace},
		"opened":   {c: cli{opened: true, recordPath: "/x"}, check: func(c cli) error { return checkOpened(&c, nil) }},
		"watch":    {c: cli{watch: true}, check: func(c cli) error { return checkWatch(&c, nil) }},
		"routes":   {c: cli{suggest: true}, check: checkSuggest},
		"hide":     {c: cli{hide: true}, check: checkHide},
		"-e":       {args: []string{"-e", "SELECT 1"}},
		"--repl":   {args: []string{"--repl"}},
		"EXECUTE":  {env: "EXECUTE", envValue: "SELECT 1"},
	} {
		c := read(&m.c, with(m.env, m.envValue), m.args...)
		if len(c.alerts) != m.alerts || len(c.slos) != m.slos || c.follow || len(c.notify) > 0 || c.digest != "" || c.alertReport != "" ||
			c.alertReportDir != "" || c.alertReportKeep != "off" || c.alertLink != "" || c.teamAddr != "" || c.teamURL != "" || c.metrics {
			t.Errorf("%s: took %+v", name, c)
		}
		var err error
		if m.check != nil {
			err = m.check(*c)
		}
		if err := errors.Join(err, checkTeam(*c)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// On its own command line they are still a mistake.
	if c := read(&cli{cost: true}, nil, "--notify", "https://example.com/h"); checkCost(*c) == nil {
		t.Error("cost --notify: no error")
	}
	// The -e given wins over the environment's.
	if c := read(&cli{}, map[string]string{"LOCAL_ATHENA_EXECUTE": "SELECT 2"}, "-e", "SELECT 1"); c.execute != "SELECT 1" {
		t.Errorf("-e: %q", c.execute)
	}

	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	c = &cli{}
	c.flags(fs)
	if err := c.fromEnv(fs, func(k string) string { return map[string]string{"LOCAL_ATHENA_ALERT": "5xx"}[k] }); err == nil || !strings.Contains(err.Error(), "LOCAL_ATHENA_ALERT") {
		t.Errorf("a bad rule: %v", err)
	}
}
