package logformat

import (
	"regexp"
	"strings"
	"testing"
)

func TestUnwrapLayout(t *testing.T) {
	for in, want := range map[string]string{
		// nginx, as in the config file: the name, escape=, several parts.
		`log_format main '$remote_addr - $remote_user [$time_local] '
		                 '"$request" $status';`: `$remote_addr - $remote_user [$time_local] "$request" $status`,
		`log_format j escape=json '{"t":"$time_iso8601","s":$status}';`: `{"t":"$time_iso8601","s":$status}`,
		`log_format q "$remote_addr \"$request\" [$time_local]";`:       `$remote_addr "$request" [$time_local]`,
		// Apache: LogFormat and CustomLog, escaped quotes inside.
		`LogFormat "%h %l %u %t \"%r\" %>s %b" common`: `%h %l %u %t "%r" %>s %b`,
		`CustomLog logs/access_log "%h %t \"%r\" %>s"`: `%h %t "%r" %>s`,
		// One quoted string: the quotes go, unless they are the layout's.
		`'$remote_addr [$time_local] $status'`:  `$remote_addr [$time_local] $status`,
		`"%h %t \"%r\" %>s"`:                    `%h %t "%r" %>s`,
		`"$request" $status "$http_user_agent"`: `"$request" $status "$http_user_agent"`,
		`  %h %t %>s  `:                         `%h %t %>s`,
	} {
		if got := unwrapLayout(in); got != want {
			t.Errorf("unwrapLayout(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestCompileLayout(t *testing.T) {
	for _, c := range []struct {
		layout, line string
		want         map[string]string // group: value
	}{
		{"combined", `1.2.3.4 - bob [01/Dec/2026:10:00:01 +0000] "GET /a?b=1 HTTP/1.1" 200 5 "-" "curl/8 (x)"`,
			map[string]string{"v0": "1.2.3.4", "v2": "bob", "v3": "01/Dec/2026:10:00:01 +0000", "v4": "GET /a?b=1 HTTP/1.1", "v8": "curl/8 (x)"}},
		{"vhost_combined", `ex.com:443 1.2.3.4 - - [01/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 5 "-" "-"`,
			map[string]string{"v0": "ex.com", "v1": "443", "v2": "1.2.3.4"}},
		{"main", `1.2.3.4 - - [01/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 5 "-" "a b" "9.9.9.9, 8.8.8.8"`,
			map[string]string{"v7": "a b", "v8": "9.9.9.9, 8.8.8.8"}},
		{`$remote_addr [$time_iso8601] $request_time $upstream_response_time $upstream_addr "$http_user_agent"`,
			`1.2.3.4 [2026-12-01T10:00:01+00:00] 0.120 0.050, 0.060 10.0.0.1:80, 10.0.0.2:80 "ua"`,
			map[string]string{"v1": "2026-12-01T10:00:01+00:00", "v2": "0.120", "v3": "0.050, 0.060", "v4": "10.0.0.1:80, 10.0.0.2:80", "v5": "ua"}},
		{`%a %{%Y-%m-%d %H:%M:%S}t %D "%{X-Trace}i"`, `1.2.3.4 2026-12-01 10:00:01 1234 "t 1"`,
			map[string]string{"v1": "2026-12-01 10:00:01", "v2": "1234", "v3": "t 1"}},
	} {
		l, err := compileLayout(c.layout)
		if err != nil {
			t.Errorf("%s: %v", c.layout, err)
			continue
		}
		m := regexp.MustCompile(l.re).FindStringSubmatch(c.line)
		if m == nil {
			t.Errorf("%s: %s does not match %q", c.layout, l.re, c.line)
			continue
		}
		for g, want := range c.want {
			i := -1
			for j, n := range l.names {
				if n == g {
					i = j + 1
				}
			}
			if i < 0 || m[i] != want {
				t.Errorf("%s: group %s = %q, want %q (%s)", c.layout, g, m[max(i, 0)], want, l.re)
			}
		}
		if l.exprs["time"] == "" || l.exprs["client_ip"] == "" {
			t.Errorf("%s: no time or client: %v", c.layout, l.exprs)
		}
	}
	// What a layout's variables fill.
	l, err := compileLayout(`%h %t %{ms}T %V "%{Cookie}i" %{X}e`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(l.exprs["request_time"], "/ 1e3") || l.exprs["host"] == "" ||
		!strings.Contains(l.exprs["fields"], "'header_cookie'") || !strings.Contains(l.exprs["fields"], "'x'") {
		t.Errorf("exprs: %v", l.exprs)
	}
}

func TestCompileLayoutRefuses(t *testing.T) {
	for layout, want := range map[string]string{
		"":                     "no variables",
		"just text":            "no variables",
		`$remote_addr $status`: "no time",
		`%h %t %Z %>s`:         "",
		// Text in a time format is fine: it goes to SQL as a quoted string.
		`%h %{%Y-%m-%d'); DROP TABLE x; --}t`: "",
		`%h %{%s}t`:                           "can't read times",
		"$remote_addr [$time_local]\x00":      "control character",
		strings.Repeat("$status ", 600):       "longer than",
		strings.Repeat("$time_local ", 101):   "more than 100",
		`%h %t %`:                             "cannot read",
	} {
		_, err := compileLayout(layout)
		switch {
		case want == "" && err != nil:
			t.Errorf("%q: %v", layout, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%.40q: got %v, want %q", layout, err, want)
		}
	}
}

// A layout's names go into SQL only as quoted strings.
func TestLayoutFieldNames(t *testing.T) {
	l, err := compileLayout(`%h %t "%{X-A' OR 1=1 --}i" $http_x_b`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(l.exprs["fields"], "'header_x_a__or_1_1___'") || !strings.Contains(l.exprs["fields"], "'http_x_b'") {
		t.Errorf("fields: %s", l.exprs["fields"])
	}
}

func TestConfigureWeb(t *testing.T) {
	defer ConfigureWeb("")
	if err := ConfigureWeb(`log_format t '$remote_addr [$time_local] "$request" $status $upstream_addr $upstream_status $request_time $upstream_response_time';`); err != nil {
		t.Fatal(err)
	}
	if Web.Dash.Backend != "upstream_addr" || Web.Dash.Upstream != "upstream_status" || len(Web.Dash.Phases) != 2 ||
		!Web.byLines([]string{`1.2.3.4 [01/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 10.0.0.1:80 200 0.1 0.09`}) {
		t.Errorf("dash %+v", Web.Dash)
	}
	custom := Web.layout
	if err := ConfigureWeb(""); err != nil {
		t.Fatal(err)
	}
	if Web.layout == custom || Web.Dash.Upstream != "" || WebLayout() != "" {
		t.Error("the layout did not go back to combined")
	}
	if ConfigureWeb("no variables here") == nil || WebLayout() != "" {
		t.Error("a bad layout was taken")
	}
}

func TestIsCandidateWebAndFirehose(t *testing.T) {
	for name, want := range map[string]bool{
		"access.log": true, "access.log.1": true, "access.log.2.gz": true, "access.log-20261219.gz": true,
		"access_log": true, "ssl_access_log.20261219": true, "error.log.3": true,
		"amazon-apigateway-x-1-2026-12-01-10-05-00-2a2b3c4d-5e6f":   true,
		"aws-waf-logs-acl-1-2026-12-01-10-05-00-2a2b3c4d-1234-5678": true,
		"access.log.bak": false, "notes.txt": false, "catalog": false, ".access.log": false,
	} {
		if got := IsCandidate("some/dir/" + name); got != want {
			t.Errorf("IsCandidate(%s) = %v", name, got)
		}
	}
}
