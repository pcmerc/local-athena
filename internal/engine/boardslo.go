package engine

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Objectives for the logs that have a board. They start with the kind of
// log, as the alert rules on them do, and take the same two objectives as
// HTTP logs:
//
//	nlb availability=99.9%          connections that finish their TLS handshake
//	resolver availability=99.95%    DNS queries that get an answer
//	tgw availability=99.99%         flows that lose no packets
//	cloudwatch availability=99%/7d  Lambda runs that don't fail
//	cloudwatch latency=p95<3s       Lambda runs under 3 seconds
//
// AWS WAF, VPC Flow Logs and Network Firewall have none: what they turn
// away is their rules at work, which no error budget should be spent on.

// boardSLO is what availability counts on a board's logs. A bad row need
// not be one of those counted: Lambda reports a timeout on a line of its
// own, beside the run's REPORT line.
type boardSLO struct {
	unit string // what is counted, many
	of   string // the rows counted; "" for every one the board counts
	bad  string // the bad ones
	// How a sentence says it: "99.9% of <unit> <good>", "3 <unit> <went>".
	good, went string
}

var boardSLOs = map[string]boardSLO{
	"nlb": {
		unit: "connections", bad: nlbOutcome + " = 'failed'",
		good: "finishing their TLS handshake", went: "without a finished TLS handshake",
	},
	"alb-conn": {
		unit: "TLS connections", of: connOutcome + " <> 'plain'", bad: connOutcome + " = 'failed'",
		good: "finishing their TLS handshake", went: "with a failed TLS handshake",
	},
	"alb-health": {
		unit: "health checks", bad: healthFailed,
		good: "passing", went: "failed",
	},
	"tgw": {
		unit: "flows", bad: tgwLost,
		good: "without lost packets", went: "that lost packets",
	},
	// A name that doesn't exist is an answer, and what DNS Firewall blocks
	// is blocked on purpose.
	"resolver": {
		unit: "queries", of: "firewall_rule_action IS DISTINCT FROM 'BLOCK'",
		bad:  "firewall_rule_action IS DISTINCT FROM 'BLOCK' AND rcode NOT IN ('NOERROR', 'NXDOMAIN')",
		good: "getting an answer", went: "without an answer (SERVFAIL and the like)",
	},
	"cloudtrail": {
		unit: "API calls", bad: trailOutcome + " IN ('denied', 'failed')",
		good: "that worked", went: "denied or failed",
	},
	"cloudwatch": {
		unit: "Lambda runs", of: cwReport, bad: "(" + cwTimeout + " OR " + cwCrash + " OR " + cwUnhandled + ")",
		good: "that didn't fail", went: "failed",
	},
}

// boardTime is a time a board's logs have.
type boardTime struct {
	sql  string // in seconds
	many string // what takes it, many: Lambda runs
	name string // of the time: Lambda duration
}

// boardTimes are the times latency objectives and before-and-after
// comparisons go by.
var boardTimes = map[string]boardTime{
	"nlb":        {"tls_handshake_time_ms / 1000", "TLS handshakes", "TLS handshake time"},
	"alb-conn":   {"tls_handshake_latency", "TLS handshakes", "TLS handshake time"},
	"alb-health": {healthTime, "health checks", "health check time"},
	"cloudwatch": {"duration_ms / 1000", "Lambda runs", "Lambda duration"},
}

// sloKinds are the kinds that take objectives, sorted.
func sloKinds() []string {
	out := make([]string, 0, len(boardSLOs))
	for k := range boardSLOs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// parseBoardSLO reads an objective that starts with a kind of log; ok says
// whether s is one.
func parseBoardSLO(s string) (o SLO, ok bool, err error) {
	m := boardRulePrefix.FindStringSubmatch(s)
	if m == nil {
		return SLO{}, false, nil
	}
	kind := strings.ToLower(m[1])
	b := boardRules[kind]
	if b == nil {
		return SLO{}, false, nil
	}
	bad := func(why string) (SLO, bool, error) {
		return SLO{}, true, fmt.Errorf("slo %q: %s", short(strings.TrimSpace(s)), why)
	}
	if _, has := boardSLOs[kind]; !has {
		why, use := "what they turn away is their rules at work", b.example(kind)
		if kind == "guardduty" {
			why, use = "a finding is news, not a share of anything", kind+" findings"
		}
		return bad(fmt.Sprintf("%s logs take no objective: %s. The kinds that do are %s; to hear of a rise in these, use --alert '%s'",
			b.name, why, strings.Join(sloKinds(), ", "), use))
	}
	if strings.HasPrefix(m[2], "/") {
		return bad("a route is for HTTP logs, without a kind of log before it")
	}
	if o, err = parsePartSLO(kind, m[2]); err != nil {
		return SLO{}, true, fmt.Errorf("%s: %w", kind, err)
	}
	if _, has := boardTimes[kind]; !has && o.Kind == "latency" {
		return bad(b.name + " logs have no times to hold to one: give " + kind + " availability=99.9%, say")
	}
	o.Logs, o.Text, o.Name = kind, kind+" "+o.Text, kind+" "+o.Name
	return o, true, nil
}

// watches says whether an objective is for a table's logs.
func (s SLO) watches(t *tableSet) bool {
	if s.Logs != "" {
		return strings.EqualFold(t.format.Name, s.Logs)
	}
	return t.format.Dash != nil
}

// slosOf are the objectives for a table's logs.
func (e *Engine) slosOf(t *tableSet) []SLO {
	var out []SLO
	for _, s := range e.opts.SLOs {
		if s.watches(t) {
			out = append(out, s)
		}
	}
	return out
}

// boardRows are the conditions for the rows a board's objective counts, and
// the bad ones.
func (s SLO) boardRows() (of, bad string) {
	base := boardBase(s.Logs)
	if s.Kind == "latency" {
		lat := "(" + boardTimes[s.Logs].sql + ")"
		return base + " AND " + lat + " >= 0", base + " AND " + lat + " > " + strconv.FormatFloat(s.Threshold, 'f', -1, 64)
	}
	b := boardSLOs[s.Logs]
	of = base
	if b.of != "" {
		of += " AND (" + b.of + ")"
	}
	return of, base + " AND (" + b.bad + ")"
}

// words are what an objective counts (requests), which of them are good
// ("99.9% of requests without a 5xx") and what the bad ones did ("3
// requests with a 5xx").
func (s SLO) words() (unit, good, went string) {
	if s.Kind == "latency" {
		unit = "requests"
		if s.Logs != "" {
			unit = boardTimes[s.Logs].many
		}
		return unit, "faster than " + fmtSeconds(s.Threshold), "slower than " + fmtSeconds(s.Threshold)
	}
	if s.Logs != "" {
		b := boardSLOs[s.Logs]
		return b.unit, b.good, b.went
	}
	return "requests", "without a 5xx", "with a 5xx"
}
