package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// Request smuggling (HTTP desync): a request made so that the load balancer
// and the server behind it disagree on where it ends. What one takes for
// the rest of it, the other takes for the start of the next, which can be
// someone else's. An Application Load Balancer looks at each request for
// this and logs what it made of it (classification), and why
// (classification_reason): a Severe one it turns away, unless it is set to
// only monitor; an Ambiguous one it passes on, unless set to strictest.
//
// A panel, a reason to be among the suspicious clients, and an alert rule
// (caught.go).

// smuggleReasons are the reasons, among those of an Ambiguous request, that
// are about how long it is. The others (an empty header, a control
// character in the URL, a length given for a GET) come from clumsy software
// far more often than from an attack.
var smuggleReasons = []string{"BothTeClPresent", "DuplicateContentLength", "SuspiciousHeader", "UndefinedTransferEncodingSemantics"}

// malformedReasons are the reasons of a Severe request that are not about
// how long it is: what is no HTTP at all, as scanners send to any port. The
// panel has them; they are no reason to raise an alarm.
var malformedReasons = []string{"BadUri", "BadMethod", "BadVersion"}

func quoteAll(list []string) string { return "'" + strings.Join(list, "', '") + "'" }

// smuggleSQL is SQL, true for a request that could smuggle another; "" for
// a format that doesn't say.
func smuggleSQL(spec *logformat.Dash) string {
	if spec == nil || spec.Desync == "" {
		return ""
	}
	return "coalesce(" + spec.Desync + " = 'Severe' AND coalesce(" + spec.DesyncReason + ", '') NOT IN (" + quoteAll(malformedReasons) + ")" +
		" OR " + spec.Desync + " = 'Ambiguous' AND " + spec.DesyncReason + " IN (" + quoteAll(smuggleReasons) + "), false)"
}

// smugglingSQL lists who sent such requests, and malformed ones, with the
// dashboard's placeholders: how many of each class, the load balancer's
// reasons, how many it passed on to a target, and how many were answered
// 2xx from one.
func smugglingSQL(spec *logformat.Dash, o takingOpts) string {
	with, join, not := o.known()
	return with + `odd AS (
  SELECT CAST({client} AS VARCHAR) AS client_ip, CASE WHEN ` + smuggleSQL(spec) + ` THEN 'smuggling' ELSE 'malformed' END AS what,
         ` + spec.Desync + ` AS class, ` + spec.DesyncReason + ` AS reason, {path} AS path, ` + spec.Upstream + ` IS NOT NULL AS passed, ` + gotSQL(spec) + ` AS ok, time
  FROM {t}` + join + `
  WHERE {where}` + not + `
    AND (` + smuggleSQL(spec) + ` OR coalesce(` + spec.Desync + ` = 'Severe', false))
)
SELECT client_ip, what, count(*) AS requests, count(*) FILTER (WHERE class = 'Severe') AS severe, count(*) FILTER (WHERE class = 'Ambiguous') AS ambiguous,
       count(*) FILTER (WHERE passed) AS "passed on", count(*) FILTER (WHERE ok) AS answered,
       array_to_string(list_sort(list(DISTINCT reason)), ', ') AS reasons, mode(path ORDER BY path) AS path, min(time) AS first_seen, max(time) AS last_seen
FROM odd
WHERE ` + o.notCrawler("client_ip") + `
GROUP BY client_ip, what`
}

const smugglingOrder = "what DESC, \"passed on\" DESC, requests DESC, client_ip"

// smugglersIn lists the clients that sent requests that could smuggle
// another. The reasons are the load balancer's words.
func (e *Engine) smugglersIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	q := "SELECT * FROM (" + smugglingSQL(t.format.Dash, e.caughtOpts(t)) + ")\nWHERE what = 'smuggling'"
	err = e.caughtRows(ctx, t, from, to, q, smugglingOrder, func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		s := plural(num("requests"), "request") + ", " + commas(num("passed on")) + " passed on to a target"
		if r := reasonsText(text("reasons")); r != "" {
			s += "; " + r
		}
		out = append(out, newItem{key: c, text: fmt.Sprintf("%s (%s)", c, s)})
	})
	return out, err
}

// reasonsText is a list of reasons as an alert can show it: AWS's codes
// have only letters, and what has more isn't one.
func reasonsText(s string) string {
	var out []string
	for _, r := range strings.Split(s, ", ") {
		if r != "" && len(r) <= 64 && !strings.ContainsFunc(r, func(c rune) bool { return (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') }) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), "; ")
}
