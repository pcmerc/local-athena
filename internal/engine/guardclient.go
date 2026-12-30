package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// What GuardDuty and Security Hub say of a client: a reason among the
// suspicious clients, and the top of the client page.

const (
	// guardBlames: the finding is about what the other end did. Where one of
	// the account's own servers was the one to act (a port scan it made),
	// the other end is its victim, unless a threat list has it (a command
	// and control server it called). Samples are of nobody, and closed
	// findings have been dealt with.
	guardBlames = "NOT coalesce(sample, false) AND " + findingOpen + " AND (resource_role IS DISTINCT FROM 'ACTOR' OR threat_lists IS NOT NULL)"
	// guardSerious is the severity from which a finding counts in full.
	guardSerious = 4
	// guardProduct is who found it, for people: Security Hub passes on what
	// others send it, under any name, and with any words for its type.
	guardProduct = "CASE WHEN product = 'GuardDuty' THEN 'GuardDuty' ELSE 'Security Hub' END"
	guardType    = "CASE WHEN regexp_full_match(type, '[A-Za-z0-9:/&!._ -]{1,120}') THEN type ELSE kind END"
)

// HasFindings reports whether there is a table of findings.
func (e *Engine) HasFindings() bool { return len(e.findingTables()) > 0 }

// findingTables are the tables of findings there are, GuardDuty's first.
func (e *Engine) findingTables() []*tableSet {
	var out []*tableSet
	for _, kind := range []string{"guardduty", "securityhub"} {
		for _, t := range e.tablesNow() {
			if t.format.Name == kind {
				out = append(out, t)
			}
		}
	}
	return out
}

// findingTable is the table of a kind's findings, or "".
func (e *Engine) findingTable(kind string) string {
	for _, t := range e.findingTables() {
		if t.format.Name == kind {
			return t.name
		}
	}
	return ""
}

// guardSQL is who GuardDuty and Security Hub blame, over the tables of their
// findings, or "" without any: a row for each finding and address in it, as
// it was last written in the 30 days before the range's end or the day after
// it (it takes them time to write one).
func (e *Engine) guardSQL() string {
	var parts []string
	for _, t := range e.findingTables() {
		by, typ := "'GuardDuty'", "type"
		if t.format.Name == "securityhub" {
			by, typ = guardProduct, guardType
		}
		parts = append(parts, fmt.Sprintf(`SELECT unnest(remote_ips) AS client_ip, id, %s AS found_by, severity, severity_level, %s AS type, coalesce(last_seen, time) AS seen_at
    FROM (
      SELECT * FROM %s
      WHERE time >= {to} - INTERVAL %d DAY AND time < {to} + INTERVAL 1 DAY
      %s
    )
    WHERE %s`, by, typ, e.findingsOnce(t.format.Name, t.name), recordDays, findingOnce, guardBlames))
	}
	return strings.Join(parts, "\n    UNION ALL\n    ")
}

// guardParts adds to the suspicious clients' query the addresses guardSQL
// has.
func (o suspectOpts) guardParts() (cte, join, why, kinds, serious, lesser string) {
	if o.guard == "" {
		return
	}
	cte = `,
guarded AS (
  SELECT client_ip, max(severity) AS guard_severity, arg_max(severity_level, severity) AS guard_level,
         arg_max(type, (severity, seen_at)) AS guard_type, arg_max(found_by, (severity, seen_at)) AS guard_by, count(DISTINCT id) AS guard_findings,
         max(seen_at) AS guard_at
  FROM (
    ` + o.guard + `
  )
  GROUP BY client_ip
)`
	join = "\n  LEFT JOIN guarded USING (client_ip)"
	why = `,
         CASE WHEN guard_type IS NOT NULL THEN format('in a {} finding: {} ({}, {})', guard_by, guard_type, guard_level, strftime(guard_at, '%b %d'))
           || CASE WHEN guard_findings > 1 THEN format(' and {} more', guard_findings - 1) ELSE '' END END`
	kinds = ",\n         CASE WHEN guard_type IS NOT NULL THEN guard_by || ' finding' END"
	serious = fmt.Sprintf(" + coalesce(guard_severity >= %d, false)::INT", guardSerious)
	lesser = fmt.Sprintf(" + coalesce(guard_severity < %d, false)::INT", guardSerious)
	return
}

// ClientFindings are what GuardDuty, or Security Hub, found with an address
// in it.
type ClientFindings struct {
	Table string `json:"table"`
	// By is who found it: GuardDuty or Security Hub.
	By    string `json:"by"`
	Count int64  `json:"count"`
	// The most serious of them, or the newest of several as serious: of those
	// that are open, if any is.
	Level string `json:"level"`
	Type  string `json:"type"`
	Title string `json:"title,omitempty"`
	Last  string `json:"last,omitempty"`
	// From and To are the range that has them all, for the dashboard.
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Victim: every one is about what a server of the account's own did to
	// the address (guardBlames).
	Victim bool `json:"victim,omitempty"`
	// Own: every one is about the account's own server at the address.
	Own     bool  `json:"own,omitempty"`
	Samples int64 `json:"samples,omitempty"`
	// Closed: in AWS, or here.
	Closed int64 `json:"closed,omitempty"`
}

// clientFindings sums up the findings in t that name addr, in rows that meet
// more too (its placeholders' values come after the address's).
func (e *Engine) clientFindings(ctx context.Context, t *tableSet, p *logformat.Peers, addr string, more func(func(string) string) string) (*ClientFindings, error) {
	var args []any
	param := func(v string) string { args = append(args, v); return "?" }
	remote := clientMatch(&logformat.Peers{Lists: p.Lists}, addr, param)
	where := clientMatch(p, addr, param) + more(param)
	f := &ClientFindings{Table: t.name, By: boardRules[t.format.Name].name}
	var level, typ, title *string
	var last *time.Time
	var from, to time.Time
	err := e.db.QueryRowContext(ctx, `WITH f AS (
  SELECT *, `+remote+` AS remote, `+guardBlames+` AS blames, `+findingOpen+` AS open
  FROM `+e.findingsOnce(t.format.Name, t.name)+`
  WHERE `+where+`
  `+findingOnce+`
)
SELECT count(*), coalesce(min(time), TIMESTAMP '1970-01-01'), coalesce(max(time), TIMESTAMP '1970-01-01'), arg_max(severity_level, (open, severity, time)), arg_max(type, (open, severity, time)), arg_max(title, (open, severity, time)),
       max(coalesce(last_seen, time)), count(*) FILTER (WHERE sample), count(*) FILTER (WHERE NOT open),
       count(*) FILTER (WHERE remote AND (blames OR sample OR NOT open)) = 0 AND count(*) FILTER (WHERE remote) > 0,
       count(*) FILTER (WHERE remote) = 0
FROM f`, args...).Scan(&f.Count, &from, &to, &level, &typ, &title, &last, &f.Samples, &f.Closed, &f.Victim, &f.Own)
	if err != nil || f.Count == 0 {
		return nil, err
	}
	f.From, f.To = from.UTC(), to.UTC().Add(time.Second)
	for to, from := range map[*string]*string{&f.Level: level, &f.Type: typ, &f.Title: title} {
		if from != nil {
			*to = strings.TrimSpace(*from)
		}
	}
	if last != nil {
		f.Last = FormatTime(last.UTC(), "TIMESTAMP")
	}
	return f, nil
}
