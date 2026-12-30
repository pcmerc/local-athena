package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// What GuardDuty says of a client: a reason among the suspicious clients,
// and the top of the client page.

const (
	// guardBlames: the finding is about what the other end did. Where one of
	// the account's own servers was the one to act (a port scan it made),
	// the other end is its victim, unless a threat list has it (a command
	// and control server it called). Samples are of nobody, and archived
	// findings have been dealt with.
	guardBlames = "NOT coalesce(sample, false) AND NOT coalesce(archived, false) AND (resource_role IS DISTINCT FROM 'ACTOR' OR threat_lists IS NOT NULL)"
	// guardSerious is the severity from which a finding counts in full.
	guardSerious = 4
)

// guardTable is the table of GuardDuty's findings, if there is one.
func (e *Engine) guardTable() string {
	for _, t := range e.tablesNow() {
		if t.format.Name == "guardduty" {
			return t.name
		}
	}
	return ""
}

// guardParts adds to the suspicious clients' query the addresses GuardDuty
// blames in a finding of the 30 days before the range's end, or of the day
// after it: it takes its time to write them.
func (o suspectOpts) guardParts() (cte, join, why, kinds, serious, lesser string) {
	if o.guard == "" {
		return
	}
	cte = fmt.Sprintf(`,
guarded AS (
  SELECT client_ip, max(severity) AS guard_severity, arg_max(severity_level, severity) AS guard_level,
         arg_max(type, (severity, time)) AS guard_type, count(DISTINCT id) AS guard_findings,
         max(coalesce(last_seen, time)) AS guard_at
  FROM (
    SELECT unnest(remote_ips) AS client_ip, id, severity, severity_level, type, time, last_seen
    FROM %s
    WHERE time >= {to} - INTERVAL %d DAY AND time < {to} + INTERVAL 1 DAY AND %s
  )
  GROUP BY client_ip
)`, o.guard, recordDays, guardBlames)
	join = "\n  LEFT JOIN guarded USING (client_ip)"
	why = `,
         CASE WHEN guard_type IS NOT NULL THEN format('in a GuardDuty finding: {} ({}, {})', guard_type, guard_level, strftime(guard_at, '%b %d'))
           || CASE WHEN guard_findings > 1 THEN format(' and {} more', guard_findings - 1) ELSE '' END END`
	kinds = ",\n         CASE WHEN guard_type IS NOT NULL THEN 'GuardDuty finding' END"
	serious = fmt.Sprintf(" + coalesce(guard_severity >= %d, false)::INT", guardSerious)
	lesser = fmt.Sprintf(" + coalesce(guard_severity < %d, false)::INT", guardSerious)
	return
}

// ClientFindings are what GuardDuty found with an address in it.
type ClientFindings struct {
	Table string `json:"table"`
	Count int64  `json:"count"`
	// The most serious of them, or the newest of several as serious.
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
}

// clientFindings sums up GuardDuty's findings that name addr, in rows that
// meet more too (its placeholders' values come after the address's).
func (e *Engine) clientFindings(ctx context.Context, t *tableSet, p *logformat.Peers, addr string, more func(func(string) string) string) (*ClientFindings, error) {
	var args []any
	param := func(v string) string { args = append(args, v); return "?" }
	remote := clientMatch(&logformat.Peers{Lists: p.Lists}, addr, param)
	where := clientMatch(p, addr, param) + more(param)
	f := &ClientFindings{Table: t.name}
	var level, typ, title *string
	var last *time.Time
	var from, to time.Time
	err := e.db.QueryRowContext(ctx, `WITH f AS (
  SELECT *, `+remote+` AS remote, `+guardBlames+` AS blames
  FROM `+t.name+`
  WHERE `+where+`
  QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1
)
SELECT count(*), coalesce(min(time), TIMESTAMP '1970-01-01'), coalesce(max(time), TIMESTAMP '1970-01-01'), arg_max(severity_level, (severity, time)), arg_max(type, (severity, time)), arg_max(title, (severity, time)),
       max(coalesce(last_seen, time)), count(*) FILTER (WHERE sample),
       count(*) FILTER (WHERE remote AND (blames OR sample OR archived)) = 0 AND count(*) FILTER (WHERE remote) > 0,
       count(*) FILTER (WHERE remote) = 0
FROM f`, args...).Scan(&f.Count, &from, &to, &level, &typ, &title, &last, &f.Samples, &f.Victim, &f.Own)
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
