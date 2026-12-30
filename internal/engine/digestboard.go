package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DigestBoard is the part of a digest for logs with a board: how many
// there were, the figures its alert rules know, against the period
// before, what most of it was, and for CloudTrail and CloudWatch what is
// new.
type DigestBoard struct {
	Table string `json:"table"`
	Kind  string `json:"kind"`
	// Newest is the newest log entry in the table (RFC 3339), "" if none.
	Newest string `json:"newest,omitempty"`
	// Unit is what the logs count: requests, flows, calls.
	Unit    string         `json:"unit"`
	Count   int64          `json:"count"`
	Prev    int64          `json:"prev_count"`
	Figures []DigestFigure `json:"figures"`
	// P95 is the 95th percentile of the durations the logs have: Lambda's,
	// or TLS handshakes'.
	P95     *float64 `json:"p95_seconds,omitempty"`
	PrevP95 *float64 `json:"prev_p95_seconds,omitempty"`
	// Top is what most of the figure TopWhat was: rules, ports, messages.
	TopWhat string       `json:"top_what,omitempty"`
	Top     []DigestItem `json:"top,omitempty"`
	// Findings: CloudTrail's calls worth a look, NewErrors: CloudWatch's
	// error messages that no earlier log line has; the first few, as an
	// alert says them, and how many there were (up to freshLimit).
	Findings      []string `json:"findings,omitempty"`
	FindingCount  int      `json:"finding_count,omitempty"`
	NewErrors     []string `json:"new_errors,omitempty"`
	NewErrorCount int      `json:"new_error_count,omitempty"`
	// Found: what the security checks found (digestfound.go).
	Found []DigestFound `json:"found,omitempty"`
	Error string        `json:"error,omitempty"`
}

// DigestFigure is one of a board's figures.
type DigestFigure struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
	Prev  int64  `json:"prev_count"`
	share bool
	label string
}

// DigestItem is a value and how often it came up.
type DigestItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type digestFigure struct {
	key, label string
	share      bool
}

// digestFigures are the figures a digest shows for each kind, with their
// names in it: a share of the logs with share, else a number, which is
// left out when it was none on both days.
var digestFigures = map[string][]digestFigure{
	"waf":         {{"blocked", "blocked", true}, {"challenged", "challenged", false}, {"counted", "matched by COUNT rules", false}},
	"vpc":         {{"rejected", "rejected", true}},
	"tgw":         {{"lost", "flows that lost packets", true}, {"noroute", "with no route", false}, {"blackhole", "to a blackhole route", false}},
	"netfw":       {{"alerts", "firewall alerts", false}, {"blocked", "blocked", false}},
	"resolver":    {{"nxdomain", "NXDOMAIN", true}, {"servfail", "SERVFAIL", true}, {"blocked", "blocked by DNS Firewall", false}},
	"nlb":         {{"failed", "failed handshakes", true}, {"alerts", "TLS alerts", false}},
	"alb-conn":    {{"failed", "failed handshakes", true}, {"oldtls", "old TLS connections", false}},
	"alb-health":  {{"failed", "failed checks", true}, {"timeouts", "timed out", false}},
	"cloudtrail":  {{"changes", "changes", false}, {"denied", "denied", true}, {"signins", "failed console sign-ins", false}},
	"guardduty":   {{"high", "high or critical", false}, {"medium", "medium", false}, {"low", "low", false}},
	"securityhub": {{"high", "high or critical", false}, {"threats", "threats", false}, {"sensitive", "with sensitive data", false}, {"medium", "medium", false}},
	"cloudwatch":  {{"errors", "errors", true}, {"timeouts", "Lambda timeouts", false}, {"crashes", "Lambda crashes", false}},
}

// digestTops are what a digest lists the most of, for each kind: the
// title, the column it is by its name, what is listed, and of which rows.
var digestTops = map[string]struct{ title, col, expr, cond string }{
	"waf":         {"Most blocked by", "rule", "terminatingruleid", "action = 'BLOCK'"},
	"vpc":         {"Ports most rejected", "port", "dstport", "action = 'REJECT'"},
	"tgw":         {"Why packets were lost", "reason", "loss_reason", tgwLost},
	"netfw":       {"Most alerts", "signature", "signature", "log_type = 'alert'"},
	"resolver":    {"Most failed lookups", "domain", parentZone, "rcode <> 'NOERROR'"},
	"nlb":         {"Most failed handshakes", "elb", "elb", nlbOutcome + " = 'failed'"},
	"alb-conn":    {"Why handshakes failed", "reason", connError, connOutcome + " = 'failed'"},
	"alb-health":  {"Targets that failed most", "target", "target_addr", healthFailed},
	"cloudtrail":  {"Most denied", "actor", "actor", trailOutcome + " = 'denied'"},
	"guardduty":   {"Most of type", "event", "type", "true"},
	"securityhub": {"Most of type", "event", "type", "true"},
	"cloudwatch":  {"Most errors", "pattern", cwPattern, cwIsError},
}

func (e *Engine) digestBoard(ctx context.Context, t *tableSet, from, to time.Time) (DigestBoard, error) {
	kind := strings.ToLower(t.format.Name)
	b := boardRules[kind]
	d := DigestBoard{Table: t.name, Kind: kind, Unit: b.unit, Figures: []DigestFigure{}}
	var lo, hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi); err != nil || hi == nil {
		return d, err
	}
	d.Newest = hi.UTC().Format(time.RFC3339)
	prev := from.Add(-to.Sub(from))
	base, lat := boardBase(kind), "CAST(NULL AS DOUBLE)"
	if b.lat != "" {
		lat = "(" + b.lat + ")"
	}
	cols := []string{countOf(kind), "quantile_cont(" + lat + ", 0.95) FILTER (WHERE " + lat + " >= 0)"}
	for _, f := range digestFigures[kind] {
		if b.metric(f.key).lists && !e.knownBad() {
			continue
		}
		cols = append(cols, countOf(kind)+" FILTER (WHERE "+b.metric(f.key).cond+")")
		d.Figures = append(d.Figures, DigestFigure{Name: f.key, share: f.share, label: f.label})
	}
	rows, err := e.db.QueryContext(ctx, "SELECT time >= "+tsLiteral(from)+" AS cur, "+strings.Join(cols, ",\n  ")+"\nFROM "+onePer(kind, t.name, "time >= "+tsLiteral(prev)+" AND time < "+tsLiteral(to), "time >= "+tsLiteral(from))+
		"\nWHERE time >= "+tsLiteral(prev)+" AND time < "+tsLiteral(to)+" AND "+base+"\nGROUP BY 1")
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var cur bool
		var n int64
		var p95 *float64
		vals := make([]int64, len(d.Figures))
		dest := []any{&cur, &n, &p95}
		for i := range vals {
			dest = append(dest, &vals[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return d, err
		}
		if cur {
			d.Count, d.P95 = n, p95
		} else {
			d.Prev, d.PrevP95 = n, p95
		}
		for i, v := range vals {
			if cur {
				d.Figures[i].Count = v
			} else {
				d.Figures[i].Prev = v
			}
		}
	}
	if err := rows.Err(); err != nil || d.Count == 0 {
		return d, err
	}
	rows.Close()
	if err := e.digestTop(ctx, t, &d, from, to); err != nil {
		return d, err
	}
	switch kind {
	case "cloudtrail", "guardduty", "securityhub":
		list, err := e.findingsIn(ctx, kind, t.name, from, to, freshLimit, nil)
		if err != nil {
			return d, err
		}
		d.FindingCount = len(list)
		for _, f := range list[:min(len(list), digestFindings)] {
			d.Findings = append(d.Findings, f.String())
		}
	case "cloudwatch":
		if !from.After(lo.UTC()) {
			break // nothing earlier: every error would be new
		}
		list, err := e.errorsIn(ctx, t.name, from, to, true, freshLimit, nil)
		if err != nil {
			return d, err
		}
		d.NewErrorCount = len(list)
		for _, n := range list[:min(len(list), digestNewErrors)] {
			d.NewErrors = append(d.NewErrors, n.String())
		}
	}
	return d, nil
}

const (
	digestFindings  = 5
	digestNewErrors = 3
)

func (e *Engine) digestTop(ctx context.Context, t *tableSet, d *DigestBoard, from, to time.Time) error {
	top := digestTops[d.Kind]
	d.TopWhat = top.title
	rows, err := e.db.QueryContext(ctx, strings.NewReplacer("{expr}", top.expr, "{cond}", top.cond, "{base}", boardBase(d.Kind), "{t}", onePer(d.Kind, t.name, "time >= "+tsLiteral(from)+" AND time < "+tsLiteral(to), ""),
		"{from}", tsLiteral(from), "{to}", tsLiteral(to), "{n}", strconv.Itoa(digestPaths), "{count}", countOf(d.Kind)).Replace(`SELECT CAST({expr} AS VARCHAR) AS name, {count} AS n
FROM {t}
WHERE time >= {from} AND time < {to} AND {base} AND {cond}
GROUP BY 1
HAVING name IS NOT NULL
ORDER BY n DESC, name
LIMIT {n}`))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var it DigestItem
		if err := rows.Scan(&it.Name, &it.Count); err != nil {
			return err
		}
		it.Name = shown(ctx, top.col, it.Name)
		if d.Kind == "cloudwatch" {
			it.Name = strings.Trim(errorText(it.Name), "`")
		} else {
			it.Name = plainPath(it.Name)
		}
		d.Top = append(d.Top, it)
	}
	return rows.Err()
}

// lines are the board's part of the digest as text.
func (d DigestBoard) lines(loc *time.Location) []string {
	switch {
	case d.Error != "":
		return []string{fmt.Sprintf("%s: can't sum it up: %s", d.Table, oneLine(d.Error))}
	case d.Count == 0:
		if hasFindings(d.Kind) { // no news is good news
			return []string{strings.Replace(noLogsLine(d.Table, d.Newest, loc), "no logs", "no findings", 1)}
		}
		return []string{noLogsLine(d.Table, d.Newest, loc)}
	}
	parts := []string{commas(d.Count) + " " + unitOf(d.Count, d.Unit) + change(d.Count, d.Prev)}
	for _, f := range d.Figures {
		var s, was string
		switch {
		case f.share:
			s, was = f.label+" "+pct(f.Count, d.Count), pct(f.Prev, d.Prev)
		case f.Count == 0 && f.Prev == 0:
			continue
		default:
			s, was = commas(f.Count)+" "+unitOf(f.Count, f.label), commas(f.Prev)
		}
		if d.Prev > 0 {
			s += " (was " + was + ")"
		}
		parts = append(parts, s)
	}
	if d.P95 != nil {
		s := boardRules[d.Kind].latName + " p95 " + fmtSeconds(*d.P95)
		if d.PrevP95 != nil {
			s += " (was " + fmtSeconds(*d.PrevP95) + ")"
		}
		parts = append(parts, s)
	}
	out := []string{d.Table + ": " + strings.Join(parts, " · ")}
	if len(d.Top) > 0 {
		var ts []string
		for _, it := range d.Top {
			ts = append(ts, "`"+it.Name+"` "+commas(it.Count))
		}
		out = append(out, "  "+d.TopWhat+": "+strings.Join(ts, ", "))
	}
	more := func(list []string, n int) string {
		s := strings.Join(list, "; ")
		if n > len(list) {
			s += fmt.Sprintf("; and %d more", n-len(list))
		}
		return s
	}
	if d.FindingCount > 0 {
		out = append(out, "  Worth a look: "+more(d.Findings, d.FindingCount))
	}
	if d.NewErrorCount > 0 {
		out = append(out, "  "+plural(int64(d.NewErrorCount), "new error")+": "+more(d.NewErrors, d.NewErrorCount))
	}
	return append(out, foundLines(d.Found)...)
}

// noLogsLine says a table has no logs in the period, and when its newest
// is from: how a stopped log delivery shows.
func noLogsLine(table, newest string, loc *time.Location) string {
	when := "none at all"
	if at, err := time.Parse(time.RFC3339, newest); err == nil {
		when = "the newest is from " + at.In(loc).Format(digestDay+" MST")
	}
	return fmt.Sprintf("%s: no logs in this period (%s)", table, when)
}
