package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// What is behind an alert's failed or slow requests, as the alert says it:
// the errors the applications logged for them (apperrors.go), and the
// targets that were failing their health checks (explainhealth.go).

const (
	// causesListed is the most errors, and the most targets, it names.
	causesListed = 3
	// causesTimeout bounds the search for all of a check's alerts: they
	// wait for it.
	causesTimeout = 20 * time.Second
	// causesRetry is how long after an alert starts it still looks, when
	// nothing was found: the logs that say why come from other places, some
	// minutes later.
	causesRetry = time.Hour
	// causesBack is how far back it looks for the start of an outage.
	causesBack = 6 * time.Hour
)

// causeClass is what a firing rule's requests have in common: "5xx", "4xx",
// "slow", or "" when it isn't about requests that went wrong. text is what
// it measured.
func (r AlertRule) causeClass(text string) string {
	if r.Kind != "" {
		return ""
	}
	switch r.Metric {
	case "5xx", "4xx":
		return r.Metric
	case "p50", "p95", "p99":
		if r.Above {
			return "slow"
		}
	case "burn":
		if r.slo != nil && r.slo.Kind == "latency" {
			return "slow"
		}
		return "5xx"
	case "anomaly":
		// Its text names each figure that is out: measureAnomaly.
		switch {
		case strings.Contains(text, "5xx "):
			return "5xx"
		case strings.Contains(text, "p95 "):
			return "slow"
		}
	}
	return ""
}

// causeDue is a firing alert whose causes are to be found: change is its
// index in the check's changes, -1 if it fired before.
type causeDue struct {
	rule   AlertRule
	t      *tableSet
	class  string
	to     time.Time
	change int
}

// findCauses looks up what is behind the alerts of due, for the page and
// for those of changes.
func (e *Engine) findCauses(ctx context.Context, due []causeDue, changes []AlertChange) {
	ctx, cancel := context.WithTimeout(ctx, causesTimeout)
	defer cancel()
	type key struct {
		t        *tableSet
		about    DashboardFilter
		class    string
		from, to time.Time
	}
	found := map[key][]string{}
	for _, d := range due {
		e.alertMu.Lock()
		st := e.alertState[alertKey(d.rule.Text, d.t.name)]
		from := st.causesFrom
		e.alertMu.Unlock()
		k := key{d.t, d.rule.about(), d.class, from, d.to}
		lines, seen := found[k]
		if !seen {
			// Not having found any is no reason to hold up the alert.
			lines, _ = e.causes(ctx, d.t, k.about, k.class, k.from, k.to, time.UTC)
			found[k] = lines
		}
		if len(lines) == 0 {
			continue
		}
		e.alertMu.Lock()
		st.causes = lines
		if st.episode != nil {
			st.episode.Causes = lines
		}
		if d.change >= 0 {
			changes[d.change].Causes = lines
			st.causesTold = true
		}
		e.alertMu.Unlock()
	}
}

// causes says what is behind the requests of a class (causeClass) that f
// picks (all of them, when empty) in [from, to) of t, a line each, times in loc: nil when no
// other logs here say. What comes from the logs is in backticks, cut short,
// with what looks like a secret in a message hidden.
func (e *Engine) causes(ctx context.Context, t *tableSet, f DashboardFilter, class string, from, to time.Time, loc *time.Location) ([]string, error) {
	var out []string
	var failed error // one search failing leaves the other's
	if class != "slow" {
		if class == "4xx" {
			f.Status = class
		}
		n, errs, err := e.appErrorsIn(ctx, t, f, from, to)
		failed = err
		of := "the " + commas(n)
		if n > appErrorRequests {
			of = "the newest " + commas(appErrorRequests)
		}
		for _, a := range errs[:min(len(errs), causesListed)] {
			l := commas(a.requests) + " of " + of + " requests with a " + class + ": " + errorText(a.pattern)
			if a.by != "" && a.by != "-" {
				l += ", logged by `" + plainPath(a.by) + "`"
			}
			if a.warning != "" && a.warning != "-" {
				l += ", after the warning " + errorText(a.warning)
			}
			out = append(out, l)
		}
	}
	if class == "4xx" {
		return out, failed
	}
	h, err := e.explainHealth(ctx, t, f, from.Add(-causesBack), to, from, to)
	if err != nil || h == nil {
		return out, errors.Join(failed, err)
	}
	for i := range h.Outages {
		o := &h.Outages[i]
		o.Target, o.Group, o.Reason = shown(ctx, "target", o.Target), shown(ctx, "target_group", o.Group), shown(ctx, "reason", o.Reason)
	}
	return append(out, h.lines(class, to, loc)...), failed
}

// lines names the failing targets, those with most of the failed requests
// first (or of all of them, when class is "slow").
func (h *ExplainHealth) lines(class string, to time.Time, loc *time.Location) []string {
	clock := func(s string) string {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return s
		}
		if t = t.In(loc); t.Format(time.DateOnly) != to.In(loc).Format(time.DateOnly) {
			return t.Format("2 Jan 15:04")
		}
		return t.Format("15:04")
	}
	// A target with several outages is named once, for its first.
	type id struct{ group, target string }
	times := map[id]int{}
	for _, o := range h.Outages {
		times[id{o.Group, o.Target}]++
	}
	var out []string
	for _, o := range h.Outages {
		k := id{o.Group, o.Target}
		n := times[k]
		if n == 0 {
			continue
		}
		times[k] = 0
		if len(out) == causesListed {
			out = append(out, fmt.Sprintf("In all, %d of the %d targets checked then failed their health checks", h.Failing, h.Checked))
			break
		}
		l := "`" + plainPath(o.Target) + "`"
		if o.Group != "" && o.Group != "-" {
			l += " in `" + plainPath(o.Group) + "`"
		}
		zone := " " + to.In(loc).Format("MST")
		if o.State == "still failing" && n == 1 {
			l += " has been failing its health checks since " + clock(o.Time) + zone
		} else {
			l += " failed its health checks from " + clock(o.Time) + " to " + clock(o.Until) + zone
			if n > 1 {
				l += fmt.Sprintf(" and %d more %s", n-1, unitOf(int64(n-1), "times"))
			}
		}
		if o.Reason != "" && o.Reason != "-" {
			l += " (`" + plainPath(o.Reason) + "`)"
		}
		switch {
		case class == "slow" && h.Requests > 0:
			l += fmt.Sprintf("; it had %s of the %s requests", commas(o.Requests), commas(h.Requests))
		case class != "slow" && h.Bad > 0 && o.Bad == 0:
			l += "; no 5xx was for a request sent to it"
		case class != "slow" && h.Bad > 0:
			l += fmt.Sprintf("; requests sent to it had %s of the %s 5xx", commas(o.Bad), commas(h.Bad))
		}
		out = append(out, l)
	}
	return out
}

// appError is an error the applications logged, and how many of the failed
// requests it is behind.
type appError struct {
	pattern  string
	requests int64
	warning  string // the one before it most often, or "-"
	by       string // the function or log group
}

// appErrorsIn is the app_errors panel's errors for t's failed requests in
// [from, to) that f picks, most requests first, and how many of those there
// are (it looks at the newest appErrorRequests of them). None without logs
// to find them in.
func (e *Engine) appErrorsIn(ctx context.Context, t *tableSet, f DashboardFilter, from, to time.Time) (failed int64, errs []appError, err error) {
	logs, tr, spec := e.logTable(), t.format.Trace, t.format.Dash
	if logs == nil || tr == nil || tr.ID == "" || spec == nil {
		return 0, nil, nil
	}
	var args sqlArgs
	conds, err := e.httpConds(spec, t.name, f, args.bind)
	if err != nil {
		return 0, nil, err
	}
	where := strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))}, conds...), " AND ")
	class := failedClass(f)
	if err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM %s WHERE %s AND %s %s", t.name, where, spec.Status, class), args...).Scan(&failed); err != nil || failed == 0 {
		return failed, nil, err
	}
	q := strings.NewReplacer("{t}", t.name, "{status}", spec.Status, "{path}", e.pathSQL(spec.Path), "{client}", spec.Client).
		Replace(appErrorsSQL(logs.name, tr, class, from, to))
	rows, err := e.db.QueryContext(ctx, "SELECT pattern, requests, warning_before, logged_by FROM ("+strings.Replace(q, "{where}", where, 1)+") WHERE found = 'error'", args...)
	if err != nil {
		return failed, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a appError
		if err := rows.Scan(&a.pattern, &a.requests, &a.warning, &a.by); err != nil {
			return failed, nil, err
		}
		a.pattern, a.warning, a.by = shown(ctx, "pattern", a.pattern), shown(ctx, "warning_before", a.warning), shown(ctx, "logged_by", a.by)
		errs = append(errs, a)
	}
	return failed, errs, rows.Err()
}
