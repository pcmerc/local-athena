package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// Redacted copies: CSV downloads, curl commands, and labels in links that
// stand for a client, target or user agent. Options.Redactor holds the key.

// ErrNoRedact means this run has no key to redact with.
var ErrNoRedact = errors.New("redacted copies need the key in the cache folder, and this run has none")

// ErrUnknownLabel is wrapped by the error for a filter holding a label that
// no value in range has here.
var ErrUnknownLabel = errors.New("unknown label")

// Redactor is the key copies are redacted with, or nil.
func (e *Engine) Redactor() *redact.Redactor { return e.opts.Redactor }

// ExportRedactedCSV is ExportCSV with each value redacted by its column's
// name: addresses as labels, paths as patterns, no user agents or query
// strings, and the rest as free text. Numbers and times are kept.
func (e *Engine) ExportRedactedCSV(ctx context.Context, query, id string, w io.Writer) error {
	if e.opts.Redactor == nil {
		return ErrNoRedact
	}
	return e.exportCSV(ctx, query, id, w, e.opts.Redactor, false)
}

// RedactCell is a query's value v, of type typ, in a redacted copy: a
// number, a time or the like as it is, and anything else as text,
// redacted as role says (ColumnRole of its column's name).
func RedactCell(rd *redact.Redactor, role redact.Role, v any, typ string) any {
	if v == nil || plainValue(v) {
		return v
	}
	return rd.Value(role, TextValue(v, typ))
}

// ColumnRole is what is redacted in a column of this name and type.
func ColumnRole(name, typ string) redact.Role {
	// A Network Firewall event whole, with the user agent and the URL of a
	// web request in it: what else it says has columns of its own. Other
	// columns called event are names of events.
	if strings.EqualFold(name, "event") && nestedType.MatchString(strings.TrimSpace(typ)) {
		return redact.Remove
	}
	// A GuardDuty finding's resource and what happened to it, and a Security
	// Hub finding, whole. Other columns called so are names.
	if strings.EqualFold(typ, "JSON") && (strings.EqualFold(name, "resource") || strings.EqualFold(name, "service") || strings.EqualFold(name, "finding")) {
		return redact.Remove
	}
	return redact.ColumnRole(name)
}

// RowRoles are what is redacted in each column of a result. Where a row
// names its own filter (filter_key: a client, a path, a user agent), as in
// the dashboard's What changed, Login abuse and What got through, that says
// what its value is.
type RowRoles struct {
	roles      []redact.Role
	types      []string
	key, value int // -1: none
}

// NewRowRoles is the roles of columns with these names and types.
func NewRowRoles(cols, types []string) *RowRoles {
	r := &RowRoles{roles: make([]redact.Role, len(cols)), types: slices.Clone(types), key: slices.Index(cols, "filter_key"), value: slices.Index(cols, "value")}
	for i, c := range cols {
		r.roles[i] = ColumnRole(c, types[i])
	}
	return r
}

// Redact redacts a row in place.
func (r *RowRoles) Redact(rd *redact.Redactor, vals []any) {
	var key string
	if r.key >= 0 && r.value >= 0 {
		key, _ = vals[r.key].(string)
	}
	for i, v := range vals {
		role := r.roles[i]
		if i == r.value && key != "" {
			role = ColumnRole(key, r.types[i])
		}
		vals[i] = RedactCell(rd, role, v, r.types[i])
	}
}

// plainValue reports whether v, a value from a query, says nothing a
// person could be told by: a number, a time, a truth value, an interval.
func plainValue(v any) bool {
	switch v.(type) {
	case nil, bool, int8, int16, int32, int64, int, uint8, uint16, uint32, uint64, uint, float32, float64,
		*big.Int, time.Time, duckdb.Decimal, duckdb.Interval:
		return true
	}
	return false
}

// plainType is the type of a column whose values, as text, say nothing a
// person could be told by: numbers, times, truth values.
var plainType = regexp.MustCompile(`^(U?(TINY|SMALL|BIG|HUGE)INT|U?INTEGER|FLOAT|DOUBLE|DECIMAL\([0-9]+, ?[0-9]+\)|BOOLEAN|DATE|TIME|INTERVAL|TIMESTAMP(_S|_MS|_NS)?|(TIME|TIMESTAMP) WITH TIME ZONE|TIMETZ|TIMESTAMPTZ)$`)

// redactTrace redacts t in place, in one batch, so that an address has the
// same label all through it. What the lists and databases on this computer
// say of the client (its country and network, a cloud, a crawler's company)
// stays, as it does for a labelled client in a redacted report.
func redactTrace(rd *redact.Redactor, t *Trace) {
	var items []redact.Item
	var put []func(string)
	add := func(col, v string, set func(string)) {
		if v != "" {
			items, put = append(items, redact.Item{Column: col, Value: v}), append(put, set)
		}
	}
	text := func(col string, p *string) { add(col, *p, func(v string) { *p = v }) }
	list := func(l []string) {
		for i := range l {
			text("", &l[i])
		}
	}
	part := func(p *TracePart) {
		if p == nil {
			return
		}
		p.SQL = ""
		if p.Result == nil {
			return
		}
		p.Result.QueryID = ""
		for _, row := range p.Result.Rows {
			for i, v := range row {
				switch v := v.(type) {
				case nil:
				case string:
					if !plainType.MatchString(p.Result.Types[i]) {
						add(p.Result.Columns[i], v, func(v string) { row[i] = v })
					}
				case []any, map[string]any:
					add(p.Result.Columns[i], TextValue(v, p.Result.Types[i]), func(v string) { row[i] = v })
				default: // a number or a truth value
				}
			}
		}
	}
	text("", &t.ID)
	text("client_ip", &t.Client)
	t.XRayIDs = slices.Clone(t.XRayIDs)
	list(t.XRayIDs)
	part(t.Request)
	for _, p := range t.Related {
		part(p)
	}
	part(t.Nearby)
	if l := t.Logs; l != nil {
		l.Looked, l.IDs = slices.Clone(l.Looked), slices.Clone(l.IDs)
		list(l.Looked)
		list(l.IDs)
		for i := range l.Runs {
			text("", &l.Runs[i].RequestID)
			text("", &l.Runs[i].Function)
		}
		part(l.Lines)
	}
	if a := t.Address; a != nil {
		a.Says, a.UsersSQL = "", ""
		for i := range a.Users {
			if !a.Users[i].Hidden {
				text("user", &a.Users[i].Name)
			}
		}
		part(a.Lines)
	}
	for i, v := range rd.Batch(items) {
		put[i](v)
	}
}

// redactComparison redacts a before-and-after comparison in place, in one
// batch, before its sentences are written: so they say the labels its lists
// have. newErrs and found are what came up after, for those sentences.
func redactComparison(rd *redact.Redactor, c *DeployComparison, newErrs []newError, found []finding) {
	var items []redact.Item
	var put []func(string)
	add := func(col, v string, set func(string)) {
		if v != "" {
			items, put = append(items, redact.Item{Column: col, Value: v}), append(put, set)
		}
	}
	text := func(col string, p *string) { add(col, *p, func(v string) { *p = v }) }
	// panel redacts a list's rows: role is the column of row i's cell j.
	panel := func(p *DashboardPanel, role func(row []any, j int) (col string, ok bool)) {
		if p == nil || p.Result == nil {
			return
		}
		p.SQL, p.Result.QueryID = "", ""
		for _, row := range p.Result.Rows {
			for j, v := range row {
				s, isText := v.(string)
				col, ok := role(row, j)
				if isText && ok {
					add(col, s, func(v string) { row[j] = v })
				}
			}
		}
	}
	own := func(p *DashboardPanel) {
		panel(p, func(_ []any, j int) (string, bool) { return p.Result.Columns[j], p.Result.Columns[j] != "change" })
	}
	own(c.Paths)
	own(c.Targets)
	c.NewTargets = slices.Clone(c.NewTargets)
	for i := range c.NewTargets {
		text("target", &c.NewTargets[i])
	}
	// What changed most: a value is what its filter says.
	panel(c.Changed, func(row []any, j int) (string, bool) {
		k, _ := cellOf(c.Changed.Result, row, "filter_key").(string)
		return k, c.Changed.Result.Columns[j] == "value"
	})
	for _, l := range c.Lists {
		panel(l.Panel, func(_ []any, j int) (string, bool) { return l.Filter, j == 0 })
	}
	for i := range c.Figures {
		text(c.Figures[i].m.who, &c.Figures[i].whoIs)
	}
	for i := range newErrs {
		text("pattern", &newErrs[i].pattern)
		text("", &newErrs[i].group)
	}
	for i := range found {
		f := &found[i]
		text("", &f.event)
		text("actor", &f.actor)
		text("client_ip", &f.src)
		text("", &f.resource)
		text("on_user", &f.onUser)
	}
	for i, v := range rd.Batch(items) {
		put[i](v)
	}
}

// unlabel turns the labels a redacted link carries in f back into the
// values they stand for, by labelling the values of [from, to) with this
// run's key: a link made here opens the same dashboard here, and nowhere
// else.
func (e *Engine) unlabel(ctx context.Context, t string, spec *logformat.Dash, board *boardSpec, from, to time.Time, f DashboardFilter) (DashboardFilter, error) {
	rd := e.opts.Redactor
	if rd == nil {
		return f, nil
	}
	type field struct {
		v    *string
		role redact.Role
		col  string
		what string
	}
	var fields []field
	if spec != nil {
		fields = []field{
			{&f.ClientIP, redact.Client, spec.Client, "client"},
			{&f.Target, redact.Target, spec.Target, strings.ToLower(spec.Labels.Target)},
			{&f.UserAgent, redact.Agent, spec.UserAgent, "user agent"},
		}
	} else {
		client := board.client
		if board.clients != "" {
			client = eachIn(board.clients)
		}
		fields = []field{
			{&f.ClientIP, redact.Client, client, "client"},
			{&f.UserAgent, redact.Agent, board.ua, "user agent"},
			{&f.Dest, redact.Addr, board.filters["dest"], "destination"},
			{&f.Actor, redact.Person, board.filters["actor"], "caller"},
		}
	}
	for _, fd := range fields {
		l := *fd.v
		if fd.role == redact.Person {
			if fd.col == "" || !redact.PersonRe.MatchString(l) {
				continue
			}
		} else if fd.col == "" || !redact.LabelRe.MatchString(l) || !strings.HasPrefix(l, labelPrefix(fd.role)+"-") {
			continue
		}
		v, err := e.findLabel(ctx, t, fd.col, fd.role, l, from, to)
		if err != nil {
			return f, err
		}
		if v == "" {
			return f, fmt.Errorf("%w: no %s in this range has the label %s. A redacted link opens only on the computer it was made on, while its key is in the cache folder", ErrUnknownLabel, fd.what, l)
		}
		*fd.v = v
	}
	return f, nil
}

// eachIn is a list column's values, a row each.
func eachIn(list string) string { return "unnest(" + list + ")" }

func labelPrefix(r redact.Role) string {
	switch r {
	case redact.Client:
		return "client"
	case redact.Target:
		return "target"
	case redact.Addr:
		return "ip"
	}
	return "ua"
}

// findLabel finds the value of col in t, in [from, to), that role labels
// l; "" if none does. For a column with a list of them col is eachIn(it).
func (e *Engine) findLabel(ctx context.Context, t, col string, role redact.Role, l string, from, to time.Time) (string, error) {
	q := fmt.Sprintf("SELECT DISTINCT CAST(v AS VARCHAR) FROM (SELECT %s AS v FROM %s WHERE time >= %s AND time < %s) WHERE v IS NOT NULL",
		col, t, tsLiteral(from), tsLiteral(to))
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		if ctx.Err() != nil {
			return "", ErrCancelled
		}
		return "", err
	}
	defer rows.Close()
	rd := e.opts.Redactor
	for rows.Next() {
		var v sql.NullString
		if err := rows.Scan(&v); err != nil {
			return "", err
		}
		s := v.String
		if role == redact.Client && strings.Contains(l, "/") {
			s = clientNetwork(s) // the label of a network
		}
		if v.Valid && rd.Matches(role, s, l) {
			return s, nil
		}
	}
	return "", rows.Err()
}

// redactCurl makes c's command one that leaks nothing: the URL as a
// pattern without its query, no user agent.
func redactCurl(rd *redact.Redactor, method, u string) *Curl {
	c := curlCommand(method, rd.Value(redact.Path, u), "")
	c.Notes = append([]string{"Redacted: the query string and user agent are left out, ids in the path are {n}, {uuid} or {token}, files' names {file}, people's {person}, and addresses are labels. Put the real ones back before you run it."}, c.Notes...)
	return c
}
