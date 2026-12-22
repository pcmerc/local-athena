package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/big"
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
		fields = []field{
			{&f.ClientIP, redact.Client, board.client, "client"},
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
// l; "" if none does.
func (e *Engine) findLabel(ctx context.Context, t, col string, role redact.Role, l string, from, to time.Time) (string, error) {
	q := fmt.Sprintf("SELECT DISTINCT CAST(%s AS VARCHAR) FROM %s WHERE time >= %s AND time < %s AND %s IS NOT NULL",
		col, t, tsLiteral(from), tsLiteral(to), col)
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
		if v.Valid && rd.Matches(role, v.String, l) {
			return v.String, nil
		}
	}
	return "", rows.Err()
}

// redactCurl makes c's command one that leaks nothing: the URL as a
// pattern without its query, no user agent.
func redactCurl(rd *redact.Redactor, method, u string) *Curl {
	c := curlCommand(method, rd.Value(redact.Path, u), "")
	c.Notes = append([]string{"Redacted: the query string and user agent are left out, ids in the path are {n}, {uuid} or {token} and addresses are labels. Put the real ones back before you run it."}, c.Notes...)
	return c
}
