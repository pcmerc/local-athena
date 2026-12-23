package engine

import (
	"context"
	"database/sql/driver"
	"fmt"
	"regexp"
	"strings"
	"sync"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/redact"
)

// A redacted Parquet export (export --redact) redacts each value as the web
// UI's redacted downloads do, by its column's name, with the key in the
// cache folder: the same address gets the same label in both. DuckDB writes
// the files, so the redacting is a function it calls, and every column
// keeps its type: text is redacted as text, JSON and nested values (a
// STRUCT, a list, a MAP) as their text and read back, and a value left out
// whole (a user agent, a WAF rule's matched data) becomes NULL, or, in a
// text column, [removed].

// redactFunc is the SQL function that redacts: (role, value).
const redactFunc = "_local_athena_redact"

type redactUDF struct{ rd *redact.Redactor }

func (f redactUDF) Config() duckdb.ScalarFuncConfig {
	i, _ := duckdb.NewTypeInfo(duckdb.TYPE_INTEGER)
	s, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{i, s}, ResultTypeInfo: s}
}

func (f redactUDF) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		role, _ := v[0].(int32)
		s, _ := v[1].(string)
		return f.rd.Value(redact.Role(role), s), nil
	}}
}

// registerRedact adds the redacting function to the database, once.
func (e *Engine) registerRedact(ctx context.Context) error {
	e.redactOnce.Do(func() {
		c, err := e.db.Conn(ctx)
		if err != nil {
			e.redactErr = err
			return
		}
		defer c.Close()
		e.redactErr = duckdb.RegisterScalarUDF(c, redactFunc, redactUDF{e.opts.Redactor})
	})
	return e.redactErr
}

// redactOnceState is kept on the Engine.
type redactOnceState struct {
	redactOnce sync.Once
	redactErr  error
}

var nestedType = regexp.MustCompile(`(?i)^(STRUCT\(|MAP\(|UNION\()|\[[0-9]*\]$`)

// redactedSelect is the select list of a redacted copy of a table with
// these columns: col, then each in order, source_file as src.
func redactedSelect(cols map[string]columnType, src string) string {
	list := make([]columnType, len(cols))
	for _, c := range cols {
		list[c.pos] = c
	}
	out := make([]string, len(list))
	for i, c := range list {
		expr := alb.SQLIdent(c.name)
		if c.name == "source_file" && src != "" {
			expr = src
		}
		out[i] = redactedColumn(c, expr) + " AS " + alb.SQLIdent(c.name)
	}
	return strings.Join(out, ", ")
}

// redactedColumn is SQL for the redacted value of expr, a column c.
func redactedColumn(c columnType, expr string) string {
	role := ColumnRole(c.name, c.typ)
	typ := strings.ToUpper(strings.TrimSpace(c.typ))
	call := func(v string) string { return fmt.Sprintf("%s(%d, %s)", redactFunc, int(role), v) }
	switch {
	case role == redact.Keep:
		return expr
	case typ == "VARCHAR":
		if role == redact.Remove {
			// Not the empty or '-' a log writes for nothing, which stay.
			return fmt.Sprintf("CASE WHEN %[1]s IS NULL OR %[1]s IN ('', '-') THEN %[1]s ELSE %[2]s END", expr, alb.SQLString(redact.Removed))
		}
		return call(expr)
	case typ == "JSON" || nestedType.MatchString(typ):
		if role == redact.Remove {
			return "CAST(NULL AS " + c.typ + ")"
		}
		// Redacted as its text and read back; one that no longer reads as
		// its type (it should) is left out rather than kept as it was.
		return fmt.Sprintf("TRY_CAST(%s AS %s)", call("CAST("+expr+" AS VARCHAR)"), c.typ)
	}
	// Numbers, times, truth values, dates: nothing a person could be told
	// by, as in the redacted downloads.
	return expr
}
