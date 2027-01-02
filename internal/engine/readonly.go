package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Read-only SQL is what a pinned panel, and a teammate's link in team mode,
// may run: one SELECT statement that calls no function that changes
// anything, runs SQL held in a string, reaches past the logs, or shows this
// machine's settings. The lockdown (Sandbox) still applies on top.
//
// A SELECT can call table functions, and DuckDB has some that are not
// safe to hand out: force_checkpoint() interrupts everyone's work,
// query() and json_execute_serialized_sql() run SQL from a string (which
// no check of the statement sees), dbgen() makes tables, enable_logging()
// changes the logging, and arrow_scan() reads memory at an address it is
// given. So table functions are allowed by name, from the list below,
// and the few scalar functions that do such things are refused.

// readTableFuncs are the table functions read-only SQL may use: ones that
// make rows, read the log files (the lockdown keeps them to those), or
// describe the tables.
var readTableFuncs = map[string]bool{
	"range": true, "generate_series": true, "unnest": true, "repeat": true, "repeat_row": true,
	"read_text": true, "read_blob": true, "glob": true, "sniff_csv": true,
	"read_csv": true, "read_csv_auto": true,
	"read_json": true, "read_json_auto": true, "read_json_objects": true, "read_json_objects_auto": true,
	"read_ndjson": true, "read_ndjson_auto": true, "read_ndjson_objects": true,
	"read_parquet": true, "parquet_scan": true, "parquet_metadata": true, "parquet_schema": true,
	"parquet_file_metadata": true, "parquet_kv_metadata": true,
	"json_each": true, "json_tree": true,
	"duckdb_tables": true, "duckdb_columns": true, "duckdb_views": true, "duckdb_schemas": true,
	"duckdb_functions": true, "duckdb_types": true, "duckdb_keywords": true,
	"duckdb_constraints": true, "duckdb_indexes": true,
	"pragma_table_info": true, "pragma_show": true, "pragma_version": true,
	"histogram": true, "histogram_values": true,
	"pg_timezone_names": true, "icu_calendar_names": true,
}

// fileFuncs are the ones among them that read files, or the table a string
// names, which can be a file.
var fileFuncs = map[string]bool{
	"read_text": true, "read_blob": true, "glob": true, "sniff_csv": true,
	"read_csv": true, "read_csv_auto": true,
	"read_json": true, "read_json_auto": true, "read_json_objects": true, "read_json_objects_auto": true,
	"read_ndjson": true, "read_ndjson_auto": true, "read_ndjson_objects": true,
	"read_parquet": true, "parquet_scan": true, "parquet_metadata": true, "parquet_schema": true,
	"parquet_file_metadata": true, "parquet_kv_metadata": true,
	"histogram": true, "histogram_values": true,
}

// deniedFuncs are scalar functions read-only SQL may not call, and why.
var deniedFuncs = map[string]string{
	"current_setting":             "it shows this machine's settings",
	"getvariable":                 "it shows this machine's settings",
	"nextval":                     "it changes a sequence",
	"currval":                     "it reads a sequence",
	"setseed":                     "it changes the random numbers everyone gets",
	"sleep_ms":                    "it holds a connection doing nothing",
	"pg_sleep":                    "it holds a connection doing nothing",
	"write_log":                   "it writes to DuckDB's log",
	"json_execute_serialized_sql": "it runs SQL held in a string",
	"json_serialize_plan":         "it plans SQL held in a string",
}

// ErrNotAllowed is what errors.Is finds in the error for a function
// read-only SQL may not call.
var ErrNotAllowed = errors.New("a function read-only SQL may not call")

// notAllowed is the error for one such function, saying which and why.
type notAllowed struct{ msg string }

func (e *notAllowed) Error() string        { return e.msg }
func (e *notAllowed) Is(target error) bool { return target == ErrNotAllowed }

// readOnly returns an error unless query is read-only SQL (see above): one
// SELECT statement, calling only functions that are allowed. It parses and
// binds the statement without running it. The functions are checked from
// the parse, before binding: binding a table function runs some of its
// work (enable_logging() changes a setting then).
func (e *Engine) readOnly(ctx context.Context, conn *sql.Conn, query string) error {
	if err := oneStatement(conn, query, false); err != nil {
		return err
	}
	var tree string
	if err := conn.QueryRowContext(ctx, "SELECT json_serialize_sql(?)::VARCHAR", query).Scan(&tree); err != nil {
		return err
	}
	hiding, err := e.hidingSQL()
	if err != nil {
		return err
	}
	if err := checkFuncs(tree, hiding); err != nil {
		return err
	}
	return oneStatement(conn, query, true)
}

// checkFuncs checks the functions a statement calls, from DuckDB's parse
// of it (json_serialize_sql); with hiding, also that it reads no file,
// which has the paths that are hidden.
func checkFuncs(tree string, hiding bool) error {
	var v any
	dec := json.NewDecoder(strings.NewReader(tree))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("cannot check the query: %w", err)
	}
	// It parsed, so an error here is a statement other than a SELECT.
	if m, ok := v.(map[string]any); !ok || m["error"] != false {
		return ErrNotSelect
	}
	return walkFuncs(v, hiding)
}

func walkFuncs(v any, hiding bool) error {
	switch x := v.(type) {
	case map[string]any:
		if x["type"] == "TABLE_FUNCTION" {
			fn, _ := x["function"].(map[string]any)
			name, _ := fn["function_name"].(string)
			if !readTableFuncs[strings.ToLower(name)] {
				return &notAllowed{fmt.Sprintf("the table function %s() is not allowed (the ones read-only SQL can use: %s)", name, tableFuncList())}
			}
			if hiding && fileFuncs[strings.ToLower(name)] {
				return &notAllowed{name + "() can read the log files, which have the paths that are hidden, so it is not allowed in the page"}
			}
		}
		// FROM 'file.csv' is a table by that name, until DuckDB finds none.
		if name, _ := x["table_name"].(string); hiding && strings.ContainsAny(name, `./\:*?[`) {
			return &notAllowed{"a file can't be read in the page while paths are hidden: the log files have them"}
		}
		if name, ok := x["function_name"].(string); ok {
			if why, bad := deniedFuncs[strings.ToLower(name)]; bad {
				return &notAllowed{fmt.Sprintf("%s() is not allowed, as %s", name, why)}
			}
			// Asked for every address there is, they would say which one a
			// label stands for.
			if n := strings.ToLower(name); strings.HasPrefix(n, "_hide_") || strings.HasPrefix(n, "_local_athena_") || n == watchedFn {
				return &notAllowed{name + "() is local-athena's own, and not allowed"}
			}
		}
		// Walk in a fixed order, so the same query always gives the same error.
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := walkFuncs(x[k], hiding); err != nil {
				return err
			}
		}
	case []any:
		for _, y := range x {
			if err := walkFuncs(y, hiding); err != nil {
				return err
			}
		}
	}
	return nil
}

func tableFuncList() string {
	names := make([]string, 0, len(readTableFuncs))
	for n := range readTableFuncs {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// QueryReadOnly is Query for read-only SQL only: one SELECT statement
// calling only safe functions (see readOnly). Anything else is refused
// before it runs.
func (e *Engine) QueryReadOnly(ctx context.Context, query string, limit int, id string) (*Result, error) {
	return e.query(ctx, query, limit, id, true)
}

// ExportCSVReadOnly is ExportCSV for read-only SQL only, redacted with the
// run's key if redacted is set.
func (e *Engine) ExportCSVReadOnly(ctx context.Context, query, id string, w io.Writer, redacted bool) error {
	if !redacted {
		return e.exportCSV(ctx, query, id, w, nil, true)
	}
	if e.opts.Redactor == nil {
		return ErrNoRedact
	}
	return e.exportCSV(ctx, query, id, w, e.opts.Redactor, true)
}

// CheckReadOnly reports why query is not read-only SQL, or nil, without
// running it: a query a teammate saves for everyone must be.
func (e *Engine) CheckReadOnly(ctx context.Context, query string) error {
	query = CleanSQL(query)
	if query == "" {
		return errors.New("query is empty")
	}
	conn, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return e.readOnly(ctx, conn, query)
}
