package alb

import (
	"fmt"
	"strings"
)

// ALB access logs can also arrive as Parquet files (CloudWatch's log
// delivery to S3 writes them), with one column per field, named the way
// Columns names them: type, time, elb, client_ip, client_port, ... The SQL
// here turns such files into the same rows the text logs give: each column is
// rendered as the text the log line would have held, into the same struct m
// the regex fills, and the Columns expressions take it from there.

// ParquetColumn is a column of Parquet log files as DuckDB reads them.
type ParquetColumn struct {
	Name string
	Type string // DuckDB's type name, such as VARCHAR, TIMESTAMP WITH TIME ZONE or INTEGER[]
}

// ParquetFileColumn is the column read_parquet adds with each row's file. It
// is not plain "filename" because a log file may have a column of that name.
const ParquetFileColumn = "__la_file"

// isoFormat is how ALB writes times in its text logs.
const isoFormat = "%Y-%m-%dT%H:%M:%S.%fZ"

// normName folds the spellings a column of a known field might have
// (client_ip, clientIp, client-ip) into one.
func normName(s string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(s))
}

// LooksLikeParquetLog reports whether columns named so hold ALB access logs.
func LooksLikeParquetLog(names []string) bool {
	has := map[string]bool{}
	for _, n := range names {
		has[normName(n)] = true
	}
	return has["elbstatuscode"] && (has["elb"] || has["targetgrouparn"]) &&
		(has["requesturl"] || has["request"])
}

// ParquetSelectSQL returns SQL that turns rel, a read_parquet relation with
// cols (and ParquetFileColumn), into typed ALB columns plus source_file
// (sourceExpr over ParquetFileColumn), and SQL that selects (source_file,
// line) for the rows that aren't ALB entries, each row as a JSON line.
//
// Column names come from the files, so they only ever reach the SQL quoted,
// as identifiers or as string literals.
func ParquetSelectSQL(rel string, cols []ParquetColumn, sourceExpr string) (parse, unparsed string) {
	byName := map[string]ParquetColumn{}
	var all []ParquetColumn
	for _, c := range cols {
		if c.Name == ParquetFileColumn {
			continue
		}
		all = append(all, c)
		if _, dup := byName[normName(c.Name)]; !dup {
			byName[normName(c.Name)] = c
		}
	}
	used := map[string]bool{}
	text := map[string]string{} // field -> VARCHAR expression
	for _, g := range GroupNames {
		if c, ok := byName[normName(g)]; ok && g != "extra" {
			text[g] = asText(g, c)
			used[c.Name] = true
		}
	}
	// Fields the text log writes as one, under the names AWS's field list
	// gives them, split the way the regex splits them.
	split := func(name, re string, fields ...string) {
		c, ok := byName[normName(name)]
		if !ok || used[c.Name] {
			return
		}
		for _, f := range fields {
			if text[f] != "" {
				return // the separate columns are there
			}
		}
		used[c.Name] = true
		v := asText(name, c)
		for i, f := range fields {
			text[f] = fmt.Sprintf("regexp_extract(%s, %s, %d)", v, SQLString(re), i+1)
		}
	}
	split("client:port", `^(.*?)(?::([0-9]+))?$`, "client_ip", "client_port")
	split("target:port", `^(.*?)(?::([0-9]+))?$`, "target_ip", "target_port")
	split("request", `^([^ ]*) (.*) ([^ ]*)$`, "request_verb", "request_url", "request_proto")

	// Columns this tool doesn't know go to extra, as JSON, the way unknown
	// trailing fields of a text line do.
	var unknown []string
	for _, c := range all {
		if !used[c.Name] {
			unknown = append(unknown, SQLString(c.Name)+": "+SQLIdent(c.Name))
		}
	}
	text["extra"] = "''"
	if len(unknown) > 0 {
		text["extra"] = "CAST(to_json({" + strings.Join(unknown, ", ") + "}) AS VARCHAR)"
	}

	m := make([]string, len(GroupNames))
	for i, g := range GroupNames {
		v := text[g]
		if v == "" {
			v = "''"
		}
		m[i] = SQLString(g) + ": coalesce(" + v + ", '')"
	}
	out := make([]string, len(Columns))
	for i, c := range Columns {
		out[i] = c.Expr + " AS " + c.Name
	}
	parse = fmt.Sprintf(`
WITH p AS MATERIALIZED (
    SELECT {%s} AS m, %s
    FROM %s
)
SELECT
    %s,
    %s AS source_file
FROM p
WHERE %s IS NOT NULL
`, strings.Join(m, ", "), SQLIdent(ParquetFileColumn), rel,
		strings.Join(out, ",\n    "), sourceExpr, ts("time"))

	// A row without a readable time can't be placed; it is kept as JSON.
	row := make([]string, len(all))
	for i, c := range all {
		row[i] = SQLString(c.Name) + ": " + SQLIdent(c.Name)
	}
	rowJSON := "'{}'"
	if len(row) > 0 {
		rowJSON = "CAST(to_json({" + strings.Join(row, ", ") + "}) AS VARCHAR)"
	}
	timeText := "''"
	if text["time"] != "" {
		timeText = text["time"]
	}
	unparsed = fmt.Sprintf(`
SELECT %s AS source_file, %s AS line
FROM %s
WHERE TRY_CAST(rtrim(coalesce(%s, ''), 'Z') AS TIMESTAMP) IS NULL
`, sourceExpr, rowJSON, rel, timeText)
	return parse, unparsed
}

// asText renders column c, which holds field, as the text an ALB log line
// would have for it.
func asText(field string, c ParquetColumn) string {
	col := SQLIdent(c.Name)
	t := strings.ToUpper(c.Type)
	isTime := field == "time" || field == "request_creation_time"
	switch {
	case strings.HasSuffix(t, "[]"):
		sep := " "
		if field == "actions_executed" {
			sep = ","
		}
		return fmt.Sprintf("array_to_string(%s, %s)", col, SQLString(sep))
	case strings.HasPrefix(t, "STRUCT") || strings.HasPrefix(t, "MAP") || t == "JSON":
		return fmt.Sprintf("CAST(to_json(%s) AS VARCHAR)", col)
	case !isTime:
		return fmt.Sprintf("CAST(%s AS VARCHAR)", col)
	case t == "TIMESTAMP WITH TIME ZONE" || t == "TIMESTAMPTZ":
		return fmt.Sprintf("strftime(timezone('UTC', %s), %s)", col, SQLString(isoFormat))
	case strings.HasPrefix(t, "TIMESTAMP") || t == "DATE":
		return fmt.Sprintf("strftime(CAST(%s AS TIMESTAMP), %s)", col, SQLString(isoFormat))
	case isNumber(t):
		// Epoch time, in whichever unit its size says.
		us := fmt.Sprintf(`CASE WHEN abs(%[1]s) >= 1e17 THEN %[1]s / 1000
            WHEN abs(%[1]s) >= 1e14 THEN %[1]s
            WHEN abs(%[1]s) >= 1e11 THEN %[1]s * 1000
            ELSE %[1]s * 1000000 END`, col)
		return fmt.Sprintf("strftime(make_timestamp(CAST(%s AS BIGINT)), %s)", us, SQLString(isoFormat))
	default:
		// Text: with a zone (2026-12-02T16:30:00Z, ...+00:00) it is turned to
		// UTC; without one it is taken as UTC already.
		v := fmt.Sprintf("CAST(%s AS VARCHAR)", col)
		return fmt.Sprintf("CASE WHEN regexp_matches(%[1]s, '(Z|[+-][0-9]{2}(:?[0-9]{2})?)$') THEN coalesce(strftime(timezone('UTC', TRY_CAST(%[1]s AS TIMESTAMPTZ)), %[2]s), %[1]s) ELSE %[1]s END",
			v, SQLString(isoFormat))
	}
}

func isNumber(t string) bool {
	switch t {
	case "TINYINT", "SMALLINT", "INTEGER", "BIGINT", "HUGEINT", "UTINYINT", "USMALLINT", "UINTEGER", "UBIGINT", "UHUGEINT", "FLOAT", "DOUBLE":
		return true
	}
	return strings.HasPrefix(t, "DECIMAL")
}
