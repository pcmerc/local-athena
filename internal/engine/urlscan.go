package engine

import (
	"context"
	"database/sql/driver"
	"fmt"
	"slices"
	"strings"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/attacks"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/urlsecrets"
)

// The "secrets in URLs" panel: requests whose URL carries what looks like
// a credential or personal data. The panel says what and in which
// parameter, never the value.

// URLScanFunctions are the SQL functions over a request's URL.
var URLScanFunctions = []SQLFunction{
	{"url_secrets", "what in a URL looks like a credential or personal data, a line each of kind, a tab and the parameter (none for the path); NULL for nothing. Never the values"},
	{"mask_secrets", "a URL or path with what url_secrets finds in it written as {secret}, to show or share"},
}

type urlSecretsUDF struct{}

func (urlSecretsUDF) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

func (urlSecretsUDF) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		return nonEmpty(urlsecrets.Encode(urlsecrets.Find(s))), nil
	}}
}

type maskUDF struct{}

func (maskUDF) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

func (maskUDF) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		return urlsecrets.Mask(s), nil
	}}
}

// registerURLScan adds the URL functions to the database.
func (e *Engine) registerURLScan(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := duckdb.RegisterScalarUDF(c, "url_secrets", urlSecretsUDF{}); err != nil {
		return fmt.Errorf("url_secrets: %w", err)
	}
	if err := duckdb.RegisterScalarUDF(c, "mask_secrets", maskUDF{}); err != nil {
		return fmt.Errorf("mask_secrets: %w", err)
	}
	if err := duckdb.RegisterScalarUDF(c, "attack_kinds", attackUDF{}); err != nil {
		return fmt.Errorf("attack_kinds: %w", err)
	}
	return nil
}

// urlSecretsSQL is the panel's query, with the dashboard's placeholders
// ({url}: the URL whole, where the format logs it). Only the URLs the
// prefilter lets through are read, each once. A path that holds a secret
// itself is shown masked.
func urlSecretsSQL() string {
	return `WITH cand AS MATERIALIZED (
  SELECT CAST({url} AS VARCHAR) AS url, {path} AS path, CAST({client} AS VARCHAR) AS client, time
  FROM {t}
  WHERE {where}
    AND regexp_matches(CAST({url} AS VARCHAR), ` + alb.SQLString(urlsecrets.Prefilter) + `, 'i')
),
found AS (
  SELECT url, split_part(f, chr(9), 1) AS what, coalesce(nullif(split_part(f, chr(9), 2), ''), '(path)') AS "in"
  FROM (SELECT url, unnest(string_split(url_secrets(url), chr(10))) AS f
        FROM (SELECT DISTINCT url FROM cand))
  WHERE f <> ''
)
SELECT what, "in", CASE WHEN "in" = '(path)' THEN mask_secrets(path) ELSE path END AS path,
       count(*) AS requests,
       count(DISTINCT client) AS clients,
       max(time) AS last_seen
FROM cand JOIN found USING (url)
GROUP BY 1, 2, 3
ORDER BY CASE what WHEN ` + alb.SQLString(urlsecrets.Email) + ` THEN 2 WHEN ` + alb.SQLString(urlsecrets.Card) + ` THEN 1 WHEN ` +
		alb.SQLString(urlsecrets.Signed) + ` THEN 3 ELSE 0 END, requests DESC, what, path
LIMIT 15`
}

// urlSQL is SQL for a request's URL whole, query string and all, where the
// format logs one (tr.URL), else its path.
func urlSQL(tr *logformat.Trace, spec *logformat.Dash) string {
	if tr != nil && tr.URL != "" {
		return tr.URL
	}
	return spec.Path
}

// AttackFunctions are the SQL functions over a request for attacks in it.
var AttackFunctions = []SQLFunction{
	{"attack_kinds", "the kinds of attack in a request's URL and user agent (SQL injection, cross-site scripting, path traversal, Log4Shell, SSRF, …), comma-separated; NULL for none"},
}

type attackUDF struct{}

func (attackUDF) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t, t}, ResultTypeInfo: t}
}

func (attackUDF) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		u, _ := v[0].(string)
		ua, _ := v[1].(string)
		return nonEmpty(strings.Join(attacks.Find(u, ua), ", ")), nil
	}}
}

// SecurityFunctions are the SQL functions that look for secrets and
// attacks in requests.
func SecurityFunctions() []SQLFunction {
	return slices.Concat(URLScanFunctions, AttackFunctions)
}

// attackPrefilter is SQL, true for a request attacks.Find might find
// something in, with the suspects query's placeholders.
var attackPrefilter = "(regexp_matches(coalesce(CAST({url} AS VARCHAR), ''), " + alb.SQLString(attacks.URLPrefilter) + ", 'i')" +
	" OR regexp_matches(coalesce(CAST({ua} AS VARCHAR), ''), " + alb.SQLString(attacks.UAPrefilter) + ", 'i'))"

// attackRowSQL is a request's attack kinds, read only for the requests
// the prefilter lets through.
var attackRowSQL = "CASE WHEN " + attackPrefilter + " THEN attack_kinds(coalesce(CAST({url} AS VARCHAR), ''), coalesce(CAST({ua} AS VARCHAR), '')) END"

// attacksSQL is the attack attempts panel's query: each kind, how many
// requests and clients, and how many were answered 2xx (it may have
// worked) or 5xx (it may have broken something). The requests allow
// covers (a pen tester's, say) are left out; nil leaves none out.
func attacksSQL(allow *allowlist.List) string {
	with, join, not := "WITH ", "", ""
	if allow != nil {
		cte, j, row := allowSQL(allow)
		if cte != "" {
			with += cte + ",\n"
		}
		join, not = j, "\n    AND NOT "+row
	}
	return with + `cand AS MATERIALIZED (
  SELECT coalesce(CAST({url} AS VARCHAR), '') AS url, coalesce(CAST({ua} AS VARCHAR), '') AS ua, {path} AS path,
         CAST({client} AS VARCHAR) AS client, {status} AS status, time
  FROM {t}` + join + `
  WHERE {where}
    AND ` + attackPrefilter + not + `
),
kinds AS (
  SELECT url, ua, unnest(string_split(attack_kinds(url, ua), ', ')) AS what
  FROM (SELECT DISTINCT url, ua FROM cand)
)
SELECT what,
       count(*) AS requests,
       count(DISTINCT client) AS clients,
       count(*) FILTER (WHERE status BETWEEN 200 AND 299) AS "2xx",
       count(*) FILTER (WHERE status >= 500) AS "5xx",
       mode(path ORDER BY path) AS path,
       max(time) AS last_seen
FROM cand JOIN kinds USING (url, ua)
GROUP BY what
ORDER BY ("2xx" + "5xx" > 0) DESC, requests DESC, what
LIMIT 15`
}
