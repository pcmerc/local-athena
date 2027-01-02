package engine

import (
	"strconv"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// Taking data: a client that opens one record after another (/patients/1,
// /patients/2, …), and one that takes far more than the others do. Each is
// a panel, a reason to be among the suspicious clients, and an alert rule
// (caught.go).
//
// What is far more is told by the busy clients: the one that nine in ten
// others stay under, never counting the few at the very top, so that who
// takes everything isn't measured by themselves. With one client in the logs
// there is nobody to compare it with. When it is only the one kind of record
// that nobody else opened, in a quiet hour, and its numbers don't tell of an
// order (hidden, or UUIDs), it takes minAlone of them.

const (
	minWalked     = 30  // different records of one kind, and...
	minInOrder    = 0.5 // ...this share of them one after the other,
	walkedFactor  = 10  // ...or this many times a busy client's,
	minAlone      = 60  // ...or this many, of a kind nobody else opened
	orderedStep   = 5   // how far apart two numbers in a row may be: some are missing
	minBulkBytes  = 100_000_000
	minBulkFiles  = 100
	bulkFactor    = 10
	takingLimit   = 15   // rows of a panel
	takingAlerted = 1000 // rows an alert check reads
)

// staticFiles matches the paths, lower-cased, of what a page is made of: a
// browser takes many of them, and none is a record.
const staticFiles = `\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|ts|m4s|m3u8|webmanifest)$|(^|/)(robots\.txt|favicon\.ico)$`

// documentFiles matches the end of a document's name.
const documentFiles = `\.(pdf|docx?|xlsx?|csv|tsv|pptx?|rtf|txt|odt|ods|zip|dcm|tiff?|edf|hl7)`

// pagedShape matches the kinds of path with a number that is no record:
// the pages of a list.
const pagedShape = `/(p|page|pages|offset)/\{n\}`

// busyRank is SQL for the place, from the top, of the busy client among
// count(*) of them.
const busyRank = "(count(*) // 10 + 2)"

// bareSQL is a request's path alone, without a / at its end.
const bareSQL = `regexp_replace(split_part(CAST({raw_path} AS VARCHAR), '?', 1), '(.)/+$', '\1')`

// takingOpts say what the queries can use, and who they leave out: the
// requests allow covers, and verified crawlers when there are lists of them.
type takingOpts struct {
	allow    *allowlist.List
	crawlers bool
	routed   bool
	// code is SQL for the code of a request's hidden record.
	code string
	// method is SQL for a request's method, "" where the log has none.
	method string
	// files: a document is a record too, whatever its name.
	files bool
}

func (e *Engine) takingOpts(t *tableSet, allow *allowlist.List) takingOpts {
	o := takingOpts{allow: allow, crawlers: e.crawlers(), routed: e.opts.Routes != nil, code: "CAST(NULL AS SMALLINT)", method: methodSQL(t)}
	if hasRecords(t.format, e.hide.Load()) {
		o.code = recordCol
	}
	return o
}

// known is the start of a query that leaves out what the allowlist covers:
// WITH and its CTE, the join, and the condition.
func (o takingOpts) known() (with, join, not string) { return knownOut(o.allow) }

func knownOut(allow *allowlist.List) (with, join, not string) {
	if allow == nil {
		return "WITH ", "", ""
	}
	cte, join, row := allowSQL(allow)
	if cte != "" {
		cte += ",\n"
	}
	return "WITH " + cte, join, "\n    AND NOT " + row
}

// takes is SQL, true for each request that could be given something: a
// device that sends in one recording after another takes nothing.
func (o takingOpts) takes() string {
	if o.method == "" {
		return "true"
	}
	return "coalesce(upper(CAST(" + o.method + " AS VARCHAR)) NOT IN ('POST', 'PUT', 'PATCH'), true)"
}

func (o takingOpts) notCrawler(client string) string {
	if !o.crawlers {
		return "true"
	}
	return "ip_crawler(" + client + ") IS NULL"
}

// different is SQL for how many different things the rows of a group are:
// rows of it (each is one), or of hidden ones their codes, corrected for
// those that share one by chance.
func different(filter string) string {
	and := func(more string) string {
		if filter != "" {
			more += " AND " + filter
		}
		return "FILTER (WHERE " + more + ")"
	}
	m := strconv.Itoa(hidepaths.Codes)
	return "count(*) " + and("code IS NULL") + `
           + CAST(round(-` + m + ` * ln(1 - least(count(DISTINCT code) ` + and("code IS NOT NULL") + ", " + m + " - 1) / " + m + ")) AS BIGINT)"
}

// mayBeRecord is SQL, true for each request that could be for a record.
func (o takingOpts) mayBeRecord() string {
	hasID := "regexp_matches(coalesce(CAST({raw_path} AS VARCHAR), ''), '[0-9]')"
	if o.routed {
		hasID = "true" // a route's {name} can be a word
	}
	if o.files {
		hasID += " OR regexp_matches(coalesce(CAST({raw_path} AS VARCHAR), ''), " + alb.SQLString(`(?i)`+documentFiles+`(\?|$)`) + ")"
	}
	return "(" + o.code + " IS NOT NULL OR " + hasID + " OR regexp_matches(coalesce(CAST({url} AS VARCHAR), ''), '(?i)(id|mrn)=[0-9a-f]'))" +
		"\n    AND NOT regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), " + alb.SQLString(staticFiles) + ")\n    AND " + o.takes()
}

// methodSQL is SQL for the method of t's requests, "" where the log has none.
func methodSQL(t *tableSet) string {
	if tr := t.format.Trace; tr != nil {
		return tr.Method
	}
	return ""
}

// paramSQL is the parameter of a request that says which record it is for,
// with the ? and & around it.
var paramSQL = "list_filter(regexp_extract_all(replace(CAST({url} AS VARCHAR), '&', '&&'), " + alb.SQLString(hidepaths.RecordParam) +
	"), lambda x: NOT regexp_matches(regexp_extract(x, '[^?&=]+'), " + alb.SQLString(hidepaths.NotRecord) + "))[1]"

// recordsSQL are the CTEs, after what known starts, of the records asked
// for: kept, each record a client asked for, once, with its kind (shape); per,
// how many different ones of a kind a client asked for and got; and asked,
// what they are from, with a row for all else each client did. Hidden ones are
// counted by their codes, which differ from day to day: by the day with the
// most.
func recordsSQL(o takingOpts) string {
	_, join, not := o.known()
	shape := groupPath("p", o.routed)
	return `asked AS MATERIALIZED (
  -- each record a client asked for, once, and one row for all else it did
  SELECT CAST({client} AS VARCHAR) AS client, coalesce(` + o.mayBeRecord() + not + `, false) AS is_record,
         CASE WHEN is_record THEN ` + bareSQL + ` END AS p,
         CASE WHEN is_record AND contains(CAST({url} AS VARCHAR), '=') THEN trim(` + paramSQL + `, '?&') END AS q,
         CASE WHEN is_record THEN ` + o.code + ` END AS code,
         CASE WHEN is_record AND ` + o.code + ` IS NOT NULL THEN CAST(time AS DATE) END AS day,
         min(time) AS first, max(time) AS last, count(*) AS n, count(*) FILTER (WHERE {status} BETWEEN 200 AND 299) AS ok
  FROM {t}` + join + `
  WHERE {where}
  GROUP BY ALL
),
kept AS (
  SELECT *, ` + shape + ` || coalesce('?' || split_part(q, '=', 1) || '={n}', '') AS shape,
         TRY_CAST(CASE WHEN q IS NOT NULL THEN split_part(q, '=', 2)
                       ELSE regexp_extract(p, '.*/([0-9]{1,18})(?:[/.]|$)', 1) END AS BIGINT) AS num
  FROM asked
  WHERE is_record AND (code IS NOT NULL OR contains(shape, '{') AND NOT contains(shape, ` + alb.SQLString(hidepaths.Hidden) + `)
    AND NOT regexp_matches(shape, ` + alb.SQLString(pagedShape) + `))
),
per AS (
  SELECT client, shape, max(k) AS records, max(k_ok) AS opened, sum(n) AS requests, min(first) AS first, max(last) AS last
  FROM (
    SELECT client, shape, day, ` + different("") + ` AS k, ` + different("ok > 0") + ` AS k_ok,
           sum(n) AS n, min(first) AS first, max(last) AS last
    FROM kept
    GROUP BY client, shape, day
  )
  GROUP BY client, shape
),
`
}

// walksSQL finds the clients that walk through records, with the
// dashboard's placeholders: the kind of record (path), how many different
// ones each asked for and how many it got, what share came in order, and how
// many a busy client asks for.
func walksSQL(o takingOpts) string {
	with, _, _ := o.known()
	return with + recordsSQL(o) + `busy AS (SELECT shape, list_reverse_sort(list(records))[` + busyRank + `] AS usual FROM per GROUP BY shape),
others AS (SELECT coalesce(min(client) <> max(client), false) AS any_others FROM asked),
steps AS (
  SELECT client, shape, count(step) AS moves, count(*) FILTER (WHERE abs(step) BETWEEN 1 AND ` + strconv.Itoa(orderedStep) + `) AS near
  FROM (
    SELECT client, shape, num - lag(num) OVER (PARTITION BY client, shape ORDER BY first, num) AS step
    FROM kept SEMI JOIN (SELECT client, shape FROM per WHERE records >= ` + strconv.Itoa(minWalked) + `) USING (client, shape)
    WHERE code IS NULL
  )
  GROUP BY client, shape
)
SELECT client AS client_ip, shape AS path, records, opened, requests,
       CASE WHEN moves > 0 THEN CAST(round(100.0 * near / moves) AS INTEGER) END AS "in order %",
       usual AS "busy client", first AS first_seen, last AS last_seen
FROM per JOIN busy USING (shape) CROSS JOIN others LEFT JOIN steps USING (client, shape)
WHERE records >= ` + strconv.Itoa(minWalked) + `
  AND (coalesce(near >= ` + sqlNum(minInOrder) + ` * records, false) OR coalesce(records >= ` + strconv.Itoa(walkedFactor) + ` * usual, false)
       OR usual IS NULL AND coalesce(moves, 0) = 0 AND any_others AND records >= ` + strconv.Itoa(minAlone) + `)
  AND ` + o.notCrawler("client")
}

// bulkSQL finds the clients that took far more than a busy client: bytes,
// or different files or pages answered 2xx. path is what most of the bytes
// were for. Hidden ones are counted as walksSQL does.
func bulkSQL(o takingOpts) string {
	with, join, not := o.known()
	return with + `got AS (
  SELECT CAST({client} AS VARCHAR) AS client, ` + bareSQL + ` AS p,
         ` + o.code + ` AS code, CASE WHEN ` + o.code + ` IS NOT NULL THEN CAST(time AS DATE) END AS day,
         sum({bytes}) FILTER (WHERE {bytes} > 0) AS b, count(*) AS n,
         count(*) FILTER (WHERE {status} BETWEEN 200 AND 299 AND ` + o.takes() + `) AS ok, min(time) AS first, max(time) AS last
  FROM {t}` + join + `
  WHERE {where}` + not + `
  GROUP BY ALL
),
days AS (
  SELECT client, day, ` + different("ok > 0 AND NOT regexp_matches(lower(coalesce(p, '')), "+alb.SQLString(staticFiles)+")") + ` AS files,
         sum(b) AS b, sum(n) AS n, min(first) AS first, max(last) AS last
  FROM got
  GROUP BY client, day
),
per AS (
  SELECT client, coalesce(max(files) FILTER (WHERE day IS NULL), 0) + coalesce(max(files) FILTER (WHERE day IS NOT NULL), 0) AS files,
         coalesce(sum(b), 0) AS bytes, sum(n) AS requests, min(first) AS first, max(last) AS last
  FROM days
  GROUP BY client
),
busy AS (
  SELECT list_reverse_sort(list(bytes))[` + busyRank + `] AS usual_bytes, list_reverse_sort(list(files))[` + busyRank + `] AS usual_files
  FROM per
),
flagged AS (
  SELECT *, coalesce(bytes >= ` + strconv.Itoa(minBulkBytes) + ` AND bytes >= ` + strconv.Itoa(bulkFactor) + ` * usual_bytes, false) AS data,
         coalesce(files >= ` + strconv.Itoa(minBulkFiles) + ` AND files >= ` + strconv.Itoa(bulkFactor) + ` * usual_files, false) AS many
  FROM per CROSS JOIN busy
),
mostly AS (
  SELECT client, arg_max(path, (b, path)) AS path
  FROM (SELECT client, ` + groupPath("p", o.routed) + ` AS path, coalesce(sum(b), 0) AS b
        FROM got SEMI JOIN (SELECT client FROM flagged WHERE data OR many) USING (client) GROUP BY 1, 2)
  GROUP BY client
)
SELECT client AS client_ip, concat_ws(' and ', CASE WHEN data THEN 'data' END, CASE WHEN many THEN 'files' END) AS more,
       round(bytes / 1e6, 1) AS mb, round(usual_bytes / 1e6, 1) AS "busy client mb",
       files, usual_files AS "busy client files", requests, path, first AS first_seen, last AS last_seen
FROM flagged JOIN mostly USING (client)
WHERE (data OR many) AND ` + o.notCrawler("client")
}

// sqlNum writes a number into SQL.
func sqlNum(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func top(order string, limit int) string {
	return "\nORDER BY " + order + "\nLIMIT " + strconv.Itoa(limit)
}

const (
	walksOrder = "records DESC, client_ip, path"
	bulkOrder  = "mb DESC, files DESC, client_ip"
)
