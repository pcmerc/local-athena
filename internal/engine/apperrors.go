package engine

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// What the applications logged about the requests that failed: the trace's
// way from a request to its lines in CloudWatch Logs (see tracelogs.go), for
// all of a dashboard's failed requests at once. Each is counted once, under
// the first error logged for it: those after it mostly follow from it.

// appErrorRequests is the most failed requests it looks at: the newest.
const appErrorRequests = 5000

// How log lines have a request's IDs: an X-Ray trace ID, the same as
// OpenTelemetry writes it, and any other ID.
const (
	logXRayID  = `1-[0-9a-f]{8}-[0-9a-f]{24}`
	logOTelID  = `\b[0-9a-f]{32}\b`
	logOtherID = `[A-Za-z0-9_-]{12,128}={0,2}`
)

// failedClass is the statuses that are failures under filter f: 5xx, or 4xx
// too when that is what it picks.
func failedClass(f DashboardFilter) string {
	if strings.HasPrefix(strings.TrimSpace(f.Status), "4") {
		return ">= 400"
	}
	return ">= 500"
}

// appErrorsSQL is the app_errors panel: the errors in the logs of table logs
// for the failed requests of {where}, by the message, then the requests with
// no error in their lines and those no line names. tr is their format's,
// failed the condition on their status.
func appErrorsSQL(logs string, tr *logformat.Trace, failed string, from, to time.Time) string {
	cols := append([]string{"CAST(" + tr.ID + " AS VARCHAR)"}, tr.Also...)
	xray := "regexp_extract_all(lower(concat_ws(' ', " + strings.Join(cols, ", ") + ")), '" + logXRayID + "')"
	ids := "list_concat(" + xray + ", list_transform(" + xray + ", lambda x: replace(substr(x, 3), '-', '')))"
	in := "regexp_extract_all(m, '" + logXRayID + "|" + logOTelID + "')"
	if tr.XRay {
		// The ID is a header with X-Ray IDs in it, never logged whole.
		cols = slices.Clone(tr.Also)
	}
	if len(cols) > 0 {
		ids = "list_concat(" + ids + ", [" + strings.Join(cols, ", ") + "])"
		in = "list_concat(" + in + ", regexp_extract_all(m, '" + logOtherID + "'), [request_id])"
	}
	const (
		near = "INTERVAL 16 MINUTE" // traceLogWindow
		// tells is followable.
		tells = "coalesce(length(request_id) BETWEEN 8 AND 256 AND regexp_matches(request_id, '[0-9]'), false)"
	)
	said := cwKind + " AS kind, " + cwPattern + " AS pattern, coalesce(function_name, log_group) AS logged_by"
	return fmt.Sprintf(`WITH failed AS (
  SELECT row_number() OVER () AS n, *
  FROM (
    SELECT time, {status} AS status, {path} AS path, CAST({client} AS VARCHAR) AS client, CAST(%[1]s AS VARCHAR) AS id,
           %[2]s AS ids
    FROM {t}
    WHERE {where}
      AND {status} %[3]s
    ORDER BY time DESC, id
    LIMIT %[4]d
  )
), ids AS ( -- each one's IDs, as log lines have them
  SELECT DISTINCT n, time AS asked, id
  FROM (SELECT n, time, unnest(ids) AS id FROM failed)
  WHERE length(id) >= 8 AND regexp_matches(id, '[0-9]')
), hours AS ( -- the hours of the logs with their lines
  SELECT DISTINCT time_bucket(INTERVAL 1 HOUR, unnest([time - %[5]s, time + %[5]s])) AS hour FROM failed
), l AS NOT MATERIALIZED (
  SELECT *
  FROM %[6]s
  WHERE time >= %[7]s AND time < %[8]s
    AND time_bucket(INTERVAL 1 HOUR, time) IN (SELECT hour FROM hours)
), named AS ( -- the lines that name one
  SELECT DISTINCT n, asked, e.time, request_id, log_group, log_stream, event_id
  FROM (
    SELECT time, request_id, log_group, log_stream, event_id, unnest(list_distinct(%[9]s)) AS id
    FROM (SELECT time, request_id, log_group, log_stream, event_id, left(message, 20000) AS m FROM l)
  ) e JOIN ids USING (id)
  WHERE e.time BETWEEN asked - %[5]s AND asked + %[5]s
), own AS ( -- every line with the same request ID as one of those
  SELECT n, l.*, count(*) FILTER (WHERE platform_event IN ('START', 'platform.start'))
           OVER (PARTITION BY n, request_id, log_group, log_stream ORDER BY time, event_id) AS attempt
  FROM l JOIN (SELECT DISTINCT n, asked, request_id FROM named WHERE %[10]s) USING (request_id)
  WHERE time BETWEEN asked - %[5]s AND asked + %[5]s
), runs AS ( -- a Lambda function's: what it wrote without an ID is about the request too
  SELECT n, log_group, log_stream, attempt, min(time) AS first, max(time) AS last
  FROM own
  GROUP BY ALL
  HAVING count(platform_event) > 0
), said AS (
  SELECT n, time, event_id, %[11]s
  FROM own
  UNION ALL
  SELECT n, time, event_id, %[11]s
  FROM l JOIN runs USING (log_group, log_stream)
  WHERE request_id IS NULL AND time BETWEEN first AND last
  UNION ALL
  SELECT n, time, event_id, %[11]s
  FROM l JOIN (SELECT DISTINCT n, time, log_group, log_stream, event_id FROM named WHERE NOT %[10]s) USING (time, log_group, log_stream, event_id)
), cause AS ( -- the first error
  SELECT DISTINCT ON (n) n, time, pattern, logged_by
  FROM said
  WHERE kind = 'error'
  ORDER BY n, time, event_id
), warned AS ( -- and the last warning before it
  SELECT n, arg_max(said.pattern, (said.time, said.event_id)) AS warning, arg_max(said.logged_by, (said.time, said.event_id)) AS logged_by
  FROM said LEFT JOIN cause USING (n)
  WHERE kind = 'warning' AND (cause.time IS NULL OR said.time <= cause.time)
  GROUP BY n
), r AS (
  SELECT failed.*, cause.pattern, warning, coalesce(cause.logged_by, warned.logged_by) AS logged_by,
         CASE WHEN cause.n IS NOT NULL THEN 'error' WHEN n IN (SELECT n FROM named) THEN 'no error' ELSE 'no line' END AS found
  FROM failed LEFT JOIN cause USING (n) LEFT JOIN warned USING (n)
), g AS (
  SELECT found, pattern, count(*) AS requests, round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS share,
         mode(warning ORDER BY warning) AS warning, mode(logged_by ORDER BY logged_by) AS logged_by, mode(status ORDER BY status) AS status, mode(path ORDER BY path) AS path, max(time) AS last_seen,
         arg_max({'id': id, 'time': time, 'client': client}, (time, id)) AS newest
  FROM r
  GROUP BY found, pattern
  QUALIFY row_number() OVER (PARTITION BY found ORDER BY count(*) DESC, pattern) <= 15
)
SELECT CASE found WHEN 'error' THEN pattern WHEN 'no error' THEN '(no error in the lines about them)' ELSE '(no log line names them)' END AS pattern,
       requests, share AS "share %%", coalesce(warning, '-') AS warning_before, coalesce(logged_by, '-') AS logged_by, status, path,
       strftime(last_seen, '%%b %%d %%H:%%M') AS last_seen,
       found, newest.time AS time, newest.client AS client_ip, newest.id AS %[12]s
FROM g
ORDER BY found <> 'error', found, requests DESC, pattern`,
		tr.ID, ids, failed, appErrorRequests, near, logs, tsLiteral(from.Add(-traceLogWindow)), tsLiteral(to.Add(traceLogWindow)), in, tells, said, tr.IDName)
}
