package engine

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/allowlist"
)

// Login abuse: password guessing from one client, and credential stuffing
// from many clients that share a user agent. A login attempt is a POST
// (where the format logs the method) to a login path; it failed when it
// was answered 401, 403 or 429. A form that answers a wrong password with
// a 200 or a redirect can't be told apart from one that let the user in,
// so only those three count as failures.

const (
	minLoginFails     = 10  // failed logins from one client, and...
	minLoginFailShare = 0.5 // ...at least this share of its attempts
	minStuffClients   = 10  // clients sharing a user agent that failed...
	minStuffFails     = 30  // ...this many times in all,
	minStuffShare     = 0.8 // ...this share of their attempts

	// MaxLoginPaths is how many --login-paths may be given, and
	// maxLoginPath how long each may be.
	MaxLoginPaths = 50
	maxLoginPath  = 200
)

// loginPathRe matches the paths, lower-cased, a login is usually sent to,
// by their last part: /login, /api/v1/sign-in, /users/sign_in, /session,
// /oauth/token, /wp-login.php, …
const loginPathRe = `/(log-?in|log_in|sign-?in|sign_in|log-?on|authenticate|auth|session|sessions|token|wp-login\.php|j_security_check)/?$`

// loginFailed is SQL for a login attempt's answer that says it failed.
const loginFailed = "IN (401, 403, 429)"

// ParseLoginPaths reads --login-paths: comma-separated paths, each one
// exact (/api/v2/authenticate) or ending in * for every path under it
// (/account/*). They add to the paths found by their look.
func ParseLoginPaths(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		switch {
		case !strings.HasPrefix(p, "/"):
			return nil, fmt.Errorf("login path %q: start it with /", p)
		case len(p) > maxLoginPath:
			return nil, fmt.Errorf("login path %.40q…: at most %d characters", p, maxLoginPath)
		case strings.Contains(strings.TrimSuffix(p, "*"), "*"):
			return nil, fmt.Errorf("login path %q: a * may only end it, for every path under it", p)
		case strings.ContainsAny(p, "?#"):
			return nil, fmt.Errorf("login path %q: give the path alone, without a query", p)
		}
		for _, r := range p {
			if unicode.IsSpace(r) || !unicode.IsPrint(r) {
				return nil, fmt.Errorf("login path %q: no spaces or control characters", p)
			}
		}
		out = append(out, p)
	}
	if len(out) > MaxLoginPaths {
		return nil, fmt.Errorf("at most %d login paths", MaxLoginPaths)
	}
	return out, nil
}

// loginSQL is SQL, with the dashboard's {raw_path} placeholder, true for a
// request that is a login attempt in t's logs.
func (e *Engine) loginSQL(t *tableSet) string {
	raw := "split_part(CAST({raw_path} AS VARCHAR), '?', 1)"
	or := []string{"regexp_matches(lower(" + raw + "), " + alb.SQLString(loginPathRe) + ")"}
	for _, p := range e.opts.LoginPaths {
		// In hex, so nothing in a path given reads as SQL or a placeholder.
		if under, ok := strings.CutSuffix(p, "*"); ok {
			or = append(or, "starts_with("+raw+", "+sqlText(under)+")")
		} else {
			or = append(or, raw+" = "+sqlText(p))
		}
	}
	cond := "(" + strings.Join(or, " OR ") + ")"
	if tr := t.format.Trace; tr != nil && tr.Method != "" {
		cond = "upper(CAST(" + tr.Method + " AS VARCHAR)) = 'POST' AND " + cond
	}
	return "(" + cond + ")"
}

// loginsSQL is the login abuse panel's query, over the attempts login
// (loginSQL) finds: each client that failed often, and each user agent
// many clients failed with. Each row names its own filter (filter_key,
// value). The requests allow covers are left out; nil leaves none out.
func loginsSQL(login string, allow *allowlist.List) string {
	with, join, not := "WITH ", "", ""
	if allow != nil {
		cte, j, row := allowSQL(allow)
		if cte != "" {
			with += cte + ",\n"
		}
		join, not = j, "\n    AND NOT "+row
	}
	return with + fmt.Sprintf(`att AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS client, coalesce(CAST({ua} AS VARCHAR), '') AS ua, {status} AS status, time
  FROM {t}`+join+`
  WHERE {where}
    AND `+login+not+`
),
per AS (
  SELECT client, ua, count(*) AS n,
         count(*) FILTER (WHERE status %[1]s) AS failed,
         count(*) FILTER (WHERE status BETWEEN 200 AND 299) AS ok,
         max(time) AS last
  FROM att
  GROUP BY client, ua
),
one AS (
  SELECT 'client_ip' AS filter_key, client AS value, 'one client' AS kind, 1 AS clients,
         sum(n) AS attempts, sum(failed) AS failed, sum(ok) AS ok, max(last) AS last_seen
  FROM per
  GROUP BY client
  HAVING sum(failed) >= %[2]d AND sum(failed) >= %[3]g * sum(n)
),
many AS (
  SELECT 'user_agent' AS filter_key, ua AS value, 'many clients, one user agent' AS kind, count(DISTINCT client) AS clients,
         sum(n) AS attempts, sum(failed) AS failed, sum(ok) AS ok, max(last) AS last_seen
  FROM per
  GROUP BY ua
  HAVING count(DISTINCT client) FILTER (WHERE failed > 0) >= %[4]d AND sum(failed) >= %[5]d AND sum(failed) >= %[6]g * sum(n)
)
SELECT filter_key, value, kind, clients, attempts, failed,
       CAST(round(100.0 * failed / attempts) AS INTEGER) AS "failed %%", ok AS "2xx", last_seen
FROM (SELECT * FROM one UNION ALL SELECT * FROM many)
ORDER BY (ok > 0) DESC, failed DESC, value
LIMIT 15`, loginFailed, minLoginFails, minLoginFailShare, minStuffClients, minStuffFails, minStuffShare)
}

// loginCountsSQL are two counts, of login attempts and of the failed ones,
// for a select list over t's rows (no placeholders left).
func (e *Engine) loginCountsSQL(t *tableSet) string {
	l := strings.ReplaceAll(e.loginSQL(t), "{raw_path}", t.format.Dash.Path)
	return "count(*) FILTER (WHERE " + l + "), count(*) FILTER (WHERE " + l + " AND (" + t.format.Dash.Status + ") " + loginFailed + ")"
}
