package engine

import (
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of AWS CloudTrail logs: the API calls made in an account, by
// how each went and who made it.

// trailOutcome is how a call went: denied, it wasn't allowed (or a console
// sign-in failed); failed, it met any other error; change, it worked and
// changed something; read, it worked and only read, or signed in.
var trailOutcome = `(CASE WHEN regexp_matches(errorcode, '(?i)AccessDenied|Unauthorized|NotAuthorized|AuthorizationError|AuthFailure|Forbidden')
      OR ` + trailSignIn + ` = 'Failure' THEN 'denied'
    WHEN errorcode IS NOT NULL THEN 'failed'
    WHEN eventtype IS DISTINCT FROM 'AwsConsoleSignIn'
      AND NOT coalesce(readonly, regexp_matches(eventname, ` + alb.SQLString(logformat.ReadOnlyName()) + `)) THEN 'change'
    ELSE 'read' END)`

const (
	// trailSignIn is a console sign-in's result, Success or Failure; NULL
	// for any other call.
	trailSignIn = `(CASE WHEN eventname = 'ConsoleLogin' THEN responseelements->>'ConsoleLogin' END)`
	// trailRoot: the account's root user made the call itself. AWS services
	// act as root at times (invokedBy), and log events of their own.
	trailRoot = `coalesce(useridentity.type = 'Root' AND useridentity.invokedby IS NULL AND eventtype IS DISTINCT FROM 'AwsServiceEvent', false)`
	// trailNoMFA: an IAM user or root signed in to the console without MFA.
	// Someone who came through single sign-on is left out: their MFA is the
	// identity provider's, which CloudTrail can't see.
	trailNoMFA = `coalesce(` + trailSignIn + ` = 'Success' AND additionaleventdata->>'MFAUsed' = 'No' AND useridentity.type IN ('IAMUser', 'Root'), false)`
)

// trailFindings are the calls worth a look whatever else happened, the most
// serious first: those that worked and hide tracks, open the account up or
// hand out access. A call is under the first that fits.
var trailFindings = []struct{ name, cond string }{
	{"root user", trailRoot},
	{"logging or detection turned off", trailCalls("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteEventDataStore",
		"DeleteFlowLogs", "DeleteDetector", "UpdateDetector", "StopConfigurationRecorder", "DeleteConfigurationRecorder",
		"DeleteDeliveryChannel", "DisableSecurityHub")},
	{"security group open to everyone", `(eventname IN ('AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules') AND errorcode IS NULL
      AND regexp_matches(CAST(requestparameters AS VARCHAR), '"(0\.0\.0\.0/0|::/0)"'))`},
	{"console sign-in without MFA", trailNoMFA},
	{"credentials or MFA changed", trailCalls("CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
		"DeactivateMFADevice", "DeleteVirtualMFADevice")},
	{"permissions changed", trailCalls("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy",
		"PutGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "UpdateAssumeRolePolicy", "AddUserToGroup",
		"DeleteUserPermissionsBoundary", "DeleteRolePermissionsBoundary")},
	{"bucket access changed", trailCalls("PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock",
		"DeleteBucketPublicAccessBlock", "PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock")},
	{"encryption key disabled", trailCalls("DisableKey", "ScheduleKeyDeletion")},
	{"console sign-in failed", `coalesce(` + trailSignIn + ` = 'Failure', false)`},
}

// trailCalls is the condition for a call by one of names that worked.
func trailCalls(names ...string) string {
	return "(eventname IN ('" + strings.Join(names, "', '") + "') AND errorcode IS NULL)"
}

// trailFinding is the finding a call is under, or NULL; trailRank its place
// in the list.
var trailFinding, trailRank = func() (string, string) {
	var f, r strings.Builder
	f.WriteString("(CASE")
	r.WriteString("(CASE finding")
	for i, x := range trailFindings {
		f.WriteString("\n    WHEN " + x.cond + " THEN '" + x.name + "'")
		r.WriteString(" WHEN '" + x.name + "' THEN " + string(rune('1'+i)))
	}
	f.WriteString(" END)")
	r.WriteString(" END)")
	return f.String(), r.String()
}()

// trailResource is what a call was about. A user it was about goes in a
// column of its own, trailOnUser, so that redaction knows it for one.
var trailResource = strings.Replace(changeTarget, "    requestparameters->>'userName',", "    requestparameters->>'bucketName', requestparameters->>'keyId',", 1)

const trailOnUser = `requestparameters->>'userName'`

// The CloudTrail board's queries.
var trailQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS calls,
  count(*) FILTER (WHERE {cur} AND {trail_outcome} = 'change') AS changes,
  count(*) FILTER (WHERE {cur} AND {trail_outcome} = 'denied') AS denied,
  count(*) FILTER (WHERE {cur} AND {trail_outcome} = 'failed') AS failed,
  count(DISTINCT actor) FILTER (WHERE {cur}) AS actors,
  count(DISTINCT actor) FILTER (WHERE {cur} AND {trail_outcome} = 'change') AS changers,
  count(DISTINCT actor) FILTER (WHERE {cur} AND {trail_outcome} = 'denied') AS denied_actors,
  count(DISTINCT service) FILTER (WHERE {cur}) AS services,
  count(*) FILTER (WHERE {cur} AND {trail_root}) AS root,
  count(*) FILTER (WHERE {cur} AND {trail_signin} IS NOT NULL) AS signins,
  count(*) FILTER (WHERE {cur} AND {trail_signin} = 'Failure') AS failed_signins,
  count(*) FILTER (WHERE {cur} AND {trail_nomfa}) AS nomfa_signins,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_calls,
  count(*) FILTER (WHERE NOT ({cur}) AND {trail_outcome} = 'change') AS prev_changes,
  count(*) FILTER (WHERE NOT ({cur}) AND {trail_outcome} = 'denied') AS prev_denied,
  count(*) FILTER (WHERE NOT ({cur}) AND {trail_outcome} = 'failed') AS prev_failed,
  count(*) FILTER (WHERE NOT ({cur}) AND {trail_root}) AS prev_root,
  count(*) FILTER (WHERE NOT ({cur}) AND {trail_signin} IS NOT NULL) AS prev_signins
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS calls,
         count(*) FILTER (WHERE {trail_outcome} = 'read') AS reads,
         count(*) FILTER (WHERE {trail_outcome} = 'change') AS changes,
         count(*) FILTER (WHERE {trail_outcome} = 'denied') AS denied,
         count(*) FILTER (WHERE {trail_outcome} = 'failed') AS failed,
         count(DISTINCT actor) FILTER (WHERE {trail_outcome} = 'denied') AS denied_actors
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(calls, 0) AS calls, coalesce(reads, 0) AS reads, coalesce(changes, 0) AS changes,
       coalesce(denied, 0) AS denied, coalesce(failed, 0) AS failed, coalesce(denied_actors, 0) AS denied_actors
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	"findings": `WITH f AS (
  SELECT {trail_finding} AS finding, eventname AS event, actor, sourceipaddress, time,
         {trail_resource} AS resource, {trail_on_user} AS on_user
  FROM {t}
  WHERE {where}
)
SELECT finding, event, actor, count(*) AS calls,
       mode(resource ORDER BY resource) AS resource, mode(on_user ORDER BY on_user) AS on_user,
       mode(sourceipaddress ORDER BY sourceipaddress) AS top_source,
       strftime(min(time), '%b %d %H:%M') AS first_seen,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM f
WHERE finding IS NOT NULL
GROUP BY finding, event, actor
ORDER BY {trail_rank}, calls DESC, event, actor
LIMIT 25`,

	"changes": `SELECT eventname AS event, service, actor, count(*) AS calls,
       count(DISTINCT {trail_resource}) AS resources,
       mode({trail_resource} ORDER BY {trail_resource}) AS resource,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND {trail_outcome} = 'change'
GROUP BY ALL
ORDER BY calls DESC, event, actor
LIMIT 20`,

	"denied": `SELECT actor, service, eventname AS event, coalesce(errorcode, 'sign-in failed') AS error,
       count(*) AS calls, mode(sourceipaddress ORDER BY sourceipaddress) AS top_source,
       strftime(min(time), '%b %d %H:%M') AS first_seen,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND {trail_outcome} = 'denied'
GROUP BY ALL
ORDER BY calls DESC, actor, event
LIMIT 15`,

	"actors": `SELECT actor, min(useridentity.type) AS type, count(*) AS calls,
       count(*) FILTER (WHERE {trail_outcome} = 'change') AS changes,
       count(*) FILTER (WHERE {trail_outcome} = 'denied') AS denied,
       count(*) FILTER (WHERE {trail_outcome} = 'failed') AS failed,
       count(DISTINCT service) AS services,
       count(DISTINCT sourceipaddress) AS sources,
       mode(service || ':' || eventname ORDER BY service || ':' || eventname) AS top_call,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND actor IS NOT NULL
GROUP BY actor
ORDER BY changes DESC, denied DESC, calls DESC, actor
LIMIT 15`,

	"errors": `SELECT errorcode AS error, count(*) AS calls, count(DISTINCT actor) AS actors,
       mode(service || ':' || eventname ORDER BY service || ':' || eventname) AS top_call,
       mode(actor ORDER BY actor) AS top_actor
FROM {t}
WHERE {where} AND errorcode IS NOT NULL
GROUP BY errorcode
ORDER BY calls DESC, error
LIMIT 15`,

	"services": `SELECT service, count(*) AS calls,
       count(*) FILTER (WHERE {trail_outcome} = 'change') AS changes,
       count(*) FILTER (WHERE {trail_outcome} IN ('denied', 'failed')) AS failed,
       count(DISTINCT actor) AS actors
FROM {t}
WHERE {where} AND service IS NOT NULL
GROUP BY service
ORDER BY calls DESC, service
LIMIT 15`,

	"events": `SELECT eventname AS event, service, count(*) AS calls,
       count(*) FILTER (WHERE {trail_outcome} IN ('denied', 'failed')) AS failed,
       count(DISTINCT actor) AS actors
FROM {t}
WHERE {where}
GROUP BY ALL
ORDER BY calls DESC, event, service
LIMIT 15`,

	"sources": `SELECT sourceipaddress AS client_ip, count(*) AS calls,
       count(*) FILTER (WHERE {trail_outcome} = 'change') AS changes,
       count(*) FILTER (WHERE {trail_outcome} = 'denied') AS denied,
       count(DISTINCT actor) AS actors,
       mode(actor ORDER BY actor) AS top_actor,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND sourceipaddress IS NOT NULL
GROUP BY 1
ORDER BY denied DESC, changes DESC, calls DESC, client_ip
LIMIT 15`,

	"outcomes": `SELECT {trail_outcome} AS action, count(*) AS calls,
       round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS "share %",
       count(DISTINCT actor) AS actors
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY calls DESC, action`,

	"regions": `SELECT awsregion AS region, count(*) AS calls,
       count(*) FILTER (WHERE {trail_outcome} = 'change') AS changes,
       count(*) FILTER (WHERE {trail_outcome} IN ('denied', 'failed')) AS failed,
       count(DISTINCT actor) AS actors
FROM {t}
WHERE {where} AND awsregion IS NOT NULL
GROUP BY 1
ORDER BY calls DESC, region
LIMIT 15`,

	"requests": `SELECT time, {trail_outcome} AS outcome, actor, service, eventname AS event, errorcode AS error,
       {trail_resource} AS resource, {trail_on_user} AS on_user,
       sourceipaddress AS client_ip, awsregion AS region
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, actor, service, event, resource, client_ip
LIMIT 50`,
}

func init() {
	boards["cloudtrail"] = &boardSpec{
		kind:   "cloudtrail",
		client: "sourceipaddress",
		group:  "recipientaccountid",
		labels: logformat.DashLabels{Group: "Account", GroupAll: "All accounts"},
		filters: map[string]string{
			"action":  trailOutcome, // read, change, denied or failed
			"service": "service",
			"event":   "eventname",
			"actor":   "actor",
			"region":  "awsregion",
			"error":   "errorcode",
		},
	}
	boardQueries["cloudtrail"] = trailQueries
	boardLatest["cloudtrail"] = "(" + trailOutcome + " <> 'read' OR eventname = 'ConsoleLogin')"
	boardBad["cloudtrail"] = boardMeasure{trailOutcome + " IN ('denied', 'failed')", "failed or denied", "calls"}
	boardDims["cloudtrail"] = []changeDim{
		{key: "action", label: "Outcome", expr: trailOutcome, trivial: true},
		{key: "error", label: "Error", expr: "errorcode"},
		{key: "event", label: "Call", expr: "eventname", rates: true},
		{key: "service", label: "Service", expr: "service", rates: true},
		{key: "actor", label: "Who", expr: "actor", rates: true},
		{key: "client_ip", label: "From", expr: "sourceipaddress", rates: true},
		{key: "region", label: "Region", expr: "awsregion", rates: true},
		{key: "group", label: "Account", expr: "{group}", rates: true},
	}
	// Calls AWS services make come from a name, not an address.
	boardGeoQueries["cloudtrail"] = map[string]string{
		"countries": `SELECT coalesce(geo_country(src), '-') AS country, sum(n) AS calls, sum(c) AS changes, sum(d) AS denied,
       count(*) AS sources
FROM (
  SELECT sourceipaddress AS src, count(*) AS n, count(*) FILTER (WHERE {trail_outcome} = 'change') AS c,
         count(*) FILTER (WHERE {trail_outcome} = 'denied') AS d
  FROM {t}
  WHERE {where} AND regexp_matches(sourceipaddress, '^[0-9a-fA-F.:]+$')
  GROUP BY 1
)
GROUP BY 1
ORDER BY calls DESC, country
LIMIT 15`,
	}
}
