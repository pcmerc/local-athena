package logformat

import (
	"fmt"
	"regexp"
	"strings"
)

// The parts of userIdentity that Athena's cloudtrail_logs table types, as a
// DuckDB struct, so useridentity.arn works as it does there.
const cloudTrailIdentityType = `{"type":"VARCHAR","principalId":"VARCHAR","arn":"VARCHAR","accountId":"VARCHAR",` +
	`"invokedBy":"VARCHAR","accessKeyId":"VARCHAR","userName":"VARCHAR","onBehalfOf":{"userId":"VARCHAR","identityStoreArn":"VARCHAR"},` +
	`"sessionContext":{"attributes":{"mfaAuthenticated":"VARCHAR","creationDate":"VARCHAR"},` +
	`"sessionIssuer":{"type":"VARCHAR","principalId":"VARCHAR","arn":"VARCHAR","accountId":"VARCHAR","userName":"VARCHAR"},` +
	`"sourceIdentity":"VARCHAR","ec2RoleDelivery":"VARCHAR"}}`

const cloudTrailTLSType = `{"tlsVersion":"VARCHAR","cipherSuite":"VARCHAR","clientProvidedHostHeader":"VARCHAR"}`

// MaxCloudTrailFile is the largest CloudTrail file, uncompressed, that is
// read: each is one JSON document, and AWS writes them every few minutes,
// so even a busy account's are well under this.
const MaxCloudTrailFile = 256 << 20

// readOnlyName: calls by these names only read, for the odd event that
// does not say whether it is read-only.
const readOnlyName = `^(Describe|Get|List|Head|Lookup|Search|BatchGet|Query|Scan|Select|View|Preview|Estimate|Simulate|Test|Validate|Check|Download|Poll|Discover|Detect)`

// CloudTrail is AWS CloudTrail's log files: each one a JSON document whose
// Records are the events, one row each.
var CloudTrail = func() *Format {
	actor := `CASE
        WHEN ui.type = 'AssumedRole' THEN coalesce(NULLIF(regexp_extract(ui.arn, 'assumed-role/(.+)$', 1), ''), ui.sessionContext.sessionIssuer.userName, ui.principalId)
        WHEN ui.type = 'Root' THEN 'root'
        ELSE coalesce(ui.userName, ui.invokedBy, NULLIF(regexp_extract(ui.arn, '[^/:]+$'), ''), ui.principalId)
    END`
	cols := []col{
		{"eventversion", "e->>'eventVersion'", "Version of the event format"},
		{"useridentity", "ui", "Who made the call: type, principalid, arn, accountid, invokedby, accesskeyid, username, sessioncontext (struct)"},
		{"eventtime", "e->>'eventTime'", "When the call was made, as CloudTrail writes it (ISO 8601, UTC)"},
		{"time", "CAST(TRY_CAST(e->>'eventTime' AS TIMESTAMPTZ) AS TIMESTAMP)", "When the call was made (UTC)"},
		{"eventsource", "e->>'eventSource'", "The service called, such as ec2.amazonaws.com"},
		{"service", "regexp_replace(e->>'eventSource', '\\.amazonaws\\.com$', '')", "eventsource without .amazonaws.com: ec2, iam, elasticloadbalancing, ..."},
		{"eventname", "e->>'eventName'", "The API call, such as AuthorizeSecurityGroupIngress"},
		{"awsregion", "e->>'awsRegion'", "Region the call went to"},
		{"sourceipaddress", "e->>'sourceIPAddress'", "Where the call came from: an IP address, or a service such as ecs.amazonaws.com"},
		{"useragent", "e->>'userAgent'", "Client that made the call: console, CLI, SDK, or a service"},
		{"errorcode", "e->>'errorCode'", "Why the call failed, such as AccessDenied; NULL when it worked"},
		{"errormessage", "e->>'errorMessage'", "The failure's message"},
		{"requestparameters", "NULLIF(e->'requestParameters', 'null')", "The call's parameters (JSON): requestparameters->>'groupId'"},
		{"responseelements", "NULLIF(e->'responseElements', 'null')", "What the call returned, for calls that change things (JSON)"},
		{"additionaleventdata", "NULLIF(e->'additionalEventData', 'null')", "More about the event (JSON)"},
		{"requestid", "e->>'requestID'", "The service's request ID"},
		{"eventid", "e->>'eventID'", "CloudTrail's ID for the event"},
		{"readonly", "TRY_CAST(e->>'readOnly' AS BOOLEAN)", "Whether the call only reads"},
		{"resources", `json_transform(e->'resources', '[{"ARN":"VARCHAR","accountId":"VARCHAR","type":"VARCHAR"}]')`, "Resources the call was about (list of {arn, accountid, type})"},
		{"eventtype", "e->>'eventType'", "AwsApiCall, AwsServiceEvent, AwsConsoleSignIn, AwsConsoleAction, ..."},
		{"apiversion", "e->>'apiVersion'", "API version, for some services"},
		{"managementevent", "TRY_CAST(e->>'managementEvent' AS BOOLEAN)", "A management event (true) or a data event (false)"},
		{"recipientaccountid", "e->>'recipientAccountId'", "Account the event was logged for"},
		{"serviceeventdetails", "NULLIF(e->'serviceEventDetails', 'null')", "Details of a service event (JSON)"},
		{"sharedeventid", "e->>'sharedEventID'", "Links the copies of an event logged in several accounts"},
		{"vpcendpointid", "e->>'vpcEndpointId'", "VPC endpoint the call came through"},
		{"eventcategory", "e->>'eventCategory'", "Management, Data or Insight"},
		{"tlsdetails", "json_transform(e->'tlsDetails', " + SQLString(cloudTrailTLSType) + ")", "TLS of the call: tlsversion, ciphersuite, clientprovidedhostheader (struct)"},
		{"actor", actor, "Who made the call, in short: the user, the role and session, root, or the service"},
		{"day", "CAST(TRY_CAST(e->>'eventTime' AS TIMESTAMPTZ) AS DATE)", "Date of the call (UTC)"},
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH j AS MATERIALIZED (
    SELECT CASE WHEN json_valid(line) THEN json(line) END AS j, line, filename
    FROM %s
    WHERE trim(line) <> ''
)`, rel)
	}
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`, r AS MATERIALIZED (
    SELECT e, filename, json_transform(e->'userIdentity', %s) AS ui
    FROM (SELECT unnest(CAST(j->'Records' AS JSON[])) AS e, filename FROM j WHERE json_type(j->'Records') = 'ARRAY')
    WHERE e->>'eventName' IS NOT NULL
)
SELECT
    %s,
    %s AS source_file
FROM r
`, SQLString(cloudTrailIdentityType), selectList(cols), src)
	}
	f := &Format{
		Name:      "cloudtrail",
		Title:     "AWS CloudTrail",
		Table:     "cloudtrail_logs",
		Columns:   columnsOf(cols),
		MaxLine:   MaxCloudTrailFile,
		WholeFile: true,
		parse:     parse,
		unparsed: func(rel, src string) string {
			// A "line" is a whole document: what is kept of one is its start.
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, left(line, 65536) AS line
FROM j
WHERE j IS NULL OR json_type(j->'Records') IS DISTINCT FROM 'ARRAY'
`, src)
		},
		byName: func(b string) bool {
			// <account>_CloudTrail_<region>_<time>_<id>.json.gz, and the
			// Insights events beside them; digests are another thing.
			return strings.Contains(b, "_CloudTrail_") || strings.Contains(b, "_CloudTrail-Insight_")
		},
		byLines: anyLine(regexp.MustCompile(`^\s*\{\s*"Records"\s*:\s*\[\s*(\]|\{.*"eventVersion")`)),
		Samples: []Sample{
			{"Changes per service and call", `SELECT service, eventname, count(*) AS calls, count(DISTINCT actor) AS by_whom
FROM {table}
WHERE NOT coalesce(readonly, false) AND errorcode IS NULL
GROUP BY ALL
ORDER BY calls DESC
LIMIT 50;`},
			{"Security group changes", `SELECT time, actor, eventname, requestparameters->>'groupId' AS group_id,
       sourceipaddress, awsregion
FROM {table}
WHERE service = 'ec2' AND eventname LIKE '%SecurityGroup%'
  AND NOT coalesce(readonly, false) AND errorcode IS NULL
ORDER BY time DESC
LIMIT 100;`},
			{"Load balancer and target group changes", `SELECT time, actor, eventname,
       coalesce(requestparameters->>'targetGroupArn', requestparameters->>'loadBalancerArn',
                requestparameters->>'listenerArn', requestparameters->>'ruleArn') AS what
FROM {table}
WHERE service = 'elasticloadbalancing' AND NOT coalesce(readonly, false) AND errorcode IS NULL
ORDER BY time DESC
LIMIT 100;`},
			{"Denied calls", `SELECT actor, service, eventname, errorcode, count(*) AS calls, max(time) AS last
FROM {table}
WHERE errorcode IN ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation', 'Client.UnauthorizedOperation')
GROUP BY ALL
ORDER BY calls DESC
LIMIT 50;`},
			{"Console sign-ins", `SELECT time, actor, sourceipaddress, responseelements->>'ConsoleLogin' AS result,
       additionaleventdata->>'MFAUsed' AS mfa
FROM {table}
WHERE eventname = 'ConsoleLogin'
ORDER BY time DESC
LIMIT 100;`},
			{"Who did the most", `SELECT actor, useridentity.type AS type, count(*) AS calls,
       count(*) FILTER (WHERE NOT coalesce(readonly, false)) AS changes
FROM {table}
GROUP BY ALL
ORDER BY calls DESC
LIMIT 25;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("cloudtrail", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()

// ReadOnlyName is a regular expression for calls that only read, by name.
func ReadOnlyName() string { return readOnlyName }
