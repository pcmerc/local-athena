package logformat

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// GuardDuty is Amazon GuardDuty's findings, as it exports them to S3: a
// JSON object per line, each the state of a finding when it was new or was
// updated. One that goes on is there again and again, under the same id
// with a higher count. EventBridge's events hold the same object under
// detail, and are read too (Firehose, or a log group they are sent to).
var GuardDuty = func() *Format {
	// A finding is read once for all its values: v is one of them, as text.
	var read []string
	v := func(path string) string {
		i := slices.Index(read, path)
		if i < 0 {
			i, read = len(read), append(read, path)
		}
		return fmt.Sprintf("x[%d]", i+1)
	}
	// at is a value under one of paths, the first that is there: of any
	// kind of action, resource, ...
	at := func(paths ...string) string {
		out := make([]string, len(paths))
		for i, p := range paths {
			out[i] = "NULLIF(" + v(p) + ", '')"
		}
		if len(out) == 1 {
			return out[0]
		}
		return "coalesce(" + strings.Join(out, ", ") + ")"
	}
	time := func(paths ...string) string {
		return "CAST(TRY_CAST(" + at(paths...) + " AS TIMESTAMPTZ) AS TIMESTAMP)"
	}
	const (
		act   = "service.action."
		probe = act + "portProbeAction.portProbeDetails"
		seq   = "service.detection.sequence."
	)
	// The other end of what happened, in each kind of action.
	remote := func(what string) []string {
		var out []string
		for _, a := range []string{act + "networkConnectionAction", probe + "[0]", act + "awsApiCallAction", act + "kubernetesApiCallAction", act + "rdsLoginAttemptAction"} {
			out = append(out, a+".remoteIpDetails."+what)
		}
		return out
	}
	// Every address at the other end, in the order they are given: a port
	// probe and an attack sequence have several.
	var ips []string
	for _, p := range append(append(remote("ipAddressV4"), remote("ipAddressV6")...),
		probe+"[*].remoteIpDetails.ipAddressV4", probe+"[*].remoteIpDetails.ipAddressV6",
		act+"kubernetesApiCallAction.sourceIPs[*]", act+"kubernetesApiCallAction.sourceIps[*]", seq+"endpoints[*].ip") {
		if strings.Contains(p, "[*]") {
			ips = append(ips, "coalesce(json_extract_string(g, "+SQLString("$."+p)+"), [])")
		} else {
			ips = append(ips, "["+v(p)+"]")
		}
	}
	user := at("resource.accessKeyDetails.userName")
	actor := `CASE ` + at("resource.accessKeyDetails.userType") + `
        WHEN 'Root' THEN 'root'
        WHEN 'AssumedRole' THEN NULLIF(concat_ws('/', ` + user + `, NULLIF(regexp_extract(` + at("resource.accessKeyDetails.principalId") + `, ':(.+)$', 1), '')), '')
        ELSE ` + at("resource.accessKeyDetails.userName", "resource.accessKeyDetails.principalId", "resource.kubernetesDetails.kubernetesUserDetails.username",
		"resource.rdsDbUserDetails.user", seq+"actors[0].user.name") + `
    END`
	severity := "TRY_CAST(" + v("severity") + " AS DOUBLE)"
	updated := time("updatedAt", "service.eventLastSeen")
	cols := []col{
		{"schemaversion", v("schemaVersion"), "Version of the finding format"},
		{"accountid", v("accountId"), "Account the finding is about"},
		{"region", v("region"), "Region it was found in"},
		{"partition", v("partition"), "aws, aws-cn or aws-us-gov"},
		{"id", v("id"), "The finding's ID: the same in each of its updates"},
		{"arn", v("arn"), "The finding's ARN"},
		{"type", v("type"), "What was found, such as UnauthorizedAccess:EC2/SSHBruteForce"},
		{"resource", "NULLIF(g->'resource', 'null')", "The AWS resource it is about (JSON): resource->>'$.instanceDetails.instanceId'"},
		{"service", "NULLIF(g->'service', 'null')", "What happened (JSON): service->>'$.action.actionType'"},
		{"severity", severity, "How serious it is, 1.0 to 10.0"},
		{"createdat", v("createdAt"), "When the finding was made, as GuardDuty writes it (ISO 8601, UTC)"},
		{"updatedat", v("updatedAt"), "When it was last updated, as GuardDuty writes it"},
		{"title", v("title"), "The finding's title"},
		{"description", v("description"), "The finding in a sentence or two"},
		{"time", updated, "When the finding was made, or updated to what this row says (UTC)"},
		{"created", time("createdAt"), "When the finding was made (UTC)"},
		{"first_seen", time("service.eventFirstSeen"), "When what it is about was first seen (UTC)"},
		{"last_seen", time("service.eventLastSeen"), "When it was last seen (UTC)"},
		{"severity_level", "CASE WHEN " + severity + " >= 9 THEN 'critical' WHEN " + severity + " >= 7 THEN 'high' WHEN " + severity + " >= 4 THEN 'medium' WHEN " + severity + " IS NOT NULL THEN 'low' END",
			"severity in a word, as AWS has it: critical (9 and up), high (7), medium (4) or low"},
		{"events", "TRY_CAST(" + v("service.count") + " AS BIGINT)", "How often it was seen up to this update (service.count)"},
		{"archived", "TRY_CAST(" + v("service.archived") + " AS BOOLEAN)", "Whether it is archived"},
		{"sample", "coalesce(TRY_CAST(" + v("service.additionalInfo.sample") + " AS BOOLEAN), starts_with(" + v("title") + ", '[SAMPLE]'), false)", "Whether it is one of the samples GuardDuty makes to try things with"},
		{"action_type", at(act + "actionType"), "What kind of thing happened: NETWORK_CONNECTION, PORT_PROBE, AWS_API_CALL, DNS_REQUEST, KUBERNETES_API_CALL, RDS_LOGIN_ATTEMPT, ..."},
		{"resource_role", at("service.resourceRole"), "TARGET: it was done to your resource; ACTOR: your resource did it"},
		{"resource_type", at("resource.resourceType"), "Kind of resource: Instance, AccessKey, S3Bucket, EKSCluster, Lambda, RDSDBInstance, ..."},
		{"resource_id", at("resource.instanceDetails.instanceId", "resource.s3BucketDetails[0].name", "resource.lambdaDetails.functionName",
			"resource.rdsDbInstanceDetails.dbInstanceIdentifier", "resource.rdsLimitlessDbDetails.dbShardGroupIdentifier",
			"resource.ecsClusterDetails.name", "resource.eksClusterDetails.name", "resource.containerDetails.name", seq+"resources[0].name"),
			"The resource: an instance's ID, or the name of a bucket, function, database or cluster (NULL for an access key)"},
		{"object_key", at("resource.s3BucketDetails[0].s3ObjectDetails[0].key"), "Key of the S3 object it is about, for a malicious file"},
		{"actor", actor, "Who made the call, in short: the user, the role and session, or root; for a cluster or a database, its user"},
		{"access_key", at("resource.accessKeyDetails.accessKeyId"), "The access key used"},
		{"remote_ip", "ips[1]", "Address at the other end; the first of remote_ips"},
		{"remote_ips", "ips", "Every address at the other end (list)"},
		{"remote_port", "TRY_CAST(" + at(act+"networkConnectionAction.remotePortDetails.port") + " AS INTEGER)", "Port at the other end"},
		{"remote_country", at(append(remote("country.countryName"), seq+"endpoints[0].location.country")...), "Country of remote_ip, as GuardDuty has it"},
		{"remote_org", at(append(remote("organization.asnOrg"), append(remote("organization.org"), seq+"endpoints[0].autonomousSystem.name")...)...), "Network remote_ip is in, as GuardDuty has it"},
		{"local_ip", at(act+"networkConnectionAction.localIpDetails.ipAddressV4", act+"networkConnectionAction.localIpDetails.ipAddressV6",
			probe+"[0].localIpDetails.ipAddressV4", probe+"[0].localIpDetails.ipAddressV6", "resource.instanceDetails.networkInterfaces[0].privateIpAddress"), "Your resource's own address"},
		{"local_port", "TRY_CAST(" + at(act+"networkConnectionAction.localPortDetails.port", probe+"[0].localPortDetails.port") + " AS INTEGER)", "Port on your side"},
		{"direction", at(act + "networkConnectionAction.connectionDirection"), "INBOUND or OUTBOUND, for a connection"},
		{"protocol", at(act+"networkConnectionAction.protocol", act+"dnsRequestAction.protocol"), "TCP, UDP, ..."},
		{"blocked", "TRY_CAST(" + at(act+"networkConnectionAction.blocked", act+"portProbeAction.blocked", act+"dnsRequestAction.blocked") + " AS BOOLEAN)", "Whether a security group or network ACL blocked it"},
		{"domain", at(act+"dnsRequestAction.domain", act+"awsApiCallAction.domainDetails.domain", seq+"endpoints[0].domain"), "Domain looked up, or the call came from"},
		{"api", at(act + "awsApiCallAction.api"), "AWS API call, such as ListBuckets"},
		{"api_service", at(act + "awsApiCallAction.serviceName"), "The service called, such as s3.amazonaws.com"},
		{"errorcode", at(act + "awsApiCallAction.errorCode"), "Why the call failed; NULL when it worked"},
		{"request_uri", at(act + "kubernetesApiCallAction.requestUri"), "Kubernetes API call's path"},
		{"user_agent", at(act+"awsApiCallAction.userAgent", act+"kubernetesApiCallAction.userAgent"), "Client that made the call"},
		{"threat_lists", "NULLIF(array_to_string(list_distinct(json_extract_string(g, '$.service.evidence.threatIntelligenceDetails[*].threatListName')), ', '), '')", "Threat lists the other end is on"},
		{"feature", at("service.featureName"), "GuardDuty feature that found it"},
		{"detector_id", at("service.detectorId"), "GuardDuty detector"},
		{"day", "CAST(" + updated + " AS DATE)", "Date of the row (UTC)"},
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH j AS MATERIALIZED (
    SELECT CASE WHEN json_valid(line) THEN json(line) END AS j, line, filename
    FROM %s
    WHERE trim(line) <> ''
), f AS (
    SELECT CASE WHEN j->'detail'->>'schemaVersion' IS NOT NULL THEN j->'detail' ELSE j END AS g, line, filename
    FROM j
)`, rel)
	}
	isOne := func(value func(string) string) string {
		return value("id") + " IS NOT NULL AND " + value("type") + " IS NOT NULL AND " + value("severity") + " IS NOT NULL AND " +
			"TRY_CAST(coalesce(" + value("updatedAt") + ", " + value("service.eventLastSeen") + ") AS TIMESTAMPTZ) IS NOT NULL"
	}
	ok := isOne(v)
	alone := isOne(func(path string) string { return "(g->>" + SQLString("$."+path) + ")" })
	paths := make([]string, len(read))
	for i, p := range read {
		paths[i] = SQLString("$." + p)
	}
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`, e AS (
    SELECT g, filename, json_extract_string(g, [%s]) AS x
    FROM f
), r AS (
    SELECT g, x, filename, list_filter(l, lambda ip, i: ip <> '' AND list_position(l, ip) = i) AS ips
    FROM (SELECT g, x, filename, flatten([%s]) AS l FROM e WHERE %s)
)
SELECT
    %s,
    %s AS source_file
FROM r
`, strings.Join(paths, ", "), strings.Join(ips, ", "), ok, selectList(cols), src)
	}
	version := regexp.MustCompile(`^\s*\{.*"schemaVersion"\s*:`)
	arn := regexp.MustCompile(`"arn"\s*:\s*"arn:aws[a-z-]*:guardduty:`)
	f := &Format{
		Name:    "guardduty",
		Title:   "Amazon GuardDuty findings",
		Table:   "guardduty_findings",
		Columns: columnsOf(cols),
		parse:   parse,
		unparsed: func(rel, src string) string {
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM f
WHERE g IS NULL OR NOT coalesce(%s, false)
`, src, alone)
		},
		// AWS names the files by a UUID alone: only the lines tell.
		byLines: func(lines []string) bool {
			for _, l := range lines {
				if version.MatchString(l) && arn.MatchString(l) {
					return !CloudTrail.byLines(lines)
				}
			}
			return false
		},
		Samples: []Sample{
			{"Findings, the most serious first", `SELECT severity_level, type, title, resource_type, resource_id, actor, remote_ip,
       events, first_seen, last_seen
FROM {table}
QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1
ORDER BY severity DESC, last_seen DESC
LIMIT 100;`},
			{"Findings per day and severity", `SELECT day, severity_level, count(DISTINCT id) AS findings
FROM {table}
GROUP BY ALL
ORDER BY day, severity_level;`},
			{"Kinds of finding", `SELECT type, max(severity) AS severity, count(DISTINCT id) AS findings,
       count(DISTINCT coalesce(resource_id, actor)) AS resources, max(last_seen) AS last
FROM {table}
GROUP BY type
ORDER BY severity DESC, findings DESC;`},
			{"Addresses in findings", `SELECT ip, count(DISTINCT id) AS findings, max(severity) AS severity,
       any_value(remote_country) AS country, any_value(remote_org) AS network,
       list(DISTINCT type) AS types
FROM (SELECT unnest(remote_ips) AS ip, * FROM {table})
GROUP BY ip
ORDER BY severity DESC, findings DESC
LIMIT 50;`},
			{"Resources with the most findings", `SELECT resource_type, coalesce(resource_id, actor) AS resource,
       count(DISTINCT id) AS findings, max(severity) AS severity, list(DISTINCT type) AS types
FROM {table}
GROUP BY ALL
ORDER BY severity DESC, findings DESC
LIMIT 50;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("guardduty", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()
