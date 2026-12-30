package logformat

import (
	"fmt"
	"regexp"
	"strings"
)

// MaxSecurityHubFile is the largest JSON document of Security Hub's
// findings that is read: what aws securityhub get-findings prints is one.
// An export, or a file of events, has a small one for each finding.
const MaxSecurityHubFile = 256 << 20

// The kinds of finding, in the kind column.
const (
	HubThreat        = "threat"
	HubSensitive     = "sensitive data"
	HubExposure      = "exposure"
	HubVulnerability = "vulnerability"
	HubPosture       = "posture"
	HubOther         = "other"
)

// HubKinds are all of them.
var HubKinds = []string{HubThreat, HubSensitive, HubExposure, HubVulnerability, HubPosture, HubOther}

// SecurityHub is AWS Security Hub's findings: its own checks, and what
// GuardDuty, Macie, Inspector and others send it. There are two Security
// Hubs, each with a format of its own, and this reads both: Security Hub
// writes OCSF, and Security Hub CSPM, the older one, ASFF. A finding comes
// alone (a line of an export to S3), in an EventBridge event (which
// Firehose writes to S3, or CloudWatch Logs keeps), or among others in
// what aws securityhub get-findings or get-findings-v2 prints. It comes
// again, under the same id, each time it changes.
var SecurityHub = func() *Format {
	var read jsonPaths
	v, at := read.value, read.first
	num := func(paths ...string) string { return "TRY_CAST(" + at(paths...) + " AS BIGINT)" }
	// OCSF has each time in words with _dt after its name, and without it in
	// milliseconds, which an export may have alone.
	time := func(paths ...string) string {
		return "CAST(TRY_CAST(" + at(paths...) + " AS TIMESTAMPTZ) AS TIMESTAMP)"
	}
	ms := func(path string) string { return "make_timestamp_ms(" + num(path) + ")" }
	// all is every value at the paths: a list, with a * in one or not.
	all := func(paths ...string) string {
		out := make([]string, len(paths))
		for i, p := range paths {
			if strings.Contains(p, "[*]") {
				out[i] = "coalesce(json_extract_string(g, " + SQLString("$."+p) + "), [])"
			} else {
				out[i] = "[" + v(p) + "]"
			}
		}
		if len(out) == 1 {
			return out[0]
		}
		return "list_concat(" + strings.Join(out, ", ") + ")"
	}
	distinct := func(list string) string {
		return "list_filter(" + list + ", lambda one, i: one <> '' AND list_position(" + list + ", one) = i)"
	}
	// fields are the values of ProductFields whose name ends so: GuardDuty
	// puts there what ASFF has no place for, under the path it has in
	// GuardDuty's own format.
	fields := func(end string) string {
		return "list_transform(list_filter(pf, lambda e: regexp_matches(e.key, " + SQLString(end+"$") + ")), lambda e: e.value)"
	}
	field := func(end string) string { return "NULLIF(" + fields(end) + "[1], '')" }

	const (
		act = "Action."
		net = act + "NetworkConnectionAction."
		api = act + "AwsApiCallAction."
		prb = act + "PortProbeAction.PortProbeDetails"
		seq = "Detection.Sequence."
		ev  = "evidences[0]."
		cls = "Resources[*].DataClassification.Result."
		bkt = "databucket.file.data_classifications[*]."
	)
	went := "coalesce(" + at(net+"ConnectionDirection", "Network.Direction", ev+"connection_info.direction") + ", " + field(`/connectionDirection`) + ")"
	direction := `CASE WHEN regexp_matches(` + went + `, '(?i)^out') THEN 'OUTBOUND' WHEN regexp_matches(` + went + `, '(?i)^in') THEN 'INBOUND' END`
	// The two ends of a connection OCSF, or ASFF's Network, tells of: the
	// other one is where it came from, unless one's own server made it.
	ends := func(src, dst string) string {
		return "CASE WHEN way = 'OUTBOUND' THEN " + dst + " ELSE " + src + " END"
	}
	ips := []string{
		all(net+"RemoteIpDetails.IpAddressV4", prb+"[*].RemoteIpDetails.IpAddressV4", api+"RemoteIpDetails.IpAddressV4", seq+"Endpoints[*].Ip"),
		fields(`/remoteIpDetails/ipAddressV[46]`),
		ends("["+v("Network.SourceIpV4")+", "+v("Network.SourceIpV6")+"]", "["+v("Network.DestinationIpV4")+", "+v("Network.DestinationIpV6")+"]"),
		ends(all("evidences[*].src_endpoint.ip"), all("evidences[*].dst_endpoint.ip")),
	}
	// 'TTPs/Initial Access/UnauthorizedAccess:EC2-SSHBruteForce' is what
	// GuardDuty calls UnauthorizedAccess:EC2/SSHBruteForce, and
	// '.../SensitiveData:S3Object-Personal' Macie SensitiveData:S3Object/Personal.
	named := `regexp_replace(NULLIF(regexp_extract(types[1], '([A-Za-z]+:[A-Za-z0-9]+[-/].+)$', 1), ''), '^([A-Za-z]+:[A-Za-z0-9]+)-', '\1/')`
	// Findings about a control, or a known vulnerability, are of its type:
	// what ASFF has for them says no more than what kind they are of.
	cve := "NULLIF(cves[1], '')"
	control := at("Compliance.SecurityControlId", "compliance.control")
	kind := `CASE
        WHEN list_bool_or(list_transform(types, lambda t: t ILIKE 'sensitive data%' OR t LIKE '%SensitiveData:%')) OR len(data_types) > 0 OR class = 2006 THEN ` + SQLString(HubSensitive) + `
        WHEN slug = 'securityhub-risk' OR types[1] ILIKE 'exposure%' THEN ` + SQLString(HubExposure) + `
        WHEN slug = 'guardduty' OR types[1] ILIKE 'ttps%' OR types[1] ILIKE 'unusual behaviors%' OR types[1] ILIKE 'threat%' THEN ` + SQLString(HubThreat) + `
        WHEN len(cves) > 0 OR class = 2002 OR types[1] ILIKE '%vulnerabilit%' THEN ` + SQLString(HubVulnerability) + `
        WHEN ` + control + ` IS NOT NULL OR check_status IS NOT NULL OR class = 2003 OR types[1] ILIKE '%Policy:IAMUser%' OR types[1] ILIKE 'software and configuration%' OR types[1] ILIKE 'posture%' THEN ` + SQLString(HubPosture) + `
        WHEN types[1] ILIKE 'effects%' THEN ` + SQLString(HubThreat) + `
        ELSE ` + SQLString(HubOther) + `
    END`
	product := `CASE slug
        WHEN 'guardduty' THEN 'GuardDuty' WHEN 'macie' THEN 'Macie' WHEN 'inspector' THEN 'Inspector'
        WHEN 'securityhub' THEN 'Security Hub' WHEN 'securityhub-risk' THEN 'Security Hub'
        WHEN 'access-analyzer' THEN 'IAM Access Analyzer' WHEN 'config' THEN 'Config' WHEN 'firewall-manager' THEN 'Firewall Manager'
        ELSE coalesce(` + at("ProductName", `ProductFields."aws/securityhub/ProductName"`, "metadata.product.name") + `, NULLIF(slug, ''))
    END`
	// A resource is named by its ARN, or as AWS::::Account:123456789012.
	short := func(arn string) string {
		return `CASE WHEN ` + arn + ` LIKE 'arn:%:s3:::%' THEN regexp_extract(` + arn + `, ':::([^/]+)', 1)
        ELSE regexp_replace(regexp_replace(` + arn + `, '^arn:[^:]*:[^:]*:[^:]*:[^:]*:(?:[A-Za-z0-9-]+[/:])?', ''), '^AWS::[^:]*::[^:]*:', '') END`
	}
	// An object's key is a path, with a column of its own for what paths are
	// hidden by.
	noKey := func(arn string) string {
		return `regexp_replace(` + arn + `, '^(arn:[^:]*:s3:::[^/]+)/.*$', '\1')`
	}
	object := "NULLIF(regexp_extract(resource_arns[list_position(resource_types, 'AwsS3Object')], ':::[^/]+/(.+)$', 1), '')"
	yes := func(what string) string {
		return "CASE WHEN upper(" + what + ") IN ('YES', 'TRUE', 'PARTIAL') THEN true WHEN upper(" + what + ") IN ('NO', 'FALSE') THEN false END"
	}
	const severity = "CASE level WHEN 'critical' THEN 9 WHEN 'high' THEN 7 WHEN 'medium' THEN 4 WHEN 'low' THEN 1 WHEN 'informational' THEN 0 END"
	const closed = "status IN ('archived', 'suppressed', 'resolved', 'passed')"

	cols := []col{
		{"schema", "CASE WHEN class IS NULL THEN 'ASFF' ELSE 'OCSF' END", "ASFF (from Security Hub CSPM) or OCSF (from Security Hub)"},
		{"accountid", at("AwsAccountId", "cloud.account.uid"), "Account the finding is about"},
		{"account_name", at("AwsAccountName", "cloud.account.name"), "The account's name"},
		{"region", "coalesce(" + at("Region", "cloud.region") + ", NULLIF(regexp_extract(id, '^arn:[^:]*:[^:]*:([^:]+):', 1), ''))", "Region it was found in"},
		{"id", "id", "The finding's ID, as what found it has it: the same in each of its updates"},
		{"securityhub_id", at(`ProductFields."aws/securityhub/FindingId"`, "metadata.uid"), "The ID Security Hub gave it"},
		{"guardduty_id", "NULLIF(CASE WHEN slug = 'guardduty' THEN regexp_extract(id, '([^/]+)$', 1) END, '')", "For a GuardDuty finding, its id in guardduty_findings"},
		{"product", product, "What found it: GuardDuty, Macie, Inspector, Security Hub (its checks and exposures), ..."},
		{"product_arn", at("ProductArn", "metadata.product.uid"), "The product's ARN in Security Hub"},
		{"kind", kind, "threat, sensitive data, exposure, vulnerability, posture (a check of how something is set up) or other"},
		{"type", "coalesce(" + control + ", " + cve + ", " + named + ", NULLIF(regexp_extract(types[1], '([^/]+)$', 1), ''), " + at("finding_info.analytic.name", "GeneratorId") + ")",
			"What was found: a type such as UnauthorizedAccess:EC2/SSHBruteForce, the control that failed (S3.8), or the vulnerability (CVE-2026-1234)"},
		{"types", "types", "Its types as Security Hub writes them (list)"},
		{"title", at("Title", "finding_info.title"), "The finding's title"},
		{"description", at("Description", "finding_info.desc"), "The finding in a sentence or two"},
		{"severity", severity, "How serious it is, on the scale GuardDuty has: 9 critical, 7 high, 4 medium, 1 low, 0 informational"},
		{"severity_level", "level", "severity in a word: critical, high, medium, low or informational"},
		{"status", "status", "How it stands: new, notified, in progress, suppressed, resolved, archived, or passed for a check that did"},
		{"archived", "coalesce(" + closed + ", false)", "Whether that needs nothing more: suppressed, resolved, archived or passed"},
		{"compliance", "check_status", "For a check: PASSED, FAILED, WARNING or NOT_AVAILABLE"},
		{"control", control, "The control checked, such as S3.8"},
		{"time", "said", "When the finding was made, or changed to what this row says (UTC)"},
		{"created", time("CreatedAt", "finding_info.created_time_dt"), "When the finding was made (UTC)"},
		{"updated", "updated", "When what found it last updated it (UTC)"},
		{"first_seen", "coalesce(" + time("FirstObservedAt", "finding_info.first_seen_time_dt") + ", " + time("CreatedAt", "finding_info.created_time_dt") + ")", "When what it is about was first seen (UTC)"},
		{"last_seen", "coalesce(" + time("LastObservedAt", "finding_info.last_seen_time_dt") + ", updated)", "When it was last seen (UTC)"},
		{"events", "TRY_CAST(coalesce(" + field(`/service/count`) + ", " + v("count") + ") AS BIGINT)", "How often it was seen, for a finding that says so"},
		{"sample", "coalesce(starts_with(" + at("Title", "finding_info.title") + ", '[SAMPLE'), false)", "Whether it is one of the samples AWS makes to try things with"},
		{"resource_type", "NULLIF(resource_types[1], '')", "Kind of resource: AwsEc2Instance, AwsS3Bucket, AwsIamAccessKey, AwsAccount, ..."},
		{"resource_id", "CASE WHEN resource_types[1] IS DISTINCT FROM 'AwsIamAccessKey' THEN NULLIF(" + short("coalesce(NULLIF(resource_arns[1], ''), "+v("databucket.uid")+", "+v("databucket.name")+")") + ", '') END",
			"The resource, short: an instance's ID, or the name of a bucket, function or role. For an access key, actor has whose it is"},
		{"resource_arn", "NULLIF(" + noKey("resource_arns[1]") + ", '')", "The resource as Security Hub has it, usually its ARN; for an S3 object, its bucket's"},
		{"resource_arns", "list_distinct(list_transform(resource_arns, lambda arn: " + noKey("arn") + "))", "Every resource it is about (list)"},
		{"object_key", "coalesce(" + object + ", " + at("databucket.file.path", "databucket.file.name") + ")", "Key of the S3 object it is about: one with sensitive data in it, or a malicious one"},
		{"public_object", "CASE WHEN lower(" + field(`^S3Object\.PublicAccess`) + ") = 'true' OR " + field(`^S3Bucket\.effectivePermission`) + " = 'PUBLIC' THEN true WHEN " + field(`^S3Object\.PublicAccess`) + " IS NOT NULL THEN false END",
			"Whether anyone on the internet can read that object, as Macie has it"},
		{"data_types", "data_types", "Kinds of sensitive data in it (list): NAME, USA_SOCIAL_SECURITY_NUMBER, CREDIT_CARD_NUMBER, ..., and the custom ones"},
		{"data_categories", "data_categories", "What kind they are of (list): PERSONAL_INFORMATION, FINANCIAL_INFORMATION, CREDENTIALS, ..."},
		{"data_count", "CASE WHEN len(counts) > 0 THEN CAST(list_sum(counts) AS BIGINT) END", "How often they were found in it"},
		{"cves", "cves", "Known vulnerabilities (list)"},
		{"package", at("Vulnerabilities[0].VulnerablePackages[0].Name", "vulnerabilities[0].affected_packages[0].name"), "The package that has the first of them"},
		{"fix_available", yes(at("Vulnerabilities[0].FixAvailable", "vulnerabilities[0].is_fix_available")), "Whether there is a version without it"},
		{"exploit_available", yes(at("Vulnerabilities[0].ExploitAvailable", "vulnerabilities[0].is_exploit_available")), "Whether a way to use it is known"},
		{"resource_role", "coalesce(" + field(`/service/resourceRole`) + ", CASE way WHEN 'OUTBOUND' THEN 'ACTOR' WHEN 'INBOUND' THEN 'TARGET' END)", "TARGET: it was done to your resource; ACTOR: your resource did it"},
		{"actor", "coalesce(" + at("Resources[0].Details.AwsIamAccessKey.PrincipalName", "Resources[0].Details.AwsIamAccessKey.UserName", ev+"actor.user.name", ev+"actor.user.uid", seq+"Actors[0].User.Name") + ", " +
			field(`/accessKeyDetails/userName`) + ")", "Who made the call, for a finding about one"},
		{"remote_ip", "ips[1]", "Address at the other end; the first of remote_ips"},
		{"remote_ips", "ips", "Every address at the other end (list)"},
		{"remote_country", "coalesce(" + at(net+"RemoteIpDetails.Country.CountryName", prb+"[0].RemoteIpDetails.Country.CountryName", api+"RemoteIpDetails.Country.CountryName", seq+"Endpoints[0].Location.Country") + ", " +
			field(`/remoteIpDetails/country/countryName`) + ", " + ends(at(ev+"src_endpoint.location.country"), at(ev+"dst_endpoint.location.country")) + ")", "Country of remote_ip, as the finding has it"},
		{"remote_org", "coalesce(" + at(net+"RemoteIpDetails.Organization.AsnOrg", prb+"[0].RemoteIpDetails.Organization.AsnOrg", api+"RemoteIpDetails.Organization.AsnOrg", seq+"Endpoints[0].AutonomousSystem.Name") + ", " +
			field(`/remoteIpDetails/organization/asnOrg`) + ", " + ends(at(ev+"src_endpoint.autonomous_system.name"), at(ev+"dst_endpoint.autonomous_system.name")) + ")", "Network remote_ip is in, as the finding has it"},
		{"local_ip", "coalesce(" + field(`/localIpDetails/ipAddressV[46]`) + ", " + ends(at("Network.DestinationIpV4", ev+"dst_endpoint.ip"), at("Network.SourceIpV4", ev+"src_endpoint.ip")) + ")", "Your resource's own address"},
		{"local_port", "TRY_CAST(coalesce(" + at(net+"LocalPortDetails.Port", prb+"[0].LocalPortDetails.Port") + ", " + field(`/localPortDetails/port`) + ", " + ends(at("Network.DestinationPort", ev+"dst_endpoint.port"), at("Network.SourcePort", ev+"src_endpoint.port")) + ") AS INTEGER)", "Port on your side"},
		{"direction", "way", "INBOUND or OUTBOUND, for a connection"},
		{"domain", "coalesce(" + at(act+"DnsRequestAction.Domain", api+"DomainDetails.Domain", ev+"query.hostname") + ", " + field(`/dnsRequestAction/domain`) + ")", "Domain looked up, or the call came from"},
		{"api", "coalesce(" + at(api+"Api", ev+"api.operation") + ", " + field(`/awsApiCallAction/api`) + ")", "AWS API call, such as ListBuckets"},
		{"api_service", "coalesce(" + at(api+"ServiceName", ev+"api.service.name") + ", " + field(`/awsApiCallAction/serviceName`) + ")", "The service called, such as s3.amazonaws.com"},
		{"threat_lists", "NULLIF(array_to_string(list_distinct(list_concat(" + all("ThreatIntelIndicators[*].Source") + ", " + fields(`/threatListName`) + ")), ', '), '')", "Threat lists the other end is on"},
		{"remediation", at("Remediation.Recommendation.Text", "remediation.desc"), "What to do about it"},
		{"remediation_url", at("Remediation.Recommendation.Url", "remediation.references[0]"), "Where that is explained"},
		{"source_url", at("SourceUrl", "finding_info.src_url"), "The finding in the AWS console"},
		{"finding", "g", "The whole finding (JSON): finding->>'$.Resources[0].Id', or finding->>'$.resources[0].uid' in OCSF"},
		{"day", "CAST(said AS DATE)", "Date of the row (UTC)"},
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH j AS MATERIALIZED (
    SELECT CASE WHEN json_valid(line) THEN json(line) END AS j, line, filename
    FROM %s
    WHERE trim(line) <> ''
), f AS (
    SELECT g, sent, line, filename
    FROM (
        SELECT unnest(CASE
            WHEN json_type(j->'$.detail.findings') = 'ARRAY' THEN CAST(j->'$.detail.findings' AS JSON[])
            WHEN json_type(j->'Findings') = 'ARRAY' THEN CAST(j->'Findings' AS JSON[])
            WHEN json_type(j) = 'ARRAY' THEN CAST(j AS JSON[])
            ELSE [j] END) AS g,
            CASE WHEN json_type(j->'detail') = 'OBJECT' THEN CAST(TRY_CAST(j->>'time' AS TIMESTAMPTZ) AS TIMESTAMP) END AS sent,
            line, filename
        FROM j
    )
)`, rel)
	}
	// Is it one: of either format, with an ID and a time.
	const isOne = `coalesce(g->>'Id', g->>'$.finding_info.uid', g->>'$.metadata.uid') IS NOT NULL
      AND ((g->>'ProductArn') IS NOT NULL OR (g->>'class_uid') LIKE '20__')
      AND (TRY_CAST(coalesce(g->>'UpdatedAt', g->>'$.finding_info.modified_time_dt', g->>'time_dt', g->>'$.finding_info.created_time_dt') AS TIMESTAMPTZ) IS NOT NULL
        OR TRY_CAST(g->>'time' AS BIGINT) IS NOT NULL)`
	level := `CASE lower(` + at("Severity.Label", "severity", "vendor_attributes.severity", "FindingProviderFields.Severity.Label") + `)
            WHEN 'critical' THEN 'critical' WHEN 'fatal' THEN 'critical' WHEN 'high' THEN 'high' WHEN 'medium' THEN 'medium' WHEN 'low' THEN 'low' WHEN 'informational' THEN 'informational'
            ELSE CASE WHEN ` + num("severity_id") + ` IN (5, 6) THEN 'critical' WHEN ` + num("severity_id") + ` = 4 THEN 'high' WHEN ` + num("severity_id") + ` = 3 THEN 'medium' WHEN ` + num("severity_id") + ` = 2 THEN 'low' WHEN ` + num("severity_id") + ` = 1 THEN 'informational'
                WHEN ` + num("Severity.Normalized") + ` >= 90 THEN 'critical' WHEN ` + num("Severity.Normalized") + ` >= 70 THEN 'high' WHEN ` + num("Severity.Normalized") + ` >= 40 THEN 'medium' WHEN ` + num("Severity.Normalized") + ` >= 1 THEN 'low' WHEN ` + num("Severity.Normalized") + ` = 0 THEN 'informational' END
        END`
	check := `CASE upper(` + at("Compliance.Status", "compliance.status") + `) WHEN 'PASS' THEN 'PASSED' WHEN 'FAIL' THEN 'FAILED' ELSE upper(` + at("Compliance.Status", "compliance.status") + `) END`
	// A finding OCSF calls closed has activity 3.
	status := `CASE
            WHEN upper(` + v("RecordState") + `) = 'ARCHIVED' OR ` + num("status_id") + ` = 5 THEN 'archived'
            WHEN upper(coalesce(` + at("Compliance.Status", "compliance.status") + `, '')) IN ('PASS', 'PASSED') THEN 'passed'
            WHEN ` + num("status_id") + ` = 3 THEN 'suppressed'
            WHEN ` + num("status_id") + ` = 4 OR ` + num("activity_id") + ` = 3 THEN 'resolved'
            ELSE lower(` + at("Workflow.Status", "status") + `)
        END`
	parsed := []string{
		at("Id", "finding_info.uid", "metadata.uid") + " AS id",
		num("class_uid") + " AS class",
		"coalesce(regexp_extract(" + at("ProductArn", "metadata.product.uid") + ", ':product(?:v2)?/aws/([a-z0-9-]+)', 1), '') AS slug",
		direction + " AS way",
		level + " AS level",
		check + " AS check_status",
		status + " AS status",
		"coalesce(" + time("UpdatedAt", "finding_info.modified_time_dt", `finding_info."finding.info.modified_time_dt"`, "time_dt", "CreatedAt", "finding_info.created_time_dt") + ", " + ms("time") + ") AS updated",
		time("ProcessedAt", "metadata.processed_time_dt") + " AS processed",
		all("Types[*]", "finding_info.types[*]") + " AS types",
		all("Resources[*].Type", "resources[*].type") + " AS resource_types",
		all("Resources[*].Id", "resources[*].uid") + " AS resource_arns",
		distinct(all("Vulnerabilities[*].Id", "vulnerabilities[*].cve.uid")) + " AS cves",
		distinct(all(cls+"SensitiveData[*].Detections[*].Type", cls+"CustomDataIdentifiers.Detections[*].Name", bkt+"classifier_details.type", bkt+"discovery_details[*].type")) + " AS data_types",
		distinct(all(cls+"SensitiveData[*].Category", bkt+"category")) + " AS data_categories",
		"list_filter(list_transform(" + all(cls+"SensitiveData[*].TotalCount", cls+"CustomDataIdentifiers.TotalCount", bkt+"discovery_details[*].count") + ", lambda n: TRY_CAST(n AS BIGINT)), lambda n: n IS NOT NULL) AS counts",
	}
	list := selectList(cols)
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`, e AS (
    SELECT g, sent, filename, %s AS x, coalesce(map_entries(TRY_CAST(g->'ProductFields' AS MAP(VARCHAR, VARCHAR))), []) AS pf
    FROM f
    WHERE %s
), p AS (
    SELECT g, sent, filename, x, pf,
        %s
    FROM e
), r AS (
    SELECT * EXCLUDE (addrs), greatest(updated, processed, sent) AS said,
        list_filter(addrs, lambda ip, i: ip <> '' AND list_position(addrs, ip) = i) AS ips
    FROM (SELECT *, flatten([%s]) AS addrs FROM p)
)
SELECT
    %s,
    %s AS source_file
FROM r
`, read.from("g"), isOne, strings.Join(parsed, ",\n        "), strings.Join(ips, ", "), list, src)
	}
	asff := regexp.MustCompile(`"SchemaVersion"\s*:\s*"2018-10-08"|"ProductArn"\s*:\s*"arn:aws[a-z-]*:securityhub:`)
	ocsf := regexp.MustCompile(`"class_uid"\s*:\s*20[0-9]{2}\b`)
	event := regexp.MustCompile(`"detail-type"\s*:\s*"(?:Security Hub Findings - |Findings Imported V2)`)
	f := &Format{
		Name:      "securityhub",
		Title:     "AWS Security Hub findings",
		Table:     "securityhub_findings",
		Columns:   columnsOf(cols),
		MaxLine:   MaxSecurityHubFile,
		WholeFile: true,
		parse:     parse,
		unparsed: func(rel, src string) string {
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, left(CASE WHEN g IS NULL THEN line ELSE CAST(g AS VARCHAR) END, 65536) AS line
FROM f
WHERE g IS NULL OR NOT coalesce(%s, false)
`, src, isOne)
		},
		// Whoever sets up the files names them: only what is in them tells.
		byLines: func(lines []string) bool {
			if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "{") && !strings.HasPrefix(strings.TrimSpace(lines[0]), "[") {
				return false
			}
			for _, l := range lines {
				if asff.MatchString(l) || ocsf.MatchString(l) || event.MatchString(l) {
					return !CloudTrail.byLines(lines)
				}
			}
			return false
		},
		Samples: []Sample{
			{"Open findings, the most serious first", `SELECT severity_level, kind, product, type, title, resource_type, resource_id, accountid, first_seen, last_seen
FROM (SELECT * FROM {table} QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1)
WHERE NOT archived
ORDER BY severity DESC, last_seen DESC
LIMIT 100;`},
			{"Files with personal data in them", `SELECT resource_id AS bucket, object_key, data_types, data_count, public_object, severity_level, last_seen
FROM (SELECT * FROM {table} QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1)
WHERE kind = 'sensitive data' AND NOT archived
ORDER BY public_object DESC NULLS LAST, severity DESC, data_count DESC
LIMIT 100;`},
			{"Open findings per product and kind", `SELECT product, kind, count(*) AS findings, count(*) FILTER (WHERE severity >= 7) AS high_or_critical,
       count(DISTINCT resource_arn) AS resources
FROM (SELECT * FROM {table} QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1)
WHERE NOT archived
GROUP BY ALL
ORDER BY high_or_critical DESC, findings DESC;`},
			{"Controls that fail most", `SELECT control, any_value(title) AS title, arg_max(severity_level, severity) AS severity, count(*) AS failed,
       list(DISTINCT resource_id)[:5] AS some_resources
FROM (SELECT * FROM {table} QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1)
WHERE control IS NOT NULL AND NOT archived
GROUP BY control
ORDER BY failed DESC
LIMIT 50;`},
			{"Vulnerabilities with a fix", `SELECT unnest(cves) AS cve, any_value(package) AS package, arg_max(severity_level, severity) AS severity,
       bool_or(exploit_available) AS exploit_known, count(DISTINCT resource_arn) AS resources
FROM (SELECT * FROM {table} QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1)
WHERE fix_available AND NOT archived
GROUP BY cve
ORDER BY exploit_known DESC NULLS LAST, max(severity) DESC, resources DESC
LIMIT 50;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("securityhub", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()
