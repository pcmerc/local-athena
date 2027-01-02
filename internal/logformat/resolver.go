package logformat

import (
	"fmt"
	"regexp"
	"strings"
)

// The parts of srcids, as a DuckDB struct, so srcids.instance works as it
// does in Athena's r53_rlogs table.
const resolverSrcIDsType = `{"instance":"VARCHAR","resolver_endpoint":"VARCHAR","resolver_network_interface":"VARCHAR"}`

const resolverAnswersType = `[{"Rdata":"VARCHAR","Type":"VARCHAR","Class":"VARCHAR"}]`

// Resolver is the Route 53 Resolver query log: one JSON object per line,
// a DNS query made from a VPC (or through a Resolver endpoint) each.
var Resolver = func() *Format {
	ts := "CAST(TRY_CAST(j->>'query_timestamp' AS TIMESTAMPTZ) AS TIMESTAMP)"
	cols := []col{
		{"version", "j->>'version'", "Version of the log format"},
		{"account_id", "j->>'account_id'", "AWS account of the VPC"},
		{"region", "j->>'region'", "Region of the VPC"},
		{"vpc_id", "j->>'vpc_id'", "VPC the query came from"},
		{"query_timestamp", "j->>'query_timestamp'", "When the query was made, as the log writes it (ISO 8601, UTC)"},
		{"time", ts, "When the query was made (UTC)"},
		{"query_name", "j->>'query_name'", "Name asked for, with the trailing dot: www.example.com."},
		{"query_type", "j->>'query_type'", "Record type asked for: A, AAAA, CNAME, MX, TXT, ..."},
		{"query_class", "j->>'query_class'", "Class of the query, nearly always IN"},
		{"rcode", "j->>'rcode'", "Response code: NOERROR, NXDOMAIN (no such name), SERVFAIL, REFUSED, ..."},
		{"answers", "json_transform(j->'answers', " + SQLString(resolverAnswersType) + ")", "The answers (list of {rdata, type, class}); empty when there were none"},
		{"srcaddr", "j->>'srcaddr'", "Address the query came from"},
		{"srcport", "TRY_CAST(j->>'srcport' AS INTEGER)", "Port the query came from"},
		{"transport", "j->>'transport'", "UDP or TCP"},
		{"srcids", "json_transform(j->'srcids', " + SQLString(resolverSrcIDsType) + ")", "Where the query came from: instance, resolver_endpoint, resolver_network_interface (struct)"},
		{"firewall_rule_action", "j->>'firewall_rule_action'", "What DNS Firewall did: BLOCK or ALERT (NULL when no rule matched)"},
		{"firewall_rule_group_id", "j->>'firewall_rule_group_id'", "DNS Firewall rule group that matched"},
		{"firewall_domain_list_id", "j->>'firewall_domain_list_id'", "DNS Firewall domain list that matched"},
		{"domain", "lower(rtrim(j->>'query_name', '.'))", "query_name in lower case, without the trailing dot"},
		{"instance", "j->'srcids'->>'instance'", "Shortcut for srcids.instance: the EC2 instance that asked"},
		{"answer_count", "CAST(coalesce(json_array_length(j->'answers'), 0) AS INTEGER)", "How many answers came back"},
		{"day", "CAST(" + ts + " AS DATE)", "Date of the query (UTC)"},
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
		return ctes(rel) + fmt.Sprintf(`
SELECT
    %s,
    %s AS source_file
FROM j
WHERE j->>'query_name' IS NOT NULL AND j->>'query_timestamp' IS NOT NULL
`, selectList(cols), src)
	}
	line := regexp.MustCompile(`^\s*\{.*"query_timestamp"\s*:`)
	name := regexp.MustCompile(`"query_name"\s*:`)
	f := &Format{
		Name:    "resolver",
		Title:   "Route 53 Resolver query logs",
		Table:   "resolver_query_logs",
		Columns: columnsOf(cols),
		parse:   parse,
		unparsed: func(rel, src string) string {
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM j
WHERE j IS NULL OR j->>'query_name' IS NULL OR j->>'query_timestamp' IS NULL
`, src)
		},
		byName: func(b string) bool {
			// <account>_vpcdnsquerylogs_<vpc-id>_<time>_<id>.log.gz
			return strings.Contains(strings.ToLower(b), "_vpcdnsquerylogs_")
		},
		byLines: func(lines []string) bool {
			for _, l := range lines {
				if line.MatchString(l) && name.MatchString(l) {
					return true
				}
			}
			return false
		},
		Samples: []Sample{
			{"Queries per hour", `SELECT date_trunc('hour', time) AS hour, count(*) AS queries,
       count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain,
       count(*) FILTER (WHERE rcode = 'SERVFAIL') AS servfail,
       count(*) FILTER (WHERE firewall_rule_action = 'BLOCK') AS blocked
FROM {table}
GROUP BY hour
ORDER BY hour;`},
			{"Top domains", `SELECT domain, count(*) AS queries, count(DISTINCT srcaddr) AS clients,
       mode(query_type ORDER BY query_type) AS usual_type,
       count(*) FILTER (WHERE rcode <> 'NOERROR') AS failed
FROM {table}
GROUP BY domain
ORDER BY queries DESC
LIMIT 25;`},
			{"Clients with the most NXDOMAIN", `SELECT srcaddr, instance, count(*) AS nxdomain,
       count(DISTINCT domain) AS names, any_value(domain) AS for_example
FROM {table}
WHERE rcode = 'NXDOMAIN'
GROUP BY ALL
ORDER BY nxdomain DESC
LIMIT 25;`},
			{"Blocked and alerted by DNS Firewall", `SELECT firewall_rule_action AS action, domain, srcaddr, instance,
       count(*) AS queries, max(time) AS last
FROM {table}
WHERE firewall_rule_action IS NOT NULL
GROUP BY ALL
ORDER BY queries DESC
LIMIT 50;`},
			// Data sent out over DNS shows as a parent domain with a great many
			// names under it, each long and asked for once.
			{"Possible DNS tunneling", `SELECT regexp_extract(domain, '[^.]+\.[^.]+$') AS parent,
       count(DISTINCT domain) AS names, count(*) AS queries,
       round(avg(length(domain))) AS avg_length, count(DISTINCT srcaddr) AS clients
FROM {table}
GROUP BY parent
HAVING count(DISTINCT domain) >= 50
ORDER BY names DESC
LIMIT 25;`},
			{"Response codes and record types", `SELECT rcode, query_type, count(*) AS queries
FROM {table}
GROUP BY ALL
ORDER BY queries DESC;`},
			{"Who looked up a name", `SELECT time, srcaddr, instance, query_type, rcode, answers
FROM {table}
WHERE domain = 'example.com'
ORDER BY time DESC
LIMIT 100;`},
			{"Lookups that returned an address", `SELECT time, srcaddr, domain, a.rdata AS address
FROM {table}, unnest(answers) AS t(a)
WHERE a.rdata = '203.0.113.16'
ORDER BY time DESC
LIMIT 100;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("resolver", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()
