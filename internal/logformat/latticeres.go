package logformat

import (
	"regexp"
	"strings"
)

// VPC Lattice resource access logs: a JSON object for each TCP connection
// made to a resource configuration, such as a database in another VPC. They
// say who connected to what, and through where; not how long for, how much
// was sent, nor whether it worked.

// VPCLatticeResources is the access log of resource configurations.
var VPCLatticeResources = func() *Format {
	f := &Format{
		Name:  "lattice-resource",
		Title: "VPC Lattice Resources",
		Table: "vpc_lattice_resource_logs",
		byName: func(b string) bool {
			return strings.Contains(b, "_VpcLatticeResourceAccessLogs_")
		},
		Samples: []Sample{
			{"Who connects to what", `SELECT resource_configuration_id, resource_ip, resource_port, source_vpc_id,
       count(*) AS connections, count(DISTINCT client_ip) AS clients, max(time) AS last_seen
FROM {table}
GROUP BY ALL
ORDER BY connections DESC
LIMIT 25;`},
			{"Connections per hour", `SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, resource_configuration_id, count(*) AS connections,
       count(DISTINCT client_ip) AS clients
FROM {table}
GROUP BY ALL
ORDER BY hour, connections DESC;`},
			{"Clients opening the most connections", `SELECT client_ip, source_vpc_id, resource_configuration_id, count(*) AS connections,
       round(count(*) / greatest(date_diff('minute', min(time), max(time)), 1), 1) AS per_minute, max(time) AS last_seen
FROM {table}
GROUP BY ALL
ORDER BY connections DESC
LIMIT 25;`},
			{"Clients seen for the first time in the last day", `SELECT client_ip, source_vpc_id, resource_configuration_id, min(time) AS first_seen, count(*) AS connections
FROM {table}
GROUP BY ALL
HAVING min(time) > (SELECT max(time) FROM {table}) - INTERVAL 1 DAY
ORDER BY first_seen DESC
LIMIT 25;`},
			{"Gateways and endpoints", `SELECT resource_configuration_id, gateway_ip, vpc_endpoint_id, association_id, count(*) AS connections
FROM {table}
GROUP BY ALL
ORDER BY connections DESC
LIMIT 25;`},
			unparsedSample(),
		},
	}
	v := latticeValue
	portOf := func(e string) string { return "regexp_extract(" + e + ", ':([0-9]+)$', 1)" }
	proxySpec{
		isJSON: v("eventTimestamp") + " IS NOT NULL AND " + v("resourceConfigurationArn") + " LIKE 'arn:%:vpc-lattice:%'",
		fields: []pfield{
			{"time", "", isoTime(v("eventTimestamp"))},
			{"source", "", v("sourceIpPort")},
			{"dest", "", v("destinationIpPort")},
			{"gateway", "", v("gatewayIpPort")},
			{"resource", "", v("resourceIpPort")},
			{"protocol", "", v("protocol")},
			{"config", "", v("resourceConfigurationArn")},
			{"net", "", v("serviceNetworkArn")},
			{"assoc", "", v("serviceNetworkResourceAssociationId")},
			{"endpoint", "", v("vpcEndpointId")},
			{"src_vpc", "", v("sourceVpcArn")},
		},
		cols: []col{
			pcol("time", "TIMESTAMP", "time", "When the connection was made (UTC)"),
			pcol("client_ip", "", hostOf("source"), "Address the connection came from"),
			pcol("client_port", "INTEGER", portOf("source"), "Port the connection came from"),
			pcol("source_vpc_id", "", latticeID("src_vpc"), "VPC the connection came from (vpc-…)"),
			pcol("resource_configuration_id", "", latticeID("config"), "Resource configuration connected to (rcfg-…)"),
			pcol("resource_ip", "", hostOf("resource"), "Address of the resource itself"),
			pcol("resource_port", "INTEGER", portOf("resource"), "Port of the resource itself"),
			pcol("protocol", "", "protocol", "Protocol: tcp"),
			pcol("destination_ip", "", hostOf("dest"), "Address the client connected to: the service network's VPC endpoint or association"),
			pcol("destination_port", "INTEGER", portOf("dest"), "Port the client connected to"),
			pcol("gateway_ip", "", hostOf("gateway"), "Address of the resource gateway the connection went through"),
			pcol("gateway_port", "INTEGER", portOf("gateway"), "Port of the resource gateway"),
			pcol("service_network_id", "", latticeID("net"), "Service network the connection came through (sn-…)"),
			pcol("association_id", "", "assoc", "Association of the resource with the service network (snra-…)"),
			pcol("vpc_endpoint_id", "", "endpoint", "VPC endpoint the client connected to (vpce-…)"),
			pcol("region", "", "NULLIF(split_part(config, ':', 4), '')", "Region of the resource configuration"),
			pcol("account_id", "", "NULLIF(split_part(config, ':', 5), '')", "Account the resource configuration belongs to"),
			pcol("resource_configuration_arn", "", "config", "Resource configuration's ARN"),
			pcol("service_network_arn", "", "net", "Service network's ARN"),
			pcol("source_vpc_arn", "", "src_vpc", "ARN of the VPC the connection came from"),
			pcol("record", "", "j", "The whole entry: record->>'yourField' for fields not read above"),
			pcol("day", "DATE", "CAST(time AS DATE)", "Date of the connection (UTC)"),
		},
	}.apply(f)
	f.byLines = anyUnwrapped(func(l string) bool {
		return strings.HasPrefix(l, "{") && strings.Contains(l, `"eventTimestamp"`) && latticeResourceJSON.MatchString(l)
	})
	return f
}()

var latticeResourceJSON = regexp.MustCompile(`"resourceConfigurationArn"\s*:\s*"arn:[a-z-]+:vpc-lattice:`)
