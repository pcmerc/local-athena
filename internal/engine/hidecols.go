package engine

import (
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Where a request's path is in each kind of log, for hiding it (hide.go),
// and where there are addresses and text anyone could have put something
// in. Every column that holds text is named here, in shown if it is one of
// AWS's or the log's own words, IDs and numbers; TestHideColumnsKnown fails
// for one that isn't.

// hideSpec says how a format's columns are hidden.
type hideSpec struct {
	// method and urls are the request's method and URL (or path): what
	// says whether the request is hidden. "" for logs of other things.
	method string
	urls   []string
	kinds  map[string]hidepaths.Kind // by column
	custom map[string]string         // by column: SQL for one that holds several values
	// structs are the columns, STRUCTs or lists of them, whose text is
	// looked through as JSON; the ones in custom too have the paths hidden
	// in them first.
	structs []string
	shown   []string
}

// cols reads "url: request_url other; text: message" as columns by kind.
func cols(spec string) map[string]hidepaths.Kind {
	kinds := map[string]hidepaths.Kind{
		"path": hidepaths.Path, "url": hidepaths.URL, "query": hidepaths.Query, "link": hidepaths.Link, "line": hidepaths.RequestLine,
		"method": hidepaths.Method, "protocol": hidepaths.Protocol, "text": hidepaths.Text, "agent": hidepaths.Agent, "rest": hidepaths.Rest,
		"json": hidepaths.JSON, "message": hidepaths.Message, "call": hidepaths.Call, "finding": hidepaths.Finding, "said": hidepaths.Said, "refused": hidepaths.Refused,
		"word": hidepaths.Word, "addr": hidepaths.Addr,
	}
	m := map[string]hidepaths.Kind{}
	for _, part := range strings.Split(spec, ";") {
		kind, names, _ := strings.Cut(strings.TrimSpace(part), ":")
		k, ok := kinds[kind]
		if !ok {
			panic("hidecols: no kind " + kind)
		}
		for _, n := range strings.Fields(names) {
			m[n] = k
		}
	}
	return m
}

// webSpec is hideSpec for the logs that have the web logs' columns.
func webSpec(more, shown string) hideSpec {
	return hideSpec{
		method: "method", urls: []string{"url", "path"},
		kinds: cols("url: url; path: path; query: query; method: method; protocol: protocol; agent: user_agent; addr: client_ip; word: upstream_addr host; " + more),
		shown: strings.Fields("ssl_protocol ssl_cipher " + shown),
	}
}

var hideSpecs = func() map[string]hideSpec {
	m := map[string]hideSpec{
		"alb": {
			method: "request_verb", urls: []string{"request_url", "transformed_uri"},
			kinds: cols("url: request_url transformed_uri; link: redirect_url; method: request_verb; protocol: request_proto; agent: user_agent; rest: extra; addr: client_ip target_ip; word: domain_name transformed_host target_port_list"),
			shown: strings.Fields(`type elb ssl_cipher ssl_protocol target_group_arn trace_id chosen_cert_arn matched_rule_priority
				actions_executed error_reason target_status_code_list classification classification_reason conn_trace_id request_transform_status`),
		},
		"elb": {
			method: "request_verb", urls: []string{"url"},
			kinds: cols("url: url; method: request_verb; protocol: protocol; agent: user_agent; rest: extra; addr: request_ip backend_ip"),
			shown: strings.Fields("timestamp elb_name ssl_cipher ssl_protocol"),
		},
		"cloudfront": {
			method: "method", urls: []string{"uri"},
			kinds: cols("url: uri; query: query_string; link: referrer; method: method; agent: user_agent; text: cookie; addr: request_ip; word: host_header xforwarded_for"),
			shown: strings.Fields(`location host result_type request_id request_protocol ssl_protocol ssl_cipher response_result_type
				http_version fle_status x_edge_detailed_result_type sc_content_type c_country`),
		},
		"cloudfront-realtime": {
			method: "method", urls: []string{"uri", "uri_stem"},
			kinds: cols(`url: uri uri_stem; query: query_string; link: referrer; method: method; agent: user_agent; text: cookie; rest: headers cmcd_content_id cmcd_next_object_request cmcd_next_range_request;
				addr: request_ip; word: host_header xforwarded_for accept_encoding accept header_names cmcd_session_id`),
			shown: strings.Fields(`request_protocol location request_id host http_version ip_version response_result_type ssl_protocol ssl_cipher
				result_type fle_status sc_content_type x_edge_detailed_result_type c_country cache_behavior_path_pattern
				primary_distribution_id primary_distribution_dns_name cmcd_encoded_bitrate cmcd_buffer_length cmcd_buffer_starvation cmcd_object_duration cmcd_deadline
				cmcd_measured_throughput cmcd_object_type cmcd_playback_rate cmcd_requested_maximum_throughput cmcd_streaming_format cmcd_stream_type
				cmcd_startup cmcd_top_bitrate cmcd_version`),
		},
		"s3": {
			urls:  []string{"key"},
			kinds: cols("path: key; line: request_uri; link: referrer; agent: useragent; rest: extra; addr: remoteip; word: requester"),
			shown: strings.Fields(`bucketowner bucket_name requestdatetime requestid operation errorcode versionid hostid sigv ciphersuite authtype endpoint
				tlsversion accesspointarn aclrequired`),
		},
		"web": webSpec("link: referrer; rest: extra; word: remote_user x_forwarded_for", "request_id"),
		"haproxy": webSpec("link: referrer; text: request_cookie response_cookie; rest: request_headers response_headers extra; word: sni",
			"frontend backend server termination_state"),
		"envoy": webSpec("text: response_code_details connection_termination_details upstream_transport_failure_reason route_name; json: record; rest: extra;"+
			"addr: upstream_local_address downstream_local_address downstream_remote_address; word: x_forwarded_for sni",
			"request_id response_flags upstream_cluster"),
		"traefik": webSpec("link: referrer; json: record; rest: extra; word: remote_user x_forwarded_for service_url",
			"scheme request_id router service entrypoint trace_id"),
		"cloudflare": webSpec("link: referrer; json: record",
			"scheme request_id country device_type colo cache_status security_action security_rule_id security_rule_description ja3fingerprint ja4fingerprint zone"),
		"lattice": webSpec("said: auth_denied_reason failure_reason; json: record; word: sni resolved_user caller_principal",
			`service_id service_network_id target_group_id source_vpc_id destination_vpc_id listener_type service_arn service_network_arn target_group_arn`),
		"lattice-resource": {
			kinds: cols("addr: client_ip resource_ip destination_ip gateway_ip; json: record"),
			shown: strings.Fields(`source_vpc_id resource_configuration_id protocol service_network_id association_id vpc_endpoint_id region account_id
				resource_configuration_arn service_network_arn source_vpc_arn`),
		},
		"apigw": {
			method: "method", urls: []string{"path"},
			kinds: cols(`url: path; text: route; said: error_message integration_error authorizer_error; method: method; protocol: protocol; agent: user_agent; json: record;
				addr: client_ip; word: domain_name caller user`),
			shown: strings.Fields("request_id extended_request_id integration_request_id api_id stage xray_trace_id"),
		},
		"waf": {
			method: "httpmethod", urls: []string{"uri"},
			kinds: cols(`url: uri; query: args; method: httpmethod; agent: user_agent;
				json: terminatingrulematchdetails rulegrouplist ratebasedrulelist nonterminatingmatchingrules requestheadersinserted captcharesponse challengeresponse oversizefields;
				addr: client_ip; word: host`),
			custom: map[string]string{"httprequest": `CASE WHEN httprequest IS NOT NULL THEN struct_update(httprequest,
        uri := {url}(httprequest.uri), args := {query}(httprequest.args), fragment := {rest}(httprequest.fragment), httpMethod := {method}(httprequest.httpMethod),
        clientIp := {addr}(httprequest.clientIp), host := {word}(httprequest.host),
        headers := list_transform(httprequest.headers, lambda h: {'name': h.name, 'value': _hide_header(_hide_row, h.name, h.value)})) END`},
			shown: strings.Fields("webaclid terminatingruleid terminatingruletype action httpsourcename httpsourceid labels ja3fingerprint ja4fingerprint country"),
		},
		"netfw": {
			urls:  []string{"http_url"},
			kinds: cols("url: http_url; json: event_json; addr: src_ip dest_ip; word: sni http_host"),
			custom: map[string]string{"event": `CASE WHEN event.http IS NULL THEN event ELSE struct_update(event,
        http := struct_update(event.http, url := {url}(event.http.url), http_user_agent := {agent}(event.http.http_user_agent))) END`},
			structs: []string{"event"},
			shown:   strings.Fields("firewall_name availability_zone log_type event_type proto app_proto action signature category"),
		},
		"cloudtrail": {
			kinds: cols("agent: useragent; refused: errormessage; call: requestparameters responseelements additionaleventdata serviceeventdetails; addr: sourceipaddress; word: actor"),
			custom: map[string]string{
				"resources": `list_transform(resources, lambda x: {'ARN': {call}(x.ARN), 'accountId': x.accountId, 'type': x."type"})`},
			structs: []string{"useridentity", "tlsdetails"},
			shown: strings.Fields(`eventversion eventtime eventsource service eventname awsregion errorcode requestid eventid eventtype
				apiversion recipientaccountid sharedeventid vpcendpointid eventcategory`),
		},
		// A malicious file's key is a path like any other: hidden, it hides
		// what else the finding says of it.
		"guardduty": {
			urls: []string{"object_key"},
			kinds: cols(`path: object_key; call: resource service; refused: title description; url: request_uri; agent: user_agent;
				addr: remote_ip local_ip; word: actor domain`),
			custom: map[string]string{"remote_ips": `list_transform(remote_ips, lambda x: {addr}(x))`},
			shown: strings.Fields(`schemaversion accountid region partition id arn type createdat updatedat severity_level action_type resource_role resource_type
				resource_id access_key remote_country remote_org direction protocol api api_service errorcode threat_lists feature detector_id`),
		},
		"securityhub": {
			urls: []string{"object_key"},
			kinds: cols(`path: object_key; finding: finding; refused: title description remediation; url: source_url remediation_url; addr: remote_ip local_ip;
				word: actor domain id securityhub_id resource_id resource_arn account_name package`),
			custom: map[string]string{
				"remote_ips":    `list_transform(remote_ips, lambda x: {addr}(x))`,
				"resource_arns": `list_transform(resource_arns, lambda x: {word}(x))`,
				"data_types":    `list_transform(data_types, lambda x: {word}(x))`,
				"types":         `list_transform(types, lambda x: {word}(x))`,
			},
			shown: strings.Fields(`schema accountid region guardduty_id product product_arn kind type severity_level status compliance control resource_type
				resource_role remote_country remote_org direction api api_service threat_lists data_categories cves`),
		},
		"cloudwatch": {
			kinds: cols("said: message; message: fields; word: log_stream"),
			shown: strings.Fields("log_group event_id level kind login username client_ip browser request_id function_name platform_event"),
		},

		// Logs of connections, packets and names, which have no paths.
		"nlb": {
			kinds: cols("addr: client_ip target_ip; word: domain_name extra"),
			shown: strings.Fields(`type version elb listener_id incoming_tls_alert cert_arn certificate_serial tls_cipher_suite tls_protocol_version tls_named_group
				alpn_fe_protocol alpn_be_protocol alpn_client_preference_list`),
		},
		"alb-conn": {
			kinds: cols("addr: client_ip; word: leaf_client_cert_subject leaf_client_cert_serial_number extra"),
			shown: strings.Fields("elb tls_protocol tls_cipher leaf_client_cert_validity tls_verify_status tls_verify_error conn_trace_id"),
		},
		"alb-health": {
			kinds: cols("addr: target_addr target_ip ip_address; word: extra"),
			shown: strings.Fields("type elb target_group_id status reason_code"),
		},
		"vpc": {
			kinds: cols(`addr: srcaddr dstaddr pkt_srcaddr pkt_dstaddr; word: instance_tag instance_tag_2 asg_tag asg_tag_2 interface_tag interface_tag_2
				eks_pod_name eks_label_1 eks_label_2 eks_label_3 eks_label_4`),
			custom: map[string]string{"fields": hideMap},
			shown: strings.Fields(`account_id interface_id action log_status vpc_id subnet_id instance_id type region az_id sublocation_type sublocation_id
				pkt_src_aws_service pkt_dst_aws_service flow_direction ecs_cluster_arn ecs_cluster_name ecs_container_instance_arn ecs_container_instance_id ecs_container_id
				ecs_second_container_id ecs_service_name ecs_task_definition_arn ecs_task_arn ecs_task_id reject_reason resource_id interface_type next_hop_interface_id
				next_hop_interface_type next_hop_subnet_id next_hop_az_id next_hop_vpc_id eks_cluster_arn eks_pod_uid eks_pod_namespace eks_node_name eks_label_app
				eks_label_app_kubernetes_io_name eks_label_app_kubernetes_io_instance eks_label_app_kubernetes_io_component eks_label_app_kubernetes_io_version
				eks_label_app_kubernetes_io_managed_by protocol_name`),
		},
		"tgw": {
			kinds:  cols("addr: srcaddr dstaddr src_nat_addr dst_nat_addr"),
			custom: map[string]string{"fields": hideMap},
			shown: strings.Fields(`resource_type account_id tgw_id tgw_attachment_id tgw_pair_attachment_id tgw_src_vpc_account_id tgw_dst_vpc_account_id tgw_src_vpc_id
				tgw_dst_vpc_id tgw_src_subnet_id tgw_dst_subnet_id tgw_src_eni tgw_dst_eni tgw_src_az_id tgw_dst_az_id log_status type loss_reason region flow_direction
				pkt_src_aws_service pkt_dst_aws_service protocol_name`),
		},
		"resolver": {
			kinds:   cols("addr: srcaddr; word: query_name domain"),
			structs: []string{"answers"},
			shown: strings.Fields(`version account_id region vpc_id query_timestamp query_type query_class rcode transport srcids firewall_rule_action firewall_rule_group_id
				firewall_domain_list_id instance`),
		},
	}
	web := m["web"]
	web.custom = map[string]string{"fields": hideMap}
	m["web"] = web
	return m
}()

// hideMap hides the values of a MAP column called fields.
const hideMap = `CASE WHEN fields IS NOT NULL THEN
        map_from_entries(list_transform(map_entries(fields), lambda x: {'key': x.key, 'value': _hide_field(_hide_row, x.key, x.value)})) END`

// notText are the columns in shown that aren't VARCHARs.
var notText = map[string]bool{"labels": true, "srcids": true, "data_categories": true, "cves": true}

// kindFuncs are the kinds' names in SQL: _hide_url(row, value).
var kindFuncs = map[hidepaths.Kind]string{
	hidepaths.Path: "path", hidepaths.URL: "url", hidepaths.Query: "query", hidepaths.Link: "link", hidepaths.RequestLine: "line",
	hidepaths.Method: "method", hidepaths.Protocol: "protocol", hidepaths.Text: "text", hidepaths.Agent: "agent", hidepaths.Rest: "rest",
	hidepaths.JSON: "json", hidepaths.Message: "message", hidepaths.Call: "call", hidepaths.Finding: "finding", hidepaths.Unparsed: "unparsed",
	hidepaths.Said: "said", hidepaths.Refused: "refused",
	hidepaths.Word: "word", hidepaths.Addr: "addr", hidepaths.Data: "data",
}

// sayKinds are the kinds that strict messages alone hides something of.
var sayKinds = []hidepaths.Kind{hidepaths.Said, hidepaths.Refused, hidepaths.Message, hidepaths.JSON, hidepaths.Call, hidepaths.Finding}

// hiddenCol is a column and the SQL for it with what the rules hide masked,
// which reads _hide_row (see hideRow).
type hiddenCol struct{ name, expr string }

// hiddenCols are a format's columns the rules can say something of.
func hiddenCols(f *logformat.Format, r *hidepaths.Rules) []hiddenCol {
	spec := hideSpecs[f.Name]
	fill := make([]string, 0, 2*len(kindFuncs))
	for _, n := range kindFuncs {
		fill = append(fill, "{"+n+"}(", "_hide_"+n+"(_hide_row, ")
	}
	custom := strings.NewReplacer(fill...)
	var out []hiddenCol
	for _, c := range f.Columns {
		sql, several := spec.custom[c.Name]
		inJSON := slices.Contains(spec.structs, c.Name)
		kind, ok := spec.kinds[c.Name]
		if r.Named(c.Name) { // a rule for the values of this name
			col := ""
			switch {
			case several || inJSON || notText[c.Name]:
				col = "CASE WHEN false THEN " + c.Name + " END" // NULL, of its type
			case ok && isJSON(kind):
				col = `CASE WHEN ` + c.Name + ` IS NOT NULL THEN CAST('"` + hidepaths.Hidden + `"' AS JSON) END`
			case ok || slices.Contains(spec.shown, c.Name):
				col = "CASE WHEN " + c.Name + " IS NOT NULL THEN " + logformat.SQLString(hidepaths.Hidden) + " END"
			}
			if col != "" {
				out = append(out, hiddenCol{c.Name, col})
				continue
			}
		}
		if several || inJSON {
			expr := c.Name
			if several {
				expr = custom.Replace(sql)
			}
			if inJSON && r.Loose() {
				expr = "json_transform(_hide_data(_hide_row, CAST(to_json(" + expr + ") AS VARCHAR)), " + logformat.SQLString(logformat.StructType(f.Name, c.Name)) + ")"
			}
			if expr != c.Name {
				out = append(out, hiddenCol{c.Name, expr})
			}
			continue
		}
		if !ok || kind == hidepaths.Word && !r.Loose() || kind == hidepaths.Addr && !r.Addresses() ||
			!r.Paths() && !r.Loose() && !slices.Contains(sayKinds, kind) {
			continue // a number, a time, in shown, or nothing to hide in it
		}
		expr := "_hide_" + kindFuncs[kind] + "(_hide_row, CAST(" + c.Name + " AS VARCHAR))"
		if isJSON(kind) {
			expr = "CAST(" + expr + " AS JSON)"
		}
		out = append(out, hiddenCol{c.Name, expr})
	}
	return out
}

// hideRow is the arguments of _hide_row: the method and URLs that say
// whether a request is hidden.
func hideRow(f *logformat.Format) string {
	spec := hideSpecs[f.Name]
	args := []string{"''", "''", "''"}
	if spec.method != "" {
		args[0] = "coalesce(" + spec.method + ", '')"
	}
	for i, u := range spec.urls {
		args[i+1] = "coalesce(" + u + ", '')"
	}
	return strings.Join(args, ", ")
}

// hideParsed wraps the SELECT that reads a format's lines (its columns
// are f's) in one that hides what the rules do. A column none of them can
// say anything of is left as it is. With coded, the rows are from a table
// that may have codes for hidden records already: those stay.
func hideParsed(f *logformat.Format, parse string, r *hidepaths.Rules, coded bool) string {
	cols := hiddenCols(f, r)
	if hasRecords(f, r) {
		return hideRecords(f, parse, cols, coded)
	}
	if len(cols) == 0 {
		return parse
	}
	replace := make([]string, len(cols))
	for i, c := range cols {
		replace[i] = c.expr + " AS " + c.name
	}
	return "SELECT * EXCLUDE (_hide_row) REPLACE (\n    " + strings.Join(replace, ",\n    ") + ")\n" +
		"FROM (SELECT *, _hide_row(" + hideRow(f) + ") AS _hide_row FROM (" + parse + "))"
}

// hideRecords is hideParsed with a code for each record that is hidden
// (hidepaths.Codes): made from the URL as it was logged, where that differs
// from what is shown, and from the client as it is shown, its label where
// addresses are hidden, so that who opened a record can be looked up
// (recordopens.go). One for a record that is watched gets that one's number
// besides (watched.go).
func hideRecords(f *logformat.Format, parse string, cols []hiddenCol, coded bool) string {
	replace := ""
	if len(cols) > 0 {
		r := make([]string, len(cols))
		for i, c := range cols {
			r[i] = c.expr + " AS " + c.name
		}
		replace = " REPLACE (\n    " + strings.Join(r, ",\n    ") + ")"
	}
	urls, query := urlSQLOf(f)
	hidden := "CASE WHEN _hide_url IS DISTINCT FROM " + urls + " OR _hide_args IS DISTINCT FROM " + query
	code := hidden + `
         THEN _hide_record(CAST(` + f.Dash.Client + ` AS VARCHAR), strftime(time, '%Y-%m-%d'), _hide_url, _hide_args, ` + urls + ", " + query + ") END"
	mark := hidden + " THEN " + watchedFn + "(_hide_url, _hide_args) END"
	drop := "_hide_url, _hide_args"
	if coded {
		code, mark = "coalesce("+recordCol+", "+code+")", "coalesce("+watchedCol+", "+mark+")"
		drop += ", " + recordCol + ", " + watchedCol
	}
	return "SELECT * EXCLUDE (" + drop + "),\n       " + code + " AS " + recordCol + ",\n       " + mark + " AS " + watchedCol + `
FROM (SELECT * EXCLUDE (_hide_row)` + replace + `,
        ` + urls + " AS _hide_url, " + query + ` AS _hide_args
      FROM (SELECT *, _hide_row(` + hideRow(f) + ") AS _hide_row FROM (" + parse + ")))"
}

// urlSQLOf is the SQL for the URL of a request, in a format that has them,
// and for its query where that is in a column of its own.
func urlSQLOf(f *logformat.Format) (urls, query string) {
	spec := hideSpecs[f.Name]
	url := make([]string, len(spec.urls))
	for i, u := range spec.urls {
		url[i] = "nullif(nullif(" + u + ", ''), '-')"
	}
	urls, query = "coalesce("+strings.Join(url, ", ")+", '')", "''"
	for _, c := range f.Columns {
		if spec.kinds[c.Name] == hidepaths.Query {
			query = "coalesce(" + c.Name + ", '')"
		}
	}
	return urls, query
}

func isJSON(kind hidepaths.Kind) bool {
	return kind == hidepaths.JSON || kind == hidepaths.Message || kind == hidepaths.Call || kind == hidepaths.Finding
}

func hideUnparsed(unparsed string) string {
	return "SELECT source_file, _hide_unparsed('', line) AS line FROM (" + unparsed + ")"
}
