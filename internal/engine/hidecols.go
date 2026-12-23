package engine

import (
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Where a request's path is in each kind of log, for hiding it (hide.go).
// Every column that holds text is named here, in shown if no path can be in
// it; TestHideColumnsKnown fails for one that isn't.

// hideSpec says how a format's columns are hidden.
type hideSpec struct {
	// method and urls are the request's method and URL (or path): what
	// says whether the request is hidden. "" for logs of other things.
	method string
	urls   []string
	kinds  map[string]hidepaths.Kind // by column
	custom map[string]string         // by column: SQL for one that holds several values
	shown  []string
}

// cols reads "url: request_url other; text: message" as columns by kind.
func cols(spec string) map[string]hidepaths.Kind {
	kinds := map[string]hidepaths.Kind{
		"path": hidepaths.Path, "url": hidepaths.URL, "query": hidepaths.Query, "link": hidepaths.Link, "line": hidepaths.RequestLine,
		"method": hidepaths.Method, "protocol": hidepaths.Protocol, "text": hidepaths.Text, "agent": hidepaths.Agent, "rest": hidepaths.Rest,
		"json": hidepaths.JSON, "message": hidepaths.Message, "call": hidepaths.Call,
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
		kinds: cols("url: url; path: path; query: query; method: method; protocol: protocol; agent: user_agent; " + more),
		shown: strings.Fields("client_ip upstream_addr host ssl_protocol ssl_cipher " + shown),
	}
}

var hideSpecs = func() map[string]hideSpec {
	m := map[string]hideSpec{
		"alb": {
			method: "request_verb", urls: []string{"request_url", "transformed_uri"},
			kinds: cols("url: request_url transformed_uri; link: redirect_url; method: request_verb; protocol: request_proto; agent: user_agent; rest: extra"),
			shown: strings.Fields(`type elb client_ip target_ip ssl_cipher ssl_protocol target_group_arn trace_id domain_name chosen_cert_arn matched_rule_priority
				actions_executed error_reason target_port_list target_status_code_list classification classification_reason conn_trace_id transformed_host request_transform_status`),
		},
		"elb": {
			method: "request_verb", urls: []string{"url"},
			kinds: cols("url: url; method: request_verb; protocol: protocol; agent: user_agent; rest: extra"),
			shown: strings.Fields("timestamp elb_name request_ip backend_ip ssl_cipher ssl_protocol"),
		},
		"cloudfront": {
			method: "method", urls: []string{"uri"},
			kinds: cols("url: uri; query: query_string; link: referrer; method: method; agent: user_agent; text: cookie"),
			shown: strings.Fields(`location request_ip host result_type request_id host_header request_protocol xforwarded_for ssl_protocol ssl_cipher response_result_type
				http_version fle_status x_edge_detailed_result_type sc_content_type c_country`),
		},
		"cloudfront-realtime": {
			method: "method", urls: []string{"uri", "uri_stem"},
			kinds: cols("url: uri uri_stem; query: query_string; link: referrer; method: method; agent: user_agent; text: cookie; rest: headers cmcd_content_id cmcd_next_object_request cmcd_next_range_request"),
			shown: strings.Fields(`request_ip request_protocol host_header location request_id host http_version ip_version response_result_type xforwarded_for ssl_protocol ssl_cipher
				result_type fle_status sc_content_type x_edge_detailed_result_type c_country accept_encoding accept cache_behavior_path_pattern header_names
				primary_distribution_id primary_distribution_dns_name cmcd_encoded_bitrate cmcd_buffer_length cmcd_buffer_starvation cmcd_object_duration cmcd_deadline
				cmcd_measured_throughput cmcd_object_type cmcd_playback_rate cmcd_requested_maximum_throughput cmcd_streaming_format cmcd_session_id cmcd_stream_type
				cmcd_startup cmcd_top_bitrate cmcd_version`),
		},
		"s3": {
			urls:  []string{"key"},
			kinds: cols("path: key; line: request_uri; link: referrer; agent: useragent; rest: extra"),
			shown: strings.Fields(`bucketowner bucket_name requestdatetime remoteip requester requestid operation errorcode versionid hostid sigv ciphersuite authtype endpoint
				tlsversion accesspointarn aclrequired`),
		},
		"web": webSpec("link: referrer; rest: extra", "remote_user x_forwarded_for request_id"),
		"haproxy": webSpec("link: referrer; text: request_cookie response_cookie; rest: request_headers response_headers extra",
			"sni frontend backend server termination_state"),
		"envoy": webSpec("text: response_code_details connection_termination_details upstream_transport_failure_reason route_name; json: record; rest: extra",
			"x_forwarded_for request_id response_flags upstream_cluster upstream_local_address downstream_local_address downstream_remote_address sni"),
		"traefik": webSpec("link: referrer; json: record; rest: extra",
			"remote_user scheme x_forwarded_for request_id router service service_url entrypoint trace_id"),
		"cloudflare": webSpec("link: referrer; json: record",
			"scheme request_id country device_type colo cache_status security_action security_rule_id security_rule_description zone"),
		"lattice": webSpec("text: auth_denied_reason failure_reason; json: record",
			`sni service_id service_network_id target_group_id source_vpc_id destination_vpc_id resolved_user caller_principal listener_type service_arn service_network_arn target_group_arn`),
		"apigw": {
			method: "method", urls: []string{"path"},
			kinds: cols("url: path; text: route error_message integration_error authorizer_error; method: method; protocol: protocol; agent: user_agent; json: record"),
			shown: strings.Fields("request_id extended_request_id client_ip integration_request_id domain_name api_id stage caller user xray_trace_id"),
		},
		"waf": {
			method: "httpmethod", urls: []string{"uri"},
			kinds: cols(`url: uri; query: args; method: httpmethod; agent: user_agent;
				json: terminatingrulematchdetails rulegrouplist ratebasedrulelist nonterminatingmatchingrules requestheadersinserted captcharesponse challengeresponse oversizefields`),
			custom: map[string]string{"httprequest": `CASE WHEN httprequest IS NOT NULL THEN struct_update(httprequest,
        uri := {url}(httprequest.uri), args := {query}(httprequest.args), fragment := {rest}(httprequest.fragment), httpMethod := {method}(httprequest.httpMethod),
        headers := list_transform(httprequest.headers, lambda h: {'name': h.name, 'value': _hide_header(_hide_row, h.name, h.value)})) END`},
			shown: strings.Fields("webaclid terminatingruleid terminatingruletype action httpsourcename httpsourceid labels ja3fingerprint ja4fingerprint client_ip country host"),
		},
		"netfw": {
			urls:  []string{"http_url"},
			kinds: cols("url: http_url; json: event_json"),
			custom: map[string]string{"event": `CASE WHEN event.http IS NULL THEN event ELSE struct_update(event,
        http := struct_update(event.http, url := {url}(event.http.url), http_user_agent := {agent}(event.http.http_user_agent))) END`},
			shown: strings.Fields("firewall_name availability_zone log_type event_type src_ip dest_ip proto app_proto action signature category sni http_host"),
		},
		"cloudtrail": {
			kinds: cols("agent: useragent; call: errormessage requestparameters responseelements additionaleventdata serviceeventdetails"),
			custom: map[string]string{
				"resources": `list_transform(resources, lambda x: {'ARN': {call}(x.ARN), 'accountId': x.accountId, 'type': x."type"})`},
			shown: strings.Fields(`eventversion useridentity eventtime eventsource service eventname awsregion sourceipaddress errorcode requestid eventid eventtype
				apiversion recipientaccountid sharedeventid vpcendpointid eventcategory tlsdetails actor`),
		},
		"cloudwatch": {
			kinds: cols("text: message; message: fields"),
			shown: strings.Fields("log_group log_stream event_id level request_id function_name platform_event"),
		},
	}
	// Logs of connections, packets and names, which have no paths.
	for _, n := range []string{"nlb", "alb-conn", "alb-health", "vpc", "tgw", "resolver"} {
		m[n] = hideSpec{shown: []string{"*"}}
	}
	web := m["web"]
	web.custom = map[string]string{"fields": `CASE WHEN fields IS NOT NULL THEN
        map_from_entries(list_transform(map_entries(fields), lambda x: {'key': x.key, 'value': _hide_field(_hide_row, x.key, x.value)})) END`}
	m["web"] = web
	return m
}()

// kindFuncs are the kinds' names in SQL: _hide_url(row, value).
var kindFuncs = map[hidepaths.Kind]string{
	hidepaths.Path: "path", hidepaths.URL: "url", hidepaths.Query: "query", hidepaths.Link: "link", hidepaths.RequestLine: "line",
	hidepaths.Method: "method", hidepaths.Protocol: "protocol", hidepaths.Text: "text", hidepaths.Agent: "agent", hidepaths.Rest: "rest",
	hidepaths.JSON: "json", hidepaths.Message: "message", hidepaths.Call: "call", hidepaths.Unparsed: "unparsed",
}

// hideParsed wraps the SELECT that reads a format's lines (its columns
// are f's) in one that hides what the rules do.
func hideParsed(f *logformat.Format, parse string) string {
	spec := hideSpecs[f.Name]
	if slices.Contains(spec.shown, "*") {
		return parse
	}
	fill := make([]string, 0, 2*len(kindFuncs))
	for _, n := range kindFuncs {
		fill = append(fill, "{"+n+"}(", "_hide_"+n+"(_hide_row, ")
	}
	custom := strings.NewReplacer(fill...)
	var replace []string
	for _, c := range f.Columns {
		if sql, ok := spec.custom[c.Name]; ok {
			replace = append(replace, custom.Replace(sql)+" AS "+c.Name)
			continue
		}
		kind, ok := spec.kinds[c.Name]
		if !ok {
			continue // a number, a time, or in shown
		}
		expr := "_hide_" + kindFuncs[kind] + "(_hide_row, CAST(" + c.Name + " AS VARCHAR))"
		if kind == hidepaths.JSON || kind == hidepaths.Message || kind == hidepaths.Call && c.Name != "errormessage" {
			expr = "CAST(" + expr + " AS JSON)"
		}
		replace = append(replace, expr+" AS "+c.Name)
	}
	args := []string{"''", "''", "''"}
	if spec.method != "" {
		args[0] = "coalesce(" + spec.method + ", '')"
	}
	for i, u := range spec.urls {
		args[i+1] = "coalesce(" + u + ", '')"
	}
	return "SELECT * EXCLUDE (_hide_row) REPLACE (\n    " + strings.Join(replace, ",\n    ") + ")\n" +
		"FROM (SELECT *, _hide_row(" + strings.Join(args, ", ") + ") AS _hide_row FROM (" + parse + "))"
}

func hideUnparsed(unparsed string) string {
	return "SELECT source_file, _hide_unparsed('', line) AS line FROM (" + unparsed + ")"
}
