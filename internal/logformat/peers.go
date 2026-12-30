package logformat

// Peers says where a format's rows name IP addresses, for the client page:
// every row about one address, across every log.
type Peers struct {
	// Columns hold an address each: the client's, or either end of a flow.
	Columns []string
	// Lists hold any number of them each.
	Lists []string
	// Text, if set, is a column of free text to find the address in, for
	// logs that don't keep it in a column of its own (CloudWatch messages).
	Text string
	// Summary is the select list for a short row: time first.
	Summary string
	// Each, if set, is the column that says which rows are of one thing,
	// the newest of them how it is now: a finding and its updates.
	Each string
}

// Ways are p's columns one at a time.
func (p *Peers) Ways() []Peers {
	var out []Peers
	for _, c := range p.Columns {
		out = append(out, Peers{Columns: []string{c}})
	}
	for _, l := range p.Lists {
		out = append(out, Peers{Lists: []string{l}})
	}
	return out
}

// Name is the column of one of the Ways.
func (p Peers) Name() string { return append(append([]string(nil), p.Columns...), p.Lists...)[0] }

// peers are the formats whose rows aren't requests to trace, or that name
// more addresses than the client.
var peers = map[string]Peers{
	"alb-conn": {Columns: []string{"client_ip"},
		Summary: "time, elb, client_port, listener_port, tls_protocol, tls_cipher, tls_handshake_latency, tls_verify_status, conn_trace_id"},
	"alb-health": {Columns: []string{"target_ip", "ip_address"},
		Summary: "time, elb, target_group_id, target_addr, status, status_code, reason_code, latency, ip_address"},
	"nlb": {Columns: []string{"client_ip"},
		Summary: "time, elb, client_port, listener_id, target_ip, target_port, tls_protocol_version, received_bytes, sent_bytes, incoming_tls_alert"},
	"vpc": {Columns: []string{"srcaddr", "dstaddr", "pkt_srcaddr", "pkt_dstaddr"},
		Summary: "time, interface_id, srcaddr, srcport, dstaddr, dstport, protocol_name AS protocol, action, packets, bytes, flow_direction"},
	"tgw": {Columns: []string{"srcaddr", "dstaddr", "src_nat_addr", "dst_nat_addr"},
		Summary: "time, tgw_attachment_id, srcaddr, srcport, dstaddr, dstport, protocol_name AS protocol, flow_direction, packets, bytes, packets_lost, loss_reason"},
	"lattice-resource": {Columns: []string{"client_ip", "destination_ip", "gateway_ip", "resource_ip"},
		Summary: "time, client_ip, client_port, source_vpc_id, resource_configuration_id, resource_ip, resource_port, protocol, gateway_ip, vpc_endpoint_id"},
	"netfw": {Columns: []string{"src_ip", "dest_ip"},
		Summary: "time, firewall_name, event_type, src_ip, src_port, dest_ip, dest_port, proto, app_proto, action, signature, sni, http_host"},
	"resolver": {Columns: []string{"srcaddr"},
		Summary: "time, vpc_id, query_name, query_type, rcode, answers, srcaddr, firewall_rule_action"},
	"cloudtrail": {Columns: []string{"sourceipaddress"},
		Summary: "time, eventsource, eventname, awsregion, errorcode, useragent"},
	"guardduty": {Columns: []string{"local_ip"}, Lists: []string{"remote_ips"}, Each: "id",
		Summary: "time, severity_level, type, title, resource_type, resource_id, actor, events, first_seen, last_seen, direction, local_port, api, domain, object_key, archived"},
	"securityhub": {Columns: []string{"local_ip"}, Lists: []string{"remote_ips"}, Each: "id",
		Summary: "time, severity_level, kind, product, type, title, resource_type, resource_id, actor, status, events, first_seen, last_seen, direction, local_port, api, domain, object_key, archived"},
	"cloudwatch": {Text: "message",
		Summary: "time, log_group, log_stream, message"},
}

// Peers says where f's rows name IP addresses; nil if they don't.
func (f *Format) Peers() *Peers {
	if p, ok := peers[f.Name]; ok {
		return &p
	}
	if f.Trace != nil && f.Trace.Client != "" {
		return &Peers{Columns: []string{f.Trace.Client}, Summary: f.Trace.Summary}
	}
	return nil
}
