package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func latticeEntry(at, more string) string {
	return `{"serviceNetworkArn":"arn:aws:vpc-lattice:us-east-1:123456789012:servicenetwork/sn-1","resolvedUser":"arn:aws:sts::123456789012:assumed-role/web/i-1",` +
		`"authDeniedReason":"null","requestMethod":"GET","targetGroupArn":"arn:aws:vpc-lattice:us-east-1:123456789012:targetgroup/tg-1","tlsVersion":"TLSv1.3",` +
		`"sslCipher":"TLS_AES_128_GCM_SHA256","userAgent":"curl/8.7.1","serverNameIndication":"orders.example.com","hostHeader":"orders.example.com:443",` +
		`"destinationVpcId":"vpc-b","sourceVpcId":"vpc-a","sourceIpPort":"10.0.1.5:40000","targetIpPort":"10.1.1.5:8080",` +
		`"serviceArn":"arn:aws:vpc-lattice:us-east-1:123456789012:service/svc-1","requestPath":"/api/orders/7?full=1","startTime":"` + at + `","protocol":"HTTP/2",` +
		`"responseCode":200,"bytesReceived":120,"bytesSent":4096,"duration":37,"requestToTargetDuration":4,"responseFromTargetDuration":3,"grpcResponseCode":"-"` + more + `}`
}

// latticeLines: an answer, a target that never did, a caller the service's
// policy turned away, a Lambda function's, a TLS connection passed through
// (which has no request) and one cut short.
var latticeLines = []string{
	latticeEntry("2026-12-01T10:00:00Z", ""),
	latticeWith("2026-12-01T10:01:00Z", `"responseCode":200`, `"responseCode":504`, `"duration":37,"requestToTargetDuration":4,"responseFromTargetDuration":3`, `"duration":10001,"requestToTargetDuration":0,"responseFromTargetDuration":0`),
	latticeWith("2026-12-01T10:02:00Z", `"responseCode":200`, `"responseCode":403`, `"authDeniedReason":"null"`, `"authDeniedReason":"Service"`, `"targetIpPort":"10.1.1.5:8080"`, `"targetIpPort":"-"`,
		`"resolvedUser":"arn:aws:sts::123456789012:assumed-role/web/i-1"`, `"resolvedUser":"Anonymous"`),
	latticeWith("2026-12-01T10:03:00Z", `"targetIpPort":"10.1.1.5:8080"`, `"targetIpPort":"-"`, `"hostHeader":"orders.example.com:443"`, `"hostHeader":"-"`, `"tlsVersion":"TLSv1.3"`, `"tlsVersion":"-"`, `"sourceIpPort":"10.0.1.5:40000"`, `"sourceIpPort":"[fd00::5]:40000"`),
	latticeWith("2026-12-01T10:04:00Z", `"requestMethod":"GET"`, `"requestMethod":"-"`, `"requestPath":"/api/orders/7?full=1"`, `"requestPath":"-"`, `"responseCode":200`, `"responseCode":"-"`),
	latticeEntry("2026-12-01T10:05:00Z", "")[:300],
}

func latticeWith(at string, pairs ...string) string {
	return strings.NewReplacer(pairs...).Replace(latticeEntry(at, `,"callerX509SubjectCN":"new field"`))
}

func TestVPCLattice(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/1/VpcLattice/AccessLogs/us-east-1/2026/12/01/sn-1/1_VpcLatticeAccessLogs_us-east-1_sn-1_20261201T1000Z_a.json.gz"), latticeLines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tables) != 1 || st.Tables[0].Table != "vpc_lattice_logs" || st.Tables[0].Rows != 5 || st.UnparsedRows != 1 {
		t.Fatalf("loaded %+v", st)
	}
	for q, want := range map[string]string{
		`SELECT time, CAST(client_ip AS VARCHAR), client_port, method, url, path, query, protocol, status, bytes_sent, bytes_received, request_time, upstream_time, upstream_addr, host, ssl_protocol,
		   service_id, service_network_id, target_group_id, source_vpc_id, destination_vpc_id, resolved_user, auth_denied_reason, grpc_status FROM vpc_lattice_logs ORDER BY time LIMIT 1`: "2026-12-01 10:00:00|10.0.1.5|40000|GET|/api/orders/7?full=1|/api/orders/7|full=1|HTTP/2|200|4096|120|0.037|0.03|10.1.1.5:8080|orders.example.com|TLSv1.3|svc-1|sn-1|tg-1|vpc-a|vpc-b|arn:aws:sts::123456789012:assumed-role/web/i-1|NULL|NULL",
		"SELECT status, request_time, upstream_time, to_target_ms FROM vpc_lattice_logs WHERE status = 504":                                  "504|10.001|10.001|0",
		"SELECT status, auth_denied_reason, resolved_user, upstream_addr, upstream_time FROM vpc_lattice_logs WHERE status = 403":            "403|Service|Anonymous|NULL|NULL",
		"SELECT CAST(client_ip AS VARCHAR), host, ssl_protocol, record->>'callerX509SubjectCN' FROM vpc_lattice_logs WHERE minute(time) = 3": "fd00::5|NULL|NULL|new field",
		"SELECT method, url, path, status, bytes_sent FROM vpc_lattice_logs WHERE minute(time) = 4":                                          "NULL|NULL|NULL|NULL|4096",
	} {
		if got := rowString(t, e, q); got != want {
			t.Errorf("%s:\n got %s\nwant %s", q, got, want)
		}
	}
	d, err := e.Dashboard(ctx, DashboardRequest{Table: "vpc_lattice_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Labels.Group != "Service" || fmt.Sprint(d.Groups) != "[orders.example.com svc-1]" || len(d.Phases) != 3 {
		t.Errorf("label %s, groups %v, phases %v", d.Labels.Group, d.Groups, d.Phases)
	}
	if got := rowsText(t, d.Panels["totals"].Result, "requests", "s5xx", "s4xx"); got != "5 | 1 | 1" {
		t.Errorf("totals: %s", got)
	}
	tr, err := e.Trace(ctx, TraceRequest{Table: "vpc_lattice_logs", Time: "2026-12-01T10:00:00Z", Client: "10.0.1.5"})
	if err != nil || tr.Table != "vpc_lattice_logs" || len(tr.Request.Result.Rows) != 1 {
		t.Errorf("trace: %+v, %v", tr, err)
	}
}
