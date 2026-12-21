package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

func clientFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for m := 0; m < 30; m++ { // the client 10.1.1.(m%3): 10.1.1.1 at 10:01, 10:04, … 10:28
		status := 200
		if m == 4 {
			status = 404
		}
		lines = append(lines, albLine(base.Add(time.Duration(m)*time.Minute), status, "10.0.0.1:80", fmt.Sprintf("/p%d", m%2), 0.01))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.1_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
	at := base.Add(5 * time.Minute).Unix()
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcflowlogs/us-east-1/2026/12/10/1_vpcflowlogs_us-east-1_fl-1_20261210T1000Z_h.log.gz"),
		`version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`,
		fmt.Sprintf(`2 123456789010 eni-1 10.1.1.1 10.0.0.5 50000 443 6 10 840 %d %d ACCEPT OK`, at, at+60),
		fmt.Sprintf(`2 123456789010 eni-1 10.0.0.5 10.1.1.1 443 50000 6 10 840 %d %d ACCEPT OK`, at+60, at+120),
		fmt.Sprintf(`2 123456789010 eni-1 10.1.1.12 10.0.0.5 50000 443 6 10 840 %d %d REJECT OK`, at, at+60),
	)
	cw := base.Add(40 * time.Minute)
	g := "/ecs/shop"
	writeGz(t, filepath.Join(dir, "2026/12/10", logformat.ChunkName(cw, "p1", 1, logformat.CloudWatch)),
		cwEvent(t, cw, g, "s", "connection from 10.1.1.1 refused"),
		cwEvent(t, cw.Add(time.Second), g, "s", "connection from 10.1.1.12 ok"),
		cwEvent(t, cw.Add(2*time.Second), g, "s", "upstream=10.1.1.1:443 done"),
		cwEvent(t, cw.Add(3*time.Second), g, "s", "blocked 10.1.1.1."),
		cwEvent(t, cw.Add(4*time.Second), g, "s", "version 10.1.1.1.5 and 210.1.1.1"),
	)
	return dir
}

func TestClientView(t *testing.T) {
	dir := clientFixture(t)
	key := make([]byte, 32)
	rd := redact.New(key)
	e := open(t, Options{Source: dir, Redactor: rd})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	v, err := e.ClientView(ctx, ClientRequest{Client: " 10.1.1.1:443 "})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ClientSource{}
	for _, s := range v.Sources {
		got[s.Table] = s
	}
	if v.Client != "10.1.1.1" || len(v.Sources) != 3 || v.Sources[0].Table != "alb_logs" || len(v.Searched) != 3 {
		t.Fatalf("view: %+v", v)
	}
	alb := got["alb_logs"]
	if alb.Rows != 10 || alb.First != "2026-12-10 10:01:00" || alb.Last != "2026-12-10 10:28:00" || !alb.Traceable {
		t.Errorf("alb: %+v", alb)
	}
	if fmt.Sprint(alb.Statuses) != "[{200 9} {404 1}]" || len(alb.Paths) != 2 || len(alb.Agents) != 2 {
		t.Errorf("alb mix: %v %v %v", alb.Statuses, alb.Paths, alb.Agents)
	}
	if r := alb.Recent.Result; len(r.Rows) != 10 || col(t, r, 0, "time") != "2026-12-10 10:28:00" || !strings.Contains(alb.Recent.SQL, "CAST(client_ip AS VARCHAR) = '10.1.1.1'") {
		t.Errorf("alb recent: %v\n%s", r.Rows, alb.Recent.SQL)
	}
	if vpc := got["vpc_flow_logs"]; vpc.Rows != 2 || fmt.Sprint(vpc.As) != "[{srcaddr 1} {dstaddr 1}]" || vpc.Traceable || vpc.Statuses != nil {
		t.Errorf("vpc: %+v", vpc)
	}
	// Found as a word: not in 10.1.1.12, 10.1.1.1.5 or 210.1.1.1.
	if cw := got["cloudwatch_logs"]; cw.Rows != 3 {
		t.Errorf("cloudwatch: %d rows: %v", cw.Rows, cw.Recent.Result.Rows)
	}
	// One timeline: 10:01 to 10:40:03, a minute a bucket.
	var sum int64
	for _, s := range v.Sources {
		if len(s.Counts) != len(v.Buckets) {
			t.Fatalf("%s: %d counts for %d buckets", s.Table, len(s.Counts), len(v.Buckets))
		}
		for _, n := range s.Counts {
			sum += n
		}
	}
	if v.BucketSeconds != 60 || len(v.Buckets) != 40 || v.Buckets[0] != "2026-12-10T10:01:00Z" || sum != 15 || alb.Counts[0] != 1 || alb.Counts[1] != 0 {
		t.Errorf("timeline: every %d s, %d buckets from %v, %d rows; alb %v", v.BucketSeconds, len(v.Buckets), v.Buckets[:1], sum, alb.Counts)
	}

	// A range narrows it.
	v, err = e.ClientView(ctx, ClientRequest{Client: "10.1.1.1", From: "2026-12-10T10:00:00Z", To: "2026-12-10T10:10:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Sources) != 2 || v.Sources[0].Rows != 3 || v.Sources[1].Rows != 2 {
		t.Errorf("range: %+v", v.Sources)
	}

	// A redacted link's label finds the address.
	v, err = e.ClientView(ctx, ClientRequest{Client: rd.Value(redact.Client, "10.1.1.1")})
	if err != nil || v.Client != "10.1.1.1" {
		t.Errorf("label: %v %+v", err, v)
	}
	if _, err := e.ClientView(ctx, ClientRequest{Client: "client-00000000"}); !errors.Is(err, ErrUnknownLabel) {
		t.Errorf("unknown label: %v", err)
	}

	// Nobody: no sources, no error.
	if v, err := e.ClientView(ctx, ClientRequest{Client: "[2001:DB8::1]"}); err != nil || v.Client != "2001:db8::1" || len(v.Sources) != 0 || len(v.Buckets) != 0 {
		t.Errorf("nobody: %v %+v", err, v)
	}
	for _, bad := range []ClientRequest{
		{Client: "nope"}, {Client: ""}, {Client: "10.1.1.1'--"}, {Client: "10.1.1.1\x00"}, {Client: strings.Repeat("1", 300)},
		{Client: "10.1.1.1", From: "2026-12-10"}, {Client: "10.1.1.1", From: "2026-12-11", To: "2026-12-10"},
	} {
		if _, err := e.ClientView(ctx, bad); err == nil {
			t.Errorf("%+v: no error", bad)
		}
	}
}

// Every format's short row is SQL its table runs.
func TestClientSummaries(t *testing.T) {
	dir := t.TempDir()
	writeEveryFormat(t, dir)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, ts := range e.tablesNow() {
		p := ts.format.Peers()
		if p == nil {
			t.Errorf("%s: no peers", ts.name)
			continue
		}
		q := fmt.Sprintf("SELECT %s FROM %s WHERE %s LIMIT 1", p.Summary, ts.name, clientMatch(p, "203.0.113.1", func(v string) string { return "'" + v + "'" }))
		if _, err := e.Query(context.Background(), q, 1, ""); err != nil {
			t.Errorf("%s: %v\n%s", ts.name, err, q)
		}
	}
	// And an address from the connection logs, across all of them.
	v, err := e.ClientView(context.Background(), ClientRequest{Client: "203.0.113.1"})
	if err != nil || len(v.Sources) == 0 {
		t.Fatalf("%v %+v", err, v)
	}
}
