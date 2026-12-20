package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

func tlsLine(at time.Time, cipher, proto string) string {
	return strings.Replace(albLine(at, 200, "10.0.0.1:80", "/", 0.01), `" - - arn:tg`, `" `+cipher+" "+proto+" arn:tg", 1)
}

func TestTLSPanels(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	at := func(m, s int) time.Time { return base.Add(time.Duration(m)*time.Minute + time.Duration(s)*time.Second) }
	var lines []string
	for i := 0; i < 10; i++ {
		lines = append(lines, tlsLine(at(i, 0), "TLS_AES_128_GCM_SHA256", "TLSv1.3"))
	}
	for i := 0; i < 5; i++ {
		lines = append(lines, tlsLine(at(i, 10), "ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2"))
	}
	lines = append(lines, tlsLine(at(0, 20), "ECDHE-RSA-AES128-SHA256", "TLSv1.2"), tlsLine(at(3, 20), "ECDHE-RSA-AES128-SHA256", "TLSv1.2"),
		tlsLine(at(0, 30), "AES128-GCM-SHA256", "TLSv1.2"))
	for i := 0; i < 3; i++ { // client 10.1.1.1: minute 1, 4, 7
		lines = append(lines, tlsLine(at(1+3*i, 40), "AES128-SHA", "TLSv1"))
	}
	lines = append(lines, albLine(at(2, 50), 200, "10.0.0.1:80", "/", 0.01), albLine(at(5, 50), 200, "10.0.0.1:80", "/", 0.01))
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	tls := d.Panels["tls"].Result
	want := [][3]string{
		{"TLSv1.3", "10", "ok"}, {"TLSv1.2", "5", "ok"}, {"TLSv1", "3", "old protocol"},
		{"TLSv1.2", "2", "CBC cipher"}, {"none", "2", "not encrypted (plain HTTP)"}, {"TLSv1.2", "1", "no forward secrecy"},
	}
	if len(tls.Rows) != len(want) {
		t.Fatalf("tls: %v", tls.Rows)
	}
	for i, w := range want {
		if got := [3]string{col(t, tls, i, "tls_version"), col(t, tls, i, "requests"), col(t, tls, i, "note")}; got != w {
			t.Errorf("tls row %d: %v, want %v", i, got, w)
		}
	}
	pol := d.Panels["tls_policy"].Result
	for i, w := range [][3]string{{"TLS 1.2 or newer", "3", "14.29"}, {"TLS 1.2+ with forward secrecy and GCM/ChaCha20 only", "6", "28.57"}, {"TLS 1.3 only", "11", "52.38"}} {
		if got := [3]string{col(t, pol, i, "policy"), col(t, pol, i, "would_fail"), col(t, pol, i, "share %")}; got != w {
			t.Errorf("policy row %d: %v, want %v", i, got, w)
		}
	}
	cl := d.Panels["tls_clients"].Result
	if len(cl.Rows) != 1 || col(t, cl, 0, "client_ip") != "10.1.1.1" || col(t, cl, 0, "requests") != "3" || col(t, cl, 0, "tls_version") != "TLSv1" ||
		col(t, cl, 0, "user_agent") != "agent/2" || col(t, cl, 0, "cipher") != "AES128-SHA" {
		t.Errorf("clients: %v %v", cl.Columns, cl.Rows)
	}

	// The filter: one version, or none for plain HTTP.
	for v, n := range map[string]string{"TLSv1": "3", "none": "2", "TLSv1.3": "10"} {
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{TLS: v}})
		if err != nil || col(t, d.Panels["totals"].Result, 0, "requests") != n {
			t.Errorf("tls=%s: %v", v, err)
		}
	}
	for _, v := range []string{"tlsv1", "TLSv1' OR '1'='1", "TLSv1.4", " TLSv1"} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{TLS: v}}); err == nil {
			t.Errorf("tls=%q accepted", v)
		}
	}
	if _, err := (DashboardFilter{TLS: "TLSv1"}).where(&logformat.Dash{Status: "s"}, "x", false, false, quote); err == nil {
		t.Error("TLS filter on logs without TLS accepted")
	}
}
