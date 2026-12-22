package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/logformat"
)

func TestCostCloudFrontRealtime(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "rt/2026/12/01/10/cf-realtime-1-2026-12-01-10-00-00-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d.gz"), cfRealtimeLines...)
	req := DashboardRequest{Table: "cloudfront_realtime_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"}
	ctx := context.Background()
	for _, x := range []struct {
		sampling       int
		requests, logs int64
		note           string
	}{
		{0, 2, 2, "Every request is taken to be in the real-time logs"},
		{10, 20, 2, "--realtime-sampling 10: the real-time logs hold 10% of the requests, so each line counts as 10 requests"},
		{100, 2, 2, "Every request is taken to be in the real-time logs"},
	} {
		e := open(t, Options{Source: dir, RealtimeSampling: x.sampling})
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if got := e.CostTables(); len(got) != 1 || got[0] != "cloudfront_realtime_logs" {
			t.Fatalf("cost tables: %v", got)
		}
		c, err := e.Cost(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if c.Kind != "cloudfront" || !c.Realtime || len(c.Items) != 1 {
			t.Fatalf("sampling %d: %+v", x.sampling, c)
		}
		it := c.Items[0]
		f := float64(x.requests) / 2
		// LAX is the US, FRA Europe: both $0.085 a GB in the first tier, and
		// $0.01 and $0.012 for 10,000 HTTPS requests.
		want := f*(392+512)/gib*0.085 + f*(0.01+0.012)/1e4 + 2*0.01/1e6
		if it.Requests != x.requests || it.HTTPS != x.requests || it.Bytes != int64(f*904) || it.LogLines != x.logs ||
			!near(it.LogCost, 2*0.01/1e6) || !near(it.Total, want) || !near(c.Series[0].Cost, want) {
			t.Errorf("sampling %d: %+v (want %v)", x.sampling, it, want)
		}
		if notes := strings.Join(c.Assumptions, "\n"); !strings.Contains(notes, x.note) || !strings.Contains(notes, "$0.01 a million lines") ||
			strings.Contains(notes, "sc-bytes") || strings.Contains(notes, "cs-protocol") {
			t.Errorf("sampling %d: notes\n%s", x.sampling, notes)
		}
		e.Close()
	}

	// A configuration without sc-bytes or cs-protocol.
	t.Cleanup(func() { _ = logformat.ConfigureCloudFrontRealtime("") })
	if err := logformat.ConfigureCloudFrontRealtime("timestamp, c-ip, sc-status, cs-uri-stem, x-host-header"); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	writePlain(t, filepath.Join(dir, "rt/cf-realtime-1-2026-12-01-10-00-00-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"),
		"1796119260.500\t198.51.100.1\t200\t/logo.png\td111111abcdef8.cloudfront.net")
	e := open(t, Options{Source: dir})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := e.Cost(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Items) != 1 || c.Items[0].Requests != 1 || c.Items[0].HTTPS != 1 || c.Items[0].Bytes != 0 || !near(c.Total, 0.01/1e4+0.01/1e6) {
		t.Fatalf("no bytes, protocol or edge: %+v", c)
	}
	notes := strings.Join(c.Assumptions, "\n")
	for _, s := range []string{"no sc-bytes, so data out isn't counted", "1 of the 1 lines have no cs-protocol: priced as HTTPS", "1 of the lines have no x-edge-location"} {
		if !strings.Contains(notes, s) {
			t.Errorf("no %q in\n%s", s, notes)
		}
	}
	if strings.Contains(notes, "not in the built-in list") {
		t.Errorf("unknown edges:\n%s", notes)
	}
}
