package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
)

const abuseKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeAbuseIPDB knows one address; for another the key's day is used up.
func fakeAbuseIPDB(t *testing.T, hits *atomic.Int64) *abuseipdb.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch ip := r.URL.Query().Get("ipAddress"); {
		case r.Header.Get("Key") != abuseKey:
			w.WriteHeader(http.StatusUnauthorized)
		case ip == "3.88.14.201":
			fmt.Fprint(w, `{"data":{"ipAddress":"3.88.14.201","abuseConfidenceScore":64,"totalReports":12,"numDistinctUsers":7,"isp":"<img src=x onerror=alert(1)>","lastReportedAt":"2026-12-20T20:55:14+00:00"}}`)
		case ip == "8.8.8.8":
			w.Header().Set("Retry-After", "3700")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	return abuseipdb.New(abuseipdb.Options{Key: abuseKey, Dir: filepath.Join(t.TempDir(), "abuseipdb"), HTTP: srv.Client(), Base: srv.URL})
}

func TestAbuseIPDBAPI(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/abuseipdb", s.Token, `{"ip":"3.88.14.201"}`); code != 409 || out["kind"] != "abuseipdb_off" {
		t.Errorf("without a key: %d %v", code, out)
	}
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["abuseipdb"] != false {
		t.Errorf("info says on: %v", info["abuseipdb"])
	}
	var hits atomic.Int64
	s.AbuseIPDB = fakeAbuseIPDB(t, &hits)
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["abuseipdb"] != true || strings.Contains(fmt.Sprint(info), abuseKey) {
		t.Errorf("info says off, or the key: %v", info)
	}
	code, out := do(t, ts, "POST", "/api/abuseipdb", s.Token, `{"ip":"3.88.14.201:443"}`)
	if code != 200 || out["ip"] != "3.88.14.201" || out["score"] != 64.0 || out["reports"] != 12.0 || out["users"] != 7.0 || out["days"] != 90.0 ||
		out["last"] != "2026-12-20T20:55:14Z" || strings.Contains(fmt.Sprint(out), abuseKey) {
		t.Errorf("check: %d %v", code, out)
	}
	if code, out = do(t, ts, "POST", "/api/abuseipdb", s.Token, `{"ip":"3.88.14.201"}`); code != 200 || out["cached"] != true || hits.Load() != 1 {
		t.Errorf("again: %d %v (%d)", code, out, hits.Load())
	}
	// What isn't an address of the internet's, a hidden one's label among
	// them, isn't sent.
	for body, kind := range map[string]string{`{"ip":"10.0.0.1"}`: "not_public", `{"ip":"203.0.113.13"}`: "not_public",
		`{"ip":"x'; DROP"}`: "error", `{"ip":"ip-0123456789ab"}`: "error", `{}`: "error"} {
		if code, out := do(t, ts, "POST", "/api/abuseipdb", s.Token, body); out["kind"] != kind || code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("asked %d times", hits.Load())
	}
	if code, out := do(t, ts, "POST", "/api/abuseipdb", s.Token, `{"ip":"8.8.8.8"}`); code != 429 || out["kind"] != "busy" || !strings.Contains(fmt.Sprint(out["error"]), "used up") {
		t.Errorf("used up: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/abuseipdb", s.Token, `{"ip":"5.5.5.5"}`); code != 502 || out["kind"] != "abuseipdb" {
		t.Errorf("broken: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/abuseipdb", "", `{"ip":"3.88.14.201"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
}

// It goes by the whois right: both send an address out.
func TestTeamAbuseIPDB(t *testing.T) {
	f := newTeamFixture(t)
	var hits atomic.Int64
	f.s.AbuseIPDB = fakeAbuseIPDB(t, &hits)
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuseipdb", f.alice, `{"ip":"3.88.14.201"}`); code != 200 || out["score"] != 64.0 {
		t.Errorf("alice: %d %v", code, out)
	}
	for _, tok := range []string{f.bob, f.carol} {
		if code, out := f.do(t, f.teamURL, "POST", "/api/abuseipdb", tok, `{"ip":"3.88.14.201"}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("without the right: %d %v", code, out)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("asked %d times", hits.Load())
	}
}
