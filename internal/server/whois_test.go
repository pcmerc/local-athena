package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pcmerc/local-athena/internal/whois"
)

// fakeRegistry is IANA's list and a registry in one, over HTTPS.
func fakeRegistry(t *testing.T, hits *atomic.Int64) *whois.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/boot/ipv4.json":
			fmt.Fprintf(w, `{"services":[[["3.0.0.0/8"],["https://%s/rdap/"]]]}`, r.Host)
		case "/rdap/ip/3.88.14.201":
			hits.Add(1)
			w.Write([]byte(`{"objectClassName":"ip network","name":"AT-88-Z","country":"US","startAddress":"3.80.0.0","endAddress":"3.95.255.255",
"entities":[{"roles":["registrant","abuse"],"vcardArray":["vcard",[["fn",{},"text","Amazon <b>Technologies</b>"],["email",{},"text","abuse@amazonaws.com"]]]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return whois.New(whois.Options{Dir: filepath.Join(t.TempDir(), "whois"), HTTP: srv.Client(), Bootstrap: srv.URL + "/boot/"})
}

func TestWhoisAPI(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/whois", s.Token, `{"ip":"3.88.14.201"}`); code != 409 || out["kind"] != "whois_off" {
		t.Errorf("off: %d %v", code, out)
	}
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["whois"] != false {
		t.Errorf("info says on: %v", info["whois"])
	}
	var hits atomic.Int64
	s.Whois = fakeRegistry(t, &hits)
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["whois"] != true {
		t.Errorf("info says off: %v", info["whois"])
	}
	code, out := do(t, ts, "POST", "/api/whois", s.Token, `{"ip":"3.88.14.201:443"}`)
	if code != 200 || out["ip"] != "3.88.14.201" || out["network"] != "AT-88-Z" || out["org"] != "Amazon <b>Technologies</b>" ||
		fmt.Sprint(out["abuse"]) != "[abuse@amazonaws.com]" || out["range"] != "3.80.0.0 - 3.95.255.255" {
		t.Errorf("lookup: %d %v", code, out)
	}
	if code, out = do(t, ts, "POST", "/api/whois", s.Token, `{"ip":"3.88.14.201"}`); code != 200 || out["cached"] != true || hits.Load() != 1 {
		t.Errorf("again: %d %v (%d)", code, out, hits.Load())
	}
	for body, kind := range map[string]string{`{"ip":"10.0.0.1"}`: "not_public", `{"ip":"203.0.113.13"}`: "not_public",
		`{"ip":"x'; DROP"}`: "error", `{}`: "error", `{"ip":"5.5.5.5"}`: "whois"} {
		code, out := do(t, ts, "POST", "/api/whois", s.Token, body)
		if out["kind"] != kind || code < 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("asked %d times", hits.Load())
	}
	if code, _ := do(t, ts, "POST", "/api/whois", "", `{"ip":"3.88.14.201"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
}

func TestTeamWhois(t *testing.T) {
	f := newTeamFixture(t)
	var hits atomic.Int64
	f.s.Whois = fakeRegistry(t, &hits)
	// alice has every right; bob and carol don't have this one.
	if code, out := f.do(t, f.teamURL, "POST", "/api/whois", f.alice, `{"ip":"3.88.14.201"}`); code != 200 || out["network"] != "AT-88-Z" {
		t.Errorf("alice: %d %v", code, out)
	}
	for _, tok := range []string{f.bob, f.carol} {
		if code, out := f.do(t, f.teamURL, "POST", "/api/whois", tok, `{"ip":"3.88.14.201"}`); code != 403 || out["kind"] != "forbidden" ||
			!strings.Contains(out["error"].(string), "whois") {
			t.Errorf("without the right: %d %v", code, out)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("asked %d times", hits.Load())
	}
}
