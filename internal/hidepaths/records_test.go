package hidepaths

import (
	"net/netip"
	"testing"
)

// recordRules hide with the rules in s, and count: the code they give is
// the number of different records seen before.
func recordRules(t *testing.T, s string) (*Rules, *[]string) {
	t.Helper()
	var seen []string
	return rules(t, s).WithRecords(func(client, day, record string) int {
		seen = append(seen, client+" "+day+" "+record)
		return len(seen)
	}, "k"), &seen
}

func TestRecordCode(t *testing.T) {
	const patients = "/patients/*\n/search?*"
	for _, c := range []struct{ name, url, query, url2, query2, want string }{
		{"a hidden path", "https://ex.com/patients/7", "", "https://ex.com/patients/{hidden}", "", "/patients/7"},
		{"with a / after it", "/patients/7/", "", "/patients/{hidden}", "", "/patients/7"},
		{"with a query", "/patients/7?tab=2&page=3", "", "/patients/{hidden}?{hidden}", "", "/patients/7"},
		{"a parameter that says which", "/patients/view?tab=2&patientId=81", "", "/patients/{hidden}?{hidden}", "", "/patients/view?patientId=81"},
		{"one after a session's", "/patients/view?sessionId=5&docId=81", "", "/patients/{hidden}?{hidden}", "", "/patients/view?docId=81"},
		{"a query of its own", "/patients/view", "mrn=0012", "/patients/{hidden}", "{hidden}", "/patients/view?mrn=0012"},
		{"only the query hidden", "/search?id=5", "", "/search?{hidden}", "", "/search?id=5"},
		{"words searched for", "/search?q=doe", "", "/search?{hidden}", "", ""},
		{"a session alone", "/search?session_id=5", "", "/search?{hidden}", "", ""},
		{"a path that is shown", "/health", "", "/health", "", ""},
		{"none logged", "-", "", "-", "", ""},
		{"nothing", "", "", "", "", ""},
	} {
		r, seen := recordRules(t, patients)
		_, ok := r.RecordCode("192.0.2.1", "2026-12-10", c.url, c.query, c.url2, c.query2)
		if c.want == "" {
			if ok || len(*seen) != 0 {
				t.Errorf("%s: a code, of %q", c.name, *seen)
			}
		} else if !ok || len(*seen) != 1 || (*seen)[0] != "192.0.2.1 2026-12-10 "+c.want {
			t.Errorf("%s: %v, of %q, want %q", c.name, ok, *seen, c.want)
		}
	}
	// None without a key, or when no path is hidden.
	if _, ok := rules(t, patients).RecordCode("c", "d", "/patients/7", "", "/patients/{hidden}", ""); ok {
		t.Error("a code without a key")
	}
	if r, _ := recordRules(t, "text MRN-\\d+"); r.Records() {
		t.Error("codes with no path hidden")
	}
	if (*Rules)(nil).Records() || (*Rules)(nil).WithRecords(nil, "") != nil {
		t.Error("codes without rules")
	}
	// What was imported without them, or with another key, is imported again.
	r := rules(t, patients)
	one, two := r.WithRecords(func(_, _, _ string) int { return 0 }, "one"), r.WithRecords(func(_, _, _ string) int { return 0 }, "two")
	if r.Signature() == one.Signature() || one.Signature() == two.Signature() {
		t.Error("the same signature with other codes")
	}
	// Those of labels are others too.
	labels := rules(t, patients+"\naddresses").WithLabels(func(netip.Addr) string { return "ip-1" }, "k")
	if a, b := one.Codes(), labels.WithRecords(func(_, _, _ string) int { return 0 }, "one").Codes(); a == "" || a == b || a == two.Codes() {
		t.Errorf("codes %q, of labels %q, with another key %q", a, b, two.Codes())
	}
	if c := r.Codes() + (*Rules)(nil).Codes(); c != "" {
		t.Errorf("codes %q without a key", c)
	}
}

func TestRecord(t *testing.T) {
	for url, want := range map[string][2]string{
		"/patients/7":        {"/patients/7", ""},
		"/patients/7/?tab=2": {"/patients/7", ""},
		"https://ex.com:443/view?tab=2&patientId=81&x=1": {"/view", "patientId=81"},
		"/view?session_id=5":                             {"/view", ""},
		"/":                                              {"/", ""},
		"-":                                              {"", ""},
		"":                                               {"", ""},
	} {
		if path, param := Record(url); path != want[0] || param != want[1] {
			t.Errorf("%q: %q and %q, want %q", url, path, param, want)
		}
	}
}
