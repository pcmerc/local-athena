package people

import (
	"strings"
	"testing"
	"time"
)

const as = "{hidden}"

func TestPath(t *testing.T) {
	var l Lists
	for in, want := range map[string]string{
		"patients/Zelda_Quimby/report":              "patients/{hidden}/report",
		"/clinics/77/Zelda_Quimby/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/zelda_quimby/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/quimby-zelda/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/zelda.quimby/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/zelda quimby/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Zelda Quimby/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Quimby, Zelda/eeg/3":           "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/QUIMBY^ZELDA^M/eeg/3":          "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/QUIMBY_ZELDA/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/ZeldaQuimby/eeg/3":             "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/QuimbyZelda2026/eeg/3":         "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/ZeldaMcDonald/eeg/3":           "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Zelda_M_Quimby/eeg/3":          "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/J_Smith/eeg/3":                 "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/JSmith/eeg/3":                  "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/j.smith/eeg/3":                 "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Smith_J/eeg/3":                 "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Zelda_de_la_Cruz/eeg/3":        "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Zelda_O'Brien/eeg/3":           "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Li_Wei/eeg/3":                  "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Mark_Baker/eeg/3":              "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Grace-Hopper/eeg/3":            "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Müller_Zoë/eeg/3":              "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Иванов_Пётр/eeg/3":             "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Zylphia_Qorbin/eeg/3":          "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/Zelda_Quimby_1971-03-11/eeg/3": "/clinics/77/{hidden}/eeg/3",
		"/clinics/77/1971-03-11 Zelda Quimby":       "/clinics/77/{hidden}",
		"/clinics/77/{hidden}_Quimby_Zelda":         "/clinics/77/{hidden}",
		"/clinics/77/Zelda_{hidden}":                "/clinics/77/{hidden}",
		"/clinics/77/Quimby_EEG_2024/a":             "/clinics/77/{hidden}/a",
		"/clinics/77/Quimby 2024-12-17/a":           "/clinics/77/{hidden}/a",
		"/clinics/77/Zelda-chart/a":                 "/clinics/77/{hidden}/a",
		"/clinics/Quimby/Zelda/a":                   "/clinics/{hidden}/{hidden}/a",
		"/clinics/Zelda/Quimby":                     "/clinics/{hidden}/{hidden}",
		"/x/Zelda_Quimby.pdf":                       "/x/{hidden}.pdf",
		"/x/Zelda_Quimby.EEG.edf":                   "/x/{hidden}.edf",
		"/x/Zelda_Quimby.xyz":                       "/x/{hidden}",
		`share\Zelda_Quimby\eeg`:                    `share\{hidden}\eeg`,

		"/":                            "",
		"":                             "",
		"/api/v2/orders/8814":          "",
		"/api/order-items/8814":        "",
		"/api/OrderItems/8814":         "",
		"/medical-records/search":      "",
		"/clinics/Quimby/eeg":          "", // one name alone
		"/static/js/jquery.min.js":     "",
		"/static/js/app.4f3a9c21.js":   "",
		"/static/img/logo-dark@2x.png": "",
		"/AWSLogs/123456789012/elasticloadbalancing": "",
		"/acme.orders.v1.OrderService/GetOrder":      "",
		"/wp-content/plugins/contact-form-7":         "",
		"/actuator/health":                           "",
		"/Content-Type/User-Agent":                   "",
		"/a/6f9619ff-8b86-d011-b42d-00cf4fc964ff":    "",
		"/a/x7Kim-93Fa_Lee2b":                        "",
		"/a/{n}/{id}":                                "",
		"/blog/mark-your-calendar":                   "",
		"/blog/how-to-close-a-window":                "",
		"/reset-password/new_password":               "",
	} {
		if want == "" {
			want = in
		}
		if got := l.Path(in, as); got != want {
			t.Errorf("%q reads as %q, not %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"zelda quimby":                  "{hidden}",
		"https://x.example/Jane_Doe/3":  "https://x.example/{hidden}/3",
		"eeg of zelda quimby last week": "{hidden}",
		"blue shoes":                    "blue shoes",
	} {
		if got := l.Value(in, as); got != want {
			t.Errorf("the value %q reads as %q, not %q", in, got, want)
		}
	}
}

func TestText(t *testing.T) {
	var l Lists
	for in, want := range map[string]string{
		"opened Zelda_Quimby for reading":                   "opened {hidden} for reading",
		"opened chart of Zelda Quimby for reading":          "opened chart of {hidden} for reading",
		"chart of Quimby, Zelda":                            "chart of {hidden}",
		"chart of QUIMBY, ZELDA M.":                         "chart of {hidden}.",
		"chart of Zelda M. Quimby.":                         "chart of {hidden}.",
		"chart of Zelda de la Cruz.":                        "chart of {hidden}.",
		"chart of Z. Quimby closed":                         "chart of {hidden} closed",
		"chart of Quimby, Z. closed":                        "chart of {hidden}. closed",
		"chart of Zelda Quimby-Roe closed":                  "chart of {hidden} closed",
		"chart of Mark Green closed":                        "chart of {hidden} closed",
		"chart of Zylphia Qorbin closed":                    "chart of {hidden} closed",
		"Error: Zelda Quimby: Internal Server Error":        "Error: {hidden}: Internal Server Error",
		"The Zelda Quimby Clinic":                           "The {hidden} Clinic",
		"user=zelda.quimby status=ok":                       "user={hidden} status=ok",
		"mail zelda.quimby@example.com now":                 "mail {hidden}@example.com now",
		"s3://b/patients/Zelda_Quimby/x.edf":                "s3://b/patients/{hidden}/x.edf",
		`{"key":"patients/Quimby_Zelda_12/x"}`:              `{"key":"patients/{hidden}/x"}`,
		"PID|1||77||QUIMBY^ZELDA^M||19710311|F":             "PID|1||77||{hidden}||19710311|F",
		"Zelda Quimby":                                      "{hidden}",
		"Zelda Quimby and Mark Baker":                       "{hidden} and {hidden}",
		"a,Zelda,Quimby,b":                                  "a,{hidden},b",
		"Zelda_Quimby/Mark_Baker":                           "{hidden}/{hidden}",
		"renamed JaneDoe to Jane-Doe":                       "renamed {hidden} to {hidden}",
		"wrote Quimby_EEG_2024 in 3 ms":                     "wrote {hidden} in 3 ms",
		"opened chart of zelda quimby":                      "", // in small letters only where they are joined
		"opened chart of Quimby":                            "", // nor is one name alone
		"Internal Server Error":                             "",
		"Content-Type: text/html; X-Amzn-Trace-Id":          "",
		"java.lang.NullPointerException: Cannot invoke":     "",
		"at com.acme.orders.OrderService.get(Order.java:3)": "",
		"ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2":               "",
		"TLS_AES_128_GCM_SHA256":                            "",
		"Mon, 30 Dec 2026 21:37:00 GMT":                     "",
		"SELECT * FROM orders WHERE id = 1":                 "",
		"Connection Reset By Peer":                          "",
		"us-east-1a i-0abc12def3456789a":                    "",
		"":                                                  "",
	} {
		if want == "" {
			want = in
		}
		if got := l.Text(in, as, false); got != want {
			t.Errorf("%q reads as %q, not %q", in, got, want)
		}
		if again := l.Text(want, as, false); again != want {
			t.Errorf("%q isn't left alone: %q", want, again)
		}
	}
	for in, want := range map[string]string{
		"Uploader/2.1 (Zelda Quimby)": "Uploader/2.1 ({hidden})",
		"Uploader/2.1 (Zelda-Quimby)": "Uploader/2.1 ({hidden})",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15":  "",
		"Mozilla/5.0 (Linux; Android 13; SM-S901B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36": "",
		"Mediapartners-Google":  "",
		"Contoso Widgetron/1.0": "",
	} {
		if want == "" {
			want = in
		}
		if got := l.Text(in, as, true); got != want {
			t.Errorf("the user agent %q reads as %q, not %q", in, got, want)
		}
	}
	if got := l.Joined("Zelda Quimby wrote Zelda_Quimby", as); got != "Zelda Quimby wrote {hidden}" {
		t.Errorf("joined: %q", got)
	}
	own := Lists{Own: map[string]bool{"contoso": true, "zelda": true}}
	if got := own.Text("Contoso Fabrikam at Zelda_Quimby, not Jane_Doe", as, false); got != "Contoso Fabrikam at {hidden}, not {hidden}" {
		t.Errorf("own words: %q", got) // Quimby is a name still
	}
}

func TestLists(t *testing.T) {
	for name, text := range map[string]string{"first.txt": firstTxt, "last.txt": lastTxt} {
		seen, n := map[string]bool{}, 0
		for line := range strings.Lines(text) {
			if strings.HasPrefix(line, "#") {
				continue
			}
			for w := range strings.FieldsSeq(line) {
				if seen[w] || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") != "" {
					t.Errorf("%s: %q is there twice, or isn't a word in small letters", name, w)
				}
				seen[w] = true
				n++
			}
		}
		if n < 5000 {
			t.Errorf("%s has only %d names", name, n)
		}
	}
}

// However long and whatever is in it, it takes no longer than it is long.
func TestTime(t *testing.T) {
	var l Lists
	for _, part := range []string{"Zelda ", "Zelda_", "Z", "Z.", "zZ", "'", "Zelda'", "Zelda, ", "{hidden}", "/Zelda", "\xff", "é", "de ", "1a", "Zelda.Quimby/"} {
		s := strings.Repeat(part, 1<<20/len(part))
		start := time.Now()
		l.Text(s, as, false)
		l.Path(s, as)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("1 MB of %q takes %s", part, d)
		}
	}
}

func FuzzText(f *testing.F) {
	for _, s := range []string{"Zelda_Quimby/x", "Quimby, Zelda M. \xff", "{hidden}Zelda'’", "ZeldaMcDonald.pdf"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var l Lists
		l.Text(s, as, false)
		l.Text(s, as, true)
		l.Joined(s, as)
		l.Path(s, as)
		l.Value(s, as)
	})
}

func BenchmarkText(b *testing.B) {
	var l Lists
	s := "2026-12-17T10:00:01Z INFO OrderService Order 8814 for customer 77 saved to orders-table in 12 ms, trace Root=1-67a2b3c4-5d6e7f8091a2b3c4d5e6f708"
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		l.Text(s, as, false)
	}
}

func BenchmarkPath(b *testing.B) {
	var l Lists
	for b.Loop() {
		l.Path("/api/v2/order-items/8814/line-details", as)
	}
}
