package logwho

import "testing"

const (
	chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	phone  = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
	pixel  = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
	ie     = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"
)

func TestAgent(t *testing.T) {
	for line, want := range map[string]string{
		"2026-12-10T10:00:00.000Z\t5608:34\t\tUser:jane\tIP Address: 203.0.113.7\t" + chrome + "\tLogin succeeded": chrome,
		"login ok user=jane ua=" + phone + " in 31 ms":                                                             phone,
		`{"user":"jane","userAgent":"` + pixel + `","ok":true}`:                                                    pixel,
		`{"user":"jane","ua":"Mozilla\/5.0 (X11; Linux x86_64; rv:127.0) Gecko\/20100101 Firefox\/127.0"}`:         "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
		"jane 203.0.113.7 " + ie + " 200":                                                                          ie,
		"jane Mozilla/5.0+(Windows+NT+10.0;+WOW64;+Trident/7.0;+rv:11.0)+like+Gecko 200 0":                         ie,
		`user=jane user_agent="Shop App/3.1 (iPhone; iOS 17.5)" ip=203.0.113.7`:                                    "Shop App/3.1 (iPhone; iOS 17.5)",
		"User: jane\tUser-Agent: okhttp/4.9.3\tPOST /login":                                                        "okhttp/4.9.3",
		`{"http_user_agent": "curl/8.5.0"}`:                                                                        "curl/8.5.0",
		`{"userAgent": "-"}`:                                                                                       "",
		`{"user_agent": "{hidden}"}`:                                                                               "",
		"agent 7 of user jane started":                                                                             "",
		"Mozillas are big":                                                                                         "",
		"Login failed for user jane from 203.0.113.7":                                                              "",
	} {
		if got := Agent(line); got != want {
			t.Errorf("%s:\n%q\nwant\n%q", line, got, want)
		}
	}
}

// Read says what the other functions do.
func TestRead(t *testing.T) {
	for _, line := range []string{
		"2026-12-10T10:00:00.000Z\t5608:34\t\tUser:jane\tIP Address: 203.0.113.7\t" + chrome,
		"Login failed for user jane from 203.0.113.7",
		"Login failed",
		"worker 7 finished in 31 ms",
		"rate limit exceeded user=jane ip=203.0.113.7",
		"GET /reports 200 from 203.0.113.9",
		"",
	} {
		did, ip, who, agent := Read(line)
		name, _ := Find(line)
		if did != Login(line) || ip != Addr(line) || who != name || agent != Agent(line) {
			t.Errorf("%s: %q, %q, %q, %q", line, did, ip, who, agent)
		}
	}
}

func BenchmarkRead(b *testing.B) {
	line := "2026-12-10T10:00:00.000Z\t5608:34\t\tUser:jane.roe\tIP Address: 203.0.113.7\tMozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	b.Run("agent", func(b *testing.B) {
		for b.Loop() {
			Agent(line)
		}
	})
	b.Run("read", func(b *testing.B) {
		for b.Loop() {
			Read(line)
		}
	})
	b.Run("plain", func(b *testing.B) {
		for b.Loop() {
			Read("2026-12-10T10:00:00.000Z [INFO] loaded 12 rows from the orders table in 31 ms, cache hit ratio 0.98, pool 4/16")
		}
	})
}
