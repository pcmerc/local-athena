package urlsecrets

import (
	"regexp"
	"strings"
	"testing"
)

func TestFind(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl"
	cases := []struct {
		url  string
		want string // kind\tparam lines
	}{
		{"https://shop.example.com:443/login?user=ann&password=hunter2", "password\tpassword"},
		{"https://shop.example.com:443/api?access_token=" + jwt, "JWT\taccess_token"},
		{"https://shop.example.com:443/api?token=abcdef123456", "token\ttoken"},
		{"https://shop.example.com:443/api?api_key=AKIAIOSFODNN7EXAMPLE", "AWS access key\tapi_key"},
		{"https://shop.example.com:443/api?api_key=s3cr3t-v4lue-123", "API key or secret\tapi_key"},
		{"https://shop.example.com:443/x?q=AKIAIOSFODNN7EXAMPLE", "AWS access key\tq"},
		{"https://shop.example.com:443/hook/ghp_" + strings.Repeat("a1", 18), "GitHub token\t"},
		{"https://shop.example.com:443/x?t=xoxb-1234567890-abcdef", "Slack token\tt"},
		{"https://shop.example.com:443/x?k=sk_live_" + strings.Repeat("Ab3", 8), "Stripe secret key\tk"},
		{"https://shop.example.com:443/maps?key=AIza" + strings.Repeat("B", 35), "Google API key\tkey"},
		{"https://shop.example.com:443/news?email=ann%40example.com", "email address\temail"},
		{"https://shop.example.com:443/pay?cc=4111+1111+1111+1111", "card number\tcc"},
		{"https://shop.example.com:443/pay?cc=4111-1111-1111-1112", ""},   // fails Luhn
		{"https://shop.example.com:443/order?id=4111111111111111999", ""}, // 19 digits, Luhn fails
		{"https://shop.example.com:443/a;jsessionid=0123456789ABCDEF", "session ID\t"},
		{"https://shop.example.com:443/b?PHPSESSID=0123456789abcdef", "session ID\tphpsessid"},
		{"https://bucket.s3.amazonaws.com/f?X-Amz-Credential=x&X-Amz-Signature=abc123", "signed URL\tx-amz-signature"},
		{"https://shop.example.com:443/search?q=monkey+keyboard&page=2", ""},
		{"https://shop.example.com:443/keys/list?key=short", ""},
		{"https://shop.example.com:443/x?password=", ""},
		{"https://shop.example.com:443/x?" + strings.Repeat("a", 60) + "=" + jwt, "JWT\t?"},
		{"https://shop.example.com:443/x?p%0Aw=" + jwt, "JWT\t?"},
		{"https://shop.example.com:443/x?token=" + jwt + "&token=" + jwt, "JWT\ttoken"},
	}
	for _, c := range cases {
		if got := Encode(Find(c.url)); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.url, got, c.want)
		}
	}
}

func TestMask(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl"
	gh := "ghp_" + strings.Repeat("a1", 18)
	for _, c := range []struct{ in, want string }{
		{"https://shop.example.com:443/login?user=ann&password=hunter2&next=/", "https://shop.example.com:443/login?user=ann&password={secret}&next=/"},
		{"/x?q=AKIAIOSFODNN7EXAMPLE;token=" + jwt, "/x?q={secret};token={secret}"},
		{"/a;jsessionid=0123456789ABCDEF/b?id=5", "/a;jsessionid={secret}/b?id=5"},
		{"/keys/AKIAIOSFODNN7EXAMPLE/x", "/keys/{secret}/x"},
		{"/hook/" + gh + "#" + jwt, "/hook/{secret}#{secret}"},
		{"/hook/%67hp_" + strings.Repeat("a1", 18), "{secret}"}, // escaped: hidden whole
		{"/f?X-Amz-Credential=x&X-Amz-Signature=abc123", "/f?X-Amz-Credential=x&X-Amz-Signature={secret}"},
		{"/news?email=ann%40example.com&pay=4111+1111+1111+1111", "/news?email={secret}&pay={secret}"},
		{"/search?q=monkey+keyboard&page=2&&x", "/search?q=monkey+keyboard&page=2&&x"},
		{"/plain", "/plain"},
	} {
		got := Mask(c.in)
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.in, got, c.want)
		}
		for _, v := range []string{"hunter2", "AKIA", "eyJ", "0123456789ABCDEF", "abc123", "ann%40", "4111", "a1a1a1"} {
			if strings.Contains(got, v) {
				t.Errorf("%s: %s still in the masked %s", c.in, v, got)
			}
		}
	}
	if got := Mask(strings.Repeat("a", MaxURL+10)); len(got) != MaxURL {
		t.Errorf("long: %d", len(got))
	}
}

// Nothing Find finds is missed by the prefilter a query runs first.
func TestPrefilter(t *testing.T) {
	re := regexp.MustCompile("(?i)" + Prefilter)
	for _, u := range []string{
		"/login?password=x1", "/a?pwd=hunter2", "/api?access_token=abcdefgh", "/x?q=AKIAIOSFODNN7EXAMPLE",
		"/x?email=ann%40example.com", "/x?e=ann@example.com", "/pay?cc=4111+1111+1111+1111", "/pay?cc=4111%201111%201111%201111",
		"/pay?cc=378282246310005", "/a;jsessionid=0123456789ABCDEF", "/b?sid=0123456789", "/f?X-Amz-Signature=abc",
		"/x?t=xoxb-1234567890-abcdef", "/maps?key=AIza" + strings.Repeat("B", 35), "/x?k=sk_live_" + strings.Repeat("Ab3", 8),
		"/hook/ghp_" + strings.Repeat("a1", 18), "/x?t=glpat-" + strings.Repeat("x", 20),
	} {
		if len(Find(u)) == 0 {
			t.Errorf("%s: nothing found", u)
		}
		if !re.MatchString(u) {
			t.Errorf("%s: the prefilter skips it", u)
		}
	}
}

func TestIsCard(t *testing.T) {
	for _, c := range []struct {
		v  string
		ok bool
	}{
		{"4111111111111111", true}, {"5555 5555 5555 4444", true}, {"378282246310005", true},
		{"6011111111111117", true}, {"2223003122003222", true}, {"4111111111111112", false},
		{"1234567812345670", false}, {"411111111111", false}, {"4111x111111111111", false},
	} {
		if got := isCard(c.v); got != c.ok {
			t.Errorf("%s: %v", c.v, got)
		}
	}
}

func TestCategory(t *testing.T) {
	if Category(Email) != "personal data" || Category(Signed) != "signed URL" || Category(JWT) != "credential" {
		t.Error("categories")
	}
	if len(Find(strings.Repeat("a", 2*MaxURL)+"?password=x")) != 0 {
		t.Error("read past MaxURL")
	}
}

func TestMaskText(t *testing.T) {
	for in, want := range map[string]string{
		"payment failed for order #":                              "payment failed for order #",
		"password=hunter2 for bob":                                "password={secret} for bob",
		"db_password: \"two words\", next":                        "db_password: {secret}, next",
		`{"api_key":"k-123","user":"bob"}`:                        `{"api_key":{secret},"user":"bob"}`,
		`{"clientSecret": 'x y' }`:                                `{"clientSecret": {secret} }`,
		"GET /x?token=abc&page=2":                                 "GET /x?token={secret}&page=2",
		"Authorization: Bearer abc.def.ghi rejected":              "Authorization: {secret} rejected",
		"sent Bearer abcdefgh#ij to upstream":                     "sent Bearer {secret} to upstream",
		"dial postgres://app:s3cret@db.internal:5432/shop failed": "dial postgres://app:{secret}@db.internal:5432/shop failed",
		// Numbers may be # by now.
		"key AKIAIOSFODNN#EXAMPLE is not valid":                "key {secret} is not valid",
		"bad key wJalrXUtnFEMI#K#MDENGbPxRfiCYEXAMPLEKEY":      "bad key {secret}",
		"NoSuchElementException in OrderServiceImplementation": "NoSuchElementException in OrderServiceImplementation",
		"Task timed out after #.# seconds":                     "Task timed out after #.# seconds",
		"":                                                     "",
	} {
		if got := MaskText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
