package termsafe

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"plain text, 123":                    "plain text, 123",
		"two\nlines\tand a tab":              "two\nlines\tand a tab",
		"héllo wörld ✓ 日本":                   "héllo wörld ✓ 日本",
		"\x1b]52;c;ZXZpbA==\a":               "␛]52;c;ZXZpbA==␇",
		"\x1b[2K\x1b[1Aok":                   "␛[2K␛[1Aok",
		"a\rb\x00c\x7f":                      "a␍b␀c␡",
		"csi\u009b31m":                       `csi\u009b31m`,
		"left\u202eright":                    `left\u202eright`,
		"bad \xff utf8":                      "bad \ufffd utf8",
		"\u2066isolate\u2069 and \u200fmark": `\u2066isolate\u2069 and \u200fmark`,
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Line("a\nb\tc\x1b"); got != "a↵b c␛" {
		t.Errorf("Line = %q", got)
	}
	for _, in := range []string{"x\x1by", "x\u009by", "x\u202ey", "x\xffy"} {
		for _, r := range Text(in) {
			if r == 0x1b || r == 0x9b || r == 0x202e {
				t.Errorf("Text(%q) kept %U", in, r)
			}
		}
	}
}

func TestJSON(t *testing.T) {
	in := map[string]string{"ua": "x\x1b]0;t\a \u009b \u202e y"}
	b, _ := json.Marshal(in)
	out := JSON(b)
	var back map[string]string
	if err := json.Unmarshal(out, &back); err != nil || back["ua"] != in["ua"] {
		t.Fatalf("%s does not round-trip: %v %q", out, err, back)
	}
	if strings.ContainsAny(string(out), "\x1b\u009b\u202e") {
		t.Fatalf("%q", out)
	}
	if plain := []byte(`{"a":"b"}`); string(JSON(plain)) != string(plain) {
		t.Fatal("changed plain JSON")
	}
}

func TestStrip(t *testing.T) {
	for in, want := range map[string]string{
		"Example Org":            "Example Org",
		"Exa\x1b[31mmple\u202e":  "Exa[31mmple",
		"a\tb\nc\u009b\xff\x7fd": "abcd",
		"Zürich":                 "Zürich",
	} {
		if got := Strip(in); got != want {
			t.Errorf("Strip(%q) = %q, want %q", in, got, want)
		}
	}
}
