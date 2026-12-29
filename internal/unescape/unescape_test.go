package unescape

import "testing"

func TestAll(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                   "plain",
		"Jane%20Roe":              "Jane Roe",
		"Jane%2520Roe":            "Jane Roe",
		`a\/b\x2fc\u002Fd%u002fe`: "a/b/c/d/e",
		"100% of it":              "100% of it",
	} {
		if got, ok := All(in); got != want || !ok {
			t.Errorf("All(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
	deep := "x"
	for range 8 {
		deep = "%25" + deep
	}
	if _, ok := All("%2525252525252541"); ok {
		t.Error("encoded seven times over, and all of it read")
	}
}
