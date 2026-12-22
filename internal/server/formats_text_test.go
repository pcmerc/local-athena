package server

import (
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// TestPageNamesFormats: the page's two tooltips name the same HTTP logs as
// the messages from Go.
func TestPageNamesFormats(t *testing.T) {
	js, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"The dashboard charts HTTP logs (" + logformat.HTTPLogs + "), ",
		"Traces follow requests (" + logformat.HTTPLogs + " and WAF logs)",
	} {
		if !strings.Contains(string(js), s) {
			t.Errorf("app.js doesn't say %q", s)
		}
	}
}
