package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// The draft is a file --hide-paths takes, with what is likely personal data
// on, the rest off, and nothing out of the logs; hiding by it, there is
// nothing likely left.
func TestHideDraft(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	log := `203.0.113.7 - - [02/Dec/2024:10:10:10 +0000] "GET /patients/5512/chart?dob=1971-03-11 HTTP/1.1" 200 12 "-" "curl/8"
203.0.113.7 - - [02/Dec/2024:10:10:11 +0000] "GET /orders/7?q=Zelda+Quimby HTTP/1.1" 200 12 "-" "curl/8"
a line about Zelda Quimby, zelda@example.org
another about Zelda Qorbin
`
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(file, format string) string {
		t.Helper()
		o := engine.Options{Source: dir}
		if file != "" {
			f, err := hidepaths.Open(file, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			o.Hide = f
		}
		e, err := engine.Open(o)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runHide(ctx, &out, e, cli{format: format}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	draft := run("", "table")
	for _, s := range []string{"\n/**/patients/*\n", "\nfield dob\n", "\ntext {email}\n", "\nnames\n", "\n#text {name}\n", "\n#/*?q\n", "# E-mail addresses: 1 in web_logs_unparsed.line\n"} {
		if !strings.Contains(draft, s) {
			t.Errorf("no %q in\n%s", s, draft)
		}
	}
	for _, s := range []string{"Zelda", "Quimby", "Qorbin", "zelda", "5512", "1971"} {
		if strings.Contains(draft, s) {
			t.Errorf("%s is in the draft", s)
		}
	}
	file := filepath.Join(t.TempDir(), "hide-paths.txt")
	if err := os.WriteFile(file, []byte(draft), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := hidepaths.Parse([]byte(draft), nil)
	if err != nil || rules.Len() != 4 {
		t.Fatalf("%d patterns: %v", rules.Len(), err)
	}
	var left engine.HideFinds
	if err := json.Unmarshal([]byte(run(file, "json")), &left); err != nil || len(left.Finds) != 0 || left.Rows != 4 {
		t.Errorf("left: %+v, %v", left, err)
	}
	all := strings.ReplaceAll(strings.ReplaceAll(draft, "\n#text", "\ntext"), "\n#/", "\n/")
	if err := os.WriteFile(file, []byte(all), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := run(file, "table"); s != "" {
		t.Errorf("with nothing left to hide, wrote\n%s", s)
	}

	for _, c := range []cli{{format: "csv"}, {format: "table", follow: true}, {format: "table", execute: "SELECT 1"}, {format: "table", digest: "09:00"}} {
		if checkHide(c) == nil {
			t.Errorf("%+v is taken", c)
		}
	}
}
