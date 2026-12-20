package routes

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/duckdb/duckdb-go/v2"
)

func mustParse(t *testing.T, src string) *Set {
	t.Helper()
	s, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestMatch(t *testing.T) {
	s := mustParse(t, `
# the app's routes
/users/{id}
/users/me            # written out: before {id}
/users/{id}/orders
/users/{id}/orders/{order}
/files/report.{format}
/files/{name}.{format}
/files/{name}
/static/*
/v1/*/health
/
/a/*
/a/b/c
`)
	cases := map[string]string{
		"/users/7":                "/users/{id}",
		"/users/7/":               "/users/{id}",
		"/users/me":               "/users/me",
		"/users/me/orders":        "/users/{id}/orders",
		"/users/alice/orders/9":   "/users/{id}/orders/{order}",
		"/files/report.csv":       "/files/report.{format}",
		"/files/q1.csv":           "/files/{name}.{format}",
		"/files/readme":           "/files/{name}",
		"/static/app.js":          "/static/*",
		"/static/js/app.js":       "/static/*",
		"/v1/eu/health":           "/v1/*/health",
		"/":                       "/",
		"/a/b/c":                  "/a/b/c",
		"/a/b/d":                  "/a/*", // the written-out branch fails, the trailing * catches it
		"/a/b":                    "/a/*",
		"/users/7/orders/9/items": "",
		"/static":                 "", // a trailing * needs a segment
		"/users//orders":          "", // {id} is not empty
		"":                        "",
		"users/7":                 "",
		"-":                       "",
	}
	for p, want := range cases {
		got, ok := s.Match(p)
		if got != want || ok != (want != "") {
			t.Errorf("Match(%q) = %q, %v; want %q", p, got, ok, want)
		}
	}
	if s.Len() != 12 || s.Kind() != "routes file" {
		t.Errorf("Len %d, Kind %q", s.Len(), s.Kind())
	}
	if g := s.Group("/orders/123/items/9"); g != "/orders/{n}/items/{n}" {
		t.Errorf("Group without a route = %q", g)
	}
	var none *Set
	if g := none.Group("/users/7"); g != "/users/{n}" {
		t.Errorf("nil Set Group = %q", g)
	}
}

func TestDuplicatesAndErrors(t *testing.T) {
	s := mustParse(t, "/users/{id}\n/users/{name}\n/x/*\n/x/*/\n")
	if s.Len() != 2 || len(s.Warnings()) != 2 || !strings.Contains(s.Warnings()[0], "line 2: /users/{name} matches the same paths as /users/{id}") {
		t.Errorf("Len %d, warnings %q", s.Len(), s.Warnings())
	}
	for src, want := range map[string]string{
		"users/{id}":                        "line 1: \"users/{id}\": a pattern starts with /",
		"/a\n/b?x=1":                        "line 2: \"/b?x=1\": a pattern is a path, without ? or #",
		"/a /b":                             "line 1: one pattern per line",
		"/a/{id":                            "line 1: \"/a/{id\": a { without its }",
		"/a/x*.js":                          "* stands for a whole segment",
		"# nothing\n\n":                     "no routes in this routes file",
		"/a\x00":                            "control characters",
		"/" + strings.Repeat("a", 2000):     "at most 1024 bytes",
		"\xff\xfe":                          "not text",
		`{"paths": {}}`:                     `no "openapi" or "swagger" field`,
		`{"openapi": "3.0.0", "paths": {}}`: "no routes in this OpenAPI description",
	} {
		_, err := Parse([]byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%.30q) = %v; want %q", src, err, want)
		}
	}
	// Too many routes.
	var b strings.Builder
	for i := 0; i <= MaxRoutes; i++ {
		fmt.Fprintf(&b, "/r%d\n", i)
	}
	if _, err := Parse([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "at most 10000 routes") {
		t.Errorf("too many: %v", err)
	}
}

func TestOpenAPI(t *testing.T) {
	js := `{
  "openapi": "3.0.3",
  "servers": [{"url": "https://{env}.example.com/api/v1/"}, {"url": "/api/v1"}, {"url": "https://example.com"}],
  "paths": {
    "/pets": {"get": {}},
    "/pets/{petId}": {"get": {}},
    "/pets/{petId}/photo.{ext}": {},
    "x-internal": {},
    "bad path": {}
  }
}`
	s := mustParse(t, js)
	if s.Kind() != "OpenAPI description" || s.Len() != 6 {
		t.Fatalf("kind %q, %d routes: %q", s.Kind(), s.Len(), s.Patterns())
	}
	for p, want := range map[string]string{
		"/api/v1/pets/42":            "/api/v1/pets/{petId}",
		"/pets/42":                   "/pets/{petId}",
		"/api/v1/pets/42/photo.jpeg": "/api/v1/pets/{petId}/photo.{ext}",
	} {
		if got, _ := s.Match(p); got != want {
			t.Errorf("Match(%q) = %q; want %q", p, got, want)
		}
	}

	yaml := `# generated
openapi: 3.1.0
info:
  title: Shop
  description: |
    Paths such as /not/a/route: in text.
servers:
  - url: 'https://shop.example.com/v2'
    description: production
paths:
  /orders:
    get:
      summary: list
      parameters:
        - name: '/x'
  '/orders/{orderId}':
    $ref: '#/components/pathItems/order'
  "/orders/{orderId}/items/{item}": {}
  /orders/{orderId}/cancel: # comment
    post: {}
components:
  pathItems:
    /not-a-route: {}
`
	s = mustParse(t, yaml)
	want := []string{"/v2/orders", "/v2/orders/{orderId}", "/v2/orders/{orderId}/cancel", "/v2/orders/{orderId}/items/{item}"}
	if got := s.Patterns(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("YAML routes = %q; want %q", got, want)
	}
	if got, _ := s.Match("/v2/orders/A1/cancel"); got != "/v2/orders/{orderId}/cancel" {
		t.Errorf("YAML match = %q", got)
	}

	swagger := "swagger: '2.0'\nbasePath: /api\npaths:\n  /a/{b}:\n    get: {}\n"
	s = mustParse(t, swagger)
	if got, _ := s.Match("/api/a/1"); got != "/api/a/{b}" {
		t.Errorf("Swagger basePath match = %q (%q)", got, s.Patterns())
	}
	if _, err := Parse([]byte("openapi: 3.0.0\npaths: {/a: {}}\n")); err == nil || !strings.Contains(err.Error(), "flow style") {
		t.Errorf("flow style: %v", err)
	}
	if a, b := mustParse(t, "/a\n/b\n").Signature(), mustParse(t, "/b\n/a\n").Signature(); a != b || a == mustParse(t, "/a\n").Signature() {
		t.Errorf("signatures %s %s", a, b)
	}
}

// TestFoldMatchesSQL checks Fold against the dashboard's SQL, which
// groups paths without routes.
func TestFoldMatchesSQL(t *testing.T) {
	db, err := sql.Open("duckdb", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const u = "0f8fad5b-d9cb-469f-a165-70867728950e"
	paths := []string{"", "/", "/a", "/1", "/1/", "/1/2", "/1/2/3", "/1/2/3/4/5", "/a/1/b/22/c",
		"/" + u, "/" + u + "/" + u, "/" + u + "/1", "/1/" + u, "/x/" + strings.ToUpper(u) + "/y",
		"1/2", "/a1/1a", "//1//2", "/1//", "/orders/0042", "/" + u + "x", "/-1", "/१२"}
	for _, p := range paths {
		var want string
		// The SQL in the engine's pathPattern.
		err := db.QueryRowContext(context.Background(), `SELECT regexp_replace(regexp_replace(regexp_replace(coalesce(?, ''), `+
			`'/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(/|$)', '/{uuid}\1', 'g'), `+
			`'/[0-9]+(/|$)', '/{n}\1', 'g'), '/[0-9]+(/|$)', '/{n}\1', 'g')`, p).Scan(&want)
		if err != nil {
			t.Fatal(err)
		}
		if got := Fold(p); got != want {
			t.Errorf("Fold(%q) = %q; SQL gives %q", p, got, want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "routes.txt")
	if err := os.WriteFile(p, []byte("/a/{id}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, err := Load(p); err != nil || s.Len() != 1 {
		t.Fatalf("Load: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("Load of a folder worked")
	}
	big := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(big, make([]byte, MaxFile+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil {
		t.Error("Load of a file past MaxFile worked")
	}
}

func BenchmarkGroup(b *testing.B) {
	var src strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&src, "/svc%d/{id}/items/{item}\n/svc%d/static/*\n", i, i)
	}
	s, _ := Parse([]byte(src.String()))
	for i := 0; i < b.N; i++ {
		s.Group("/svc150/42/items/7")
		s.Group("/nothing/123/here")
	}
}
