package routes

import (
	"fmt"
	"strings"
	"testing"
)

func samplePaths() []PathCount {
	var ps []PathCount
	add := func(p string, n int64) { ps = append(ps, PathCount{p, n}) }
	for i := 1; i <= 50; i++ {
		add(fmt.Sprintf("/users/%d", i), 3)
		add(fmt.Sprintf("/users/%d/orders", i), 2)
	}
	add("/users/2/orders/abc123def456", 4)
	add("/users/3/orders/0f9e8d7c6b5a", 1)
	add("/users/me", 100)
	add("/users/me/", 5) // a trailing slash is the same path
	add("/users", 40)
	for i := 0; i < 40; i++ {
		add(fmt.Sprintf("/products/shoe-model-%c%c", 'a'+i%26, 'a'+i/26), 1)
	}
	add("/products/featured", 1)
	add("/api/v1/items/5", 9)
	add("/api/v1/items/6", 9)
	add("/api/v1/items", 30)
	for i := 0; i < 30; i++ {
		add(fmt.Sprintf("/static/js/chunk-%c%c.js", 'a'+i%26, 'a'+i/26), 1)
	}
	add("/reports/2026-12-01", 2)
	add("/reports/2026-12-02", 2)
	add("/accounts/alice@example.com/settings", 3)
	add("/reset/AbCdEf1234567890XyZ", 1)
	add("/orders/cus_9s6XKzkNRiz8i3", 1)
	add("/health", 500)
	// A scanner's probes at the top: never folded.
	for i := 0; i < 60; i++ {
		add(fmt.Sprintf("/probe-%d.php", i), 1)
	}
	add("/a b", 3)               // a space: no pattern can hold it
	add("/x/{evil}/y", 3)        // braces: neither
	add("/line\nbreak", 3)       // nor a line break
	add("/q#frag", 3)            // nor a #
	add("/users/7/../../etc", 0) // no requests: not read
	return ps
}

func TestSuggest(t *testing.T) {
	sugs, st := Suggest(samplePaths(), nil)
	var got []string
	for _, s := range sugs {
		got = append(got, s.Pattern)
	}
	want := []string{
		"/accounts/{email}/settings",
		"/api/v1/items/{item_id}",
		"/orders/{order_id}",
		"/products/{slug}",
		"/reports/{date}",
		"/reset/{reset_id}",
		"/static/js/{file}",
		"/users/me",
		"/users/{user_id}",
		"/users/{user_id}/orders",
		"/users/{user_id}/orders/{order_id}",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("patterns:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if st.Skipped != 4 || st.Paths != len(samplePaths())-1 {
		t.Errorf("stats %+v", st)
	}
	for _, s := range sugs {
		if s.Pattern == "/users/{user_id}" && (s.Requests != 150 || s.Paths != 50) {
			t.Errorf("%+v", s)
		}
		if s.Pattern == "/users/me" && (s.Requests != 105 || s.Paths != 2) {
			t.Errorf("%+v", s)
		}
	}

	// The draft is a routes file that groups the paths as suggested, and
	// holds none of them: no ID, token or address from the logs.
	text := FormatSuggestions(sugs, st, "alb_logs\nfrom ./logs")
	set, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if set.Len() != len(want) || len(set.Warnings()) != 0 {
		t.Errorf("%d routes, %v", set.Len(), set.Warnings())
	}
	for path, route := range map[string]string{
		"/users/42": "/users/{user_id}", "/users/me": "/users/me", "/users/42/orders/ff00ff00aa": "/users/{user_id}/orders/{order_id}",
		"/products/anything": "/products/{slug}", "/health": "/health", "/accounts/bob@example.org/settings": "/accounts/{email}/settings",
	} {
		if g := set.Group(path); g != route {
			t.Errorf("%s: %s, want %s", path, g, route)
		}
	}
	for _, secret := range []string{"abc123def456", "alice@example.com", "AbCdEf1234567890XyZ", "cus_9s6X", "shoe-model", "probe-", "\nfrom"} {
		if strings.Contains(text, secret) {
			t.Errorf("the draft holds %q:\n%s", secret, text)
		}
	}
	if !strings.HasPrefix(text, "# Routes drafted by local-athena from alb_logs from ./logs:\n") {
		t.Errorf("header:\n%s", text)
	}
}

func TestSuggestWithRoutes(t *testing.T) {
	have, err := Parse([]byte("/users/{id}\n/users/{id}/orders\n"))
	if err != nil {
		t.Fatal(err)
	}
	sugs, st := Suggest(samplePaths(), have)
	for _, s := range sugs {
		if s.Pattern == "/users/{user_id}" || s.Pattern == "/users/{user_id}/orders" {
			t.Errorf("covered already: %s", s.Pattern)
		}
	}
	// /users/me is /users/{id} by those routes; the rest of /users is new.
	if st.Covered != 102 {
		t.Errorf("covered %d", st.Covered)
	}
	text := FormatSuggestions(sugs, st, "x")
	if !strings.Contains(text, "102 paths your routes already cover are left out") || !strings.Contains(text, "/users/{user_id}/orders/{order_id}") {
		t.Errorf("%s", text)
	}

	// Nothing varies: nothing to suggest.
	none, st := Suggest([]PathCount{{"/", 5}, {"/health", 9}, {"/login", 2}}, nil)
	if len(none) != 0 || !strings.Contains(FormatSuggestions(none, st, "x"), "nothing to group") {
		t.Errorf("%v", none)
	}
}

func TestIDKind(t *testing.T) {
	for s, want := range map[string]string{
		"42": "id", "550e8400-e29b-41d4-a716-446655440000": "id", "deadbeef01": "id", "01HZX3K7Q9V5W8N2M4P6R1T3Y5": "id",
		"cus_9s6XKzkNRiz8i3": "id", "A1234567": "id", "2026-12-01": "date", "bob@example.com": "email",
		"v1": "", "orders": "", "deadbeef": "", "settings-page": "", "app.1a2b3c.js": "", "me": "",
	} {
		if got := idKind(s); got != want {
			t.Errorf("%s: %q, want %q", s, got, want)
		}
	}
	for parent, want := range map[string]string{"users": "user_id", "categories": "category_id", "addresses": "address_id", "status": "status_id", "v1": "id", "{x}": "id"} {
		if got := paramFor(parent, "id"); got != want {
			t.Errorf("%s: %s, want %s", parent, got, want)
		}
	}
}
