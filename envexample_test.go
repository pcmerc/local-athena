package main

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// .env.example has every setting docker-compose.yml reads and no other, each
// commented out, so that a copy of it changes nothing.
func TestEnvExample(t *testing.T) {
	compose, err := os.ReadFile("docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(".env.example")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"AWS_REGION": true}
	for _, m := range regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*)`).FindAllStringSubmatch(string(compose), -1) {
		want[m[1]] = true
	}
	if len(want) < 30 {
		t.Fatalf("found only %d settings in docker-compose.yml", len(want))
	}
	setting := regexp.MustCompile(`^#([A-Z][A-Z0-9_]*)=`)
	got := map[string]bool{}
	for i, line := range strings.Split(string(example), "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" && line[0] != '#' {
			t.Errorf(".env.example:%d is not commented out: %s", i+1, line)
		}
		m := setting.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if got[m[1]] {
			t.Errorf(".env.example:%d has %s again", i+1, m[1])
		}
		got[m[1]] = true
		// Secrets have no value to forget to change.
		if secret := regexp.MustCompile(`(_API_KEY|_CACHE_KEY|_SECRET|_PASSWORD)$`); secret.MatchString(m[1]) && line != "#"+m[1]+"=" {
			t.Errorf(".env.example:%d has a value for %s", i+1, m[1])
		}
	}
	if w, g := slices.Sorted(maps.Keys(want)), slices.Sorted(maps.Keys(got)); !slices.Equal(w, g) {
		t.Errorf("docker-compose.yml reads\n%v\n.env.example has\n%v", w, g)
	}
}
