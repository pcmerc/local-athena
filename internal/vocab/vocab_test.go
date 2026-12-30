package vocab

import (
	"strings"
	"testing"
)

func TestLists(t *testing.T) {
	const small = "abcdefghijklmnopqrstuvwxyz0123456789"
	seen := map[string]bool{}
	for line := range strings.Lines(words) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		for w := range strings.FieldsSeq(line) {
			switch {
			case seen[w]:
				t.Errorf("words.txt has %s twice", w)
			case strings.Trim(w, small) != "" || len(w) > MaxWord:
				t.Errorf("words.txt: %q isn't a word", w)
			}
			seen[w] = true
		}
	}
	for line := range strings.Lines(names) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		for w := range strings.FieldsSeq(strings.TrimLeft(line, "!~-")) {
			if strings.Trim(w, small) != "" {
				t.Errorf("names.txt: %q isn't a word in small letters", w)
			}
		}
	}
}

func TestKnow(t *testing.T) {
	own := map[string]bool{"orbitdb": true}
	for w, want := range map[string]Flags{
		"request": Wordy, "Requests": Wordy, "RETRIES": Wordy, "stopped": Wordy, "storing": Wordy,
		"Quimby": 0, "James": 0, "OrbitDB": Wordy, "orbitdbs": Wordy,
		"clean": Wordy | Name, "cook": Name, "Mark": Wordy | Name | First, "main": Wordy | Name | Weak,
		strings.Repeat("a", MaxWord+1): 0,
	} {
		if got := Know(w, own); got != want {
			t.Errorf("%s is %b, not %b", w, got, want)
		}
	}
	if !Brand("Amazon") || Brand("Quimby") {
		t.Error("brands are wrong")
	}
}
