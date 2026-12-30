package hidepaths

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// persons are made up, and on no list.
var persons = strings.Fields("quimby zelda frobish wexlar jorund thaddea ombrose kestwin vandrel pellworth ruskov ilmarie")

// listen is what an ear hears of these messages, each said times over with
// its %s somebody else each time and its %d a number.
func listen(t *testing.T, rules string, times int, messages ...string) Heard {
	t.Helper()
	e := NewEar()
	plain := rulesOf(t, rules)
	r := plain.WithEar(e)
	if r.Signature() != plain.Signature() {
		t.Error("listening changed the signature")
	}
	n := 0
	for i := range times {
		for _, m := range messages {
			var args []any
			for j := range len(m) {
				if j == 0 || m[j-1] != '%' {
					continue
				}
				switch m[j] {
				case 's':
					args = append(args, persons[n%len(persons)])
					n++
				case 'd':
					args = append(args, 1000+i*37)
				}
			}
			s := fmt.Sprintf(m, args...)
			got, want := r.Value(Said, "", s), plain.Value(Said, "", s)
			if got != want {
				t.Fatalf("%q reads as %q when listened to, not %q", s, got, want)
			}
			r.Value(Message, "", s) // the same again, for the other column
		}
	}
	return e.Words()
}

func wordsOf(h Heard, fixed bool) string {
	var out []string
	for _, w := range h.Words {
		if w.Fixed == fixed {
			out = append(out, fmt.Sprintf("%s %d", w.Word, w.Messages))
		}
	}
	return strings.Join(out, ", ")
}

func TestEar(t *testing.T) {
	for _, c := range []struct {
		name, fixed, check string
		others             int
		messages           []string
	}{
		{"the same each time, and persons", "orbitdb 24", "", len(persons), []string{"saved to orbitdb for %s in %d ms"}},
		{"several places", "falcond 24, orbitdb 24", "", len(persons), []string{"orbitdb: saved chart %d for %s, told falcond"}},
		{"in the code's names", "frob 48, zqx 48, orbit 24", "", 0, []string{
			"ZqxFrobException in com.orbit.shop.OrderService", "request_zqx_total=%d frobHandler failed"}},
		{"JSON", "falcond 24, orbit 24, shardz 24", "", len(persons), []string{
			`{"level":"info","orbitId":%d,"msg":"falcond saved %s","order":{"shardz":%d}}`}},
		{"JSON in text", "orbit 24, zqx 24", "", 0, []string{`got {"zqxCount":%d,"msg":"orbit up"} back`}},
		{"a capital in the middle", "", "falcon 24", 0, []string{"Connected to Falcon in %d ms"}},
		{"a capital in front", "", "falcon 24", 0, []string{"Falcon connected in %d ms"}},
		{"in small letters too", "falcon 48", "", 0, []string{"Falcon connected in %d ms", "lost falcon after %d ms"}},
		{"after by", "", "falcon 24", 0, []string{"order %d was sent by falcon"}},
		{"patients", "", "", 1, []string{"admitted patient quimby again"}},
		{"patients with two names", "", "", 2, []string{"admitted patient zelda quimby again"}},
		{"patients with a first name that is a word", "", "", 1, []string{"saw patient grace quimby again"}},
		{"two names", "", "", 2, []string{"saved chart of Zelda Quimby again"}},
		{"a patient elsewhere", "", "", 1, []string{"admitted patient quimby again", "saved chart quimby now"}},
		{"under a name", "", "", 1, []string{"saved patient: quimby"}},
		{"in the code after patient", "", "", 1, []string{"saved patient_quimby again"}},
		{"what stays hidden", "", "", 0, []string{"name=quimby 'orbitdb' /srv/orbitdb http://orbitdb/x jane@orbitdb.example ab12cd34ef x9y8z7"}},
		{"too short", "", "", 0, []string{"told zq of it"}},
		{"changes", "", "", len(persons), []string{"saved %s now"}},
	} {
		h := listen(t, "strict messages", 24, c.messages...)
		if got := wordsOf(h, true); got != c.fixed {
			t.Errorf("%s: fixed %q, want %q", c.name, got, c.fixed)
		}
		if got := wordsOf(h, false); got != c.check {
			t.Errorf("%s: to check %q, want %q", c.name, got, c.check)
		}
		if h.Others != c.others || h.Messages != 24*len(c.messages) || h.Full {
			t.Errorf("%s: %+v, want %d others of %d messages", c.name, h, c.others, 24*len(c.messages))
		}
	}
}

// One of a few services is to be checked; one of many isn't told of.
func TestEarFew(t *testing.T) {
	e := NewEar()
	r := rulesOf(t, "strict messages").WithEar(e)
	for i := range 120 {
		r.Value(Said, "", "calling "+[]string{"falcond", "orbitd", "zqxd"}[i%3]+" now")
		r.Value(Said, "", "told "+persons[i%len(persons)]+" of it")
	}
	// Fixed in one place and one of many in another: may be somebody.
	for range 30 {
		r.Value(Said, "", "chart quimby saved")
	}
	h := e.Words()
	if got, want := wordsOf(h, false), "falcond 40, orbitd 40, quimby 40, zqxd 40"; got != want || wordsOf(h, true) != "" || h.Others != len(persons)-1 {
		t.Errorf("got %+v, want %s", h, want)
	}
}

func TestEarRare(t *testing.T) {
	h := listen(t, "strict messages", minHeard-1, "saved to orbitdb")
	if len(h.Words) != 0 || h.Others != 1 {
		t.Errorf("from %d messages: %+v", minHeard-1, h)
	}
}

// The words the file has already aren't hidden, and what is suggested shows
// once it has them.
func TestEarWords(t *testing.T) {
	for _, m := range []string{"saved to orbitdb now", "ZqxFrobException: com.orbit.shop", `{"orbitId":"x","falcondShards":2}`, "Falcon was told", "zqx-frob up", "falcon2 is up", "SQLorbit was", "wexlars were"} {
		h := listen(t, "strict messages", 6, m)
		if len(h.Words) == 0 {
			t.Errorf("%s: heard nothing", m)
			continue
		}
		rules := "strict messages"
		for _, w := range h.Words {
			rules += "\nwords " + w.Word
		}
		if again := listen(t, rules, 6, m); len(again.Words) != 0 || again.Others != 0 {
			t.Errorf("%s: with %q it still hides %+v", m, rules, again)
		}
	}
}

func TestEarExamples(t *testing.T) {
	long := strings.Repeat("saved the order ", 12)
	for _, c := range [][3]string{
		{"saved to orbitdb in 5 ms", "orbitdb", "saved to {hidden} in {hidden} ms"},
		{"saved to orbitdb for Zelda Quimby", "orbitdb", "saved to {hidden} for {hidden}"},
		{"first line\nsaved to orbitdb now\nlast line", "orbitdb", "saved to {hidden} now"},
		{"in com.orbit.shop.OrderService", "orbit", "in com.{hidden}.shop.OrderService"},
		{`{"level":"info","orbitId":5,"msg":"saved to falcond"}`, "falcond", "saved to {hidden}"},
		{`{"level":"info","orbitId":5,"msg":"saved"}`, "orbit", `{"level":"info","{hidden}":"{hidden}","msg":"saved"}`},
		{`got {"level":"info","orbitId":5}`, "orbit", `{"level":"info","{hidden}":"{hidden}"}`},
		{`msg="saved to orbitdb" level=info`, "orbitdb", "saved to {hidden}"},
		{long + "to orbitdb " + long, "orbitdb", "…the order saved the order saved the order to {hidden} saved the order saved the order saved the order saved the order saved the order…"},
	} {
		h := listen(t, "strict messages", 6, c[0])
		i := slices.IndexFunc(h.Words, func(w HeardWord) bool { return w.Word == c[1] })
		if i < 0 {
			t.Errorf("%s: %s isn't in %+v", c[0], c[1], h)
		} else if h.Words[i].Example != c[2] {
			t.Errorf("%s: for %s got\n %s, want\n %s", c[0], c[1], h.Words[i].Example, c[2])
		}
	}
}

// What the other rules hide was hidden before, and is never heard.
func TestEarOtherRules(t *testing.T) {
	h := listen(t, "strict messages\ntext orbitdb\nfield svc", 6, "saved to orbitdb now", "svc: falcond up")
	if len(h.Words) != 0 || h.Others != 0 {
		t.Errorf("heard what other rules hide: %+v", h)
	}
}

func TestEarErrors(t *testing.T) {
	e := NewEar()
	r := rulesOf(t, "strict messages").WithEar(e)
	for range 6 {
		r.Value(Refused, "", "User is not authorized to call orbitdb")
		r.Value(JSON, "", `{"errorMessage":"falcond is down","other":"wexlar"}`)
		r.Value(Call, "", `{"errorMessage":"falcond is down"}`)
		r.Value(Unparsed, "", "zqxd is up")
		r.Field("", "error", "shardz is slow")
		r.Value(Text, "", "kestwin is down") // not masked by strict messages
		r.Error("pellworth is down")         // ours, not the logs'
	}
	if got, want := wordsOf(e.Words(), true), "falcond 12, orbitdb 6, shardz 6, zqxd 6"; got != want {
		t.Errorf("heard %q, want %q", got, want)
	}
}

func TestEarFull(t *testing.T) {
	e := NewEar()
	r := rulesOf(t, "strict messages").WithEar(e)
	letters := func(n int) string {
		w := "zq"
		for range 5 {
			w += string(rune('a' + n%26))
			n /= 26
		}
		return w
	}
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range maxHeard / 4 * 2 {
				r.Value(Said, "", "saved "+letters(i*4+g)+" to orbitdb")
			}
		})
	}
	wg.Wait()
	if h := e.Words(); !h.Full || len(e.words) > maxHeard || len(e.places) > maxPlaces || wordsOf(h, true) != fmt.Sprint("orbitdb ", 2*maxHeard) {
		t.Errorf("full %v, %d words, %d places, heard %q", h.Full, len(e.words), len(e.places), wordsOf(h, true))
	}
}

func TestSuits(t *testing.T) {
	for w, want := range map[string]bool{"orbitdb": true, "Falcon": true, "log4j": true, "zq": false, "zq1": false, "9lives": false, "a1b2c3": false,
		"zqx-frob": false, "größe": false, "": false, strings.Repeat("z", 33): false, strings.Repeat("z", 32): true, "grace": false} {
		if suits(w) != want {
			t.Errorf("suits(%q) = %v", w, !want)
		}
	}
}
