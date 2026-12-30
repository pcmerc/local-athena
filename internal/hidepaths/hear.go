package hidepaths

import (
	"cmp"
	"hash/maphash"
	"slices"
	"strings"
	"sync"

	"github.com/pcmerc/local-athena/internal/vocab"
)

// An Ear hears which words strict messages hides, so that whoever runs
// local-athena can allow their own: a service, a product, a name in the
// code. What it hears is in the clear and can be a person's name, so it is
// kept in memory, for the one command that lists it, and never for the page.
//
// Which of the words are the program's own is told by where they stand. In
// "saved to orbitdb for quimby" the masked message, "saved to {hidden} for
// {hidden}", has two places: orbitdb is in the first each time, and in the
// second it is somebody else every time.
type Ear struct {
	seed maphash.Seed

	mu       sync.Mutex
	messages int
	places   map[place]*placeWords
	words    map[string]*heardWord
	full     bool
}

// A place is one of the n words hidden in the messages that read alike.
type place struct {
	shape uint64
	n, i  int
}

// placeWords is what stood there.
type placeWords struct {
	total int
	words []placeWord
	more  bool // than maxInPlace different ones
	near  string
}

type placeWord struct {
	word string
	n    int
}

type heardWord struct {
	n    int
	as   heardAs
	last int // the message it was counted in last
}

// heardAs is how a word was written, or where.
type heardAs uint8

const (
	asWord   heardAs = 1 << iota // in small letters, or in a name of the code's
	asHead                       // with a capital, where a sentence starts
	asMaybe                      // as people's names can be: with a capital elsewhere, or after by
	asPerson                     // as only they are: patient quimby
)

const (
	// maxInPlace is how many different words a place keeps. Names of
	// services are a few; of patients, many.
	maxInPlace = 8
	// minHeard is how many messages it takes to tell that a word is the
	// same each time.
	minHeard = 5

	maxPlaces, maxHeard = 200_000, 100_000
)

func NewEar() *Ear {
	return &Ear{seed: maphash.MakeSeed(), places: map[place]*placeWords{}, words: map[string]*heardWord{}}
}

// WithEar is r telling e of what strict messages hides. It hides the same.
func (r *Rules) WithEar(e *Ear) *Rules {
	if r == nil {
		return nil
	}
	c := *r
	c.ear = e
	return &c
}

// heard runs read, which masks one message with the rules it is given, and
// tells the ear about it.
func (r *Rules) heard(read func(*Rules) string) string {
	if r.ear == nil {
		return read(r)
	}
	c := *r
	c.ear, c.hears = nil, &hearing{}
	out := read(&c)
	r.ear.add(out, c.hears.parts)
	return out
}

// A hearing is one message being read for an Ear.
type hearing struct {
	parts  []hiddenPart
	placed int // the parts before it know where they are
}

// A hiddenPart is a word that was hidden.
type hiddenPart struct {
	text string // "" for one that isn't to be suggested
	as   heardAs
	near string // the text around it, once that is known
	// Until then: which bit of the speech it is in, and how far into it.
	bit, off int
}

// place says where the parts heard since the last call are.
func (h *hearing) place(bit, off int) {
	if h == nil {
		return
	}
	for i := h.placed; i < len(h.parts); i++ {
		h.parts[i].bit, h.parts[i].off = bit, off
	}
	h.placed = len(h.parts)
}

func (h *hearing) count() int {
	if h == nil {
		return 0
	}
	return len(h.parts)
}

// put adds one, if it may be suggested; the others count, so that the same
// place has the same number in every message.
func (h *hearing) put(w string, as heardAs) {
	if !suits(w) {
		w = ""
	}
	h.parts = append(h.parts, hiddenPart{text: w, as: as})
}

// suits is whether a word can go on a words line, and is worth it: not a
// number, an ID, or a name.
func suits(w string) bool {
	if len(w) < 3 || len(w) > maxWord || digit(w[0]) {
		return false
	}
	digits := 0
	for i := range len(w) {
		switch c := w[i]; {
		case digit(c):
			digits++
		case !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
			return false
		}
	}
	return digits <= 2 && len(w)-digits >= 3 && vocab.Listed(strings.ToLower(w))&(isName|isNever) == 0
}

func capital(w string) bool { return w != "" && w[0] >= 'A' && w[0] <= 'Z' }

// ident hears a part of a name of the code's that was hidden. before is the
// part in front of it, and doubt that all of them may be people's names.
func (h *hearing) ident(r *Rules, w, before string, doubt bool) {
	as := asWord
	if l := labels(before); l != 0 { // patient_quimby
		as = l
	} else if doubt || capital(w) && !camel(w) {
		as = asMaybe
	}
	subs := r.unknown(w)
	for _, s := range subs {
		if !suits(s) {
			subs = []string{w} // allowed as a whole, then
			break
		}
	}
	for _, s := range subs {
		h.put(s, as)
	}
}

// unknown are the words of a part such as orbitNotFound that aren't known.
func (r *Rules) unknown(w string) []string {
	var out []string
	for i := 0; i < len(w); {
		j := camelEnd(w, i)
		if r.know(w[i:j])&isWordy == 0 {
			out = append(out, w[i:j])
		}
		i = j
	}
	return out
}

// either are the words of person that a service stands after too.
var either = set("by user username client contact owner sender author customer provider")

// labels is what the word after w is by that: 0 when it doesn't say.
func labels(w string) heardAs {
	switch w = name(w); {
	case either[w]:
		return asMaybe
	case person[w]:
		return asPerson
	}
	return 0
}

// labelled is what the next word is by the one before it, or by the name it
// is under.
func (p *speech) labelled() heardAs {
	if p.key != "" {
		return labels(p.key)
	}
	n := len(p.bits)
	if n == 0 || !beside(string(p.sep)) {
		return 0
	}
	if b := p.bits[n-1]; b.kind == word {
		return labels(b.text)
	} else {
		return b.as & asPerson // patient zelda quimby
	}
}

// hear tells the hearing of the words that were hidden, once those that are
// names are too. from is how many parts it had when this speech began.
func (p *speech) hear(from int) {
	h := p.r.hears
	if h == nil {
		return
	}
	for i := range p.bits {
		b := &p.bits[i]
		if b.kind != gone {
			continue
		}
		for _, d := range [...]int{-1, 1} {
			o := p.near(i, d)
			if o != nil && o.kind == gone && b.raw != "" && (o.as&asPerson != 0 || capital(b.raw) && (o.raw == "" || capital(o.raw))) {
				b.as = asPerson // Zelda Quimby
			}
		}
		h.put(b.raw, b.as)
		h.place(i, 0)
	}
	var all strings.Builder
	starts := make([]int, len(p.bits)+1)
	for i, b := range p.bits {
		starts[i] = all.Len()
		all.WriteString(b.text)
	}
	starts[len(p.bits)] = all.Len()
	h.around(from, all.String(), func(part hiddenPart) int { return starts[min(part.bit, len(p.bits))] + part.off })
}

// around gives the parts from one on the text they are in.
func (h *hearing) around(from int, text string, at func(hiddenPart) int) {
	if h == nil {
		return
	}
	for i := from; i < len(h.parts); i++ {
		if h.parts[i].near == "" {
			h.parts[i].near = window(text, at(h.parts[i]))
		}
	}
}

// window is the masked text around at, on its line.
func window(s string, at int) string {
	const before, after = 50, 90
	at = min(max(at, 0), len(s))
	from, to := at, at
	for from > 0 && s[from-1] != '\n' && at-from < before {
		from--
	}
	for to < len(s) && s[to] != '\n' && to-at < after {
		to++
	}
	head, tail := "", ""
	if from > 0 && s[from-1] != '\n' {
		head = "…"
		if i := strings.IndexByte(s[from:at], ' '); i >= 0 {
			from += i + 1
		}
	}
	if to < len(s) && s[to] != '\n' {
		tail = "…"
		if i := strings.LastIndexByte(s[at:to], ' '); i > 0 {
			to = at + i
		}
	}
	w := strings.TrimSpace(strings.ToValidUTF8(s[from:to], ""))
	for strings.Contains(w, Hidden+" "+Hidden) {
		w = strings.ReplaceAll(w, Hidden+" "+Hidden, Hidden)
	}
	if w == "" {
		return Hidden
	}
	return head + w + tail
}

// shape is the same for messages that read alike, whatever times, IDs and
// numbers are shown in them.
func (e *Ear) shape(s string) uint64 {
	var h maphash.Hash
	h.SetSeed(e.seed)
	in := func(c byte) bool { return identChar(c) || c == '-' }
	for i := 0; i < len(s); {
		j, digits := i, false
		for j < len(s) && in(s[j]) {
			digits = digits || digit(s[j])
			j++
		}
		switch {
		case j == i:
			h.WriteByte(s[i])
			j++
		case digits:
			h.WriteByte('#')
		default:
			h.WriteString(s[i:j])
		}
		i = j
	}
	return h.Sum64()
}

// add takes in one message: what it reads as, and what was hidden.
func (e *Ear) add(out string, parts []hiddenPart) {
	at := place{n: len(parts)}
	if len(parts) > 0 {
		at.shape = e.shape(out)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.messages++
	for i, p := range parts {
		if p.text == "" {
			continue
		}
		w := strings.ToLower(p.text)
		hw := e.words[w]
		if hw == nil {
			if len(e.words) == maxHeard {
				e.full = true
				continue
			}
			hw = &heardWord{}
			e.words[w] = hw
		}
		hw.as |= p.as
		if hw.last != e.messages {
			hw.n++
			hw.last = e.messages
		}
		at.i = i
		pw := e.places[at]
		if pw == nil {
			if len(e.places) == maxPlaces {
				e.full = true
				continue
			}
			pw = &placeWords{near: p.near}
			e.places[at] = pw
		}
		pw.total++
		if j := slices.IndexFunc(pw.words, func(x placeWord) bool { return x.word == w }); j >= 0 {
			pw.words[j].n++
		} else if len(pw.words) < maxInPlace {
			pw.words = append(pw.words, placeWord{w, 1})
		} else {
			pw.more = true
		}
	}
}

// Heard is what an Ear heard.
type Heard struct {
	// Messages is how many were read.
	Messages int         `json:"messages"`
	Words    []HeardWord `json:"words"`
	// Others is how many different words were hidden that aren't in Words:
	// they were too rare to tell, changed from one message to the next, or
	// stood where people's names do.
	Others int `json:"others"`
	// Full says that there were more words than are kept count of.
	Full bool `json:"full,omitempty"`
}

// A HeardWord is a word that may be the program's own.
type HeardWord struct {
	Word string `json:"word"`
	// Messages is how many it was hidden in.
	Messages int `json:"messages"`
	// Fixed says that it reads as the program's: in small letters or part
	// of a name in the code, and the same in its place each time. The
	// others are one of a few there, or are written as people's names are.
	Fixed bool `json:"fixed"`
	// Example is one of the messages, as it is shown.
	Example string `json:"example"`
}

// Words is what was heard so far, the words hidden most often first.
func (e *Ear) Words() Heard {
	e.mu.Lock()
	defer e.mu.Unlock()
	type found struct {
		fixed, few, varied bool
		n                  int
		near               string
	}
	all := map[string]*found{}
	for _, p := range e.places {
		for _, w := range p.words {
			f := all[w.word]
			if f == nil {
				f = &found{}
				all[w.word] = f
			}
			fixed := p.total >= minHeard && w.n*20 >= p.total*19
			few := !fixed && !p.more && w.n >= minHeard && p.total >= 10*len(p.words)
			f.varied = f.varied || p.more && !fixed
			if !fixed && !few || f.fixed && !fixed {
				continue
			}
			if fixed && !f.fixed || w.n > f.n || w.n == f.n && p.near < f.near {
				f.n, f.near = w.n, p.near
			}
			f.fixed, f.few = f.fixed || fixed, f.few || few
		}
	}
	h := Heard{Messages: e.messages, Words: []HeardWord{}, Full: e.full}
	for w, hw := range e.words {
		f := all[w]
		if f == nil || !f.fixed && !f.few || hw.as&asPerson != 0 {
			h.Others++
			continue
		}
		h.Words = append(h.Words, HeardWord{Word: w, Messages: hw.n, Example: f.near,
			Fixed: f.fixed && !f.varied && hw.as&asWord != 0 && hw.as&asMaybe == 0})
	}
	slices.SortFunc(h.Words, func(a, b HeardWord) int {
		return cmp.Or(cmp.Compare(b.Messages, a.Messages), strings.Compare(a.Word, b.Word))
	})
	return h
}
