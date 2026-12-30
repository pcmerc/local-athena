// Package people finds people's names in paths, keys and text, however they
// are joined: Zelda_Quimby, quimby-zelda, ZeldaQuimby, QUIMBY^ZELDA or, in
// text, Zelda Quimby.
//
// A name is told by lists of first names and surnames, by its capitals, and
// by not being made of the words that logs are full of (package vocab). Two
// names next to each other are someone's. In a part of a path, a key or a
// word joined with _ or -, one that is on the lists and has a capital is
// enough: Quimby_EEG_2024. A name alone, /Quimby/, isn't told from any other
// word with a capital, and neither is one made of everyday words only, in
// small letters.
//
// When in doubt it says that it is one.
package people

import (
	_ "embed"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/filenames"
	"github.com/pcmerc/local-athena/internal/vocab"
)

//go:embed first.txt
var firstTxt string

//go:embed last.txt
var lastTxt string

// version changes when the code below takes something else for a name.
const version = "1"

// Version is that of the code and of the lists: caches made with another
// are made again.
var Version = sync.OnceValue(func() string { return vocab.Sum("people " + version + "\n" + firstTxt + lastTxt) })

const (
	isFirst = 1 << iota
	isLast
)

var listed = sync.OnceValue(func() map[string]byte {
	m := make(map[string]byte, 16<<10)
	for text, f := range map[string]byte{firstTxt: isFirst, lastTxt: isLast} {
		for line := range strings.Lines(text) {
			if strings.HasPrefix(line, "#") {
				continue
			}
			for w := range strings.FieldsSeq(line) {
				m[w] |= f
			}
		}
	}
	return m
})

// Lists has what there is to know of words. The zero Lists is ready to use.
type Lists struct {
	// Own are words, in small letters, that aren't anyone's name here.
	Own map[string]bool
}

// ---- words --------------------------------------------------------------

type style byte

const (
	small   style = iota // zelda
	title                // Zelda, O'Neil, McDonald
	caps                 // ZELDA
	initial              // Z
	other                // 12, x7Kq, {hidden}
)

// What is known of a word.
type about uint16

const (
	first   about = 1 << iota // a first name, and no everyday word
	last                      // a surname, and no everyday word
	both                      // an everyday word that is a first name too: Mark
	too                       // one that is a surname too: Baker, Jackson
	weak                      // one that is rarely a name: File
	unknown                   // on no list
	brief                     // nor this one, of two letters: Vo
	between                   // de, van: may stand between names
	looked                    // it was looked up
)

const strong = first | last

// phrases are two words next to each other that would be taken for a name,
// and are none.
var phrases = map[string]bool{
	"round robin": true, "x ray": true, "sage maker": true, "blue green": true, "max min": true, "ruby gems": true, "delta lake": true,
	"north america": true, "south america": true, "visual basic": true, "red hat": true, "white space": true,
}

// A bit is a word or a number in a text, or a part of a word: Zelda and
// Quimby in ZeldaQuimby.
type bit struct {
	from, to int
	style    style
	about    about
	camel    bool // it goes on from the one before without a sign
}

var particles = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("de la le las los del della da di do dos das du van von der den ter ten zu bin ibn abu al el st san santa mc mac fitz") {
		m[w] = true
	}
	return m
}()

// about looks up what w is.
func (l Lists) about(w string, st style) about {
	var buf [vocab.MaxWord]byte
	low := ""
	if n := len(w); n <= len(buf) && ascii(w) {
		j := 0
		for i := range n {
			switch c := w[i]; {
			case c >= 'A' && c <= 'Z':
				buf[j] = c | 0x20
			case c == '\'':
				continue
			default:
				buf[j] = c
			}
			j++
		}
		low = string(buf[:j])
	} else {
		low = strings.ToLower(strings.NewReplacer("'", "", "’", "").Replace(w))
	}
	a := looked
	if particles[low] {
		a |= between
	}
	if l.Own[low] {
		return a
	}
	k := vocab.Know(low, l.Own)
	if vocab.Brand(low) {
		if low != "max" && (listed()[low]&isFirst != 0 || k&vocab.First != 0) {
			a |= both // Virginia
		} else if listed()[low] != 0 || k&vocab.Name != 0 {
			a |= too
		}
		return a
	}
	if k&vocab.Wordy != 0 {
		switch {
		case k&vocab.Name == 0:
		case k&vocab.Weak != 0:
			a |= weak
		case k&vocab.First != 0:
			a |= both
		default:
			a |= too
		}
		return a
	}
	p := listed()[low]
	if p == 0 && k&vocab.Name != 0 {
		p = isLast
		if k&vocab.First != 0 {
			p |= isFirst
		}
	}
	if p&isFirst != 0 {
		a |= first
	}
	if p&isLast != 0 {
		a |= last
	}
	if p == 0 && a&between == 0 {
		switch {
		case spoken(low):
			a |= unknown
		case len(low) == 2 && strings.ContainsAny(low, "aeiouy"):
			a |= brief
		}
	}
	return a
}

func ascii(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// spoken is whether w can be said: three letters or more, with a vowel.
func spoken(w string) bool {
	return utf8.RuneCountInString(w) >= 3 && (strings.ContainsAny(w, "aeiouy") || !ascii(w))
}

// letters is where the letters that start at i end, with an apostrophe
// between two of them.
func letters(s string, i int) int {
	for i < len(s) {
		c := s[i]
		switch {
		case c|0x20 >= 'a' && c|0x20 <= 'z':
			i++
			continue
		case c == '\'' && i > 0 && i+1 < len(s) && isLetter(s, i+1):
			i++
			continue
		case c < utf8.RuneSelf:
			return i
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if !unicode.IsLetter(r) && !unicode.Is(unicode.Mn, r) && (r != '’' || !isLetter(s, i+n)) {
			return i
		}
		i += n
	}
	return i
}

func isLetter(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	if c := s[i]; c < utf8.RuneSelf {
		return c|0x20 >= 'a' && c|0x20 <= 'z'
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r)
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// chunk adds what is in s from i on, up to a sign, to bits, and is where
// that ends; i itself when there is a sign at i.
func chunk(s string, i int, bits []bit) ([]bit, int) {
	if strings.HasPrefix(s[i:], "{hidden}") {
		return append(bits, bit{from: i, to: i + 8, style: other}), i + 8
	}
	end := letters(s, i)
	if end > i && !digits(s, end) {
		return words(s, i, end, bits), end
	}
	at := end
	for at < len(s) && digit(s[at]) {
		at++
	}
	if at == i {
		return bits, i
	}
	if !isLetter(s, at) {
		if end > i { // Quimby01
			bits = words(s, i, end, bits)
			return append(bits, bit{from: end, to: at, style: other}), at
		}
		return append(bits, bit{from: i, to: at, style: other}), at
	}
	// Letters and digits mixed: an ID.
	for at < len(s) && (digit(s[at]) || isLetter(s, at)) {
		_, n := utf8.DecodeRuneInString(s[at:])
		at += n
	}
	return append(bits, bit{from: i, to: at, style: other}), at
}

func digits(s string, i int) bool { return i < len(s) && digit(s[i]) }

// words adds the letters from from to to: as one word, or as those that
// each start with a capital in them.
func words(s string, from, to int, bits []bit) []bit {
	w := s[from:to]
	var humps [8]int
	n, upper, lower := 0, 0, 0
	prev := false // the letter before is a small one
	for i, r := range w {
		switch {
		case unicode.IsUpper(r):
			if prev && n < len(humps) {
				humps[n] = i
				n++
			}
			upper++
			prev = false
		case unicode.IsLower(r):
			lower++
			prev = true
		}
	}
	r, size := utf8.DecodeRuneInString(w)
	starts := unicode.IsUpper(r)
	switch {
	case len(w) == size:
		if starts {
			return append(bits, bit{from: from, to: to, style: initial})
		}
		return append(bits, bit{from: from, to: to, style: small})
	case lower == 0 && upper > 0:
		return append(bits, bit{from: from, to: to, style: caps})
	case upper == 0:
		return append(bits, bit{from: from, to: to, style: small})
	case n == 0 && upper == 1 && starts:
		return append(bits, bit{from: from, to: to, style: title})
	case n == 1 && upper == 2 && starts && particles[strings.ToLower(w[:humps[0]])]: // McDonald, DeLuca
		return append(bits, bit{from: from, to: to, style: title})
	case strings.ContainsAny(w[:min(len(w), 5)], "'’") && starts && upper <= 2: // O'Neil
		return append(bits, bit{from: from, to: to, style: title})
	}
	// ZeldaQuimby, JSmith, zeldaQuimby; HTTPServer is HTTP and Server.
	at := 0
	add := func(end int) {
		if end <= at {
			return
		}
		p := w[at:end]
		st := small
		switch r, size := utf8.DecodeRuneInString(p); {
		case !unicode.IsUpper(r):
		case len(p) == size:
			st = initial
		case strings.ToUpper(p) == p:
			st = caps
		default:
			st = title
		}
		bits = append(bits, bit{from: from + at, to: from + end, style: st, camel: at > 0})
		at = end
	}
	var before rune
	was := 0 // where before is
	for i, r := range w {
		if unicode.IsLower(r) && unicode.IsUpper(before) && was > at {
			add(was)
		} else if unicode.IsUpper(r) && unicode.IsLower(before) {
			add(i)
		}
		before, was = r, i
	}
	add(len(w))
	return bits
}

// ---- which are names ----------------------------------------------------

// mode is how much is taken for a name.
type mode byte

const (
	doubt   mode = iota // what may be one
	agent               // two next to each other, one on the list of first names
	certain             // the same, with the other on the lists too
)

// two is whether two words of s next to each other are someone's name.
func (m mode) two(s string, a, b *bit) bool {
	x, y := a.about, b.about
	switch m {
	case agent:
		if (x|y)&first == 0 {
			return false
		}
	case certain:
		on := strong
		if a.style != small {
			on |= both | too
		}
		if !(x&first != 0 && y&on != 0 || y&first != 0 && x&on != 0) {
			return false
		}
	}
	return like(a, b) && !phrase(s, a, b)
}

func (l Lists) look(s string, b *bit) about {
	if b.about == 0 {
		if b.about = looked; b.style != other && b.style != initial {
			b.about = l.about(s[b.from:b.to], b.style)
		}
	}
	return b.about
}

// phrase is whether two words that would be a name aren't one.
func phrase(s string, a, b *bit) bool {
	if b.to-a.from > 32 {
		return false
	}
	return phrases[strings.ToLower(s[a.from:a.to]+" "+s[b.from:b.to])]
}

func like(a, b *bit) bool {
	if a.style == other || b.style == other {
		return false
	}
	x, y := a.about, b.about
	if a.style == initial || b.style == initial {
		// Z Quimby
		return (x|y)&strong != 0 && a.style != small && b.style != small
	}
	if (a.style == small) != (b.style == small) {
		return false
	}
	low := a.style == small
	loud := a.style == caps && b.style == caps
	switch {
	case x&first != 0 && y&(strong|unknown) != 0, y&first != 0 && x&(strong|unknown) != 0:
		return true
	case low:
		// zelda-baker, mark.quimby
		return x&first != 0 && y&(both|too) != 0 || y&first != 0 && x&(both|too) != 0 || x&both != 0 && y&strong != 0 || y&both != 0 && x&strong != 0
	case x&first != 0 && y&brief != 0, y&first != 0 && x&brief != 0:
		return true
	case x&strong != 0 && y&(strong|both|too|weak) != 0, y&strong != 0 && x&(strong|both|too|weak) != 0:
		return true
	case loud:
		return false
	case x&both != 0 && y&(both|too|unknown) != 0, y&both != 0 && x&(too|unknown) != 0:
		return true
	}
	return x&(strong|unknown) != 0 && y&(strong|unknown) != 0
}

// someone is whether the words of a part of a path, or of a word joined
// with signs, have someone's name in them.
func (l Lists) someone(s string, bits []bit, m mode) bool {
	if len(bits) < 2 {
		return false
	}
	capital, lower := false, 0
	for i := range bits {
		switch bits[i].style {
		case title, caps:
			capital = true
		case small:
			lower++
		}
	}
	if !capital && lower < 2 {
		return false
	}
	var before *bit // the word before, but for initials and particles
	gap := false    // there are some between
	for i := range bits {
		b := &bits[i]
		a := l.look(s, b)
		if b.style == other {
			before, gap = nil, false
			continue
		}
		if b.style == initial || a&between != 0 && before != nil {
			if before != nil && m == doubt && b.style == initial && !b.camel && m.two(s, before, b) {
				return true
			}
			gap = true
			continue
		}
		if before != nil && b.camel {
			// ZeldaQuimby: one of them is a first name for certain.
			on := strong | both | too
			if m == doubt {
				on |= unknown
			}
			if x := before.about; m != agent && (x&first != 0 && a&on != 0 || a&first != 0 && x&on != 0) && !phrase(s, before, b) {
				return true
			}
		} else if before != nil && m.two(s, before, b) {
			return true
		}
		if gap && i > 0 && m == doubt && bits[i-1].style == initial && a&strong != 0 && b.style != small && (i == 1 || !b.camel) {
			if !phrase(s, &bits[i-1], b) {
				return true // J_Smith, JSmith
			}
			before = nil
			continue
		}
		before, gap = b, false
	}
	if m != doubt {
		return false
	}
	if len(bits) == 2 && bits[0].style == initial && bits[1].style == title && bits[1].about&unknown != 0 && strings.IndexByte("_. ", s[bits[0].to]) >= 0 {
		return true // K_Silton
	}
	if bits[0].style == small && bits[0].to-bits[0].from == 1 && len(bits) <= 3 {
		if b := bits[len(bits)-1]; b.style == small && b.about&strong != 0 && (len(bits) == 2 || bits[1].to-bits[1].from == 1) {
			return true // j.smith
		}
	}
	for i := range bits { // Quimby_EEG_2024
		b := &bits[i]
		if b.about&strong == 0 || b.to-b.from < 3 || b.style != title && (b.style != caps || b.to-b.from < 4) ||
			b.camel || i+1 < len(bits) && bits[i+1].camel ||
			i > 0 && phrase(s, &bits[i-1], b) || i+1 < len(bits) && phrase(s, b, &bits[i+1]) {
			continue
		}
		if i > 0 && s[b.from-1] != '.' || i+1 < len(bits) && s[b.to] != '.' {
			return true
		}
	}
	return false
}

// ---- paths --------------------------------------------------------------

// maxWords is how many words of a part are looked at: more are a text.
const maxWords = 12

// Part is whether a part of a path has someone's name in it; ext is the
// ending to keep, when it is a file's. The part is decoded.
func (l Lists) Part(seg string) (ext string, ok bool) {
	if !l.part(seg, doubt) {
		return "", false
	}
	if dot := strings.LastIndexByte(seg, '.'); dot > 0 && filenames.Ending(seg) {
		ext = strings.ToLower(seg[dot+1:])
	}
	return ext, true
}

func (l Lists) part(seg string, m mode) bool {
	var room [maxWords]bit
	bits := room[:0]
	for i := 0; i < len(seg) && len(bits) < maxWords; {
		var end int
		if bits, end = chunk(seg, i, bits); end == i {
			_, n := utf8.DecodeRuneInString(seg[i:])
			end = i + n
		}
		i = end
	}
	return l.someone(seg, bits, m)
}

// Certain is whether a decoded path has a part with a first name and
// another name next to each other in it, both on the lists.
func (l Lists) Certain(path string) bool {
	for seg := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if l.part(seg, certain) {
			return true
		}
	}
	return false
}

// CertainText is Certain for text.
func (l Lists) CertainText(s string) bool { return l.text(s, "", certain, true) != s }

// Path is a path with as in place of the parts that have someone's name in
// them, but for the ending of a file's. The path is decoded.
func (l Lists) Path(p, as string) string { return l.parts(p, as, true) }

// Value is Path for a value of a query string: a path, a name or a text.
func (l Lists) Value(v, as string) string { return l.parts(v, as, false) }

func (l Lists) parts(p, as string, path bool) string {
	var b strings.Builder
	done := 0
	put := func(from, to int, ext string) {
		b.WriteString(p[done:from])
		b.WriteString(as)
		if ext != "" {
			b.WriteString("." + ext)
		}
		done = to
	}
	from, last := 0, bit{style: other} // the part before, when it is one word
	for from <= len(p) {
		to := len(p)
		if i := strings.IndexAny(p[from:], `/\`); i >= 0 {
			to = from + i
		}
		seg := p[from:to]
		alone := bit{style: other}
		if ext, ok := l.Part(seg); ok {
			put(from, to, ext)
		} else if path && seg != "" {
			// /Quimby/Zelda
			var room [maxWords]bit
			if bits, end := chunk(seg, 0, room[:0]); end == len(seg) && len(bits) == 1 && (bits[0].style == title || bits[0].style == caps) {
				alone = bit{from: from, to: to, style: bits[0].style}
				l.look(p, &alone)
				if x, y := last.about, alone.about; last.style != other && (x&first != 0 && y&(strong|unknown|both|too) != 0 || y&first != 0 && x&(strong|unknown|both|too) != 0) {
					if last.from >= done {
						put(last.from, last.to, "")
					}
					put(from, to, "")
				}
			}
		}
		if seg != "" {
			last = alone
		}
		from = to + 1
	}
	if done == 0 {
		return p
	}
	b.WriteString(p[done:])
	return b.String()
}

// ---- text ---------------------------------------------------------------

// Text is free text with as in place of people's names, and of all of the
// words joined with signs that have one in them. In a user agent only what
// has a first name of the lists is one.
func (l Lists) Text(s, as string, inAgent bool) string {
	m := doubt
	if inAgent {
		m = agent
	}
	return l.text(s, as, m, true)
}

// Joined is Text for only the words joined with signs.
func (l Lists) Joined(s, as string) string { return l.text(s, as, doubt, false) }

// joins is whether c can be between two parts of one word.
func joins(c byte) bool { return strings.IndexByte("_-.+^~", c) >= 0 }

func (l Lists) text(s, as string, m mode, spaced bool) string {
	var b strings.Builder
	done := 0
	put := func(from, to int) {
		if from < done {
			from = done
		}
		if to <= from {
			return
		}
		b.WriteString(s[done:from])
		b.WriteString(as)
		done = to
	}
	// The run of words with capitals, one space apart, that i is in.
	var run struct {
		on       bool
		name     bool // it has someone's name in it
		from, to int  // from the first word that may be one's to the last
		last     bit  // the word before
		dot      bool // it is an initial with a dot
	}
	flush := func() {
		if run.on && run.name {
			put(run.from, run.to)
		}
		run.on, run.name = false, false
	}
	var room [maxWords]bit
	for i := 0; i < len(s); {
		bits, end := chunk(s, i, room[:0])
		if end == i {
			_, n := utf8.DecodeRuneInString(s[i:])
			i += n
			continue
		}
		from := i
		for end+1 < len(s) && joins(s[end]) {
			next := end + 1
			for next < len(s) && next-end < 3 && s[end] != '.' && joins(s[next]) {
				next++
			}
			var e int
			if len(bits) < maxWords {
				bits, e = chunk(s, next, bits)
			} else {
				_, e = chunk(s, next, nil)
			}
			if e == next {
				break
			}
			end = e
		}
		i = end
		named := l.someone(s, bits, m)
		if !spaced {
			if named {
				put(from, end)
			}
			continue
		}
		// What is between it and the word before.
		if run.on {
			g := s[run.last.to:from]
			if g != " " && g != ", " && g != "," && !(run.dot && g == ". ") {
				flush()
			}
		}
		w := bits[0]
		w.from, w.to = from, end
		switch {
		case named:
			w.about = looked | first | last // whoever is next to it is the same
			w.style = title
		case len(bits) > 1 || w.style == small && !particle(s[from:end]) || w.style == other:
			flush()
			continue
		}
		dot := w.style == initial && strings.HasPrefix(s[end:], ". ")
		if !run.on {
			run.on, run.name, run.from, run.to, run.last, run.dot = true, named, from, end, w, dot
			if w.style == small {
				run.on = false
			}
			continue
		}
		// Only now is it worth looking them up.
		x := l.look(s, &run.last)
		y := l.look(s, &w)
		switch {
		case w.style == initial:
			// Zelda Q. Quimby; Quimby, Z.
			if x&strong != 0 && (dot || strings.HasPrefix(s[run.last.to:], ",") || strings.HasPrefix(s[end:], ".")) && m == doubt {
				run.name, run.to = true, end
			}
			keep := run.last
			keep.to = end
			run.last, run.dot = keep, dot
			continue
		case run.last.style == initial:
			if run.dot && y&strong != 0 && m == doubt { // Z. Quimby
				run.name, run.to = true, end
			}
		case y&between != 0:
			keep := run.last
			keep.to = end
			run.last, run.dot = keep, false
			continue
		case y&(strong|both|too|weak|unknown|brief) == 0:
			flush()
			continue
		case x&(strong|both|too|weak|unknown|brief) == 0:
			flush()
			run.on, run.name, run.from = true, named, from
		case m.two(s, &run.last, &w):
			if !run.name {
				run.from = run.last.from
			}
			run.name, run.to = true, end
		}
		if named {
			run.name, run.to = true, end
		} else if !run.name {
			run.from = from
		}
		run.last, run.dot = w, false
	}
	flush()
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

func particle(w string) bool { return len(w) <= 5 && particles[w] }
