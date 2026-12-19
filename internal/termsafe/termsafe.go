// Package termsafe makes text from logs, file names and remote servers safe
// to print on a terminal. Such text is anyone's who can send a request to a
// load balancer or write to a bucket, and a terminal acts on the control
// characters in it: ESC ] 52 writes the clipboard, ESC [ moves the cursor
// to make results look different, bidi controls reorder what is shown.
package termsafe

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Text returns s with every character a terminal would act on shown as a
// visible stand-in: C0 controls other than tab and newline as their
// control pictures (␛ for ESC), DEL as ␡, C1 controls and bidi controls
// as \u escapes, and invalid UTF-8 as U+FFFD.
func Text(s string) string { return clean(s, false) }

// Line is Text for text that must stay on one line: tab and newline are
// shown too (as a space and ↵).
func Line(s string) string { return clean(s, true) }

func clean(s string, oneLine bool) string {
	if safe(s, oneLine) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			b.WriteRune(utf8.RuneError)
		case r == '\n' && oneLine:
			b.WriteRune('↵')
		case r == '\t' && oneLine:
			b.WriteByte(' ')
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20:
			b.WriteRune(0x2400 + r) // ␀ … ␟
		case r == 0x7f:
			b.WriteRune('␡')
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// safe is the quick check for the usual case: nothing to change.
func safe(s string, oneLine bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			for _, r := range s[i:] {
				if r == utf8.RuneError || r < 0x20 || r == 0x7f || unsafeRune(r) {
					return false
				}
			}
			return utf8.ValidString(s[i:])
		}
		if c < 0x20 || c == 0x7f {
			if oneLine || (c != '\n' && c != '\t') {
				return false
			}
		}
	}
	return true
}

// unsafeRune reports a non-ASCII character a terminal acts on: C1 controls
// (U+009B is CSI, the same as ESC [, on many terminals) and the bidi and
// line-separator controls.
func unsafeRune(r rune) bool {
	switch {
	case r >= 0x80 && r < 0xa0:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2066 && r <= 0x2069, r == 0x2028, r == 0x2029:
		return true
	}
	return false
}

// JSON makes encoded JSON safe for a terminal. encoding/json already
// escapes C0 controls in strings, but not C1 or bidi controls; those can
// only appear inside strings, where a \u escape means the same.
func JSON(b []byte) []byte {
	s := string(b)
	if safe(s, false) {
		return b
	}
	var out strings.Builder
	for _, r := range s {
		if unsafeRune(r) || r == utf8.RuneError || r == 0x7f {
			fmt.Fprintf(&out, `\u%04x`, r)
		} else {
			out.WriteRune(r)
		}
	}
	return []byte(out.String())
}

// Strip returns s without the characters Line would show stand-ins for:
// controls, DEL, bidi controls and invalid UTF-8 are dropped, for values
// such as a name read from a database file that should hold none of them.
func Strip(s string) string {
	if safe(s, true) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || unsafeRune(r) {
			return -1
		}
		return r
	}, s)
}
