// Package unescape reads text the way whoever wrote it meant it: without
// the percent-encoding of URLs and the escapes of logs.
package unescape

import (
	"strings"
	"unicode/utf8"
)

// All undoes percent-encoding, however many times over, and the ways
// logs escape characters (\x2f, \u002f, \/). It reports false when there
// is still some left after a few rounds, which no real client sends.
func All(s string) (string, bool) {
	for range 5 {
		if strings.IndexByte(s, '%') < 0 && strings.IndexByte(s, '\\') < 0 {
			return s, true
		}
		d := once(s)
		if d == s {
			return s, true
		}
		s = d
	}
	return s, once(s) == s
}

func once(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		case (c == '%' || c == '\\') && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]):
			r := rune(unhex(s[i+2]))<<12 | rune(unhex(s[i+3]))<<8 | rune(unhex(s[i+4]))<<4 | rune(unhex(s[i+5]))
			b = utf8.AppendRune(b, r)
			i += 5
			continue
		case c == '\\' && i+3 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') && isHex(s[i+2]) && isHex(s[i+3]):
			b = append(b, unhex(s[i+2])<<4|unhex(s[i+3]))
			i += 3
			continue
		case c == '\\' && i+1 < len(s) && s[i+1] == '/':
			b = append(b, '/')
			i++
			continue
		}
		b = append(b, c)
	}
	return string(b)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}
