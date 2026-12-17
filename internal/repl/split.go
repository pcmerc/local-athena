package repl

import "strings"

// Splitter cuts SQL text into statements at semicolons that are not inside
// quotes or comments. Feed it text in pieces; it keeps what is unfinished.
type Splitter struct {
	buf   strings.Builder
	state int // 0 code, 1 'string', 2 "ident", 3 -- comment, 4 /* comment */
	prev  byte
}

// Feed adds text and returns each statement it completes (without the ;).
func (s *Splitter) Feed(text string) []string {
	var out []string
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch s.state {
		case 0:
			switch {
			case c == '\'':
				s.state = 1
			case c == '"':
				s.state = 2
			case c == '-' && s.prev == '-':
				s.state = 3
			case c == '*' && s.prev == '/':
				s.state = 4
			case c == ';':
				stmt := s.buf.String()
				s.buf.Reset()
				s.prev = 0
				if strings.TrimSpace(stripComments(stmt)) != "" {
					out = append(out, strings.TrimSpace(stmt))
				}
				continue
			}
		case 1:
			if c == '\'' {
				s.state = 0 // '' re-enters on the next quote
			}
		case 2:
			if c == '"' {
				s.state = 0
			}
		case 3:
			if c == '\n' {
				s.state = 0
			}
		case 4:
			if c == '/' && s.prev == '*' {
				s.state = 0
				s.buf.WriteByte(c)
				s.prev = 0 // so "*/*" does not reopen
				continue
			}
		}
		s.buf.WriteByte(c)
		s.prev = c
	}
	return out
}

// Rest is the text after the last complete statement.
func (s *Splitter) Rest() string { return s.buf.String() }

// stripComments removes -- and /* */ comments outside quotes.
func stripComments(sql string) string {
	var b strings.Builder
	state := 0
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		var next byte
		if i+1 < len(sql) {
			next = sql[i+1]
		}
		switch state {
		case 0:
			if c == '-' && next == '-' {
				state = 3
				i++
				continue
			}
			if c == '/' && next == '*' {
				state = 4
				i++
				continue
			}
			if c == '\'' {
				state = 1
			} else if c == '"' {
				state = 2
			}
		case 1:
			if c == '\'' {
				state = 0
			}
		case 2:
			if c == '"' {
				state = 0
			}
		case 3:
			if c == '\n' {
				state = 0
				b.WriteByte(c)
			}
			continue
		case 4:
			if c == '*' && next == '/' {
				state = 0
				i++
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
