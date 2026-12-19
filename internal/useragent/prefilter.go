package useragent

// matcher finds, in one pass over a header, which of the rules' pieces
// of text it holds (Aho-Corasick over lower-case ASCII), so each rule
// checks a few flags rather than searching the header again.
type matcher struct {
	class  [128]uint8 // byte → column in next; 0 for bytes in no piece
	cols   int
	next   []int32   // state*cols+column → state, failures folded in
	out    [][]int32 // state → pieces that end there
	pieces int
}

func newMatcher(pieces []string) *matcher {
	m := &matcher{pieces: len(pieces)}
	for _, p := range pieces {
		for i := 0; i < len(p); i++ {
			if m.class[p[i]] == 0 {
				m.cols++
				m.class[p[i]] = uint8(m.cols)
			}
		}
	}
	m.cols++ // column 0: bytes in no piece
	// The trie: -1 is no edge yet.
	m.next = make([]int32, m.cols)
	for i := range m.next {
		m.next[i] = -1
	}
	m.out = [][]int32{nil}
	for id, p := range pieces {
		s := int32(0)
		for i := 0; i < len(p); i++ {
			c := int32(m.class[p[i]])
			if m.next[s*int32(m.cols)+c] < 0 {
				m.next[s*int32(m.cols)+c] = int32(len(m.out))
				m.out = append(m.out, nil)
				for j := 0; j < m.cols; j++ {
					m.next = append(m.next, -1)
				}
			}
			s = m.next[s*int32(m.cols)+c]
		}
		m.out[s] = append(m.out[s], int32(id))
	}
	// Breadth first: each state's failure is the longest proper suffix
	// that is also a state; a missing edge goes where the failure's does.
	fail := make([]int32, len(m.out))
	queue := []int32{}
	for c := 0; c < m.cols; c++ {
		if t := m.next[c]; t > 0 {
			fail[t] = 0
			queue = append(queue, t)
		} else {
			m.next[c] = 0
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		m.out[s] = append(m.out[s], m.out[fail[s]]...)
		for c := 0; c < m.cols; c++ {
			i := s*int32(m.cols) + int32(c)
			if t := m.next[i]; t > 0 {
				fail[t] = m.next[fail[s]*int32(m.cols)+int32(c)]
				queue = append(queue, t)
			} else {
				m.next[i] = m.next[fail[s]*int32(m.cols)+int32(c)]
			}
		}
	}
	return m
}

// find marks in present (len pieces) the pieces lower holds. lower must
// be lower-case ASCII.
func (m *matcher) find(lower string, present []bool) {
	s := int32(0)
	for i := 0; i < len(lower); i++ {
		s = m.next[s*int32(m.cols)+int32(m.class[lower[i]&0x7f])]
		for _, id := range m.out[s] {
			present[id] = true
		}
	}
}
