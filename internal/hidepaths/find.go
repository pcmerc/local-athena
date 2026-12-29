package hidepaths

import (
	"encoding/json"
	"hash/fnv"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/filenames"
)

// Finding what a file of patterns should have in it: Find looks through a
// log's text for what looks like personal data, and says which lines would
// hide it. The lines are the ones here, whatever the log says: a name or a
// number out of a log is in none of them. The one exception is the letters
// before a number, as in EP-0048213, which whoever counts them is to show
// only once enough different numbers came with them.

// A Pick is a line for the file.
type Pick struct {
	Line string
	What string // what it hides, in words
	// Sure is false for what may well be something else: a user's name or
	// a product's, a number of a record or of a build.
	Sure bool
}

// A Found is something Find found: which pick would hide it.
type Found struct {
	Pick int
	// Prefix is the letters before a number, and Of tells the numbers
	// apart, for the pick that is about those.
	Prefix string
	Of     uint32
}

// Pick is the line that hides what was found.
func (f Found) Line() Pick {
	c := finds()
	if f.Pick == c.prefix {
		return Pick{Line: `text \b` + f.Prefix + `[-_#]?\d{5,}`, What: "numbers that start with " + f.Prefix}
	}
	return c.picks[f.Pick]
}

type catalog struct {
	picks  []Pick
	fields map[string]fieldPick // by name(), as a rule for them has it
	named  *Rules               // hides the values under all of them
	labels map[string]labelPick // words that say what is after them
	search map[string]int       // parameters with what someone searched for

	email, ssn, phone, birth, person, title, name, files, prefix, strict int

	emailRe, ssnRe, phoneRe                  *textRule // what the lines hide
	aSSN, aPhone, birthRe, personRe, titleRe *regexp.Regexp
}

type fieldPick struct {
	pick int
	is   func(v string) bool // whether a value under the name is what it says
	// whole: what it names can be an object, all of which it hides.
	whole bool
}

type labelPick struct {
	record              int // 1 + the pick for a number after it
	re                  *regexp.Regexp
	path                int // 1 + the pick for what is after it in a path
	birth, person, just bool
}

// recordAfter is the number after a label, for the line and for finding it.
const recordAfter = `(?: (?:number|no\.?|id|is))*[\W_]{0,3}((?:\b[A-Z]{1,3}-?)?\d{4,})`

var finds = sync.OnceValue(func() *catalog {
	c := &catalog{fields: map[string]fieldPick{}, labels: map[string]labelPick{}, search: map[string]int{}}
	add := func(line, what string, sure bool) int {
		c.picks = append(c.picks, Pick{line, what, sure})
		return len(c.picks) - 1
	}
	const (
		names  = `\b(?:patient|member|subscriber|guardian|caregiver|physician|doctor|nurse|customer|client)(?: name)?(?: is)?:? ({name})`
		titles = `\b(?-i:Mrs?|Ms|Miss|Dr|MRS?|DR)\.? ((?-i:\p{Lu}[\pL'’-]+(?: \p{Lu}[\pL'’-]+)*))`
		births = `\b(?:dob|birth ?date|date of birth|birthday|born)(?: on| is)?\W{0,3}({date}|[a-z]{3,9}\.? \d{1,2},? \d{4})`
	)
	text := func(re string) *regexp.Regexp {
		t, err := parseText(re)
		if err != nil {
			panic("find: " + err.Error())
		}
		return t.re
	}
	c.email = add("text {email}", "e-mail addresses", true)
	c.ssn = add("text {ssn}", "Social Security numbers", true)
	c.phone = add("text {phone}", "phone numbers", true)
	c.birth = add("text "+births, "dates of birth, after a word that says so", true)
	c.person = add("text "+names, "names after patient, member, doctor and the like", true)
	c.title = add("text "+titles, "names after Mr, Ms, Dr and the like", true)
	c.emailRe, c.ssnRe, c.phoneRe = &textRule{text("{email}")}, &textRule{text("{ssn}")}, &textRule{text("{phone}")}
	c.aSSN = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	c.aPhone = regexp.MustCompile(`\+\d{10,15}\b|(?:\+?\b1[ .-])?(?:\([2-9]\d{2}\) ?|\b[2-9]\d{2}[.-])[2-9]\d{2}[.-]\d{4}\b`)
	c.birthRe, c.personRe, c.titleRe = text("^"+births), text("^"+names), text("^"+titles)

	c.files = add("files", "personal data in the names of files", true)

	field := func(what string, sure bool, is func(string) bool, names string) {
		for _, n := range strings.Fields(names) {
			if _, there := c.fields[name(n)]; there {
				panic("find: " + n + " twice")
			}
			c.fields[name(n)] = fieldPick{pick: add("field "+n, what, sure), is: is}
		}
	}
	field("patients' names", true, hasLetter, "patient_name patient_first_name patient_last_name")
	field("dates of birth", true, hasDigits(4), "dob date_of_birth birth_date birthday patient_dob patient_birth_date")
	field("names", true, hasLetter, "first_name last_name full_name middle_name maiden_name surname given_name family_name fname lname member_name subscriber_name guardian_name caregiver_name")
	field("record numbers", true, hasDigits(3), `mrn patient_mrn medical_record_number patient_id patient_number patient_identifier patient_uuid chart_number medicare_id medicare_number medicaid_id
		health_card_number nhs_number insurance_id insurance_number policy_number subscriber_id beneficiary_id enrollee_id`)
	field("what is under patient, whole", true, someone, "patient guarantor beneficiary next_of_kin emergency_contact")
	for _, n := range [...]string{"patient", "guarantor", "beneficiary", "next_of_kin", "emergency_contact"} {
		f := c.fields[name(n)]
		f.whole = true
		c.fields[name(n)] = f
	}
	field("Social Security, passport and licence numbers", true, hasDigits(5), "ssn social_security_number social_security national_id tax_id passport_number passport drivers_license drivers_license_number")
	field("phone numbers", true, hasDigits(7), "phone phone_number mobile mobile_number mobile_phone cell_phone home_phone work_phone telephone tel fax fax_number")
	field("postal addresses", true, hasLetter, "street_address address_line1 address_line2 home_address mailing_address")

	record := func(what string, sure bool, words string) {
		for _, w := range strings.Fields(words) {
			i := add(`text \b`+w+recordAfter, what, sure)
			l := c.labels[strings.ToLower(w)]
			l.record, l.re = i+1, text("^"+w+recordAfter)
			c.labels[strings.ToLower(w)] = l
		}
	}
	record("record numbers", true, "MRN EMR EHR EMPI PAT patient subscriber chart HICN NHS")
	// Any depth: what is in front of it in the logs could be someone's too.
	path := func(what string, sure bool, words string) {
		for _, w := range strings.Fields(words) {
			i := add("/**/"+w+"/*", what, sure)
			l := c.labels[w]
			l.path = i + 1
			c.labels[w] = l
		}
	}
	path("patients in paths", true, "patients patient medical-records medicalrecords health-records")
	path("health records in paths", false, "records charts encounters visits prescriptions appointments diagnoses lab-results claims")
	path("people in paths", false, "members member subscribers enrollees beneficiaries customers customer clients people persons contacts users user accounts profiles profile employees")

	c.name = add("text {name}", "what may be people's names: words with capitals that aren't everyday ones", false)
	record("numbers of members, claims, visits and the like", false, "member MBR account ACCT policy claim CLM encounter visit admission case RX customer")
	field("numbers of members, claims, visits and the like", false, hasDigits(3), `member_id member_number encounter_id visit_id admission_id accession_number claim_id claim_number prescription_id
		customer_id customer_number account_number license_number`)
	field("names, where they look like a person's", false, looksName, `name user customer customer_name client client_name member subscriber display_name nickname contact contact_name author owner
		recipient recipient_name sender employee employee_name doctor doctor_name physician physician_name provider provider_name therapist technician assignee assigned_to created_by updated_by
		requested_by approved_by`)
	field("user names", false, unusual, "username login remote_user user_login")
	field("postal addresses", false, streetNo, "address address1 address2 street")
	field("postal codes", false, hasDigits(4), "zip zip_code postal_code postcode")
	field("health", false, hasLetter, "diagnosis diagnoses diagnosis_code icd10 icd_code icd10_code medication medications prescription allergies gender sex ethnicity")
	for _, n := range strings.Fields("q query search search_term search_query term keyword keywords") {
		c.search[name(n)] = add("/*?"+n, "what people searched for", false)
	}
	c.prefix = add("text", "", false) // see Found.Line
	c.strict = add("strict messages", "all of a message but its fixed wording, as no pattern finds every name and number", false)

	for _, w := range strings.Fields("dob birth birthdate birthday born date") {
		l := c.labels[w]
		l.birth = true
		c.labels[w] = l
	}
	for _, w := range strings.Fields("patient member subscriber guardian caregiver physician doctor nurse customer client") {
		l := c.labels[w]
		l.person = true
		c.labels[w] = l
	}
	for _, w := range strings.Fields("mr mrs ms miss dr") {
		l := c.labels[w]
		l.just = true
		c.labels[w] = l
	}
	c.named = &Rules{fields: map[string]bool{}}
	for n := range c.fields {
		c.named.fields[n] = true
	}
	return c
})

// maxFind is how much of a text is looked through.
const maxFind = 64 << 10

// Find is what in v, the value of a column of that kind, looks like
// personal data. What the rules in use hide is hidden in v already, so it
// is no more of it.
func Find(k Kind, column, v string) []Found {
	if len(v) < 3 {
		return nil
	}
	s := &search{c: finds()}
	if len(v) > maxFind {
		v = v[:maxFind]
	}
	switch k {
	case Method, Protocol, Addr:
		return nil
	case Agent:
		// Crawlers say whom to write to, browsers have names, and
		// Charts/2.1 isn't a path.
		s.agent = true
		s.words(s.numbers(v), true)
	case Path, URL, Link:
		s.url(v)
	case RequestLine:
		if _, rest, ok := strings.Cut(v, " "); ok {
			if i := strings.LastIndexByte(rest, ' '); i >= 0 {
				rest = rest[:i]
			}
			v = rest
		}
		s.url(v)
	case Query:
		s.query(v)
	default:
		if s.pair(column, v) {
			break
		}
		s.any(v, 0)
	}
	if (k == Said || k == Message) && len(s.found) > 0 {
		s.add(s.c.strict)
	}
	return s.found
}

// A search is one value's.
type search struct {
	c     *catalog
	agent bool
	found []Found
}

func (s *search) add(pick int) { s.put(Found{Pick: pick}) }

func (s *search) put(f Found) {
	for _, have := range s.found {
		if have == f {
			return
		}
	}
	s.found = append(s.found, f)
}

// any looks through free text, whatever is in it.
func (s *search) any(v string, deep int) {
	if t := strings.TrimSpace(v); len(t) > 1 && (t[0] == '{' || t[0] == '[') && deep < maxDeep && json.Valid([]byte(t)) {
		s.json(t, deep)
		return
	}
	s.text(v, false)
	if strings.IndexByte(v, '%') >= 0 || strings.IndexByte(v, '\\') >= 0 {
		if d, _ := decode(v); d != v {
			s.text(d, false)
		}
	}
}

// text looks through text as it is: what has a look of its own first, then
// what is under a name, then what a word before it tells.
func (s *search) text(v string, inURL bool) {
	if !inURL {
		v = filenames.Text(v, s.file)
	}
	v = s.looks(v)
	if !inURL {
		v = s.pairs(v)
	}
	s.words(v, inURL)
}

// file looks at the name of a file, and is what it reads as.
func (s *search) file(f filenames.File) string {
	if s.agent || !someonesFile(f) {
		return f.Text
	}
	s.add(s.c.files)
	return hideFile(f)
}

// looks finds what is known by its look, and is v with that hidden.
func (s *search) looks(v string) string {
	if strings.IndexByte(v, '@') >= 0 || strings.Contains(v, "%40") {
		for _, sp := range s.c.emailRe.spans(v) {
			if isEmail(v[sp[0]:sp[1]]) {
				s.add(s.c.email)
				v = s.c.emailRe.hide(v)
				break
			}
		}
	}
	return s.numbers(v)
}

// numbers is looks for all but e-mail addresses.
func (s *search) numbers(v string) string {
	digits := 0
	for i := 0; i < len(v) && digits < 10; i++ {
		if digit(v[i]) {
			digits++
		}
	}
	if digits < 9 {
		return v
	}
	apart := func(m []int) bool { // not a part of something longer
		return (m[0] == 0 || strings.IndexByte("-._/", v[m[0]-1]) < 0 && !isWord(v[m[0]-1])) &&
			(m[1] == len(v) || strings.IndexByte("-_/", v[m[1]]) < 0 && (v[m[1]] != '.' || m[1]+1 == len(v) || !isWord(v[m[1]+1])))
	}
	for _, m := range s.c.aSSN.FindAllStringIndex(v, -1) {
		if n := v[m[0]:m[1]]; apart(m) && n[:3] != "000" && n[:3] != "666" && n[0] != '9' && n[4:6] != "00" && n[7:] != "0000" {
			s.add(s.c.ssn)
			v = s.c.ssnRe.hide(v)
			break
		}
	}
	if digits >= 10 {
		for _, m := range s.c.aPhone.FindAllStringIndex(v, -1) {
			if apart(m) {
				s.add(s.c.phone)
				v = s.c.phoneRe.hide(v)
				break
			}
		}
	}
	return v
}

// lookup is the pick for a name: patient[name] and patient.name are
// patient_name, or else name.
func (c *catalog) lookup(n string) (fieldPick, bool) {
	if f, ok := c.fields[name(n)]; ok || !strings.ContainsAny(n, ".[") {
		return f, ok
	}
	for _, p := range strings.FieldsFunc(n, func(c rune) bool { return c == '.' || c == '[' || c == ']' }) {
		if f, ok := c.fields[name(p)]; ok {
			return f, ok
		}
	}
	return fieldPick{}, false
}

// pair looks at a value under a name, and is whether it found it to be
// what the name says.
func (s *search) pair(key, v string) bool {
	if key == "" || len(key) > 128 {
		return false
	}
	f, ok := s.c.lookup(key)
	if !ok || blank(v) || !f.is(v) {
		return false
	}
	if v = s.looks(v); blank(v) {
		return true // all of it is something with a look of its own
	}
	s.add(f.pick)
	return true
}

// pairs looks at the names and values in text, and is v with those it
// found something in hidden.
func (s *search) pairs(v string) string {
	var b strings.Builder
	done := 0
	for i := 0; i < len(v); i++ {
		if v[i] != '=' && v[i] != ':' {
			continue
		}
		key := s.nameBefore(v, i)
		if key == "" {
			continue
		}
		at := i + 1
		if at < len(v) && (v[at] == '>' || v[i] == ':' && v[at] == '=') {
			at++
		}
		for at < len(v) && (v[at] == ' ' || v[at] == '\t') {
			at++
		}
		from, to := valueAt(v, at, false)
		if to <= from {
			continue
		}
		if s.pair(key, v[from:to]) {
			b.WriteString(v[done:from])
			b.WriteString(Hidden)
			done = to
			i = to - 1
		}
	}
	if done == 0 {
		return v
	}
	b.WriteString(v[done:])
	return b.String()
}

// nameBefore is the name before the = or : at i, of the ones known: the
// longest, so that Patient name isn't taken for a name.
func (s *search) nameBefore(v string, i int) string {
	end := i
	for n := 0; end > 0 && n < 6 && strings.IndexByte(` "'\]`, v[end-1]) >= 0; n++ {
		end--
	}
	found := ""
	for at, words := end, 0; words < 4; words++ {
		j := at
		for j > 0 && (fieldChar(rune(v[j-1])) || v[j-1] == '.' || v[j-1] == '[' || v[j-1] == ']') && end-j < 128 {
			j--
		}
		if j == at {
			break
		}
		if s.c.named.named(v[j:end]) {
			found = v[j:end]
		}
		if j == 0 || v[j-1] != ' ' {
			break
		}
		at = j - 1
	}
	return found
}

// json looks through JSON that is valid.
func (s *search) json(v string, deep int) {
	key, hasKey := "", false
	for i := 0; i < len(v); {
		switch c := v[i]; {
		case c == '"':
			end := stringEnd(v, i)
			var t string
			if json.Unmarshal([]byte(v[i:end]), &t) != nil {
				return
			}
			next := end
			for next < len(v) && strings.IndexByte(" \t\r\n", v[next]) >= 0 {
				next++
			}
			if next < len(v) && v[next] == ':' {
				s.looks(t)
				key, hasKey = t, true
				i = next + 1
				continue
			}
			if !hasKey || !s.pair(key, t) {
				s.any(t, deep+1)
			}
			i, hasKey = end, false
		case c == '-' || digit(c):
			end := valueEnd(v, i)
			if hasKey {
				s.pair(key, v[i:end])
			}
			i, hasKey = end, false
		case c == '{' || c == '[':
			if f, ok := s.c.lookup(key); hasKey && ok && f.whole {
				if end := valueEnd(v, i); strings.Trim(v[i:end], "{}[] \t\r\n") != "" && strings.Contains(v[i:end], `:`) {
					s.add(f.pick)
					i, hasKey = end, false
					continue
				}
			}
			i, hasKey = i+1, false
		default:
			i++
		}
	}
}

// ---- URLs ---------------------------------------------------------------

func (s *search) url(v string) {
	if v == "-" || v == Hidden {
		return
	}
	u := split(v)
	p, _ := decode(u.path)
	s.text(filenames.Path(p, s.file), true)
	if u.hasQuery {
		s.query(u.query)
	}
	if u.hasFrag {
		s.query(u.frag)
	}
}

func (s *search) query(q string) {
	for q != "" {
		var part string
		part, q, _ = strings.Cut(q, "&")
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			k, v = "", k
		}
		k, _ = decode(strings.ReplaceAll(k, "+", " "))
		v, _ = decode(strings.ReplaceAll(v, "+", " "))
		if s.pair(k, v) {
			continue
		}
		v = filenames.Value(v, s.file)
		s.any(v, 1)
		if i, ok := s.c.search[name(k)]; ok && !blank(v) && len(v) <= 100 && unusual(v) {
			s.add(i)
		}
	}
}

// ---- words --------------------------------------------------------------

// plainRules knows the words logs use, and none of a file's own.
var plainRules = &Rules{}

// words goes through a text's words for the ones that say what is after
// them, and for names and numbers no word tells.
func (s *search) words(v string, inURL bool) {
	var low [20]byte
	cap2 := -1 // where a run of words with capitals started
	unknown, last := false, 0
	for i := 0; i < len(v); {
		c := v[i]
		if c < utf8.RuneSelf && (c|0x20 < 'a' || c|0x20 > 'z') {
			i++
			continue
		}
		from := i
		upper, lower, other := 0, 0, false
		for i < len(v) {
			c := v[i]
			if c >= 'a' && c <= 'z' {
				lower++
			} else if c >= 'A' && c <= 'Z' {
				upper++
			} else if c == '\'' && i+1 < len(v) && i > from {
				// O'Brien
			} else if c >= utf8.RuneSelf {
				r, n := utf8.DecodeRuneInString(v[i:])
				if !unicode.IsLetter(r) && r != '’' {
					break
				}
				other = true
				i += n - 1
			} else {
				break
			}
			i++
		}
		if i == from {
			i++ // a sign that isn't a letter
			for i < len(v) && !utf8.RuneStart(v[i]) {
				i++
			}
			continue
		}
		w := v[from:i]
		if before := from > 0 && (digit(v[from-1]) || v[from-1] == '_'); !before && !other && len(w) <= len(low) {
			for j := range len(w) {
				low[j] = w[j] | 0x20
			}
			end := i
			if inURL || from > 0 && v[from-1] == '/' { // medical-records
				for end < len(v) && v[end] == '-' && end-from < len(low) {
					n := end + 1
					for n < len(v) && v[n]|0x20 >= 'a' && v[n]|0x20 <= 'z' && n-from < len(low) {
						low[n-from] = v[n] | 0x20
						n++
					}
					if n == end+1 {
						break
					}
					low[end-from] = '-'
					end = n
				}
			}
			l, ok := s.c.labels[string(low[:end-from])]
			if !ok && end > i {
				l, ok = s.c.labels[string(low[:len(w)])]
				end = i
			}
			if ok {
				if to := s.label(v, from, end, l, inURL); to > 0 {
					i, cap2 = to, -1
					continue
				}
			}
			if upper == len(w) && upper >= 2 && upper <= 6 {
				if to := s.number(v, from, i); to > 0 {
					i, cap2 = to, -1
					continue
				}
			}
		}
		if inURL {
			continue
		}
		// Words with capitals, one after the other, that aren't logs' own.
		first, n := utf8.DecodeRuneInString(w)
		known := false
		nameish := unicode.IsUpper(first) && len(w) > n+1 && (upper <= 1 || strings.ContainsAny(w[:3], "'’")) && (from == 0 || strings.IndexByte(" (\"',:\n\t>", v[from-1]) >= 0) && (i == len(v) || strings.IndexByte(" ,.;:)\"'\n\t<!?", v[i]) >= 0)
		if nameish {
			f := plainRules.know(w)
			known = f != 0
			nameish = f&isWordy == 0 && !brands[strings.ToLower(w)] || f&isName != 0 && f&isWeak == 0
		}
		switch {
		case !nameish:
			cap2 = -1
		case cap2 >= 0 && (v[last:from] == " " || v[last:from] == ", "):
			if (unknown || !known) && wholeName.MatchString(v[cap2:i]) {
				s.add(s.c.name)
				cap2 = -1
				break
			}
			unknown = unknown || !known
		default:
			cap2, unknown = from, !known
		}
		last = i
	}
}

// label looks at what is after a word that says what is, and is where it
// ends if it found something, or 0.
func (s *search) label(v string, from, end int, l labelPick, inURL bool) int {
	if l.path > 0 && !s.agent && end < len(v) && v[end] == '/' && (from == 0 || v[from-1] == '/') {
		to := end + 1
		for to < len(v) && v[to] > ' ' && strings.IndexByte(`/?#"'<>;,`, v[to]) < 0 {
			to++
		}
		if someones(v[end+1 : to]) {
			s.add(l.path - 1)
			return to
		}
		return 0
	}
	if from > 0 && isWord(v[from-1]) {
		return 0
	}
	window := v[from:min(len(v), from+160)]
	if l.record > 0 {
		if m := l.re.FindStringSubmatchIndex(window); m != nil {
			// Not an AWS account, nor a time.
			if n := m[3] - m[2]; !(n == 12 && strings.EqualFold(v[from:end], "account")) && !longer(window, m[3]) {
				s.add(l.record - 1)
				return from + m[1]
			}
		}
	}
	if inURL {
		return 0
	}
	if l.birth {
		if m := s.c.birthRe.FindStringIndex(window); m != nil {
			s.add(s.c.birth)
			return from + m[1]
		}
	}
	if l.just {
		if m := s.c.titleRe.FindStringSubmatchIndex(window); m != nil && namely(window[m[2]:m[3]]) {
			s.add(s.c.title)
			return from + m[1]
		}
	}
	if l.person {
		if m := s.c.personRe.FindStringSubmatchIndex(window); m != nil && namely(window[m[2]:m[3]]) {
			s.add(s.c.person)
			return from + m[1]
		}
	}
	return 0
}

// longer is whether what ends at i goes on: 2026-12-24, 1.5, 12:30.
func longer(s string, i int) bool {
	return i+1 < len(s) && strings.IndexByte("-:./", s[i]) >= 0 && digit(s[i+1])
}

// number looks for a number after a word all in capitals: EP-0048213.
func (s *search) number(v string, from, end int) int {
	if from > 0 && (strings.IndexByte("-_.#", v[from-1]) >= 0 || isWord(v[from-1])) || end >= len(v) || strings.IndexByte("-_#", v[end]) < 0 {
		return 0
	}
	to := end + 1
	for to < len(v) && digit(v[to]) {
		to++
	}
	if n := to - end - 1; n < 5 || n > 12 || to < len(v) && (isWord(v[to]) || v[to] == '-') || longer(v, to) || technical[v[from:end]] {
		return 0
	}
	h := fnv.New32a()
	h.Write([]byte(v[end+1 : to]))
	s.put(Found{Pick: s.c.prefix, Prefix: v[from:end], Of: h.Sum32()})
	return to
}

// technical are letters before numbers that are no record's.
var technical = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`ISO UTF RFC CVE CWE SHA AES RSA KB HTTP HTTPS TLS SSL ORA ERR ERROR WARN SQL TNS PLS EPSG PEP JSR ECMA ANSI IEC IEEE GMT UTC EST PST PORT PID TID GID
		AS ASN IP MAC VM CPU GPU RAM GB MB KIB JOB TASK BUILD RUN VER REV POD NODE HOST LINE CODE MSB CS TS EC`) {
		m[w] = true
	}
	return m
}()

// brands are names logs have next to each other that aren't people's.
var brands = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`amazon android apple chrome chromium edge firefox gecko khtml mozilla opera safari ubuntu debian fedora centos alpine intel nvidia oracle ibm cisco vmware
		openjdk hotspot temurin corretto graalvm jetty catalina coyote hikari hibernate jackson netty spring tomcat django flask celery gunicorn uvicorn werkzeug sidekiq puma
		stripe twilio sendgrid datadog splunk grafana prometheus okta auth cognito salesforce zendesk shopify paypal visa mastercard
		monday tuesday wednesday thursday friday saturday sunday january february march april june july august september october november december
		united states kingdom america europe africa asia pacific york angeles francisco virginia oregon ohio california ireland frankfurt singapore tokyo sydney mumbai inc llc ltd gmbh corp corporation`) {
		m[w] = true
	}
	return m
}()

// ---- what values are ----------------------------------------------------

// blank is a value that says nothing: none, or hidden already.
func blank(v string) bool {
	v = strings.Trim(v, " \t\r\n\"'")
	switch strings.ToLower(v) {
	case "", "-", "--", "null", "nil", "none", "n/a", "na", "undefined", "unknown", "true", "false", "nan", "anonymous", "redacted", "[redacted]", "[object object]", "[]", "{}", "*":
		return true
	}
	if strings.Contains(v, Hidden) && strings.IndexFunc(strings.ReplaceAll(v, Hidden, ""), func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) < 0 {
		return true
	}
	if strings.Trim(v, "*") == "" || strings.Trim(v, "xX") == "" || strings.Trim(v, ".") == "" {
		return true
	}
	// A template's place for one: ${name}, %s, <name>, {{name}}.
	return strings.HasPrefix(v, "${") || strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "%") && len(v) < 4 || strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">")
}

func hasLetter(v string) bool { return len(v) <= 200 && strings.IndexFunc(v, unicode.IsLetter) >= 0 }

func hasDigits(n int) func(string) bool {
	return func(v string) bool {
		if len(v) > 100 {
			return false
		}
		have := 0
		for i := range len(v) {
			if digit(v[i]) {
				have++
			}
		}
		return have >= n
	}
}

var wholeName = regexp.MustCompile(`^` + textKinds["name"] + `$`)

// looksName is whether all of v looks like someone's name: Jane Doe, or
// Doe, Jane.
func looksName(v string) bool {
	v = strings.TrimSpace(v)
	return len(v) <= 80 && wholeName.MatchString(v) && namely(v)
}

// namely is whether words with capitals can be a name: one of them at
// least isn't a word that logs use, or is a name too.
func namely(v string) bool {
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) && r != '\'' && r != '’' }) {
		if f := plainRules.know(w); len(w) > 1 && (f&isWordy == 0 && !brands[strings.ToLower(w)] || f&isFirst != 0) {
			return true
		}
	}
	return false
}

// someone is whether v is a person, or their number.
func someone(v string) bool { return looksName(v) || len(v) <= 60 && hasDigits(3)(v) }

// unusual is whether a word of v isn't one that logs use.
func unusual(v string) bool {
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) {
		if utf8.RuneCountInString(w) >= 3 && plainRules.know(w) == 0 && !brands[strings.ToLower(w)] {
			return true
		}
	}
	return false
}

var street = regexp.MustCompile(`^\d{1,6}[A-Za-z]?,? +\pL{2,}`)

func streetNo(v string) bool { return len(v) <= 200 && street.MatchString(strings.TrimSpace(v)) }

// someones is whether a part of a path after /patients/ is one of them,
// and not /patients/search.
func someones(seg string) bool {
	if seg == "" || seg[0] == '{' || seg[0] == '*' || seg[0] == ':' {
		return false
	}
	return hasDigits(2)(seg) || strings.IndexByte(seg, '@') >= 0 || unusual(seg)
}

var (
	longNumber = regexp.MustCompile(`\d{5,}`)
	capitals   = regexp.MustCompile(`(?:^|[^\pL])\p{Lu}\p{Ll}+[^\pL\pN]{0,2}\p{Lu}\p{Ll}+`)
)

// someonesFile is whether a file's name may say who it is about: with a word
// in it that isn't one of logs, a first name, or a number that isn't a date
// of these years. The pictures and texts of a page often have words of its
// own, so of those only the ones that look like someone's do.
func someonesFile(f filenames.File) bool {
	named := unusual(f.Name)
	for _, w := range strings.FieldsFunc(f.Name, func(r rune) bool { return !unicode.IsLetter(r) }) {
		c, _ := utf8.DecodeRuneInString(w)
		named = named || unicode.IsUpper(c) && plainRules.know(w)&isFirst != 0
	}
	if f.Asset {
		return named && (f.Folder != "" && strings.Contains(f.Name, " ") || capitals.MatchString(f.Name) || filenames.Uploads(f.Folder))
	}
	for _, n := range longNumber.FindAllString(f.Name, -1) {
		named = named || !(len(n) == 8 && n[:2] == "20")
	}
	return named
}

// isEmail is whether what {email} matches is one, and not lodash@4.17.21,
// logo@2x.png or git@github.com.
func isEmail(v string) bool {
	who, host, ok := strings.Cut(strings.Replace(v, "%40", "@", 1), "@")
	if !ok || who == "" || strings.EqualFold(who, "git") {
		return false
	}
	tld := strings.ToLower(host[strings.LastIndexByte(host, '.')+1:])
	if len(tld) < 2 || strings.IndexFunc(tld, func(r rune) bool { return !unicode.IsLetter(r) }) >= 0 {
		return false
	}
	switch tld {
	case "png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "internal", "local", "svc", "localdomain":
		return false
	}
	return true
}
