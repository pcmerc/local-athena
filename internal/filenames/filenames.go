// Package filenames finds the names of the files people make and send, in
// paths and in text: /documents/Jane_Roe_EEG%2012-17.pdf. What someone
// calls a report, a scan or a recording often says who it is about, and
// nothing but its ending says that it is one.
//
// A file's name is told by that ending: a document's (.pdf, .docx), a
// recording's (.edf, .dcm), an archive's. A picture's, a film's or a text
// file's can also be a page's own, logo-dark@2x.png or robots.txt: those are
// left alone when every word in them is an everyday one. In a path, a part
// with a space in it is a name someone typed too, and so is any part in a
// folder of uploads that isn't made of everyday words.
//
// When in doubt it says that it is one.
package filenames

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Version changes when what is taken for a file's name does: caches made
// before are made again.
const Version = "1"

// A File is a file's name, where one was found.
type File struct {
	// Text is all of it, as written.
	Text string
	// Name is the name without its ending, and Ext the ending, in lower
	// case and without its dot: "" when it has none that is known.
	Name, Ext string
	// Folder is the part of the path before it, "" in text.
	Folder string
	// Asset says that the ending can be a page's own file's: a picture's.
	Asset bool
}

// As is what stands for the file with name in place of its name.
func (f File) As(name string) string {
	if f.Ext == "" {
		return name
	}
	return name + "." + f.Ext
}

type kind byte

const (
	document kind = 1 << iota // someone's, whatever it is called
	asset                     // or a page's own
	vague                     // in text also what code is written with: e.key
)

var endings = func() map[string]kind {
	m := map[string]kind{}
	for k, list := range map[kind]string{
		document: `pdf doc docx docm dotx dotm rtf odt ott wpd wps xls xlsx xlsm xlsb xltx ods csv tsv ppt pptx pptm ppsx odp
			eml mht mhtml epub mobi xps oxps tif tiff djvu vsdx vsd mdb accdb vcf ics
			dcm dicom nii edf bdf gdf eeg vhdr vmrk nwb mef mefd nkt scp ecg hl7 ccd ccda cda fhir
			sav sas7bdat xpt dta mat
			heic heif dng cr2 nef psd
			zip zipx 7z rar tar tgz`,
		asset: `jpg jpeg jpe jfif png gif bmp webp avif txt xml
			mp3 wav m4a aac ogg oga opus flac wma amr mp4 mov avi mkv wmv m4v webm mpg mpeg 3gp mts m2ts`,
		document | vague: `key pages numbers msg one pub e lay dat trc cnt stc rec set raw ima img ps ai pps xlt`,
	} {
		for _, e := range strings.Fields(list) {
			m[e] = k
		}
	}
	return m
}()

// after are endings that programs put after a file's own: Jane.pdf.tmp.
var after = set(`tmp temp part partial crdownload bak backup old orig lock gz bz2 xz zst br enc aes gpg pgp sig asc p7m p7s sha256 md5 meta metadata exe html htm php asp aspx jsp`)

// code are the endings of what an app is made of: jquery.csv.min.js.
var code = set(`js mjs cjs css map ts tsx jsx vue go java class kt py pyc rb php cs cpp c h rs swift json yaml yml toml svg woff woff2 ttf otf eot ico wasm`)

// uploads are folders for what people upload, without - and _.
var uploads = set(`documents document mydocuments patientdocuments uploads upload uploaded userfiles useruploads attachments attachment files file recordings recording scans faxes letters`)

// next finds the first ending of a file's name in s from at on: where its
// dot is, and where it ends with what programs put after it.
func next(s string, at int, inPath bool) (dot, end int, ext string, k kind) {
	for at < len(s) {
		i := strings.IndexByte(s[at:], '.')
		if i < 0 {
			break
		}
		dot = at + i
		end = run(s, dot+1)
		at = dot + 1
		if ext, k = known(s[dot+1 : end]); k == 0 || !ends(s, end) {
			continue
		}
		for end < len(s) && s[end] == '.' {
			e := run(s, end+1)
			if e == end+1 || !ends(s, e) {
				break // a full stop
			}
			if x, kk := known(s[end+1 : e]); kk != 0 {
				ext, k, end = x, k&kk&vague|(k|kk)&^vague, e
				if k&document != 0 {
					k &^= asset
				}
				continue
			}
			if after[strings.ToLower(s[end+1:e])] {
				end = e
				continue
			}
			// jane.pdf.xyz is one, a.pdf.Writer and a.csv.min.js aren't.
			if last := s[strings.LastIndexByte(s, '.')+1:]; !inPath || code[strings.ToLower(last)] {
				k = 0
			}
			break
		}
		if k != 0 {
			return dot, end, ext, k
		}
	}
	return -1, -1, "", 0
}

// known is a file's ending in lower case, and what files have it.
func known(e string) (string, kind) {
	if e == "" || len(e) > 8 {
		return "", 0
	}
	if k := endings[e]; k != 0 {
		return e, k
	}
	e = strings.ToLower(e)
	return e, endings[e]
}

// run is where the letters and digits that start at i end.
func run(s string, i int) int {
	for i < len(s) && alnum(s[i]) {
		i++
	}
	return i
}

// ends is whether a word that ends at i goes on in no other letters.
func ends(s string, i int) bool {
	if i >= len(s) || s[i] < utf8.RuneSelf {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return !unicode.IsLetter(r)
}

func alnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Ending is whether s ends as a file's name does, a page's own included.
func Ending(s string) bool {
	dot, end, _, _ := next(s, 0, true)
	return dot > 0 && end == len(s)
}

// ---- paths --------------------------------------------------------------

// Path is a path with the names of files in it as as has them. The path is
// decoded: nothing in it is percent-encoded.
func Path(p string, as func(File) string) string {
	return parts(p, true, as)
}

// Value is Path for a value in a query string, which can be a path, a file's
// name alone or any text: only the ending tells there.
func Value(v string, as func(File) string) string {
	return parts(v, false, as)
}

func parts(p string, path bool, as func(File) string) string {
	var b strings.Builder
	done, from, folder := 0, 0, ""
	for from <= len(p) {
		to := len(p)
		if i := strings.IndexAny(p[from:], `/\`); i >= 0 {
			to = from + i
		}
		seg := p[from:to]
		var f File
		var ok bool
		if path {
			f, ok = Part(folder, seg)
		} else {
			f, ok = ending(seg)
		}
		if ok {
			if n := as(f); n != seg {
				b.WriteString(p[done:from])
				b.WriteString(n)
				done = to
			}
		}
		if seg != "" {
			folder = seg
		}
		from = to + 1
	}
	if done == 0 {
		return p
	}
	b.WriteString(p[done:])
	return b.String()
}

// Part is whether a part of a path is a file's name or another that someone
// typed. folder is the part before it. Both are decoded.
func Part(folder, seg string) (File, bool) {
	name := seg
	if dot, _, _, _ := next(seg, 0, true); dot > 0 {
		name = seg[:dot]
	}
	if name == "" || name == "." || name == ".." || held(name) {
		return File{}, false
	}
	if f, ok := ending(seg); ok {
		f.Folder = folder
		return f, true
	}
	f := File{Text: seg, Name: seg, Folder: folder}
	if spaced(seg) {
		return f, true
	}
	if Uploads(folder) {
		return f, !Everyday(name) && !id(seg)
	}
	return File{}, false
}

// ending is Part for what the name's ending tells.
func ending(seg string) (File, bool) {
	dot, _, ext, k := next(seg, 0, true)
	if dot <= 0 || held(seg[:dot]) {
		return File{}, false
	}
	f := File{Text: seg, Name: seg[:dot], Ext: ext, Asset: k&asset != 0}
	if f.Asset && Everyday(f.Name) && !spaced(seg) {
		return File{}, false
	}
	return f, true
}

// held is whether s is what stands for something: {hidden}, {file}, {id}.
func held(s string) bool {
	return len(s) > 2 && s[0] == '{' && strings.IndexByte(s, '}') == len(s)-1
}

// spaced is whether s has a space between two words. In a path + is one
// too, as some clients write it.
func spaced(s string) bool {
	for i, c := range s {
		if !unicode.IsSpace(c) && c != '+' || i == 0 {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		next, _ := utf8.DecodeRuneInString(strings.TrimLeftFunc(s[i:], func(r rune) bool { return unicode.IsSpace(r) || r == '+' }))
		if c == '+' {
			if wordy(before) && wordy(next) {
				return true
			}
		} else if next != utf8.RuneError && !unicode.IsSpace(before) {
			return true
		}
	}
	return false
}

func wordy(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }

// Uploads is whether a folder's name says that people's files are in it.
func Uploads(folder string) bool { return uploads[plain(folder)] }

var idRe = regexp.MustCompile(`^(?:[0-9]+|[0-9a-fA-F]{16,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

// id is whether s is a number or an ID a program made.
func id(s string) bool { return idRe.MatchString(s) }

// plain is s in lower case, without - and _.
func plain(s string) string {
	if len(s) > 40 {
		return ""
	}
	return strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(s))
}

// ---- text ---------------------------------------------------------------

// maxName is the longest name file systems take.
const maxName = 255

// Text is free text with the names of files in it as as has them. Where a
// name with spaces starts is often not said: it is taken to start after the
// quote, slash or = in front of it, or else after the words that programs
// log ("Failed to open"), and to have all the rest in it.
func Text(s string, as func(File) string) string {
	if strings.IndexByte(s, '.') >= 0 {
		s = named(s, as)
	}
	return inFolders(s, as)
}

func named(s string, as func(File) string) string {
	var b strings.Builder
	done, low := 0, 0 // written up to, and where the file before ends
	for at := 0; ; {
		dot, end, ext, k := next(s, at, false)
		if dot < 0 {
			break
		}
		at = end
		from, sure := start(s, low, dot, end)
		if from >= dot {
			continue // "a .pdf"
		}
		name := s[from:dot]
		if k&vague != 0 && !sure && strings.IndexAny(name[strings.LastIndexByte(name, ' ')+1:], "_-0123456789") < 0 {
			continue // e.key
		}
		low = end
		if held(name) || k&asset != 0 && Everyday(name) {
			continue
		}
		f := File{Text: s[from:end], Name: name, Ext: ext, Asset: k&asset != 0}
		n := as(f)
		if n == f.Text {
			continue
		}
		b.WriteString(s[done:from])
		b.WriteString(n)
		done = end
	}
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

// start is where the name of the file whose ending starts at dot starts, at
// low or after it, and whether what is in front of it says so.
func start(s string, low, dot, end int) (int, bool) {
	if dot == low {
		return dot, false
	}
	depth, sure := 0, false
	from := max(low, dot-maxName)
scan:
	for j := dot - 1; j >= from; j-- {
		switch c := s[j]; c {
		case '/', '\\':
			from, sure = j+1, true
		case '=':
			from, sure = j+1, true
		case '"', '`':
			// A quote that starts it, if one ends it.
			from, sure = j+1, quoteAt(s, end) == c
		case '\'':
			switch {
			case j == low || strings.IndexByte(" =:([{,/\"\t", s[j-1]) >= 0:
				from, sure = j+1, quoteAt(s, end) == c
			case s[j+1] == ' ' || s[j+1] == ',':
				from = j + 1
			default:
				continue // O'Brien
			}
		case '\n', '\r', '\t', '<', '>', '|', '*', '?', ';':
			from = j + 1
		case ':':
			if j > low && digit(s[j-1]) && digit(s[j+1]) {
				continue // 12:30
			}
			from = j + 1
		case ')', ']', '}':
			depth++
			continue
		case '(', '[', '{':
			if depth > 0 {
				depth--
				continue
			}
			from = j + 1
		default:
			continue
		}
		break scan
	}
	for !utf8.RuneStart(s[from]) {
		from++ // cut at maxName
	}
	for from < dot && s[from] == ' ' {
		from++
	}
	if sure {
		return from, true
	}
	if s[dot-1] == ' ' {
		return dot, false
	}
	// The words in front that are a program's own.
	shown := from
	for i := from; ; {
		j := strings.IndexByte(s[i:dot], ' ')
		if j < 0 {
			break
		}
		w := s[i : i+j]
		for i += j; i < dot && s[i] == ' '; i++ {
		}
		switch said(w, s[i:dot]) {
		case yes:
			shown = i
			continue
		case maybe:
			continue
		}
		break
	}
	return shown, false
}

// quoteAt is the quote at i, with a \ before it or not.
func quoteAt(s string, i int) byte {
	for i < len(s) && s[i] == '\\' {
		i++
	}
	if i < len(s) {
		return s[i]
	}
	return 0
}

type answer int

const (
	no answer = iota
	maybe
	yes
)

var (
	clockRe = regexp.MustCompile(`^\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?$|^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}`)
	dayRe   = regexp.MustCompile(`^\d{2,4}[-/.]\d{2}[-/.]\d{2,4}$`)
)

// said is whether w, before a file's name, is a word a program says: yes,
// or maybe if one that is follows. rest is what is after it.
func said(w, rest string) answer {
	t := strings.Trim(w, "()[]{}<>.,:;-!#*'\"")
	switch {
	case t == "":
		return yes
	case clockRe.MatchString(t):
		return maybe
	case dayRe.MatchString(t):
		// A date of the log's has a time after it, one of someone's hasn't.
		n, _, _ := strings.Cut(rest, " ")
		if clockRe.MatchString(strings.Trim(n, "()[]{},")) {
			return maybe
		}
		return no
	case strings.Trim(t, "0123456789") == "":
		if len(t) <= 3 {
			return maybe // a status, a count
		}
		return no
	case id(t):
		return maybe
	}
	all, last := true, ""
	words(t, func(w string, _ bool) bool {
		last = strings.ToLower(w)
		all = all && logged[last]
		return true
	})
	if all && last != "" || programs[last] && !strings.EqualFold(last, t) && strings.IndexAny(t, "-_@ ") < 0 {
		return yes // NullPointerException
	}
	return no
}

// programs are last words of the names that programs have for their parts.
var programs = set(`exception error service controller handler worker client manager servlet listener processor factory impl repository consumer producer`)

// inFolders is the names of files in folders of uploads, /documents/JaneRoe,
// and others that a path has.
func inFolders(s string, as func(File) string) string {
	var b strings.Builder
	done := 0
	for i := 1; i < len(s); i++ {
		if s[i] != '/' && s[i] != '\\' {
			continue
		}
		from := i
		for from > 0 && (alnum(s[from-1]) || s[from-1] == '-' || s[from-1] == '_') {
			from--
		}
		if !Uploads(s[from:i]) || i < done {
			continue
		}
		to := i + 1
		for to < len(s) && s[to] > ' ' && strings.IndexByte("/\\\"'`<>|?#&,;)]", s[to]) < 0 {
			to++
		}
		seg := s[i+1 : to]
		if to < len(s) && s[to] == '\'' && to+1 < len(s) && alnum(s[to+1]) { // O'Brien
			for to < len(s) && s[to] > ' ' && strings.IndexByte("/\\\"`<>|?#&,;)]", s[to]) < 0 {
				to++
			}
			seg = s[i+1 : to]
		}
		f, ok := Part(s[from:i], strings.TrimRight(seg, ".:!"))
		if !ok {
			continue
		}
		if n := as(f); n != f.Text {
			b.WriteString(s[done : i+1])
			b.WriteString(n)
			done = i + 1 + len(f.Text)
			i = done - 1
		}
	}
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

// ---- words --------------------------------------------------------------

// Everyday is whether a name is made of everyday words, and says nothing of
// anyone: logo-dark@2x, icon-192x192, hero.4f3a9c21.
func Everyday(name string) bool {
	if len(name) > 80 {
		return false
	}
	runs := 0
	for i := 0; i < len(name); {
		if c := name[i]; c >= utf8.RuneSelf {
			return false
		} else if !alnum(c) {
			i++
			continue
		}
		to := run(name, i)
		w := name[i:to]
		i = to
		if hashed(w) {
			continue
		}
		ok := true
		words(w, func(w string, number bool) bool {
			switch {
			case number:
				runs++
				ok = len(w) <= 4 && runs <= 2
			case len(w) == 1:
				ok = strings.IndexByte("vxwhsml", w[0]) >= 0
			default:
				low := strings.ToLower(w)
				ok = logged[low] || low == w && pictured[low]
			}
			return ok
		})
		if !ok {
			return false
		}
	}
	return true
}

// hashed is whether w is a hash that a build puts in a file's name.
func hashed(w string) bool {
	if len(w) < 6 {
		return false
	}
	digits := 0
	for i := range len(w) {
		switch c := w[i]; {
		case digit(c):
			digits++
		case c < 'a' || c > 'f':
			return false
		}
	}
	return digits > 0 && digits < len(w)
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// words calls fn with the words and the numbers in s, until it returns
// false: DownloadReport is two words.
func words(s string, fn func(w string, number bool) bool) {
	for i := 0; i < len(s); {
		c := s[i]
		from := i
		switch {
		case digit(c):
			for i < len(s) && digit(s[i]) {
				i++
			}
			if !fn(s[from:i], true) {
				return
			}
		case alnum(c) || c >= utf8.RuneSelf:
			for i++; i < len(s) && (s[i] >= utf8.RuneSelf || alnum(s[i]) && !digit(s[i])); i++ {
				up := s[i] >= 'A' && s[i] <= 'Z'
				if up && (s[i-1] >= 'a' && s[i-1] <= 'z' || i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z') {
					break
				}
			}
			if !fn(s[from:i], false) {
				return
			}
		default:
			i++
		}
	}
}

func set(list string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(list) {
		m[w] = true
	}
	return m
}

// logged are words that programs say next to a file's name. None of them is
// anyone's name.
var logged = set(`a an the and or of for to from in on at by with without as is are was were be been not no new old all any each every this that it its
	has have had can cannot could into onto out over after before while during when where if then than but because due
	file files filename document documents doc docs attachment attachments report reports content contents
	upload uploads uploaded uploading download downloads downloaded downloading save saves saved saving store stored storing storage
	open opens opened opening close closes closed closing read reads reading write writes writing wrote written load loads loaded loading
	create creates created creating delete deletes deleted deleting remove removes removed removing update updates updated updating
	add adds added adding copy copies copied copying move moves moved moving rename renamed renaming send sends sending sent
	receive received receiving fetch fetches fetched fetching get gets got getting put puts post posted set
	process processed processing parse parses parsed parsing render rendered rendering print printed printing convert converted converting
	import imports imported importing export exports exported exporting sign signed signing scan scanned scanning attach attached attaching
	view viewed viewing viewer show shows shown list lists listed listing find finds found finding search searching searched check checks checked checking
	validate validated validating start started starting stop stopped stopping finish finished finishing complete completed completing done
	fail fails failed failing failure failures error errors warn warning warnings info debug trace notice fatal critical exception
	invalid missing unknown unsupported corrupt corrupted empty too many few size type name named names path paths key keys bucket object objects
	folder folders directory directories user users patient patients client clients server request requests response job jobs task tasks queue
	worker thread main exec nio http https url uri link links image images picture pictures video videos audio page pages
	record records recording recordings row rows line lines item items entry entries data version versions status state result results
	message messages event events session sessions service services api app application system ok success successful successfully
	unable already exists exist see bad good next does do did try trying tried retry retrying attempt attempts again cause caused expected actual
	seconds second sec minutes minute ms hour hours day days week weeks month months year years bytes kb mb gb
	batch bulk recent latest summary history details detail metadata meta count total preview generate generated generating access denied
	share shared sharing public private temp temporary test tests sample samples example template templates archive archived index config
	configuration settings validation zip pdf csv xml json html text txt png jpg`)

// pictured are words that the pictures and texts of a page are called by.
// In small letters only, as some are names too.
var pictured = set(`logo logos icon icons favicon hero banner banners background bg sprite sprites avatar avatars placeholder default header footer
	menu button buttons arrow arrows left right up down top bottom center middle side close checkbox radio plus minus star stars flag flags
	loader spinner apple touch android chrome mstile tile tiles browserconfig manifest og twitter facebook instagram linkedin youtube github
	google microsoft card cards cover thumb thumbs thumbnail thumbnails screenshot screenshots screen dark light white black blue red green
	gray grey orange yellow purple pink small medium large big tiny full wide square circle round mobile desktop tablet phone retina
	home about contact login logout signin signup pricing product products feature features blog news careers intro demo tour texture
	pattern gradient shadow noise map maps marker pin chart charts graph calendar clock profile help question illustration slide slides
	carousel gallery img pic pics photo photos poster splash welcome robots sitemap sitemaps feed rss atom ads humans security llms
	crossdomain clientaccesspolicy opensearch web pom requirements license readme changelog health animation loop video notification
	beep click alert sound en us gb uk fr de es it pt br nl jp ja cn zh kr ko in ca au px min max alt active inactive hover focus on off
	precomposed maskable monochrome apps store badge visa mastercard paypal amex payment payments cart checkout shipping email mail`)
