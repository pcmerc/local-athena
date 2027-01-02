package hidepaths

import (
	"regexp"
	"strings"
)

// A record is what one request asked for, among others of its kind: one
// patient, one document. Its path is hidden, and still it matters how many
// different ones a client opens: a hundred patients in a row is someone
// taking them. So each request with a hidden path gets a short code instead,
// made from the client, the day and the path with a key (WithRecords): one
// client's different paths of a day have different codes, nearly always.
// It says nothing else. Many paths share each code, and the same path has
// another one for another client and on another day.

// Codes is how many different codes there are: few, so that each stands
// for many paths, and enough to count into the thousands by.
const Codes = 1024

// WithRecords is r with codes for the records whose paths it hides, by
// code, with the key that id tells from others. It changes nothing when r
// hides no paths.
func (r *Rules) WithRecords(code func(client, day, record string) int, id string) *Rules {
	if !r.Paths() {
		return r
	}
	c := *r
	c.code, c.codeKey = code, id
	c.sum = c.signature()
	return &c
}

// Records is whether hidden paths get codes.
func (r *Rules) Records() bool { return r != nil && r.code != nil }

// Codes tells codes that can be compared from ones made with another key, or
// from addresses where others are made from their labels; "" for none.
func (r *Rules) Codes() string {
	switch {
	case !r.Records():
		return ""
	case r.Addresses():
		return r.codeKey + " of labels"
	}
	return r.codeKey
}

// RecordCode is the code for the record a request asked for: url and query
// are what was logged (query where a log has it apart), and url2 and query2
// what is shown of them. ok is false when all of the record is shown.
func (r *Rules) RecordCode(client, day, url, query, url2, query2 string) (code int, ok bool) {
	if !r.Records() {
		return 0, false
	}
	was := recordOf(url, query)
	if was == "" || was == recordOf(url2, query2) {
		return 0, false
	}
	return r.code(client, day, was), true
}

// Record is what a URL asks for, as its code is made from: its path, without
// a / at its end, and the parameter that says which record it is, as
// name=value ("" for none).
func Record(url string) (path, param string) {
	path, param, _ = strings.Cut(recordOf(url, ""), "?")
	return path, param
}

// RecordAt is Record for a URL as a log has it, with its query apart if that
// is where the log has it. "" is for none.
func RecordAt(url, query string) (path, param string) {
	path, param, _ = strings.Cut(recordOf(url, query), "?")
	return path, param
}

// recordOf is a URL's path, and with it the parameter that says which
// record it is, if one does.
func recordOf(raw, query string) string {
	if raw == "-" {
		return ""
	}
	u := split(raw)
	if u.hasQuery {
		query = u.query
	}
	rec := u.path
	if len(rec) > 1 {
		rec = strings.TrimSuffix(rec, "/")
	}
	for _, m := range recordParam.FindAllStringSubmatch(strings.ReplaceAll(query, "&", "&&"), -1) {
		if !notRecord.MatchString(m[1]) {
			return rec + "?" + m[1] + "=" + m[2]
		}
	}
	return rec
}

// RecordParam finds a parameter that says which record is asked for (id=17,
// patientId=17, document_id=…): its name, and its value, a number or a
// UUID. A match takes the & on either side, so each & is doubled first.
// NotRecord finds the names among them that say something else: who asks, or
// which request it is. The dashboard's SQL looks for the same.
const (
	RecordParam = `(?:^|[?&])([A-Za-z0-9_.-]*(?:[Ii][Dd]|[Mm][Rr][Nn]))=` +
		`([0-9]{1,18}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:&|$)`
	NotRecord = `(?i)(session|sess|request|trace|span|correlation|visitor|device|browser|tracking|campaign|transaction)[_.-]?(id|uuid|guid)$` +
		`|^(client|app|api|tenant|org|req|s|r|c|t|g|v)[_.-]?(id|uuid|guid)$`
)

var (
	recordParam = regexp.MustCompile(RecordParam)
	notRecord   = regexp.MustCompile(NotRecord)
)
