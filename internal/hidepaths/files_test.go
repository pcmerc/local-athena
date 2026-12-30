package hidepaths

import (
	"strings"
	"testing"
)

// The line files, in each kind of value.
func TestFiles(t *testing.T) {
	r := rules(t, "files\n")
	for _, c := range []struct {
		kind     Kind
		in, want string
	}{
		{URL, "https://h.example:443/api/patients/77/Documents/Jane_Roe_Monitoring%20Log%2012_17-24.pdf?v=1", "https://h.example:443/api/patients/77/Documents/{hidden}.pdf?v=1"},
		{URL, "/Documents/Jane%2520Roe%2520EEG.PDF", "/Documents/{hidden}.pdf"},
		{URL, "/Documents%2FJane%20Roe.pdf", "/Documents/{hidden}.pdf"},
		{URL, "/Documents/Jane+Roe+EEG", "/Documents/{hidden}"},
		{URL, "/download?file=Jane+Roe+EEG.pdf&page=2", "/download?file={hidden}.pdf&page=2"},
		{URL, "/download?path=%2FDocuments%2FJane%20Roe.pdf", "/download?path=/Documents/{hidden}.pdf"},
		{URL, "/search?q=jane+roe", "/search?q=jane+roe"},
		{URL, "/static/js/app.4f3a9c21.js?v=2", "/static/js/app.4f3a9c21.js?v=2"},
		{URL, "/static/img/logo%402x.png", "/static/img/logo%402x.png"},
		{Link, "https://h.example/viewer/Jane%20Roe.pdf#page=2", "https://h.example/viewer/{hidden}.pdf#page=2"},
		{Path, "scans/Jane Roe/eeg 1.edf", "scans/{hidden}/{hidden}.edf"},
		{Query, "name=Jane%20Roe.docx&n=1", "name={hidden}.docx&n=1"},
		{RequestLine, "GET /Documents/Jane%20Roe.pdf HTTP/1.1", "GET /Documents/{hidden}.pdf HTTP/1.1"},
		{RequestLine, "GET /Documents/Jane Roe.pdf HTTP/1.1", "GET /Documents/{hidden}.pdf HTTP/1.1"},
		{Protocol, "HTTP/1.1", "HTTP/1.1"},
		{Agent, "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0.0.0", "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0.0.0"},
		{Rest, `"Referer: https://h.example/uploads/JaneRoe"`, `"Referer: https://h.example/uploads/{hidden}"`},
		{Said, "Failed to open Jane Roe EEG.pdf: denied", "Failed to open {hidden}.pdf: denied"},
		{Said, "GET /x/Jane%20Roe%20EEG 200", "GET /x/{hidden} 200"},
		{Said, "GET https://h.example/x/Jane%20Roe%20EEG?a=1 200", "GET https://h.example/x/{hidden}?a=1 200"},
		{Message, `{"key":"Documents/Jane Roe.pdf","msg":"Saved \"Jane Roe.pdf\"","n":1}`, `{"key":"Documents/{hidden}.pdf","msg":"Saved \"{hidden}.pdf\"","n":1}`},
		{Call, `{"requestParameters":{"key":"scans/Jane Roe.dcm","bucketName":"acme"}}`, `{"requestParameters":{"key":"scans/{hidden}.dcm","bucketName":"acme"}}`},
		{Call, "arn:aws:s3:::acme/scans/Jane Roe.dcm", "arn:aws:s3:::acme/scans/{hidden}.dcm"},
		{Finding, `{"databucket":{"name":"acme","file":{"name":"Jane Roe.dcm","path":"scans/Jane Roe.dcm"},"uid":"x"},"resources":[{"uid":"arn:aws:s3:::acme/scans/Jane Roe.dcm","name":"acme"}]}`,
			`{"databucket":{"name":"acme","file":{"name":"{hidden}.dcm","path":"scans/{hidden}.dcm"},"uid":"x"},"resources":[{"uid":"arn:aws:s3:::acme/scans/{hidden}.dcm","name":"acme"}]}`},
		{Data, `[{"ARN":"arn:aws:s3:::acme/scans/Jane Roe.dcm"}]`, `[{"ARN":"arn:aws:s3:::acme/scans/{hidden}.dcm"}]`},
		{Unparsed, `1.2.3.4 - "PUT /Documents/Jane%20Roe.pdf HTTP/1.1" 200`, `1.2.3.4 - "PUT /Documents/{hidden}.pdf HTTP/1.1" 200`},
	} {
		if got := r.Value(c.kind, "", c.in); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.in, got, c.want)
		}
		if got := r.Value(c.kind, "", c.want); got != c.want {
			t.Errorf("again, %s reads as %s", c.want, got)
		}
	}
	if got := r.Header("", "Content-Disposition", `attachment; filename="Jane Roe.pdf"`); got != `attachment; filename="{hidden}.pdf"` {
		t.Errorf("a header reads as %s", got)
	}
	if got := r.Error("bad line: GET /Documents/Jane%20Roe.pdf"); strings.Contains(got, "Roe") {
		t.Errorf("an error reads as %s", got)
	}
	if got := r.Label("/Documents/Jane%20Roe.pdf"); got != "/Documents/{hidden}.pdf" {
		t.Errorf("the label is %q", got)
	}
	if r.Paths() || !r.InText() || !r.Active() || r.Signature() == "" || r.Signature() == rules(t, "addresses\n").Signature() {
		t.Error("what the line is")
	}
}

// With other lines: each hides what it does.
func TestFilesAnd(t *testing.T) {
	r := rules(t, "files\ntext {name}\n/patients/*\nstrict messages\nfield owner\n")
	for in, want := range map[string]string{
		"/x/Jane%20Roe.pdf":        "/x/{hidden}.pdf",
		"/x/Jane%20Roe/a.js":       "/x/{hidden}/a.js",
		"/patients/77/Jane.pdf":    "/patients/{hidden}",
		"/x?owner=jane&f=Jane.pdf": "/x?owner={hidden}&f={hidden}.pdf",
	} {
		if got := r.Value(URL, r.Row("GET", in), in); got != want {
			t.Errorf("%s reads as %s, want %s", in, got, want)
		}
	}
	if got := r.Value(Said, "", "Failed to open Jane Roe EEG.pdf"); strings.Contains(got, "Jane") || strings.Contains(got, "EEG") || !strings.HasPrefix(got, "Failed to open {hidden}") {
		t.Errorf("a message reads as %s", got)
	}
}

func TestSuggestFiles(t *testing.T) {
	for in, want := range map[string]string{
		"/api/patients/{n}/documents/Jane_Roe_Report.pdf": "files",
		"/x/Jane%20Roe": "files",
		"/patients/77":  "",
		"/index.html":   "",
	} {
		if got := SuggestFiles(in); got != want {
			t.Errorf("SuggestFiles(%s) = %q", in, got)
		}
	}
	// And no file's name is in a pattern, which is kept as it is written.
	for _, in := range []string{"/api/clinics/{n}/documents/Jane_Roe_Report.pdf", "/api/clinics/77/documents/Jane%20Roe", "/scans/JaneRoe.dcm", "/Jane_Roe.pdf", "/documents/{hidden}.pdf"} {
		for _, p := range append(Suggest(in), SuggestQuery(in)) {
			if strings.Contains(p, "Roe") || strings.Contains(p, "%7B") {
				t.Errorf("for %s it suggests %s", in, p)
			}
		}
	}
}
