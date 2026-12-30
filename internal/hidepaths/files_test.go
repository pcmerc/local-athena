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

// The line names, in each kind of value.
func TestNames(t *testing.T) {
	r := rules(t, "names\n")
	for _, c := range []struct {
		kind     Kind
		in, want string
	}{
		{URL, "https://h.example:443/clinics/77/Zelda_Quimby/3?v=1", "https://h.example:443/clinics/77/{hidden}/3?v=1"},
		{URL, "/clinics/77/Zelda%20Quimby/3", "/clinics/77/{hidden}/3"},
		{URL, "/clinics/77/Zelda%2520Quimby/3", "/clinics/77/{hidden}/3"},
		{URL, "/clinics/77/Zelda%5FQuimby/3", "/clinics/77/{hidden}/3"},
		{URL, "/clinics%2FZelda+Quimby%2F3", "/clinics/{hidden}/3"},
		{URL, "/clinics/77/zelda-quimby/scan.pdf", "/clinics/77/{hidden}/scan.pdf"},
		{URL, "/clinics/77/Zelda_Quimby.pdf", "/clinics/77/{hidden}.pdf"},
		{URL, "/clinics/Quimby/Zelda", "/clinics/{hidden}/{hidden}"},
		{URL, "/find?who=zelda+quimby&page=2", "/find?who={hidden}&page=2"},
		{URL, "/find?who=Quimby%2C+Zelda&page=2", "/find?who={hidden}&page=2"},
		{URL, "/find?at=%2Fclinics%2FZelda_Quimby", "/find?at=/clinics/{hidden}"},
		{URL, "https://zelda-quimby.example.com/x", "https://{hidden}/x"},
		{URL, "/static/js/app.4f3a9c21.js?v=2", "/static/js/app.4f3a9c21.js?v=2"},
		{URL, "/api/order-items/8814", "/api/order-items/8814"},
		{URL, "/clinics/Quimby/3", "/clinics/Quimby/3"},
		{Link, "https://h.example/viewer/Zelda_Quimby#page=2", "https://h.example/viewer/{hidden}#page=2"},
		{Path, "scans/Zelda_Quimby/eeg.edf", "scans/{hidden}/eeg.edf"},
		{Query, "name=Zelda_Quimby&n=1", "name={hidden}&n=1"},
		{RequestLine, "GET /clinics/77/Zelda%20Quimby HTTP/1.1", "GET /clinics/77/{hidden} HTTP/1.1"},
		{RequestLine, "GET /clinics/77/Zelda Quimby HTTP/1.1", "GET /clinics/77/{hidden} HTTP/1.1"},
		{Protocol, "HTTP/1.1", "HTTP/1.1"},
		{Agent, "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0.0.0", "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0.0.0"},
		{Agent, "Uploader/2 (Zelda-Quimby)", "Uploader/2 ({hidden})"},
		{Rest, `"Referer: https://h.example/x/Zelda%20Quimby"`, `"Referer: https://h.example/x/{hidden}"`},
		{Word, "zelda-quimby.internal", "{hidden}"},
		{Said, "Failed to open the chart of Zelda Quimby: denied", "Failed to open the chart of {hidden}: denied"},
		{Said, "GET /x/zelda%20quimby/1 200", "GET /x/{hidden}/1 200"},
		{Said, "Internal Server Error at com.acme.OrderService", "Internal Server Error at com.acme.OrderService"},
		{Message, `{"key":"scans/Zelda_Quimby/1","who":"zelda.quimby","n":1}`, `{"key":"scans/{hidden}/1","who":"{hidden}","n":1}`},
		{Call, `{"requestParameters":{"key":"scans/Quimby Zelda/1","bucketName":"acme"}}`, `{"requestParameters":{"key":"scans/{hidden}/1","bucketName":"acme"}}`},
		{Call, "arn:aws:s3:::acme/scans/Zelda_Quimby/1", "arn:aws:s3:::acme/scans/{hidden}/1"},
		{Finding, `{"file":{"name":"1.dcm","path":"scans/Zelda_Quimby/1.dcm"}}`, `{"file":{"name":"1.dcm","path":"scans/{hidden}/1.dcm"}}`},
		{Data, `[{"ARN":"arn:aws:s3:::acme/Zelda_Quimby/1.dcm"}]`, `[{"ARN":"arn:aws:s3:::acme/{hidden}/1.dcm"}]`},
		{Unparsed, `1.2.3.4 - "PUT /x/Zelda%20Quimby HTTP/1.1" 200`, `1.2.3.4 - "PUT /x/{hidden} HTTP/1.1" 200`},
	} {
		if got := r.Value(c.kind, "", c.in); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.in, got, c.want)
		}
		if got := r.Value(c.kind, "", c.want); got != c.want {
			t.Errorf("again, %s reads as %s", c.want, got)
		}
	}
	if got := r.Header("", "X-Patient", "Zelda Quimby"); got != Hidden {
		t.Errorf("a header reads as %s", got)
	}
	if got := r.Error("bad line: GET /x/Zelda%20Quimby"); strings.Contains(got, "Quimby") {
		t.Errorf("an error reads as %s", got)
	}
	if got := r.Label("/x/Zelda%20Quimby"); got != "/x/{hidden}" {
		t.Errorf("the label is %q", got)
	}
	if r.Paths() || !r.InText() || !r.Active() || r.Signature() == "" || r.Signature() == rules(t, "files\n").Signature() {
		t.Error("what the line is")
	}
}

// With other lines: each hides what it does, whichever comes first.
func TestNamesAnd(t *testing.T) {
	r := rules(t, "text MRN\\w*\nnames\nfiles\nstrict messages\n")
	for in, want := range map[string]string{
		"/x/Zelda_Quimby_MRN12/3":         "/x/{hidden}/3",
		"/x/Zelda_MRN12/3":                "/x/{hidden}/3",
		"/x/MRN12_Quimby/3":               "/x/{hidden}/3",
		"/x/Zelda_Quimby/Zelda_Q EEG.pdf": "/x/{hidden}/{hidden}.pdf",
		"/x/Quimby.pdf":                   "/x/{hidden}.pdf",
	} {
		if got := r.Value(URL, "", in); got != want {
			t.Errorf("%s reads as %s, want %s", in, got, want)
		}
	}
	// An app's own words aren't names.
	r = rules(t, "names\nwords carmen carter\n")
	if got, want := r.Value(URL, "", "/carmen-carter/zelda-quimby/Carter_Sync"), "/carmen-carter/{hidden}/Carter_Sync"; got != want {
		t.Errorf("own words: %s", got)
	}
	if r.Signature() == rules(t, "names\n").Signature() {
		t.Error("the words don't count")
	}
	for in, want := range map[string]string{"names of": "stands alone", "names {name}": "stands alone"} {
		if err := CheckPattern(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", in, err)
		}
	}
	if Shown("names") != "/clinics/{hidden}/scans" {
		t.Error(Shown("names"))
	}
}

func TestSuggestNames(t *testing.T) {
	for in, want := range map[string]string{
		"/clinics/77/Zelda_Quimby/3": "names",
		"/clinics/77/zelda%20quimby": "names",
		"/clinics/Quimby/Zelda":      "names",
		"/patients/77":               "",
		"/":                          "",
		"/index.html":                "",
	} {
		if got := SuggestNames(in); got != want {
			t.Errorf("SuggestNames(%s) = %q", in, got)
		}
	}
	for _, in := range []string{"/clinics/77/Zelda_Quimby/3", "/zelda-quimby", "/zelda-quimby/scans", "/x/ZeldaQuimby"} {
		for _, p := range append(Suggest(in), SuggestQuery(in)) {
			if strings.Contains(strings.ToLower(p), "quimby") {
				t.Errorf("for %s it suggests %s", in, p)
			}
		}
	}
}
