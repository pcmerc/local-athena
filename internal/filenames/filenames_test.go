package filenames

import (
	"strings"
	"testing"
	"time"
)

func hide(f File) string { return f.As("{file}") }

func TestPath(t *testing.T) {
	for in, want := range map[string]string{
		// Decoded, as whoever calls it has them.
		"/api/Patients/{n}/Documents/Jane_Roe_Monitoring Log 12_17-24.pdf": "/api/Patients/{n}/Documents/{file}.pdf",
		"/api/patients/77/Roe, Jane EEG report.docx":                       "/api/patients/77/{file}.docx",
		"/reports/roe_jane_1971-03-11.EDF":                                 "/reports/{file}.edf",
		"/reports/4471829.pdf":                                             "/reports/{file}.pdf",
		"/uploads/O'Brien discharge.pdf":                                   "/uploads/{file}.pdf",
		"Jane Roe/2026/EEG 1.edf":                                          "{file}/2026/{file}.edf",
		`share\Jane Roe\eeg.edf`:                                           `{file}`,
		"/x/Jane Roe.pdf/download":                                         "/x/{file}.pdf/download",
		"/x/jane-roe.pdf;v=2":                                              "/x/{file}.pdf",
		"/x/jane-roe.pdf.tmp":                                              "/x/{file}.pdf",
		"/x/jane-roe.pdf.zip":                                              "/x/{file}.zip",
		"/x/jane-roe.pdf.xyz":                                              "/x/{file}.pdf",
		"/x/jane-roe.pdf.":                                                 "/x/{file}.pdf",
		"/x/jane-roe.edf.gz":                                               "/x/{file}.edf",
		"/x/Zoë Müller.pdf":                                                "/x/{file}.pdf",
		"/x/Jane+Roe+EEG.pdf":                                              "/x/{file}.pdf",
		"/user-guide.pdf":                                                  "/{file}.pdf",
		// With no ending that is known.
		"/x/Jane Roe EEG":           "/x/{file}",
		"/x/Jane+Roe":               "/x/{file}",
		"/x/Jane Roe.lab":           "/x/{file}",
		"/Documents/Jane_Roe_EEG":   "/Documents/{file}",
		"/documents/JaneRoe":        "/documents/{file}",
		"/patient-documents/jroe":   "/patient-documents/{file}",
		"/attachments/jane-roe.lab": "/attachments/{file}",
		// Pictures and texts that may be a page's own.
		"/photos/jane-roe.jpg":     "/photos/{file}.jpg",
		"/photos/Jane.png":         "/photos/{file}.png",
		"/photos/IMG_20261217.jpg": "/photos/{file}.jpg",
		"/photos/Black.jpg":        "/photos/{file}.jpg",
		"/notes/jane.txt":          "/notes/{file}.txt",
		// And what is none.
		"/static/img/logo-dark@2x.png":                "",
		"/static/img/hero.4f3a9c21.webp":              "",
		"/icons/icon-192x192.png":                     "",
		"/apple-touch-icon-180x180.png":               "",
		"/tiles/14/4823/6160.png":                     "",
		"/robots.txt":                                 "",
		"/sitemap.xml":                                "",
		"/static/js/app.4f3a9c21.js":                  "",
		"/static/js/jquery.csv.min.js":                "",
		"/static/js/acme.pages.chunk.js":              "",
		"/index.html":                                 "",
		"/favicon.ico":                                "",
		"/fonts/inter.woff2":                          "",
		"/acme.orders.v1.OrderService/GetOrder":       "",
		"/api/v2/orders/8814":                         "",
		"/documents/search":                           "",
		"/Documents/DownloadReport":                   "",
		"/documents/8814/versions/2":                  "",
		"/documents/{n}/{hidden}.pdf":                 "",
		"/documents/{hidden}.pdf":                     "",
		"/documents/{hidden}":                         "",
		"/files/5f2b8c9d0e1f2a3b4c5d6e7f8a9b0c1d":     "",
		"/files/550e8400-e29b-41d4-a716-446655440000": "",
		"/tags/c++":                                   "",
		"/.pdf":                                       "",
		"/":                                           "",
		"":                                            "",
		"/how-to-configure-a-thing":                   "",
	} {
		if want == "" {
			want = in
		}
		if in == `share\Jane Roe\eeg.edf` {
			want = `share\{file}\{file}.edf`
		}
		if got := Path(in, hide); got != want {
			t.Errorf("Path(%q)\n got %q\nwant %q", in, got, want)
		}
		if got := Path(want, hide); got != want {
			t.Errorf("again, Path(%q) = %q", want, got)
		}
	}
}

func TestValue(t *testing.T) {
	for in, want := range map[string]string{
		"Jane Roe EEG.pdf":              "{file}.pdf",
		"/Documents/Jane Roe EEG.pdf":   "/Documents/{file}.pdf",
		"see jane.pdf for more":         "{file}.pdf",
		"jane roe":                      "jane roe",
		"a b/c d":                       "a b/c d",
		"static/logo.png":               "static/logo.png",
		"https://h.example/x/roe 1.pdf": "https://h.example/x/{file}.pdf",
	} {
		if got := Value(in, hide); got != want {
			t.Errorf("Value(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"Uploaded Jane_Roe_EEG.pdf":                                      "Uploaded {file}.pdf",
		"Failed to open Jane Roe Monitoring Log 12_17-24.pdf: denied":    "Failed to open {file}.pdf: denied",
		"failed to open jane roe monitoring log.pdf":                     "failed to open {file}.pdf",
		"uploaded Roe, Jane.docx and Doe, John EEG.docx for review":      "uploaded {file}.docx and {file}.docx for review",
		"jane roe.pdf uploaded":                                          "{file}.pdf uploaded",
		"1971-03-11 Jane Roe.pdf":                                        "{file}.pdf",
		"2026-12-17 10:00:00,123 INFO [main] Saved jane roe.pdf":         "2026-12-17 10:00:00,123 INFO [main] Saved {file}.pdf",
		"2026-12-17T10:00:00Z ERROR Saved file 3 of 7 jane roe.pdf":      "2026-12-17T10:00:00Z ERROR Saved file 3 of {file}.pdf",
		"java.io.FileNotFoundException: Jane Roe (1).pdf (No such file)": "java.io.FileNotFoundException: {file}.pdf (No such file)",
		"NullPointerException while reading roe.pdf":                     "NullPointerException while reading {file}.pdf",
		"OrbitService saved roe.pdf":                                     "OrbitService saved {file}.pdf",
		"orbit saved jane roe.pdf":                                       "{file}.pdf",
		`open "Report for Jane Roe.pdf" failed`:                          `open "{file}.pdf" failed`,
		`open 'O'Brien of Jane.pdf' failed`:                              `open '{file}.pdf' failed`,
		`open O'Brien's scan.pdf`:                                        `open {file}.pdf`,
		`said "hello" and saved roe.pdf`:                                 `said "hello" and saved {file}.pdf`,
		`{\"file\":\"Jane Roe.pdf\",\"n\":1}`:                            `{\"file\":\"{file}.pdf\",\"n\":1}`,
		`filename="Jane Roe EEG.pdf"; size=3`:                            `filename="{file}.pdf"; size=3`,
		"filename=Report for Jane.pdf size=3":                            "filename={file}.pdf size=3",
		"filename*=UTF-8''Jane%20Roe.pdf":                                "filename*={file}.pdf",
		"file: Jane Roe.pdf, bucket: x":                                  "file: {file}.pdf, bucket: x",
		"s3://acme/Documents/Jane Roe Log.pdf uploaded":                  "s3://acme/Documents/{file}.pdf uploaded",
		`C:\Users\x\Desktop\Jane Roe Log.pdf uploaded`:                   `C:\Users\x\Desktop\{file}.pdf uploaded`,
		"GET /Documents/Jane%20Roe.pdf 200":                              "GET /Documents/{file}.pdf 200",
		"GET /documents/Jane_Roe 200":                                    "GET /documents/{file} 200",
		"GET /documents/jane_roe.":                                       "GET /documents/{file}.",
		"moved jane.pdf.tmp to roe.dcm.":                                 "moved {file}.pdf to {file}.dcm.",
		"see roe.pdf. The next":                                          "see {file}.pdf. The next",
		"bad picture jane.png":                                           "bad picture {file}.png",
		"read Jane_1.dat":                                                "read {file}.dat",
		"read \"Jane.dat\"":                                              "read \"{file}.dat\"",
		// None of these is one.
		"only .pdf and .docx files":                          "",
		"accepts *.pdf, application/pdf":                     "",
		"loaded logo.png and robots.txt":                     "",
		"at com.acme.pdf.Writer.write(Writer.java:12)":       "",
		"TypeError: e.key is undefined, this.set is not set": "",
		"120 files/sec, 3 uploads/day":                       "",
		"took 3.5 s on 10.0.0.1 with Chrome/126.0.0.0":       "",
		"saved {hidden}.pdf for {hidden}":                    "",
		"plain words stay":                                   "",
		"":                                                   "",
		".pdf":                                               "",
		"a.":                                                 "",
	} {
		if want == "" {
			want = in
		}
		if got := Text(in, hide); got != want {
			t.Errorf("Text(%q)\n got %q\nwant %q", in, got, want)
		}
		if got := Text(want, hide); got != want {
			t.Errorf("again, Text(%q) = %q", want, got)
		}
	}
}

func TestFile(t *testing.T) {
	var got []File
	Path("/Documents/Jane Roe.PDF/x y", func(f File) string { got = append(got, f); return f.Text })
	if len(got) != 2 || got[0] != (File{Text: "Jane Roe.PDF", Name: "Jane Roe", Ext: "pdf", Folder: "Documents"}) || got[1] != (File{Text: "x y", Name: "x y", Folder: "Jane Roe.PDF"}) {
		t.Errorf("%+v", got)
	}
	if !Ending("logo@2x.png") || Ending("jane@example.org") || Ending(".png") {
		t.Error("Ending")
	}
}

// No word of the lists is one that would show a name: ones in small letters
// that are given names or surnames too stay out.
func TestLists(t *testing.T) {
	for _, w := range strings.Fields("jane john mary will mark grant rose hall may june april august bill frank grace hope faith joy dean chase carter baker cook king young long case love day") {
		if logged[w] && w != "day" || pictured[w] {
			t.Errorf("%q is a name", w)
		}
	}
}

func TestLong(t *testing.T) {
	began := time.Now()
	for _, s := range []string{
		strings.Repeat("a", 64<<10) + ".pdf",
		strings.Repeat("a.pdf ", 10<<10),
		strings.Repeat("x (", 20<<10) + "a.pdf",
		strings.Repeat("documents/", 6<<10),
		strings.Repeat("é", 32<<10) + ".pdf",
		strings.Repeat("a.b.", 16<<10),
		strings.Repeat(".pdf", 16<<10),
		strings.Repeat("x.pdf.q", 9<<10),
	} {
		Text(s, hide)
		Path(s, hide)
		Value(s, hide)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

func FuzzText(f *testing.F) {
	f.Add("saved O'Brien (1).pdf to /documents/Jane Roe")
	f.Fuzz(func(t *testing.T, s string) {
		for _, fn := range []func(string, func(File) string) string{Text, Path, Value} {
			if got := fn(s, func(f File) string { return f.Text }); got != s {
				t.Errorf("%q became %q with every name left", s, got)
			}
			fn(s, hide)
		}
	})
}
