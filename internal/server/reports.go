package server

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Kept reports: the incident reports that go with alerts and the digest, in
// ReportDir (--alert-report-dir), listed in the page (#reports) and opened
// there by name (#report=NAME), as the messages link to them. Everyone who
// can see the dashboards, which is what the reports are of, can open one:
//
//   - GET /api/reports lists them, the newest first, by what their names say;
//   - GET /api/reports/NAME says whether it is there, how large and from
//     when, so that the page can say what is wrong or offer to sign in;
//   - POST /api/reports/NAME, with the token in the form as a download has
//     it, is the report itself, for a frame in the page;
//   - DELETE /api/reports/NAME removes it, for whoever runs local-athena.
//
// Only a file with a report's name, straight in the folder, is served or
// removed: no other file, no link, no folder. What is in it is shown with no script, as
// a page of no origin: the folder may be shared with others, and what they
// put there must not act as this page.

// reportName is what a kept report is called: incident-, then what the page
// and --alert-report make of the table, the range and the rule.
var reportName = regexp.MustCompile(`^incident-[A-Za-z0-9][A-Za-z0-9._-]{0,220}\.(html|md)$`)

// IsReportName is whether the web UI opens a kept report called name.
func IsReportName(name string) bool { return reportName.MatchString(name) }

// reportCSP is the policy a kept report is shown under. A click on its link
// to the dashboard may take the whole tab there.
const reportCSP = "sandbox allow-top-navigation-by-user-activation; default-src 'none'; style-src 'unsafe-inline'; " +
	"frame-ancestors 'self'; form-action 'none'; base-uri 'none'"

// reportParts is a report's name taken apart: the table, the range, the rule
// and the kind of file.
var reportParts = regexp.MustCompile(`^incident-(.+?)-(\d{4}-\d\d-\d\dT\d\d-\d\d)-(\d{4}-\d\d-\d\dT\d\d-\d\d)(?:-(.+))?\.(?:html|md)$`)

// numberedRule is the rule in a redacted report's name: its number and what
// it measures.
var numberedRule = regexp.MustCompile(`^alert-(\d{1,4})-(.+)$`)

// maxReports is the most reports listed: the newest.
const maxReports = 1000

// listedReport is a kept report as the list has it. What its name doesn't
// say is left out.
type listedReport struct {
	Name  string     `json:"name"`
	Size  int64      `json:"size"`
	At    time.Time  `json:"at"` // when it was made
	Table string     `json:"table,omitempty"`
	From  *time.Time `json:"from,omitempty"`
	To    *time.Time `json:"to,omitempty"`
	Rule  string     `json:"rule,omitempty"` // "" for one of the digest's
}

// reportNamed is what a report's name says of it.
func (s *Server) reportNamed(name string) listedReport {
	r := listedReport{Name: name}
	m := reportParts.FindStringSubmatch(name)
	if m == nil {
		return r
	}
	from, err1 := time.Parse("2006-01-02T15-04", m[2])
	to, err2 := time.Parse("2006-01-02T15-04", m[3])
	if err1 != nil || err2 != nil {
		return r
	}
	r.Table, r.From, r.To, r.Rule = m[1], &from, &to, m[4]
	if n := numberedRule.FindStringSubmatch(m[4]); n != nil {
		r.Rule = "alert " + n[1] + ": " + n[2]
	} else if m[4] != "" && s.ReportRule != nil {
		if rule := s.ReportRule(m[4]); rule != "" {
			r.Rule = rule
		}
	}
	return r
}

// reportList lists the kept reports, the newest first.
func (s *Server) reportList(r *http.Request) (any, error) {
	out := struct {
		Reports []listedReport `json:"reports"`
		// More are older ones left out, past maxReports.
		More int `json:"more,omitempty"`
		// KeepSeconds is how long each is kept, 0 for good.
		KeepSeconds int64 `json:"keep_seconds"`
	}{Reports: []listedReport{}, KeepSeconds: int64(s.ReportKeep / time.Second)}
	if s.ReportDir == "" {
		return nil, errReportsOff
	}
	root, err := os.OpenRoot(s.ReportDir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, reportFailed("the list of reports", err)
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, reportFailed("the list of reports", err)
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(1000)
		for _, name := range names {
			if !IsReportName(name) {
				continue
			}
			// Not through a link, and one that has just gone is not there.
			if fi, err := root.Lstat(name); err == nil && fi.Mode().IsRegular() {
				out.Reports = append(out.Reports, listedReport{Name: name, Size: fi.Size(), At: fi.ModTime().UTC()})
			}
		}
		if err == io.EOF {
			break
		}
		if err == nil {
			err = r.Context().Err()
		}
		if err != nil {
			return nil, reportFailed("the list of reports", err)
		}
	}
	slices.SortFunc(out.Reports, func(a, b listedReport) int {
		return cmp.Or(b.At.Compare(a.At), strings.Compare(a.Name, b.Name))
	})
	if n := len(out.Reports); n > maxReports {
		out.Reports, out.More = out.Reports[:maxReports], n-maxReports
	}
	for i, l := range out.Reports {
		n := s.reportNamed(l.Name)
		n.Size, n.At = l.Size, l.At
		out.Reports[i] = n
	}
	return out, nil
}

// errReportsOff: there is no folder of reports.
var errReportsOff = &apiError{http.StatusNotFound, "this local-athena keeps no reports (--alert-report-dir)", "reports_off"}

// errReportGone: a report's name, and no such report.
var errReportGone = &apiError{http.StatusNotFound, "that report isn't here any more: it was deleted, moved or renamed since it was made", "report"}

// openReport opens the kept report called name.
func (s *Server) openReport(name string) (*os.File, fs.FileInfo, error) {
	if s.ReportDir == "" {
		return nil, nil, errReportsOff
	}
	gone := errReportGone
	if !IsReportName(name) {
		return nil, nil, &apiError{http.StatusNotFound, "that isn't the name of a report: open the link in the message again, all of it", "report"}
	}
	// A root, so that nothing outside the folder is reached whatever is in it.
	root, err := os.OpenRoot(s.ReportDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, gone
		}
		return nil, nil, reportFailed("that report", err)
	}
	defer root.Close()
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.Mode().IsRegular() {
		return nil, nil, gone
	}
	if err != nil {
		return nil, nil, reportFailed("that report", err)
	}
	f, err := root.Open(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, gone
		}
		return nil, nil, reportFailed("that report", err)
	}
	if fi, err = f.Stat(); err != nil {
		f.Close()
		return nil, nil, reportFailed("that report", err)
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, gone
	}
	return f, fi, nil
}

// reportFailed says that what, a report or the list of them, can't be read,
// without the folder's path, which is this computer's business: the reason
// goes to its terminal.
func reportFailed(what string, err error) error {
	log.Printf("kept reports: %s can't be read: %v", what, err)
	return &apiError{http.StatusInternalServerError, what + " can't be read (local-athena's terminal says why)", "report"}
}

// reportInfo is a kept report's name, size and time.
func (s *Server) reportInfo(r *http.Request) (any, error) {
	f, fi, err := s.openReport(r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	f.Close()
	return struct {
		Name string    `json:"name"`
		Size int64     `json:"size"`
		At   time.Time `json:"at"`
	}{fi.Name(), fi.Size(), fi.ModTime().UTC()}, nil
}

// reportDelete removes a kept report for good.
func (s *Server) reportDelete(r *http.Request) (any, error) {
	name := r.PathValue("name")
	if s.ReportDir == "" {
		return nil, errReportsOff
	}
	if !IsReportName(name) {
		return nil, &apiError{http.StatusNotFound, "that isn't the name of a report", "report"}
	}
	root, err := os.OpenRoot(s.ReportDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errReportGone
	}
	if err == nil {
		defer root.Close()
		// As for opening one: a link or a folder is no report, whatever its name.
		var fi fs.FileInfo
		if fi, err = root.Lstat(name); err == nil && !fi.Mode().IsRegular() {
			return nil, errReportGone
		}
	}
	if err == nil {
		err = root.Remove(name)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, errReportGone
	case err != nil:
		log.Printf("kept reports: %s can't be deleted: %v", name, err)
		return nil, &apiError{http.StatusInternalServerError, "that report can't be deleted (local-athena's terminal says why)", "report"}
	}
	return map[string]bool{"deleted": true}, nil
}

// reportFile is a kept report, to show in the page's frame or, with
// download=1, to save.
func (s *Server) reportFile(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	err := s.check(r, r.PostForm.Get("token"), anyone)
	var f *os.File
	var fi fs.FileInfo
	if err == nil {
		f, fi, err = s.openReport(r.PathValue("name"))
	}
	if err != nil {
		status, msg, _ := errorReply(err)
		http.Error(w, msg, status)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	if strings.HasSuffix(fi.Name(), ".md") {
		h.Set("Content-Type", "text/plain; charset=utf-8")
	}
	h.Set("Content-Security-Policy", reportCSP)
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	if r.PostForm.Get("download") == "1" {
		h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fi.Name()))
	}
	_, _ = io.Copy(w, io.LimitReader(f, fi.Size()))
}
