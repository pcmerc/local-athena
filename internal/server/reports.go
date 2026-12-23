package server

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Kept reports: the incident reports that go with alerts and the digest, in
// ReportDir (--alert-report-dir), opened in the page by name (#report=NAME)
// as the messages link to them. Everyone who can see the dashboards, which
// is what the reports are of, can open one:
//
//   - GET /api/reports/NAME says whether it is there, how large and from
//     when, so that the page can say what is wrong or offer to sign in;
//   - POST /api/reports/NAME, with the token in the form as a download has
//     it, is the report itself, for a frame in the page.
//
// Only a file with a report's name, straight in the folder, is served: no
// other file, no link, no folder. What is in it is shown with no script, as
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

// openReport opens the kept report called name.
func (s *Server) openReport(name string) (*os.File, fs.FileInfo, error) {
	if s.ReportDir == "" {
		return nil, nil, &apiError{http.StatusNotFound, "this local-athena has no reports to open: it keeps none (--alert-report-dir), or its messages have no links", "reports_off"}
	}
	gone := &apiError{http.StatusNotFound, "that report isn't here any more: it was deleted, moved or renamed since the message was sent", "report"}
	if !IsReportName(name) {
		return nil, nil, &apiError{http.StatusNotFound, "that isn't the name of a report: open the link in the message again, all of it", "report"}
	}
	// A root, so that nothing outside the folder is reached whatever is in it.
	root, err := os.OpenRoot(s.ReportDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, gone
		}
		return nil, nil, reportFailed(err)
	}
	defer root.Close()
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.Mode().IsRegular() {
		return nil, nil, gone
	}
	if err != nil {
		return nil, nil, reportFailed(err)
	}
	f, err := root.Open(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, gone
		}
		return nil, nil, reportFailed(err)
	}
	if fi, err = f.Stat(); err != nil {
		f.Close()
		return nil, nil, reportFailed(err)
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, gone
	}
	return f, fi, nil
}

// reportFailed says a report can't be read, without the folder's path, which
// is this computer's business: the reason goes to its terminal.
func reportFailed(err error) error {
	log.Printf("a kept report can't be read: %v", err)
	return &apiError{http.StatusInternalServerError, "that report can't be read (local-athena's terminal says why)", "report"}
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
