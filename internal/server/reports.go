package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// Kept reports: the incident reports that go with alerts and the digest, in
// Reports (--alert-report-dir; see the kept package), listed in the page
// (#reports) and opened there by name (#report=NAME), as the messages link to
// them. Everyone who can see the dashboards, which is what the reports are of,
// can open one:
//
//   - GET /api/reports lists them, the newest first, by what their names say;
//   - GET /api/reports/NAME says whether it is there, how large and from
//     when, so that the page can say what is wrong or offer to sign in;
//   - POST /api/reports/NAME, with the token in the form as a download has
//     it, is the report itself, for a frame in the page;
//   - DELETE /api/reports/NAME removes it, for whoever runs local-athena.
//
// Only reports are served or removed: no other file, no link, no folder. What
// is in one is shown with no script, as a page of no origin: the folder may be
// shared with others, and what they put there must not act as this page.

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
		// Locked are encrypted ones that can't be read, without the key they
		// have; Sealed says that there is one here.
		Locked int  `json:"locked,omitempty"`
		Sealed bool `json:"sealed,omitempty"`
		// KeepSeconds is how long each is kept, 0 for good.
		KeepSeconds int64 `json:"keep_seconds"`
	}{Reports: []listedReport{}, KeepSeconds: int64(s.ReportKeep / time.Second)}
	if s.Reports == nil {
		return nil, errReportsOff
	}
	list, locked, err := s.Reports.List(r.Context())
	if err != nil {
		return nil, reportFailed("the list of reports", err)
	}
	out.Locked, out.Sealed = locked, s.Reports.Sealed()
	if n := len(list); n > maxReports {
		list, out.More = list[:maxReports], n-maxReports
	}
	for _, l := range list {
		n := s.reportNamed(l.Name)
		n.Size, n.At = l.Size, l.At
		out.Reports = append(out.Reports, n)
	}
	return out, nil
}

// errReportsOff: there is no folder of reports.
var errReportsOff = &apiError{http.StatusNotFound, "this local-athena keeps no reports (--alert-report-dir)", "reports_off"}

// errReportGone: a report's name, and no such report.
var errReportGone = &apiError{http.StatusNotFound, "that report isn't here any more: it was deleted, moved or renamed since it was made", "report"}

// errReportLocked: it isn't here, or it is one of those that can't be read.
var errReportLocked = &apiError{http.StatusNotFound, "that report can't be read: it was deleted, or it is encrypted with a key this local-athena doesn't have (--encrypt-cache)", "report"}

// reportError is what the page is told when the report called name can't be
// had: that there is none, or only that it can't be read.
func (s *Server) reportError(name string, err error) error {
	switch {
	case s.Reports == nil:
		return errReportsOff
	case !kept.IsName(name):
		return &apiError{http.StatusNotFound, "that isn't the name of a report: open the link in the message again, all of it", "report"}
	case errors.Is(err, fs.ErrNotExist):
		if _, locked, err := s.Reports.List(context.Background()); err == nil && locked > 0 {
			return errReportLocked
		}
		return errReportGone
	case errors.Is(err, sealed.ErrKey):
		log.Printf("kept reports: %v", err)
		return errReportLocked
	}
	return reportFailed("that report", err)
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
	name := r.PathValue("name")
	if s.Reports == nil {
		return nil, errReportsOff
	}
	k, err := s.Reports.Get(name)
	if err != nil {
		return nil, s.reportError(name, err)
	}
	return struct {
		Name string    `json:"name"`
		Size int64     `json:"size"`
		At   time.Time `json:"at"`
	}{k.Name, k.Size, k.At}, nil
}

// reportDelete removes a kept report for good.
func (s *Server) reportDelete(r *http.Request) (any, error) {
	name := r.PathValue("name")
	if s.Reports == nil {
		return nil, errReportsOff
	}
	if !kept.IsName(name) {
		return nil, &apiError{http.StatusNotFound, "that isn't the name of a report", "report"}
	}
	switch err := s.Reports.Delete(name); {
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
	name := r.PathValue("name")
	err := s.check(r, r.PostForm.Get("token"), anyone)
	if err == nil && s.Reports == nil {
		err = errReportsOff
	}
	var k kept.Report
	var f io.ReadCloser
	if err == nil {
		if k, f, err = s.Reports.Open(name); err != nil {
			err = s.reportError(name, err)
		}
	}
	if err != nil {
		status, msg, _ := errorReply(err)
		http.Error(w, msg, status)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	if strings.HasSuffix(k.Name, ".md") {
		h.Set("Content-Type", "text/plain; charset=utf-8")
	}
	h.Set("Content-Security-Policy", reportCSP)
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Length", strconv.FormatInt(k.Size, 10))
	if r.PostForm.Get("download") == "1" {
		h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, k.Name))
	}
	_, _ = io.Copy(w, io.LimitReader(f, k.Size))
}
