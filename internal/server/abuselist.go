package server

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/iplookup"
)

// Reports to AbuseIPDB, where they are public. The owner sees each just as it
// is sent, with the draft of the mail; what is sent is what was drafted here,
// which the page names by its ID and can't change.

const (
	abuseListMost = 50 // drafts kept
	abuseListKeep = 2 * time.Hour
	abuseListTime = 90 * time.Second
)

// abuseList is what was drafted for AbuseIPDB and isn't sent.
type abuseList struct {
	mu     sync.Mutex
	drafts []abuseListDraft
}

type abuseListDraft struct {
	ID      string             `json:"id"`
	Reports []abuseipdb.Report `json:"reports"`
	at      time.Time
}

func (l *abuseList) keep(d abuseListDraft) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.old()
	if n := len(l.drafts) - abuseListMost + 1; n > 0 {
		l.drafts = slices.Delete(l.drafts, 0, n)
	}
	l.drafts = append(l.drafts, d)
}

// take gives a draft to whoever sends it: nobody else can at the same time.
func (l *abuseList) take(id string) (abuseListDraft, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.old()
	i := slices.IndexFunc(l.drafts, func(d abuseListDraft) bool { return d.ID == id })
	if i < 0 {
		return abuseListDraft{}, false
	}
	d := l.drafts[i]
	l.drafts = slices.Delete(l.drafts, i, i+1)
	return d, true
}

func (l *abuseList) old() {
	l.drafts = slices.DeleteFunc(l.drafts, func(d abuseListDraft) bool { return time.Since(d.at) > abuseListKeep })
}

// AbuseListReports are the reports for AbuseIPDB on what evidence has: none
// on an address that isn't the internet's.
func AbuseListReports(evs []*abusemail.Evidence) []abuseipdb.Report {
	var out []abuseipdb.Report
	for _, ev := range evs {
		if a, err := netip.ParseAddr(ev.Client); err == nil && iplookup.Public(a) {
			out = append(out, abuseipdb.NewReport(ev))
		}
	}
	return out
}

// abuseListDraft keeps the reports on what evidence has for when they are to
// be sent; nil if there is none.
func (s *Server) abuseListDraft(evs []*abusemail.Evidence) *abuseListDraft {
	d := abuseListDraft{ID: rand.Text(), Reports: AbuseListReports(evs), at: time.Now()}
	if len(d.Reports) == 0 {
		return nil
	}
	s.abuseList.keep(d)
	return &d
}

// AbuseListed is what became of a report on an address.
type AbuseListed struct {
	Client string `json:"client"`
	Sent   bool   `json:"sent"`
	Score  int    `json:"score"` // with the report
	Error  string `json:"error,omitempty"`
}

// AbuseListSend sends reports to AbuseIPDB, one at a time. After an answer
// that would be the next one's too it sends no more.
func AbuseListSend(ctx context.Context, c *abuseipdb.Client, reports []abuseipdb.Report) (out []AbuseListed, sent []string) {
	var stop error
	for _, r := range reports {
		x := AbuseListed{Client: r.Client}
		err := stop
		if err == nil {
			x.Score, err = c.Report(ctx, r)
		}
		if x.Sent = err == nil; x.Sent {
			sent = append(sent, r.Client)
		} else {
			x.Error = err.Error()
			var limit *abuseipdb.LimitError
			if errors.Is(err, abuseipdb.ErrKey) || errors.Is(err, abuseipdb.ErrPlan) || errors.Is(err, abuseipdb.ErrBusyReports) || errors.As(err, &limit) || ctx.Err() != nil {
				stop = err
			}
		}
		out = append(out, x)
	}
	return out, sent
}

// abuseListSend sends a draft to AbuseIPDB, and notes on the timeline that
// it did. What wasn't taken can be sent again.
func (s *Server) abuseListSend(r *http.Request) (any, error) {
	if s.AbuseIPDB == nil {
		return nil, &apiError{http.StatusConflict, "reports to AbuseIPDB need an API key: start local-athena with --abuseipdb-key", "abuseipdb_off"}
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	d, ok := s.abuseList.take(req.ID)
	if !ok {
		return nil, &apiError{http.StatusNotFound, "that report isn't here any more, or was sent: open Report… again", "no_draft"}
	}
	// Closing the page doesn't stop it halfway.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), abuseListTime)
	defer cancel()
	out := struct {
		Results []AbuseListed `json:"results"`
		Noted   bool          `json:"noted"`
		// ID is what those that weren't taken can be sent again as.
		ID string `json:"id,omitempty"`
	}{}
	var sent []string
	out.Results, sent = AbuseListSend(ctx, s.AbuseIPDB, d.Reports)
	if len(sent) > 0 {
		_, err := s.noteAbuse(r, sent, engine.ToAbuseIPDB)
		out.Noted = err == nil
	}
	if len(sent) < len(d.Reports) {
		d.Reports = slices.DeleteFunc(slices.Clone(d.Reports), func(x abuseipdb.Report) bool { return slices.Contains(sent, x.Client) })
		d.ID = rand.Text()
		s.abuseList.keep(d)
		out.ID = d.ID
	}
	return out, nil
}
