package abuseipdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/attacks"
	"github.com/pcmerc/local-athena/internal/iplookup"
)

// A report to AbuseIPDB is public: anybody who looks the address up reads
// its comment. So the comment is made here, of how often the address did
// what, in fixed words, and when: never a path, a host, a name or anything
// else a request had, and it can't be written to. It is sent only when
// whoever runs local-athena says so, address by address.

const (
	// MaxComment is how many characters AbuseIPDB takes, and MaxReports
	// how many reports go out in a minute, at most.
	MaxComment = 1024
	MaxReports = 20
	// ReportEvery is how long AbuseIPDB takes no second report on an
	// address from the same key.
	ReportEvery = 15 * time.Minute
)

// Errors of a report.
var (
	ErrAgain       = errors.New("it was reported with this key in the last 15 minutes already, and AbuseIPDB takes one report on an address in that time")
	ErrBusyReports = fmt.Errorf("more than %d reports in a minute: send the others shortly", MaxReports)
)

// A Category is one of AbuseIPDB's (https://www.abuseipdb.com/categories).
type Category struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// Those used here, by what evidence calls it.
var (
	catDDoS     = Category{4, "DDoS Attack"}
	catScan     = Category{14, "Port Scan"}
	catSQL      = Category{16, "SQL Injection"}
	catGuess    = Category{18, "Brute-Force"}
	catBot      = Category{19, "Bad Web Bot"}
	catWeb      = Category{21, "Web App Attack"}
	catSSH      = Category{22, "SSH"}
	reportKinds = map[string][]Category{
		"attacks": {catWeb}, "probes": {catWeb}, "smuggling": {catWeb}, "blocked": {catWeb},
		"logins": {catGuess, catWeb}, "signins": {catGuess},
		"tool": {catBot}, "fake": {catBot}, "flood": {catDDoS, catBot}, "refused": {catScan},
	}
)

// A Report is one on one address, just as it is sent.
type Report struct {
	Client     string     `json:"client"`
	Categories []Category `json:"categories"`
	Comment    string     `json:"comment"`
	// At is when it last did something of what is reported.
	At time.Time `json:"at"`
}

// NewReport is the report on what evidence has.
func NewReport(ev *abusemail.Evidence) Report {
	r := Report{Client: ev.Client, At: ev.Last.UTC().Truncate(time.Second)}
	add := func(cs ...Category) {
		for _, c := range cs {
			if !slices.Contains(r.Categories, c) {
				r.Categories = append(r.Categories, c)
			}
		}
	}
	const end = "Times are UTC."
	for _, k := range ev.Kinds {
		if k.Key == "finding" {
			// Who found it says where these servers are.
			if _, what, ok := strings.Cut(k.What, " reported it for "); ok {
				k.What = what
			}
			switch {
			case strings.Contains(k.What, "SSH"):
				add(catGuess, catSSH)
			case strings.Contains(k.What, "password"):
				add(catGuess)
			default:
				add(catScan)
			}
		} else {
			add(reportKinds[k.Key]...)
		}
		if _, which, ok := strings.Cut(k.What, ": "); ok && k.Key == "attacks" && slices.Contains(strings.Split(which, ", "), attacks.SQLi) {
			add(catSQL)
		}
		s := k.Say()
		s = strings.ToUpper(s[:1]) + s[1:] + ". "
		if utf8.RuneCountInString(r.Comment)+utf8.RuneCountInString(s)+len(end) <= MaxComment {
			r.Comment += s
		}
	}
	r.Comment += end
	slices.SortFunc(r.Categories, func(x, y Category) int { return x.ID - y.ID })
	return r
}

// Report sends a report, and gives the score the address has with it.
func (c *Client) Report(ctx context.Context, r Report) (score int, err error) {
	addr, err := netip.ParseAddr(r.Client)
	if err != nil {
		return 0, errors.New("give an IP address")
	}
	if addr = addr.Unmap(); !iplookup.Public(addr) {
		return 0, ErrNotPublic
	}
	if len(r.Categories) == 0 || r.Comment == "" || utf8.RuneCountInString(r.Comment) > MaxComment || r.At.IsZero() {
		return 0, errors.New("the report isn't whole")
	}
	if !c.reports.Take(c.o.Now()) {
		return 0, ErrBusyReports
	}
	var cats []string
	for _, x := range r.Categories {
		cats = append(cats, strconv.Itoa(x.ID))
	}
	form := url.Values{"ip": {addr.String()}, "categories": {strings.Join(cats, ",")}, "comment": {r.Comment},
		"timestamp": {r.At.UTC().Format("2006-01-02T15:04:05-07:00")}}
	res, err := c.send(ctx, http.MethodPost, "/report", nil, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	switch res.StatusCode {
	case http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		why := refusal(body)
		if res.StatusCode == http.StatusTooManyRequests && strings.Contains(why, "15 minutes") {
			return 0, ErrAgain
		}
		if res.StatusCode == http.StatusUnprocessableEntity && why != "" {
			return 0, errors.New("AbuseIPDB didn't take it: " + why)
		}
	}
	if err := StatusError(res); err != nil {
		return 0, err
	}
	var a answer
	if err != nil || json.Unmarshal(body, &a) != nil || a.Data == nil || a.Data.Score == nil {
		return 0, errors.New("AbuseIPDB answered something other than that it took the report: look the address up there before you send it again")
	}
	// What was kept on it is out of date.
	c.forget(addr.String())
	return min(max(*a.Data.Score, 0), 100), nil
}

// refusal is what AbuseIPDB says is wrong with a request, on one line.
func refusal(body []byte) string {
	var a struct {
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &a) != nil || len(a.Errors) == 0 {
		return ""
	}
	return iplookup.Text(a.Errors[0].Detail)
}
