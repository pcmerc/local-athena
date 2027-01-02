package main

import (
	"errors"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/server"
)

// The links in each alert and digest (--alert-link): the dashboard, on the
// alert's table and what it is for, over the stretch of the logs it is about, and
// the report that was kept of it (--alert-report-dir). They hold no token:
// who opens one needs their own link or sign-in, as for any other page.

// alertLinks makes the links to one address.
type alertLinks struct{ base string } // https://host:port, "" for no links

// linkHost is what a link's host can hold: nothing that ends a link, or
// makes another, in a message.
var linkHost = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]+$`)

// newAlertLinks is where links go: what --alert-link says, or the team
// address: --team-url's, or one made of this machine's own. inContainer:
// that one is the container's, which nobody outside reaches.
func newAlertLinks(c cli, inContainer bool) (alertLinks, error) {
	switch v := strings.TrimSpace(c.alertLink); strings.ToLower(v) {
	case "off", "none", "false":
		return alertLinks{}, nil
	case "":
		base := ""
		switch {
		case c.teamAddr == "":
		case teamAddress(c) != "":
			base = teamAddress(c)
		case !inContainer:
			base = server.TeamAddressURL(c.teamAddr)
		}
		u, err := url.Parse(base)
		if base == "" || err != nil || !linkHost.MatchString(u.Host) {
			return alertLinks{}, nil
		}
		return alertLinks{u.Scheme + "://" + u.Host}, nil
	default:
		u, err := url.Parse(v)
		switch {
		case err != nil || u.Scheme != "https" && u.Scheme != "http" || !linkHost.MatchString(u.Host) || u.Hostname() == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/":
			return alertLinks{}, errors.New("--alert-link: give the web UI's address as those who get the alerts reach it, such as https://athena.example.com:8643/, with nothing after it (or off)")
		case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
			return alertLinks{}, errors.New("--alert-link: http:// is for this computer only (http://localhost:8642/), as a page opened over it sends its token unencrypted; share the web UI at a team address (--team), which is HTTPS")
		case len(c.notify) == 0 && c.alertReport == "":
			return alertLinks{}, errors.New("--alert-link is where the messages of --notify link to: give --notify a destination too")
		}
		return alertLinks{u.Scheme + "://" + u.Host}, nil
	}
}

// alert is the link for a, "" without an address: the dashboard, or for
// countries the map.
func (l alertLinks) alert(a engine.AlertChange) string {
	if l.base == "" {
		return ""
	}
	if (a.Metric == "newcountries" || a.Metric == "blockedcountries") && !a.To.IsZero() { // the map has them
		at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
		return l.base + "/" + strings.Replace(dashboardHash(report.Request{Table: a.Table, Filter: a.About.Set(), From: at(a.From.Truncate(time.Minute)), To: at(a.To.Add(time.Minute - 1).Truncate(time.Minute))}), "#dashboard", "#map", 1)
	}
	return l.base + "/" + dashboardHash(alertView(a))
}

// digest is the link for a digest: its day, on the one table that had logs
// or else the one the dashboard opens with.
func (l alertLinks) digest(d *engine.Digest) string {
	if l.base == "" {
		return ""
	}
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	req := report.Request{From: at(d.From), To: at(d.To)}
	if t := digestTables(d); len(t) == 1 {
		req.Table = t[0]
	}
	return l.base + "/" + dashboardHash(req)
}

// report is the link to the kept report called name, "" without an address
// or for a name the page doesn't open.
func (l alertLinks) report(name string) string {
	if l.base == "" || !kept.IsName(name) {
		return ""
	}
	return l.base + "/#report=" + name
}

// dashboardHash is what follows the page's address to open req there, as
// the page's own Copy link writes it (dashLink in app.js).
func dashboardHash(req report.Request) string {
	parts := []string{"#dashboard"}
	add := func(k, v string) {
		if v != "" {
			// Escaped more than the page does, as messages have their own
			// ideas of where a link ends.
			v = strings.NewReplacer("+", "%20", "%2F", "/", "%3A", ":").Replace(url.QueryEscape(v))
			parts = append(parts, k+"="+v)
		}
	}
	add("table", req.Table)
	if req.From != "" && req.To != "" {
		add("from", req.From)
		add("to", req.To)
	}
	for _, k := range slices.Sorted(maps.Keys(req.Filter)) {
		if v := req.Filter[k]; len(v) <= 1000 {
			add(k, v)
		}
	}
	if req.ExplainFrom != "" {
		add("xfrom", req.ExplainFrom)
		add("xto", req.ExplainTo)
	}
	return strings.Join(parts, "&")
}

// alertView is the dashboard an alert is about: its stretch of the logs,
// explained against what came before.
func alertView(a engine.AlertChange) report.Request {
	req := report.Request{Table: a.Table}
	if a.NoDashboard {
		req.Table = "" // the page says there is no such one, so not
	}
	if f := a.About.Set(); len(f) > 0 {
		req.Filter = f
	}
	if a.To.IsZero() {
		return req // the newest 24 hours
	}
	// Enough before it to compare with: eleven times what the rule looks
	// at, within reason.
	lead := min(max(11*a.Window, 55*time.Minute), 23*time.Hour)
	from, to := a.From.Truncate(time.Minute), a.To.Add(time.Minute-1).Truncate(time.Minute)
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	req.From, req.To = at(from.Add(-lead)), at(to)
	if a.Metric != "stale" { // its logs stopped: nothing to explain in them
		req.ExplainFrom, req.ExplainTo = at(from), at(to)
	}
	return req
}

// digestTables are the tables of a digest that had logs in it.
func digestTables(d *engine.Digest) []string {
	var out []string
	for _, t := range d.Tables {
		if t.Requests > 0 {
			out = append(out, t.Table)
		}
	}
	for _, b := range d.Boards {
		if b.Count > 0 {
			out = append(out, b.Table)
		}
	}
	return out
}

// text says where the messages link to, for the terminal; "" for nothing
// to say.
func (l alertLinks) text(c cli, inContainer bool) string {
	switch {
	case l.base == "" && c.teamAddr != "" && inContainer && c.alertLink == "":
		return "They carry no link to the dashboard: in a container, say where teammates reach it with --team-url https://…"
	case l.base == "":
		return ""
	}
	u, _ := url.Parse(l.base)
	who := "which teammates open with their own link or sign-in"
	if host, _, err := net.SplitHostPort(u.Host); isLoopbackHost(u.Hostname()) || err == nil && isLoopbackHost(host) {
		who = "which opens on this computer only"
	}
	return "Each links to the dashboard at " + l.base + "/, " + who + "."
}
