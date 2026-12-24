package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pcmerc/local-athena/internal/routes"
)

// Suggesting routes: a draft --routes file from the paths in the HTTP
// logs, the way the routes package folds them. Requests answered 404 are
// left out, so a scanner's probes of paths that aren't there don't become
// routes.

// maxSuggestPaths is the most distinct paths a draft is made from: the
// ones with most requests.
const maxSuggestPaths = 200_000

// RouteDraft is a drafted routes file and what it was made from.
type RouteDraft struct {
	Text        string              `json:"text"` // the file
	Suggestions []routes.Suggestion `json:"suggestions"`
	Stats       routes.SuggestStats `json:"stats"`
	Tables      []string            `json:"tables"`
	From        string              `json:"from,omitempty"`
	To          string              `json:"to,omitempty"`
	// Capped: there were more than maxSuggestPaths distinct paths, and the
	// draft is made from those with most requests.
	Capped bool `json:"capped,omitempty"`
}

// ErrNoHTTPLogs is a draft asked of logs with no request paths.
var ErrNoHTTPLogs = errors.New("routes are drafted from the paths in HTTP logs (load balancer, CloudFront, S3, API Gateway, Nginx or Apache), and none are loaded")

// SuggestRoutes drafts routes from the paths of the tables named, every
// HTTP table if none are, over all their rows.
func (e *Engine) SuggestRoutes(ctx context.Context, tables []string) (*RouteDraft, error) {
	var picked []*tableSet
	var http []string
	for _, t := range e.tablesNow() {
		if t.format.Dash == nil {
			continue
		}
		http = append(http, t.name)
		if len(tables) == 0 {
			picked = append(picked, t)
			continue
		}
		for _, n := range tables {
			if strings.EqualFold(n, t.name) {
				picked = append(picked, t)
				break
			}
		}
	}
	if len(http) == 0 {
		return nil, ErrNoHTTPLogs
	}
	if len(picked) < len(tables) {
		return nil, fmt.Errorf("routes are drafted from tables of HTTP logs: %s", strings.Join(http, ", "))
	}
	var parts []string
	var names []string
	for _, t := range picked {
		parts = append(parts, suggestPathsSQL(t.name, t.format.Dash.Path, t.format.Dash.Status, ""))
		names = append(names, t.name)
	}
	return e.suggestFrom(ctx, unionPaths(parts), nil, names, "", "")
}

// SuggestRoutesFor drafts routes from the paths on the dashboard req
// shows: its table, range and source, without its other filters (a draft
// of the paths under one filter would miss the rest).
func (e *Engine) SuggestRoutesFor(ctx context.Context, req DashboardRequest) (*RouteDraft, error) {
	sc, err := e.scope(ctx, DashboardRequest{Table: req.Table, Last: req.Last, From: req.From, To: req.To,
		Filter: DashboardFilter{Source: req.Filter.Source}})
	if err != nil {
		return nil, err
	}
	if sc.spec == nil {
		return nil, ErrNoHTTPLogs
	}
	var args sqlArgs
	conds := []string{"time >= ? AND time < ?"}
	args = append(args, sc.from, sc.to)
	if conds, err = e.sourceCond(conds, sc.filter.Source, args.bind); err != nil {
		return nil, err
	}
	q := unionPaths([]string{suggestPathsSQL(sc.tbl.name, sc.spec.Path, sc.spec.Status, strings.Join(conds, " AND "))})
	return e.suggestFrom(ctx, q, args, []string{sc.tbl.name},
		FormatTime(sc.from, "TIMESTAMP"), FormatTime(sc.to, "TIMESTAMP"))
}

// suggestPathsSQL selects table's paths, without query strings, and their
// requests, from the rows where.
func suggestPathsSQL(table, path, status, where string) string {
	w := "(" + status + ") IS DISTINCT FROM 404"
	if where != "" {
		w = where + " AND " + w
	}
	return fmt.Sprintf("SELECT split_part(%s, '?', 1) AS p, count(*) AS n FROM %s WHERE %s GROUP BY 1", path, table, w)
}

// unionPaths adds up the paths of parts, most requests first, one more
// than the cap so that a capped draft says so.
func unionPaths(parts []string) string {
	return fmt.Sprintf("SELECT p, sum(n)::BIGINT AS n FROM (%s) WHERE p IS NOT NULL AND p <> '' GROUP BY p ORDER BY n DESC, p LIMIT %d",
		strings.Join(parts, " UNION ALL "), maxSuggestPaths+1)
}

func (e *Engine) suggestFrom(ctx context.Context, q string, args []any, tables []string, from, to string) (*RouteDraft, error) {
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var paths []routes.PathCount
	for rows.Next() {
		var pc routes.PathCount
		if err := rows.Scan(&pc.Path, &pc.Requests); err != nil {
			return nil, err
		}
		if e.cantResend("", pc.Path, pc.Path) {
			continue // no path of the app's
		}
		paths = append(paths, pc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	d := &RouteDraft{Tables: tables, From: from, To: to}
	if len(paths) > maxSuggestPaths {
		paths, d.Capped = paths[:maxSuggestPaths], true
	}
	d.Suggestions, d.Stats = routes.Suggest(paths, e.opts.Routes)
	what := strings.Join(tables, ", ")
	if from != "" {
		what += ", " + from + " to " + to
	}
	d.Text = routes.FormatSuggestions(d.Suggestions, d.Stats, what)
	if d.Capped {
		d.Text = strings.Replace(d.Text, "\n# Read it through", fmt.Sprintf("\n# Made from the %d paths with most requests.\n# Read it through", maxSuggestPaths), 1)
	}
	if d.Suggestions == nil {
		d.Suggestions = []routes.Suggestion{}
	}
	return d, nil
}
