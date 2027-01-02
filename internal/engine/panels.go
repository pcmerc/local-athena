package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Limits on the panels saved queries add to the dashboard.
const (
	MaxPanels    = 12               // pinned queries run, by name
	PanelRows    = 500              // rows each shows
	panelTimeout = 30 * time.Second // each query's time
	panelWorkers = 3
)

// PanelShows are the ways a panel shows its rows.
var PanelShows = []string{"table", "bar", "line"}

// PinnedQuery is a saved query pinned to the dashboard.
type PinnedQuery struct {
	Name        string
	Description string
	Show        string // table, bar or line
	SQL         string
	Err         string // why it could not be read, if it could not
}

// CustomPanel is a pinned query's panel: its rows, or why there are none.
type CustomPanel struct {
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	Show        string  `json:"show"`
	SQL         string  `json:"sql"` // as run, the placeholders filled in
	Result      *Result `json:"result,omitempty"`
	Error       string  `json:"error,omitempty"`
	// Author is the teammate who saved it, in team mode ("" for the
	// person running local-athena); the server fills it in.
	Author string `json:"author,omitempty"`
}

// CustomPanels is what /api/panels returns.
type CustomPanels struct {
	Panels []CustomPanel `json:"panels"`
	// More counts pinned queries past MaxPanels, left out.
	More int `json:"more,omitempty"`
	Max  int `json:"max"` // MaxPanels
}

// PanelVars are the placeholders a pinned query may use, as SQL.
func (sc *dashScope) panelVars() *strings.Replacer {
	filter := "true"
	if len(sc.conds) > 0 {
		filter = "(" + strings.Join(sc.conds, " AND ") + ")"
	}
	return strings.NewReplacer(
		"{from}", tsLiteral(sc.from),
		"{to}", tsLiteral(sc.to),
		"{filter}", filter,
		"{table}", sc.tbl.name,
		"{bucket}", fmt.Sprintf("INTERVAL %d SECOND", bucketFor(sc.to.Sub(sc.from))),
	)
}

// placeholder finds those in a query.
var placeholder = regexp.MustCompile(`\{(?:from|to|filter|table|bucket)\}`)

// FilledIn is what the dashboard put in place of a query's placeholders.
type FilledIn struct {
	SQL   string   `json:"sql"`  // as run
	Uses  []string `json:"uses"` // the placeholders it had, each once
	Table string   `json:"table"`
	From  string   `json:"from"`
	To    string   `json:"to"`
	// BucketSeconds is how long {bucket} is.
	BucketSeconds int `json:"bucket_seconds"`
	// Filters is how many conditions {filter} stands for.
	Filters int `json:"filters"`
}

// FillIn puts the dashboard request's range, filters and table in place of
// the placeholders in query, as Panels does for a pinned one: so a query
// does in the SQL editor what it does on the dashboard. nil for a query that
// has none.
func (e *Engine) FillIn(ctx context.Context, query string, req DashboardRequest) (*FilledIn, error) {
	uses := placeholder.FindAllString(query, -1)
	if len(uses) == 0 {
		return nil, nil
	}
	slices.Sort(uses)
	uses = slices.Compact(uses)
	sc, err := e.scope(ctx, req)
	if errors.Is(err, ErrNoDashboard) {
		return nil, fmt.Errorf("the query has %s in it, which the dashboard's range and filters go in place of, and none of these logs has a dashboard: put a time, a condition or a table there", strings.Join(uses, ", "))
	}
	if err != nil {
		return nil, fmt.Errorf("the query has %s in it, which the dashboard fills in: %w", strings.Join(uses, ", "), err)
	}
	return &FilledIn{SQL: sc.panelVars().Replace(query), Uses: uses, Table: sc.tbl.name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339),
		BucketSeconds: bucketFor(sc.to.Sub(sc.from)), Filters: len(sc.conds)}, nil
}

// Panels runs pinned queries over the dashboard request's table, range and
// filters: {from} and {to} are the range's ends (TIMESTAMPs), {filter} the
// filters as a condition on the table's columns (true for none), {table}
// the table on show and {bucket} the charts' bucket (an INTERVAL).
func (e *Engine) Panels(ctx context.Context, req DashboardRequest, qs []PinnedQuery) (*CustomPanels, error) {
	out := &CustomPanels{Panels: []CustomPanel{}, Max: MaxPanels}
	if len(qs) == 0 {
		return out, nil
	}
	sc, err := e.scope(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(qs) > MaxPanels {
		out.More = len(qs) - MaxPanels
		qs = qs[:MaxPanels]
	}
	vars := sc.panelVars()
	out.Panels = make([]CustomPanel, len(qs))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < panelWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out.Panels[i] = e.runPanel(ctx, qs[i], vars)
			}
		}()
	}
	for i := range qs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out, ctx.Err()
}

func (e *Engine) runPanel(ctx context.Context, q PinnedQuery, vars *strings.Replacer) CustomPanel {
	p := CustomPanel{Name: q.Name, Description: q.Description, Show: q.Show, SQL: vars.Replace(CleanSQL(q.SQL))}
	if q.Err != "" {
		p.Error = q.Err
		return p
	}
	known := false
	for _, s := range PanelShows {
		known = known || s == q.Show
	}
	if !known {
		p.Error = fmt.Sprintf("-- panel: %s: write table, bar or line", q.Show)
		return p
	}
	ctx, cancel := context.WithTimeout(ctx, panelTimeout)
	defer cancel()
	// The dashboard runs panels by itself, often from query files someone
	// else wrote (the folder is shared through git): they only read.
	res, err := e.query(ctx, p.SQL, PanelRows, "", true)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		p.Error = fmt.Sprintf("the query took longer than %s; make it lighter (filter on time, say: WHERE time >= {from} AND time < {to})", panelTimeout)
	case err != nil:
		p.Error = err.Error()
	default:
		p.Result = res
	}
	return p
}
