package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// A preview of a line for --hide-paths: what of the logs here it would
// hide, before anything is. The tables are read with the SQL that would
// hide it, by functions that use the preview's rule instead of the ones in
// use, and nothing is written.

// HidePreview is what one more line in the file would hide.
type HidePreview struct {
	Pattern string `json:"pattern"`
	Shown   string `json:"shown"` // what it would read as
	// Tables are the logs with something to hide in them, the most rows
	// first; Rows and Hits count all that were looked at.
	Tables []HideTable `json:"tables"`
	Rows   int64       `json:"rows"`
	Hits   int64       `json:"hits"`
	// Skipped are the logs there was no time to look at.
	Skipped   []string `json:"skipped,omitempty"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// HideTable is a preview's count for one log.
type HideTable struct {
	Table string `json:"table"`
	Title string `json:"title"`
	Rows  int64  `json:"rows"`
	Hits  int64  `json:"hits"` // rows with something hidden in them
	// Paths is how many paths a path's pattern hides, or their query
	// strings; Top, the ones asked for most.
	Paths   int64        `json:"paths,omitempty"`
	Top     []HideSample `json:"top,omitempty"`
	Columns []HideColumn `json:"columns"`
}

// HideColumn is a column with something hidden in it: how many rows, and
// one of them.
type HideColumn struct {
	Name string `json:"name"`
	Rows int64  `json:"rows"`
	HideSample
}

// HideSample is text as it is now, and as it would read.
type HideSample struct {
	Was  string `json:"was"`
	Now  string `json:"now"`
	Rows int64  `json:"requests,omitempty"`
}

const (
	// previewTop bounds the list of paths, and previewText how much of a
	// text is shown.
	previewTop  = 8
	previewText = 160
)

// previewTime bounds a preview. Shorter in tests.
var previewTime = 20 * time.Second

// tryRow is what a request's label (_hide_row) starts with in a preview:
// the ID of its rules, and then the label.
const tryRow = "try:"

var errPreviewOver = errors.New("the preview is over")

// tried takes a preview's rules, and the label, out of what tryRow made.
func (e *Engine) tried(row string) (*hidepaths.Rules, string) {
	id, label, _ := strings.Cut(row[len(tryRow):], ":")
	r, _ := e.tries.Load(id)
	rules, _ := r.(*hidepaths.Rules)
	return rules, label
}

func (e *Engine) tryRow(id, method, url, other string) string {
	r, _ := e.tries.Load(id)
	rules, ok := r.(*hidepaths.Rules)
	if !ok {
		return tryRow + ":" // over: the next function to read it says so
	}
	return tryRow + id + ":" + rules.Row(method, url, other)
}

// PreviewHide counts what a line would hide in the logs as they are now,
// with what is hidden already.
func (e *Engine) PreviewHide(ctx context.Context, line string) (*HidePreview, error) {
	started := time.Now()
	f := e.HideFile()
	if f == nil {
		return nil, errors.New("hiding paths is off (--hide-paths off)")
	}
	line = strings.TrimSpace(line)
	rules, err := f.Try(line)
	if err != nil {
		return nil, err
	}
	if rules.Addresses() && e.opts.HideKey != nil {
		k, err := e.opts.HideKey()
		if err != nil {
			return nil, fmt.Errorf("the labels of addresses: %w", err)
		}
		rules = rules.WithLabels(k.StoredLabel, k.KeyID())
	}
	out := &HidePreview{Pattern: line, Shown: hidepaths.Shown(line), Tables: []HideTable{}}
	if !rules.Active() {
		return nil, errors.New("this hides nothing: it is for strict messages to show, once the logs are read again")
	}
	id := rand.Text()
	e.tries.Store(id, rules)
	defer e.tries.Delete(id)

	limited, cancel := context.WithTimeout(ctx, previewTime)
	defer cancel()
	type job struct {
		f    *logformat.Format // nil for the lines that couldn't be read
		name string
		of   string // the log's title
		rows int64
	}
	var jobs []job
	for _, t := range e.Stats().Tables {
		f := logformat.ByName(t.Format)
		jobs = append(jobs, job{f, t.Table, t.Title, t.Rows})
		if t.UnparsedRows > 0 {
			jobs = append(jobs, job{nil, t.ErrorsTable, t.Title + ": lines that couldn't be read", t.UnparsedRows})
		}
	}
	// The small ones first, so one large log doesn't leave no time for them.
	slices.SortStableFunc(jobs, func(a, b job) int { return int(min(max(a.rows-b.rows, -1), 1)) })
	for _, j := range jobs {
		if j.rows == 0 {
			continue
		}
		t := HideTable{Table: j.name, Title: j.of}
		if err := e.previewTable(limited, &t, j.f, rules, id); err != nil {
			switch {
			case ctx.Err() != nil:
				return nil, ErrCancelled
			case limited.Err() != nil:
				out.Skipped = append(out.Skipped, j.name)
				continue
			}
			return nil, fmt.Errorf("%s: %w", j.name, err)
		}
		out.Rows += t.Rows
		out.Hits += t.Hits
		if t.Hits > 0 {
			out.Tables = append(out.Tables, t)
		}
	}
	slices.SortStableFunc(out.Tables, func(a, b HideTable) int { return int(min(max(b.Hits-a.Hits, -1), 1)) })
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

func (e *Engine) previewTable(ctx context.Context, t *HideTable, f *logformat.Format, r *hidepaths.Rules, id string) error {
	cols, row := []hiddenCol{{"line", "_hide_unparsed(_hide_row, line)"}}, "'', '', ''"
	var urls []string
	if f != nil {
		cols, row = hiddenCols(f, r), hideRow(f)
		spec := hideSpecs[f.Name]
		if urls = spec.urls; len(urls) > 0 && !r.InText() {
			// A path's pattern: the requests to it, not what else of them,
			// or of others, is hidden with it.
			cols = slices.DeleteFunc(cols, func(c hiddenCol) bool {
				return !slices.Contains(urls, c.name) && spec.kinds[c.name] != hidepaths.Query
			})
		}
	}
	if len(cols) == 0 {
		return e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+alb.SQLIdent(t.Table)).Scan(&t.Rows)
	}
	var now, out []string
	var hit []string
	for i, c := range cols {
		col := alb.SQLIdent(c.name)
		now = append(now, fmt.Sprintf("CAST(%s AS VARCHAR) AS w%d, CAST(%s AS VARCHAR) AS n%d", col, i, c.expr, i))
		hit = append(hit, fmt.Sprintf("w%d IS DISTINCT FROM n%d", i, i))
		out = append(out, fmt.Sprintf("count(*) FILTER (h%d), any_value({'w': w%d, 'n': coalesce(n%d, '')}) FILTER (h%d)", i, i, i, i))
	}
	flags := make([]string, len(hit))
	names := make([]string, len(hit))
	for i, h := range hit {
		names[i] = fmt.Sprintf("h%d", i)
		flags[i] = h + " AS " + names[i]
	}
	from := fmt.Sprintf(`FROM (SELECT *, %s FROM (SELECT %s FROM (SELECT *, _hide_try(%s, %s) AS _hide_row FROM %s)))`,
		strings.Join(flags, ", "), strings.Join(now, ", "), logformat.SQLString(id), row, alb.SQLIdent(t.Table))
	path := -1
	if len(urls) > 0 && !r.InText() {
		path = slices.IndexFunc(cols, func(c hiddenCol) bool { return c.name == urls[0] })
	}
	paths := "0"
	anyHit := strings.Join(names, " OR ")
	// A URL's path: one path is one row, whatever host and query it is with.
	noHost := func(x string) string {
		return "regexp_replace(" + x + `, '^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*', '')`
	}
	onlyPath := func(x string) string { return "split_part(" + noHost(x) + ", '?', 1)" }
	if path >= 0 {
		paths = fmt.Sprintf("count(DISTINCT %s) FILTER (%s)", onlyPath(fmt.Sprintf("w%d", path)), anyHit)
	}
	q := fmt.Sprintf("SELECT count(*), count(*) FILTER (%s), %s, %s %s", anyHit, paths, strings.Join(out, ", "), from)
	counts, samples := make([]int64, len(cols)), make([]any, len(cols))
	dest := []any{&t.Rows, &t.Hits, &t.Paths}
	for i := range cols {
		dest = append(dest, &counts[i], &samples[i])
	}
	if err := e.db.QueryRowContext(ctx, q).Scan(dest...); err != nil {
		return err
	}
	for i, c := range cols {
		if counts[i] == 0 {
			continue
		}
		s, _ := samples[i].(map[string]any)
		was, _ := s["w"].(string)
		now, _ := s["n"].(string)
		was, now = clipChange(was, now)
		t.Columns = append(t.Columns, HideColumn{c.name, counts[i], HideSample{Was: was, Now: now}})
	}
	// A whole record, which has the other columns' text again, comes last.
	raw := func(c HideColumn) int64 {
		if f != nil {
			if k, ok := hideSpecs[f.Name].kinds[c.Name]; !ok || k == hidepaths.JSON {
				return 1
			}
		}
		return 0
	}
	slices.SortStableFunc(t.Columns, func(a, b HideColumn) int {
		if d := raw(a) - raw(b); d != 0 {
			return int(d)
		}
		return int(min(max(b.Rows-a.Rows, -1), 1))
	})
	if path < 0 || t.Hits == 0 {
		return nil
	}
	// What of it is hidden: the path, or for a pattern for query strings,
	// one of those it has. That may be in another column.
	key := onlyPath(fmt.Sprintf("w%d", path))
	was, is := key, onlyPath(fmt.Sprintf("n%d", path))
	if r.OnlyQueries() {
		was, is = noHost(fmt.Sprintf("w%d", path)), noHost(fmt.Sprintf("n%d", path))
		for i, c := range cols {
			if hideSpecs[f.Name].kinds[c.name] == hidepaths.Query {
				add := func(p, q string) string {
					return fmt.Sprintf("%s || CASE WHEN h%d AND NOT contains(%s, '?') THEN '?' || %s ELSE '' END", p, i, p, q)
				}
				was, is = add(was, fmt.Sprintf("w%d", i)), add(is, fmt.Sprintf("n%d", i))
			}
		}
	}
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf("SELECT s.w, s.n, n FROM (SELECT any_value({'w': coalesce(%s, ''), 'n': coalesce(%s, '')}) AS s, count(*) AS n, %s AS p %s WHERE %s GROUP BY 3) ORDER BY n DESC, p LIMIT %d",
		was, is, key, from, anyHit, previewTop))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s HideSample
		if err := rows.Scan(&s.Was, &s.Now, &s.Rows); err != nil {
			return err
		}
		s.Was, s.Now = clipChange(s.Was, s.Now)
		t.Top = append(t.Top, s)
	}
	return rows.Err()
}

// clipChange cuts two texts down to where they start to differ, and what
// is around it.
func clipChange(was, now string) (string, string) {
	at := 0
	for at < len(was) && at < len(now) && was[at] == now[at] {
		at++
	}
	from := 0
	if len(was) > previewText || len(now) > previewText {
		from = max(at-previewText/4, 0)
	}
	clip := func(s string) string {
		start := min(from, len(s))
		for start > 0 && start < len(s) && !utf8.RuneStart(s[start]) {
			start--
		}
		s, front := s[start:], ""
		if start > 0 {
			front = "…"
		}
		if len(s) > previewText {
			end := previewText
			for end > 0 && !utf8.RuneStart(s[end]) {
				end--
			}
			s = s[:end] + "…"
		}
		return front + s
	}
	return clip(was), clip(now)
}
