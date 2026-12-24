package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Looking for what should be hidden: every column that --hide-paths can
// hide something in is looked through for what looks like personal data
// (hidepaths.Find), and what was found is counted by the line that would
// hide it. None of the text itself leaves here.

// HideFinds is what FindHide found.
type HideFinds struct {
	// Finds are the lines for the file, those sure to be personal data
	// first and then the most rows.
	Finds []HideFind `json:"finds"`
	// Rows is how many were looked at, of the Of there are: a part of a
	// large log's, picked from all over it.
	Rows int64 `json:"rows"`
	Of   int64 `json:"of"`
	// Skipped are the logs there was no time to look at.
	Skipped   []string `json:"skipped,omitempty"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// HideFind is a line that would hide something.
type HideFind struct {
	Pattern string `json:"pattern"`
	What    string `json:"what"`
	// Sure is false for what may well be something else.
	Sure    bool             `json:"sure"`
	Rows    int64            `json:"rows"`
	Columns []HideFindColumn `json:"columns"`
}

// HideFindColumn is where some of it is.
type HideFindColumn struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	Rows   int64  `json:"rows"`
}

// findRows bounds how many rows of a log are looked at, a few seconds'
// worth. Fewer in tests.
var findRows int64 = 2_000_000

const (
	// findNumbers is how many different numbers with the same letters in
	// front it takes to say so: a name before a birth date comes with one.
	// findPrefixes is how many such letters are told.
	findNumbers, findPrefixes = 5, 8
)

// findTime bounds the search. Shorter in tests.
var findTime = 40 * time.Second

// findUDF is _hide_find(kind, column, value): what hidepaths.Find found, a
// line each.
func findUDF(_ *hidepaths.Rules, v []string) string {
	k, err := strconv.Atoi(v[0])
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, f := range hidepaths.Find(hidepaths.Kind(k), v[1], v[2]) {
		// Few enough numbers to group by, and as good to tell many from few.
		fmt.Fprintf(&b, "%s\t%d\t%s\t%d\n", v[1], f.Pick, f.Prefix, f.Of%97)
	}
	return b.String()
}

// FindHide looks through the logs for what looks like personal data and
// isn't hidden yet, and gives the lines for --hide-paths that would hide it.
// It looks at every row if every, however long that takes, or else at enough
// of each log, and for so long.
func (e *Engine) FindHide(ctx context.Context, every bool) (*HideFinds, error) {
	started := time.Now()
	limited, most := ctx, int64(math.MaxInt64)
	if !every {
		var cancel context.CancelFunc
		limited, cancel = context.WithTimeout(ctx, findTime)
		defer cancel()
		most = findRows
	}
	out := &HideFinds{Finds: []HideFind{}}
	type job struct {
		f    *logformat.Format // nil for the lines that couldn't be read
		name string
		rows int64
	}
	var jobs []job
	for _, t := range e.Stats().Tables {
		jobs = append(jobs, job{logformat.ByName(t.Format), t.Table, t.Rows})
		if t.UnparsedRows > 0 {
			jobs = append(jobs, job{nil, t.ErrorsTable, t.UnparsedRows})
		}
	}
	slices.SortStableFunc(jobs, func(a, b job) int { return int(min(max(a.rows-b.rows, -1), 1)) })
	finds := map[string]*HideFind{}
	numbers := map[string]map[string]bool{} // by the line for the letters before them
	for _, j := range jobs {
		out.Of += j.rows
		if j.rows == 0 {
			continue
		}
		n, err := e.findIn(limited, j.f, j.name, j.rows, most, finds, numbers)
		switch {
		case err == nil:
			out.Rows += n
		case ctx.Err() != nil:
			return nil, ErrCancelled
		case limited.Err() != nil:
			out.Skipped = append(out.Skipped, j.name)
		default:
			return nil, fmt.Errorf("%s: %w", j.name, err)
		}
	}
	prefixes := 0
	for _, f := range finds {
		if n := numbers[f.Pattern]; n != nil && len(n) < findNumbers {
			continue
		}
		slices.SortStableFunc(f.Columns, func(a, b HideFindColumn) int { return int(min(max(b.Rows-a.Rows, -1), 1)) })
		out.Finds = append(out.Finds, *f)
	}
	slices.SortFunc(out.Finds, func(a, b HideFind) int {
		rank := func(f HideFind) int64 {
			switch {
			case f.Sure:
				return 0
			case strings.HasPrefix(f.Pattern, "strict"):
				return 2
			}
			return 1
		}
		for _, d := range []int64{rank(a) - rank(b), b.Rows - a.Rows, int64(strings.Compare(a.Pattern, b.Pattern))} {
			if d != 0 {
				return int(min(max(d, -1), 1))
			}
		}
		return 0
	})
	out.Finds = slices.DeleteFunc(out.Finds, func(f HideFind) bool {
		if numbers[f.Pattern] != nil {
			prefixes++
		}
		return numbers[f.Pattern] != nil && prefixes > findPrefixes
	})
	// Hiding all of a message is for one with something else to hide in it.
	type at struct{ table, col string }
	has := map[at]bool{}
	for _, f := range out.Finds {
		for _, c := range f.Columns {
			has[at{c.Table, c.Column}] = has[at{c.Table, c.Column}] || !strings.HasPrefix(f.Pattern, "strict")
		}
	}
	out.Finds = slices.DeleteFunc(out.Finds, func(f HideFind) bool {
		return strings.HasPrefix(f.Pattern, "strict") && !slices.ContainsFunc(f.Columns, func(c HideFindColumn) bool { return has[at{c.Table, c.Column}] })
	})
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// findIn looks through one table, or about most rows of it, and is how many
// it looked at.
func (e *Engine) findIn(ctx context.Context, f *logformat.Format, table string, rows, most int64, finds map[string]*HideFind, numbers map[string]map[string]bool) (int64, error) {
	var parts []string
	look := func(k hidepaths.Kind, col, text string) {
		parts = append(parts, fmt.Sprintf("_hide_find('%d', %s, %s)", int(k), logformat.SQLString(col), text))
	}
	if f == nil {
		look(hidepaths.Unparsed, "line", "line")
	} else {
		spec := hideSpecs[f.Name]
		for _, c := range f.Columns {
			_, several := spec.custom[c.Name]
			col := alb.SQLIdent(c.Name)
			if several || slices.Contains(spec.structs, c.Name) {
				look(hidepaths.Data, c.Name, "CAST(to_json("+col+") AS VARCHAR)")
			} else if k, ok := spec.kinds[c.Name]; ok && k != hidepaths.Addr && k != hidepaths.Method && k != hidepaths.Protocol {
				look(k, c.Name, "CAST("+col+" AS VARCHAR)")
			}
		}
	}
	if len(parts) == 0 {
		return rows, nil
	}
	some := ""
	if every := (rows-1)/most + 1; every > 1 {
		if e.opts.Lazy {
			some = fmt.Sprintf(" WHERE random() * %d < 1", every)
		} else {
			some = fmt.Sprintf(" WHERE hash(rowid) %% %d = 0", every)
		}
	}
	res, err := e.db.QueryContext(ctx, fmt.Sprintf("SELECT f, count(*) FROM (SELECT concat_ws('', %s) AS f FROM %s%s) GROUP BY f", strings.Join(parts, ", "), alb.SQLIdent(table), some))
	if err != nil {
		return 0, err
	}
	defer res.Close()
	// Only a table looked through whole counts.
	type at struct{ line, col string }
	picks, inCol, seen, total := map[string]hidepaths.Pick{}, map[at]int64{}, map[string]map[string]bool{}, int64(0)
	inRow := map[string]int64{}
	for res.Next() {
		var got string
		var n int64
		if err := res.Scan(&got, &n); err != nil {
			return 0, err
		}
		total += n
		row := map[at]bool{}
		for l := range strings.Lines(got) {
			p := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
			if len(p) != 4 {
				return 0, errors.New("looking for personal data: not what was expected")
			}
			pick, _ := strconv.Atoi(p[1])
			found := hidepaths.Found{Pick: pick, Prefix: p[2]}.Line()
			line := found.Line
			picks[line] = found
			row[at{line, ""}], row[at{line, p[0]}] = true, true
			if p[2] != "" {
				if seen[line] == nil {
					seen[line] = map[string]bool{}
				}
				if len(seen[line]) < findNumbers {
					seen[line][p[3]] = true
				}
			}
		}
		for a := range row {
			if a.col == "" {
				inRow[a.line] += n
			} else {
				inCol[a] += n
			}
		}
	}
	if err := res.Err(); err != nil {
		return 0, err
	}
	for line, n := range inRow {
		h := finds[line]
		if h == nil {
			h = &HideFind{Pattern: line, What: picks[line].What, Sure: picks[line].Sure}
			finds[line] = h
		}
		h.Rows += n
	}
	for a, n := range inCol {
		finds[a.line].Columns = append(finds[a.line].Columns, HideFindColumn{table, a.col, n})
	}
	for line, s := range seen {
		if numbers[line] == nil {
			numbers[line] = map[string]bool{}
		}
		for n := range s {
			numbers[line][n] = true
		}
	}
	return total, nil
}
