package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The unhidden alert rule tells when what looks like personal data, a
// patient's say, turns up in new logs and nothing hides it: unhidden, or
// unhidden/1h for another window than 15 minutes. It looks where Hide…
// does (hidefind.go), and tells only of what that is sure of, once a day
// for each kind of it in each column. An alert goes to chats and mailboxes,
// so it has the column, what it looks like and on how many lines: never
// any of the text, nor the letters in front of a number.

var unhiddenRe = regexp.MustCompile(`(?i)^\s*unhidden\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

const (
	defaultUnhiddenWindow = 15 * time.Minute
	// unhiddenListed: how many an alert names; the rest are counted.
	unhiddenListed = 3
	// unhiddenPace is how long looking through the newest logs should
	// take, as it is done at every check: of more lines than that it looks
	// at a part, another part each time. Never at fewer than unhiddenLeast.
	unhiddenPace  = 5 * time.Second
	unhiddenLeast = 20_000
)

func parseUnhiddenRule(s string) (AlertRule, bool, error) {
	m := unhiddenRe.FindStringSubmatch(s)
	if m == nil {
		return AlertRule{}, false, nil
	}
	r := AlertRule{Text: "unhidden", Metric: "unhidden", Above: true, Window: defaultUnhiddenWindow}
	if m[1] != "" {
		var ok bool
		if r.Window, ok = ruleWindow(m[1], m[2]); !ok {
			return AlertRule{}, true, fmt.Errorf("alert %q: the window is from 1m to 24h", s)
		}
		if r.Window != defaultUnhiddenWindow {
			r.Text += "/" + m[1] + strings.ToLower(m[2])
		}
	}
	return r, true, nil
}

// colWhat is a column ("" for the lines that couldn't be read), and what
// some of it looks like.
type colWhat struct{ col, what string }

// unhiddenItems are what was found, on the most lines first: rows are the
// lines by column and by what it looks like.
func unhiddenItems(rows map[colWhat]int64) []newItem {
	all := make([]colWhat, 0, len(rows))
	for k := range rows {
		all = append(all, k)
	}
	slices.SortFunc(all, func(a, b colWhat) int {
		if d := rows[b] - rows[a]; d != 0 {
			return int(min(max(d, -1), 1))
		}
		return strings.Compare(a.what+"\x00"+a.col, b.what+"\x00"+b.col)
	})
	out := make([]newItem, len(all))
	for i, k := range all {
		out[i] = newItem{key: k.col + "\x00" + k.what, text: k.what, in: k.col, lines: rows[k]}
		if k.col == "" {
			out[i].in = "lines that couldn't be read"
		}
	}
	return out
}

// kindsOf are the different things among items, in their order: a path is
// in the url column as well, and what is in it is no other kind there.
func kindsOf(items []newItem) []string {
	var out []string
	for _, it := range items {
		if !slices.Contains(out, it.text) {
			out = append(out, it.text)
		}
	}
	return out
}

func unhiddenText(fresh []newItem) string {
	kinds := kindsOf(fresh)
	if len(kinds) == 0 {
		return "nothing new that looks like personal data"
	}
	names := make([]string, 0, unhiddenListed)
	for _, k := range kinds[:min(len(kinds), unhiddenListed)] {
		var in []string
		lines := int64(0)
		for _, it := range fresh {
			if it.text == k {
				in, lines = append(in, it.in), max(lines, it.lines)
			}
		}
		names = append(names, fmt.Sprintf("%s (%s; %s)", k, strings.Join(in, ", "), plural(lines, "line")))
	}
	text := "what looks like personal data isn't hidden: " + strings.Join(names, ", ")
	if n := len(kinds) - len(names); n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	return text
}

// An unhiddenLook is what an unhidden rule keeps of a table from one check
// to the next.
type unhiddenLook struct {
	most int64     // how many lines a check has the time for
	turn int64     // which part of them the next looks at
	at   time.Time // when it last did
	// What the last check found, and in which logs: the same ones need no
	// second look when it saw them whole.
	gen    int64
	whole  bool
	items  []newItem
	detail string
}

// eachFind runs q, whose rows are a number of the caller's, what was found
// in a line of the logs (findCalls), and how many lines there were like it.
func (e *Engine) eachFind(ctx context.Context, q string, see func(k int64, found []colFind, n int64)) error {
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k, n int64
		var got string
		if err := rows.Scan(&k, &got, &n); err != nil {
			return err
		}
		found, err := readFinds(got)
		if err != nil {
			return err
		}
		see(k, found, n)
	}
	return rows.Err()
}

// sureFinds adds up the lines something surely personal is on.
func sureFinds(into map[colWhat]int64, found []colFind, n int64) {
	seen := map[colWhat]bool{}
	for _, f := range found {
		p := f.Line()
		if k := (colWhat{f.col, p.What}); p.Sure && !seen[k] {
			seen[k] = true
			into[k] += n
		}
	}
}

// unreadIn is SQL for the lines of t that couldn't be read and go with the
// logs in: as they have no time of their own, those of the files with some
// of these logs, and of files loaded in the last while in which no line at
// all could be read.
func (e *Engine) unreadIn(t *tableSet, in string, loaded time.Duration) string {
	files := "SELECT " + e.sourceExprFor("path") + " FROM " + filesTable + fmt.Sprintf(" WHERE loaded_at >= now()::TIMESTAMP - INTERVAL %d SECOND", int64(loaded/time.Second))
	if e.opts.Lazy { // nothing is loaded
		files = "SELECT source_file FROM " + t.errors
	}
	return "(source_file IN (SELECT source_file FROM " + t.name + " WHERE " + in + ")" +
		" OR source_file IN (" + files + " EXCEPT SELECT source_file FROM " + t.name + "))"
}

// findUnhidden looks through the lines of t with a time in [from, to), and
// those that couldn't be read (unreadIn): about most of them, and of more
// the turn-th part. It is what it found, how many lines it looked at and
// that these were one in every.
func (e *Engine) findUnhidden(ctx context.Context, t *tableSet, from, to time.Time, loaded time.Duration, most, turn int64) (found map[colWhat]int64, looked, every int64, err error) {
	in := "time >= " + tsLiteral(from) + " AND time < " + tsLiteral(to)
	type part struct {
		calls       []string
		from, where string
		rows        int64
	}
	parts := []part{
		{calls: findCalls(t.format), from: t.name, where: in},
		{calls: findCalls(nil), from: t.errors, where: e.unreadIn(t, in, loaded)},
	}
	found, every = map[colWhat]int64{}, 1
	for i := range parts {
		p := &parts[i]
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+p.from+" WHERE "+p.where).Scan(&p.rows); err != nil {
			return nil, 0, 0, err
		}
		n := max((p.rows-1)/max(most, 1)+1, 1)
		every = max(every, n)
		if p.rows == 0 || len(p.calls) == 0 {
			continue
		}
		if n > 1 {
			p.where += " AND " + e.oneIn(n, turn)
		}
		looked += p.rows / n
		q := fmt.Sprintf("SELECT 0, f, count(*) FROM (SELECT concat_ws('', %s) AS f FROM %s WHERE %s) WHERE f <> '' GROUP BY f", strings.Join(p.calls, ", "), p.from, p.where)
		err := e.eachFind(ctx, q, func(_ int64, f []colFind, n int64) {
			for j := range f {
				if i == 1 {
					f[j].col = "" // no column of the table's
				}
			}
			sureFinds(found, f, n)
		})
		if err != nil {
			return nil, 0, 0, err
		}
	}
	return found, looked, every, nil
}

// checkUnhidden measures an unhidden rule on one table and updates its
// state.
func (e *Engine) checkUnhidden(ctx context.Context, r AlertRule, t *tableSet, now time.Time, changes *[]AlertChange) {
	var hi *time.Time
	var unread bool
	err := e.db.QueryRowContext(ctx, "SELECT (SELECT max(time) FROM "+t.name+"), EXISTS (FROM "+t.errors+")").Scan(&hi, &unread)
	if err != nil || hi == nil && !unread {
		e.checkFresh(r, t, now, changes, nil, time.Time{}, err, unhiddenText, "no logs")
		return
	}
	var newest time.Time // none, when no line could be read
	if hi != nil {
		newest = hi.UTC()
	}
	e.statsMu.RLock()
	gen := int64(e.generation)
	e.statsMu.RUnlock()
	from, read := e.freshSpan(r, t, newest)
	e.alertMu.Lock()
	var look unhiddenLook
	if st := e.alertState[alertKey(r.Text, t.name)]; st != nil && st.look != nil {
		look = *st.look
	}
	e.alertMu.Unlock()
	if look.most == 0 {
		look.most = findRows
	}
	if !look.whole || look.gen != gen {
		began, loaded := time.Now(), r.Window
		if !look.at.IsZero() { // whatever came since the last look, too
			loaded += began.Sub(look.at)
		}
		err = e.lookUnhidden(ctx, &look, t, from, newest.Add(time.Microsecond), loaded, fmtWindow(read.Window))
		if look.gen = gen; err == nil {
			look.at = began
		}
	}
	e.checkFresh(read, t, now, changes, look.items, newest, err, unhiddenText, look.detail)
	e.alertMu.Lock()
	st := e.alertState[alertKey(r.Text, t.name)]
	if st.look = &look; err == nil {
		st.upTo = newest
	}
	e.alertMu.Unlock()
}

// lookUnhidden looks through [from, to) of t and what goes with it, as much
// of it as there is time for, and has look say what it found.
func (e *Engine) lookUnhidden(ctx context.Context, look *unhiddenLook, t *tableSet, from, to time.Time, loaded time.Duration, win string) error {
	look.whole, look.items, look.detail = false, nil, ""
	for {
		began := time.Now()
		limited, cancel := context.WithTimeout(ctx, findTime)
		found, looked, every, err := e.findUnhidden(limited, t, from, to, loaded, look.most, look.turn)
		late := limited.Err() != nil && ctx.Err() == nil
		cancel()
		if err != nil && late {
			if look.most <= unhiddenLeast {
				return errors.New("looking for personal data in the newest logs took too long")
			}
			look.most = max(look.most/8, unhiddenLeast)
			continue
		}
		if err != nil {
			return err
		}
		look.turn++
		if took := time.Since(began); looked >= unhiddenLeast {
			look.most = int64(math.Min(float64(findRows), math.Max(unhiddenLeast, float64(looked)*float64(unhiddenPace)/float64(max(took, time.Millisecond)))))
		}
		look.whole, look.items = every == 1, unhiddenItems(found)
		look.detail = "nothing that looks like it in the newest " + win + " of logs"
		if n := len(kindsOf(look.items)); n > 0 {
			look.detail = plural(int64(n), "kind") + " of it in the newest " + win + " of logs"
		}
		if every > 1 {
			look.detail += fmt.Sprintf(", looking at one line in %d", every)
		}
		return nil
	}
}

// replayUnhidden replays an unhidden rule, a check per window, end to end.
func (b *btRun) replayUnhidden(ctx context.Context, r AlertRule, res *Backtest) error {
	w := r.Window
	res.EverySeconds = int(w / time.Second)
	addNote(res, "windows end to end, not overlapping")
	var unread bool
	if err := b.e.db.QueryRowContext(ctx, "SELECT EXISTS (FROM "+b.t.errors+")").Scan(&unread); err != nil {
		return err
	}
	if unread {
		addNote(res, "without the lines that couldn't be read, as they have no time")
	}
	start := b.from.Truncate(w)
	win := fmt.Sprintf("(epoch_us(time) - %d) // %d", start.UnixMicro(), w.Microseconds())
	in := func() string { return "time >= " + tsLiteral(start) + " AND time < " + tsLiteral(b.to) }
	// As many of the newest windows as there is the time for.
	rows, err := b.e.db.QueryContext(ctx, "SELECT "+win+" AS k, count(*) FROM "+b.t.name+" WHERE "+in()+" GROUP BY k ORDER BY k DESC")
	if err != nil {
		return err
	}
	defer rows.Close()
	var first, lines, windows int64
	every := int64(1)
	for rows.Next() {
		var k, n int64
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		if windows > 0 && lines+n > findRows {
			start = start.Add(time.Duration(first) * w)
			res.From = rfc(start)
			addNote(res, fmt.Sprintf("over the newest %s, as there are more lines than there is time for", plural(windows, "window")))
			break
		}
		first, lines, windows = k, lines+n, windows+1
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	where := in()
	if lines > findRows {
		every = (lines-1)/findRows + 1
		where += " AND " + b.e.oneIn(every, 0)
		addNote(res, fmt.Sprintf("looking at one line in %d", every))
	}
	win = fmt.Sprintf("(epoch_us(time) - %d) // %d", start.UnixMicro(), w.Microseconds())
	found := map[int64]map[colWhat]int64{}
	q := fmt.Sprintf("SELECT k, f, count(*) FROM (SELECT %s AS k, concat_ws('', %s) AS f FROM %s WHERE %s) WHERE f <> '' GROUP BY k, f",
		win, strings.Join(findCalls(b.t.format), ", "), b.t.name, where)
	err = b.e.eachFind(ctx, q, func(k int64, f []colFind, n int64) {
		if found[k] == nil {
			found[k] = map[colWhat]int64{}
		}
		sureFinds(found[k], f, n)
	})
	if err != nil {
		return err
	}
	return b.replayFresh(r, res, start, func(k int64, _, _ time.Time) ([]newItem, error) {
		return unhiddenItems(found[k]), nil
	}, unhiddenText)
}

// ---------------------------------------------------------------- the calls

// findCalls are the calls that look through a line of a table of f's, or of
// those that couldn't be read (nil), one a column.
func findCalls(f *logformat.Format) []string {
	var calls []string
	look := func(k hidepaths.Kind, col, text string) {
		calls = append(calls, fmt.Sprintf("_hide_find('%d', %s, %s)", int(k), logformat.SQLString(col), text))
	}
	if f == nil {
		look(hidepaths.Unparsed, "line", "line")
		return calls
	}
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
	return calls
}

// colFind is something found in a column.
type colFind struct {
	col string
	hidepaths.Found
}

// readFinds reads what the calls, joined, gave for a line.
func readFinds(s string) ([]colFind, error) {
	var out []colFind
	for l := range strings.Lines(s) {
		p := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
		if len(p) != 4 {
			return nil, errors.New("looking for personal data: not what was expected")
		}
		pick, _ := strconv.Atoi(p[1])
		of, _ := strconv.ParseUint(p[3], 10, 32)
		out = append(out, colFind{p[0], hidepaths.Found{Pick: pick, Prefix: p[2], Of: uint32(of)}})
	}
	return out, nil
}

// oneIn is SQL that is true for one row in n, the turn-th of them.
func (e *Engine) oneIn(n, turn int64) string {
	if e.opts.Lazy { // a view has no row numbers
		return fmt.Sprintf("random() * %d < 1", n)
	}
	return fmt.Sprintf("hash(rowid) %% %d = %d", n, turn%n)
}
