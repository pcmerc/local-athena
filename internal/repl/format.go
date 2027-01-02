package repl

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/mattn/go-runewidth"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// Modes lists the output formats.
var Modes = []string{"table", "csv", "tsv", "json", "jsonl", "line"}

// ValidMode reports whether m is a known output format.
func ValidMode(m string) bool {
	for _, x := range Modes {
		if x == m {
			return true
		}
	}
	return false
}

var numericType = regexp.MustCompile(`(?i)^(TINYINT|SMALLINT|INTEGER|BIGINT|HUGEINT|UTINYINT|USMALLINT|UINTEGER|UBIGINT|UHUGEINT|FLOAT|DOUBLE|REAL|DECIMAL.*)$`)

// Printer writes query results in one format.
type Printer struct {
	W     io.Writer
	Mode  string
	Width int // terminal width for table mode; 0 = unlimited
	// MaxCell caps a table cell's width (runes); 0 = 60.
	MaxCell int
	// Terminal says W is a terminal. Table and line output never pass a
	// terminal's control characters through; with Terminal, CSV, TSV and
	// JSON don't either (to a file or a pipe they stay as they are).
	Terminal bool
	// Redactor, if set, redacts each value by its column's name, as the web
	// UI's redacted downloads do: addresses become labels, paths patterns,
	// user agents and query strings are left out. Numbers and times stay.
	Redactor *redact.Redactor
}

// Outcome says what a Print call printed.
type Outcome struct {
	Rows      int
	Truncated bool
	NoResult  bool
}

// Print runs sql and writes at most limit rows (0 = all).
func (p *Printer) Print(ctx context.Context, e *engine.Engine, sql string, limit int) (Outcome, error) {
	var out Outcome
	bw := bufio.NewWriterSize(p.W, 64<<10)
	defer bw.Flush()

	var (
		cols, types []string
		roles       *engine.RowRoles
		buffered    [][]*string // table mode
		cw          *csv.Writer
	)
	text := func(v any, t string) *string {
		if v == nil {
			return nil
		}
		s := engine.TextValue(v, t)
		return &s
	}
	err := e.Stream(ctx, sql, "", engine.RowFunc{
		Header: func(c, t []string) error {
			cols, types = append([]string(nil), c...), append([]string(nil), t...)
			roles = engine.NewRowRoles(cols, types)
			switch p.Mode {
			case "csv", "tsv":
				cw = csv.NewWriter(bw)
				if p.Mode == "tsv" {
					cw.Comma = '\t'
				}
				return cw.Write(p.safe(cols))
			case "json":
				_, err := bw.WriteString("[")
				return err
			}
			return nil
		},
		Row: func(vals []any) error {
			if limit > 0 && out.Rows >= limit {
				out.Truncated = true
				return engine.ErrStop
			}
			out.Rows++
			if p.Redactor != nil {
				roles.Redact(p.Redactor, vals)
			}
			switch p.Mode {
			case "csv", "tsv":
				rec := make([]string, len(vals))
				for i, v := range vals {
					if s := text(v, types[i]); s != nil {
						rec[i] = *s
					}
				}
				return cw.Write(p.safe(rec))
			case "json", "jsonl":
				obj := orderedObject{keys: cols, vals: make([]any, len(vals))}
				for i, v := range vals {
					obj.vals[i] = engine.JSONValue(v, types[i])
				}
				b, err := json.Marshal(obj)
				if err != nil {
					return err
				}
				if p.Terminal {
					b = termsafe.JSON(b)
				}
				if p.Mode == "json" {
					if out.Rows > 1 {
						bw.WriteString(",")
					}
					bw.WriteString("\n  ")
				}
				bw.Write(b)
				if p.Mode == "jsonl" {
					bw.WriteString("\n")
				}
				return nil
			case "line":
				if out.Rows > 1 {
					bw.WriteString("\n")
				}
				w := 0
				for _, c := range cols {
					w = max(w, runewidth.StringWidth(clean(c)))
				}
				for i, v := range vals {
					s := "NULL"
					if t := text(v, types[i]); t != nil {
						s = clean(*t)
					}
					fmt.Fprintf(bw, "%s = %s\n", runewidth.FillLeft(clean(cols[i]), w), s)
				}
				return nil
			default:
				row := make([]*string, len(vals))
				for i, v := range vals {
					row[i] = text(v, types[i])
				}
				buffered = append(buffered, row)
				return nil
			}
		},
	})
	if err != nil {
		return out, err
	}
	if cols == nil {
		out.NoResult = true
		return out, nil
	}
	switch p.Mode {
	case "csv", "tsv":
		cw.Flush()
		return out, cw.Error()
	case "json":
		if out.Rows > 0 {
			bw.WriteString("\n")
		}
		bw.WriteString("]\n")
	case "table", "":
		p.table(bw, cols, types, buffered)
	}
	return out, nil
}

// orderedObject marshals as a JSON object with keys in column order.
type orderedObject struct {
	keys []string
	vals []any
}

func (o orderedObject) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, err := json.Marshal(o.vals[i])
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// clean is a cell as one line with nothing a terminal would act on.
func clean(s string) string { return termsafe.Line(s) }

// safe cleans CSV and TSV fields bound for a terminal.
func (p *Printer) safe(rec []string) []string {
	if !p.Terminal {
		return rec
	}
	out := make([]string, len(rec))
	for i, s := range rec {
		out[i] = termsafe.Text(s)
	}
	return out
}

// WriteTable writes rows, as Query returns them, as Print's table: no wider
// than width (0 = any).
func WriteTable(w io.Writer, cols, types []string, rows [][]any, width int) error {
	return WriteLongTable(w, cols, types, rows, width, 0)
}

// WriteLongTable is WriteTable for cells of up to maxCell columns.
func WriteLongTable(w io.Writer, cols, types []string, rows [][]any, width, maxCell int) error {
	cells := make([][]*string, len(rows))
	for i, r := range rows {
		cells[i] = make([]*string, len(r))
		for j, v := range r {
			if v != nil {
				s := engine.TextValue(v, "")
				cells[i][j] = &s
			}
		}
	}
	bw := bufio.NewWriter(w)
	(&Printer{Width: width, MaxCell: maxCell}).table(bw, cols, types, cells)
	return bw.Flush()
}

func (p *Printer) table(w *bufio.Writer, cols, types []string, rows [][]*string) {
	n := len(cols)
	maxCell := p.MaxCell
	if maxCell <= 0 {
		maxCell = 60
	}
	widths := make([]int, n)
	for i := range cols {
		widths[i] = max(runewidth.StringWidth(cols[i]), runewidth.StringWidth(strings.ToLower(types[i])))
	}
	for _, r := range rows {
		for i, v := range r {
			s := "NULL"
			if v != nil {
				s = clean(*v)
			}
			widths[i] = max(widths[i], runewidth.StringWidth(s))
		}
	}
	for i := range widths {
		widths[i] = min(widths[i], maxCell)
	}
	// Squeeze the widest columns until the table fits the terminal.
	if p.Width > 0 {
		total := func() int {
			t := 1
			for _, x := range widths {
				t += x + 3
			}
			return t
		}
		for total() > p.Width {
			wi := 0
			for i := range widths {
				if widths[i] > widths[wi] {
					wi = i
				}
			}
			if widths[wi] <= 6 {
				break
			}
			widths[wi]--
		}
	}
	numeric := make([]bool, n)
	for i, t := range types {
		numeric[i] = numericType.MatchString(t)
	}
	line := func(l, m, r string) {
		w.WriteString(l)
		for i, x := range widths {
			if i > 0 {
				w.WriteString(m)
			}
			w.WriteString(strings.Repeat("─", x+2))
		}
		w.WriteString(r + "\n")
	}
	cells := func(vals []string, right []bool) {
		w.WriteString("│")
		for i, v := range vals {
			v = runewidth.Truncate(clean(v), widths[i], "…")
			if right != nil && right[i] {
				v = runewidth.FillLeft(v, widths[i])
			} else {
				v = runewidth.FillRight(v, widths[i])
			}
			w.WriteString(" " + v + " │")
		}
		w.WriteString("\n")
	}
	line("┌", "┬", "┐")
	cells(cols, nil)
	lt := make([]string, n)
	for i, t := range types {
		lt[i] = strings.ToLower(t)
	}
	cells(lt, nil)
	line("├", "┼", "┤")
	vals := make([]string, n)
	for _, r := range rows {
		for i, v := range r {
			if v == nil {
				vals[i] = "NULL"
			} else {
				vals[i] = *v
			}
		}
		cells(vals, numeric)
	}
	line("└", "┴", "┘")
}
