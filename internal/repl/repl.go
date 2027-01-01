// Package repl is the terminal front end: an interactive SQL prompt, and
// the same statement runner for scripts piped on stdin and for -e.
package repl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/peterh/liner"
	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/plainfile"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// REPL runs statements against an engine.
type REPL struct {
	Engine      *engine.Engine
	Out         io.Writer // results; default os.Stdout
	Err         io.Writer // messages; default os.Stderr
	Mode        string    // output format; default table
	Limit       int       // max rows printed; 0 = all
	Timer       bool
	Cost        bool             // print what each query would cost on Athena
	Redactor    *redact.Redactor // redacts every value printed, if set (see Printer)
	HistoryPath string
	Queries     *queries.Store // saved queries; nil when off

	out     io.Writer
	outFile *os.File
	last    string // the last SQL statement that ran, for .save
}

func (r *REPL) init() {
	if r.Out == nil {
		r.Out = os.Stdout
	}
	if r.Err == nil {
		r.Err = os.Stderr
	}
	if r.Mode == "" {
		r.Mode = "table"
	}
	if r.out == nil {
		r.out = r.Out
	}
}

// terminal reports whether results go to a terminal.
func (r *REPL) terminal() bool {
	f, ok := r.out.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func (r *REPL) width() int {
	if f, ok := r.out.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil {
			return w
		}
	}
	return 0
}

// Exec runs one SQL statement or dot-command.
func (r *REPL) Exec(ctx context.Context, stmt string) error {
	r.init()
	stmt = strings.TrimSpace(stmt)
	if stmt == "" {
		return nil
	}
	if strings.HasPrefix(stmt, ".") {
		return r.dot(ctx, stmt)
	}
	if engine.CleanSQL(stripComments(stmt)) == "" {
		return nil
	}
	// Ctrl+C stops the query, not the program.
	qctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			cancel()
		case <-qctx.Done():
		}
	}()

	started := time.Now()
	p := &Printer{W: r.out, Mode: r.Mode, Width: r.width(), Terminal: r.terminal(), Redactor: r.Redactor}
	res, err := p.Print(qctx, r.Engine, stmt, r.Limit)
	if err != nil {
		if errors.Is(err, engine.ErrCancelled) {
			return errors.New("query cancelled")
		}
		return err
	}
	if r.Mode == "table" && !res.NoResult {
		msg := fmt.Sprintf("%d row", res.Rows)
		if res.Rows != 1 {
			msg += "s"
		}
		if res.Truncated {
			msg += fmt.Sprintf(" shown (stopped at .limit %d)", r.Limit)
		}
		fmt.Fprintln(r.out, msg)
	} else if res.Truncated {
		fmt.Fprintf(r.Err, "(stopped at .limit %d rows)\n", r.Limit)
	}
	if r.Timer {
		fmt.Fprintf(r.Err, "Run time: %.3f s\n", time.Since(started).Seconds())
	}
	if r.Cost {
		// A guide: an estimate that fails is left out.
		if c, err := r.Engine.AthenaCost(ctx, stmt); err == nil && c != nil {
			fmt.Fprintln(r.Err, engine.FormatAthenaCost(c))
		}
	}
	r.last = stmt
	return nil
}

// RunSaved runs a saved query's statements. Saved queries hold SQL only, as
// in the web UI: one with a dot-command in it is refused, not half run.
func (r *REPL) RunSaved(ctx context.Context, q queries.Query) error {
	r.init()
	var sp Splitter
	stmts := sp.Feed(q.SQL)
	if rest := sp.Rest(); strings.TrimSpace(stripComments(rest)) != "" {
		stmts = append(stmts, rest)
	}
	for _, st := range stmts {
		if strings.HasPrefix(strings.TrimSpace(st), ".") {
			return fmt.Errorf("the saved query %q has a dot-command in it; saved queries hold SQL only", q.Name)
		}
	}
	for _, st := range stmts {
		if err := r.Exec(ctx, st); err != nil {
			return err
		}
	}
	return nil
}

func (r *REPL) savedStore() (*queries.Store, error) {
	if r.Queries == nil {
		return nil, errors.New("saved queries are off (local-athena was started with --queries off)")
	}
	return r.Queries, nil
}

const help = `SQL statements end with ;  Ctrl+C cancels a running query, Ctrl+D quits.

.tables                 List tables and views
.schema [TABLE]         Show columns (default: the log table)
.samples                List sample queries
.sample N               Run sample query N
.saved                  List saved queries (the web UI's Saved tab)
.run NAME               Run saved query NAME
.save NAME              Save the last query that ran as NAME (.save! NAME replaces one)
.functions              Athena/Presto functions added on top of DuckDB, and geo_ ones
.mode [MODE]            Output format: table, csv, tsv, json, jsonl, line
.limit [N]              Show at most N rows (0 = all)
.output [FILE]          Send results to FILE; .output alone goes back to the screen
.timer on|off           Show how long each query takes
.cost on|off            Show what each query would cost on Athena
.reload                 Import new log files
.quit                   Exit`

func (r *REPL) dot(ctx context.Context, line string) error {
	f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ";"))
	cmd, args := f[0], f[1:]
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	e := r.Engine
	switch cmd {
	case ".help", ".h":
		fmt.Fprintln(r.Err, help)
	case ".quit", ".exit", ".q":
		return io.EOF
	case ".tables":
		s, err := e.Schema(ctx)
		if err != nil {
			return err
		}
		for _, t := range s {
			fmt.Fprintf(r.out, "%-30s %s, %d columns\n", termsafe.Line(t.Name), t.Kind, len(t.Columns))
		}
	case ".schema":
		name := arg(0)
		if name == "" {
			name = e.Table()
		}
		s, err := e.Schema(ctx)
		if err != nil {
			return err
		}
		for _, t := range s {
			if !strings.EqualFold(t.Name, name) {
				continue
			}
			w := 0
			for _, c := range t.Columns {
				w = max(w, len(c.Name))
			}
			fmt.Fprintf(r.out, "%s (%s)\n", termsafe.Line(t.Name), t.Kind)
			for _, c := range t.Columns {
				fmt.Fprintf(r.out, "  %-*s  %-10s  %s\n", w, termsafe.Line(c.Name), termsafe.Line(c.Type), c.Doc)
			}
			return nil
		}
		return fmt.Errorf("no table named %q (try .tables)", name)
	case ".samples":
		for i, s := range e.Samples() {
			fmt.Fprintf(r.out, "%2d  %s\n", i+1, s.Name)
		}
		fmt.Fprintln(r.Err, "Run one with .sample N")
	case ".sample":
		samples := e.Samples()
		n, err := strconv.Atoi(arg(0))
		if err != nil || n < 1 || n > len(samples) {
			return fmt.Errorf("usage: .sample N, with N from 1 to %d (see .samples)", len(samples))
		}
		fmt.Fprintf(r.Err, "-- %s\n%s\n", samples[n-1].Name, samples[n-1].SQL)
		return r.Exec(ctx, samples[n-1].SQL)
	case ".saved":
		st, err := r.savedStore()
		if err != nil {
			return err
		}
		qs, err := st.List()
		if err != nil {
			return err
		}
		for _, q := range qs {
			if q.Description != "" {
				fmt.Fprintf(r.out, "%-28s  %s\n", q.Name, q.Description)
			} else {
				fmt.Fprintln(r.out, q.Name)
			}
		}
		if len(qs) == 0 {
			fmt.Fprintf(r.Err, "No saved queries in %s yet. Run one, then .save NAME\n", st.Dir())
		} else {
			fmt.Fprintf(r.Err, "In %s. Run one with .run NAME\n", st.Dir())
		}
	case ".run":
		st, err := r.savedStore()
		if err != nil {
			return err
		}
		name := strings.Join(args, " ")
		if name == "" {
			return errors.New("usage: .run NAME (see .saved)")
		}
		q, err := st.Get(name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		// Shown as it will run: a saved query is a file anyone with access
		// to the folder may have written, and escapes could hide a part.
		fmt.Fprintf(r.Err, "-- %s\n%s", q.Name, termsafe.Text(q.SQL))
		return r.RunSaved(ctx, q)
	case ".save", ".save!":
		st, err := r.savedStore()
		if err != nil {
			return err
		}
		name := strings.Join(args, " ")
		if name == "" {
			return errors.New("usage: .save NAME, to save the last query that ran (.save! NAME replaces one)")
		}
		if r.last == "" {
			return errors.New("run a query first; .save saves the last one that ran")
		}
		q, err := st.Save(name, r.last+";\n", cmd == ".save!")
		if errors.Is(err, queries.ErrExists) {
			return fmt.Errorf("%w; .save! %s replaces it", err, name)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(r.Err, "Saved as %s in %s\n", q.Name, st.Dir())
	case ".functions":
		info := e.Info()
		fmt.Fprintln(r.out, strings.Join(info.Functions, "\n"))
		for _, f := range info.SecurityFunctions {
			args := "(url)"
			if f.Name == "attack_kinds" {
				args = "(url, user_agent)"
			}
			fmt.Fprintf(r.out, "%s%s\t%s\n", f.Name, args, f.Doc)
		}
		for _, f := range info.LogFunctions {
			fmt.Fprintf(r.out, "%s(message)\t%s\n", f.Name, f.Doc)
		}
		for _, f := range info.NetFunctions {
			args := "(ip)"
			if f.Name == "ip_in" {
				args = "(ip, network)"
			}
			fmt.Fprintf(r.out, "%s%s\t%s\n", f.Name, args, f.Doc)
		}
		if info.IPRanges != nil {
			for _, f := range info.IPRanges.Functions {
				args := "(ip)"
				if f.Name == "fake_bot" {
					args = "(user_agent, ip)"
				}
				fmt.Fprintf(r.out, "%s%s\t%s\n", f.Name, args, f.Doc)
			}
		}
		if info.GeoIP != nil {
			for _, f := range info.GeoIP.Functions {
				args := "(ip)"
				if f.Name == "geo_km" {
					args = "(country, country)"
				}
				fmt.Fprintf(r.out, "%s%s\t%s\n", f.Name, args, f.Doc)
			}
			if info.GeoIP.Attribution != "" {
				fmt.Fprintln(r.Err, info.GeoIP.Attribution)
			}
		}
	case ".mode":
		if arg(0) == "" {
			fmt.Fprintf(r.Err, "mode is %s (choose from %s)\n", r.Mode, strings.Join(Modes, ", "))
			return nil
		}
		if !ValidMode(arg(0)) {
			return fmt.Errorf("unknown mode %q; choose from %s", arg(0), strings.Join(Modes, ", "))
		}
		r.Mode = arg(0)
	case ".limit":
		if arg(0) == "" {
			fmt.Fprintf(r.Err, "limit is %d (0 = all rows)\n", r.Limit)
			return nil
		}
		n, err := strconv.Atoi(arg(0))
		if err != nil || n < 0 {
			return errors.New("usage: .limit N (0 = all rows)")
		}
		r.Limit = n
	case ".timer":
		switch arg(0) {
		case "on":
			r.Timer = true
		case "off":
			r.Timer = false
		default:
			return errors.New("usage: .timer on|off")
		}
	case ".cost":
		switch arg(0) {
		case "on":
			r.Cost = true
		case "off":
			r.Cost = false
		default:
			return errors.New("usage: .cost on|off")
		}
	case ".output", ".o":
		if r.outFile != nil {
			r.outFile.Close()
			r.outFile = nil
		}
		r.out = r.Out
		if arg(0) != "" {
			// Results can be as private as the logs: not readable by others.
			fh, err := os.OpenFile(arg(0), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			r.outFile, r.out = fh, fh
			fmt.Fprintf(r.Err, "Results now go to %s (mode %s). .output alone switches back.\n", arg(0), r.Mode)
		}
	case ".reload":
		st, err := e.Load(ctx)
		if err != nil && !errors.Is(err, engine.ErrNoLogs) {
			return err
		}
		fmt.Fprintf(r.Err, "%d new files imported. %s\n", st.FilesLoadedNow, engine.TablesLine(st))
	default:
		return fmt.Errorf("unknown command %s (try .help)", cmd)
	}
	return nil
}

// Close releases an open .output file.
func (r *REPL) Close() {
	if r.outFile != nil {
		r.outFile.Close()
		r.outFile = nil
	}
}

// RunScript executes every statement read from in, stopping at the first error.
func (r *REPL) RunScript(ctx context.Context, in io.Reader) error {
	r.init()
	defer r.Close()
	var sp Splitter
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(sp.Rest()) == "" && strings.HasPrefix(strings.TrimSpace(line), ".") {
			if err := r.Exec(ctx, line); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			continue
		}
		for _, stmt := range sp.Feed(line + "\n") {
			if err := r.Exec(ctx, stmt); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if rest := sp.Rest(); strings.TrimSpace(stripComments(rest)) != "" {
		return r.Exec(ctx, rest)
	}
	return nil
}

// Interactive runs the prompt until .quit or Ctrl+D.
func (r *REPL) Interactive(ctx context.Context, banner string) error {
	r.init()
	defer r.Close()
	ln := liner.NewLiner()
	defer ln.Close()
	ln.SetCtrlCAborts(true)
	ln.SetMultiLineMode(true)
	ln.SetTabCompletionStyle(liner.TabPrints)
	ln.SetWordCompleter(r.completer(ctx))
	if r.HistoryPath != "" {
		if f, err := plainfile.Open(r.HistoryPath); err == nil {
			ln.ReadHistory(f)
			f.Close()
		}
		defer func() { _ = writeHistory(r.HistoryPath, ln.WriteHistory) }()
	}
	if banner != "" {
		fmt.Fprintln(r.Err, banner)
	}
	var sp Splitter
	for {
		prompt := "athena> "
		if strings.TrimSpace(sp.Rest()) != "" {
			prompt = "   ...> "
		}
		line, err := ln.Prompt(prompt)
		if errors.Is(err, liner.ErrPromptAborted) {
			sp = Splitter{}
			continue
		}
		if err != nil { // io.EOF: Ctrl+D
			fmt.Fprintln(r.Err)
			return nil
		}
		// A dot-command is a whole line, and only at the start of a statement.
		if strings.TrimSpace(sp.Rest()) == "" && strings.HasPrefix(strings.TrimSpace(line), ".") {
			ln.AppendHistory(line)
			if err := r.Exec(ctx, line); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				fmt.Fprintln(r.Err, "Error:", termsafe.Text(err.Error()))
			}
			continue
		}
		for _, stmt := range sp.Feed(line + "\n") {
			ln.AppendHistory(strings.Join(strings.Fields(stmt), " ") + ";")
			if err := r.Exec(ctx, stmt); err != nil {
				fmt.Fprintln(r.Err, "Error:", termsafe.Text(err.Error()))
			}
		}
	}
}

func (r *REPL) completer(ctx context.Context) liner.WordCompleter {
	var words []string
	if s, err := r.Engine.Schema(ctx); err == nil {
		seen := map[string]bool{}
		for _, t := range s {
			words = append(words, t.Name)
			for _, c := range t.Columns {
				if !seen[c.Name] {
					seen[c.Name] = true
					words = append(words, c.Name)
				}
			}
		}
	}
	info := r.Engine.Info()
	words = append(words, info.Functions...)
	for _, f := range slices.Concat(info.SecurityFunctions, info.NetFunctions, info.LogFunctions) {
		words = append(words, f.Name)
	}
	if info.GeoIP != nil {
		for _, f := range info.GeoIP.Functions {
			words = append(words, f.Name)
		}
	}
	if info.IPRanges != nil {
		for _, f := range info.IPRanges.Functions {
			words = append(words, f.Name)
		}
	}
	for _, k := range strings.Fields("SELECT FROM WHERE GROUP BY ORDER HAVING LIMIT COUNT DISTINCT AND OR NOT NULL LIKE ILIKE BETWEEN CASE WHEN THEN ELSE END AS DESC ASC FILTER") {
		words = append(words, k)
	}
	return func(line string, pos int) (string, []string, string) {
		start := pos
		for start > 0 && isWordByte(line[start-1]) {
			start--
		}
		prefix := line[start:pos]
		if prefix == "" {
			return line[:pos], nil, line[pos:]
		}
		var out []string
		for _, w := range words {
			if strings.HasPrefix(strings.ToLower(w), strings.ToLower(prefix)) {
				out = append(out, w)
			}
		}
		return line[:start], out, line[pos:]
	}
}

func isWordByte(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// writeHistory saves the history through a new 0600 file renamed over the
// old one: the queries typed are kept private whatever mode or link was
// there before, and a crash never leaves half a history.
func writeHistory(name string, write func(io.Writer) (int, error)) error {
	dir := filepath.Dir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".history-*") // 0600
	if err != nil {
		return err
	}
	_, err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
