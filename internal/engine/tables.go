package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// tableSet is the pair of tables one log format fills.
type tableSet struct {
	format *logformat.Format
	name   string // parsed entries
	errors string // lines that did not parse
	// rollupKept: the table has per-minute summaries, so the load notes
	// in changed the stretches of time it adds or removes rows in. Only
	// the loading goroutine touches these two.
	rollupKept bool
	changed    []timeSpan
}

// TableStats describe one format's table after a load.
type TableStats struct {
	Table        string `json:"table"`
	ErrorsTable  string `json:"errors_table"`
	Format       string `json:"format"`
	Title        string `json:"title"`
	Dashboard    bool   `json:"dashboard"`
	Traceable    bool   `json:"traceable"` // its requests, or the log lines about one, open in the trace view
	Map          bool   `json:"map"`       // has clients, or others, with an address to put on a map
	Files        int    `json:"files"`
	Rows         int64  `json:"rows"`
	UnparsedRows int64  `json:"unparsed_rows"`
	MinTime      any    `json:"min_time"`
	MaxTime      any    `json:"max_time"`
	maxT         time.Time
}

// metaKey is where a format's layout hash is kept. ALB keeps the key it
// has always used.
func metaKey(f *logformat.Format) string {
	if f == logformat.ALB {
		return "layout"
	}
	return "layout:" + f.Name
}

// tablesNow returns the current tables, first to last.
func (e *Engine) tablesNow() []*tableSet {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.tables
}

// tableNamed finds a table by its name, or the first one for "".
func (e *Engine) tableNamed(name string) *tableSet {
	for _, t := range e.tablesNow() {
		if name == "" || strings.EqualFold(t.name, name) {
			return t
		}
	}
	return nil
}

// Table returns the first log table's name.
func (e *Engine) Table() string {
	if t := e.tableNamed(""); t != nil {
		return t.name
	}
	if e.opts.Table != "" {
		return e.opts.Table
	}
	return e.defaultFormat().Table
}

// ErrorsTable returns the first log table's table of unparsed lines.
func (e *Engine) ErrorsTable() string {
	if t := e.tableNamed(""); t != nil {
		return t.errors
	}
	return e.Table() + "_unparsed"
}

func (e *Engine) defaultFormat() *logformat.Format {
	if f := logformat.ByName(e.opts.Format); f != nil {
		return f
	}
	return logformat.ALB
}

// Samples returns the sample queries for every log table.
func (e *Engine) Samples() []Sample {
	tables := e.tablesNow()
	if len(tables) == 0 {
		tables = []*tableSet{{format: e.defaultFormat(), name: e.Table(), errors: e.ErrorsTable()}}
	}
	var out []Sample
	for _, t := range tables {
		for _, s := range t.format.Samples {
			s = s.For(t.name, t.errors)
			if len(tables) > 1 {
				s.Name = t.format.Title + ": " + s.Name
			}
			out = append(out, Sample{s.Name, s.SQL})
		}
		out = append(out, e.rangeSamples(t, len(tables) > 1)...)
		if e.severalSources() {
			name := "Rows per source"
			if len(tables) > 1 {
				name = t.format.Title + ": " + name
			}
			out = append(out, Sample{name, "SELECT log_source(source_file) AS source, log_account(source_file) AS account,\n" +
				"       count(*) AS rows, min(time) AS first_seen, max(time) AS last_seen\nFROM " + t.name + "\nGROUP BY ALL\nORDER BY rows DESC;"})
		}
	}
	return out
}

// classify works out each file's format. known holds the formats of files
// already in the cache. Files of no known format are counted, not read.
func (e *Engine) classify(ctx context.Context, files []string, known map[string]string, stats *LoadStats) map[*logformat.Format][]string {
	forced := logformat.ByName(e.opts.Format)
	groups := map[*logformat.Format][]string{}
	for _, p := range files {
		var f *logformat.Format
		switch {
		case forced != nil:
			if byName := e.nameFormat(ctx, p); byName != nil && byName != forced {
				stats.unknown(p) // plainly another format's file
				continue
			}
			f = forced
		case known[p] != "":
			// A name only one format uses outranks what the cache says:
			// an older version may have taken the file for another kind
			// (ALB connection logs were read as access logs before they
			// had a table of their own). loadTables then moves it.
			if f = e.nameFormat(ctx, p); f == nil {
				f = logformat.ByName(known[p])
			}
		}
		if f == nil {
			f = e.nameFormat(ctx, p)
		}
		if f == nil {
			if size, _, err := e.fileStat(p); err == nil && size == 0 {
				continue // empty, and its name does not say what it would hold
			}
			var err error
			if f, err = e.detectParquet(ctx, p); f == nil && err == nil {
				f, err = e.detectFile(ctx, p)
			}
			switch {
			case errors.Is(err, logformat.ErrUnknown):
				stats.unknown(p)
				continue
			case err != nil:
				stats.skip(p, err.Error())
				continue
			}
		}
		groups[f] = append(groups[f], p)
	}
	return groups
}

// flowLogOf is the flow log a file is of, by its name.
var flowLogOf = regexp.MustCompile(`_vpcflowlogs_[^_/]+_(fl-[0-9A-Za-z]+)_`)

// nameFormat is logformat.FromName, and where that name is one two kinds of
// log share (a VPC's flow logs and a transit gateway's), the one p is. Every
// file of a flow log is the same kind, so one look into the first of them
// does for all: a bucket has thousands.
func (e *Engine) nameFormat(ctx context.Context, p string) *logformat.Format {
	f := logformat.FromName(p)
	if f == nil || !f.SharesName() {
		return f
	}
	key := p
	if m := flowLogOf.FindStringSubmatch(p); m != nil {
		key = m[1]
	}
	if g := e.alikeNames[key]; g != nil {
		return g
	}
	var g *logformat.Format
	var err error
	if e.remoteSource(p) == nil {
		g, err = f.AmongFile(p)
	} else {
		var head []byte
		if head, err = e.remoteHead(ctx, p); err == nil {
			g, err = f.AmongHead(head)
		}
	}
	if err != nil {
		// Reading it says what is wrong with one that can't be looked into.
		// An empty one says nothing. The flow log's next file may.
		return f
	}
	if e.alikeNames == nil {
		e.alikeNames = map[string]*logformat.Format{}
	}
	e.alikeNames[key] = g
	return g
}

// detectParquet tells the format of a Parquet file by its column names. It
// returns nil and no error when p is not a Parquet file at all.
func (e *Engine) detectParquet(ctx context.Context, p string) (*logformat.Format, error) {
	size, _, err := e.fileStat(p)
	if err != nil {
		return nil, err
	}
	if comp, _ := e.sniffFile(ctx, p, size); comp != compParquet {
		return nil, nil
	}
	cols, err := parquetColumns(ctx, e.db, parquetRelation([]string{p}))
	if err != nil {
		return nil, errors.New(skipReason(p, compParquet, err))
	}
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = c.Name
	}
	if f := logformat.FromParquetNames(names); f != nil {
		return f, nil
	}
	return nil, logformat.ErrUnknown
}

// noParquet is why a Parquet file of a format that is read only as text is
// skipped.
func noParquet(*logformat.Format) string {
	var titles []string
	for _, f := range logformat.All {
		if f.ReadsParquet() {
			titles = append(titles, f.Title)
		}
	}
	return "a Parquet file, which local-athena reads only for " + strings.Join(titles, ", ") + " logs"
}

func (s *LoadStats) unknown(p string) {
	s.FilesUnknown++
	if len(s.Unknown) < 5 {
		s.Unknown = append(s.Unknown, p)
	}
}

// planTables names the tables for the formats found, in the usual order.
func (e *Engine) planTables(groups map[*logformat.Format][]string, cached map[string]bool) ([]*tableSet, error) {
	var found []string
	for _, f := range logformat.All {
		if len(groups[f]) > 0 {
			found = append(found, f.Name)
		}
	}
	if e.opts.Table != "" && len(found) > 1 {
		return nil, fmt.Errorf("--table names one table, but %s holds %d kinds of log (%s): add --log-format to pick one",
			e.sourcesText(), len(found), strings.Join(found, ", "))
	}
	var out []*tableSet
	for _, f := range logformat.All {
		if len(groups[f]) == 0 && !cached[f.Name] {
			continue
		}
		name := f.Table
		if e.opts.Table != "" && (len(found) == 0 || found[0] == f.Name) {
			name = e.opts.Table
		}
		out = append(out, &tableSet{format: f, name: name, errors: name + "_unparsed"})
	}
	return out, nil
}

// Load (re)reads the source and builds the tables, importing only new files
// when a cache is in use.
func (e *Engine) Load(ctx context.Context) (LoadStats, error) {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	started := time.Now()

	stats := LoadStats{hide: e.hide.Load}
	done, err := e.useDownloads()
	if err != nil {
		return stats, err
	}
	defer done()
	e.checkHide(&stats)
	e.refreshClosings(ctx, true)
	if err := e.dropShown(ctx, &stats); err != nil {
		return stats, err
	}
	dates := e.keepDates(ctx)
	gone, err := e.goneFiles(ctx)
	if err != nil {
		return stats, err
	}
	if err := e.refresh(ctx, dates, gone); err != nil {
		return LoadStats{}, err
	}
	var files []string
	seen := map[string]bool{}
	e.remoteFiles, e.remoteHeads = map[string]RemoteFile{}, map[string][]byte{}
	for _, src := range e.sources {
		var found []string
		var err error
		if src.remote != nil {
			found, err = e.listRemote(ctx, src, dates, &stats)
		} else {
			found, err = findLogFiles(src.path, dates, stats.skip)
		}
		if err != nil {
			return LoadStats{}, err
		}
		for _, f := range found {
			switch {
			case seen[f] || !src.keeps(f):
			case !alb.GlobSafe(f):
				stats.skip(f, `a backslash in a name with *, ? or [ can't be read as it is; rename the file`)
			default:
				files = append(files, f)
			}
			seen[f] = true
		}
	}
	sort.Strings(files)
	cache := !e.opts.Lazy && e.opts.DBPath != ""
	known := map[string]string{}
	cachedFormats := map[string]bool{}
	if !e.opts.Lazy {
		// Without a cache file this is only what an earlier Load imported
		// into memory: it spares re-reading every file's first lines.
		known, cachedFormats = e.knownFiles(ctx)
		if e.opts.Rebuild {
			// Every file is read again, and its format told again; the
			// cached formats' tables are still dropped with the rest.
			known = map[string]string{}
		}
	}
	if len(e.remoteFiles) > 0 {
		// Credentials before anything reads a file, and the start of the
		// new files that need looking into, many at once.
		if err := e.prepareRemote(ctx); err != nil {
			return LoadStats{}, err
		}
		e.prefetchHeads(ctx, files, known)
	}
	groups := e.classify(ctx, files, known, &stats)
	e.addGone(gone, seen, dates, groups)
	for _, fs := range groups {
		stats.FilesTotal += len(fs)
	}
	if stats.FilesTotal == 0 && !cache {
		return stats, e.noLogs(stats)
	}
	tables, err := e.planTables(groups, cachedFormats)
	if err != nil {
		return stats, err
	}

	if e.opts.Lazy {
		for _, t := range tables {
			if err := e.createViews(ctx, t, groups[t.format], &stats); err != nil {
				return stats, err
			}
		}
	} else {
		if err := e.loadTables(ctx, tables, groups, &stats); err != nil {
			return stats, err
		}
		e.opts.Rebuild = false // done: a refresh reads only what is new
		if err := e.trim(ctx, tables, &stats); err != nil {
			return stats, err
		}
		if err := e.removeRead(ctx, dates, &stats); err != nil {
			return stats, err
		}
	}

	for _, t := range tables {
		ts := TableStats{Table: t.name, ErrorsTable: t.errors, Format: t.format.Name, Title: t.format.Title,
			Dashboard: t.format.Dash != nil || boards[t.format.Name] != nil, Traceable: t.format.Trace != nil || t.format == logformat.CloudWatch,
			Map: mapOf(t), Files: len(groups[t.format])}
		var minT, maxT sql.NullTime
		if err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*), min(time), max(time) FROM %s", t.name)).
			Scan(&ts.Rows, &minT, &maxT); err != nil {
			return stats, err
		}
		if minT.Valid {
			ts.MinTime = FormatTime(minT.Time, "TIMESTAMP")
			ts.MaxTime, ts.maxT = FormatTime(maxT.Time, "TIMESTAMP"), maxT.Time.UTC()
			if stats.MinTime == nil || minT.Time.Before(stats.minT) {
				stats.MinTime, stats.minT = ts.MinTime, minT.Time
			}
			if stats.MaxTime == nil || maxT.Time.After(stats.maxT) {
				stats.MaxTime, stats.maxT = ts.MaxTime, maxT.Time
			}
		}
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+t.errors).Scan(&ts.UnparsedRows); err != nil {
			return stats, err
		}
		if !e.opts.Lazy {
			began := time.Now()
			built, err := e.syncRollup(ctx, t, ts.Rows)
			if err != nil {
				return stats, err
			}
			if built {
				stats.RollupsBuilt = append(stats.RollupsBuilt, t.name)
				stats.RollupSeconds += time.Since(began).Seconds()
			}
		}
		stats.Rows += ts.Rows
		stats.UnparsedRows += ts.UnparsedRows
		stats.Tables = append(stats.Tables, ts)
	}
	e.finishHide(ctx, &stats)
	if stats.HideProblem == "" {
		stats.HideProblem = e.hiddenRules()
	}
	stats.Seconds = time.Since(started).Seconds()
	e.statsMu.Lock()
	prev := e.stats
	// Lazy views map every file on each load, so there only the totals tell.
	imported := !e.opts.Lazy && (stats.FilesLoadedNow > 0 || stats.FilesRemoved > 0)
	if e.generation == 0 || imported || stats.Rebuilt != "" || stats.HideProblem != prev.HideProblem ||
		stats.Rows != prev.Rows || stats.UnparsedRows != prev.UnparsedRows || stats.FilesTotal != prev.FilesTotal {
		e.generation++
		e.changedAt = time.Now()
	}
	stats.Generation = e.generation
	e.stats = stats
	e.tables = tables
	e.statsMu.Unlock()
	e.loadFileEvents()
	e.updateEventsView()
	e.checkAlerts(ctx, time.Now())
	if stats.FilesTotal == 0 {
		return stats, e.noLogs(stats)
	}
	return stats, nil
}

func (e *Engine) noLogs(stats LoadStats) error {
	err := fmt.Errorf("%w under %s", ErrNoLogs, e.sourcesText())
	if stats.FilesUnknown > 0 {
		hint := "; the format of " + plural(int64(stats.FilesUnknown), "file") + " was not recognised"
		if f := logformat.ByName(e.opts.Format); f != nil {
			hint = fmt.Sprintf("; %s looked like another kind of log than %s", plural(int64(stats.FilesUnknown), "file"), f.Name)
		} else {
			hint += " (pass --log-format to say which it is)"
		}
		err = fmt.Errorf("%w%s, such as %s", err, hint, stats.Unknown[0])
	}
	return err
}

// knownFiles reads which format each cached file was imported as.
func (e *Engine) knownFiles(ctx context.Context) (map[string]string, map[string]bool) {
	known, formats := map[string]string{}, map[string]bool{}
	var exists bool
	_ = e.db.QueryRowContext(ctx, "SELECT count(*) > 0 FROM information_schema.tables WHERE table_name = ?", filesTable).Scan(&exists)
	if !exists {
		return known, formats
	}
	_ = e.exec(ctx, "ALTER TABLE "+filesTable+" ADD COLUMN IF NOT EXISTS format VARCHAR DEFAULT 'alb'")
	rows, err := e.db.QueryContext(ctx, "SELECT path, coalesce(format, 'alb') FROM "+filesTable)
	if err != nil {
		return known, formats
	}
	defer rows.Close()
	for rows.Next() {
		var p, f string
		if rows.Scan(&p, &f) == nil && logformat.ByName(f) != nil {
			known[p] = f
			formats[f] = true
		}
	}
	return known, formats
}

// createViews maps one format's files as views. The views read every file
// on each query, so the count below finds any file DuckDB cannot read:
// such files are left out and the views made again.
func (e *Engine) createViews(ctx context.Context, t *tableSet, files []string, stats *LoadStats) error {
	for {
		groups := map[string][]string{}
		var order, keep []string
		for _, p := range files {
			st, err := os.Stat(p)
			if err != nil {
				stats.skip(p, err.Error())
				continue
			}
			comp, err := sniff(p, st.Size())
			switch {
			case err != nil:
				stats.skip(p, err.Error())
				continue
			case comp == compParquet && !t.format.ReadsParquet():
				stats.skip(p, noParquet(t.format))
				continue
			case comp == compEmpty:
				keep = append(keep, p)
				continue
			}
			keep = append(keep, p)
			if groups[comp] == nil {
				order = append(order, comp)
			}
			groups[comp] = append(groups[comp], p)
		}
		files = keep
		rel := emptyLines
		var lines []string
		for _, comp := range order {
			if comp != compParquet {
				lines = append(lines, "SELECT line, filename FROM "+linesRelation(groups[comp], "utf-8", comp, t.format))
			}
		}
		if len(lines) > 0 {
			rel = "(" + strings.Join(lines, " UNION ALL ") + ")"
		}
		src := e.sourceExpr()
		parse, unparsed := e.hideSQL(t.format, t.format.ParseSQL(rel, src), t.format.UnparsedSQL(rel, src), false)
		if pq := groups[compParquet]; len(pq) > 0 {
			pp, pu, err := e.parquetSQL(ctx, t.format, pq)
			if err != nil {
				if bad, ok := fileInError(err, pq); ok && !fatalImportError(ctx, err) {
					stats.skip(bad, skipReason(bad, compParquet, err))
					files = slices.DeleteFunc(files, func(f string) bool { return f == bad })
					continue
				}
				return err
			}
			for i := range pp {
				parse = "(" + parse + ") UNION ALL (" + pp[i] + ")"
				unparsed = "(" + unparsed + ") UNION ALL (" + pu[i] + ")"
			}
		}
		if err := e.exec(ctx,
			fmt.Sprintf("CREATE OR REPLACE VIEW %s AS %s", t.name, parse),
			fmt.Sprintf("CREATE OR REPLACE VIEW %s AS %s", t.errors, unparsed),
		); err != nil {
			return err
		}
		var n int64
		err := e.db.QueryRowContext(ctx, "SELECT count(*) + (SELECT count(*) FROM "+t.errors+") FROM "+t.name).Scan(&n)
		if err == nil {
			stats.FilesLoadedNow += len(files)
			return nil
		}
		bad, ok := fileInError(err, files)
		if !ok || fatalImportError(ctx, err) {
			return err
		}
		var comp string
		if st, err := os.Stat(bad); err == nil {
			comp, _ = sniff(bad, st.Size())
		}
		stats.skip(bad, skipReason(bad, comp, err))
		files = slices.DeleteFunc(files, func(f string) bool { return f == bad })
	}
}

const emptyLines = "(SELECT NULL::VARCHAR AS line, NULL::VARCHAR AS filename WHERE false)"

// dropDerived removes what is made from a table's rows.
func (e *Engine) dropDerived(ctx context.Context, table string) error {
	if err := e.dropRollups(ctx, table); err != nil {
		return err
	}
	return e.dropRecord(ctx, table)
}

// loadTables brings the cached tables up to date with the files.
func (e *Engine) loadTables(ctx context.Context, tables []*tableSet, groups map[*logformat.Format][]string, stats *LoadStats) error {
	if err := e.exec(ctx, append([]string{createMeta,
		"CREATE TABLE IF NOT EXISTS " + filesTable + " (path VARCHAR PRIMARY KEY, size BIGINT, mtime BIGINT, loaded_at TIMESTAMP, format VARCHAR DEFAULT 'alb', " + goneCol + " BOOLEAN DEFAULT false)",
	}, filesColumns...)...); err != nil {
		return err
	}
	if err := e.createRecord(ctx); err != nil {
		return err
	}
	skippedBefore := stats.FilesSkipped
	if e.opts.Rebuild {
		stats.Rebuilt = "requested with --rebuild"
		for _, t := range tables {
			if err := e.exec(ctx, "DROP TABLE IF EXISTS "+t.name, "DROP TABLE IF EXISTS "+t.errors); err != nil {
				return fmt.Errorf("dropping cached tables: %w", err)
			}
			if err := e.dropDerived(ctx, t.name); err != nil {
				return fmt.Errorf("dropping cached tables: %w", err)
			}
		}
		if err := e.exec(ctx, "DELETE FROM "+filesTable); err != nil {
			return err
		}
	}
	e.refreshBlocked(time.Now()) // for the watched records requests are marked with
	byFormat := map[string]*tableSet{}
	for _, t := range tables {
		byFormat[t.format.Name] = t
		want := e.layout(t.format)
		var stored string
		_ = e.db.QueryRowContext(ctx, "SELECT value FROM "+metaTable+" WHERE key = ?", metaKey(t.format)).Scan(&stored)
		var exists bool
		_ = e.db.QueryRowContext(ctx, "SELECT count(*) > 0 FROM information_schema.tables WHERE table_name = ?", t.name).Scan(&exists)
		if stored != want && exists && !e.opts.Rebuild && stored == e.layoutOf(t.format, false) {
			// From before requests for watched records were marked: its rows
			// are as they were.
			if err := e.exec(ctx, "ALTER TABLE "+t.name+" ADD COLUMN IF NOT EXISTS "+watchedCol+" SMALLINT"); err != nil {
				return fmt.Errorf("adding a column to the cached %s table: %w", t.name, err)
			}
			if err := e.setMeta(ctx, metaKey(t.format), want); err != nil {
				return err
			}
			stored = want
		}
		if !e.opts.Rebuild && exists && stored != want {
			stats.Rebuilt = fmt.Sprintf("the cached %s table was built by a different version of local-athena", t.name)
			if carried, err := e.carryOver(ctx, t); err != nil {
				return fmt.Errorf("making the cached %s table anew: %w", t.name, err)
			} else if !carried {
				if err := e.exec(ctx,
					"DROP TABLE IF EXISTS "+t.name,
					"DROP TABLE IF EXISTS "+t.errors,
					"DELETE FROM "+filesTable+" WHERE coalesce(format, 'alb') = "+logformat.SQLString(t.format.Name),
				); err != nil {
					return fmt.Errorf("dropping cached tables: %w", err)
				}
			}
			if err := e.dropDerived(ctx, t.name); err != nil {
				return fmt.Errorf("dropping cached tables: %w", err)
			}
		}
		if err := e.createTables(ctx, t); err != nil {
			return err
		}
		t.rollupKept = e.rollupsKept(ctx, t)
	}
	// A longer --keep than last time, or none: the files it cut go again.
	if err := e.untrim(ctx, byFormat); err != nil {
		return err
	}

	seen := map[string]fileInfo{}
	rows, err := e.db.QueryContext(ctx, "SELECT path, size, mtime, coalesce(format, 'alb') FROM "+filesTable)
	if err != nil {
		return err
	}
	for rows.Next() {
		var f fileInfo
		if err := rows.Scan(&f.path, &f.size, &f.mtime, &f.format); err != nil {
			rows.Close()
			return err
		}
		seen[f.path] = f
	}
	rows.Close()

	present := map[string]bool{}
	todo := map[string][]fileInfo{}
	var stale []fileInfo
	var total int64
	nTodo := 0
	for _, t := range tables {
		for _, p := range groups[t.format] {
			present[p] = true
			if _, ok := e.goneNow[p]; ok {
				continue // deleted once it was read
			}
			size, mtime, err := e.fileStat(p)
			if err != nil {
				continue
			}
			f := fileInfo{p, size, mtime, t.format.Name}
			prev, ok := seen[p]
			switch {
			case ok && prev.size == f.size && prev.mtime == f.mtime && prev.format == f.format:
				continue
			case ok:
				// Changed since the last import (rare for S3 logs), or now
				// read as another format: import it again.
				stale = append(stale, prev)
			}
			todo[t.format.Name] = append(todo[t.format.Name], f)
			total += f.size
			nTodo++
		}
	}
	// Files that are gone, or now outside --since/--until, leave the tables
	// too, so the tables always match what is on disk.
	for p, f := range seen {
		if !present[p] {
			stale = append(stale, f)
			stats.FilesRemoved++
		}
	}
	// Summaries stop being read while the rows under them change, until
	// the end of the load brings them up to date.
	for _, t := range tables {
		if !t.rollupKept {
			continue
		}
		busy := len(todo[t.format.Name]) > 0
		for _, f := range stale {
			busy = busy || f.format == t.format.Name
		}
		if busy {
			e.setRollup(t.name, false, false)
		}
	}
	if len(stale) > 0 {
		if err := e.forget(ctx, stale, byFormat); err != nil {
			return err
		}
	}

	prog := LoadProgress{FilesTotal: nTodo, BytesTotal: total}
	if e.opts.Progress != nil && nTodo > 0 {
		e.opts.Progress(prog)
	}
	advance := func(files int, bytes int64) {
		prog.FilesDone += files
		prog.BytesDone += bytes
		if e.opts.Progress != nil {
			e.opts.Progress(prog)
		}
	}
	for _, t := range tables {
		if err := e.importAll(ctx, t, todo[t.format.Name], stats, advance); err != nil {
			return err
		}
	}
	stats.FilesLoadedNow = nTodo - (stats.FilesSkipped - skippedBefore)
	return nil
}

// createTables makes a format's tables, empty, unless they are there.
func (e *Engine) createTables(ctx context.Context, t *tableSet) error {
	return e.exec(ctx,
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s AS %s", t.name, e.tableSQL(t.format)),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s AS %s", t.errors, t.format.UnparsedSQL(emptyLines, "filename")),
		"INSERT OR REPLACE INTO "+metaTable+" VALUES ("+logformat.SQLString(metaKey(t.format))+", "+logformat.SQLString(e.layout(t.format))+")")
}

// MaxUnparsedKept caps the lines an imported table's errors table keeps:
// they are there to see what went wrong, and a small file of junk can hold
// tens of millions. A variable for the tests.
var MaxUnparsedKept int64 = 1_000_000

// importAll imports one format's new files in batches of ~64 MB
// (compressed), which keep progress moving and memory flat. Each batch
// holds files of one compression, sniffed from their first bytes; empty
// files are recorded as imported with no rows.
func (e *Engine) importAll(ctx context.Context, t *tableSet, todo []fileInfo, stats *LoadStats, advance func(int, int64)) error {
	type pending struct {
		files []fileInfo
		bytes int64
	}
	batches := map[string]*pending{}
	var emptyFiles []fileInfo
	flush := func(comp string) error {
		b := batches[comp]
		if b == nil || len(b.files) == 0 {
			return nil
		}
		if err := e.importBatch(ctx, t, b.files, comp, stats); err != nil {
			return err
		}
		advance(len(b.files), b.bytes)
		b.files, b.bytes = nil, 0
		return nil
	}
	for _, f := range todo {
		comp, err := e.sniffFile(ctx, f.path, f.size)
		switch {
		case err != nil:
			stats.skip(f.path, err.Error())
			advance(1, f.size)
			continue
		case comp == compParquet && !t.format.ReadsParquet():
			stats.skip(f.path, noParquet(t.format))
			advance(1, f.size)
			continue
		case comp == compEmpty:
			emptyFiles = append(emptyFiles, f)
			continue
		}
		b := batches[comp]
		if b == nil {
			b = &pending{}
			batches[comp] = b
		}
		b.files = append(b.files, f)
		b.bytes += f.size
		if b.bytes >= 64<<20 || len(b.files) >= 2000 {
			if err := flush(comp); err != nil {
				return err
			}
		}
	}
	for _, comp := range []string{compGzip, compZstd, compNone, compParquet} {
		if err := flush(comp); err != nil {
			return err
		}
	}
	if err := e.recordFiles(ctx, nil, emptyFiles); err != nil {
		return err
	}
	if len(emptyFiles) > 0 {
		advance(len(emptyFiles), 0)
	}
	return nil
}

// importFiles parses files into a format's tables in one transaction.
func (e *Engine) importFiles(ctx context.Context, t *tableSet, batch []fileInfo, encoding, compression string) error {
	paths := make([]string, len(batch))
	for i, f := range batch {
		paths[i] = f.path
	}
	wrap := func(err error) error {
		if len(batch) == 1 {
			return fmt.Errorf("importing %s: %w", batch[0].path, err)
		}
		return fmt.Errorf("importing %d files starting with %s: %w", len(batch), batch[0].path, err)
	}
	var parse, unparsed []string
	if compression == compParquet {
		var err error
		if parse, unparsed, err = e.parquetSQL(ctx, t.format, paths); err != nil {
			return wrap(err)
		}
	} else {
		rel := linesRelation(paths, encoding, compression, t.format)
		p, u := e.hideSQL(t.format, t.format.ParseSQL(rel, e.sourceExpr()), t.format.UnparsedSQL(rel, e.sourceExpr()), true)
		parse, unparsed = []string{p}, []string{u}
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kept int64
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+t.errors).Scan(&kept); err != nil {
		return err
	}
	type span struct{ min, max sql.NullTime }
	var spans []span
	for i := range parse {
		if !t.rollupKept {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s %s", t.name, parse[i])); err != nil {
				return wrap(err)
			}
		} else {
			// Through a scratch table, to see the times the rows span.
			var s span
			if _, err := tx.ExecContext(ctx, "CREATE OR REPLACE TEMP TABLE _import AS "+parse[i]); err != nil {
				return wrap(err)
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO "+t.name+" SELECT * FROM _import"); err != nil {
				return wrap(err)
			}
			if err := tx.QueryRowContext(ctx, "SELECT min(time), max(time) FROM _import").Scan(&s.min, &s.max); err != nil {
				return wrap(err)
			}
			if _, err := tx.ExecContext(ctx, "DROP TABLE _import"); err != nil {
				return wrap(err)
			}
			spans = append(spans, s)
		}
		room := MaxUnparsedKept - kept
		if room <= 0 {
			continue
		}
		res, err := tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s SELECT * FROM (%s) LIMIT %d", t.errors, unparsed[i], room))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err == nil {
			kept += n
		} else {
			kept = MaxUnparsedKept // can't tell: keep no more
		}
	}
	if err := e.recordFiles(ctx, tx, batch); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, s := range spans {
		t.markChanged(s.min, s.max)
	}
	return nil
}

// recordFiles notes files as imported, in tx or a transaction of its own.
func (e *Engine) recordFiles(ctx context.Context, tx *sql.Tx, files []fileInfo) error {
	if len(files) == 0 {
		return nil
	}
	if tx == nil {
		var err error
		if tx, err = e.db.BeginTx(ctx, nil); err != nil {
			return err
		}
		defer tx.Rollback()
		if err := e.recordFiles(ctx, tx, files); err != nil {
			return err
		}
		return tx.Commit()
	}
	for _, f := range files {
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO "+filesTable+" (path, size, mtime, loaded_at, format) VALUES (?, ?, ?, now()::TIMESTAMP, ?)",
			f.path, f.size, f.mtime, f.format); err != nil {
			return fmt.Errorf("recording %s: %w", f.path, err)
		}
	}
	return nil
}

// forget deletes the rows of files that changed or disappeared.
func (e *Engine) forget(ctx context.Context, files []fileInfo, tables map[string]*tableSet) error {
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "CREATE OR REPLACE TEMP TABLE _forget (path VARCHAR, source VARCHAR, format VARCHAR)"); err != nil {
		return err
	}
	formats := map[string]bool{}
	for _, f := range files {
		formats[f.format] = true
		if _, err := tx.ExecContext(ctx, "INSERT INTO _forget VALUES (?, ?, ?)", f.path, e.sourceFor(f.path), f.format); err != nil {
			return err
		}
	}
	var stmts []string
	type span struct {
		t        *tableSet
		min, max sql.NullTime
	}
	var spans []span
	for name := range formats {
		t := tables[name]
		if t == nil {
			continue
		}
		in := "(SELECT source FROM _forget WHERE format = " + logformat.SQLString(name) + ")"
		if t.rollupKept {
			s := span{t: t}
			if err := tx.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name+" WHERE source_file IN "+in).Scan(&s.min, &s.max); err != nil {
				return err
			}
			spans = append(spans, s)
		}
		stmts = append(stmts,
			"DELETE FROM "+t.name+" WHERE source_file IN "+in,
			"DELETE FROM "+t.errors+" WHERE source_file IN "+in)
	}
	stmts = append(stmts, "DELETE FROM "+filesTable+" WHERE path IN (SELECT path FROM _forget)", "DROP TABLE _forget")
	for _, s := range stmts {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, s := range spans {
		s.t.markChanged(s.min, s.max)
	}
	return nil
}

// TablesLine describes the tables in a line, such as "Table alb_logs: 12
// rows" or "Tables alb_logs (12 rows), cloudfront_logs (3 rows)".
func TablesLine(st LoadStats) string {
	switch len(st.Tables) {
	case 0:
		return "No log tables"
	case 1:
		return fmt.Sprintf("Table %s: %d rows", st.Tables[0].Table, st.Tables[0].Rows)
	}
	parts := make([]string, len(st.Tables))
	for i, t := range st.Tables {
		parts[i] = fmt.Sprintf("%s (%d rows)", t.Table, t.Rows)
	}
	return "Tables " + strings.Join(parts, ", ")
}
