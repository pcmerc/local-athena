// Package engine loads ALB access logs into DuckDB and runs SQL over them.
package engine

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/duckdb/duckdb-go/v2/mapping"

	"github.com/pcmerc/local-athena/internal/alb"
)

// ErrCancelled is returned by a query stopped with Cancel.
var ErrCancelled = errors.New("query cancelled")

// ErrNoLogs means the source holds no ALB log files.
var ErrNoLogs = errors.New("no ALB log files (*.log.gz or *.log) found")

const (
	filesTable = "_local_athena_files"
	metaTable  = "_local_athena_meta"
	// Bump when the stored table layout changes in a way the column hash misses.
	layoutVersion = "1"
)

// Options configure an Engine.
type Options struct {
	// Source is a local directory (or single file) of ALB logs.
	Source string
	// SourceLabel replaces Source at the start of each source_file value,
	// e.g. "s3://bucket/prefix" for files synced from S3. Default: Source.
	SourceLabel string
	// Table is the name of the parsed table. Default "alb_logs".
	Table string
	// DBPath is the DuckDB file that caches parsed rows. "" keeps everything
	// in memory, so every start re-reads every file.
	DBPath string
	// Lazy maps the files as views and parses them on every query instead
	// of importing them. Implies an in-memory database.
	Lazy bool
	// Rebuild drops cached rows and imports every file again.
	Rebuild bool
	// Dates limits which files are read, by their YYYY/MM/DD folders.
	Dates DateRange
	// Threads and MemoryLimit tune DuckDB; zero values keep its defaults.
	Threads     int
	MemoryLimit string
	// NamePrefix keeps only files whose path under Source starts with it
	// (slash-separated), e.g. the "2026/12/1" of s3://b/.../2026/12/1.
	NamePrefix string
	// Refresh, if set, runs at the start of every Load (an S3 sync, say).
	Refresh func(context.Context) error
	// Progress, if set, is told how an import is going.
	Progress func(LoadProgress)
}

// LoadProgress reports import progress.
type LoadProgress struct {
	FilesDone, FilesTotal int
	BytesDone, BytesTotal int64
}

// LoadStats describe the data after a load.
type LoadStats struct {
	FilesTotal     int     `json:"files"`
	FilesLoadedNow int     `json:"files_loaded_now"`
	FilesRemoved   int     `json:"files_removed"`
	Rows           int64   `json:"rows"`
	UnparsedRows   int64   `json:"unparsed_rows"`
	Seconds        float64 `json:"load_seconds"`
	MinTime        any     `json:"min_time"`
	MaxTime        any     `json:"max_time"`
	Rebuilt        string  `json:"rebuilt,omitempty"`
	// Files that could not be read (empty, corrupt or truncated gzip, ...).
	// Skipped lists at most the first 20; FilesSkipped counts them all.
	FilesSkipped int           `json:"files_skipped,omitempty"`
	Skipped      []SkippedFile `json:"skipped,omitempty"`
}

// Engine owns the DuckDB database.
type Engine struct {
	opts        Options
	db          *sql.DB
	sourceRoot  string // absolute, slash-separated directory
	errorsTable string
	version     string
	macros      []string

	loadMu  sync.Mutex
	statsMu sync.RWMutex
	stats   LoadStats

	runMu   sync.Mutex
	running map[string]*runningQuery
}

type runningQuery struct {
	sql     string
	started time.Time
	cancel  context.CancelFunc
	native  mapping.Connection
	hasConn bool
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Open creates an Engine. Call Load before querying.
func Open(opts Options) (*Engine, error) {
	if opts.Table == "" {
		opts.Table = "alb_logs"
	}
	if !identRe.MatchString(opts.Table) {
		return nil, fmt.Errorf("table name must be a plain identifier: %q", opts.Table)
	}
	src, err := filepath.Abs(opts.Source)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	opts.Source = src
	root := src
	if !st.IsDir() {
		root = filepath.Dir(src)
	}
	if opts.SourceLabel == "" {
		opts.SourceLabel = filepath.ToSlash(root)
	}
	opts.SourceLabel = strings.TrimSuffix(opts.SourceLabel, "/")
	if opts.Lazy {
		opts.DBPath = ""
	}

	e := &Engine{
		opts:        opts,
		sourceRoot:  strings.TrimSuffix(filepath.ToSlash(root), "/"),
		errorsTable: opts.Table + "_unparsed",
		running:     map[string]*runningQuery{},
	}
	if err := e.findMissingMacros(); err != nil {
		return nil, err
	}

	dsn := ""
	if opts.DBPath != "" {
		if err := os.MkdirAll(filepath.Dir(opts.DBPath), 0o755); err != nil {
			return nil, err
		}
		dsn = opts.DBPath
	}
	q := url.Values{}
	if opts.Threads > 0 {
		q.Set("threads", fmt.Sprint(opts.Threads))
	}
	if opts.MemoryLimit != "" {
		q.Set("memory_limit", opts.MemoryLimit)
	}
	if len(q) > 0 {
		dsn += "?" + q.Encode()
	}
	conn, err := duckdb.NewConnector(dsn, e.initConn)
	if err != nil {
		if strings.Contains(err.Error(), "lock") {
			return nil, fmt.Errorf("%w\n\nAnother local-athena (or DuckDB) process has %s open. Close it, or pass --db with another path or --no-cache", err, opts.DBPath)
		}
		return nil, err
	}
	e.db = sql.OpenDB(conn)
	if err := e.db.QueryRow("SELECT version()").Scan(&e.version); err != nil {
		e.db.Close()
		return nil, err
	}
	return e, nil
}

// findMissingMacros decides which Athena functions need a macro, using a
// throwaway in-memory database of the same DuckDB version.
func (e *Engine) findMissingMacros() error {
	c, err := duckdb.NewConnector("", nil)
	if err != nil {
		return err
	}
	db := sql.OpenDB(c)
	defer db.Close()
	rows, err := db.Query("SELECT DISTINCT function_name FROM duckdb_functions() WHERE internal")
	if err != nil {
		return err
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		have[n] = true
	}
	for name := range AthenaMacros {
		if !have[name] {
			e.macros = append(e.macros, name)
		}
	}
	sort.Strings(e.macros)
	return rows.Err()
}

// initConn runs on every new DuckDB connection.
func (e *Engine) initConn(ex driver.ExecerContext) error {
	ctx := context.Background()
	// ALB times are UTC; show TIMESTAMPTZ values in UTC too.
	_, _ = ex.ExecContext(ctx, "SET TimeZone = 'UTC'", nil)
	for _, name := range e.macros {
		// A failure (say, the json extension missing offline) only loses that macro.
		_, _ = ex.ExecContext(ctx, "CREATE OR REPLACE TEMP MACRO "+name+AthenaMacros[name], nil)
	}
	return nil
}

// Close releases the database.
func (e *Engine) Close() error {
	e.runMu.Lock()
	for _, r := range e.running {
		r.cancel()
	}
	e.runMu.Unlock()
	return e.db.Close()
}

// DB exposes the database for tests and tools.
func (e *Engine) DB() *sql.DB { return e.db }

// Table returns the parsed table's name.
func (e *Engine) Table() string { return e.opts.Table }

// ErrorsTable returns the name of the table of lines that did not parse.
func (e *Engine) ErrorsTable() string { return e.errorsTable }

// Stats returns the most recent load statistics.
func (e *Engine) Stats() LoadStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.stats
}

// sourceFor maps a local file path to its source_file value.
func (e *Engine) sourceFor(local string) string {
	p := filepath.ToSlash(local)
	return e.opts.SourceLabel + strings.TrimPrefix(p, e.sourceRoot)
}

// sourceExpr is the SQL for source_file. It must agree with sourceFor, which
// finds the rows of a changed file: both use forward slashes, so on Windows
// the backslashes DuckDB reports in filename are turned around.
func (e *Engine) sourceExpr() string {
	name := "filename"
	if runtime.GOOS == "windows" {
		name = `replace(filename, '\', '/')`
	}
	if e.opts.SourceLabel == e.sourceRoot {
		return name
	}
	return fmt.Sprintf("concat(%s, substr(%s, %d))",
		alb.SQLString(e.opts.SourceLabel), name, utf8.RuneCountInString(e.sourceRoot)+1)
}

func linesRelation(files []string, encoding, compression string) string {
	q := make([]string, len(files))
	for i, f := range files {
		q[i] = alb.SQLString(f)
	}
	// One VARCHAR column per line: a delimiter and quote that never occur in
	// ALB logs, so DuckDB hands over each raw line for the regex to parse.
	return "read_csv([" + strings.Join(q, ", ") + "], columns = {'line': 'VARCHAR'}, header = false," +
		" delim = '\x1f', quote = '', escape = '', auto_detect = false," +
		" filename = true, strict_mode = false, null_padding = true," +
		" max_line_size = 16777216, compression = " + alb.SQLString(compression) + ", encoding = " + alb.SQLString(encoding) + ")"
}

func layoutHash() string {
	h := fnv.New64a()
	io.WriteString(h, layoutVersion+alb.Regex+alb.RegexEscaped)
	for _, c := range alb.Columns {
		io.WriteString(h, c.Name+"\x00"+c.Expr+"\x00")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Load imports (or, when Lazy, maps) every log file under the source. With
// a database file, only files not imported before are read, so running it
// again after `aws s3 sync` picks up just the new logs.
func (e *Engine) Load(ctx context.Context) (LoadStats, error) {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	started := time.Now()

	if e.opts.Refresh != nil {
		if err := e.opts.Refresh(ctx); err != nil {
			return LoadStats{}, err
		}
	}
	files, err := FindLogFiles(e.opts.Source, e.opts.Dates)
	if err != nil {
		return LoadStats{}, err
	}
	if e.opts.NamePrefix != "" {
		kept := files[:0]
		for _, f := range files {
			if strings.HasPrefix(strings.TrimPrefix(filepath.ToSlash(f), e.sourceRoot+"/"), e.opts.NamePrefix) {
				kept = append(kept, f)
			}
		}
		files = kept
	}
	stats := LoadStats{FilesTotal: len(files)}
	if len(files) == 0 && (e.opts.Lazy || e.opts.DBPath == "") {
		return stats, fmt.Errorf("%w under %s", ErrNoLogs, e.opts.Source)
	}

	var minT, maxT sql.NullTime
	if e.opts.Lazy {
		// The views read every file on each query, so the count below
		// finds any file DuckDB cannot read. Leave such files out of the
		// views and try again.
		for {
			viewStats := LoadStats{FilesTotal: stats.FilesTotal, FilesSkipped: stats.FilesSkipped, Skipped: stats.Skipped}
			if err := e.createViews(ctx, files, &viewStats); err != nil {
				return stats, err
			}
			err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*), min(time), max(time) FROM %s", e.opts.Table)).
				Scan(&viewStats.Rows, &minT, &maxT)
			if err == nil {
				stats = viewStats
				break
			}
			bad, ok := fileInError(err, files)
			if !ok || fatalImportError(ctx, err) {
				return stats, err
			}
			var comp string
			if st, err := os.Stat(bad); err == nil {
				comp, _ = sniff(bad, st.Size())
			}
			stats.skip(bad, skipReason(bad, comp, err))
			files = slices.DeleteFunc(files, func(f string) bool { return f == bad })
		}
	} else {
		if err := e.loadTables(ctx, files, &stats); err != nil {
			return stats, err
		}
		row := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*), min(time), max(time) FROM %s", e.opts.Table))
		if err := row.Scan(&stats.Rows, &minT, &maxT); err != nil {
			return stats, err
		}
	}
	if minT.Valid {
		stats.MinTime = FormatTime(minT.Time, "TIMESTAMP")
		stats.MaxTime = FormatTime(maxT.Time, "TIMESTAMP")
	}
	if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+e.errorsTable).Scan(&stats.UnparsedRows); err != nil {
		return stats, err
	}
	stats.Seconds = time.Since(started).Seconds()
	e.statsMu.Lock()
	e.stats = stats
	e.statsMu.Unlock()
	if len(files) == 0 {
		return stats, fmt.Errorf("%w under %s", ErrNoLogs, e.opts.Source)
	}
	return stats, nil
}

func (e *Engine) createViews(ctx context.Context, files []string, stats *LoadStats) error {
	// One read_csv per compression, so a mislabelled file still reads.
	groups := map[string][]string{}
	var order []string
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
		case comp == compEmpty:
			continue
		}
		if groups[comp] == nil {
			order = append(order, comp)
		}
		groups[comp] = append(groups[comp], p)
	}
	rel := "(SELECT NULL::VARCHAR AS line, NULL::VARCHAR AS filename WHERE false)"
	if len(order) > 0 {
		parts := make([]string, len(order))
		for i, comp := range order {
			parts[i] = "SELECT line, filename FROM " + linesRelation(groups[comp], "utf-8", comp)
		}
		rel = "(" + strings.Join(parts, " UNION ALL ") + ")"
	}
	src := e.sourceExpr()
	for _, s := range []string{
		fmt.Sprintf("CREATE OR REPLACE VIEW %s AS %s", e.opts.Table, alb.ParseSelectSQL(rel, src)),
		fmt.Sprintf("CREATE OR REPLACE VIEW %s AS %s", e.errorsTable, alb.UnparsedSelectSQL(rel, src)),
	} {
		if _, err := e.db.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	stats.FilesLoadedNow = len(files)
	return nil
}

type fileInfo struct {
	path  string
	size  int64
	mtime int64
}

func (e *Engine) exec(ctx context.Context, stmts ...string) error {
	for _, s := range stmts {
		if _, err := e.db.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) loadTables(ctx context.Context, files []string, stats *LoadStats) error {
	empty := "(SELECT NULL::VARCHAR AS line, NULL::VARCHAR AS filename WHERE false)"
	if err := e.exec(ctx, "CREATE TABLE IF NOT EXISTS "+metaTable+" (key VARCHAR PRIMARY KEY, value VARCHAR)"); err != nil {
		return err
	}
	var stored string
	_ = e.db.QueryRowContext(ctx, "SELECT value FROM "+metaTable+" WHERE key = 'layout'").Scan(&stored)
	want := layoutHash()
	var tableExists bool
	_ = e.db.QueryRowContext(ctx, "SELECT count(*) > 0 FROM information_schema.tables WHERE table_name = ?", e.opts.Table).Scan(&tableExists)
	switch {
	case e.opts.Rebuild:
		stats.Rebuilt = "requested with --rebuild"
	case tableExists && stored != want:
		stats.Rebuilt = "the cached table was built by a different version of local-athena"
	}
	if stats.Rebuilt != "" {
		if err := e.exec(ctx,
			"DROP TABLE IF EXISTS "+e.opts.Table,
			"DROP TABLE IF EXISTS "+e.errorsTable,
			"DROP TABLE IF EXISTS "+filesTable,
		); err != nil {
			return fmt.Errorf("dropping cached tables: %w", err)
		}
	}
	if err := e.exec(ctx,
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s AS %s", e.opts.Table, alb.ParseSelectSQL(empty, "filename")),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s AS %s", e.errorsTable, alb.UnparsedSelectSQL(empty, "filename")),
		"CREATE TABLE IF NOT EXISTS "+filesTable+" (path VARCHAR PRIMARY KEY, size BIGINT, mtime BIGINT, loaded_at TIMESTAMP)",
		"INSERT OR REPLACE INTO "+metaTable+" VALUES ('layout', "+alb.SQLString(want)+")",
	); err != nil {
		return err
	}

	seen := map[string]fileInfo{}
	rows, err := e.db.QueryContext(ctx, "SELECT path, size, mtime FROM "+filesTable)
	if err != nil {
		return err
	}
	for rows.Next() {
		var f fileInfo
		if err := rows.Scan(&f.path, &f.size, &f.mtime); err != nil {
			rows.Close()
			return err
		}
		seen[f.path] = f
	}
	rows.Close()

	present := map[string]bool{}
	var todo, stale []fileInfo
	for _, p := range files {
		present[p] = true
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		f := fileInfo{p, st.Size(), st.ModTime().UnixNano()}
		prev, ok := seen[p]
		switch {
		case !ok:
			todo = append(todo, f)
		case prev.size != f.size || prev.mtime != f.mtime:
			// Changed since the last import (rare for S3 logs): import it again.
			stale = append(stale, f)
			todo = append(todo, f)
		}
	}
	// Files that are gone, or now outside --since/--until, leave the table too,
	// so the table always matches what is on disk.
	for p, f := range seen {
		if !present[p] {
			stale = append(stale, f)
			stats.FilesRemoved++
		}
	}
	if len(stale) > 0 {
		if err := e.forget(ctx, stale); err != nil {
			return err
		}
	}

	stats.FilesLoadedNow = len(todo)
	var total int64
	for _, f := range todo {
		total += f.size
	}
	prog := LoadProgress{FilesTotal: len(todo), BytesTotal: total}
	if e.opts.Progress != nil && len(todo) > 0 {
		e.opts.Progress(prog)
	}

	// Batches of ~64 MB (compressed) keep progress moving and memory flat.
	// Each batch holds files of one compression, sniffed from their first
	// bytes; empty files are recorded as imported with no rows.
	type pending struct {
		files []fileInfo
		bytes int64
	}
	batches := map[string]*pending{}
	var emptyFiles []fileInfo
	advance := func(files int, bytes int64) {
		prog.FilesDone += files
		prog.BytesDone += bytes
		if e.opts.Progress != nil {
			e.opts.Progress(prog)
		}
	}
	flush := func(comp string) error {
		b := batches[comp]
		if b == nil || len(b.files) == 0 {
			return nil
		}
		if err := e.importBatch(ctx, b.files, comp, stats); err != nil {
			return err
		}
		advance(len(b.files), b.bytes)
		b.files, b.bytes = nil, 0
		return nil
	}
	for _, f := range todo {
		comp, err := sniff(f.path, f.size)
		switch {
		case err != nil:
			stats.skip(f.path, err.Error())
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
	for _, comp := range []string{compGzip, compNone} {
		if err := flush(comp); err != nil {
			return err
		}
	}
	if err := e.recordEmpty(ctx, emptyFiles); err != nil {
		return err
	}
	stats.FilesLoadedNow -= stats.FilesSkipped
	if len(emptyFiles) > 0 {
		advance(len(emptyFiles), 0)
	}
	return nil
}

func isEncodingError(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "invalid unicode") || strings.Contains(m, "not utf-8")
}

// importFiles parses files into the tables in one transaction.
func (e *Engine) importFiles(ctx context.Context, batch []fileInfo, encoding, compression string) error {
	paths := make([]string, len(batch))
	for i, f := range batch {
		paths[i] = f.path
	}
	rel := linesRelation(paths, encoding, compression)
	src := e.sourceExpr()
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s %s", e.opts.Table, alb.ParseSelectSQL(rel, src))); err != nil {
		if len(batch) == 1 {
			return fmt.Errorf("importing %s: %w", batch[0].path, err)
		}
		return fmt.Errorf("importing %d files starting with %s: %w", len(batch), batch[0].path, err)
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s %s", e.errorsTable, alb.UnparsedSelectSQL(rel, src))); err != nil {
		return err
	}
	for _, f := range batch {
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+filesTable+" VALUES (?, ?, ?, now()::TIMESTAMP)", f.path, f.size, f.mtime); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// forget deletes the rows of files that changed or disappeared.
func (e *Engine) forget(ctx context.Context, files []fileInfo) error {
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "CREATE OR REPLACE TEMP TABLE _forget (path VARCHAR, source VARCHAR)"); err != nil {
		return err
	}
	for _, f := range files {
		if _, err := tx.ExecContext(ctx, "INSERT INTO _forget VALUES (?, ?)", f.path, e.sourceFor(f.path)); err != nil {
			return err
		}
	}
	for _, s := range []string{
		"DELETE FROM " + e.opts.Table + " WHERE source_file IN (SELECT source FROM _forget)",
		"DELETE FROM " + e.errorsTable + " WHERE source_file IN (SELECT source FROM _forget)",
		"DELETE FROM " + filesTable + " WHERE path IN (SELECT path FROM _forget)",
		"DROP TABLE _forget",
	} {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- metadata -----------------------------------------------------------

// ColumnInfo describes one column.
type ColumnInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Doc  string `json:"doc"`
}

// TableInfo describes one table or view.
type TableInfo struct {
	Name    string       `json:"name"`
	Kind    string       `json:"kind"`
	Columns []ColumnInfo `json:"columns"`
}

// Schema lists the user-visible tables and views, the log table first.
func (e *Engine) Schema(ctx context.Context) ([]TableInfo, error) {
	rows, err := e.db.QueryContext(ctx, `
		SELECT t.table_name, t.table_type, c.column_name, c.data_type
		FROM information_schema.tables t
		JOIN information_schema.columns c USING (table_catalog, table_schema, table_name)
		WHERE t.table_name NOT LIKE '\_local\_athena%' ESCAPE '\'
		  AND t.table_schema NOT IN ('information_schema', 'pg_catalog')
		ORDER BY (t.table_name <> ?), (t.table_name <> ?), t.table_name, c.ordinal_position`,
		e.opts.Table, e.errorsTable)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TableInfo
	for rows.Next() {
		var name, ttype, col, typ string
		if err := rows.Scan(&name, &ttype, &col, &typ); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].Name != name {
			kind := "table"
			if strings.Contains(strings.ToUpper(ttype), "VIEW") {
				kind = "view"
			}
			out = append(out, TableInfo{Name: name, Kind: kind})
		}
		doc := ""
		if name == e.opts.Table || name == e.errorsTable {
			doc = alb.ColumnDocs[col]
		}
		t := &out[len(out)-1]
		t.Columns = append(t.Columns, ColumnInfo{col, typ, doc})
	}
	return out, rows.Err()
}

// Info summarises the engine for the UI.
type Info struct {
	Source        string    `json:"source"`
	Table         string    `json:"table"`
	ErrorsTable   string    `json:"errors_table"`
	DBPath        string    `json:"db_path"`
	Lazy          bool      `json:"lazy"`
	DuckDBVersion string    `json:"duckdb_version"`
	Samples       []Sample  `json:"samples"`
	Functions     []string  `json:"functions"`
	Stats         LoadStats `json:"stats"`
}

func (e *Engine) Info() Info {
	return Info{
		Source:        e.opts.SourceLabel,
		Table:         e.opts.Table,
		ErrorsTable:   e.errorsTable,
		DBPath:        e.opts.DBPath,
		Lazy:          e.opts.Lazy,
		DuckDBVersion: e.version,
		Samples:       Samples(e.opts.Table, e.errorsTable),
		Functions:     e.macros,
		Stats:         e.Stats(),
	}
}

// ---- queries ------------------------------------------------------------

// Result is a query's output.
type Result struct {
	QueryID   string   `json:"query_id"`
	Columns   []string `json:"columns"`
	Types     []string `json:"types"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated"`
	Limit     int      `json:"limit"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// NewQueryID returns a random id for Query and Cancel.
func NewQueryID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CleanSQL trims whitespace and trailing semicolons.
func CleanSQL(s string) string {
	s = strings.TrimSpace(s)
	for strings.HasSuffix(s, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	}
	return s
}

// run executes sql on its own connection and hands the rows to fn.
func (e *Engine) run(ctx context.Context, query, id string, fn func(*sql.Rows) error) error {
	query = CleanSQL(query)
	if query == "" {
		return errors.New("query is empty")
	}
	if id == "" {
		id = NewQueryID()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	rq := &runningQuery{sql: query, started: time.Now(), cancel: cancel}
	// Borrow the native handle so Progress can ask DuckDB how far along the
	// query is from another goroutine. The connection is ours until conn.Close.
	_ = conn.Raw(func(dc any) error {
		return duckdb.WithNativeConnection(dc.(driver.Conn), func(c mapping.Connection) error {
			rq.native, rq.hasConn = c, true
			return nil
		})
	})
	e.runMu.Lock()
	e.running[id] = rq
	e.runMu.Unlock()
	defer func() {
		e.runMu.Lock()
		delete(e.running, id)
		e.runMu.Unlock()
	}()

	rows, err := conn.QueryContext(ctx, query)
	if err == nil {
		err = fn(rows)
		if cerr := rows.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil && ctx.Err() != nil {
		return ErrCancelled
	}
	return err
}

// Query runs sql and returns up to limit rows.
func (e *Engine) Query(ctx context.Context, query string, limit int, id string) (*Result, error) {
	if id == "" {
		id = NewQueryID()
	}
	if limit <= 0 {
		limit = 1000
	}
	res := &Result{QueryID: id, Limit: limit, Rows: [][]any{}}
	started := time.Now()
	err := e.run(ctx, query, id, func(rows *sql.Rows) error {
		cols, err := rows.ColumnTypes()
		if err != nil {
			return err
		}
		res.Columns = make([]string, len(cols))
		res.Types = make([]string, len(cols))
		for i, c := range cols {
			res.Columns[i] = c.Name()
			res.Types[i] = c.DatabaseTypeName()
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if len(res.Rows) == limit {
				res.Truncated = true
				break
			}
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			row := make([]any, len(cols))
			for i, v := range vals {
				row[i] = JSONValue(v, res.Types[i])
			}
			res.Rows = append(res.Rows, row)
		}
		return rows.Err()
	})
	res.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		return nil, err
	}
	return res, nil
}

// RowFunc receives each row; Header is called first. Row gets the raw
// scanned values (format them with TextValue or JSONValue); the slice is
// reused between calls.
type RowFunc struct {
	Header func(cols, types []string) error
	Row    func(vals []any) error
}

// ErrStop, returned from a RowFunc, ends a Stream early without error.
var ErrStop = errors.New("stop")

// Stream runs sql and passes every row to fn.
func (e *Engine) Stream(ctx context.Context, query, id string, fn RowFunc) error {
	return e.run(ctx, query, id, func(rows *sql.Rows) error {
		cols, err := rows.ColumnTypes()
		if err != nil {
			return err
		}
		names := make([]string, len(cols))
		types := make([]string, len(cols))
		for i, c := range cols {
			names[i], types[i] = c.Name(), c.DatabaseTypeName()
		}
		if fn.Header != nil {
			if err := fn.Header(names, types); err != nil {
				return err
			}
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			if err := fn.Row(vals); err != nil {
				if errors.Is(err, ErrStop) {
					return nil
				}
				return err
			}
		}
		return rows.Err()
	})
}

// ExportCSV runs sql and writes every row to w as CSV, header first.
func (e *Engine) ExportCSV(ctx context.Context, query, id string, w io.Writer) error {
	cw := csv.NewWriter(w)
	n := 0
	var types []string
	var out []string
	err := e.Stream(ctx, query, id, RowFunc{
		Header: func(cols, t []string) error {
			types, out = t, make([]string, len(cols))
			return cw.Write(cols)
		},
		Row: func(vals []any) error {
			for i, v := range vals {
				out[i] = TextValue(v, types[i])
			}
			if err := cw.Write(out); err != nil {
				return err
			}
			if n++; n%10000 == 0 {
				cw.Flush()
			}
			return cw.Error()
		},
	})
	cw.Flush()
	if err != nil {
		return err
	}
	return cw.Error()
}

// Progress describes a running query.
type Progress struct {
	QueryID   string   `json:"query_id"`
	Done      bool     `json:"done"`
	Percent   *float64 `json:"percent"`
	ElapsedMS int64    `json:"elapsed_ms"`
}

// Progress reports how far along a running query is.
func (e *Engine) Progress(id string) Progress {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	rq, ok := e.running[id]
	if !ok {
		return Progress{QueryID: id, Done: true}
	}
	p := Progress{QueryID: id, ElapsedMS: time.Since(rq.started).Milliseconds()}
	if rq.hasConn {
		qp := mapping.QueryProgress(rq.native)
		pct, _, _ := mapping.QueryProgressTypeMembers(&qp)
		if pct >= 0 {
			p.Percent = &pct
		}
	}
	return p
}

// Cancel stops a running query; it reports whether one was found.
func (e *Engine) Cancel(id string) bool {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	rq, ok := e.running[id]
	if ok {
		rq.cancel()
	}
	return ok
}
