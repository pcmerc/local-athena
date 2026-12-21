package engine

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/alb"
)

// ExportOptions control ExportParquet.
type ExportOptions struct {
	// Dir gets a folder per table, plus <table>.athena.sql. It is made
	// (0700) if missing. It must be a local folder.
	Dir string
	// Tables limits the export to these tables. Default: every log table.
	Tables []string
	// Compression is snappy (the default, which everything reads), zstd,
	// gzip or none.
	Compression string
	// Overwrite replaces a table exported to Dir before. Without it, a table
	// folder that is already there stops the export before anything is
	// written.
	Overwrite bool
	// Progress, if set, is told about each table as it starts.
	Progress func(table string, rows int64)
	// Redact writes a redacted copy (see exportredact.go), with the key
	// Options.Redactor holds.
	Redact bool
}

// ExportedTable is one table ExportParquet wrote.
type ExportedTable struct {
	Table string `json:"table"`
	Dir   string `json:"dir"`
	Rows  int64  `json:"rows"`
	Days  int    `json:"days"`
	Files int    `json:"files"`
	Bytes int64  `json:"bytes"`
	// DDL is the file with Athena's CREATE TABLE for it, or "" when a
	// column has no Athena type (DDLNote says which).
	DDL     string `json:"ddl,omitempty"`
	DDLNote string `json:"ddl_note,omitempty"`
}

// The codecs, by the names --compression takes. Only these words reach SQL.
var exportCodecs = map[string]string{"": "snappy", "snappy": "snappy", "zstd": "zstd", "gzip": "gzip", "none": "uncompressed"}

// ExportCodecs are the --compression values.
var ExportCodecs = []string{"snappy", "zstd", "gzip", "none"}

// ExportParquet writes each log table as Parquet files, one folder per day
// (Hive style: <table>/day=2026-12-15/data_0.parquet), which Athena, Spark,
// pandas and DuckDB read as they are. A table is written to a hidden folder
// first and swapped in once every row is checked to be there, so a failed or
// cancelled export leaves what was there before.
func (e *Engine) ExportParquet(ctx context.Context, o ExportOptions) ([]ExportedTable, error) {
	codec, ok := exportCodecs[strings.ToLower(strings.TrimSpace(o.Compression))]
	if !ok {
		return nil, fmt.Errorf("unknown compression %q; choose from %s", o.Compression, strings.Join(ExportCodecs, ", "))
	}
	if strings.TrimSpace(o.Dir) == "" {
		return nil, errors.New("say where to write the Parquet files")
	}
	if strings.Contains(o.Dir, "://") {
		return nil, errors.New("the export goes to a folder on this machine; upload it afterwards (say, with aws s3 sync)")
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	// Inside the logs folder, the next run would read the export as logs.
	for _, s := range e.sources {
		if s.remote == nil && within(filepath.FromSlash(s.root), dir) {
			return nil, fmt.Errorf("%s is inside the logs folder %s, where the next run would read the export as more logs; pick a folder outside it", dir, s.label)
		}
	}
	var tables []*tableSet
	all := e.tablesNow()
	for _, want := range o.Tables {
		var found *tableSet
		for _, t := range all {
			if strings.EqualFold(t.name, strings.TrimSpace(want)) {
				found = t
			}
		}
		if found == nil {
			var names []string
			for _, t := range all {
				names = append(names, t.name)
			}
			return nil, fmt.Errorf("no table %q to export; the tables are %s", want, strings.Join(names, ", "))
		}
		tables = append(tables, found)
	}
	if len(o.Tables) == 0 {
		tables = all
	}
	if len(tables) == 0 {
		return nil, errors.New("there are no tables to export")
	}
	if o.Redact {
		if e.opts.Redactor == nil {
			return nil, ErrNoRedact
		}
		if err := e.registerRedact(ctx); err != nil {
			return nil, fmt.Errorf("redacting: %w", err)
		}
	}
	// Every refusal comes before any work.
	for _, t := range tables {
		if err := checkExportTarget(filepath.Join(dir, t.name), o.Overwrite); err != nil {
			return nil, err
		}
		if err := checkDDLTarget(filepath.Join(dir, t.name+".athena.sql"), o.Overwrite); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var out []ExportedTable
	for _, t := range tables {
		x, err := e.exportTable(ctx, t, dir, codec, o.Progress, o.Redact)
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				err = ErrCancelled
			}
			return out, fmt.Errorf("%s: %w", t.name, err)
		}
		out = append(out, x)
	}
	return out, nil
}

var dayDir = regexp.MustCompile(`^day=`)

// checkExportTarget refuses to replace anything but an earlier export: a
// folder of day=… folders holding only .parquet files.
func checkExportTarget(target string, overwrite bool) error {
	fi, err := os.Lstat(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !overwrite {
		return fmt.Errorf("%s is there already; --overwrite replaces it", target)
	}
	notOurs := fmt.Errorf("%s does not look like a local-athena export (only day=… folders of .parquet files), so --overwrite leaves it alone", target)
	if !fi.IsDir() {
		return notOurs
	}
	days, err := os.ReadDir(target)
	if err != nil {
		return err
	}
	for _, d := range days {
		if !d.IsDir() || !dayDir.MatchString(d.Name()) {
			return notOurs
		}
		files, err := os.ReadDir(filepath.Join(target, d.Name()))
		if err != nil {
			return err
		}
		for _, f := range files {
			if !f.Type().IsRegular() || !strings.HasSuffix(f.Name(), ".parquet") {
				return notOurs
			}
		}
	}
	return nil
}

func checkDDLTarget(path string, overwrite bool) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !overwrite:
		return fmt.Errorf("%s is there already; --overwrite replaces it", path)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a plain file, so --overwrite leaves it alone", path)
	}
	return nil
}

func randomSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (e *Engine) exportTable(ctx context.Context, t *tableSet, dir, codec string, progress func(string, int64), redacted bool) (ExportedTable, error) {
	x := ExportedTable{Table: t.name, Dir: filepath.Join(dir, t.name)}
	cols, err := e.columnTypes(ctx, t.name)
	if err != nil {
		return x, err
	}
	if _, ok := cols["day"]; !ok {
		return x, errors.New("the table has no day column to split the files by")
	}
	var minDay sql.NullTime
	if err := e.db.QueryRowContext(ctx, "SELECT count(*), min(day) FROM "+alb.SQLIdent(t.name)).Scan(&x.Rows, &minDay); err != nil {
		return x, err
	}
	if progress != nil {
		progress(t.name, x.Rows)
	}

	tmp, err := os.MkdirTemp(dir, "."+t.name+".export-")
	if err != nil {
		return x, err
	}
	done := false
	defer func() {
		if !done {
			os.RemoveAll(tmp)
		}
	}()
	sel := "*"
	_, hasSource := cols["source_file"]
	switch {
	case redacted:
		src := ""
		if hasSource {
			src = e.exportSourceExpr()
		}
		sel = redactedSelect(cols, src)
	case hasSource:
		sel = "* REPLACE (" + e.exportSourceExpr() + " AS source_file)"
	}
	q := fmt.Sprintf("COPY (SELECT %s FROM %s) TO %s (FORMAT parquet, PARTITION_BY (day), COMPRESSION %s)",
		sel, alb.SQLIdent(t.name), alb.SQLString(tmp), codec)
	if _, err := e.db.ExecContext(ctx, q); err != nil {
		return x, err
	}

	// Check what was written: the files, and that they hold every row.
	var files []string
	days := map[string]bool{}
	err = filepath.WalkDir(tmp, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, alb.SQLPath(p))
		x.Bytes += fi.Size()
		days[filepath.Base(filepath.Dir(p))] = true
		return nil
	})
	if err != nil {
		return x, err
	}
	x.Files, x.Days = len(files), len(days)
	if x.Rows > 0 {
		var n int64
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM read_parquet(["+strings.Join(files, ", ")+"])").Scan(&n); err != nil {
			return x, fmt.Errorf("reading the files back: %w", err)
		}
		if n != x.Rows {
			return x, fmt.Errorf("the files hold %d rows, not the table's %d; nothing was replaced", n, x.Rows)
		}
	}

	// Swap it in, keeping the old export until the new one is in place.
	target := x.Dir
	if _, err := os.Lstat(target); err == nil {
		old := filepath.Join(dir, "."+t.name+".old-"+randomSuffix())
		if err := os.Rename(target, old); err != nil {
			return x, err
		}
		if err := os.Rename(tmp, target); err != nil {
			os.Rename(old, target)
			return x, err
		}
		os.RemoveAll(old)
	} else if err := os.Rename(tmp, target); err != nil {
		return x, err
	}
	done = true

	ddl, note := athenaDDL(t.name, cols, minDay)
	if ddl == "" {
		x.DDLNote = note
		return x, nil
	}
	x.DDL = filepath.Join(dir, t.name+".athena.sql")
	if err := writeFileAtomic(x.DDL, []byte(ddl), 0o644); err != nil {
		return x, err
	}
	return x, nil
}

// exportSourceExpr is source_file without this machine's folders: relative
// to the source folder (with several, to the source's short name), while
// files from S3 keep their s3:// URI.
func (e *Engine) exportSourceExpr() string {
	var whens []string
	several := len(e.origins()) > 1
	for _, s := range e.byRoot {
		if s.label != s.root {
			continue
		}
		prefix := s.label + "/"
		to := "''"
		if several {
			to = alb.SQLString(s.name + "/")
		}
		whens = append(whens, fmt.Sprintf("WHEN starts_with(source_file, %s) THEN concat(%s, substr(source_file, %d))",
			alb.SQLString(prefix), to, utf8.RuneCountInString(prefix)+1))
	}
	if len(whens) == 0 {
		return "source_file"
	}
	return "CASE " + strings.Join(whens, " ") + " ELSE source_file END"
}

type columnType struct {
	pos  int
	name string
	typ  string
}

// columnTypes is a table's columns by name, in order by pos.
func (e *Engine) columnTypes(ctx context.Context, table string) (map[string]columnType, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT column_name, data_type FROM information_schema.columns
		WHERE table_name = ? AND table_schema = 'main' AND table_catalog = current_database() ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]columnType{}
	for rows.Next() {
		var c columnType
		if err := rows.Scan(&c.name, &c.typ); err != nil {
			return nil, err
		}
		c.pos = len(out)
		out[c.name] = c
	}
	return out, rows.Err()
}

func writeFileAtomic(path string, b []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(perm)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// athenaDDL is a CREATE TABLE for Athena over the export, with partition
// projection so that new day= folders need no MSCK REPAIR TABLE. It is ""
// (and note says why) when a column has no Athena type.
func athenaDDL(table string, cols map[string]columnType, minDay sql.NullTime) (ddl, note string) {
	list := make([]columnType, 0, len(cols))
	for _, c := range cols {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].pos < list[j].pos })
	var b strings.Builder
	loc := "s3://YOUR-BUCKET/YOUR-PREFIX/" + table
	fmt.Fprintf(&b, `-- Athena table over the Parquet files local-athena exported from %[1]s.
--
-- 1. Upload the folder: aws s3 sync %[1]s %[2]s/
-- 2. Replace s3://YOUR-BUCKET/YOUR-PREFIX below (twice) with where it went.
-- 3. Run this in the Athena query editor.
--
-- Partition projection finds the day= folders by itself, new ones included,
-- so there is no MSCK REPAIR TABLE to run. Filter on day to read less:
--   SELECT ... FROM %[1]s_parquet WHERE day >= '2026-12-01'
CREATE EXTERNAL TABLE IF NOT EXISTS %[1]s_parquet (
`, table, loc)
	first := true
	for _, c := range list {
		if c.name == "day" {
			continue
		}
		if !hiveName.MatchString(c.name) {
			return "", fmt.Sprintf("the column %q has a name Athena does not take", c.name)
		}
		at, ok := athenaType(c.typ)
		if !ok {
			return "", fmt.Sprintf("the column %s is %s, which has no Athena type", c.name, c.typ)
		}
		if !first {
			b.WriteString(",\n")
		}
		first = false
		fmt.Fprintf(&b, "  `%s` %s", c.name, at)
	}
	start := time.Now().UTC().Format("2006-01-02")
	if minDay.Valid {
		start = minDay.Time.UTC().Format("2006-01-02")
	}
	fmt.Fprintf(&b, `
)
PARTITIONED BY (`+"`day`"+` string)
STORED AS PARQUET
LOCATION '%[1]s/'
TBLPROPERTIES (
  'projection.enabled' = 'true',
  'projection.day.type' = 'date',
  'projection.day.format' = 'yyyy-MM-dd',
  'projection.day.range' = '%[2]s,NOW',
  'projection.day.interval' = '1',
  'projection.day.interval.unit' = 'DAYS',
  'storage.location.template' = '%[1]s/day=${day}/'
);
`, loc, start)
	return b.String(), ""
}

var hiveName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var athenaScalars = map[string]string{
	"VARCHAR": "string", "JSON": "string", "UUID": "string",
	"BIGINT": "bigint", "INTEGER": "int", "SMALLINT": "smallint", "TINYINT": "tinyint",
	"DOUBLE": "double", "FLOAT": "float", "BOOLEAN": "boolean",
	"DATE": "date", "TIMESTAMP": "timestamp", "BLOB": "binary",
}

// athenaType turns a DuckDB type, as information_schema spells it, into a
// Hive one: VARCHAR is string, X[] is array<x>, STRUCT(a X) is struct<a:x>.
func athenaType(t string) (string, bool) {
	p := typeParser{s: t}
	out, ok := p.parse()
	p.space()
	return out, ok && p.i == len(p.s)
}

type typeParser struct {
	s string
	i int
}

func (p *typeParser) space() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func (p *typeParser) eat(tok string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.i:], tok) {
		p.i += len(tok)
		return true
	}
	return false
}

// name reads a bare or double-quoted name.
func (p *typeParser) name() (string, bool) {
	p.space()
	if p.eat(`"`) {
		var b strings.Builder
		for p.i < len(p.s) {
			if p.s[p.i] == '"' {
				if p.i+1 < len(p.s) && p.s[p.i+1] == '"' {
					b.WriteByte('"')
					p.i += 2
					continue
				}
				p.i++
				return b.String(), true
			}
			b.WriteByte(p.s[p.i])
			p.i++
		}
		return "", false
	}
	start := p.i
	for p.i < len(p.s) && (p.s[p.i] == '_' || p.s[p.i] >= 'a' && p.s[p.i] <= 'z' || p.s[p.i] >= 'A' && p.s[p.i] <= 'Z' || p.s[p.i] >= '0' && p.s[p.i] <= '9') {
		p.i++
	}
	return p.s[start:p.i], p.i > start
}

func (p *typeParser) parse() (string, bool) {
	word, ok := p.name()
	if !ok {
		return "", false
	}
	var out string
	switch strings.ToUpper(word) {
	case "STRUCT":
		if !p.eat("(") {
			return "", false
		}
		var fields []string
		for {
			n, ok := p.name()
			if !ok || !hiveName.MatchString(n) {
				return "", false
			}
			ft, ok := p.parse()
			if !ok {
				return "", false
			}
			fields = append(fields, n+":"+ft)
			if p.eat(")") {
				break
			}
			if !p.eat(",") {
				return "", false
			}
		}
		out = "struct<" + strings.Join(fields, ",") + ">"
	case "MAP":
		if !p.eat("(") {
			return "", false
		}
		k, ok := p.parse()
		if !ok || !p.eat(",") {
			return "", false
		}
		v, ok := p.parse()
		if !ok || !p.eat(")") {
			return "", false
		}
		out = "map<" + k + "," + v + ">"
	case "DECIMAL":
		var prec, scale int
		p.space()
		if _, err := fmt.Sscanf(p.s[p.i:], "(%d,%d)", &prec, &scale); err != nil {
			return "", false
		}
		p.i += strings.IndexByte(p.s[p.i:], ')') + 1
		out = fmt.Sprintf("decimal(%d,%d)", prec, scale)
	default:
		s, ok := athenaScalars[strings.ToUpper(word)]
		if !ok {
			return "", false
		}
		// A word after it (TIMESTAMP WITH TIME ZONE) is a type Athena has
		// no column type for.
		p.space()
		if p.i < len(p.s) && !strings.ContainsRune("[,)", rune(p.s[p.i])) {
			return "", false
		}
		out = s
	}
	for p.eat("[]") {
		out = "array<" + out + ">"
	}
	return out, true
}
