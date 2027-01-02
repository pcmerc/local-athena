package engine

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Hiding paths (Options.Hide): the paths the rules name are masked in the
// SELECT that reads the log files, so the tables, and what is made from
// them, never hold one. A change of the rules takes reading the logs again:
//
//   - at the start, a cache made with other rules is deleted and made anew;
//   - while running, the tables are dropped and filled again, and what the
//     database file still holds of the old ones is written over (a DROP
//     leaves the text in the file, in blocks marked free).
//
// The cache says which rules it was made with (hideKey), so a run that has
// no rules can't take one over unnoticed and add paths to it.

const (
	// hideKey is where the rules' signature is kept in metaTable.
	hideKey = "hide"
	// hideRedo is its value while a change is being made: a run that finds
	// it starts anew.
	hideRedo = "redo"
	// hideOthers goes before the signature in a cache that also has tables
	// local-athena didn't make, which it leaves alone: they may have been
	// made from logs with the paths in.
	hideOthers = "others:"
	// hideCodes, in metaTable, tells which codes hidden records have
	// (hidepaths.Codes), and hideCodesOld is there when rows that can't be
	// read again have others.
	hideCodes, hideCodesOld = "hide_codes", "hide_codes_old"
	// hideFill is the table that is written over the old text, and
	// hideFillMeta the one whose comments are written over what the
	// database's metadata had of it.
	hideFill, hideFillMeta = "_local_athena_fill", "_local_athena_fill_meta"
	// hideCleared, in metaTable, is how the file was last cleared of old
	// text: hideClearedAll by scrub as it is now. Earlier versions left the
	// metadata as it was, so such a cache is cleared once more.
	hideCleared, hideClearedAll = "hide_cleared", "2"
)

// hideState is an Engine's part of hiding paths. Load's, but for rules
// and others.
type hideState struct {
	hide atomic.Pointer[hidepaths.Rules]
	// others are the tables, views and macros in the cache that local-athena
	// didn't make, and that were there when the rules changed.
	others atomic.Pointer[[]string]
	// hideDrop: the tables were made with other rules. hideScrub: the
	// database file may still hold their text.
	hideDrop, hideScrub bool
	// tries are the rules of the previews that are running, by ID.
	tries sync.Map
	// hideNew: the cache was deleted and made anew for other rules, which
	// the first load is to say.
	hideNew bool
}

// ErrHidden is for a request that can't be sent again, as its path is
// hidden.
var ErrHidden = errors.New("this request's path is hidden (--hide-paths), so there is no telling what was asked for")

// errAddressesHidden is for what needs to know an address, not its label.
var errAddressesHidden = errors.New("the addresses in these logs are hidden (--hide-paths), so no list can be looked up for them")

// HidePaths is the rules in use; nothing is hidden unless they are Active.
func (e *Engine) HidePaths() *hidepaths.Rules { return e.hide.Load() }

// HideFile is the file the rules come from; nil when paths are not to be
// hidden (--hide-paths off).
func (e *Engine) HideFile() *hidepaths.File {
	if e.opts.HideOff {
		return nil
	}
	return e.opts.Hide
}

// HideRebuilt is LoadStats.Rebuilt for a cache made anew because other
// paths are hidden now.
const HideRebuilt = "the paths to hide changed"

// layout is a format's Layout with what is hidden.
func (e *Engine) layout(f *logformat.Format) string { return e.layoutOf(f, true) }

// layoutOf is that, and with marked false what it was before requests for
// watched records were marked (watchedCol).
func (e *Engine) layoutOf(f *logformat.Format, marked bool) string {
	l := f.Layout()
	if made := madeCols[f.Name]; made != nil {
		h := sha256.Sum256([]byte(withMade(f, "", false)))
		l += "+" + hex.EncodeToString(h[:8])
	}
	if marked && hasRecords(f, e.hide.Load()) {
		l += watchedLayout
	}
	if sig := e.hide.Load().Signature(); sig != "" {
		l += "+" + sig
	}
	return l
}

// madeCols are the columns made of a format's others, by its name: what takes
// long to work out and every query asks for. They are made of what is stored,
// so of text in which what the rules hide is masked already.
var madeCols = map[string]map[string]string{}

// withMade is sql, which reads rows of f, with those columns filled in. once
// is for filling a table: the other columns are worked out first then. DuckDB
// puts what a column is read from in place of it otherwise, as often as the
// columns made of it name it, which is right for a view, of which a query may
// want a few rows.
func withMade(f *logformat.Format, sql string, once bool) string {
	made := madeCols[f.Name]
	if made == nil {
		return sql
	}
	var with []string
	for _, name := range slices.Sorted(maps.Keys(made)) {
		with = append(with, made[name]+" AS "+name)
	}
	cte, from := "", "("+sql+")"
	if once {
		cte, from = "WITH made_of AS MATERIALIZED ("+sql+") ", "made_of"
	}
	return cte + "SELECT * REPLACE (" + strings.Join(with, ", ") + ") FROM " + from
}

// hideSQL is the SQL that reads a format's lines, and the ones it can't
// read, with what the rules hide masked.
func (e *Engine) hideSQL(f *logformat.Format, parse, unparsed string, once bool) (string, string) {
	if !e.hide.Load().Active() {
		return withMade(f, parse, once), unparsed
	}
	return withMade(f, hideParsed(f, parse, e.hide.Load(), false), once), hideUnparsed(unparsed)
}

// recordCol is the column with the code of a request's hidden record.
const recordCol = "hidden_record"

const recordDoc = "For a request whose path is hidden (--hide-paths): a scrambled code, 0 to 1023, for which path it was, to count a client's different ones by. " +
	"Each client and UTC day has codes of its own, and many paths share each. NULL when the path is shown"

// hasRecords is whether f's table has recordCol under the rules r.
func hasRecords(f *logformat.Format, r *hidepaths.Rules) bool {
	return r.Records() && f.Dash != nil && len(hideSpecs[f.Name].urls) > 0
}

// tableSQL is a SELECT with a format's columns and no rows.
func (e *Engine) tableSQL(f *logformat.Format) string {
	s := f.ParseSQL(emptyLines, "filename")
	if hasRecords(f, e.hide.Load()) {
		s = "SELECT *, CAST(NULL AS SMALLINT) AS " + recordCol + ", CAST(NULL AS SMALLINT) AS " + watchedCol + " FROM (" + s + ")"
	}
	return s
}

// hideRules is the rules the file has now, with the key for the labels
// addresses read as, and for the codes hidden paths are counted by. Without
// one the addresses read as {hidden}, and there are no codes; err says why.
func (e *Engine) hideRules() (r *hidepaths.Rules, err error) {
	if e.opts.Hide == nil || e.opts.HideOff {
		return nil, nil
	}
	if r = e.opts.Hide.Rules(); e.opts.Ear != nil {
		r = r.WithEar(e.opts.Ear)
	}
	switch {
	case !r.Addresses() && (!r.Paths() || e.opts.HideKey == nil):
		return r, nil
	case e.opts.HideKey == nil:
		return r, errors.New("there is no key to make the labels of addresses with")
	}
	k, err := e.opts.HideKey()
	if err != nil {
		what := "the labels of addresses"
		if !r.Addresses() {
			what = "the codes different hidden paths are counted by"
		}
		return r, fmt.Errorf("%s: %w", what, err)
	}
	code := func(client, day, record string) int { return k.RecordCode(client, day, record, hidepaths.Codes) }
	return r.WithLabels(k.StoredLabel, k.KeyID()).WithRecords(code, k.KeyID()), nil
}

// geoDB and ranges are what is known of addresses: nil while the logs'
// own aren't kept, as nothing can be looked up by a label.
func (e *Engine) geoDB() *geoip.DB {
	if e.hide.Load().Addresses() {
		return nil
	}
	return e.opts.GeoIP
}

func (e *Engine) ranges() *ipranges.Set {
	if e.hide.Load().Addresses() {
		return nil
	}
	return e.opts.IPRanges
}

// noAddresses is err, unless it says a GeoIP database is missing when it is
// the addresses that are.
func (e *Engine) noAddresses(err error) error {
	if errors.Is(err, ErrNoGeoIP) && e.hide.Load().Addresses() {
		return errAddressesHidden
	}
	return err
}

func (e *Engine) hideError(err error) error {
	r := e.hide.Load()
	if !r.Active() {
		return err
	}
	return &hiddenError{r.Error(err.Error()), err}
}

type hiddenError struct {
	msg string
	err error
}

func (e *hiddenError) Error() string { return e.msg }
func (e *hiddenError) Unwrap() error { return e.err }

// hidingSQL says whether SQL from the page has to be kept from the log
// files, or why none can run.
func (e *Engine) hidingSQL() (bool, error) {
	if !e.hide.Load().Active() {
		return false, nil
	}
	if o := e.others.Load(); o != nil && len(*o) > 0 {
		return true, &notAllowed{fmt.Sprintf("SQL is off in the page: the cache also has %s, made in it before paths were hidden, which may have paths in it. "+
			"Drop it in the terminal (local-athena … -e 'DROP …') and start again", strings.Join(*o, ", "))}
	}
	return true, nil
}

// ---------------------------------------------------------------- functions

// hideFunc is a function (row, value) for a kind of column, or with row
// set the one for a whole request.
type hideFunc struct {
	e    *Engine
	args int
	fn   func(r *hidepaths.Rules, v []string) string
}

func (f hideFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	in := make([]duckdb.TypeInfo, f.args)
	for i := range in {
		in[i] = t
	}
	return duckdb.ScalarFuncConfig{InputTypeInfos: in, ResultTypeInfo: t}
}

func (f hideFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		var s [4]string
		for i, x := range v {
			s[i], _ = x.(string)
		}
		r := f.e.hide.Load()
		if strings.HasPrefix(s[0], tryRow) { // a preview's (hidepreview.go)
			if r, s[0] = f.e.tried(s[0]); r == nil {
				return nil, errPreviewOver
			}
		}
		return f.fn(r, s[:len(v)]), nil
	}}
}

func (e *Engine) registerHide(ctx context.Context) error {
	r, err := e.hideRules()
	if err != nil && r.Addresses() {
		return err // without codes, all that is lost is a count
	}
	e.hide.Store(r)
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	fns := map[string]hideFunc{
		"_hide_row":    {e, 3, func(r *hidepaths.Rules, v []string) string { return r.Row(v[0], v[1], v[2]) }},
		"_hide_try":    {e, 4, func(_ *hidepaths.Rules, v []string) string { return e.tryRow(v[0], v[1], v[2], v[3]) }},
		"_hide_field":  {e, 3, func(r *hidepaths.Rules, v []string) string { return r.Field(v[0], v[1], v[2]) }},
		"_hide_find":   {e, 3, findUDF},
		"_hide_header": {e, 3, func(r *hidepaths.Rules, v []string) string { return r.Header(v[0], v[1], v[2]) }},
	}
	for kind, name := range kindFuncs {
		fns["_hide_"+name] = hideFunc{e, 2, func(r *hidepaths.Rules, v []string) string { return r.Value(kind, v[0], v[1]) }}
	}
	for name, fn := range fns {
		if err := duckdb.RegisterScalarUDF(c, name, fn); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := duckdb.RegisterScalarUDF(c, "_hide_record", recordFunc{e}); err != nil {
		return fmt.Errorf("_hide_record: %w", err)
	}
	if err := duckdb.RegisterScalarUDF(c, watchedFn, watchedFunc{e}); err != nil {
		return fmt.Errorf("%s: %w", watchedFn, err)
	}
	return nil
}

// recordFunc is _hide_record(client, day, url, query, and those two as
// shown): the code of a request's hidden record, NULL when it is shown.
type recordFunc struct{ e *Engine }

func (recordFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_SMALLINT)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t, t, t, t, t, t}, ResultTypeInfo: out, SpecialNullHandling: true}
}

func (f recordFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		var s [6]string
		for i, x := range v {
			s[i], _ = x.(string)
		}
		n, ok := f.e.hide.Load().RecordCode(s[0], s[1], s[2], s[3], s[4], s[5])
		if !ok {
			return nil, nil
		}
		return int16(n), nil
	}}
}

// notHidden is SQL for whether the path in col is shown whole.
func (e *Engine) notHidden(col string) string {
	if !e.hide.Load().Active() {
		return "true"
	}
	return "NOT contains(coalesce(CAST(" + col + " AS VARCHAR), ''), " + logformat.SQLString(hidepaths.Hidden) + ")"
}

// cantResend says whether a logged request is hidden, or its rest (its
// path and query, as they would be sent) has something hidden in it.
func (e *Engine) cantResend(method, url, rest string) bool {
	r := e.hide.Load()
	return r.Active() && (strings.Contains(rest, hidepaths.Hidden) || r.Hides(method, url))
}

// ---------------------------------------------------------------- the cache

// openHiding opens an engine, on a new cache where the one there was made
// with other rules.
func openHiding(opts Options) (*Engine, error) {
	e, err := openEngine(opts)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	fresh, err := e.hideFresh(ctx)
	if err != nil {
		e.db.Close()
		return nil, err
	}
	if !fresh {
		return e, nil
	}
	// What --keep cut isn't fetched again.
	kept := map[string]string{}
	for _, k := range []string{keepNewestKey, keepCutKey, keepSizeKey, keepSizeCutKey} {
		if v := e.meta(ctx, k); v != "" {
			kept[k] = v
		}
	}
	db := e.opts.DBPath
	if err := e.db.Close(); err != nil {
		return nil, err
	}
	if err := removeDatabase(db); err != nil {
		return nil, fmt.Errorf("the paths to hide changed, and the cache with the old ones can't be deleted: %w", err)
	}
	if e, err = openEngine(opts); err != nil {
		return nil, err
	}
	e.hideNew = true
	err = e.noteHidden(ctx)
	for k, v := range kept {
		if err == nil {
			err = e.setMeta(ctx, k, v)
		}
	}
	if err != nil {
		e.db.Close()
		return nil, err
	}
	return e, nil
}

const createMeta = "CREATE TABLE IF NOT EXISTS " + metaTable + " (key VARCHAR PRIMARY KEY, value VARCHAR)"

func (e *Engine) meta(ctx context.Context, key string) string {
	var v string
	_ = e.db.QueryRowContext(ctx, "SELECT value FROM "+metaTable+" WHERE key = ?", key).Scan(&v)
	return v
}

func (e *Engine) setMeta(ctx context.Context, key, value string) error {
	_, err := e.db.ExecContext(ctx, "INSERT OR REPLACE INTO "+metaTable+" VALUES (?, ?)", key, value)
	return err
}

// noteHidden writes down which rules the tables are, or will be, made with.
func (e *Engine) noteHidden(ctx context.Context) error {
	if err := e.exec(ctx, createMeta); err != nil {
		return err
	}
	sig := e.hide.Load().Signature()
	if sig == "" {
		return e.exec(ctx, "DELETE FROM "+metaTable+" WHERE key IN ('"+hideKey+"', '"+hideCleared+"')")
	}
	if err := e.setMeta(ctx, hideCleared, hideClearedAll); err != nil {
		return err
	}
	if err := e.setMeta(ctx, hideCodes, e.hide.Load().Codes()); err != nil {
		return err
	}
	if o := e.others.Load(); o != nil && len(*o) > 0 {
		sig = hideOthers + sig
	}
	return e.setMeta(ctx, hideKey, sig)
}

// hideFresh compares the rules the cache was made with to this run's, and
// says whether to start with a new cache.
func (e *Engine) hideFresh(ctx context.Context) (bool, error) {
	if e.opts.DBPath == "" {
		return false, nil
	}
	sig := e.hide.Load().Signature()
	made := ""
	if e.tableExists(ctx, e.db, metaTable) {
		made = e.meta(ctx, hideKey)
	}
	if made == "" && sig == "" {
		return false, nil
	}
	if sig == "" && !e.opts.HideOff {
		where := "there is no file of paths to hide now"
		if e.opts.Hide != nil {
			where = e.opts.Hide.Path() + " has no patterns now"
		}
		return false, fmt.Errorf("the cache %s was made with paths hidden, and %s: pass --hide-paths FILE with the patterns, or --hide-paths off to show every path from now on", e.opts.DBPath, where)
	}
	ours, others, err := e.cacheTables(ctx)
	if err != nil {
		return false, err
	}
	same := made == sig || made == hideOthers+sig && len(others) > 0
	if same {
		// An earlier version, which knows no rules, makes the tables it
		// finds its own.
		var n int
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+metaTable+" WHERE (key = 'layout' OR key LIKE 'layout:%') AND NOT ends_with(value, ?)", "+"+sig).Scan(&n); err != nil {
			return false, err
		}
		same = n == 0
	}
	switch {
	case same:
		if made != sig {
			e.setOthers(others)
		}
		if sig != "" && e.meta(ctx, hideCleared) != hideClearedAll {
			e.hideScrub = true
		}
		return false, nil
	case len(ours) == 0 && made == "":
		// Nothing was read into it yet.
		e.setOthers(others)
		return false, e.noteHidden(ctx)
	case len(others) > 0 || e.anyGone(ctx):
		e.hideDrop, e.hideScrub = true, true
		return false, nil
	}
	return true, nil
}

func (e *Engine) setOthers(others []string) {
	if e.hide.Load().Active() {
		e.others.Store(&others)
	} else {
		e.others.Store(nil)
	}
}

// cacheTables lists the log tables in the database, and the tables, views
// and macros local-athena didn't make.
func (e *Engine) cacheTables(ctx context.Context) (ours, others []string, err error) {
	names := map[string]bool{}
	for _, f := range logformat.All {
		names[f.Table], names[f.Table+"_unparsed"] = true, true
	}
	if t := e.opts.Table; t != "" {
		names[t], names[t+"_unparsed"] = true, true
	}
	rows, err := e.db.QueryContext(ctx, `
		SELECT 'table', table_name FROM duckdb_tables() WHERE NOT internal AND NOT temporary
		UNION ALL SELECT 'view', view_name FROM duckdb_views() WHERE NOT internal AND NOT temporary
		UNION ALL SELECT DISTINCT 'macro', function_name FROM duckdb_functions()
		  WHERE NOT internal AND function_type IN ('macro', 'table_macro') AND database_name NOT IN ('system', 'temp')
		ORDER BY ALL`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, name string
		if err := rows.Scan(&kind, &name); err != nil {
			return nil, nil, err
		}
		switch {
		case kind == "table" && (names[name] || strings.HasPrefix(name, "_local_athena_")):
			if name != metaTable && name != filesTable {
				ours = append(ours, name)
			}
		case kind == "view" && (name == eventsViewName || e.opts.Lazy && names[name]):
		default:
			others = append(others, name)
		}
	}
	return ours, others, rows.Err()
}

// checkHide reads the rules again, at the start of a Load.
func (e *Engine) checkHide(stats *LoadStats) {
	if !e.hideScrub {
		e.db.SetConnMaxLifetime(0) // no limit, after closeConns
	}
	if e.hideNew {
		e.hideNew, stats.Rebuilt = false, HideRebuilt
	}
	if e.opts.Hide == nil || e.opts.HideOff {
		return
	}
	if err := e.opts.Hide.Reload(); err != nil {
		stats.HideProblem = err.Error()
	}
	old := e.hide.Load()
	now, err := e.hideRules()
	if err != nil && stats.HideProblem == "" {
		stats.HideProblem = err.Error()
	}
	e.hide.Store(now)
	if old.Signature() == now.Signature() {
		return
	}
	e.hideAlerts(now)
	e.hideDrop = !e.opts.Lazy
}

// dropShown drops the tables that were made with other rules, before
// anything that takes long: until they are filled again, there is nothing
// to see in them.
func (e *Engine) dropShown(ctx context.Context, stats *LoadStats) error {
	if !e.hideDrop {
		return nil
	}
	// What is being read of these tables now isn't written to the new ones.
	e.record.write.Lock()
	defer e.record.write.Unlock()
	defer func() { e.record.epoch++ }()
	e.record.forget()
	ours, others, err := e.cacheTables(ctx)
	if err != nil {
		return err
	}
	if err := e.exec(ctx, createMeta); err != nil {
		return err
	}
	if err := e.setMeta(ctx, hideKey, hideRedo); err != nil {
		return err
	}
	for _, t := range e.tablesNow() {
		e.setRollup(t.name, false, false)
	}
	gone, err := e.goneFiles(ctx)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		// What was deleted can't be read again: its rows are masked.
		if err := e.carryHidden(ctx, gone); err != nil {
			return err
		}
		// They keep the codes of their records, which were made otherwise.
		was, now := e.meta(ctx, hideCodes), e.hide.Load().Codes()
		if now != "" && was != now && (was != "" || e.hide.Load().Addresses()) {
			if err := e.setMeta(ctx, hideCodesOld, "1"); err != nil {
				return err
			}
		}
		stats.MaskedFiles = len(gone)
	} else {
		for _, name := range ours {
			if err := e.exec(ctx, "DROP TABLE IF EXISTS "+alb.SQLIdent(name)); err != nil {
				return fmt.Errorf("dropping the tables with the paths that are hidden now: %w", err)
			}
		}
		if err := e.exec(ctx,
			"DROP TABLE IF EXISTS "+filesTable,
			"DELETE FROM "+metaTable+" WHERE key LIKE 'layout%' OR key LIKE 'rollup:%'"); err != nil {
			return err
		}
	}
	e.closeConns()
	e.setOthers(others)
	for _, t := range e.tablesNow() {
		if err := e.createTables(ctx, t); err != nil {
			return err
		}
	}
	if err := e.createRecord(ctx); err != nil {
		return err
	}
	e.hideDrop, e.hideScrub = false, e.opts.DBPath != ""
	stats.Rebuilt = HideRebuilt
	return nil
}

// closeConns closes the connections nobody is using, with the temporary
// tables they have, and has the others closed when they are done with: every
// connection's time is up, until checkHide finds that none can be left.
func (e *Engine) closeConns() {
	e.db.SetConnMaxLifetime(1)
	e.db.SetMaxIdleConns(0)
	e.db.SetMaxIdleConns(2) // database/sql's default
}

// finishHide clears the old text from the database file once the tables
// are filled again, and notes that it holds nothing that is hidden.
func (e *Engine) finishHide(ctx context.Context, stats *LoadStats) {
	if !e.hideScrub {
		return
	}
	err := e.scrub(ctx)
	if err == nil {
		err = e.noteHidden(ctx)
	}
	e.hideScrub = err != nil
	if err != nil && stats.HideProblem == "" {
		stats.HideProblem = "the cache file may still hold paths that are hidden now; clearing it goes on at the next refresh or start (" + err.Error() + ")"
	}
}

// scrubFor bounds how long clearing waits for queries that hold on to the
// old tables. Shorter in tests.
var scrubFor = 15 * time.Second

// scrub writes over the free blocks of the database file, and the free parts
// of the blocks its metadata is in: that has the start of each column's
// lowest and highest values.
func (e *Engine) scrub(ctx context.Context) error {
	if err := e.checkpoint(ctx); err != nil {
		return err
	}
	defer func() {
		_ = e.exec(context.WithoutCancel(ctx), "DROP TABLE IF EXISTS "+hideFill, "DROP TABLE IF EXISTS "+hideFillMeta, "CHECKPOINT")
	}()
	if err := e.fillMetadata(ctx); err != nil {
		return err
	}
	for range 6 {
		var size, free int64
		if err := e.db.QueryRowContext(ctx, "SELECT block_size, free_blocks FROM pragma_database_size() WHERE database_name = current_database()").Scan(&size, &free); err != nil {
			return err
		}
		if free == 0 {
			return nil
		}
		// Random, which doesn't compress: 64 bytes a row.
		if err := e.exec(ctx,
			"CREATE TABLE IF NOT EXISTS "+hideFill+" (a UUID, b UUID, c UUID, d UUID)",
			fmt.Sprintf("INSERT INTO %s SELECT uuid(), uuid(), uuid(), uuid() FROM range(%d)", hideFill, (free*size+63)/64)); err != nil {
			return err
		}
		if err := e.checkpoint(ctx); err != nil {
			return err
		}
	}
	return errors.New("other work kept freeing parts of it")
}

// fillMetadata writes over the free parts of the metadata's blocks. DuckDB
// uses those up before it adds a block, and writes a comment as it is.
func (e *Engine) fillMetadata(ctx context.Context) error {
	const parts = 64 // of a block
	var size, free int64
	if err := e.db.QueryRowContext(ctx, `SELECT any_value(block_size), (SELECT coalesce(sum(free_blocks), 0)::BIGINT FROM pragma_metadata_info())
		FROM pragma_database_size() WHERE database_name = current_database()`).Scan(&size, &free); err != nil {
		return err
	}
	if free == 0 {
		return nil
	}
	const most = 1 << 20 // a comment's length
	need := (free + 2) * (size / parts)
	n := (need + most - 1) / most
	cols := make([]string, n)
	for i := range cols {
		cols[i] = fmt.Sprintf("c%d INTEGER", i)
	}
	if err := e.exec(ctx, "DROP TABLE IF EXISTS "+hideFillMeta, "CREATE TABLE "+hideFillMeta+" ("+strings.Join(cols, ", ")+")"); err != nil {
		return err
	}
	for i := range n {
		if err := e.exec(ctx, fmt.Sprintf("COMMENT ON COLUMN %s.c%d IS '%s'", hideFillMeta, i, strings.Repeat("x", int(min(need-i*most, most))))); err != nil {
			return err
		}
	}
	return e.checkpoint(ctx)
}

// checkpoint writes the database's changes to its file, once no query is
// reading what they replaced.
func (e *Engine) checkpoint(ctx context.Context) error {
	stop := time.Now().Add(scrubFor)
	for {
		_, err := e.db.ExecContext(ctx, "CHECKPOINT")
		if err == nil || !strings.Contains(err.Error(), "CHECKPOINT") || time.Now().After(stop) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// hideAlerts masks what the alerts said so far.
func (e *Engine) hideAlerts(r *hidepaths.Rules) {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	hide := func(s *string) { *s = r.Value(hidepaths.Text, "", *s) }
	said := func(s *string) { *s = r.Value(hidepaths.Said, "", *s) }
	list := func(l []string) []string {
		l = slices.Clone(l)
		for i := range l {
			said(&l[i])
		}
		return l
	}
	for _, ep := range e.alertHistory {
		hide(&ep.Value)
		hide(&ep.Peak)
		ep.Causes = list(ep.Causes)
	}
	for _, st := range e.alertState {
		hide(&st.value)
		hide(&st.detail)
		hide(&st.err)
		st.causes = list(st.causes)
		for k := range st.seen {
			if r.Value(hidepaths.Said, "", k) != k {
				delete(st.seen, k)
			}
		}
	}
}
