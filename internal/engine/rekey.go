package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// Changing the key of an encrypted cache database: DuckDB can't change it in
// the file, so the database is copied into a new one, next to it, that has
// the new key, and what is in the two is compared before one takes the
// other's place. The old one is whole until then, so a copy that is cut
// short costs nothing but the time.

// RekeyExt ends the name of a copy with the new key that isn't finished.
const RekeyExt = ".rekey"

// A Rekeyer changes the key of cache databases.
type Rekeyer struct {
	// Old are the keys a database may have now, and New is the one it is to
	// have.
	Old []string
	New string
	// ExtensionDir and FetchExtension are Options'.
	ExtensionDir   string
	FetchExtension func(ctx context.Context, version, platform, name, dir string) (string, error)
}

// notesName is what a sealed file with EventsKey holds, as it is sealed for:
// "" for events and notes.
func notesName(file string) string {
	for _, name := range []string{silencesName, closingsName, blockedName} {
		if strings.HasSuffix(file, "."+name+".sealed") {
			return name
		}
	}
	return ""
}

// RekeyNotes gives the sealed file of events and notes, of silences, of
// closed findings or of a block list, called file in root the new key, and says which it had. One that isn't sealed at
// all is damaged, and stays as it is. With look nothing is written. c is for
// EventsKey's.
func RekeyNotes(root *os.Root, file string, c *sealed.Change, look bool) (sealed.State, error) {
	st, err := c.File(root, file, notesName(file), look)
	if errors.Is(err, sealed.ErrNotSealed) {
		return sealed.Unknown, nil
	}
	return st, err
}

// Prepare sees that DuckDB can write an encrypted database.
func (r *Rekeyer) Prepare(ctx context.Context) error {
	return r.engine("").prepareHTTPFS(ctx)
}

// engine is one that explains errors, and quotes none of the keys.
func (r *Rekeyer) engine(path string) *Engine {
	return &Engine{opts: Options{DBPath: path, EncryptionKey: r.New, ExtensionDir: r.ExtensionDir, FetchExtension: r.FetchExtension}}
}

func (r *Rekeyer) explain(path string, err error) error {
	if err == nil {
		return nil
	}
	m := err.Error()
	for _, k := range append([]string{r.New}, r.Old...) {
		m = strings.ReplaceAll(m, k, "[key]")
	}
	if m != err.Error() {
		err = errors.New(m)
	}
	return r.engine(path).openError(err)
}

// State is which of the keys the database at path has, and the key.
func (r *Rekeyer) State(ctx context.Context, path string) (sealed.State, error) {
	st, _, err := r.state(ctx, path)
	return st, err
}

func (r *Rekeyer) state(ctx context.Context, path string) (sealed.State, string, error) {
	db, err := r.open(ctx, "")
	if err != nil {
		return sealed.Unknown, "", err
	}
	defer db.Close()
	for i, k := range append([]string{r.New}, r.Old...) {
		_, err := db.ExecContext(ctx, attach(path, "was", k, "READ_ONLY"))
		switch {
		case err == nil && i == 0:
			return sealed.New, k, nil
		case err == nil:
			return sealed.Old, k, nil
		case strings.Contains(err.Error(), "is not encrypted"):
			return sealed.Unknown, "", fmt.Errorf("%s: %w", path, sealed.ErrNotSealed)
		case damaged(err):
			return sealed.Unknown, "", nil
		case !strings.Contains(err.Error(), "Wrong encryption key"):
			return sealed.Unknown, "", r.explain(path, err)
		}
	}
	return sealed.Unknown, "", nil
}

func attach(path, as, key, more string) string {
	s := "ATTACH " + alb.SQLString(path) + " AS " + as + " (ENCRYPTION_KEY " + alb.SQLString(key)
	if more != "" {
		s += ", " + more
	}
	return s + ")"
}

// open is an in-memory database with one connection, that can write
// encrypted ones, and spills to temp, encrypted.
func (r *Rekeyer) open(ctx context.Context, temp string) (*sql.DB, error) {
	c, err := duckdb.NewConnector("", nil)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	stmts := []string{"SET autoinstall_known_extensions = false", "LOAD httpfs", "SET GLOBAL temp_file_encryption = true"}
	if r.ExtensionDir != "" {
		stmts = append([]string{"SET extension_directory = " + alb.SQLString(r.ExtensionDir)}, stmts...)
	}
	if temp != "" {
		stmts = append(stmts, "SET GLOBAL temp_directory = "+alb.SQLString(temp))
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// Database gives the database at path the new key, and says which it had. No
// other program may have it open. It keeps the time it was last used.
func (r *Rekeyer) Database(ctx context.Context, path string) (sealed.State, error) {
	state, key, err := r.state(ctx, path)
	if err != nil || state != sealed.Old {
		return state, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return state, err
	}
	to := path + RekeyExt
	if err := removeRekey(to); err != nil { // an earlier try's
		return state, err
	}
	err = r.copy(ctx, path, key, to)
	if err == nil {
		err = os.RemoveAll(to + ".tmp")
	}
	if err == nil {
		err = os.Chmod(to, fi.Mode().Perm())
	}
	if err == nil {
		err = os.Chtimes(to, fi.ModTime(), fi.ModTime())
	}
	if err == nil {
		err = syncFile(to)
	}
	if err == nil {
		// The last thing that can go wrong: with an error, the database has
		// the key it had.
		err = os.Rename(to, path)
	}
	if err != nil {
		if rerr := removeRekey(to); rerr != nil {
			err = fmt.Errorf("%w (and %v)", err, rerr)
		}
	}
	return state, err
}

func removeRekey(to string) error {
	if err := removeDatabase(to); err != nil {
		return err
	}
	return os.RemoveAll(to + ".tmp")
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// copy makes the database to, with the new key, of the one at from, and sees
// that they hold the same.
func (r *Rekeyer) copy(ctx context.Context, from, key, to string) error {
	db, err := r.open(ctx, to+".tmp")
	if err != nil {
		return r.explain(from, err)
	}
	closed := false
	defer func() {
		if !closed {
			db.Close()
		}
	}()
	run := func(path string, stmts ...string) error {
		for _, s := range stmts {
			if _, err := db.ExecContext(ctx, s); err != nil {
				return r.explain(path, err)
			}
		}
		return nil
	}
	// The checkpoint puts what is in the write-ahead log into the file, so
	// that there is none to be left behind.
	if err := run(from, attach(from, "was", key, ""), "CHECKPOINT was"); err != nil {
		return err
	}
	if err := run(to, attach(to, "now", r.New, ""), "COPY FROM DATABASE was TO now", "CHECKPOINT now"); err != nil {
		return err
	}
	if err := same(ctx, db); err != nil {
		return err
	}
	if err := run(from, "DETACH was"); err != nil {
		return err
	}
	if err := run(to, "DETACH now"); err != nil {
		return err
	}
	closed = true
	if err := db.Close(); err != nil {
		return err
	}
	for _, p := range append(databaseFiles(from)[1:], databaseFiles(to)[1:]...) {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s is still there: the database wasn't closed properly", p)
		}
	}
	return nil
}

// same is an error unless the databases was and now have the same tables,
// with as many rows, views, macros and the rest.
func same(ctx context.Context, db *sql.DB) error {
	list := func(name string) ([]string, error) {
		rows, err := db.QueryContext(ctx, strings.ReplaceAll(`
			SELECT 'schema ' || schema_name FROM duckdb_schemas() WHERE database_name = '{db}' AND NOT internal
			UNION ALL SELECT concat_ws(' ', 'table', schema_name, table_name, comment, replace(sql, '{db}.', '')) FROM duckdb_tables() WHERE database_name = '{db}'
			UNION ALL SELECT concat_ws(' ', 'column', schema_name, table_name, column_index, column_name, comment, data_type, is_nullable, column_default) FROM duckdb_columns() WHERE database_name = '{db}' AND NOT internal
			UNION ALL SELECT concat_ws(' ', 'constraint', schema_name, table_name, constraint_type, constraint_text) FROM duckdb_constraints() WHERE database_name = '{db}'
			UNION ALL SELECT concat_ws(' ', 'index', schema_name, index_name, replace(sql, '{db}.', '')) FROM duckdb_indexes() WHERE database_name = '{db}'
			UNION ALL SELECT concat_ws(' ', 'view', schema_name, view_name, comment, replace(sql, '{db}.', '')) FROM duckdb_views() WHERE database_name = '{db}' AND NOT internal
			UNION ALL SELECT concat_ws(' ', 'macro', schema_name, function_name, parameters, macro_definition) FROM duckdb_functions() WHERE database_name = '{db}' AND NOT internal
			UNION ALL SELECT concat_ws(' ', 'sequence', schema_name, sequence_name, last_value) FROM duckdb_sequences() WHERE database_name = '{db}'
			UNION ALL SELECT concat_ws(' ', 'type', schema_name, type_name, logical_type) FROM duckdb_types() WHERE database_name = '{db}' AND NOT internal
			ORDER BY ALL`, "{db}", name))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, rows.Err()
	}
	was, err := list("was")
	if err != nil {
		return err
	}
	now, err := list("now")
	if err != nil {
		return err
	}
	if !slices.Equal(was, now) {
		return errors.New("the copy with the new key doesn't have all that the cache has")
	}
	rows, err := db.QueryContext(ctx, "SELECT schema_name, table_name FROM duckdb_tables() WHERE database_name = 'was' ORDER BY ALL")
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var s, t string
		if err := rows.Scan(&s, &t); err != nil {
			rows.Close()
			return err
		}
		names = append(names, alb.SQLIdent(s)+"."+alb.SQLIdent(t))
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, t := range names {
		var ok bool
		if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT a = b FROM
			(SELECT {'n': count(*), 'h': bit_xor(hash(t))} AS a FROM was.%[1]s t), (SELECT {'n': count(*), 'h': bit_xor(hash(t))} AS b FROM now.%[1]s t)`, t)).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("the copy with the new key doesn't have the same rows in %s as the cache", t)
		}
	}
	return nil
}
