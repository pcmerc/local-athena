package engine

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/filelock"
)

// An encrypted cache (Options.EncryptionKey) is DuckDB's own encryption:
// the database file and its write-ahead log are AES-GCM encrypted with a
// key derived from the one given, and so are the temporary files a large
// query spills to (temp_file_encryption, with a key of their own that
// never leaves memory). The engine opens an in-memory database and
// attaches the cache file to it with the key, as "cache", which every
// connection then uses: so the tables, the files table and the summaries
// all live in the encrypted file, and nothing else changes.
//
// DuckDB built in can read an encrypted file but not write one: writing
// needs the crypto library its httpfs extension brings. prepareHTTPFS
// sees that httpfs is installed, downloading it if need be; DuckDB checks
// its signature whenever it is loaded.

// cacheCatalog is what the encrypted cache is attached as.
const cacheCatalog = "cache"

// hasRemote reports whether any source is read in place.
func (e *Engine) hasRemote() bool {
	for _, s := range e.sources {
		if s.remote != nil {
			return true
		}
	}
	return false
}

// needsHTTPFS reports whether the engine loads httpfs.
func (e *Engine) needsHTTPFS() bool { return e.opts.EncryptionKey != "" || e.hasRemote() }

// ErrNoHTTPFS is wrapped by Open's error when httpfs is not installed and
// can't be downloaded.
var ErrNoHTTPFS = errors.New("DuckDB's httpfs extension is not installed")

// prepareHTTPFS makes sure httpfs loads, installing it if need be, in a
// throwaway database of the same DuckDB.
func (e *Engine) prepareHTTPFS(ctx context.Context) error {
	c, err := duckdb.NewConnector("", nil)
	if err != nil {
		return err
	}
	db := sql.OpenDB(c)
	defer db.Close()
	db.SetMaxOpenConns(1)
	if dir := e.opts.ExtensionDir; dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, "SET extension_directory = "+alb.SQLString(dir)); err != nil {
			return err
		}
	}
	// Never fetched by DuckDB itself, over plain HTTP.
	if _, err := db.ExecContext(ctx, "SET autoinstall_known_extensions = false"); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "LOAD httpfs"); err == nil {
		return nil
	}
	dir := e.opts.ExtensionDir
	if dir == "" {
		return e.installHTTPFS(ctx, db)
	}
	// Two that start at once would both install it, and Windows doesn't let
	// the second replace what the first has loaded. So it waits, and then
	// finds it there.
	err = filelock.Hold(filepath.Join(dir, installLock), installWait, func() error { return e.installHTTPFS(ctx, db) })
	if errors.Is(err, filelock.ErrHeld) {
		return fmt.Errorf("%w: another local-athena has been installing it in %s for minutes", ErrNoHTTPFS, dir)
	}
	return err
}

// installLock is the file in ExtensionDir that whoever installs there has
// locked, for less than installWait: a download is given up before that.
const (
	installLock = ".installing"
	installWait = 6 * time.Minute
)

// installHTTPFS downloads httpfs and installs it with db, unless it is there
// by now.
func (e *Engine) installHTTPFS(ctx context.Context, db *sql.DB) error {
	_, loadErr := db.ExecContext(ctx, "LOAD httpfs")
	if loadErr == nil {
		return nil
	}
	why := "an encrypted cache needs it to write"
	if e.opts.EncryptionKey == "" {
		why = "reading S3 in place needs it"
	}
	if e.opts.FetchExtension == nil {
		return fmt.Errorf("%w, and %s: %v", ErrNoHTTPFS, why, loadErr)
	}
	var version, platform string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA platform").Scan(&platform); err != nil {
		return err
	}
	dir := e.opts.ExtensionDir
	if dir == "" {
		dir = os.TempDir()
	}
	file, err := e.opts.FetchExtension(ctx, version, platform, "httpfs", dir)
	if err != nil {
		return fmt.Errorf("%w (%s): %v", ErrNoHTTPFS, why, err)
	}
	defer func() {
		os.Remove(file)
		os.Remove(filepath.Dir(file)) // its download folder; only if empty
	}()
	if _, err := db.ExecContext(ctx, "INSTALL "+alb.SQLString(file)); err != nil {
		return fmt.Errorf("installing DuckDB's httpfs extension: %w", err)
	}
	if _, err := db.ExecContext(ctx, "LOAD httpfs"); err != nil {
		// The signature check, say: a file changed on the way.
		return fmt.Errorf("DuckDB would not load the httpfs extension it was given: %w", err)
	}
	return nil
}

// attachEncrypted runs first on every connection. The first one loads
// httpfs and, with a key, turns on encrypted temporary files and attaches
// the cache; every connection then uses it. A failure there fails every
// connection after it, with the same error.
func (e *Engine) attachEncrypted(ctx context.Context, ex driver.ExecerContext) error {
	if !e.needsHTTPFS() {
		return nil
	}
	e.encOnce.Do(func() { e.encErr = e.firstConn(ctx, ex) })
	if e.encErr != nil {
		return e.encErr
	}
	if e.opts.EncryptionKey != "" && e.opts.DBPath != "" {
		if _, err := ex.ExecContext(ctx, "USE "+cacheCatalog, nil); err != nil {
			return e.openError(err)
		}
	}
	return nil
}

func (e *Engine) firstConn(ctx context.Context, ex driver.ExecerContext) error {
	var stmts []string
	if dir := e.opts.ExtensionDir; dir != "" {
		stmts = append(stmts, "SET GLOBAL extension_directory = "+alb.SQLString(dir))
	}
	stmts = append(stmts, "SET GLOBAL autoinstall_known_extensions = false", "LOAD httpfs")
	if key := e.opts.EncryptionKey; key != "" {
		temp := e.opts.TempDir
		if e.opts.DBPath != "" {
			temp = e.opts.DBPath + ".tmp" // where DuckDB puts a file database's
		}
		if temp != "" {
			stmts = append(stmts, "SET GLOBAL temp_directory = "+alb.SQLString(temp))
		}
		stmts = append(stmts, "SET GLOBAL temp_file_encryption = true")
		if e.opts.DBPath != "" {
			stmts = append(stmts, "ATTACH IF NOT EXISTS "+alb.SQLString(e.opts.DBPath)+" AS "+cacheCatalog+
				" (ENCRYPTION_KEY "+alb.SQLString(key)+")")
		}
	}
	for _, s := range stmts {
		if _, err := ex.ExecContext(ctx, s, nil); err != nil {
			return e.openError(err)
		}
	}
	return nil
}

// ErrOtherKey is wrapped by Open's error for a cache that has another key.
var ErrOtherKey = errors.New("encrypted with another key")

// openError explains the errors opening a cache gives, and never quotes
// the key.
func (e *Engine) openError(err error) error {
	if errors.As(err, &inUseError{}) {
		return err // explained already
	}
	m := err.Error()
	if k := e.opts.EncryptionKey; k != "" && strings.Contains(m, k) {
		err = errors.New(strings.ReplaceAll(m, k, "[key]"))
	}
	p := e.opts.DBPath
	switch {
	case strings.Contains(m, "Wrong encryption key"):
		return fmt.Errorf("the cache %s was %w: give the key it was made with, or delete the file (and %s.wal) to build it again", p, ErrOtherKey, filepath.Base(p))
	case strings.Contains(m, "is not encrypted"):
		return fmt.Errorf("the cache %s was made without --encrypt-cache, so it can't be opened encrypted: pass --db with another path, or delete it to build an encrypted one", p)
	case strings.Contains(m, "Cannot open encrypted database"), strings.Contains(m, "without a key"):
		return fmt.Errorf("the cache %s is encrypted: pass --encrypt-cache, with the key it was made with", p)
	case p != "" && databaseInUse(p, m):
		return inUseError{fmt.Errorf("%w\n\nAnother local-athena (or DuckDB) process has %s open. Close it, or pass --db with another path or --no-cache", err, p)}
	}
	return err
}

// Encrypted reports whether the cache (and DuckDB's temporary files) are
// encrypted.
func (e *Engine) Encrypted() bool { return e.opts.EncryptionKey != "" }
