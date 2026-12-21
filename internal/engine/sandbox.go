package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
)

// Sandbox fences DuckDB in before the web UI starts. Afterwards SQL can
// read only the logs being served (the source folders and files), cannot
// read or write any other file, install or load an extension, or change a
// setting, this one included. It is one-way: the engine stays fenced until
// it is closed.
//
// Sources read in place (Source.Remote) are allowed by their URI with a
// slash after it, so s3://bucket/logs does not let in s3://bucket/logs-other.
//
// The terminal (the REPL and -e) is left as it is: what runs there is what
// the person typed. The web API is reachable by anything that holds the
// page's token, so it gets only what the dashboard and the SQL view need.
func (e *Engine) Sandbox(ctx context.Context) error {
	var dirs, files, remote []string
	for _, s := range e.sources {
		if s.remote != nil {
			remote = append(remote, s.root+"/")
			continue
		}
		st, err := os.Stat(s.path)
		if err != nil {
			return err
		}
		if st.IsDir() {
			dirs = append(dirs, s.path)
		} else {
			files = append(files, s.path)
		}
	}
	list := func(paths []string, dir bool, more ...string) string {
		var q []string
		for _, p := range paths {
			if dir && !strings.HasSuffix(p, string(filepath.Separator)) {
				// Without the separator "/logs" would also allow "/logs-other".
				p += string(filepath.Separator)
			}
			q = append(q, alb.SQLString(p))
		}
		for _, p := range more {
			q = append(q, alb.SQLString(p))
		}
		return "[" + strings.Join(q, ", ") + "]"
	}
	stmts := []string{
		// New connections still run initConn, whose SET fails once the
		// configuration is locked; this is what they get instead.
		"SET GLOBAL TimeZone = 'UTC'",
		// json, parquet and icu are built in; nothing else is wanted.
		"SET GLOBAL autoinstall_known_extensions = false",
		"SET GLOBAL autoload_known_extensions = false",
		// Files read in place: only those under each one's URI.
		"SET GLOBAL allowed_directories = " + list(dirs, true, remote...),
		"SET GLOBAL allowed_paths = " + list(files, false),
		"SET GLOBAL enable_external_access = false",
		"SET GLOBAL lock_configuration = true",
	}
	for _, s := range stmts {
		if _, err := e.db.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("locking DuckDB down for the web UI: %s: %w", s, err)
		}
	}
	return nil
}
