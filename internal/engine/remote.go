package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// A Remote source is read in place: DuckDB's httpfs extension reads each
// file from object storage when it is imported, so nothing is written to
// disk but the (encrypted) cache. Listing, and the first bytes of a file
// whose name doesn't say what it holds, come from the Remote, which talks
// to the store itself (s3sync.Remote). DuckDB should be given no
// credentials that can do more than read the source: s3sync.Remote gives
// it a relay that passes on only reads.
type Remote interface {
	// List lists the log files under the source's URI from the days in
	// dates (DateRange.KeepPath).
	List(ctx context.Context, dates DateRange) ([]RemoteFile, error)
	// Head returns up to n bytes from the start of a file.
	Head(ctx context.Context, path string, n int) ([]byte, error)
	// Prepare gives DuckDB what it needs to read the files (a TEMPORARY
	// SECRET named secret), through exec. It runs before every Load
	// reads. Errors must not quote a credential.
	Prepare(ctx context.Context, secret string, exec func(context.Context, string) error) error
}

// RemoteFile is one file a Remote lists.
type RemoteFile struct {
	Path     string // the URI, such as s3://bucket/AWSLogs/.../file.log.gz
	Size     int64
	Modified time.Time
}

// remoteName is what a remote file's name may hold: what AWS writes log
// files as. DuckDB takes *, ? and [ as a pattern, and a ? or # in a URL as
// more than the name; other characters it may send other than as named.
var remoteName = regexp.MustCompile(`^[A-Za-z0-9._/=:,@~-]+$`)

// remoteHeadBytes is how much of a file is read to tell its format.
const remoteHeadBytes = 64 << 10

// listRemote lists a remote source's files from the days in dates.
func (e *Engine) listRemote(ctx context.Context, src *source, dates DateRange, stats *LoadStats) ([]string, error) {
	files, err := src.remote.List(ctx, dates)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		rel, ok := strings.CutPrefix(f.Path, src.root+"/")
		switch {
		case !ok:
			continue // not under the source: not the Remote's to give
		case !remoteName.MatchString(rel) || strings.Contains(rel, "//") || strings.Contains("/"+rel+"/", "/../"):
			stats.skip(f.Path, "the name has characters DuckDB would not read it by (only letters, digits and ._/=:,@~- are read in place)")
			continue
		}
		e.remoteFiles[f.Path] = f
		out = append(out, f.Path)
	}
	return out, nil
}

// remoteSettings makes the settings for reading remote sources, before
// the lockdown.
func (e *Engine) remoteSettings(ctx context.Context) error {
	if !e.hasRemote() {
		return nil
	}
	stmts := []string{
		// DuckDB checks certificates by default; this says so, whatever
		// the default becomes.
		"SET GLOBAL enable_server_cert_verification = true",
		// Not AWS_ACCESS_KEY_ID and the like from the environment: DuckDB
		// gets only what Prepare gives it.
		"SET GLOBAL enable_global_s3_configuration = false",
	}
	for _, st := range stmts {
		if _, err := e.db.ExecContext(ctx, st); err != nil {
			return fmt.Errorf("setting up DuckDB to read S3: %s: %w", st, err)
		}
	}
	return nil
}

// prepareRemote gives DuckDB what it needs to read each remote source.
func (e *Engine) prepareRemote(ctx context.Context) error {
	exec := func(ctx context.Context, q string) error {
		_, err := e.db.ExecContext(ctx, q)
		return err
	}
	for _, s := range e.sources {
		if s.remote == nil {
			continue
		}
		if err := s.remote.Prepare(ctx, s.secret, exec); err != nil {
			return fmt.Errorf("%s: %w", s.label, err)
		}
	}
	return nil
}

// remoteSource is the remote source p is a file of, or nil.
func (e *Engine) remoteSource(p string) *source {
	if _, ok := e.remoteFiles[p]; !ok {
		return nil
	}
	for _, s := range e.byRoot {
		if s.remote != nil && strings.HasPrefix(p, s.root+"/") {
			return s
		}
	}
	return nil
}

// fileStat is a file's size and modification time (Unix nanoseconds).
func (e *Engine) fileStat(p string) (int64, int64, error) {
	if f, ok := e.remoteFiles[p]; ok {
		return f.Size, f.Modified.UnixNano(), nil
	}
	st, err := os.Stat(p)
	if err != nil {
		return 0, 0, err
	}
	return st.Size(), st.ModTime().UnixNano(), nil
}

// remoteComp is how a remote file is compressed, by its name: listing a
// bucket's thousands of files must not mean reading each one twice. ""
// when the name doesn't say.
func remoteComp(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.HasSuffix(l, ".gz"):
		return compGzip
	case strings.HasSuffix(l, ".zst"), strings.HasSuffix(l, ".zstd"):
		return compZstd
	case strings.HasSuffix(l, ".parquet"):
		return compParquet
	case strings.HasSuffix(l, ".log"), strings.HasSuffix(l, ".json"), strings.HasSuffix(l, ".txt"), strings.HasSuffix(l, ".csv"):
		return compNone
	}
	return ""
}

// sniffFile is sniff for any file, remote or not.
func (e *Engine) sniffFile(ctx context.Context, p string, size int64) (string, error) {
	if e.remoteSource(p) == nil {
		return sniff(p, size)
	}
	if size == 0 {
		return compEmpty, nil
	}
	comp := remoteComp(p)
	switch {
	case comp == compGzip && size < 20:
		return "", errors.New("truncated gzip")
	case comp != "":
		return comp, nil
	}
	head, err := e.remoteHead(ctx, p)
	if err != nil {
		return "", err
	}
	return sniffHead(head, size)
}

// detectFile is logformat.Detect for any file, remote or not.
func (e *Engine) detectFile(ctx context.Context, p string) (*logformat.Format, error) {
	if e.remoteSource(p) == nil {
		return logformat.Detect(p)
	}
	if f := logformat.FromName(p); f != nil {
		return f, nil
	}
	head, err := e.remoteHead(ctx, p)
	if err != nil {
		return nil, err
	}
	return logformat.DetectHead(head)
}

// remoteHead is the start of a remote file, read once per Load.
func (e *Engine) remoteHead(ctx context.Context, p string) ([]byte, error) {
	if h, ok := e.remoteHeads[p]; ok {
		return h, nil
	}
	src := e.remoteSource(p)
	if src == nil {
		return nil, fmt.Errorf("%s is not a remote file", p)
	}
	h, err := src.remote.Head(ctx, p, remoteHeadBytes)
	if err != nil {
		return nil, err
	}
	e.remoteHeads[p] = h
	return h, nil
}

// prefetchHeads reads, many at once, the start of the remote files that
// classify and importAll will look into: new files whose name tells
// neither their format nor how they are compressed.
func (e *Engine) prefetchHeads(ctx context.Context, files []string, known map[string]string) {
	forced := logformat.ByName(e.opts.Format)
	var todo []string
	for _, p := range files {
		f, ok := e.remoteFiles[p]
		if !ok || known[p] != "" || f.Size == 0 {
			continue
		}
		if (forced != nil || logformat.FromName(p) != nil) && remoteComp(p) != "" {
			continue
		}
		todo = append(todo, p)
	}
	if len(todo) == 0 {
		return
	}
	type head struct {
		p string
		b []byte
	}
	jobs := make(chan string)
	got := make(chan head)
	var wg sync.WaitGroup
	for range min(16, len(todo)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				src := e.remoteSource(p)
				// A failure is left for remoteHead to meet again and report.
				if b, err := src.remote.Head(ctx, p, remoteHeadBytes); err == nil {
					got <- head{p, b}
				}
			}
		}()
	}
	go func() {
		for _, p := range todo {
			if ctx.Err() != nil {
				break
			}
			jobs <- p
		}
		close(jobs)
		wg.Wait()
		close(got)
	}()
	for h := range got {
		e.remoteHeads[h.p] = h.b
	}
}
