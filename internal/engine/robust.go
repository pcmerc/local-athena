package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// SkippedFile is a log file that could not be read, and why.
type SkippedFile struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// maxSkippedListed caps how many skipped files LoadStats names.
const maxSkippedListed = 20

func (s *LoadStats) skip(path, reason string) {
	s.FilesSkipped++
	if len(s.Skipped) < maxSkippedListed {
		s.Skipped = append(s.Skipped, SkippedFile{path, reason})
	}
}

// How a file is read, by what its first bytes say rather than its name:
// S3 buckets hold empty objects, plain text named .gz and the odd
// gzipped .log.
const (
	compEmpty = "empty"
	compGzip  = "gzip"
	compNone  = "none"
)

var errNotText = errors.New("neither gzip nor text (binary data)")

// sniff reports how to read the file at path.
func sniff(path string, size int64) (string, error) {
	if size == 0 {
		return compEmpty, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", err
	}
	head = head[:n]
	switch {
	case n == 0:
		return compEmpty, nil
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		if size < 20 { // a gzip header and trailer alone take 18 bytes
			return "", errors.New("truncated gzip")
		}
		return compGzip, nil
	case bytes.IndexByte(head, 0) >= 0:
		return "", errNotText
	}
	return compNone, nil
}

// fatalImportError reports errors that no single file causes, which must
// stop the import rather than get a file skipped.
func fatalImportError(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	m := strings.ToLower(err.Error())
	for _, s := range []string{"out of memory", "no space left", "disk full", "read-only", "database has been invalidated", "connection"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// skipReason turns DuckDB's error for one file into a short reason.
func skipReason(path, comp string, err error) string {
	m, _, _ := strings.Cut(err.Error(), "\n")
	// The path is shown next to the reason: don't repeat it.
	m = strings.ReplaceAll(m, "importing "+path+": ", "")
	m = strings.ReplaceAll(m, ": "+path, "")
	m = strings.TrimSpace(m)
	if len(m) > 200 {
		m = m[:200] + "…"
	}
	if comp == compGzip && strings.Contains(strings.ToLower(m), "gzip") {
		return "corrupt or truncated gzip (" + m + ")"
	}
	return m
}

// fileInError finds which of files a DuckDB error names.
func fileInError(err error, files []string) (string, bool) {
	m := err.Error()
	best := ""
	for _, f := range files {
		if len(f) > len(best) && strings.Contains(m, f) {
			best = f
		}
	}
	return best, best != ""
}

// importBatch imports files that share a compression. When the batch fails,
// it splits it in halves until the files at fault are alone; those are
// skipped and the rest are imported. A file that is not valid UTF-8 is read
// as Latin-1 instead.
func (e *Engine) importBatch(ctx context.Context, batch []fileInfo, comp string, stats *LoadStats) error {
	err := e.importFiles(ctx, batch, "utf-8", comp)
	if err == nil {
		return nil
	}
	if fatalImportError(ctx, err) {
		return err
	}
	if len(batch) > 1 {
		mid := len(batch) / 2
		if err := e.importBatch(ctx, batch[:mid], comp, stats); err != nil {
			return err
		}
		return e.importBatch(ctx, batch[mid:], comp, stats)
	}
	if isEncodingError(err) {
		// Odd bytes in a user agent, say.
		if err = e.importFiles(ctx, batch, "latin-1", comp); err == nil {
			return nil
		}
		if fatalImportError(ctx, err) {
			return err
		}
	}
	stats.skip(batch[0].path, skipReason(batch[0].path, comp, err))
	return nil
}

// recordEmpty marks empty files as imported: they hold no rows.
func (e *Engine) recordEmpty(ctx context.Context, files []fileInfo) error {
	if len(files) == 0 {
		return nil
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, f := range files {
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+filesTable+" VALUES (?, ?, ?, now()::TIMESTAMP)", f.path, f.size, f.mtime); err != nil {
			return fmt.Errorf("recording %s: %w", f.path, err)
		}
	}
	return tx.Commit()
}
