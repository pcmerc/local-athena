package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pcmerc/local-athena/internal/plainfile"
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
		if s.hide != nil {
			reason = s.hide().Error(reason)
		}
		s.Skipped = append(s.Skipped, SkippedFile{path, reason})
	}
}

// How a file is read, by what its first bytes say rather than its name:
// S3 buckets hold empty objects, plain text named .gz and the odd
// gzipped .log.
const (
	compEmpty = "empty"
	compGzip  = "gzip"
	compZstd  = "zstd"
	compNone  = "none"
	// compParquet is not a compression but a file format: read_parquet
	// reads it instead of read_csv.
	compParquet = "parquet"
)

var errNotText = errors.New("neither gzip nor text (binary data)")

// binaryFormats are file types that turn up among logs but can't be read as
// log lines, by their first bytes, so a skipped file says what it is.
var binaryFormats = []struct {
	magic []byte
	what  string
	note  string
}{
	{[]byte{0xfd, '7', 'z', 'X', 'Z', 0}, "xz-compressed", ""},
	{[]byte("PK\x03\x04"), "a zip archive", ""},
	{[]byte{0x04, 0x22, 0x4d, 0x18}, "LZ4-compressed", ""},
	{[]byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}, "Snappy-compressed", ""},
	{[]byte("ORC"), "an ORC file", ""},
	{[]byte("Obj\x01"), "an Avro file", ""},
	{[]byte("7z\xbc\xaf\x27\x1c"), "a 7-Zip archive", ""},
}

// sniff reports how to read the file at path: compEmpty, compGzip,
// compZstd, compNone (text) or compParquet, or why it can't be read.
func sniff(path string, size int64) (string, error) {
	if size == 0 {
		return compEmpty, nil
	}
	f, err := plainfile.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", err
	}
	return sniffHead(head[:n], size)
}

// sniffHead is sniff given the file's first bytes (512 or more) and size.
func sniffHead(head []byte, size int64) (string, error) {
	head = head[:min(len(head), 512)]
	n := len(head)
	switch {
	case n == 0:
		return compEmpty, nil
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		if size < 20 { // a gzip header and trailer alone take 18 bytes
			return "", errors.New("truncated gzip")
		}
		return compGzip, nil
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return compZstd, nil
	case bytes.HasPrefix(head, []byte("PAR1")):
		return compParquet, nil
	case len(head) >= 4 && string(head[:3]) == "BZh" && head[3] >= '1' && head[3] <= '9':
		return "", errors.New("bzip2-compressed, not gzip or text")
	}
	for _, b := range binaryFormats {
		if bytes.HasPrefix(head, b.magic) {
			return "", errors.New(b.what + ", not gzip or text" + b.note)
		}
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "", fmt.Errorf("%w; it starts with % x", errNotText, head[:min(len(head), 16)])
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
	m = strings.ReplaceAll(m, " '"+path+"'", "")
	m = strings.ReplaceAll(m, ` "`+path+`"`, "")
	m = strings.TrimSpace(m)
	if len(m) > 200 {
		m = m[:200] + "…"
	}
	if comp == compGzip && strings.Contains(strings.ToLower(m), "gzip") {
		return "corrupt or truncated gzip (" + m + ")"
	}
	if comp == compZstd && strings.Contains(strings.ToLower(m), "zstd") {
		return "corrupt or truncated zstd (" + m + ")"
	}
	if comp == compParquet {
		return "unreadable Parquet file (" + m + ")"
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
func (e *Engine) importBatch(ctx context.Context, t *tableSet, batch []fileInfo, comp string, stats *LoadStats) error {
	err := e.importFiles(ctx, t, batch, "utf-8", comp)
	if err == nil {
		return nil
	}
	if fatalImportError(ctx, err) {
		return err
	}
	if len(batch) > 1 {
		mid := len(batch) / 2
		if err := e.importBatch(ctx, t, batch[:mid], comp, stats); err != nil {
			return err
		}
		return e.importBatch(ctx, t, batch[mid:], comp, stats)
	}
	if isEncodingError(err) {
		// Odd bytes in a user agent, say.
		if err = e.importFiles(ctx, t, batch, "latin-1", comp); err == nil {
			return nil
		}
		if fatalImportError(ctx, err) {
			return err
		}
	}
	stats.skip(batch[0].path, skipReason(batch[0].path, comp, err))
	return nil
}
