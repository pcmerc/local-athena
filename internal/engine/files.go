package engine

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// DateRange limits which files are read, by the YYYY/MM/DD folders that AWS
// puts most logs in, or the date in a CloudFront or S3 access log's name. A
// zero bound is open. Files whose path has no date are always kept.
type DateRange struct {
	Since time.Time
	Until time.Time
}

func (r DateRange) IsZero() bool { return r.Since.IsZero() && r.Until.IsZero() }

// Contains reports whether day (a UTC date at midnight) is in range.
func (r DateRange) Contains(day time.Time) bool {
	if !r.Since.IsZero() && day.Before(r.Since) {
		return false
	}
	if !r.Until.IsZero() && day.After(r.Until) {
		return false
	}
	return true
}

var (
	pathDate = regexp.MustCompile(`(?:^|/)(\d{4})/(\d{2})/(\d{2})/`)
	// E2EXAMPLE.2026-12-01-21.a1b2c3d4.gz (CloudFront) and
	// 2026-12-01-21-32-16-E568B2907131C0C0 (S3 server access logs).
	nameDate = regexp.MustCompile(`(?:^[A-Z0-9]+\.|^)(\d{4})-(\d{2})-(\d{2})-\d{2}(?:\.|-\d{2}-\d{2}-[0-9A-F]{16}$)`)
)

// PathDate returns the date in an S3-style .../YYYY/MM/DD/... path, or in
// a CloudFront or S3 access log's file name.
func PathDate(p string) (time.Time, bool) {
	p = filepath.ToSlash(p)
	m := pathDate.FindAllStringSubmatch(p, -1)
	if len(m) == 0 {
		m = nameDate.FindAllStringSubmatch(path.Base(p), -1)
	}
	if len(m) == 0 {
		return time.Time{}, false
	}
	last := m[len(m)-1]
	t, err := time.Parse("2006/01/02", last[1]+"/"+last[2]+"/"+last[3])
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// KeepPath reports whether a file at p falls in the date range.
func (r DateRange) KeepPath(p string) bool {
	if r.IsZero() {
		return true
	}
	d, ok := PathDate(p)
	return !ok || r.Contains(d)
}

// IsLogFile reports whether a file may hold AWS logs, by its name.
func IsLogFile(name string) bool { return logformat.IsCandidate(name) }

// FindLogFiles returns every file under root that may hold AWS logs, sorted,
// as absolute paths. Hidden files and directories are skipped. root may be
// a file, which is always returned.
func FindLogFiles(root string, dates DateRange) ([]string, error) {
	return findLogFiles(root, dates, nil)
}

// findLogFiles is FindLogFiles, calling skip for each file it leaves out
// for what it is rather than for its name: anything but a plain file (a
// named pipe would block the read), and a link to a file outside root,
// which would put that file's contents in the tables (and past the web
// UI's fence on root).
func findLogFiles(root string, dates DateRange, skip func(path, reason string)) ([]string, error) {
	if skip == nil {
		skip = func(string, string) {}
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a plain file or a folder", root)
		}
		return []string{root}, nil
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	var found []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil // unreadable subdirectory: skip it
		}
		if d.IsDir() {
			if p != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !IsLogFile(p) || !dates.KeepPath(strings.TrimPrefix(p, root)) {
			return nil
		}
		switch t := d.Type(); {
		case t.IsRegular():
		case t&fs.ModeSymlink != 0:
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				skip(p, "a link that leads nowhere")
				return nil
			}
			if !within(realRoot, target) {
				skip(p, "a link to a file outside the source folder ("+target+")")
				return nil
			}
			if t, err := os.Stat(target); err != nil || !t.Mode().IsRegular() {
				return nil // a link to a folder (WalkDir does not follow those) or worse
			}
		default:
			skip(p, "not a plain file")
			return nil
		}
		found = append(found, p)
		return nil
	})
	sort.Strings(found)
	return found, err
}

// within reports whether path is dir or under it.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
