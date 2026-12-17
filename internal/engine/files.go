package engine

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// LogSuffixes are the file names treated as ALB logs.
var LogSuffixes = []string{".log.gz", ".log"}

// DateRange limits which files are read, by the YYYY/MM/DD folders that S3
// puts ALB logs in. A zero bound is open. Files whose path has no such
// date are always kept.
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

var pathDate = regexp.MustCompile(`(?:^|/)(\d{4})/(\d{2})/(\d{2})/`)

// PathDate returns the date in an S3-style .../YYYY/MM/DD/... path.
func PathDate(p string) (time.Time, bool) {
	m := pathDate.FindAllStringSubmatch(filepath.ToSlash(p), -1)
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

// IsLogFile reports whether name looks like an ALB log file.
func IsLogFile(name string) bool {
	base := filepath.Base(name)
	if strings.HasPrefix(base, ".") {
		return false
	}
	for _, s := range LogSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

// FindLogFiles returns every ALB log file under root, sorted, as absolute
// paths. Hidden files and directories are skipped. root may be a file.
func FindLogFiles(root string, dates DateRange) ([]string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{root}, nil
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
		if IsLogFile(p) && dates.KeepPath(strings.TrimPrefix(p, root)) {
			if d.Type()&fs.ModeSymlink != 0 {
				if t, err := os.Stat(p); err != nil || t.IsDir() {
					return nil
				}
			}
			found = append(found, p)
		}
		return nil
	})
	sort.Strings(found)
	return found, err
}
