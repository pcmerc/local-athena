package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// A keep preview says where a keep would cut the logs as they are now, and
// what it would delete, with nothing deleted: --keep-preview, and the web
// UI's Preview a --keep. It counts as trim does, and cuts nowhere else.

// ErrKeepLazy: with Lazy nothing is imported, so a keep has nothing to cut.
var ErrKeepLazy = errors.New("--lazy imports nothing, so a --keep has nothing to cut")

// KeepPreview is what a keep of an age, a size or both would do now.
type KeepPreview struct {
	AgeSeconds int64 `json:"age_seconds,omitempty"`
	Bytes      int64 `json:"bytes,omitempty"`
	// Newest is the newest log, which an age counts back from (or now,
	// when that is earlier).
	Newest string `json:"newest,omitempty"`
	// Cut: rows before it would go, from the tables and their summaries.
	// Empty: nothing would. By says which limit cut there, "age" or
	// "size", and AgeCut and SizeCut where each alone would.
	Cut     string `json:"cut,omitempty"`
	By      string `json:"by,omitempty"`
	AgeCut  string `json:"age_cut,omitempty"`
	SizeCut string `json:"size_cut,omitempty"`
	// From is the first day of files kept: the cut's day and the day
	// before. Downloads from before it would be deleted, and not fetched
	// again.
	From   string             `json:"from,omitempty"`
	Tables []KeepPreviewTable `json:"tables"`
	Rows   int64              `json:"rows"`
	Drop   int64              `json:"drop"`
	// Copies are the downloaded files (S3) that would be deleted; Mirrors
	// says there are downloads at all. Files in the user's own folders
	// are never deleted.
	Copies    int   `json:"copies"`
	CopyBytes int64 `json:"copy_bytes"`
	Mirrors   bool  `json:"mirrors"`
	// With a size: about what the logs take now and once cut (the cache
	// file's used room shared out over the rows, and the downloads), and
	// Over says the newest hour alone takes more than the size.
	SizeNow  int64 `json:"size_now,omitempty"`
	SizeKept int64 `json:"size_kept,omitempty"`
	Over     bool  `json:"over,omitempty"`
	// KeptFrom is where a keep already cut these tables, in this run or
	// an earlier one: rows from before it are gone and not counted here.
	KeptFrom  string `json:"kept_from,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

// KeepPreviewTable is one table's part of a preview.
type KeepPreviewTable struct {
	Table string `json:"table"`
	Title string `json:"title"`
	Rows  int64  `json:"rows"`
	Drop  int64  `json:"drop"`
	// Oldest is its oldest row now, and Kept its oldest once cut.
	Oldest string `json:"oldest,omitempty"`
	Kept   string `json:"kept,omitempty"`
}

// KeepPreview works out what a keep of age, of limit bytes, or both would
// cut from the tables as they are, deleting nothing. It waits for a load
// that is running, as long as ctx lets it.
func (e *Engine) KeepPreview(ctx context.Context, age time.Duration, limit int64) (*KeepPreview, error) {
	switch {
	case age < 0 || limit < 0 || (age == 0 && limit == 0):
		return nil, errors.New("give an age, a size, or both")
	case e.opts.Lazy:
		return nil, ErrKeepLazy
	}
	start := time.Now()
	if err := e.lockLoad(ctx); err != nil {
		return nil, err
	}
	defer e.loadMu.Unlock()
	e.keepState(ctx)

	p := &KeepPreview{AgeSeconds: int64(age / time.Second), Bytes: limit, Tables: []KeepPreviewTable{}}
	if !e.keepCut.IsZero() {
		p.KeptFrom = FormatTime(e.keepCut, "TIMESTAMP")
	}
	for _, s := range e.sources {
		p.Mirrors = p.Mirrors || (s.mirror && s.dir)
	}
	tables := e.tablesNow()
	var newest time.Time
	for _, t := range tables {
		var m sql.NullTime
		if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&m); err != nil {
			return nil, err
		}
		if m.Valid && m.Time.After(newest) {
			newest = m.Time.UTC()
		}
	}
	var cut time.Time
	if !newest.IsZero() {
		p.Newest = FormatTime(newest, "TIMESTAMP")
		if age > 0 {
			cut = KeepCutoff(newest, time.Now(), age)
			p.AgeCut, p.By = FormatTime(cut, "TIMESTAMP"), "age"
		}
		if limit > 0 {
			s, err := e.measureKeep(ctx, tables)
			if err != nil {
				return nil, err
			}
			// As trim fits a limit afresh: once over, to a little under it.
			var sc time.Time
			if p.SizeNow = s.kept(time.Time{}); p.SizeNow > limit {
				sc, _ = s.fit(limit - limit/keepSlack)
			}
			if !sc.IsZero() {
				p.SizeCut = FormatTime(sc, "TIMESTAMP")
			}
			if sc.After(cut) {
				cut, p.By = sc, "size"
			}
			p.SizeKept, p.Over = s.kept(cut), s.kept(sc) > limit
		}
	}
	if cut.IsZero() {
		p.By = ""
	} else {
		p.Cut = FormatTime(cut, "TIMESTAMP")
		from := keepFromDay(cut)
		p.From = FormatTime(from, "DATE")
		p.Copies, p.CopyBytes = e.oldCopies(from, false)
	}

	for _, t := range tables {
		pt := KeepPreviewTable{Table: t.name, Title: t.format.Title}
		var oldest, kept sql.NullTime
		q := "SELECT count(*), 0, min(time), min(time) FROM " + t.name
		if !cut.IsZero() {
			lit := tsLiteral(cut)
			q = "SELECT count(*), count(*) FILTER (WHERE time < " + lit + "), min(time), min(time) FILTER (WHERE time >= " + lit + ") FROM " + t.name
		}
		if err := e.db.QueryRowContext(ctx, q).Scan(&pt.Rows, &pt.Drop, &oldest, &kept); err != nil {
			return nil, fmt.Errorf("counting the rows of %s: %w", t.name, err)
		}
		if oldest.Valid {
			pt.Oldest = FormatTime(oldest.Time, "TIMESTAMP")
		}
		if kept.Valid {
			pt.Kept = FormatTime(kept.Time, "TIMESTAMP")
		}
		p.Rows += pt.Rows
		p.Drop += pt.Drop
		p.Tables = append(p.Tables, pt)
	}
	p.ElapsedMS = time.Since(start).Milliseconds()
	return p, nil
}

// lockLoad takes loadMu, waiting for a load that holds it as long as ctx
// lets it.
func (e *Engine) lockLoad(ctx context.Context) error {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for !e.loadMu.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}
