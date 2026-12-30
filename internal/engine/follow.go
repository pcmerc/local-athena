package engine

import (
	"context"
	"errors"
	"time"
)

// FollowStatus says how following the source is going.
type FollowStatus struct {
	EverySeconds float64 `json:"every_seconds"`
	// CheckedAt is when the last check finished; NextAt when the next starts.
	CheckedAt string `json:"checked_at,omitempty"`
	NextAt    string `json:"next_at,omitempty"`
	// Error is the last check's error, if it failed.
	Error string `json:"error,omitempty"`
	// Failures counts the checks in a row that failed.
	Failures int `json:"failures,omitempty"`
}

// Status is what a page polls to see whether the data changed.
type Status struct {
	Generation uint64        `json:"generation"`
	ChangedAt  string        `json:"changed_at,omitempty"`
	Rows       int64         `json:"rows"`
	Files      int           `json:"files"`
	MaxTime    any           `json:"max_time"`
	Follow     *FollowStatus `json:"follow,omitempty"`
	Alerts     []Alert       `json:"alerts,omitempty"`
	// AlertHistory: the alerts since the start, newest first.
	AlertHistory []AlertEpisode `json:"alert_history,omitempty"`
	// Silences that hold now, and the maintenance windows (see silence.go).
	Silences    []Silence           `json:"silences,omitempty"`
	Maintenance []MaintenanceStatus `json:"maintenance,omitempty"`
}

// Status returns the data's generation and how following is going. It is
// cheap: it waits for no query.
func (e *Engine) Status() Status {
	e.refreshClosings(context.Background(), false)
	e.statsMu.RLock()
	st := Status{Generation: e.generation, Rows: e.stats.Rows, Files: e.stats.FilesTotal, MaxTime: e.stats.MaxTime}
	if !e.changedAt.IsZero() {
		st.ChangedAt = e.changedAt.UTC().Format(time.RFC3339)
	}
	e.statsMu.RUnlock()
	st.Follow = e.followStatus()
	st.Alerts = e.Alerts()
	st.AlertHistory = e.AlertHistory()
	st.Silences = e.Silences()
	st.Maintenance = e.MaintenanceStatus(time.Now())
	return st
}

func (e *Engine) followStatus() *FollowStatus {
	e.followMu.Lock()
	defer e.followMu.Unlock()
	if e.follow == nil {
		return nil
	}
	f := *e.follow
	return &f
}

// maxBackoff caps the wait after failed checks.
const maxBackoff = 15 * time.Minute

// Follow loads new files every interval until ctx ends: an S3 sync first
// when Options.Refresh is set, then an import of what is new. A check that
// fails is retried after twice the wait (up to 15 minutes, never less than
// the interval), and the data already loaded stays as it is. report, if
// set, is told the outcome of every check. A Wake checks in between, and
// leaves the schedule as it is. Follow returns when ctx ends.
func (e *Engine) Follow(ctx context.Context, every time.Duration, report func(LoadStats, error)) {
	if every <= 0 {
		return
	}
	wait := every
	e.setFollow(func(f *FollowStatus) {
		f.EverySeconds = every.Seconds()
		f.NextAt = time.Now().Add(wait).UTC().Format(time.RFC3339)
	})
	t := time.NewTimer(wait)
	defer t.Stop()
	var last time.Time // when the last check ended
	for {
		woken := false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.wake:
			// Gather what comes in the next moments into one check.
			pause := max(wakeGap-time.Since(last), wakeGather)
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			woken = true
		}
		lctx := ctx
		if woken {
			lctx = WokenContext(ctx)
		}
		st, err := e.Load(lctx)
		last = time.Now()
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, ErrNoLogs) {
			if !woken {
				wait = min(max(2*wait, every), max(maxBackoff, every))
			}
		} else {
			err = nil
			if !woken {
				wait = every
			}
		}
		e.setFollow(func(f *FollowStatus) {
			f.CheckedAt = time.Now().UTC().Format(time.RFC3339)
			if !woken {
				f.NextAt = time.Now().Add(wait).UTC().Format(time.RFC3339)
			}
			if err != nil {
				f.Error, f.Failures = err.Error(), f.Failures+1
			} else {
				f.Error, f.Failures = "", 0
			}
		})
		if report != nil {
			report(st, err)
		}
		if !woken {
			t.Reset(wait)
		}
	}
}

// How soon after a Wake a check starts: wakeGather to let what comes with
// it arrive, and no sooner than wakeGap after the last.
var (
	wakeGather = time.Second
	wakeGap    = 5 * time.Second
)

// Wake asks Follow to check now, rather than at the next interval: a queue
// told of new logs. The check's context says so (Woken), so that the
// sources nothing told of are not listed for it.
func (e *Engine) Wake() {
	select {
	case e.wake <- struct{}{}:
	default: // one is due already
	}
}

type wokenKey struct{}

// WokenContext is the context of a check for a Wake.
func WokenContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, wokenKey{}, true)
}

// Woken reports whether a check is for a Wake: Refresh and Remote.List
// may leave out the sources that are checked on the interval.
func Woken(ctx context.Context) bool {
	w, _ := ctx.Value(wokenKey{}).(bool)
	return w
}

func (e *Engine) setFollow(fn func(*FollowStatus)) {
	e.followMu.Lock()
	defer e.followMu.Unlock()
	if e.follow == nil {
		e.follow = &FollowStatus{}
	}
	fn(e.follow)
}
