package engine

import "time"

// Metrics is how the engine stands, for /metrics: what is loaded, how
// following and the alerts go, and the queries run. It is cheap: it reads
// what the engine already holds and runs no query.
type Metrics struct {
	DuckDBVersion string
	Started       time.Time
	Generation    uint64
	ChangedAt     time.Time // zero until a load changed the data
	Tables        []TableMetrics
	FilesUnknown  int
	FilesSkipped  int
	Follow        *FollowMetrics // nil without --follow
	Alerts        []AlertMetrics
	// Queries run through the SQL view, the API, pinned panels and the
	// terminal; those that failed (cancelled ones are neither); their time.
	Queries, QueriesFailed int64
	QuerySeconds           float64
}

// TableMetrics is one log table.
type TableMetrics struct {
	Table, Format string
	Rows          int64
	UnparsedRows  int64
	Files         int
	Newest        time.Time // the newest entry's time; zero when empty
}

// FollowMetrics is how --follow's checks go.
type FollowMetrics struct {
	EverySeconds float64
	CheckedAt    time.Time // zero before the first check
	Failures     int       // in a row; 0 when the last check worked
}

// AlertMetrics is one alert rule on one table.
type AlertMetrics struct {
	Rule, Table string
	Metric      string // 5xx, 4xx, p50, p95, p99, requests, stale, burn, suspects, newpaths, walking, bulk, exposed, attacks, guessed, unhidden or anomaly
	Firing      bool
	// Value is the last measured value, if there was enough to measure
	// (HasValue): a percent for 5xx and 4xx, seconds for p50, p95, p99 and
	// stale, a count for requests, a rate for burn; for anomaly, how many
	// times the normal range's edge the worst figure out of it is (0 while
	// none is).
	Value    float64
	HasValue bool
	Failed   bool // the last check could not measure it
	Fired    int  // times it started firing since the start
	Silenced bool // a silence or a maintenance window holds back its notifications
}

// Metrics returns how the engine stands now.
func (e *Engine) Metrics() Metrics {
	m := Metrics{
		DuckDBVersion: e.version,
		Started:       e.started,
		Queries:       e.queriesRun.Load(),
		QueriesFailed: e.queriesFailed.Load(),
		QuerySeconds:  time.Duration(e.queryNanos.Load()).Seconds(),
	}
	e.statsMu.RLock()
	m.Generation, m.ChangedAt = e.generation, e.changedAt
	m.FilesUnknown, m.FilesSkipped = e.stats.FilesUnknown, e.stats.FilesSkipped
	for _, t := range e.stats.Tables {
		m.Tables = append(m.Tables, TableMetrics{Table: t.Table, Format: t.Format, Rows: t.Rows, UnparsedRows: t.UnparsedRows, Files: t.Files, Newest: t.maxT})
	}
	e.statsMu.RUnlock()

	if f := e.followStatus(); f != nil {
		fm := &FollowMetrics{EverySeconds: f.EverySeconds, Failures: f.Failures}
		if t, err := time.Parse(time.RFC3339, f.CheckedAt); err == nil {
			fm.CheckedAt = t
		}
		m.Follow = fm
	}

	if len(e.opts.Alerts) > 0 {
		now := time.Now()
		e.alertMu.Lock()
		for _, r := range e.opts.Alerts {
			for _, t := range e.alertTables {
				st := e.alertState[alertKey(r.Text, t)]
				if st == nil {
					continue
				}
				v := st.num
				if r.Metric == "stale" {
					v = time.Duration(v).Seconds() // measured as a Duration
				}
				m.Alerts = append(m.Alerts, AlertMetrics{Rule: r.Text, Table: t, Metric: r.Metric, Firing: st.firing,
					Value: v, HasValue: st.hasNum, Failed: st.err != "", Fired: st.fired,
					Silenced: e.silencedLocked(r.Text, t, now) != ""})
			}
		}
		e.alertMu.Unlock()
	}
	return m
}
