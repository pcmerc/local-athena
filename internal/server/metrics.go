package server

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

// metrics serves /metrics in Prometheus' text format, to a scraper with
// MetricsToken as a bearer token. The token reads these figures and
// nothing else: no logs, no SQL. The page's token doesn't open it, and
// this one opens nothing else. Off (404) while MetricsToken is "".
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if s.MetricsToken == "" {
		http.NotFound(w, r)
		return
	}
	if !s.metricsTokenOK(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="local-athena metrics"`)
		http.Error(w, "missing or bad bearer token: /metrics takes the --metrics-token one (Authorization: Bearer …)", http.StatusUnauthorized)
		return
	}
	var b bytes.Buffer
	writeMetrics(&b, s.Engine.Metrics(), s.Version)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(b.Bytes())
}

func (s *Server) metricsTokenOK(auth string) bool {
	scheme, tok, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	tok = strings.TrimSpace(tok)
	return tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.MetricsToken)) == 1
}

// promText writes metric families in the text exposition format.
type promText struct{ b *bytes.Buffer }

func (p promText) family(name, typ, help string) {
	help = strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(help)
	fmt.Fprintf(p.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

// sample writes one value; labels are name, value pairs.
func (p promText) sample(name string, v float64, labels ...string) {
	p.b.WriteString(name)
	if len(labels) > 0 {
		p.b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				p.b.WriteByte(',')
			}
			p.b.WriteString(labels[i])
			p.b.WriteString(`="`)
			p.b.WriteString(labelValue(labels[i+1]))
			p.b.WriteByte('"')
		}
		p.b.WriteByte('}')
	}
	p.b.WriteByte(' ')
	p.b.WriteString(promFloat(v))
	p.b.WriteByte('\n')
}

// labelValue escapes a label value: a rule's text is the user's, and may
// hold quotes, backslashes or line breaks.
func labelValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(strings.ToValidUTF8(s, "\uFFFD"))
}

func promFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func writeMetrics(b *bytes.Buffer, m engine.Metrics, version string) {
	p := promText{b}
	p.family("local_athena_info", "gauge", "local-athena's and DuckDB's versions.")
	p.sample("local_athena_info", 1, "version", version, "duckdb_version", m.DuckDBVersion)
	p.family("local_athena_start_time_seconds", "gauge", "When local-athena started, in Unix seconds.")
	p.sample("local_athena_start_time_seconds", unixSeconds(m.Started))

	p.family("local_athena_data_changes_total", "counter", "Loads that changed the data (new or removed log files).")
	p.sample("local_athena_data_changes_total", float64(m.Generation))
	if !m.ChangedAt.IsZero() {
		p.family("local_athena_data_changed_time_seconds", "gauge", "When a load last changed the data, in Unix seconds.")
		p.sample("local_athena_data_changed_time_seconds", unixSeconds(m.ChangedAt))
	}

	tables := []struct {
		name, help string
		v          func(engine.TableMetrics) float64
	}{
		{"local_athena_rows", "Log entries loaded, per table.", func(t engine.TableMetrics) float64 { return float64(t.Rows) }},
		{"local_athena_unparsed_rows", "Lines that could not be parsed, per table (in its _errors table).", func(t engine.TableMetrics) float64 { return float64(t.UnparsedRows) }},
		{"local_athena_files", "Log files loaded, per table.", func(t engine.TableMetrics) float64 { return float64(t.Files) }},
	}
	for _, f := range tables {
		p.family(f.name, "gauge", f.help)
		for _, t := range m.Tables {
			p.sample(f.name, f.v(t), "table", t.Table, "format", t.Format)
		}
	}
	p.family("local_athena_newest_log_time_seconds", "gauge", "The newest log entry's time, per table, in Unix seconds: time() minus this is how far behind the logs are.")
	for _, t := range m.Tables {
		if !t.Newest.IsZero() {
			p.sample("local_athena_newest_log_time_seconds", unixSeconds(t.Newest), "table", t.Table, "format", t.Format)
		}
	}
	p.family("local_athena_files_unknown", "gauge", "Files left out because their format was not recognised.")
	p.sample("local_athena_files_unknown", float64(m.FilesUnknown))
	p.family("local_athena_files_skipped", "gauge", "Files that could not be read (empty, corrupt or truncated).")
	p.sample("local_athena_files_skipped", float64(m.FilesSkipped))

	if f := m.Follow; f != nil {
		p.family("local_athena_follow_interval_seconds", "gauge", "How often --follow checks for new logs.")
		p.sample("local_athena_follow_interval_seconds", f.EverySeconds)
		if !f.CheckedAt.IsZero() {
			p.family("local_athena_follow_last_check_time_seconds", "gauge", "When the last check for new logs finished, in Unix seconds.")
			p.sample("local_athena_follow_last_check_time_seconds", unixSeconds(f.CheckedAt))
		}
		p.family("local_athena_follow_failures", "gauge", "Checks for new logs in a row that failed; 0 when the last one worked.")
		p.sample("local_athena_follow_failures", float64(f.Failures))
	}

	if len(m.Alerts) > 0 {
		p.family("local_athena_alert_firing", "gauge", "1 while an --alert rule fires on a table.")
		for _, a := range m.Alerts {
			p.sample("local_athena_alert_firing", boolFloat(a.Firing), "rule", a.Rule, "table", a.Table, "metric", a.Metric)
		}
		p.family("local_athena_alert_value", "gauge", "An --alert rule's last measured value: percent for 5xx and 4xx, seconds for p50, p95, p99 and stale, a count for requests, a rate for burn, for anomaly how many times the normal range's edge (0 within it). Missing while there is too little to measure.")
		for _, a := range m.Alerts {
			if a.HasValue {
				p.sample("local_athena_alert_value", a.Value, "rule", a.Rule, "table", a.Table, "metric", a.Metric)
			}
		}
		p.family("local_athena_alert_check_failed", "gauge", "1 when the last check of an --alert rule could not measure it.")
		for _, a := range m.Alerts {
			p.sample("local_athena_alert_check_failed", boolFloat(a.Failed), "rule", a.Rule, "table", a.Table, "metric", a.Metric)
		}
		p.family("local_athena_alert_silenced", "gauge", "1 while a silence or a --maintenance window holds back an --alert rule's notifications on a table.")
		for _, a := range m.Alerts {
			p.sample("local_athena_alert_silenced", boolFloat(a.Silenced), "rule", a.Rule, "table", a.Table, "metric", a.Metric)
		}
		p.family("local_athena_alert_fired_total", "counter", "Times an --alert rule started firing on a table.")
		for _, a := range m.Alerts {
			p.sample("local_athena_alert_fired_total", float64(a.Fired), "rule", a.Rule, "table", a.Table, "metric", a.Metric)
		}
	}

	p.family("local_athena_queries_total", "counter", "SQL queries run (the SQL view, pinned panels, the API and the terminal).")
	p.sample("local_athena_queries_total", float64(m.Queries))
	p.family("local_athena_query_failures_total", "counter", "SQL queries that failed (cancelled ones are not counted).")
	p.sample("local_athena_query_failures_total", float64(m.QueriesFailed))
	p.family("local_athena_query_seconds_total", "counter", "Time spent running SQL queries.")
	p.sample("local_athena_query_seconds_total", m.QuerySeconds)
}
