package engine

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Anomaly rules for the logs with a board: cloudtrail anomaly, waf
// anomaly:blocked/1h. They need no threshold: the newest logs are compared
// with the same time of day on each of the previous baselineDays days.
//
// These logs are sparser than a load balancer's, burstier, and come in
// larger, later pieces, so the rule doesn't look at each 5 minutes, as the
// HTTP logs' does, but at its whole window (15 minutes unless given), and
// what is normal is the most that window held on any of those days, or the
// windows up to an hour either side of it did: a job that ran at 02:00 and
// runs at 02:10 today is nothing new. A figure is out when it is above that
// by half, and its share of the logs is above normal as well, so that twice
// the traffic with twice the blocks isn't an attack.
//
//   - cloudtrail anomaly: any of the kind's figures that is bad news, or
//     its p95, above normal.
//   - cloudtrail anomaly:denied: that figure alone. The kind's own unit
//     (calls, requests, events) is out below its normal range too.

var boardAnomalyRe = regexp.MustCompile(`(?i)^\s*anomaly\s*(?::\s*([a-z0-9]+)\s*)?(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

const (
	// boardAnomalySide: how far either side of the same time normal looks,
	// for windows as long or longer.
	boardAnomalySide = time.Hour
	// boardAnomalyMin: how many more than normal is worth telling.
	boardAnomalyMin = 5
)

// anomalyFigures are the figures an anomaly rule on b's logs can name.
func (b *boardAlerts) anomalyFigures() []string {
	var out []string
	for _, m := range b.plain() {
		out = append(out, m.key)
	}
	if b.lat != "" {
		out = append(out, "p95")
	}
	return append(out, b.unit)
}

// parseBoardAnomaly reads what follows the kind in an anomaly rule; ok
// says whether it is one.
func parseBoardAnomaly(kind, s string) (r AlertRule, ok bool, err error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "anomaly") {
		return r, false, nil
	}
	b := boardRules[kind]
	if b.noAnomaly != "" {
		return r, true, fmt.Errorf("there is no anomaly rule for %s: %s", kind, b.noAnomaly)
	}
	figures := b.anomalyFigures()
	m := boardAnomalyRe.FindStringSubmatch(s)
	if m == nil {
		return r, true, fmt.Errorf("write it as %s anomaly or %[1]s anomaly:%[2]s, with /30m or /1h for how long", kind, figures[0])
	}
	which := strings.ToLower(m[1])
	if which != "" && !slices.Contains(figures, which) {
		return r, true, fmt.Errorf("%s anomaly takes %s", kind, strings.Join(figures, ", "))
	}
	r = AlertRule{Kind: kind, Metric: "anomaly", Above: true, Window: defaultBoardWindow, anomaly: which, Text: kind + " anomaly"}
	if which != "" {
		r.Text += ":" + which
	}
	if m[2] != "" {
		if r.Window, ok = ruleWindow(m[2], m[3]); !ok || r.Window < anomalyBucket || r.Window%anomalyBucket != 0 {
			return r, true, fmt.Errorf("give how long in 5-minute steps, from 5m to 24h")
		}
		if r.Window != defaultBoardWindow {
			r.Text += "/" + m[2] + strings.ToLower(m[3])
		}
	}
	return r, true, nil
}

// boardBuckets are a table's figures in 5-minute buckets, counted from the
// Unix epoch, from base on. The counts are running totals: at i, those of
// the buckets before base+i.
type boardBuckets struct {
	base     int64
	rows, ok []int64
	of, hits [][]int64 // by the kind's metrics
	p95      []float64 // of each bucket; NaN without a timed row
	first    time.Time // the table's first log entry
}

func (bb *boardBuckets) sum(totals []int64, from, to int64) int64 {
	last := int64(len(totals)) - 1
	at := func(j int64) int64 { return totals[min(max(j-bb.base, 0), last)] }
	return at(to) - at(from)
}

// readBoardBuckets reads the buckets in ranges, each [from, to), which
// must be in order and not overlap, of the rows about picks.
func (e *Engine) readBoardBuckets(ctx context.Context, t *tableSet, kind string, about DashboardFilter, ranges [][2]int64, first time.Time) (*boardBuckets, error) {
	b := boardRules[kind]
	bb := &boardBuckets{base: ranges[0][0], first: first}
	size := ranges[len(ranges)-1][1] - bb.base
	cols := []string{AlertRule{Kind: kind, Metric: b.unit}.countSQL()}
	for _, m := range b.plain() {
		of, hits := AlertRule{Kind: kind, Metric: m.key}.boardCols()
		cols = append(cols, of, hits)
	}
	lat := "CAST(NULL AS DOUBLE)"
	if b.lat != "" {
		lat = "(" + b.lat + ")"
	}
	cols = append(cols, "count(*) FILTER (WHERE "+lat+" >= 0)", "quantile_cont("+lat+", 0.95) FILTER (WHERE "+lat+" >= 0)")
	var arms []string
	var args sqlArgs // what about names, once for each range
	for _, r := range ranges {
		and, err := e.andAbout(t, about, args.bind)
		if err != nil {
			return nil, err
		}
		arms = append(arms, "SELECT epoch_ms(time) // "+strconv.FormatInt(int64(anomalyBucket/time.Millisecond), 10)+", "+strings.Join(cols, ",\n       ")+
			"\nFROM "+t.name+"\nWHERE time >= "+tsLiteral(bucketStart(r[0]))+" AND time < "+tsLiteral(bucketStart(r[1]))+and+"\nGROUP BY 1")
	}
	rows, err := e.db.QueryContext(ctx, strings.Join(arms, "\nUNION ALL\n"), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	raw := make([][]int64, len(cols)-1)
	for i := range raw {
		raw[i] = make([]int64, size)
	}
	bb.p95 = make([]float64, size)
	for i := range bb.p95 {
		bb.p95[i] = math.NaN()
	}
	vals := make([]int64, len(raw))
	var j int64
	var p sql.NullFloat64
	dest := []any{&j}
	for i := range vals {
		dest = append(dest, &vals[i])
	}
	dest = append(dest, &p)
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		i := j - bb.base
		if i < 0 || i >= size {
			continue
		}
		for k := range raw {
			raw[k][i] = vals[k]
		}
		if p.Valid {
			bb.p95[i] = p.Float64
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	bb.rows, bb.ok = runningTotals(raw[0]), runningTotals(raw[len(raw)-1])
	for i := range b.plain() {
		bb.of, bb.hits = append(bb.of, runningTotals(raw[1+2*i])), append(bb.hits, runningTotals(raw[2+2*i]))
	}
	return bb, nil
}

// countSQL counts every row the rule's kind does.
func (r AlertRule) countSQL() string {
	_, n := r.boardCols()
	return n
}

// boardAnomalyRanges are the buckets a check on the window [e-nw, e)
// reads: the window, and on each earlier day the same one with its sides.
func boardAnomalyRanges(e, nw int64) [][2]int64 {
	day, side := int64(24*time.Hour/anomalyBucket), boardSide(nw)
	var out [][2]int64
	add := func(a, b int64) {
		if n := len(out); n > 0 && a <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], b)
			return
		}
		out = append(out, [2]int64{a, b})
	}
	for k := int64(baselineDays); k >= 1; k-- {
		add(e-k*day-nw-side, e-k*day+side)
	}
	add(e-nw, e)
	return out
}

func boardSide(nw int64) int64 { return min(nw, int64(boardAnomalySide/anomalyBucket)) }

// measureBoardAnomaly works out an anomaly rule with a kind on the window
// [e-nw, e): how far out the figures that are out were (0 when none is),
// what they were, and which.
func (r AlertRule) measureBoardAnomaly(bb *boardBuckets, e int64) (v float64, text string, out []int, ok bool) {
	b := boardRules[r.Kind]
	nw := int64(r.Window / anomalyBucket)
	day, side := int64(24*time.Hour/anomalyBucket), boardSide(nw)
	// The windows that say what is normal, as their first buckets.
	var normal []int64
	days := 0
	for k := int64(1); k <= baselineDays; k++ {
		at := e - nw - k*day
		if bucketStart(at).Before(bb.first) {
			break
		}
		days++
		for _, s := range []int64{-side, 0, side} {
			if !bucketStart(at + s).Before(bb.first) {
				normal = append(normal, at+s)
			}
		}
	}
	if days < minBaselineDays {
		return 0, "", nil, false
	}
	most := func(totals []int64) (hi int64) {
		for _, a := range normal {
			hi = max(hi, bb.sum(totals, a, a+nw))
		}
		return hi
	}
	n := bb.sum(bb.rows, e-nw, e)
	var parts []string
	within := commas(n) + " " + unitOf(n, b.unit)
	for i, m := range b.plain() {
		if r.anomaly != m.key && (r.anomaly != "" || m.quiet) {
			continue
		}
		x, of, hi := bb.sum(bb.hits[i], e-nw, e), bb.sum(bb.of[i], e-nw, e), most(bb.hits[i])
		name := m.many
		if x == 1 {
			name = m.one
		}
		if r.anomaly != "" {
			within = commas(x) + " " + name
		}
		if !moreThan(x, hi) || !moreOften(x, of, bb, i, normal, nw) {
			continue
		}
		v = math.Max(v, float64(x)/math.Max(float64(hi), 1))
		parts = append(parts, fmt.Sprintf("%s %s (normal up to %s)", commas(x), name, commas(hi)))
		out = append(out, i)
	}
	if b.lat != "" && (r.anomaly == "" || r.anomaly == "p95") {
		if p, hi, slow := bb.slower(normal, e, nw); slow {
			v = math.Max(v, p/hi)
			parts = append(parts, fmt.Sprintf("p95 up to %s (normal up to %s)", fmtSeconds(p), fmtSeconds(hi)))
		}
	}
	if r.anomaly == b.unit {
		lo := int64(math.MaxInt64)
		for _, a := range normal {
			lo = min(lo, bb.sum(bb.rows, a, a+nw))
		}
		hi := most(bb.rows)
		fl := float64(lo)
		switch {
		case moreThan(n, hi):
			v = (float64(n) + 1) / (float64(hi) + 1)
		case float64(n) < math.Min(fl/1.5, fl-2*math.Sqrt(fl)) && lo-n >= boardAnomalyMin:
			v = (fl + 1) / (float64(n) + 1)
		}
		if v > 0 {
			parts = append(parts, fmt.Sprintf("%s (normal %s-%s)", within, commas(lo), commas(hi)))
		}
	}
	if len(parts) == 0 {
		return 0, within + ", within the normal range", nil, true
	}
	return v, strings.Join(parts, ", "), out, true
}

// moreThan says whether a count is above the most that is normal, hi, by
// more than the noise in one: half as many again, two standard errors,
// and boardAnomalyMin.
func moreThan(x, hi int64) bool {
	h := float64(hi)
	return float64(x) > math.Max(h*1.5, h+2*math.Sqrt(h)) && x-hi >= boardAnomalyMin
}

// moreOften says whether x of of is a larger share than in any of the
// normal windows with rows enough to have one; with none, it is.
func moreOften(x, of int64, bb *boardBuckets, metric int, normal []int64, nw int64) bool {
	hi, known := 0.0, false
	for _, a := range normal {
		if n := bb.sum(bb.of[metric], a, a+nw); n >= minAlertRequests {
			hi, known = math.Max(hi, math.Min(1, float64(bb.sum(bb.hits[metric], a, a+nw))/float64(n))), true
		}
	}
	if !known || of == 0 {
		return true
	}
	return math.Min(1, float64(x)/float64(of)) > hi+2*math.Sqrt(hi*(1-hi)/float64(of))
}

// slower says whether the p95 of every 5 minutes of the window with timed
// rows is above the highest that is normal by a quarter; p is the highest
// of them, hi the normal one.
func (bb *boardBuckets) slower(normal []int64, e, nw int64) (p, hi float64, slow bool) {
	if bb.sum(bb.ok, e-nw, e) < minAlertRequests {
		return 0, 0, false
	}
	each := func(from int64, f func(float64)) {
		for j := max(from, bb.base); j < min(from+nw, bb.base+int64(len(bb.p95))); j++ {
			if x := bb.p95[j-bb.base]; !math.IsNaN(x) {
				f(x)
			}
		}
	}
	for _, a := range normal {
		each(a, func(x float64) { hi = math.Max(hi, x) })
	}
	lowest := math.Inf(1)
	each(e-nw, func(x float64) { p, lowest = math.Max(p, x), math.Min(lowest, x) })
	return p, hi, hi > 0 && lowest > hi*1.25
}

// boardAnomalyRead is a table's buckets for the anomaly rules of one
// window, up to the bucket end.
type boardAnomalyRead struct {
	bb     *boardBuckets
	end    int64
	newest time.Time
}

func (e *Engine) readBoardAnomaly(ctx context.Context, t *tableSet, r AlertRule) (boardAnomalyRead, error) {
	var st boardAnomalyRead
	var lo, hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi); err != nil || hi == nil {
		return st, err
	}
	st.newest, st.end = hi.UTC(), bucketOf(hi.UTC())
	var err error
	st.bb, err = e.readBoardBuckets(ctx, t, r.Kind, r.about(), boardAnomalyRanges(st.end, int64(r.Window/anomalyBucket)), lo.UTC())
	return st, err
}

// checkBoardAnomaly measures an anomaly rule with a kind on the newest
// logs, and says what most of the first figure out was.
func (e *Engine) checkBoardAnomaly(ctx context.Context, t *tableSet, r AlertRule, st boardAnomalyRead) (v float64, text, detail string, ok bool, err error) {
	if st.bb == nil {
		return 0, "", "no logs", false, nil
	}
	v, text, out, ok := r.measureBoardAnomaly(st.bb, st.end)
	if !ok {
		return 0, "", fmt.Sprintf("no normal range for this time of day yet: it needs logs from %d earlier days at these times", minBaselineDays), false, nil
	}
	detail = fmt.Sprintf("the newest %s of logs%s, to %s UTC, against the same time on the previous %d days", fmtWindow(r.Window), r.of(),
		bucketStart(st.end).Format("15:04"), baselineDays)
	if len(out) == 0 {
		return v, text, detail, true, nil
	}
	m := boardRules[r.Kind].metrics[out[0]]
	if m.who == "" {
		return v, text, detail, true, nil
	}
	var who *string
	and, err := e.andAbout(t, r.about(), quote)
	if err != nil {
		return 0, "", "", false, err
	}
	err = e.db.QueryRowContext(ctx, "SELECT "+modeSQL(fmt.Sprintf(boardWho, m.who))+" FROM "+t.name+
		"\nWHERE time >= "+tsLiteral(bucketStart(st.end).Add(-r.Window))+" AND time < "+tsLiteral(bucketStart(st.end))+
		" AND "+boardBase(r.Kind)+" AND ("+m.cond+")"+and).Scan(&who)
	if err != nil {
		return 0, "", "", false, err
	}
	if who != nil && !r.names(*who) {
		detail += m.most(*who)
	}
	return v, text, detail, true, nil
}

// replayBoardAnomaly replays such a rule, a check each 5 minutes, as each
// bucket of logs closes.
func (b *btRun) replayBoardAnomaly(ctx context.Context, r AlertRule, e0, nw, e1 int64) (func(e int64) measurement, error) {
	ranges := boardAnomalyRanges(e0, nw)
	from := max(ranges[0][0], bucketOf(b.first))
	bb, err := b.e.readBoardBuckets(ctx, b.t, r.Kind, r.about(), [][2]int64{{from, e1}}, b.first)
	if err != nil {
		return nil, err
	}
	return func(e int64) measurement {
		v, text, _, ok := r.measureBoardAnomaly(bb, e)
		return measurement{v, text, ok}
	}, nil
}
