package cwlogs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/klauspost/compress/gzip"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Progress is how a pull is going.
type Progress struct {
	Group         string
	Index, Groups int // which group, from 1, of how many
	Events        int64
	Bytes         int64     // of the events' messages
	Through       time.Time // the latest event's time; zero: none yet
	From, To      time.Time // the times being pulled
	Left          time.Duration
	Done          bool
}

// Result is what a Pull did.
type Result struct {
	Groups  int
	Events  int64 // new events kept
	Bytes   int64 // their messages' size
	Busy    []string
	Through time.Time // the latest event's time
}

const (
	commitEvery      = 30 * time.Second
	commitBytes      = 32 << 20
	chunkLimit       = 8 << 20 // compressed bytes in a file before the next one starts
	sealedChunkLimit = 4 << 20 // sealed files are made in memory
	trailDoc         = 4 << 20 // CloudTrail: the size of a Records document
	maxWriters       = 6
	sampleSize       = 200
	maxTail          = 50000
	maxLag           = 6 * time.Hour
	maxOverlap       = 30 * time.Minute
	lastDay          = 24 * time.Hour
	carryOnWithin    = 7 * 24 * time.Hour
	hintAfter        = 10 * time.Minute
	compactMin       = 4 // files of one kind and hour that are put into one
	compactDays      = 3 // how far back to look for them
)

// Pull brings each group up to date for dates: --since and --until,
// narrowed by --keep. With quiet (a --follow check) it reports only what
// it finds.
func (c *Client) Pull(ctx context.Context, dates engine.DateRange, quiet bool) (Result, error) {
	var res Result
	now := c.o.now()
	for i, g := range c.groups {
		r, err := g.pull(ctx, dates, now, i, quiet)
		res.Events += r.events
		res.Bytes += r.bytes
		if r.through.After(res.Through) {
			res.Through = r.through
		}
		if err != nil {
			return res, fmt.Errorf("%s%s: %w", Scheme, g.Name, err)
		}
		if r.busy {
			res.Busy = append(res.Busy, Scheme+g.Name)
		}
		res.Groups++
	}
	return res, nil
}

type groupResult struct {
	events, bytes int64
	through       time.Time
	busy          bool
}

// event is one log event.
type event struct {
	ts, ingest int64
	id, stream string
	msg        string
}

// run is one pull of a group.
type run struct {
	g      *Group
	root   *os.Root
	st     *state
	ctx    context.Context
	now    int64 // Unix ms when the pull started
	quiet  bool
	idx    int
	pullID string
	seq    int

	format *logformat.Format // the group's kind; nil: not told yet
	sample []event           // events held back until it is told

	open    map[wkey]*chunk
	tick    int64
	pending []step // files closed since the last commit
	env     *json.Encoder
	envBuf  bytes.Buffer

	// The events pulled since the gap's start, by time and hash of ID,
	// all those from windowFrom on: what a later pull will skip.
	window     [][2]int64
	windowFrom int64

	oldLag, lagMax int64
	lastCommit     time.Time
	sinceCommit    int64

	events, bytes int64
	through       int64

	// For the progress line and the estimate.
	started     time.Time
	total, done int64 // ms of time to pull, and pulled in earlier gaps
	from, to    int64
	reported    time.Time
}

type wkey struct {
	f    *logformat.Format
	hour int64 // Unix hours
}

func (g *Group) pull(ctx context.Context, dates engine.DateRange, now time.Time, idx int, quiet bool) (groupResult, error) {
	var res groupResult
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return res, err
	}
	root, err := os.OpenRoot(g.dir)
	if err != nil {
		return res, err
	}
	defer root.Close()
	lock, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return res, err
	}
	defer lock.Close()
	if ok, err := tryLock(lock); err != nil {
		return res, fmt.Errorf("locking %s: %w", g.dir, err)
	} else if !ok {
		if !quiet {
			g.c.o.Logf("%s%s is being pulled by another local-athena now: reading what it has kept so far", Scheme, g.Name)
		}
		if st, err := g.readState(root); err == nil && st.Files != nil {
			g.stand(ctx, st)
		}
		res.busy = true
		return res, nil
	}
	st, err := g.loadState(root)
	if err != nil {
		return res, err
	}
	nowMS := now.UnixMilli()
	r := &run{g: g, root: root, st: st, ctx: ctx, now: nowMS, quiet: quiet, idx: idx,
		pullID: pullID(now), open: map[wkey]*chunk{}, oldLag: st.LagMS, lastCommit: time.Now(), started: time.Now()}
	r.env = json.NewEncoder(&r.envBuf)
	r.env.SetEscapeHTML(false)
	if st.Format != "" {
		r.format = logformat.ByName(st.Format)
		if r.format == nil {
			r.format = logformat.CloudWatch
		}
	}

	if err := r.reconcile(dates, engine.DownloadsOf(ctx)); err != nil {
		return res, err
	}

	// A later start than --since is --keep's cut: what came before goes.
	if !dates.Since.IsZero() && dates.Since.After(g.c.o.Since) {
		if err := r.cut(dates.Since); err != nil {
			return res, err
		}
	}
	start, end := r.span(dates, now)
	var times [][2]int64 // to pull: what was lost before the start, and on from it
	lost, hours := r.lost(dates)
	for _, h := range lost {
		if lo, hi := max(h[0], r.oldest(now)), min(h[1], start-1, end); lo <= hi {
			times = append(times, [2]int64{lo, hi})
		}
	}
	if start <= end {
		times = append(times, [2]int64{start, end})
	}
	for _, t := range times {
		for c := t[0]; ; {
			gp, ok := st.nextGap(c, t[1])
			if !ok {
				break
			}
			r.total += gp.hi - gp.lo + 1
			c = gp.hi + 1
		}
	}
	for i, t := range times {
		if i == 0 {
			r.from = t[0]
		}
		r.to = t[1]
	}
	for _, t := range times {
		for c := t[0]; ; {
			gp, ok := st.nextGap(c, t[1])
			if !ok {
				break
			}
			if err := r.pullGap(gp); err != nil {
				return r.result(), err
			}
			r.done += gp.hi - gp.lo + 1
			c = gp.hi + 1
		}
	}
	if len(hours) > 0 {
		st.Lost = slices.DeleteFunc(st.Lost, func(h int64) bool { return hours[h] })
		if err := r.do(nil); err != nil {
			return r.result(), err
		}
	}
	if err := r.compact(); err != nil {
		return r.result(), err
	}
	g.stand(ctx, st)
	r.report(true)
	return r.result(), nil
}

func (r *run) result() groupResult {
	res := groupResult{events: r.events, bytes: r.bytes}
	if r.through > 0 {
		res.through = time.UnixMilli(r.through).UTC()
	}
	return res
}

// pullID names this pull's files apart from any other's: the time, and
// some random letters.
func pullID(now time.Time) string {
	b := make([]byte, 3)
	rand.Read(b)
	n := uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
	return strconv.FormatInt(now.UnixMilli(), 36) + strconv.FormatUint(n, 36)
}

// span works out the times to pull: from --since or, without it, the last
// day (or on from the last pull, when that was within a week), to --until
// or now. What CloudWatch no longer keeps is not asked for.
func (r *run) span(dates engine.DateRange, now time.Time) (int64, int64) {
	g := r.g
	end := r.now
	if !dates.Until.IsZero() {
		end = min(end, dates.Until.UTC().AddDate(0, 0, 1).UnixMilli()-1)
	}
	var start int64
	if !dates.Since.IsZero() {
		start = dates.Since.UnixMilli()
	}
	if g.c.o.Since.IsZero() {
		def := r.now - lastDay.Milliseconds()
		if n := len(r.st.Spans); n > 0 {
			last := r.st.Spans[n-1].Hi
			switch {
			case last >= def:
			case last >= r.now-carryOnWithin.Milliseconds():
				def = last
			case !r.quiet:
				g.c.o.Logf("%s%s was last pulled up to %s: pulling the last day only (give --since to fill the time between)",
					Scheme, g.Name, time.UnixMilli(last).UTC().Format("2006-01-02 15:04 MST"))
			}
		}
		start = max(start, def)
	}
	return max(start, r.oldest(now)), end
}

// oldest is the time CloudWatch keeps nothing from before.
func (r *run) oldest(now time.Time) int64 {
	var start int64
	if r.g.retention > 0 {
		start = now.AddDate(0, 0, -r.g.retention).UnixMilli()
	}
	if r.g.created > 0 {
		// Events may be sent up to 14 days after they happened.
		start = max(start, r.g.created-14*24*time.Hour.Milliseconds())
	}
	return start
}

// cut deletes the files from days before from, and forgets that they were
// pulled.
func (r *run) cut(from time.Time) error {
	from = from.UTC().Truncate(24 * time.Hour)
	var steps []step
	for _, rel := range r.chunkFiles(time.Time{}, from.AddDate(0, 0, -1)) {
		steps = append(steps, step{From: rel})
	}
	before, files := append([]span(nil), r.st.Spans...), len(r.st.Files)
	r.st.trim(from.UnixMilli())
	r.st.Files = slices.DeleteFunc(r.st.Files, func(f string) bool { return chunkHour(f) < from.UnixMilli() })
	r.st.Lost = slices.DeleteFunc(r.st.Lost, func(h int64) bool { return h < from.UnixMilli() })
	if len(steps) == 0 && files == len(r.st.Files) && sameSpans(before, r.st.Spans) {
		return nil
	}
	return r.do(steps)
}

// do saves the state with steps to do, and does them.
func (r *run) do(steps []step) error {
	r.st.Files = did(r.st.Files, steps)
	r.st.Journal = steps
	if err := r.g.saveState(r.root, r.st); err != nil {
		return err
	}
	if err := r.g.apply(r.root, steps); err != nil {
		return err
	}
	r.st.Journal = nil
	return nil
}

func sameSpans(a, b []span) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Lo != b[i].Lo || a[i].Hi != b[i].Hi || a[i].HiFrom != b[i].HiFrom || len(a[i].Tail) != len(b[i].Tail) {
			return false
		}
	}
	return true
}

// chunkFiles lists the group's files from the days first to last (zero:
// no bound), as paths under its folder.
func (r *run) chunkFiles(first, last time.Time) []string {
	var out []string
	years, _ := readDirNames(r.root, ".")
	for _, y := range years {
		months, _ := readDirNames(r.root, y)
		for _, m := range months {
			days, _ := readDirNames(r.root, y+"/"+m)
			for _, d := range days {
				day, err := time.Parse("2006/01/02", y+"/"+m+"/"+d)
				if err != nil || (!first.IsZero() && day.Before(first)) || (!last.IsZero() && day.After(last)) {
					continue
				}
				names, _ := readDirNames(r.root, y+"/"+m+"/"+d)
				for _, n := range names {
					if rel := y + "/" + m + "/" + d + "/" + n; isChunk(rel) {
						out = append(out, rel)
					}
				}
			}
		}
	}
	return out
}

// readDirNames lists a folder's entries that are not hidden, sorted.
func readDirNames(root *os.Root, dir string) ([]string, error) {
	f, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	var out []string
	for _, n := range names {
		if !strings.HasPrefix(n, ".") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, err
}

// overlap is how far back from the end of what was pulled a later pull
// goes again, for events that arrive late.
func overlap(lagMS int64) int64 {
	if lagMS <= 0 {
		return (5 * time.Minute).Milliseconds()
	}
	return min(max(lagMS*5/4+time.Minute.Milliseconds(), (2*time.Minute).Milliseconds()), maxOverlap.Milliseconds())
}

// pullGap pulls one gap: from the span before it, if there is one (going
// back over its last minutes, skipping the events it has), to its end.
func (r *run) pullGap(gp gap) error {
	st := r.st
	from := gp.lo
	cur := gp.prev // the span being carried on, or -1
	var have map[int64]bool
	if cur >= 0 {
		p := st.Spans[cur]
		from = p.HiFrom
		have = make(map[int64]bool, len(p.Tail))
		for _, t := range p.Tail {
			have[t[1]] = true
		}
	}
	r.window, r.windowFrom = nil, from
	in := &cloudwatchlogs.FilterLogEventsInput{
		LogGroupName: aws.String(r.g.Name),
		StartTime:    aws.Int64(from),
		EndTime:      aws.Int64(gp.hi),
		Limit:        aws.Int32(10000),
	}
	last := int64(-1) // the latest event time seen
	cover := func(hi int64, whole bool) {
		cur = r.cover(gp, cur, hi, whole)
	}
	for {
		// What has been pulled so far, when the pull stops or commits part
		// way.
		partly := func() func() {
			if last < gp.lo && cur < 0 {
				return nil // nothing yet
			}
			return func() { cover(last, false) }
		}
		out, err := r.g.c.api.FilterLogEvents(r.ctx, in)
		if err != nil {
			if cerr := r.commit(partly()); cerr != nil {
				return cerr
			}
			if r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			return r.g.c.explain(err, "reading the events")
		}
		for _, ev := range out.Events {
			ts := aws.ToInt64(ev.Timestamp)
			if ev.EventId == nil || ev.Message == nil || ts < from || ts > gp.hi {
				continue
			}
			h := idHash(*ev.EventId)
			r.addWindow(ts, h)
			last = max(last, ts)
			if have[h] {
				continue
			}
			ingest := aws.ToInt64(ev.IngestionTime)
			if lag := ingest - ts; lag > 0 && lag < maxLag.Milliseconds() {
				r.lagMax = max(r.lagMax, lag)
			}
			if err := r.write(event{ts: ts, ingest: ingest, id: *ev.EventId, stream: aws.ToString(ev.LogStreamName), msg: *ev.Message}); err != nil {
				return err
			}
			r.through = max(r.through, ts)
		}
		r.progress(gp, last)
		if aws.ToString(out.NextToken) == "" {
			break
		}
		in.NextToken = out.NextToken
		if r.ctx.Err() != nil || time.Since(r.lastCommit) >= commitEvery || r.sinceCommit >= commitBytes {
			if err := r.commit(partly()); err != nil {
				return err
			}
			if r.ctx.Err() != nil {
				return r.ctx.Err()
			}
		}
	}
	return r.commit(func() { cover(gp.hi, true) })
}

// cover records that the gap was pulled up to hi (whole: to its end) in
// the span at cur, made if it is -1, and returns the span's index. The
// span's tail becomes the events it holds from its new HiFrom on: those of
// its old tail, and those this pull has seen.
func (r *run) cover(gp gap, cur int, hi int64, whole bool) int {
	st := r.st
	floor := r.windowFrom
	var old [][2]int64
	further := true
	if cur >= 0 {
		s := st.Spans[cur]
		further = hi > s.Hi
		old, floor, hi = s.Tail, max(floor, s.HiFrom), max(hi, s.Hi)
	}
	hiFrom := hi
	switch {
	case !further:
		// It stopped before the span's end: the events that came in late
		// there are still to be looked for, however long ago that was.
		hiFrom = floor
	case hi > r.now-maxLag.Milliseconds():
		hiFrom = hi - overlap(st.LagMS)
	}
	hiFrom = min(max(hiFrom, floor), hi+1)
	sort.Slice(r.window, func(i, j int) bool { return less(r.window[i], r.window[j]) })
	tail, hiFrom := shorten(mergeTails(tailFrom(old, hiFrom), tailFrom(r.window, hiFrom)), hiFrom)
	if cur < 0 {
		cur = st.insert(span{Lo: gp.lo, Hi: hi, HiFrom: hiFrom, Tail: tail})
	} else {
		s := &st.Spans[cur]
		s.Hi, s.HiFrom, s.Tail = hi, hiFrom, tail
	}
	if whole && cur+1 < len(st.Spans) && st.Spans[cur+1].Lo == hi+1 {
		next := st.Spans[cur+1]
		s := &st.Spans[cur]
		s.Hi = next.Hi
		if next.HiFrom > next.Lo {
			s.HiFrom, s.Tail = next.HiFrom, next.Tail
		} else {
			// It has all of its events in its tail, as an hour before it
			// was lost, or it is short. What comes in late may be from just
			// before it as well.
			s.Tail, s.HiFrom = shorten(mergeTails(s.Tail, next.Tail), s.HiFrom)
		}
		st.Spans = append(st.Spans[:cur+1], st.Spans[cur+2:]...)
	}
	return cur
}

// shorten is a tail of at most maxTail events, the latest, and where it
// starts from: from, or later if events were left out.
func shorten(tail [][2]int64, from int64) ([][2]int64, int64) {
	if len(tail) <= maxTail {
		return tail, from
	}
	k := len(tail) - maxTail
	for k > 0 && tail[k-1][0] == tail[k][0] {
		k--
	}
	return tail[k:], tail[k][0]
}

func less(a, b [2]int64) bool { return a[0] < b[0] || a[0] == b[0] && a[1] < b[1] }

// mergeTails is two sorted tails as one, each event once.
func mergeTails(a, b [][2]int64) [][2]int64 {
	out := make([][2]int64, 0, len(a)+len(b))
	for len(a) > 0 || len(b) > 0 {
		var x [2]int64
		switch {
		case len(b) == 0 || len(a) > 0 && !less(b[0], a[0]):
			x, a = a[0], a[1:]
		default:
			x, b = b[0], b[1:]
		}
		if n := len(out); n == 0 || out[n-1] != x {
			out = append(out, x)
		}
	}
	return out
}

// addWindow notes an event pulled. The window is kept to the events of the
// last maxOverlap, and to twice maxTail of them.
func (r *run) addWindow(ts, h int64) {
	r.window = append(r.window, [2]int64{ts, h})
	if len(r.window) <= 2*maxTail {
		return
	}
	sort.Slice(r.window, func(i, j int) bool { return less(r.window[i], r.window[j]) })
	newest := r.window[len(r.window)-1][0]
	from := max(r.windowFrom, newest-maxOverlap.Milliseconds())
	k := sort.Search(len(r.window), func(i int) bool { return r.window[i][0] >= from })
	if len(r.window)-k > maxTail {
		k = len(r.window) - maxTail
		for k > 0 && r.window[k-1][0] == r.window[k][0] {
			k--
		}
		from = r.window[k][0]
	}
	r.window = append([][2]int64(nil), r.window[k:]...)
	r.windowFrom = from
}

// idHash is a short stand-in for an event's ID.
func idHash(id string) int64 {
	h := fnv.New64a()
	io.WriteString(h, id)
	return int64(h.Sum64())
}

// write keeps an event. Until the group's kind is told, events are held.
func (r *run) write(ev event) error {
	r.events++
	r.bytes += int64(len(ev.msg))
	if r.format == nil {
		r.sample = append(r.sample, ev)
		if len(r.sample) < sampleSize {
			return nil
		}
		return r.decide()
	}
	return r.put(ev)
}

// decide tells the group's kind from the events held, and writes them.
func (r *run) decide() error {
	if r.format == nil {
		if len(r.sample) == 0 {
			return nil
		}
		r.format = tell(r.sample)
		r.st.Format = r.format.Name
		if !r.quiet && r.format != logformat.CloudWatch {
			r.g.c.o.Logf("%s%s holds %s: they go into %s", Scheme, r.g.Name, r.format.Title, r.format.Table)
		}
	}
	held := r.sample
	r.sample = nil
	for _, ev := range held {
		if err := r.put(ev); err != nil {
			return err
		}
	}
	return nil
}

// tell is the kind of log most of the events are, if that is four in
// five of them; otherwise CloudWatch's own.
func tell(sample []event) *logformat.Format {
	counts := map[*logformat.Format]int{}
	for _, ev := range sample {
		if f := kindOf(ev.msg); f != nil {
			counts[f]++
		}
	}
	best, n := logformat.CloudWatch, 0
	for _, f := range logformat.All {
		if counts[f] > n {
			best, n = f, counts[f]
		}
	}
	if n*5 < len(sample)*4 {
		return logformat.CloudWatch
	}
	return best
}

// kindOf is the format of a message alone, or nil.
func kindOf(msg string) *logformat.Format {
	if isCloudTrail(msg) {
		return logformat.CloudTrail
	}
	f := logformat.FromLines([]string{msg})
	if f == nil || f == logformat.CloudTrail || f == logformat.CloudWatch {
		return nil
	}
	return f
}

// isCloudTrail reports whether a message is a CloudTrail event, as
// CloudTrail sends them to CloudWatch: one JSON object each.
func isCloudTrail(msg string) bool {
	s := strings.TrimSpace(msg)
	if !strings.HasPrefix(s, "{") || !strings.Contains(s, `"eventVersion"`) || !strings.Contains(s, `"eventSource"`) || !strings.Contains(s, `"eventName"`) {
		return false
	}
	var ev struct {
		EventVersion string `json:"eventVersion"`
		EventSource  string `json:"eventSource"`
		EventName    string `json:"eventName"`
	}
	return json.Unmarshal([]byte(s), &ev) == nil && ev.EventVersion != "" && ev.EventSource != "" && ev.EventName != ""
}

// plainLine reports whether a message can go in a file as a line of its
// own: one line, of text, with nothing the engine reads lines by.
func plainLine(msg string) bool {
	return msg != "" && !strings.ContainsAny(msg, "\n\r\x00\x1f") && utf8.ValidString(msg)
}

// envelope is how an event is kept in cloudwatch_logs' files.
type envelope struct {
	Timestamp     int64  `json:"timestamp"`
	IngestionTime int64  `json:"ingestionTime"`
	LogGroup      string `json:"logGroup"`
	LogStream     string `json:"logStream"`
	ID            string `json:"id"`
	Message       string `json:"message"`
}

// put writes an event to the file of its kind and hour.
func (r *run) put(ev event) error {
	f := r.format
	var kind *logformat.Format
	var line []byte
	switch {
	case f == logformat.CloudTrail && isCloudTrail(ev.msg):
		kind, line = f, []byte(strings.TrimSpace(ev.msg))
	case f != logformat.CloudTrail && f != logformat.CloudWatch && plainLine(ev.msg) && f.Matches(ev.msg):
		kind, line = f, append([]byte(ev.msg), '\n')
	default:
		r.envBuf.Reset()
		if err := r.env.Encode(envelope{ev.ts, ev.ingest, r.g.Name, ev.stream, ev.id, ev.msg}); err != nil {
			return err
		}
		kind, line = logformat.CloudWatch, r.envBuf.Bytes()
	}
	w, err := r.writer(kind, floorDiv(ev.ts, time.Hour.Milliseconds()))
	if err != nil {
		return err
	}
	if err := w.write(line); err != nil {
		return err
	}
	r.sinceCommit += int64(len(line))
	if w.full(r.g.c.key != nil) {
		return r.closeWriter(w)
	}
	return nil
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && a < 0 {
		q--
	}
	return q
}

// A chunk is a file of events being written.
type chunk struct {
	key   wkey
	rel   string // where it goes, under the group's folder
	stage string // where it is written
	file  *os.File
	bw    *bufio.Writer
	buf   bytes.Buffer // sealed: the file, before it is sealed
	n     countWriter
	gz    *gzip.Writer
	doc   int64 // CloudTrail: bytes in the Records document open; -1: none
	used  int64
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writer is the open file for events of kind f in an hour, made if need be.
func (r *run) writer(f *logformat.Format, hour int64) (*chunk, error) {
	k := wkey{f, hour}
	r.tick++
	if w := r.open[k]; w != nil {
		w.used = r.tick
		return w, nil
	}
	if len(r.open) >= maxWriters {
		var lru *chunk
		for _, w := range r.open {
			if lru == nil || w.used < lru.used {
				lru = w
			}
		}
		if err := r.closeWriter(lru); err != nil {
			return nil, err
		}
	}
	r.seq++
	t := time.UnixMilli(hour * time.Hour.Milliseconds()).UTC()
	name := logformat.ChunkName(t, r.pullID, r.seq, f)
	w := &chunk{key: k, rel: t.Format("2006/01/02") + "/" + name, stage: stagingDir + "/" + name, doc: -1, used: r.tick}
	if err := r.root.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, err
	}
	if r.g.c.key != nil {
		w.rel += ".sealed"
		w.stage += ".sealed"
		w.n.w = &w.buf
	} else {
		file, err := r.root.OpenFile(w.stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		w.file = file
		w.bw = bufio.NewWriterSize(file, 64<<10)
		w.n.w = w.bw
	}
	w.gz, _ = gzip.NewWriterLevel(&w.n, gzip.DefaultCompression)
	r.open[k] = w
	return w, nil
}

func (w *chunk) write(line []byte) error {
	if w.key.f != logformat.CloudTrail {
		_, err := w.gz.Write(line)
		return err
	}
	// CloudTrail's files are {"Records":[...]} documents.
	sep := ","
	if w.doc < 0 {
		sep, w.doc = `{"Records":[`, 0
	}
	if _, err := io.WriteString(w.gz, sep); err != nil {
		return err
	}
	if _, err := w.gz.Write(line); err != nil {
		return err
	}
	w.doc += int64(len(line))
	if w.doc >= trailDoc {
		w.doc = -1
		_, err := io.WriteString(w.gz, "]}\n")
		return err
	}
	return nil
}

func (w *chunk) full(sealed bool) bool {
	if sealed {
		return w.n.n >= sealedChunkLimit
	}
	return w.n.n >= chunkLimit
}

// closeWriter finishes a file in .staging; the next commit moves it into
// place.
func (r *run) closeWriter(w *chunk) error {
	delete(r.open, w.key)
	s, err := r.finish(w)
	if err != nil {
		return err
	}
	r.pending = append(r.pending, s)
	return nil
}

// finish completes a chunk's file and says where it goes.
func (r *run) finish(w *chunk) (step, error) {
	var err error
	if w.key.f == logformat.CloudTrail && w.doc >= 0 {
		_, err = io.WriteString(w.gz, "]}\n")
	}
	if cerr := w.gz.Close(); err == nil {
		err = cerr
	}
	if w.file != nil {
		if ferr := w.bw.Flush(); err == nil {
			err = ferr
		}
		if serr := w.file.Sync(); err == nil {
			err = serr
		}
		if cerr := w.file.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			r.root.Remove(w.stage)
		}
		return step{From: w.stage, To: w.rel}, err
	}
	if err != nil {
		return step{}, err
	}
	data, err := r.g.c.key.SealFor(w.buf.Bytes(), r.g.sub+"/"+strings.TrimSuffix(w.rel, ".sealed"))
	if err != nil {
		return step{}, err
	}
	w.buf = bytes.Buffer{}
	return step{From: w.stage, To: w.rel}, writeFileSync(r.root, w.stage, data)
}

// writeFileSync writes a new file and waits until it is on disk.
func writeFileSync(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		root.Remove(name)
	}
	return err
}

// commit closes the open files, records what they and the pull so far
// cover (update, if not nil, changes the spans), and moves the files into
// place.
func (r *run) commit(update func()) error {
	if err := r.decide(); err != nil {
		return err
	}
	keys := make([]wkey, 0, len(r.open))
	for k := range r.open {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return r.open[keys[i]].used < r.open[keys[j]].used })
	for _, k := range keys {
		if err := r.closeWriter(r.open[k]); err != nil {
			return err
		}
	}
	if update == nil && len(r.pending) == 0 {
		return nil
	}
	// The lag first: the overlap the update leaves for late events goes by
	// it, and by what this pull saw too.
	if r.lagMax > 0 {
		r.st.LagMS = max(r.lagMax, r.oldLag*3/4)
	}
	if update != nil {
		update()
	}
	if err := r.do(r.pending); err != nil {
		return err
	}
	r.pending = nil
	r.lastCommit, r.sinceCommit = time.Now(), 0
	return nil
}

// compact puts the files of one kind and hour together, once the hour is
// over, when there are many: a --follow check every minute leaves one each
// time. Only the last few days are looked at.
func (r *run) compact() error {
	now := time.UnixMilli(r.now).UTC()
	doneBefore := now.Add(-2 * time.Hour).Truncate(time.Hour)
	groups := map[wkey][]string{}
	var keys []wkey
	for _, rel := range r.chunkFiles(now.AddDate(0, 0, -compactDays).Truncate(24*time.Hour), time.Time{}) {
		base := rel[strings.LastIndex(rel, "/")+1:]
		f := logformat.FromChunkName(strings.TrimSuffix(base, ".sealed"))
		t, err := time.Parse("20060102T15", base[:11])
		if f == nil || err != nil || !t.Before(doneBefore) || (r.g.c.key != nil) != strings.HasSuffix(base, ".sealed") {
			continue
		}
		if fi, err := r.root.Lstat(rel); err != nil || !fi.Mode().IsRegular() || fi.Size() >= chunkLimit/4 {
			continue // a full file is left as it is
		}
		k := wkey{f, t.Unix() / 3600}
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], rel)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].hour < keys[j].hour || keys[i].hour == keys[j].hour && keys[i].f.Name < keys[j].f.Name
	})
	for _, k := range keys {
		files := groups[k]
		if len(files) < compactMin {
			continue
		}
		var steps []step
		for _, rel := range files {
			data, err := r.readChunk(rel)
			if err != nil {
				return fmt.Errorf("putting the files of %s together: %w", rel, err)
			}
			if err := r.copyInto(k, data); err != nil {
				return err
			}
			steps = append(steps, step{From: rel})
		}
		for _, w := range r.open {
			if err := r.closeWriter(w); err != nil {
				return err
			}
		}
		// The new files first, then the old ones go.
		r.pending = append(r.pending, steps...)
		if err := r.commit(nil); err != nil {
			return err
		}
		if r.ctx.Err() != nil {
			return nil
		}
	}
	return nil
}

// readChunk is a file's contents, unpacked.
func (r *run) readChunk(rel string) ([]byte, error) {
	data, err := r.root.ReadFile(rel)
	if err != nil {
		return nil, err
	}
	if r.g.c.key != nil {
		if data, err = r.g.c.key.OpenFor(data, r.g.sub+"/"+strings.TrimSuffix(rel, ".sealed")); err != nil {
			return nil, err
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	const most = 1 << 30
	out, err := io.ReadAll(io.LimitReader(zr, most+1))
	if err == nil && len(out) > most {
		err = errors.New("more than 1 GB unpacked")
	}
	return out, err
}

// copyInto writes a file's contents into the open file of its kind and
// hour: lines, or for CloudTrail the Records of each document.
func (r *run) copyInto(k wkey, data []byte) error {
	if k.f != logformat.CloudTrail {
		for len(data) > 0 {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				i = len(data) - 1
				data = append(data, '\n')
			}
			if err := r.putLine(k, data[:i+1]); err != nil {
				return err
			}
			data = data[i+1:]
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var doc struct {
			Records []json.RawMessage `json:"Records"`
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		for _, rec := range doc.Records {
			if err := r.putLine(k, rec); err != nil {
				return err
			}
		}
	}
}

func (r *run) putLine(k wkey, line []byte) error {
	w, err := r.writer(k.f, k.hour)
	if err != nil {
		return err
	}
	if err := w.write(line); err != nil {
		return err
	}
	if w.full(r.g.c.key != nil) {
		return r.closeWriter(w)
	}
	return nil
}

// progress tells Options.Progress how the gap is going, a few times a
// second, and says once when the pull will take a long time.
func (r *run) progress(gp gap, last int64) {
	if r.quiet {
		return
	}
	if time.Since(r.reported) < 200*time.Millisecond {
		return
	}
	r.reported = time.Now()
	p := r.snapshot(gp, last)
	if p.Left > hintAfter && time.Since(r.started) > 20*time.Second {
		c := r.g.c
		c.mu.Lock()
		hint := !c.hinted
		c.hinted = true
		c.mu.Unlock()
		if hint {
			c.o.Logf("%s%s will take about %s more to pull: CloudWatch hands out events about 1 MB a request, a few requests a second. "+
				"A shorter --since gets going sooner (a later run with a longer one pulls only what is missing).", Scheme, r.g.Name, roundLeft(p.Left))
		}
	}
	if r.g.c.o.Progress != nil {
		r.g.c.o.Progress(p)
	}
}

func roundLeft(d time.Duration) string {
	if d >= 2*time.Hour {
		return fmt.Sprintf("%.0f hours", d.Hours())
	}
	return fmt.Sprintf("%.0f minutes", d.Minutes())
}

func (r *run) snapshot(gp gap, last int64) Progress {
	p := Progress{Group: r.g.Name, Index: r.idx + 1, Groups: len(r.g.c.groups), Events: r.events, Bytes: r.bytes,
		From: time.UnixMilli(r.from).UTC(), To: time.UnixMilli(r.to).UTC()}
	if r.through > 0 {
		p.Through = time.UnixMilli(r.through).UTC()
	}
	done := r.done
	if last >= gp.lo {
		done += last - gp.lo + 1
	}
	if el := time.Since(r.started); r.total > 0 && done > 0 && el > 5*time.Second {
		f := float64(done) / float64(r.total)
		if f > 0.005 && f < 1 {
			p.Left = time.Duration(float64(el) * (1 - f) / f)
		}
	}
	return p
}

// report tells Options.Progress the group is done.
func (r *run) report(done bool) {
	if r.quiet || r.g.c.o.Progress == nil {
		return
	}
	p := r.snapshot(gap{lo: r.to + 1}, -1)
	p.Done, p.Left = done, 0
	r.g.c.o.Progress(p)
}
