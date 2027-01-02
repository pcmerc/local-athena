package sample

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// CloudWatch Logs events, as a cloudwatch: source keeps them: two Lambda
// functions, a service on ECS that logs JSON, and a portal that logs who
// signs in. On the incident, checkout
// can't reach its database: it times out, or fails with an error, and the
// service's own calls to it fail too.

func init() { Formats = append(Formats, "cloudwatch") }

const (
	checkoutGroup = "/aws/lambda/checkout"
	thumbsGroup   = "/aws/lambda/thumbnails"
	appGroup      = "/ecs/demo-app"
)

type cwLine struct {
	at                 time.Time
	group, stream, msg string
}

// writeCloudWatch writes a file for each stretch of each day, with perFile
// events or a few more: an invocation is never cut short.
func writeCloudWatch(dir string, r *rand.Rand, o Options, perFile int) ([]string, error) {
	var written []string
	seq := 0
	for d := 0; d < o.Days; d++ {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		var inc [2]time.Time
		if d == o.Days-1 {
			inc = [2]time.Time{day.Add(incidentStart), day.Add(incidentStart + incidentLen)}
		}
		span := 24 * time.Hour / time.Duration(o.FilesPerDay)
		for i := 0; i < o.FilesPerDay; i++ {
			start := day.Add(time.Duration(i) * span)
			var evs []cwLine
			for len(evs) < perFile {
				at := start.Add(time.Duration(r.Int63n(int64(span - 10*time.Second))))
				incident := !at.Before(inc[0]) && at.Before(inc[1])
				switch n := r.Intn(10); {
				case n < 4:
					evs = append(evs, checkoutRun(r, at, incident)...)
				case n < 5:
					evs = append(evs, thumbsRun(r, at)...)
				default:
					evs = append(evs, appLine(r, at, incident))
				}
			}
			sort.SliceStable(evs, func(a, b int) bool { return evs[a].at.Before(evs[b].at) })
			seq++
			p := filepath.Join(dir, "cloudwatch", start.Format("2006/01/02"), logformat.ChunkName(start, "sample", seq, logformat.CloudWatch))
			if err := writeCWFile(p, evs); err != nil {
				return written, err
			}
			written = append(written, p)
		}
		if o.Scanners {
			seq++
			p, err := writePortal(dir, day, seq, o.Seed, o.Days, d == o.Days-1)
			if err != nil {
				return written, err
			}
			written = append(written, p)
		}
	}
	return written, nil
}

func cwUUID(r *rand.Rand) string {
	return fmt.Sprintf("%08x-%04x-4%03x-8%03x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), r.Intn(1<<12), r.Int63n(1<<48))
}

// lambdaRun is the lines of one invocation, from Lambda and the function:
// body is what the function wrote, each line as far into it as it says.
func lambdaRun(r *rand.Rand, at time.Time, group, id string, ms float64, memory, used int, status string, body []cwLine) []cwLine {
	stream := fmt.Sprintf("%s/[$LATEST]%032x", at.Format("2006/01/02"), 1000*len(group)+at.Hour()/3*4+r.Intn(3))
	var out []cwLine
	add := func(t time.Time, msg string) {
		out = append(out, cwLine{at: t, group: group, stream: stream, msg: msg})
	}
	cold := ""
	if r.Intn(25) == 0 {
		cold = fmt.Sprintf("Init Duration: %.2f ms\t", 180+r.Float64()*400)
		add(at.Add(-500*time.Millisecond), "INIT_START Runtime Version: nodejs:22.v31\tRuntime Version ARN: arn:aws:lambda:us-east-1::runtime:0000")
	}
	add(at, "START RequestId: "+id+" Version: $LATEST")
	end := at.Add(time.Duration(ms * float64(time.Millisecond)))
	for _, l := range body {
		add(l.at, l.msg)
	}
	add(end, "END RequestId: "+id)
	add(end, fmt.Sprintf("REPORT RequestId: %s\tDuration: %.2f ms\tBilled Duration: %d ms\tMemory Size: %d MB\tMax Memory Used: %d MB\t%s%s",
		id, ms, int(ms)+1, memory, used, cold, status))
	return out
}

func checkoutRun(r *rand.Rand, at time.Time, incident bool) []cwLine {
	id := cwUUID(r)
	ms := 40 + r.ExpFloat64()*60
	order := 10000 + r.Intn(90000)
	node := func(after float64, level, msg string) cwLine {
		t := at.Add(time.Duration(after * float64(time.Millisecond)))
		return cwLine{at: t, msg: fmt.Sprintf("%s\t%s\t%s\t%s", t.Format("2006-01-02T15:04:05.000Z"), id, level, msg)}
	}
	body := []cwLine{node(2, "INFO", fmt.Sprintf(`{"msg":"checkout started","order_id":%d}`, order))}
	status := ""
	switch n := r.Intn(100); {
	case incident && n < 45:
		ms = 3000
		t := at.Add(3 * time.Second)
		body = append(body, node(1000, "WARN", fmt.Sprintf("Retrying database connection for order %d (attempt 2)", order)),
			cwLine{at: t, msg: fmt.Sprintf("%s %s Task timed out after 3.00 seconds", t.Format("2006-01-02T15:04:05.000Z"), id)})
		status = "Status: timeout"
	case incident && n < 80:
		ms = 1200 + r.Float64()*1500
		body = append(body, node(ms-1, "ERROR", fmt.Sprintf("Error: connect ECONNREFUSED 10.0.4.12:5432 for order %d", order)))
	case n < 1:
		body = append(body, node(ms-1, "ERROR", fmt.Sprintf("Error: card declined for order %d", order)))
	default:
		body = append(body, node(ms-1, "INFO", fmt.Sprintf(`{"msg":"checkout done","order_id":%d}`, order)))
	}
	return lambdaRun(r, at, checkoutGroup, id, ms, 512, 90+r.Intn(60), status, body)
}

func thumbsRun(r *rand.Rand, at time.Time) []cwLine {
	id := cwUUID(r)
	ms := 300 + r.ExpFloat64()*500
	if r.Intn(150) == 0 {
		// Out of memory: Lambda kills the runtime.
		t := at.Add(time.Duration(ms * float64(time.Millisecond)))
		return lambdaRun(r, at, thumbsGroup, id, ms, 256, 256, "Status: error\tError Type: Runtime.OutOfMemory",
			[]cwLine{{at: t, msg: "RequestId: " + id + " Error: Runtime exited with error: signal: killed"}})
	}
	return lambdaRun(r, at, thumbsGroup, id, ms, 256, 120+r.Intn(110), "", nil)
}

func appLine(r *rand.Rand, at time.Time, incident bool) cwLine {
	fields := map[string]any{"level": "info", "time": at.Format("2006-01-02T15:04:05.000Z"), "msg": "request served",
		"requestId": cwUUID(r), "path": pick(r, []string{"/", "/cart", "/checkout", "/products"}), "ms": 5 + r.Intn(80)}
	switch n := r.Intn(100); {
	case incident && n < 50:
		fields["level"], fields["msg"], fields["path"] = "error", "checkout failed: invocation of checkout timed out or failed", "/checkout"
	case n < 3:
		fields["level"], fields["msg"] = "warn", fmt.Sprintf("slow query: %d ms", 500+r.Intn(1500))
	}
	b, _ := json.Marshal(fields)
	return cwLine{at: at, group: appGroup, stream: fmt.Sprintf("web/web/%032x", 0xa0+r.Intn(3)), msg: string(b)}
}

func writeCWFile(path string, evs []cwLine) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	enc := json.NewEncoder(zw)
	for i, e := range evs {
		if err := enc.Encode(struct {
			Timestamp     int64  `json:"timestamp"`
			IngestionTime int64  `json:"ingestionTime"`
			LogGroup      string `json:"logGroup"`
			LogStream     string `json:"logStream"`
			ID            string `json:"id"`
			Message       string `json:"message"`
		}{e.at.UnixMilli(), e.at.Add(900 * time.Millisecond).UnixMilli(), e.group, e.stream,
			fmt.Sprintf("%056d", e.at.UnixMilli()*1000+int64(i%1000)), e.msg}); err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

const apiGroup = "/aws/lambda/shop-api"

// writeCWLinked writes what the applications logged about the orders
// placed and the requests that failed: the Lambda function behind
// the API (calls), whose request ID the API's log has, and the service
// behind the load balancer (hits), by the X-Ray trace ID it was sent, and
// who was signed in where some of those came from. ""
// when there is nothing to write.
func writeCWLinked(dir string, r *rand.Rand, start time.Time, i int, hits []albHit, calls []apiCall, people homes) (string, error) {
	var evs []cwLine
	pull := "app"
	for _, h := range hits {
		evs = append(evs, signedIn(h, start, people)...)
		if h.took < 0 || h.verb != "POST" && h.status != "500" {
			continue // it never reached the service, or says nothing
		}
		evs = append(evs, appRequest(r, h)...)
	}
	for _, c := range calls {
		pull = "api"
		if c.integID == "-" || c.verb != "POST" && c.status < 500 {
			continue
		}
		evs = append(evs, apiRun(r, c)...)
	}
	if len(evs) == 0 {
		return "", nil
	}
	sort.SliceStable(evs, func(a, b int) bool { return evs[a].at.Before(evs[b].at) })
	p := filepath.Join(dir, "cloudwatch", start.Format("2006/01/02"), logformat.ChunkName(start, pull, i+1, logformat.CloudWatch))
	return p, writeCWFile(p, evs)
}

// appRequest is what the service logs about a request: it writes the trace
// ID from the load balancer's X-Amzn-Trace-Id header on the first line, and
// its own request ID on each.
func appRequest(r *rand.Rand, h albHit) []cwLine {
	id, stream := cwUUID(r), fmt.Sprintf("web/web/%032x", 0xa0+r.Intn(3))
	line := func(at time.Time, level, msg string, more map[string]any) cwLine {
		f := map[string]any{"level": level, "time": at.Format("2006-01-02T15:04:05.000Z"), "msg": msg, "requestId": id}
		for k, v := range more {
			f[k] = v
		}
		b, _ := json.Marshal(f)
		return cwLine{at: at, group: appGroup, stream: stream, msg: string(b)}
	}
	end := h.at.Add(h.took)
	out := []cwLine{line(h.at.Add(h.took/20), "info", h.verb+" "+h.path, map[string]any{"traceId": h.root})}
	if h.status == "500" {
		return append(out, line(end.Add(-h.took/10), "error", "query failed: canceling statement due to lock timeout", map[string]any{"table": "stock"}),
			line(end, "error", "request failed", map[string]any{"status": 500, "ms": h.took.Milliseconds()}))
	}
	return append(out, line(end, "info", "request served", map[string]any{"status": h.status, "ms": h.took.Milliseconds()}))
}

// apiRun is the invocation that answered a request to the API, with the
// request's X-Ray trace on its REPORT line.
func apiRun(r *rand.Rand, c apiCall) []cwLine {
	start := c.at.Add(3 * time.Millisecond)
	node := func(after float64, level, msg string) cwLine {
		t := start.Add(time.Duration(after * float64(time.Millisecond)))
		return cwLine{at: t, msg: fmt.Sprintf("%s\t%s\t%s\t%s", t.Format("2006-01-02T15:04:05.000Z"), c.integID, level, msg)}
	}
	body := []cwLine{node(1, "INFO", fmt.Sprintf(`{"msg":"%s %s","apiRequestId":"%s"}`, c.verb, c.route, c.id))}
	status := ""
	switch {
	case c.status == 504:
		t := start.Add(30 * time.Second)
		body = append(body, node(5000, "WARN", "no answer from inventory.internal after 5000 ms, trying again"),
			cwLine{at: t, msg: fmt.Sprintf("%s %s Task timed out after 30.00 seconds", t.Format("2006-01-02T15:04:05.000Z"), c.integID)})
		status = "Status: timeout"
	case c.status >= 500:
		body = append(body, node(c.ms*0.9, "ERROR", "Error: inventory.internal answered 503"))
	default:
		body = append(body, node(c.ms*0.9, "INFO", fmt.Sprintf(`{"msg":"done","status":%d}`, c.status)))
	}
	return lambdaRun(r, start, apiGroup, c.integID, c.ms, 512, 90+r.Intn(60), status+"\nXRAY TraceId: "+c.xray+"\tSegmentId: "+fmt.Sprintf("%016x", r.Int63())+"\tSampled: true", body)
}
