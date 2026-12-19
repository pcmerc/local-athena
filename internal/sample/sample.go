// Package sample writes synthetic ALB access logs laid out the way S3 stores them.
package sample

import (
	"compress/gzip"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	account = "123456789012"
	region  = "us-east-1"
	lb      = "app/demo-alb/50dc6c495c0c9188"
)

var (
	targetGroup = fmt.Sprintf("arn:aws:elasticloadbalancing:%s:%s:targetgroup/demo-targets/73e2d6bc24d8a067", region, account)
	cert        = fmt.Sprintf("arn:aws:acm:%s:%s:certificate/12345678-1234-1234-1234-123456789012", region, account)
	paths       = []struct {
		verb, path string
		base       float64
	}{
		{"GET", "/", 0.010}, {"GET", "/api/items", 0.045}, {"GET", "/api/items/42", 0.020},
		{"POST", "/api/orders", 0.180}, {"GET", "/api/search?q=shoes&page=2", 0.350},
		{"GET", "/static/app.js", 0.002}, {"GET", "/health", 0.001}, {"PUT", "/api/profile", 0.090},
	}
	agents = []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
		"curl/8.7.1", "ELB-HealthChecker/2.0", "python-requests/2.32.3",
	}
	targets = []string{"10.0.1.15", "10.0.2.27", "10.0.3.41"}
)

const tsLayout = "2006-01-02T15:04:05.000000Z"

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.Intn(len(xs))] }

// Line returns one synthetic ALB log line for a response sent at ts.
func Line(r *rand.Rand, ts time.Time) string { return line(r, ts, false) }

// The incident Write stages on the last day, so the dashboard has something
// to find: one target stops answering (502s and 504s) and the others slow
// down under the extra load.
const (
	incidentStart = 14*time.Hour + 5*time.Minute
	incidentLen   = 30 * time.Minute
)

func line(r *rand.Rand, ts time.Time, incident bool) string {
	p := pick(r, paths)
	scheme := pick(r, []string{"https", "https", "https", "http"})
	port := 443
	if scheme == "http" {
		port = 80
	}
	client := fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254))
	if r.Float64() < 0.02 {
		client = fmt.Sprintf("2001:db8::%x", 1+r.Intn(9999))
	}
	target := pick(r, targets)
	var elbCode, tgtCode, targetS, tgtField, reqS, respS, errReason string
	slow := 1.0
	if incident {
		slow = 4
	}
	switch x := r.Float64(); {
	case incident && target == targets[2] && x < 0.75:
		elbCode, tgtCode, targetS, tgtField, reqS, respS = "502", "-", "-1", target+":8080", "0.000", "-1"
		errReason = "TargetConnectionError"
		if x < 0.25 {
			elbCode, errReason = "504", "-"
		}
	case x < 0.01: // client closed the connection before the target answered
		elbCode, tgtCode, targetS, tgtField, reqS, respS, errReason = "460", "-", "-1", "-", "-1", "-1", "-"
	case x < 0.03:
		elbCode, tgtCode, targetS, tgtField = "502", "-", "-1", target+":8080"
		reqS, respS, errReason = "0.000", "-1", "TargetConnectionError"
	default:
		w := r.Intn(100)
		switch {
		case w < 80:
			tgtCode = "200"
		case w < 85:
			tgtCode = "201"
		case w < 93:
			tgtCode = "304"
		case w < 98:
			tgtCode = "404"
		default:
			tgtCode = "500"
		}
		elbCode = tgtCode
		targetS = fmt.Sprintf("%.3f", math.Max(0.001, math.Exp(r.NormFloat64()*0.6)*p.base*slow))
		tgtField, reqS, respS, errReason = target+":8080", "0.000", "0.000", "-"
	}
	var secs float64
	fmt.Sscan(targetS, &secs)
	created := ts.Add(-time.Duration(math.Max(0, secs) * float64(time.Second)))
	cipher, proto := "ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2"
	domain, certF := `"shop.example.com"`, `"`+cert+`"`
	if scheme == "http" {
		cipher, proto, domain, certF = "-", "-", `"-"`, `"-"`
	}
	typ := scheme
	if scheme == "https" && r.Float64() < 0.3 {
		typ = "h2"
	}
	fields := []string{
		typ, ts.UTC().Format(tsLayout), lb,
		fmt.Sprintf("%s:%d", client, 1024+r.Intn(64512)), tgtField,
		reqS, targetS, respS, elbCode, tgtCode,
		fmt.Sprint(100 + r.Intn(1900)), fmt.Sprint(200 + r.Intn(49800)),
		fmt.Sprintf(`"%s %s://shop.example.com:%d%s HTTP/1.1"`, p.verb, scheme, port, p.path),
		`"` + pick(r, agents) + `"`, cipher, proto, targetGroup,
		fmt.Sprintf(`"Root=1-%08x-%024x"`, ts.Unix(), r.Uint64()), domain, certF, fmt.Sprint(r.Intn(3)),
		created.UTC().Format(tsLayout), `"forward"`, `"-"`, `"` + errReason + `"`,
		`"` + tgtField + `"`, `"` + tgtCode + `"`, `"-"`, `"-"`, fmt.Sprintf("TID_%016x", r.Uint64()),
		`"-"`, `"-"`, `"-"`,
	}
	return strings.Join(fields, " ")
}

// Options control Write.
type Options struct {
	Days        int
	Rows        int
	Seed        int64
	FilesPerDay int
	End         time.Time // last day; default 2026-12-15
}

// Write creates gzipped logs under dir/AWSLogs/... and returns their paths.
func Write(dir string, o Options) ([]string, error) {
	if o.Days <= 0 {
		o.Days = 3
	}
	if o.Rows <= 0 {
		o.Rows = 10000
	}
	if o.FilesPerDay <= 0 {
		o.FilesPerDay = 4
	}
	if o.End.IsZero() {
		o.End = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	}
	r := rand.New(rand.NewSource(o.Seed))
	perFile := max(1, o.Rows/(o.Days*o.FilesPerDay))
	var written []string
	for d := 0; d < o.Days; d++ {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		folder := filepath.Join(dir, "AWSLogs", account, "elasticloadbalancing", region, day.Format("2006"), day.Format("01"), day.Format("02"))
		if err := os.MkdirAll(folder, 0o755); err != nil {
			return written, err
		}
		span := 24 * time.Hour / time.Duration(o.FilesPerDay)
		for i := 0; i < o.FilesPerDay; i++ {
			start := day.Add(time.Duration(i) * span)
			stamps := make([]time.Time, perFile)
			for j := range stamps {
				stamps[j] = start.Add(time.Duration(r.Int63n(int64(span))))
			}
			sort.Slice(stamps, func(a, b int) bool { return stamps[a].Before(stamps[b]) })
			name := fmt.Sprintf("%s_elasticloadbalancing_%s_%s_%s_10.0.0.%d_%08x.log.gz",
				account, region, strings.ReplaceAll(lb, "/", "."), start.Format("20060102T1504Z"), i+10, r.Uint32())
			path := filepath.Join(folder, name)
			var inc [2]time.Time
			if d == o.Days-1 {
				inc = [2]time.Time{day.Add(incidentStart), day.Add(incidentStart + incidentLen)}
			}
			if err := writeGzip(path, r, stamps, inc); err != nil {
				return written, err
			}
			written = append(written, path)
		}
	}
	return written, nil
}

// writeGzip writes a line per stamp; those inside inc are part of the incident.
func writeGzip(path string, r *rand.Rand, stamps []time.Time, inc [2]time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	for _, ts := range stamps {
		in := !ts.Before(inc[0]) && ts.Before(inc[1])
		if _, err := fmt.Fprintln(zw, line(r, ts, in)); err != nil {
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
