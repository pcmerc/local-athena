package sample

import (
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The load balancer's connection logs: a line for each connection its
// requests came on, under the same conn_trace_id the access logs give
// them, and the connections that never got as far as a request. Those
// are a partner calling the mutual-TLS listener on port 8443, whose client
// certificate runs out on the last day at partnerExpires, after which
// every call fails, and a scanner trying the same listener with a
// self-signed certificate.

const (
	partnerIP      = "192.0.2.80"
	partnerSubject = "CN=orders.partner.example,O=Example Partner Ltd,C=GB"
	partnerSerial  = "5C3F0A9E21B7D4E6"
	partnerExpires = 11 * time.Hour // on the last day
	mtlsPort       = 8443
)

func init() {
	Formats = append(Formats, "alb-conn")
	layouts["alb-conn"] = layout{gzip: true, path: connLogPath}
}

// connLogPath is where AWS puts them: under a prefix of their own (the
// one the load balancer's settings give), named like the access logs
// with conn_log_ in front.
func connLogPath(r *rand.Rand, day, start time.Time, i int) string {
	return filepath.Join("connection-logs", dayDirs(filepath.Join("AWSLogs", account, "elasticloadbalancing", region), day),
		fmt.Sprintf("conn_log_%s_elasticloadbalancing_%s_%s_%s_10.0.0.%d_%08x.log.gz",
			account, region, strings.ReplaceAll(lb, "/", "."), start.Format("20060102T1504Z"), i+10, r.Uint32()))
}

// connEntry is one connection log line, and when it was.
type connEntry struct {
	at   time.Time
	line string
}

// writeConnLogs writes the connection log file for an access log file's
// requests (hits) and the span [start, start+span) of day; end is the
// last day.
func writeConnLogs(dir string, r *rand.Rand, day, start time.Time, span time.Duration, i int, hits []albHit, end time.Time) (string, error) {
	var entries []connEntry
	for _, h := range hits {
		listener := 443
		if h.scheme == "http" {
			listener = 80
		}
		hs := handshake(r, h.proto, false)
		at := h.at.Add(-time.Duration(r.Int63n(int64(50 * time.Millisecond)))).Add(-time.Duration(hs * float64(time.Second)))
		entries = append(entries, connEntry{at, connLine(at, h.client, h.port, listener, h.proto, h.cipher, hs, "-", "-", "-", tlsStatus(h.proto), h.connID)})
	}
	// The partner calls every few minutes, around the clock, with the
	// certificate that runs out on the last day.
	last := day.Equal(end)
	expires := end.Add(partnerExpires)
	validity := fmt.Sprintf("NotBefore=%s;NotAfter=%s",
		expires.AddDate(-1, 0, 0).Format("2006-01-02T15:04:05Z"), expires.Format("2006-01-02T15:04:05Z"))
	for t := start.Add(time.Duration(r.Int63n(int64(3 * time.Minute)))); t.Before(start.Add(span)); t = t.Add(2*time.Minute + time.Duration(r.Int63n(int64(4*time.Minute)))) {
		status, hs := "Success", handshake(r, "TLSv1.3", true)
		if !t.Before(expires) {
			status, hs = "Failed:ClientCertExpired", -1
		}
		entries = append(entries, connEntry{t, connLine(t, partnerIP, 1024+r.Intn(64512), mtlsPort, "TLSv1.3", "TLS_AES_128_GCM_SHA256", hs,
			`"`+partnerSubject+`"`, validity, partnerSerial, status, fmt.Sprintf("TID_%016x", r.Uint64()))})
	}
	// The scanner, for a few minutes of the last day's small hours.
	if last {
		from, to := day.Add(3*time.Hour+12*time.Minute), day.Add(3*time.Hour+16*time.Minute)
		for t := from; t.Before(to); t = t.Add(time.Duration(5+r.Intn(10)) * time.Second) {
			if t.Before(start) || !t.Before(start.Add(span)) {
				continue
			}
			v := fmt.Sprintf("NotBefore=%s;NotAfter=%s", day.AddDate(0, 0, -2).Format("2006-01-02T15:04:05Z"), day.AddDate(10, 0, 0).Format("2006-01-02T15:04:05Z"))
			entries = append(entries, connEntry{t, connLine(t, scannerIP, 1024+r.Intn(64512), mtlsPort, "TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", -1,
				`"CN=localhost"`, v, fmt.Sprintf("%016X", r.Uint64()), "Failed:ClientCertUntrusted", fmt.Sprintf("TID_%016x", r.Uint64()))})
		}
	}
	sort.SliceStable(entries, func(a, b int) bool { return entries[a].at.Before(entries[b].at) })
	stamps := make([]time.Time, len(entries))
	for k, e := range entries {
		stamps[k] = e.at
	}
	k := 0
	lay := layouts["alb-conn"]
	lay.line = func(*rand.Rand, time.Time, bool) string {
		k++
		return entries[k-1].line
	}
	path := filepath.Join(dir, connLogPath(r, day, start, i))
	return path, writeFile(path, lay, r, stamps, [2]time.Time{})
}

// writeConnStandalone writes connection logs without access logs: for
// the requests the access logs would have had.
func writeConnStandalone(dir string, r *rand.Rand, o Options, perFile int) ([]string, error) {
	var written []string
	for d := 0; d < o.Days; d++ {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		span := 24 * time.Hour / time.Duration(o.FilesPerDay)
		last := d == o.Days-1
		for i := 0; i < o.FilesPerDay; i++ {
			start := day.Add(time.Duration(i) * span)
			hits := make([]albHit, 0, perFile)
			stamps := make([]time.Time, perFile)
			for j := range stamps {
				stamps[j] = start.Add(time.Duration(r.Int63n(int64(span))))
			}
			sortTimes(stamps)
			for _, ts := range stamps {
				in := last && !ts.Before(day.Add(incidentStart)) && ts.Before(day.Add(incidentStart+incidentLen))
				_, h := albLine(r, ts, in)
				hits = append(hits, h)
			}
			p, err := writeConnLogs(dir, r, day, start, span, i, hits, o.End)
			if err != nil {
				return written, err
			}
			written = append(written, p)
		}
	}
	return written, nil
}

// handshake is seconds for a TLS handshake: TLS 1.3 takes one round
// trip, older versions two, a client certificate a little longer; -1 for
// no TLS.
func handshake(r *rand.Rand, proto string, mtls bool) float64 {
	base := 0.007
	switch proto {
	case "-", "":
		return -1
	case "TLSv1.3":
		base = 0.004
	case "TLSv1", "TLSv1.1":
		base = 0.012
	}
	if mtls {
		base += 0.006
	}
	return math.Max(0.001, math.Exp(r.NormFloat64()*0.5)*base)
}

func tlsStatus(proto string) string {
	if proto == "-" || proto == "" {
		return "-"
	}
	return "Success"
}

// connLine is a connection log line, fields in AWS's order; hs < 0 is "-".
func connLine(at time.Time, client string, port, listener int, proto, cipher string, hs float64,
	subject, validity, serial, status, connID string) string {
	h := "-"
	if hs >= 0 {
		h = fmt.Sprintf("%.3f", hs)
	}
	return strings.Join([]string{
		at.UTC().Format(tsLayout), client, fmt.Sprint(port), fmt.Sprint(listener), dash(proto), dash(cipher), h,
		subject, validity, serial, status, connID,
	}, " ")
}
