package sample

import (
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"strings"
	"time"
)

// The load balancer's health check logs: each of its two nodes checks each
// target of the access logs on a fixed interval. In the incident, the
// target that stops answering requests fails its checks too, most of the
// time, and the others answer slowly. In the daily deploy, a new target
// answers 503 until it is ready to take requests.

func init() {
	Formats = append(Formats, "alb-health")
	layouts["alb-health"] = layout{gzip: true}
}

const (
	healthGroup = "demo-targets"
	// The least time between a node's checks of a target: the default of
	// a target group.
	healthEvery = 30 * time.Second
	// A new target is checked for this long before it takes requests, and
	// passes for the last third of it.
	healthWarmup = 90 * time.Second
)

var healthNodes = []string{"10.0.0.10", "10.0.0.11"}

// healthTargets are the targets checked at ts, and which of them are
// still starting.
func healthTargets(ts time.Time) (targets []string, starting map[string]bool) {
	targets = append(targets, targetsAt(ts)...)
	starting = map[string]bool{}
	for _, t := range targetsAt(ts.Add(healthWarmup)) {
		known := false
		for _, have := range targets {
			known = known || have == t
		}
		if !known {
			targets = append(targets, t)
			starting[t] = true
		}
	}
	return targets, starting
}

// writeHealthLogs writes a file for each node and stretch of each day,
// with about perFile checks between the nodes: fewer checks than a real
// load balancer makes, if need be, but one a minute in the incident.
func writeHealthLogs(dir string, r *rand.Rand, o Options, perFile int) ([]string, error) {
	var written []string
	span := 24 * time.Hour / time.Duration(o.FilesPerDay)
	every := span * time.Duration(len(healthNodes)*len(targetSets[0])) / time.Duration(perFile)
	every = max(every.Round(time.Second), healthEvery)
	for d := 0; d < o.Days; d++ {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		from, to := day.Add(incidentStart), day.Add(incidentStart+incidentLen)
		if d != o.Days-1 {
			from, to = time.Time{}, time.Time{}
		}
		for i := 0; i < o.FilesPerDay; i++ {
			start := day.Add(time.Duration(i) * span)
			for n, node := range healthNodes {
				var stamps []time.Time
				var lines []string
				// The nodes don't check in step.
				for t := start.Add(time.Duration(1+n*7)*time.Second + time.Duration(r.Intn(1e6))*time.Microsecond); t.Before(start.Add(span)); {
					incident := !t.Before(from) && t.Before(to)
					targets, starting := healthTargets(t)
					for k, target := range targets {
						at := t.Add(time.Duration(k) * 40 * time.Millisecond)
						stamps = append(stamps, at)
						lines = append(lines, healthLine(r, at, node, target, starting[target] && r.Intn(3) > 0, incident && target == targetsAt(t)[2], incident))
					}
					step := every
					if near := t.Add(step).After(from) && t.Before(to); near || len(starting) > 0 {
						step = min(step, time.Minute)
					}
					t = t.Add(step)
				}
				k := 0
				lay := layouts["alb-health"]
				lay.line = func(*rand.Rand, time.Time, bool) string {
					k++
					return lines[k-1]
				}
				p := filepath.Join(dir, "health-check-logs", dayDirs(filepath.Join("AWSLogs", account, "elasticloadbalancing", region), day),
					fmt.Sprintf("health_check_log_%s_elasticloadbalancing_%s_%s_%s_%s_%08x.log.gz",
						account, region, strings.ReplaceAll(lb, "/", "."), start.Format("20060102T1504Z"), node, r.Uint32()))
				if err := writeFile(p, lay, r, stamps, [2]time.Time{}); err != nil {
					return written, err
				}
				written = append(written, p)
			}
		}
	}
	return written, nil
}

// healthLine is one check: of a target that is starting, or down, or, in
// the incident, one of the others, which are slow.
func healthLine(r *rand.Rand, at time.Time, node, target string, starting, down, incident bool) string {
	secs := math.Max(0.0006, math.Exp(r.NormFloat64()*0.4)*0.0016)
	status, code, reason := "PASS", "200", "-"
	x := r.Float64()
	switch {
	case starting:
		status, code, reason = "FAIL", "503", "TargetError"
	case down && x < 0.75:
		status, code, reason, secs = "FAIL", "-", "TimedOut", 5+r.Float64()*0.01
	case down && x < 0.9:
		status, code, reason = "FAIL", "-", "ConnectionReset"
	case incident:
		secs *= 40
	case x < 0.0005: // a check lost now and then
		status, code, reason, secs = "FAIL", "-", "TimedOut", 5+r.Float64()*0.01
	}
	return strings.Join([]string{"http", at.UTC().Format(tsLayout), fmt.Sprintf("%.9f", secs), target + ":8080", healthGroup,
		status, code, reason, lb, node}, " ")
}
