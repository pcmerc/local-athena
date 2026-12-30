package sample

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"time"
)

// What Write adds with Scanners to the logs of the network: in the small
// hours of the last day one of the shop's own servers looks for open ports
// around it, and later sends what it found out in the names it looks up.
const (
	intruderIP   = "10.0.3.99" // leakyHost
	scanAt       = 4*time.Hour + 6*time.Minute
	scanPorts    = 60
	tunnelAt     = 5*time.Hour + 8*time.Minute
	tunnelled    = 80
	intruderInst = "i-0badc0ffee0000001"
)

// intruders are the formats that have it, and the lines: when each is of,
// and what it says.
var intruders = map[string]func(r *rand.Rand, day time.Time) (stamps []time.Time, line func(i int) string){
	"vpc": func(r *rand.Rand, day time.Time) ([]time.Time, func(int) string) {
		at := make([]time.Time, 3*scanPorts) // three servers' first ports and some more, in nine minutes
		for i := range at {
			at[i] = day.Add(scanAt + time.Duration(i)*3*time.Second)
		}
		return at, func(i int) string {
			port, action := 1+i/3*17, "REJECT"
			if i/3 == 0 {
				port, action = 443, "ACCEPT"
			}
			start := at[i].Unix() / 60 * 60
			return fmt.Sprintf("12 %s eni-0badc0ffee000000a %s 10.0.9.%d %d %d 6 1 40 %d %d %s OK %s use1-az2 %s egress - - - - - worker production - - - - - -",
				account, intruderIP, 21+i%3, 40000+r.Intn(20000), port, start, start+60, action, vpcID, intruderInst)
		}
	},
	"resolver": func(r *rand.Rand, day time.Time) ([]time.Time, func(int) string) {
		at := make([]time.Time, tunnelled)
		for i := range at {
			at[i] = day.Add(tunnelAt + time.Duration(i*15+r.Intn(10))*time.Second)
		}
		return at, func(i int) string {
			return fmt.Sprintf(`{"version":"1.100000","account_id":"%s","region":"%s","vpc_id":"%s","query_timestamp":"%s","query_name":"%016x%016x.%s.","query_type":"TXT","query_class":"IN","rcode":"NXDOMAIN","answers":[],"srcaddr":"%s","srcport":"%d","transport":"UDP","srcids":{"instance":"%s"}}`,
				account, region, vpcID, at[i].UTC().Format("2006-01-02T15:04:05.000Z"), r.Uint64(), r.Uint64(), tunnel, intruderIP, 1024+r.Intn(64512), intruderInst)
		}
	},
}

// writeIntruder writes it as one more file of a format's logs for day; ""
// for a format without.
func writeIntruder(dir, format string, r *rand.Rand, day time.Time, files int) (string, error) {
	logs := intruders[format]
	if logs == nil {
		return "", nil
	}
	stamps, line := logs(r, day)
	lay := layouts[format]
	path := filepath.Join(dir, lay.path(r, day, stamps[0], files))
	i := 0
	lay.line = func(*rand.Rand, time.Time, bool) string { i++; return line(i - 1) }
	return path, writeFile(path, lay, r, stamps, [2]time.Time{})
}
