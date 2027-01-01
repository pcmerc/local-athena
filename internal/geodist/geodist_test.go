package geodist

import (
	"regexp"
	"strings"
	"testing"
)

func TestApart(t *testing.T) {
	for _, c := range []struct {
		a, b     string
		from, to int // km
	}{
		{"US", "US", 0, 0}, {"US", "CA", 0, 0}, {"US", "MX", 0, 0}, {"DE", "FR", 0, 0}, {"FR", "GB", 0, 0}, {"us", "ca", 0, 0},
		{"US", "VN", 6500, 11000}, {"US", "GB", 3500, 5300}, {"US", "RU", 2000, 7500}, {"DE", "VN", 7000, 9500}, {"DE", "RU", 500, 1700},
		{"AU", "NZ", 1000, 2300}, {"SG", "NL", 9500, 10600}, {"JP", "US", 3000, 6500}, {"FJ", "WS", 300, 1200},
	} {
		for _, p := range [][2]string{{c.a, c.b}, {c.b, c.a}} {
			km, ok := Apart(p[0], p[1])
			if !ok || km < c.from || km > c.to {
				t.Errorf("%s and %s are %d km apart (%v), want %d to %d", p[0], p[1], km, ok, c.from, c.to)
			}
		}
	}
	for _, p := range [][2]string{{"US", ""}, {"ZZ", "US"}, {"ZZ", "ZZ"}, {"", ""}} {
		if km, ok := Apart(p[0], p[1]); ok {
			t.Errorf("%q and %q are %d km apart", p[0], p[1], km)
		}
	}
}

// Each line of the table reads, so that none of it is left out quietly.
func TestCities(t *testing.T) {
	if len(countries) < 245 {
		t.Errorf("%d countries", len(countries))
	}
	line := regexp.MustCompile(`^[A-Z]{2}( -?\d{1,2}\.\d,-?\d{1,3}\.\d)+$`)
	last := ""
	for _, l := range strings.Split(strings.TrimSpace(cities), "\n") {
		if !line.MatchString(l) {
			t.Errorf("line %q", l)
		}
		if l[:2] <= last {
			t.Errorf("%s comes after %s", l[:2], last)
		}
		last = l[:2]
	}
	for c, ps := range countries {
		for _, p := range ps {
			if p.lat < -90 || p.lat > 90 || p.lon < -180 || p.lon > 180 || p.lat == 0 && p.lon == 0 {
				t.Errorf("%s has a city at %v", c, p)
			}
		}
	}
}
