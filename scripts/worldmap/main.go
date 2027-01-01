// Worldmap makes internal/server/static/world.json, the outlines of the
// countries on the web page's map, from Natural Earth's, which are in the
// public domain. It takes them as the npm package world-atlas has them:
//
//	curl -O https://registry.npmjs.org/world-atlas/-/world-atlas-2.0.2.tgz
//	tar xzf world-atlas-2.0.2.tgz
//	go run ./scripts/worldmap package/countries-50m.json internal/server/static/world.json
//
// The map goes by the codes of ISO 3166, as the GeoIP data does: what has a
// code of its own there is one of its own here (French Guiana), and what
// has none is part of the country ISO has it under (Crimea, Northern Cyprus,
// Somaliland). That says what an address is counted as, and nothing else.
//
// The countries are drawn in the Equal Earth projection, so that how much of
// the map is shaded is how much of the world is, in whole units of a map
// 10,000 wide: {"w": …, "h": …, "land": {"FR": {"d": "m…", "p": [x, y]}}}.
// d is an SVG path, p the middle of its largest part, and small marks those
// too small to see, which the page draws a dot for.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"slices"
	"strings"
)

const (
	wide = 10000
	// middle is the meridian in the middle: 11° East, so that the edge runs
	// through the Bering Strait, and Russia is in one piece.
	middle = 11
	// The map ends south of Cape Horn: Antarctica has no clients.
	north, south = 84, -56.5
	// loose is how far a border may be from where it is, and tiny the
	// smallest island kept, in units.
	loose, tiny = 2.2, 20
	// dot is how large a country is that needs no dot, in units².
	dot = 600
)

type topology struct {
	Transform struct{ Scale, Translate [2]float64 }
	Arcs      [][][2]float64
	Objects   map[string]struct {
		Geometries []struct {
			ID         string
			Type       string
			Arcs       json.RawMessage
			Properties struct{ Name string }
		}
	}
}

// point is a place on the map.
type point struct{ x, y int }

type land struct {
	D     string `json:"d,omitempty"`
	P     [2]int `json:"p"`
	Small bool   `json:"small,omitempty"`
}

// unnamed are the outlines without a number, by name. The Siachen Glacier
// has no code, and is land of no country here.
var unnamed = map[string]string{"Kosovo": "XK", "N. Cyprus": "CY", "Somaliland": "SO", "Siachen Glacier": "", "Indian Ocean Ter.": "CX"}

// parts are those with a code of their own that the outlines have under
// another country: what is in the box, by longitude and latitude.
var parts = []struct {
	of, code                 string
	west, east, south, north float64
}{
	{"FR", "GF", -55, -51, 1, 6.5}, {"FR", "GP", -62, -60.9, 15.7, 16.7}, {"FR", "MQ", -61.4, -60.7, 14.2, 15}, {"FR", "RE", 55, 56, -21.6, -20.7},
	{"FR", "YT", 44.9, 45.4, -13.1, -12.5}, {"NO", "SJ", -10, 40, 73.5, 82}, {"NO", "SJ", -10, -7, 70, 72}, {"NO", "BV", 3, 4, -55, -54},
	{"NL", "BQ", -69, -62, 11.5, 18}, {"RU", "UA", 32.3, 36.7, 44.2, 46.3}, {"CX", "CC", 96, 98, -13, -11},
}

// points are places that the outlines leave out, with a code of their own.
var points = map[string][2]float64{"GI": {-5.35, 36.14}, "TV": {179.2, -8.52}, "TK": {-171.8, -9.17}, "UM": {166.6, 19.3}}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("usage: worldmap countries-50m.json world.json")
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	var t topology
	if err := json.Unmarshal(b, &t); err != nil {
		log.Fatal(err)
	}
	codes := map[string]string{}
	for _, c := range strings.Fields(numbers) {
		codes[c[:3]] = c[3:]
	}
	// The lines, in degrees. One that crosses the 180th meridian goes on past
	// it, to 181° say.
	arcs := make([][][2]float64, len(t.Arcs))
	for i, a := range t.Arcs {
		var x, y, turn, was float64
		for k, d := range a {
			x, y = x+d[0], y+d[1]
			lon := x*t.Transform.Scale[0] + t.Transform.Translate[0]
			if k > 0 {
				turn -= around(lon + turn - was)
			}
			was = lon + turn
			arcs[i] = append(arcs[i], [2]float64{was, y*t.Transform.Scale[1] + t.Transform.Translate[1]})
		}
	}
	// A border is the same line for both of its countries.
	type placed struct {
		arc   int
		shift float64
	}
	drawn := map[placed][]point{}
	// Each country's edges. An edge two of its parts share is no border.
	edges, where := map[string]map[[2]point]bool{}, map[string]point{}
	for _, g := range t.Objects["countries"].Geometries {
		code, ok := codes[g.ID]
		if !ok {
			if code, ok = unnamed[g.Properties.Name]; !ok {
				log.Fatalf("what is %s (%s)?", g.Properties.Name, g.ID)
			}
		}
		if code == "AQ" {
			continue
		}
		var polys [][][]int
		if g.Type == "Polygon" {
			polys = make([][][]int, 1)
			err = json.Unmarshal(g.Arcs, &polys[0])
		} else {
			err = json.Unmarshal(g.Arcs, &polys)
		}
		if err != nil {
			log.Fatal(g.Properties.Name, ": ", err)
		}
		for _, rings := range polys {
			of := code
			for i, ring := range rings {
				// Each line goes on where the one before it ends, and the whole
				// is on the map.
				shifts := make([]float64, len(ring))
				var lon, lat, n, end float64
				for k, a := range ring {
					line := arcs[max(a, ^a)]
					from, to := line[0][0], line[len(line)-1][0]
					if a < 0 {
						from, to = to, from
					}
					if k > 0 {
						shifts[k] = -around(from - end)
					}
					end = to + shifts[k]
					for _, p := range line {
						lon, lat, n = lon+p[0]+shifts[k], lat+p[1], n+1
					}
				}
				lon, lat = lon/n, lat/n
				on := 0.0
				if lon < middle-180 {
					on = 360
				} else if lon > middle+180 {
					on = -360
				}
				if i == 0 { // the outer one: the others are holes in it
					for _, p := range parts {
						if p.of == code && lon > p.west && lon < p.east && lat > p.south && lat < p.north {
							of = p.code
						}
					}
				}
				if edges[of] == nil {
					edges[of] = map[[2]point]bool{}
					where[of] = project(lon+on, lat)
				}
				for k, a := range ring {
					i := placed{max(a, ^a), shifts[k] + on}
					if drawn[i] == nil {
						drawn[i] = simpler(arcs[i.arc], i.shift)
					}
					line := slices.Clone(drawn[i])
					if a < 0 {
						slices.Reverse(line)
					}
					for k := 1; k < len(line); k++ {
						p, q := line[k-1], line[k]
						if p == q {
							continue
						}
						if edges[of][[2]point{q, p}] {
							delete(edges[of], [2]point{q, p})
							continue
						}
						edges[of][[2]point{p, q}] = true
					}
				}
			}
		}
	}
	top, bottom := project(middle, north).y, project(middle, south).y
	out := map[string]*land{}
	for code, es := range edges {
		out[code] = draw(es, where[code], top)
	}
	for code, p := range points {
		if out[code] == nil {
			lon := p[0]
			if lon < middle-180 {
				lon += 360
			}
			at := project(lon, p[1])
			out[code] = &land{P: [2]int{at.x, at.y - top}, Small: true}
		}
	}
	j, err := json.Marshal(map[string]any{"w": wide, "h": bottom - top, "land": out})
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[2], append(j, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d countries, %d bytes\n", len(out), len(j)+1)
}

// around is how many whole turns of the globe, in degrees, are in a
// difference of two longitudes.
func around(d float64) float64 { return math.Round(d/360) * 360 }

// project is where a place is on the map, in the Equal Earth projection
// (Šavrič, Patterson and Jenny, 2018).
func project(lon, lat float64) point {
	const a1, a2, a3, a4 = 1.340264, -0.081106, 0.000893, 0.003796
	m := math.Sqrt(3) / 2
	half := math.Pi / (m * a1) // x at the edge, on the equator
	l := (lon - middle) * math.Pi / 180
	t := math.Asin(m * math.Sin(lat*math.Pi/180))
	t2 := t * t
	t6 := t2 * t2 * t2
	x := l * math.Cos(t) / (m * (a1 + 3*a2*t2 + t6*(7*a3+9*a4*t2)))
	y := t * (a1 + a2*t2 + t6*(a3+a4*t2))
	s := wide / (2 * half)
	return point{int(math.Round((x + half) * s)), int(math.Round(-y * s))}
}

// simpler is a line with the points left out that it is no more than loose
// away from without them (Douglas and Peucker). Where lines meet stays.
func simpler(line [][2]float64, shift float64) []point {
	ps := make([]point, len(line))
	for i, p := range line {
		ps[i] = project(p[0]+shift, p[1])
	}
	keep := make([]bool, len(ps))
	keep[0], keep[len(ps)-1] = true, true
	var cut func(a, b int)
	cut = func(a, b int) {
		far, at := 0.0, 0
		for i := a + 1; i < b; i++ {
			if d := away(ps[i], ps[a], ps[b]); d > far {
				far, at = d, i
			}
		}
		if far > loose {
			keep[at] = true
			cut(a, at)
			cut(at, b)
		}
	}
	cut(0, len(ps)-1)
	out := ps[:0:0]
	for i, p := range ps {
		if keep[i] {
			out = append(out, p)
		}
	}
	return out
}

// away is how far p is from the line between a and b.
func away(p, a, b point) float64 {
	px, py, dx, dy := float64(p.x-a.x), float64(p.y-a.y), float64(b.x-a.x), float64(b.y-a.y)
	if l := dx*dx + dy*dy; l > 0 {
		t := min(1, max(0, (px*dx+py*dy)/l))
		px, py = px-t*dx, py-t*dy
	}
	return math.Hypot(px, py)
}

// draw is a country from its edges. One too small to have any is at where.
func draw(edges map[[2]point]bool, where point, top int) *land {
	next := map[point][]point{}
	var starts []point
	for e := range edges {
		next[e[0]] = append(next[e[0]], e[1])
		starts = append(starts, e[0])
	}
	// In order, so that the file is the same each time.
	order := func(a, b point) int { return (a.x-b.x)*1e5 + a.y - b.y }
	slices.SortFunc(starts, order)
	for _, n := range next {
		slices.SortFunc(n, order)
	}
	var rings [][]point
	for _, s := range starts {
		var ring []point
		for p := s; len(next[p]) > 0; {
			ring = append(ring, p)
			q := next[p][0]
			next[p] = next[p][1:]
			p = q
		}
		if len(ring) > 2 {
			rings = append(rings, ring)
		}
	}
	slices.SortStableFunc(rings, func(a, b []point) int { return int(math.Abs(area(b)) - math.Abs(area(a))) })
	out := &land{P: [2]int{where.x, where.y - top}}
	var d strings.Builder
	var all float64
	x, y := 0, 0
	put := func(sep bool, n int) {
		if sep && n >= 0 {
			d.WriteByte(' ')
		}
		fmt.Fprint(&d, n)
	}
	for i, r := range rings {
		if i > 0 && math.Abs(area(r)) < tiny {
			continue
		}
		all += math.Abs(area(r))
		if i == 0 {
			out.P = middleOf(r)
			out.P[1] -= top
		}
		for k, p := range r {
			if k == 0 {
				d.WriteByte('m')
			} else if k == 1 {
				d.WriteByte('l')
			}
			put(k > 1, p.x-x)
			put(true, p.y-top-y)
			x, y = p.x, p.y-top
		}
		d.WriteByte('z')
		x, y = r[0].x, r[0].y-top
	}
	out.D, out.Small = d.String(), all < dot
	return out
}

func area(r []point) float64 {
	n := 0
	for i, p := range r {
		q := r[(i+1)%len(r)]
		n += p.x*q.y - q.x*p.y
	}
	return float64(n) / 2
}

// middleOf is the centre of a ring.
func middleOf(r []point) [2]int {
	var x, y float64
	a := area(r)
	for i, p := range r {
		q := r[(i+1)%len(r)]
		c := float64(p.x*q.y - q.x*p.y)
		x, y = x+float64(p.x+q.x)*c, y+float64(p.y+q.y)*c
	}
	if a == 0 {
		return [2]int{r[0].x, r[0].y}
	}
	return [2]int{int(math.Round(x / (6 * a))), int(math.Round(y / (6 * a)))}
}

// numbers are ISO 3166's number and code of each country in the outlines.
const numbers = `
004AF 008AL 010AQ 012DZ 016AS 020AD 024AO 028AG 031AZ 032AR 036AU 040AT 044BS 048BH 050BD 051AM 052BB 056BE 060BM 064BT 068BO 070BA 072BW 076BR 084BZ
086IO 090SB 092VG 096BN 100BG 104MM 108BI 112BY 116KH 120CM 124CA 132CV 136KY 140CF 144LK 148TD 152CL 156CN 158TW 170CO 174KM 178CG 180CD 184CK 188CR
191HR 192CU 196CY 203CZ 204BJ 208DK 212DM 214DO 218EC 222SV 226GQ 231ET 232ER 233EE 234FO 238FK 239GS 242FJ 246FI 248AX 250FR 258PF 260TF 262DJ 266GA
268GE 270GM 275PS 276DE 288GH 296KI 300GR 304GL 308GD 316GU 320GT 324GN 328GY 332HT 334HM 336VA 340HN 344HK 348HU 352IS 356IN 360ID 364IR 368IQ 372IE
376IL 380IT 384CI 388JM 392JP 398KZ 400JO 404KE 408KP 410KR 414KW 417KG 418LA 422LB 426LS 428LV 430LR 434LY 438LI 440LT 442LU 446MO 450MG 454MW 458MY
462MV 466ML 470MT 478MR 480MU 484MX 492MC 496MN 498MD 499ME 500MS 504MA 508MZ 512OM 516NA 520NR 524NP 528NL 531CW 533AW 534SX 540NC 548VU 554NZ 558NI
562NE 566NG 570NU 574NF 578NO 580MP 583FM 584MH 585PW 586PK 591PA 598PG 600PY 604PE 608PH 612PN 616PL 620PT 624GW 626TL 630PR 634QA 642RO 643RU 646RW
652BL 654SH 659KN 660AI 662LC 663MF 666PM 670VC 674SM 678ST 682SA 686SN 688RS 690SC 694SL 702SG 703SK 704VN 705SI 706SO 710ZA 716ZW 724ES 728SS 729SD
732EH 740SR 748SZ 752SE 756CH 760SY 762TJ 764TH 768TG 776TO 780TT 784AE 788TN 792TR 795TM 796TC 800UG 804UA 807MK 818EG 826GB 831GG 832JE 833IM 834TZ
840US 850VI 854BF 858UY 860UZ 862VE 876WF 882WS 887YE 894ZM
`
