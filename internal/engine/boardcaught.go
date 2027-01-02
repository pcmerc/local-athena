package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Rules that tell of someone or something new in one kind of AWS log, as
// those of caught.go do in HTTP logs: their name follows the kind. Each has
// a panel with the same query on its board.
//
//	vpc scans       a client looking for open ports, or for a port on many
//	                addresses; vpc scans:inside, one of your own. Also tgw, netfw
//	resolver tunnels
//	                a domain whose names look like data sent out in them
//	cloudtrail newplaces (newplaces.go)
//	waf rotating    a bot that changes address (fingerprints.go), and
//	waf mistaken    a WAF rule that turns real visitors away (mistaken.go);
//	                of Cloudflare's logs, which are HTTP ones, just rotating
//	                and mistaken
//	cloudwatch guessing, guessed and travel (userlogins.go)
//	cloudwatch newlogins (newlogins.go): a user in from a country, or with a
//	                browser, they never used before
//	cloudwatch manyrecords (manyrecords.go): a user who opened far more
//	                records on a day than they usually do
//	waf, nlb and cloudwatch newcountries (newcountries.go): a country that is
//	                new or well up

// boardCaughtRe is one of these rules, after its kind.
var boardCaughtRe = regexp.MustCompile(`(?i)^\s*(scans(?::inside)?|tunnels|newplaces(?::countries)?|rotating|mistaken|guessing|guessed|travel|newlogins(?::countries|:browsers)?|manyrecords|newcountries)\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

func init() {
	flows := []string{"vpc", "tgw", "netfw"}
	scanned := func(inside bool) *caughtRule {
		c := &caughtRule{kinds: flows, window: time.Hour, one: "client scanning", many: "clients scanning", who: "client",
			found: "scanning for open ports or addresses", none: "no client scanned for open ports or addresses",
			part: func(e *Engine, ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) ([]newItem, error) {
				return e.scannersIn(ctx, t, about, from, to, inside)
			},
			windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
				f := flowLogs[strings.ToLower(b.t.format.Name)]
				return b.boardWindows(ctx, about, start, w, `SELECT DISTINCT k
FROM (
  SELECT {k} AS k, {src} AS src, count(*) AS n
  FROM {t}
  WHERE {where} AND coalesce({stopped}, false) AND {started}
  GROUP BY 1, 2
)
WHERE n >= `+strconv.Itoa(scanMany), f.fill())
			}}
		if inside {
			c.one, c.many = "address of yours scanning", "addresses of yours scanning"
			c.who, c.whos = "address of yours", "addresses of yours"
			c.none = "no address of yours scanned for open ports or addresses"
			c.needs = func(e *Engine) error {
				if e.hide.Load().Addresses() {
					return errAddressesInside
				}
				return nil
			}
		}
		return c
	}
	caughtRules["scans"], caughtRules["scans:inside"] = scanned(false), scanned(true)
	caughtRules["tunnels"] = &caughtRule{kinds: []string{"resolver"}, window: time.Hour, one: "domain that may carry data out", many: "domains that may carry data out", who: "domain",
		found: "looked up in a way that may carry data out", none: "no domain was looked up in a way that may carry data out",
		part: (*Engine).tunnelsIn,
		windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			return b.boardWindows(ctx, about, start, w, `SELECT DISTINCT k
FROM (SELECT {k} AS k, {zone} AS zone, count(DISTINCT domain) AS n FROM {t} WHERE {where} GROUP BY 1, 2)
WHERE n >= `+strconv.Itoa(tunnelNames), strings.NewReplacer("{zone}", parentZone))
		}}
}

// boardCaught are the names of the rules a kind of log has, sorted.
func boardCaught(kind string) []string {
	var out []string
	for name, c := range caughtRules {
		if slices.Contains(c.kinds, kind) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// parseBoardCaught reads rest, what follows the kind of log, as one of these
// rules; ok says whether it is one.
func parseBoardCaught(kind, rest string) (r AlertRule, ok bool, err error) {
	m := boardCaughtRe.FindStringSubmatch(rest)
	if m == nil {
		return AlertRule{}, false, nil
	}
	name := strings.ToLower(m[1])
	c := caughtRules[name]
	if !slices.Contains(c.kinds, kind) {
		return AlertRule{}, true, fmt.Errorf("%s is for %s", name, strings.Join(c.kinds, ", "))
	}
	r, err = c.rule(name, m[2], m[3])
	r.Kind, r.Text = kind, kind+" "+r.Text
	return r, true, err
}

// boardRows runs one of the queries over the rows of [from, to) that about
// picks, {where} in it, and hands each row over by its columns' names. What
// about names is bound: a rule can come in a request.
func (e *Engine) boardRows(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time, q string, row func(text func(col string) string, num func(col string) int64)) error {
	var args sqlArgs
	and, err := e.andAbout(t, about, args.bind)
	if err != nil {
		return err
	}
	return e.eachRow(ctx, boardFill(t, from, to, and).Replace(q), slices.Repeat(args, strings.Count(q, "{where}")+strings.Count(q, "{where_back}")), row)
}

// eachRow runs q and hands each row over by its columns' names.
func (e *Engine) eachRow(ctx context.Context, q string, args []any, row func(text func(col string) string, num func(col string) int64)) error {
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	vals, dest := make([]any, len(cols)), make([]any, len(cols)) // a sum is a *big.Int, which no string takes
	at := map[string]int{}
	for i, c := range cols {
		dest[i], at[c] = &vals[i], i
	}
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		text := func(col string) string {
			if i, ok := at[col]; ok && vals[i] != nil {
				return fmt.Sprint(vals[i])
			}
			return ""
		}
		row(shownIn(ctx, text), func(col string) int64 {
			v, _ := strconv.ParseFloat(text(col), 64)
			return int64(v)
		})
	}
	return rows.Err()
}

func boardFill(t *tableSet, from, to time.Time, and string) *strings.Replacer {
	return strings.NewReplacer("{t}", t.name, "{from}", tsLiteral(from), "{to}", tsLiteral(to),
		"{where}", fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))+and,
		"{where_back}", fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from.Add(-travelBack)), tsLiteral(to))+and)
}

// boardWindows says which windows of w from start one of these rules may
// find something in: q selects their numbers, {k} a row's.
func (b *btRun) boardWindows(ctx context.Context, about DashboardFilter, start time.Time, w time.Duration, q string, fields *strings.Replacer) (map[int64]bool, error) {
	out := map[int64]bool{}
	k := fmt.Sprintf("(epoch_us(time) - %d) // %d", start.UnixMicro(), w.Microseconds())
	err := b.e.boardRows(ctx, b.t, about, start, b.to, strings.ReplaceAll(fields.Replace(q), "{k}", k), func(_ func(string) string, num func(string) int64) {
		out[num("k")] = true
	})
	return out, err
}

// ------------------------------------------------------------- scans

// scanMany is how many different ports, or addresses, a client must have
// been turned away from to be looking for one that opens.
const scanMany = 20

// insideSQL is SQL for whether an address is a private one: a server of
// yours, in logs of your network.
func insideSQL(addr string) string {
	return "regexp_matches(" + addr + `, '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|f[cd][0-9a-f]{2}:)')`
}

// sweptSQL is SQL for whether a connection turned away counts towards a
// sweep. One from inside to a web port outside doesn't: a server that isn't let
// out tries what it wants at one address after another, since a big service
// has many.
func sweptSQL(src, dst, port string) string {
	return "(CASE WHEN " + port + " IN (80, 443) THEN NOT " + insideSQL(src) + " OR " + insideSQL(dst) + " ELSE true END)"
}

var errAddressesInside = errors.New("the addresses in these logs are hidden (--hide-paths), so yours can't be told from the others")

// fill are the placeholders of a query over flows.
func (c flowCols) fill() *strings.Replacer {
	return strings.NewReplacer("{src}", c.src, "{dst}", c.dst, "{dport}", c.dport, "{started}", c.started(), "{stopped}", c.stopped)
}

// scansSQL lists the clients turned away from many ports (a port scan) or
// many addresses (a sweep) that they tried to connect to, with the board's
// placeholders: how many, the ports tried most, and how many ports took a
// connection from them. Only connections they started count: the answers
// to yours come in on many ports too. side is SQL for where a client is.
func scansSQL(kind, side string) string {
	return strings.NewReplacer("{many}", strconv.Itoa(scanMany), "{side}", side, "{swept}", sweptSQL("client_ip", "dest", "port")).Replace(flowLogs[kind].fill().Replace(`WITH tried AS (
  SELECT CAST({src} AS VARCHAR) AS client_ip, CAST({dst} AS VARCHAR) AS dest, {dport} AS port, coalesce({stopped}, false) AS stopped, time
  FROM {t}
  WHERE {where} AND {started}
), scans AS (
  SELECT client_ip, count(*) AS flows, count(DISTINCT port) AS ports, count(DISTINCT dest) AS hosts, min(time) AS first, max(time) AS last
  FROM tried
  WHERE stopped
  GROUP BY 1
  HAVING count(DISTINCT port) >= {many} OR count(DISTINCT dest) FILTER (WHERE {swept}) >= {many}
), top AS (
  SELECT client_ip, string_agg(CAST(port AS VARCHAR), ', ' ORDER BY n DESC, port) AS top_ports
  FROM (
    SELECT client_ip, port, count(*) AS n
    FROM tried SEMI JOIN scans USING (client_ip)
    WHERE stopped AND port IS NOT NULL
    GROUP BY 1, 2
    QUALIFY row_number() OVER (PARTITION BY client_ip ORDER BY n DESC, port) <= 5
  )
  GROUP BY 1
), took AS (
  SELECT client_ip, count(DISTINCT (dest, port)) AS n
  FROM tried SEMI JOIN scans USING (client_ip)
  WHERE NOT stopped
  GROUP BY 1
)
SELECT client_ip, CASE WHEN ports >= {many} THEN 'port scan' ELSE 'address sweep' END AS looks_like, {side} AS side,
       flows AS turned_away, ports, coalesce(top_ports, '') AS top_ports, hosts, coalesce(took.n, 0) AS open_ports,
       strftime(first, '%b %d %H:%M') AS first_seen, strftime(last, '%b %d %H:%M') AS last_seen
FROM scans LEFT JOIN top USING (client_ip) LEFT JOIN took USING (client_ip)`))
}

const scansOrder = "\nORDER BY side, looks_like DESC, turned_away DESC, client_ip"

// scansPanel is the panel's query: what the allowlist covers whole is left
// out, as for every list of who to look into.
func (e *Engine) scansPanel(kind string) string {
	return "SELECT * FROM (" + scansSQL(kind, e.sideSQL()) + "\n)\nWHERE " + e.notAllowed("client_ip") + scansOrder + "\nLIMIT 15"
}

// sideSQL is SQL for where a client is, inside or outside; empty where
// addresses are hidden, which tell nothing of it.
func (e *Engine) sideSQL() string {
	if e.hide.Load().Addresses() {
		return "''"
	}
	return "CASE WHEN " + insideSQL("client_ip") + " THEN 'inside' ELSE 'outside' END"
}

// notAllowed is SQL, true for an address no entry of the allowlist covers
// whole. One with a problem covers nobody.
func (e *Engine) notAllowed(client string) string {
	l, _ := e.allowList()
	if l == nil || !l.HasClientEntries() {
		return "true"
	}
	return fmt.Sprintf("NOT coalesce(starts_with(%s(%s, %d), '*'), false)", allowFunc, client, l.Version)
}

// scannersIn lists the clients that scanned in [from, to).
func (e *Engine) scannersIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time, inside bool) (out []newItem, err error) {
	q := "SELECT * FROM (" + scansSQL(strings.ToLower(t.format.Name), e.sideSQL()) + "\n)\nWHERE " + e.notAllowed("client_ip")
	if inside {
		q += " AND side = 'inside'"
	}
	err = e.boardRows(ctx, t, about, from, to, q+scansOrder+"\nLIMIT "+strconv.Itoa(caughtLimit), func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		s := "tried " + plural(num("ports"), "port") + " on " + counted(num("hosts"), "address", "addresses")
		if text("looks_like") == "address sweep" {
			s = "tried " + counted(num("hosts"), "address", "addresses")
			if p := text("top_ports"); p != "" {
				s += ", port " + strings.ReplaceAll(p, ", ", "/")
			}
		}
		switch n := num("open_ports"); n {
		case 0:
			s += ", none open"
		case 1:
			s += ", 1 open"
		default:
			s += ", " + commas(n) + " open"
		}
		out = append(out, newItem{key: c, text: c + " (" + text("looks_like") + ": " + s + ")"})
	})
	return out, err
}

// ----------------------------------------------------------- tunnels

// The limits of what looks like data in DNS names.
const (
	tunnelNames  = 20 // different names of a zone,
	tunnelLength = 20 // ...this long on average,
	tunnelBits   = 3.5
	// ...and each asked for at most this often: a name that carries data is
	// asked for once, and again when the answer is late or for another
	// type of record. A server's name is asked for all day.
	tunnelAsked = 4
)

// tunnelZones are zones with names like that which carry no data of yours to
// anybody new: those of cloud providers, where only they answer (a
// bucket, a load balancer), and of services that virus scanners, mail and
// firewalls look a hash or an address up in.
var tunnelZones = []string{
	"in-addr.arpa", "ip6.arpa",
	"amazonaws.com", "amazonaws.com.cn", "cloudfront.net", "awsglobalaccelerator.com", "compute.internal", "ec2.internal", "awsdns.com",
	"windows.net", "azure.com", "azureedge.net", "azurefd.net", "trafficmanager.net", "microsoft.com",
	"googleapis.com", "googleusercontent.com", "gvt1.com",
	"akamaiedge.net", "akamai.net", "akadns.net", "edgekey.net", "edgesuite.net", "fastly.net",
	"sophosxl.net", "sophos.com", "mcafee.com", "trellix.com", "e5.sk", "eset.com", "cymru.com", "spamhaus.org", "spamhaus.net", "surbl.org", "uribl.com", "barracudacentral.org",
}

// counted is n of what doesn't take a plain s in the plural.
func counted(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return commas(n) + " " + many
}

// tunnelLooks is SQL, over what the tunneling panel has of a zone, for
// whether its names look like data sent out in them.
var tunnelLooks = fmt.Sprintf("(names >= %d AND avg_length >= %d AND bits >= %g AND queries <= %d * names AND domain NOT IN (%s))",
	tunnelNames, tunnelLength, tunnelBits, tunnelAsked, quoteAll(tunnelZones))

func (e *Engine) tunnelsIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) (out []newItem, err error) {
	q := strings.ReplaceAll(resolverQueries["tunneling"], "{zone}", parentZone)
	err = e.boardRows(ctx, t, about, from, to, "SELECT * FROM ("+q+")\nWHERE looks_like <> ''\nORDER BY names DESC, domain", func(text func(string) string, num func(string) int64) {
		d := plainPath(text("domain"))
		out = append(out, newItem{key: text("domain"), text: fmt.Sprintf("`%s` (%s different names, %d characters long on average, in %s, most from %s)",
			d, commas(num("names")), num("avg_length"), counted(num("queries"), "query", "queries"), clientText(text("client_ip")))})
	})
	return out, err
}
