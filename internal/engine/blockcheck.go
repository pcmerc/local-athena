package engine

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Whether a block works: who on a block list still gets through, and
// what let them in. As with those that went quiet (unblock.go), whoever runs
// this gives the list, and what the logs have of each address since the
// block was added tells: a rule that only counts, one before it that lets
// people in, a load balancer that has no web ACL.
//
// Only what is proof counts as getting through: a request that was answered
// or passed on, or a connection that was. What a block stopped is in the
// logs of whatever blocks it, and in no log behind that, so an address that
// isn't seen at all is told of as that.

// blockSure is how many turned away since the last that got through say that
// a block works by now: it was added in between.
const blockSure = 5

const blockCheckFile = "local-athena-block-check.csv"

// BlockCheckRequest is a block list, or a rule on countries, and the time since it should have worked:
// the last Last seconds of the logs (-1: all of them; 0: a day), or From to
// To.
type BlockCheckRequest struct {
	List string `json:"list"`
	Last int    `json:"last"`
	From string `json:"from"`
	To   string `json:"to"`
	// Kept: the list is the one that is kept (blockkept.go), not List, or with
	// Countries the rule on those (countrykept.go).
	Kept      bool `json:"kept"`
	Countries bool `json:"countries"`
}

// What became of an address on a block list.
const (
	BlockOpen    = "through" // it still gets through
	BlockWorks   = "stopped"
	BlockNotSeen = "unseen"
)

// BlockCheck is what the logs say of a block list.
type BlockCheck struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Kind is what the list is of, if it says: waf, firewall or acl of
	// AWS's, or one of BlockFors that isn't.
	Kind string `json:"kind,omitempty"`
	// Countries: it is a rule on those, and Addresses has their codes.
	Countries bool `json:"countries,omitempty"`
	// Only are those a rule lets in that blocks all others: Addresses are then
	// what the logs have of the others.
	Only []string `json:"only,omitempty"`
	// Spares: the rule leaves the addresses on the allowlist alone.
	Spares bool `json:"spares,omitempty"`
	// Addresses are what is on it, those that get through first.
	Addresses []CheckedAddress `json:"addresses"`
	Through   int              `json:"through"`
	Stopped   int              `json:"stopped"`
	Unseen    int              `json:"unseen"`
	// Unread is how much of the list looks like an address and isn't one.
	Unread int `json:"unread,omitempty"`
	// Logs are where they were looked for.
	Logs  []UnblockLog    `json:"logs"`
	Files []BlocklistFile `json:"files"`
	// Fixes are what to look at, for what let them in.
	Fixes []string `json:"fixes"`
	Notes []string `json:"notes"`
	// Users are those of an application, by its log UsersFrom, that a rule on
	// countries turned away, or who haven't been in since. UsersMore is how
	// many are left out.
	Users     []TurnedAway `json:"users,omitempty"`
	UsersMore int          `json:"users_more,omitempty"`
	UsersFrom string       `json:"users_from,omitempty"`
}

// CheckedAddress is an address, or a network, on the list.
type CheckedAddress struct {
	Address string         `json:"address"`
	State   string         `json:"state"`
	Seen    []CheckedPlace `json:"seen"`
}

// CheckedPlace is where an address was seen: a log, and which load balancer,
// web ACL or subnet of those in it.
type CheckedPlace struct {
	Table string `json:"table"`
	Where string `json:"where,omitempty"`
	State string `json:"state"`
	// Clients is how many addresses of a network were seen there, and Open
	// how many of them get through.
	Clients int   `json:"clients"`
	Open    int   `json:"open"`
	Through int64 `json:"through"`
	Stopped int64 `json:"stopped"`
	// LastThrough is when the last got through, and LastStopped when the
	// last was stopped.
	LastThrough *time.Time `json:"last_through,omitempty"`
	LastStopped *time.Time `json:"last_stopped,omitempty"`
	// Why says what let them in, the most frequent first.
	Why []string `json:"why"`
	// Of a country: Examples are the busiest of the addresses that get
	// through, and Known is how many that are known to be good were stopped.
	Examples []string `json:"examples,omitempty"`
	Known    int      `json:"known_good,omitempty"`
}

// A blockEye is how a kind of log tells who got through.
type blockEye struct {
	// rows is SQL for who, time, part (where), got_in and how: a row for
	// what got in (true) or was stopped (false), with {range} for the times.
	rows string
	// why is what let them in, from how, and what to look at for that.
	why func(how string) (string, string)
	// wafs: these are AWS WAF's own; guess: what it stopped is taken from
	// the answer; conns: its rows are connections, not requests.
	wafs, guess, conns bool
	// own is the server whose own 403 is what it stopped, or that which is
	// behind this log (blockproxy.go).
	own string
}

// Reasons and what to look at that several logs share.
const (
	fixNoACL    = "AWS WAF only stops what comes to something its web ACL is associated with: associate the one that has the block with those that have none."
	fixAll      = "AWS WAF can't be put in front of a Classic or Network Load Balancer, or of a bucket itself: a network ACL can stop an address at the load balancers, and a bucket policy at the bucket."
	fixCount    = "A rule that counts lets everybody in: change its action from Count to Block, or, for a rule in a rule group, take away the override to Count."
	fixBefore   = "The first rule that lets a request in ends it: give the rule that blocks a lower priority number than the one that lets them in, so that it is looked at first."
	fixNoRule   = "No rule stopped or counted these, so look at the web ACL they came to: is a rule with this IP set in it, does that rule look at the source address rather than one in a header, and was the change saved more than a few minutes ago?"
	fixLetIn    = "For what AWS WAF let in, its own logs say which rule did, or which only counted: turn on logging for the web ACL and load them too."
	fixEdge     = "For CloudFront, the web ACL and its IP sets are those of the scope CLOUDFRONT, in us-east-1: one for load balancers doesn't count there."
	fixACL      = "In a network ACL the rule with the lowest number decides, and each subnet has one ACL: is the deny rule in the ACL of these subnets, with a lower number than the rule that lets everybody in?"
	fixFirewall = "A firewall only stops what is routed through it: do the subnets' route tables, and the internet gateway's, go by the firewall's endpoint, and is the rule group in its policy before those that pass traffic?"
)

// blockEyeOf is how a log tells who got through what a list is of; nil for
// one that can't.
func blockEyeOf(t *tableSet, kind string) *blockEye {
	name := strings.ToLower(t.format.Name)
	network := behindNetwork(kind)
	row := func(who, part, in, how string) string {
		return "SELECT CAST(" + who + " AS VARCHAR) AS who, time, coalesce(CAST(" + part + " AS VARCHAR), '') AS part, " + in + " AS got_in, " + how +
			" AS how\n  FROM " + t.name + "\n  WHERE {range}"
	}
	// Every row of it got in: what a block stops doesn't get this far.
	reached := func(who, part, why, fix string) *blockEye {
		return &blockEye{rows: row(who, part, "true", "''"), why: func(string) (string, string) { return why, fix }}
	}
	connected := func(who, part, why, fix string) *blockEye {
		w := reached(who, part, why, fix)
		w.conns = true
		return w
	}
	// A list that doesn't say what it is for is one of what wrote the log,
	// where that can block by itself, and else a web ACL's.
	if kind == blockAny {
		kind = cmp.Or(blockedBy(t), "waf")
	}
	if blockNames[kind] != "" {
		return proxyEye(t, kind, row)
	}
	if c, ok := flowLogs[name]; ok {
		if !network {
			return nil
		}
		return c.eye(name, kind, row)
	}
	var client, group string
	if d := t.format.Dash; d != nil {
		client, group = d.Client, d.Group
	}
	const atLB, atConn = "its requests reach the load balancer", "its connections reach the load balancer"
	switch name {
	case "alb":
		if network {
			return reached(client, group, atLB, fixNetwork(kind))
		}
		// What AWS WAF refused has no other action; with none at all, the
		// load balancer itself refused it, before a web ACL saw it.
		return &blockEye{rows: row(client, group, `CASE WHEN actions_executed = 'waf' THEN false
              WHEN coalesce(actions_executed, '-') <> '-' OR target_ip IS NOT NULL THEN true END`,
			`CASE WHEN contains(actions_executed, 'waf-failed') THEN 'failed' WHEN list_contains(string_split(actions_executed, ','), 'waf') THEN 'waf' ELSE '' END`),
			why: func(how string) (string, string) {
				switch how {
				case "waf":
					return "AWS WAF let it in", fixLetIn
				case "failed":
					return "AWS WAF didn't answer the load balancer, which let it in", "A load balancer that can't reach AWS WAF refuses requests, unless its WAF fail open is on: that lets everybody in meanwhile."
				}
				return "no web ACL is in front of this load balancer", fixNoACL
			}}
	case "cloudfront", "cloudfront-realtime":
		if network {
			return nil
		}
		return &blockEye{guess: true, rows: row(client, group, "CASE WHEN status = 403 AND result_type = 'Error' THEN false WHEN status > 0 THEN true END", "''"),
			why: func(string) (string, string) { return "CloudFront answered it", fixEdge }}
	case "apigw":
		if network {
			return nil
		}
		return &blockEye{guess: true, rows: row(client, group, "CASE WHEN waf_status >= 400 OR status = 403 AND integration_status IS NULL THEN false WHEN status IS NOT NULL THEN true END", "''"),
			why: func(string) (string, string) { return "API Gateway answered it", fixNoACL }}
	case "waf":
		if network {
			w := reached("client_ip", boards["waf"].group, atLB, fixNetwork(kind))
			w.rows += " AND httpsourcename = 'ALB'"
			return w
		}
		return &blockEye{wafs: true, rows: row("client_ip", boards["waf"].group, "coalesce(action NOT IN ('BLOCK', 'CAPTCHA', 'CHALLENGE'), true)", wafLetIn), why: wafWhy}
	case "elb":
		if network {
			return reached(client, group, atLB, fixNetwork(kind))
		}
		return reached(client, group, "AWS WAF can't be in front of a Classic Load Balancer", fixAll)
	case "nlb":
		if network {
			return connected("client_ip", "elb", atConn, fixNetwork(kind))
		}
		return connected("client_ip", "elb", "AWS WAF can't be in front of a Network Load Balancer", fixAll)
	case "alb-conn":
		if network {
			return connected("client_ip", "''", atConn, fixNetwork(kind))
		}
	case "s3":
		if !network {
			return reached(client, group, "AWS WAF can't be in front of a bucket itself", fixAll)
		}
	case "web", "haproxy", "envoy", "traefik":
		fix := "These servers get the requests all the same: do they come through what has the block, or is there another way to them?"
		return reached(client, group, "its requests reach the server", fix)
	}
	return nil
}

func fixNetwork(kind string) string {
	if kind == "firewall" {
		return fixFirewall
	}
	return fixACL
}

// eye is how a log of connections tells who got through a network ACL or a
// firewall. A VPC's says what it refused. That it let a connection in is no
// proof for a firewall, whose endpoint takes in what is dropped after: there
// one that was answered is, as everywhere else.
func (c flowCols) eye(name, kind string, row func(who, part, in, how string) string) *blockEye {
	fix := fixNetwork(kind)
	w := &blockEye{conns: true, why: func(string) (string, string) { return "its connections are answered", fix }}
	part := map[string]string{"vpc": "coalesce(subnet_id, interface_id)", "tgw": "tgw_id", "netfw": "firewall_name"}[name]
	if name == "vpc" && kind == "acl" {
		w.rows = row(c.src, part, "action = 'ACCEPT'", "''") + " AND " + c.started()
		w.why = func(string) (string, string) { return "its connections are let in", fix }
		return w
	}
	answered := row(c.dst, part, "true", "''") + " AND NOT " + c.started() + " AND NOT coalesce(" + c.stopped + ", false)"
	if name == "netfw" { // an alert says what a rule did, a flow what went through
		w.rows = answered + " AND log_type = 'flow' AND packets > 0\n  UNION ALL\n  " + row(c.src, part, "false", "''") + " AND " + c.stopped
		return w
	}
	w.rows = answered
	return w
}

// wafLetIn is SQL for the rule that let a request in and those that only
// counted it, as a JSON list. AWS's own rule groups have no IP set of
// anybody's, and neither have the rules made here for bots and limits.
var wafLetIn = `CAST(to_json(list_prepend(coalesce(terminatingruleid, ''), list_sort(list_distinct(list_filter(flatten([
           ` + countedRules("nonterminatingmatchingrules") + `,
           flatten(list_transform(list_filter(coalesce(CAST(rulegrouplist AS JSON[]), []), lambda g: NOT starts_with(coalesce(g->>'ruleGroupId', ''), 'AWS#')),
             lambda g: ` + countedRules("json_extract(g, '$.nonTerminatingMatchingRules')") + `))]),
           lambda r: NOT starts_with(r, '` + botRuleNames + `') AND NOT starts_with(r, '` + rateNames + `')))))) AS VARCHAR)`

func countedRules(list string) string {
	return "list_transform(list_filter(coalesce(CAST(" + list + " AS JSON[]), []), lambda x: x->>'action' = 'COUNT' AND x->>'ruleId' IS NOT NULL), lambda x: x->>'ruleId')"
}

// wafWhy reads what wafLetIn wrote.
func wafWhy(how string) (string, string) {
	var rules []string
	_ = json.Unmarshal([]byte(how), &rules)
	by := ""
	if len(rules) > 0 {
		by, rules = rules[0], rules[1:]
	}
	counted := ""
	if n := len(rules); n > 0 {
		if n > 3 {
			rules = append(rules[:3:3], fmt.Sprintf("%d more", n-3))
		}
		counted = "only counted by " + listAnd(rules)
	}
	switch {
	case by != "" && by != "Default_Action":
		if counted != "" {
			return counted + ", then let in by the rule " + by, fixCount
		}
		return "let in by the rule " + by, fixBefore
	case counted != "":
		return counted, fixCount
	}
	return "no rule stopped or counted it", fixNoRule
}

// checkedClient is what one address did in one place.
type checkedClient struct {
	in, out, after  int64
	lastIn, lastOut time.Time
	why             map[string]int64
}

// open says that it still gets through.
func (c *checkedClient) open() bool { return c.in > 0 && c.after < blockSure }

// checkedAt is an entry of the list, in a part of a log.
type checkedAt struct {
	entry       int
	table, part string
}

// checkedEye is how a table tells, with that table and the times it has.
type checkedEye struct {
	*blockEye
	log UnblockLog
}

// sql is the query for what each address, or each of those in who, did in
// the range during, as a condition: what got in or was stopped, and how many
// were stopped after the last that got in.
func (x checkedEye) sql(during string, who []string) string {
	rows := strings.ReplaceAll(x.rows, "{range}", during)
	if len(who) > 0 {
		rows = "SELECT * FROM (\n  " + rows + "\n  )\n  WHERE who IN (" + sqlStrings(who) + ")"
	}
	return `WITH r AS (
  ` + rows + `
), l AS (
  SELECT who, part, max(time) FILTER (WHERE got_in) AS last_in
  FROM r
  GROUP BY who, part
)
SELECT who, part, got_in, how, count(*), max(time), count(*) FILTER (WHERE NOT got_in AND time > last_in)
FROM r JOIN l USING (who, part)
WHERE who IS NOT NULL AND got_in IS NOT NULL
GROUP BY who, part, got_in, how`
}

var (
	errNoRequests = errors.New("there are no logs of requests here (of a load balancer, CloudFront, API Gateway or AWS WAF), so whether AWS WAF let somebody in can't be told")
	errNoFlows    = errors.New("there are no logs here that show what gets past a firewall or a network ACL: load VPC flow logs, Network Firewall's or a load balancer's")
	errNoTraffic  = errors.New("there are no logs of requests or connections here, so who gets through can't be told")
)

// blockEyes are the tables with rows that tell who got through what a list
// of kind is of. One that doesn't say what it is of is taken for one on
// requests (blockAny) where there are any, which are proof for the others too,
// and else for a network ACL's: flows is then that logs of connections were
// left out.
func (e *Engine) blockEyes(ctx context.Context, kind string) (eyes []checkedEye, flows bool, err error) {
	tables := e.tablesNow()
	if kind == "" {
		if eyes, _, err = e.blockEyes(ctx, blockAny); err == nil {
			flows = slices.ContainsFunc(tables, func(t *tableSet) bool {
				_, ok := flowLogs[strings.ToLower(t.format.Name)]
				return ok
			})
			return eyes, flows, nil
		}
		if errors.Is(err, errNoRequests) {
			eyes, _, err = e.blockEyes(ctx, "acl")
		}
		if errors.Is(err, errNoFlows) {
			err = errNoTraffic
		}
		return eyes, false, err
	}
	for _, t := range tables {
		eye := blockEyeOf(t, kind)
		if eye == nil {
			continue
		}
		var from, to sql.NullTime
		if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&from, &to); err != nil {
			return nil, false, err
		}
		if from.Valid && to.Valid {
			eyes = append(eyes, checkedEye{eye, UnblockLog{Table: t.name, From: from.Time.UTC(), To: to.Time.UTC()}})
		}
	}
	if len(eyes) == 0 {
		switch {
		case behindNetwork(kind):
			return nil, false, errNoFlows
		case blockNames[kind] != "":
			return nil, false, fmt.Errorf("there are no logs here that tell what %s answered, so whether it let somebody in can't be told: load its own, or those of the load balancer in front of it", blockNames[kind])
		}
		return nil, false, errNoRequests
	}
	return eyes, false, nil
}

// blockSpan is the time req asks for, up to the newest line of any of the
// logs.
func blockSpan(req BlockCheckRequest, eyes []checkedEye) (from, to time.Time, err error) {
	var first, last time.Time
	for _, x := range eyes {
		if first.IsZero() || x.log.From.Before(first) {
			first = x.log.From
		}
		last = later(last, x.log.To)
	}
	first, last = first.Truncate(time.Second), last.Truncate(time.Second).Add(time.Second)
	if req.Last == 0 && (req.From != "" || req.To != "") {
		if from, to = first, last; req.From != "" {
			if from, err = ParseTime(req.From); err != nil {
				return from, to, err
			}
		}
		if req.To != "" {
			if to, err = ParseTime(req.To); err != nil {
				return from, to, err
			}
		}
		if !to.After(from) {
			return from, to, errors.New("the end of the time range must come after its start")
		}
		return from, to, nil
	}
	if req.Last == 0 {
		req.Last = 24 * 60 * 60
	}
	if req.Last < 0 || req.Last >= int(last.Sub(first)/time.Second) {
		return first, last, nil
	}
	return last.Add(-time.Duration(req.Last) * time.Second), last, nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// BlockCheck says which addresses on a block list still get through.
func (e *Engine) BlockCheck(ctx context.Context, req BlockCheckRequest) (*BlockCheck, error) {
	c, err := e.countriesOf(req)
	if err != nil {
		return nil, err
	}
	var list *blockedList
	if c == nil {
		if list, err = e.listOf(req); err != nil {
			return nil, err
		}
	}
	if e.hide.Load().Addresses() {
		return nil, errUnblockHidden
	}
	if c != nil {
		b, err := e.countryCheck(ctx, req, c)
		if err != nil && ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return b, err
	}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return err
	}
	b := &BlockCheck{Kind: list.kind, Unread: list.unread, Addresses: make([]CheckedAddress, len(list.addrs)), Logs: []UnblockLog{},
		Files: []BlocklistFile{}, Fixes: []string{}, Notes: []string{}}
	for i, p := range list.addrs {
		b.Addresses[i] = CheckedAddress{Address: p.String(), State: BlockNotSeen, Seen: []CheckedPlace{}}
	}
	eyes, flows, err := e.blockEyes(ctx, list.kind)
	if err != nil {
		return nil, fail(err)
	}
	if list.part {
		b.Notes = append(b.Notes, notePart)
	}
	from, to, err := blockSpan(req, eyes)
	if err != nil {
		return nil, err
	}
	b.From, b.To = from.Format(time.RFC3339), to.Format(time.RFC3339)

	set := newBlockedSet(list.addrs)
	fixes := map[string]string{} // by why
	for _, x := range eyes {
		b.Logs = append(b.Logs, x.log)
		places, fix, err := e.checkedIn(ctx, x, set, betweenSQL(from, to), nil)
		if err != nil {
			return nil, fail(err)
		}
		maps.Copy(fixes, fix)
		for at, clients := range places {
			a := &b.Addresses[at.entry]
			a.Seen = append(a.Seen, checkedPlace(at, clients))
		}
	}
	b.settle()
	b.advise(eyes, fixes, flows)
	return b, b.evidence()
}

// checkedIn is what the addresses that the entries of set cover did in the
// range during of a log, of those in who if there are any, and what to look
// at for each reason one was let in.
func (e *Engine) checkedIn(ctx context.Context, x checkedEye, set blockedSet, during string, who []string) (places map[checkedAt]map[string]*checkedClient, fixes map[string]string, err error) {
	places, fixes = map[checkedAt]map[string]*checkedClient{}, map[string]string{}
	err = e.eachWho(ctx, x.sql(during, who), func(rows *sql.Rows) error {
		var who, part string
		var how sql.NullString
		var in bool
		var n, after int64
		var last time.Time
		if err := rows.Scan(&who, &part, &in, &how, &n, &last, &after); err != nil {
			return err
		}
		set.each(who, func(i int) {
			at := checkedAt{i, x.log.Table, part}
			if places[at] == nil {
				places[at] = map[string]*checkedClient{}
			}
			c := places[at][who]
			if c == nil {
				c = &checkedClient{why: map[string]int64{}}
				places[at][who] = c
			}
			if c.after += after; !in {
				c.out, c.lastOut = c.out+n, later(c.lastOut, last.UTC())
				return
			}
			why, fix := x.why(how.String)
			c.in, c.lastIn = c.in+n, later(c.lastIn, last.UTC())
			c.why[why] += n
			fixes[why] = fix
		})
		return nil
	})
	return places, fixes, err
}

// checkedPlace adds up what an entry's addresses did in one place.
func checkedPlace(at checkedAt, clients map[string]*checkedClient) CheckedPlace {
	p := CheckedPlace{Table: at.table, Where: at.part, State: BlockWorks, Clients: len(clients), Why: []string{}}
	why := map[string]int64{}
	var in, out time.Time
	for _, c := range clients {
		p.Through, p.Stopped = p.Through+c.in, p.Stopped+c.out
		in, out = later(in, c.lastIn), later(out, c.lastOut)
		if c.open() {
			p.Open, p.State = p.Open+1, BlockOpen
			for w, n := range c.why {
				why[w] += n
			}
		}
	}
	if !in.IsZero() {
		p.LastThrough = &in
	}
	if !out.IsZero() {
		p.LastStopped = &out
	}
	for w := range why {
		p.Why = append(p.Why, w)
	}
	slices.SortFunc(p.Why, func(x, y string) int { return cmp.Or(cmp.Compare(why[y], why[x]), cmp.Compare(x, y)) })
	return p
}

// settle says what became of each address, and puts those that get through
// first, the busiest of them before the others.
func (b *BlockCheck) settle() {
	most := func(a CheckedAddress) (n int64) {
		for _, p := range a.Seen {
			if p.State == a.State {
				n = max(n, p.Through+p.Stopped)
			}
		}
		return n
	}
	for i := range b.Addresses {
		a := &b.Addresses[i]
		slices.SortFunc(a.Seen, func(x, y CheckedPlace) int {
			return cmp.Or(cmp.Compare(b2i(x.State != BlockOpen), b2i(y.State != BlockOpen)), cmp.Compare(y.Through, x.Through), cmp.Compare(y.Stopped, x.Stopped),
				cmp.Compare(x.Table, y.Table), cmp.Compare(x.Where, y.Where))
		})
		switch {
		case len(a.Seen) == 0:
			b.Unseen++
		case a.Seen[0].State == BlockOpen:
			a.State = BlockOpen
			b.Through++
		default:
			a.State = BlockWorks
			b.Stopped++
		}
	}
	rank := map[string]int{BlockOpen: 0, BlockWorks: 1, BlockNotSeen: 2}
	slices.SortStableFunc(b.Addresses, func(x, y CheckedAddress) int {
		return cmp.Or(cmp.Compare(rank[x.State], rank[y.State]), cmp.Compare(most(y), most(x)))
	})
}

// advise says what to look at, and what these logs can't tell.
func (b *BlockCheck) advise(eyes []checkedEye, fixes map[string]string, flows bool) {
	n := map[string]int{}
	for _, a := range b.Addresses {
		for _, p := range a.Seen {
			for _, why := range p.Why {
				if fix := fixes[why]; n[fix] == 0 {
					b.Fixes = append(b.Fixes, fix)
				}
				n[fixes[why]]++
			}
		}
	}
	// What the WAF's own logs would say is said where they are.
	if slices.ContainsFunc(eyes, func(x checkedEye) bool { return x.wafs }) {
		b.Fixes = slices.DeleteFunc(b.Fixes, func(s string) bool { return s == fixLetIn && len(b.Fixes) > 1 })
	}
	slices.SortStableFunc(b.Fixes, func(x, y string) int { return cmp.Compare(n[y], n[x]) })
	if slices.ContainsFunc(eyes, func(x checkedEye) bool { return x.guess }) {
		b.Notes = append(b.Notes, "CloudFront's and API Gateway's logs don't say what AWS WAF did: an answer of 403 of their own counts as stopped here, and any other as let in. AWS WAF's own logs tell for sure.")
	}
	for i, x := range eyes {
		if x.own != "" && !slices.ContainsFunc(eyes[:i], func(y checkedEye) bool { return y.own == x.own }) {
			b.Notes = append(b.Notes, "These logs don't say why "+x.own+" refused somebody: an answer of 403 counts as stopped here, and any other as let in. So a page that answers 403 by itself can look like a block.")
		}
	}
	if b.Unseen > 0 {
		b.Notes = append(b.Notes, "Not seen can be a block that works, in front of what these logs are of, or somebody who didn't try.")
	}
	if flows {
		b.Notes = append(b.Notes, "The logs of connections weren't looked at, as AWS WAF lets everybody connect and refuses the request. For a network ACL's or a firewall's list, give all that the AWS CLI prints of it.")
	}
}

// evidence makes the file with what became of each.
func (b *BlockCheck) evidence() error {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	name, what, of := blockCheckFile, "every address on the list", "address"
	if b.Countries {
		name, what, of = countryCheckFile, "every country of the rule", "country"
	}
	_ = w.Write([]string{of, "state", "seen_in", "where", "addresses", "getting_through", "got_through", "last_got_through", "stopped", "last_stopped", "why"})
	at := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Format(time.RFC3339)
	}
	for _, a := range b.Addresses {
		if len(a.Seen) == 0 {
			_ = w.Write([]string{a.Address, a.State, "", "", "", "", "", "", "", "", ""})
		}
		for _, p := range a.Seen {
			_ = w.Write([]string{a.Address, p.State, FormulaSafe(p.Table), FormulaSafe(p.Where), strconv.Itoa(p.Clients), strconv.Itoa(p.Open),
				strconv.FormatInt(p.Through, 10), at(p.LastThrough), strconv.FormatInt(p.Stopped, 10), at(p.LastStopped), FormulaSafe(strings.Join(p.Why, "; "))})
		}
	}
	if w.Flush(); w.Error() != nil {
		return w.Error()
	}
	b.Files = append(b.Files, BlocklistFile{Name: name, Type: "text/csv", What: "Evidence: " + what + ", where it was seen, how often it got through or was stopped, and what let it in", Text: buf.String()})
	return nil
}
