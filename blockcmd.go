package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const blockUsage = `Usage: local-athena block <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags]

Makes what blocks the suspicious clients in the logs, as Block… in the web UI
does: files for AWS WAF, AWS Network Firewall and network ACLs, or for nginx,
HAProxy, Envoy, Traefik or Cloudflare. It changes nothing itself: you look at
the evidence, and run the commands it prints.

One of these at a time:
  (none)              the suspicious clients of HTTP logs: an AWS WAF IP set,
                      or what --for says
  --scanners          who scans for open ports in VPC, Transit Gateway or
                      Network Firewall logs: a firewall rule group, and deny
                      rules for a network ACL (the WAF never sees them)
  --network NET       those in this network that did a little each, such as one
                      the dashboard's Groups acting together names; it says who
                      else in it visits, and --whole blocks all of it
  --reported          the addresses you reported that attacked again since
  --bots              a WAF rule on the TLS fingerprints of bots that change
                      address, from the WAF's logs, or Cloudflare's from its;
                      --fingerprint picks which
  --country CODES     a WAF rule on countries, such as BR,VN, or Cloudflare's:
                      what it would have turned away, and how many of your
                      application's users are in from there
  --rate-limit PAGE   a limit on how often one address may ask for a page,
                      worked out from what normal ones do, for AWS WAF or what
                      --for says; auto picks the page that suspicious clients
                      ask for most
  --check-limit PAGE  whether a rate limit you have works: whom it turned away
                      (or would have, if it only counts), and who of them
                      looks like a real visitor; all is for every page
  --check FILE        whether a block list you have works: who on it still gets
                      through, and what let them in; for a rule on countries,
                      also which of your application's users it turned away
  --unblock FILE      which addresses on it weren't seen for 30 days (--days),
                      and what takes them off
  --check-known-good FILE
                      whether the AWS WAF IP sets that your country rule
                      leaves alone still say what your allowlist does: who is
                      missing from them, and who shouldn't be in them any more,
                      and what puts that right

--for says what blocks: aws, nginx, haproxy, envoy, traefik or cloudflare. It
goes by itself for the logs of those five, which get files for the same, and
is aws for all others, such as a load balancer's in front of your nginx.

FILE is the list made here for nginx and the like, what the AWS CLI or
Cloudflare's API prints of it, a Terraform file with it, just the addresses,
or - for stdin. For countries it is the rule, or just their codes.
    aws wafv2 get-ip-set --name NAME --id ID --scope REGIONAL
    aws wafv2 get-ip-set --name NAME --id ID --scope CLOUDFRONT --region us-east-1
    aws network-firewall describe-rule-group --type STATEFUL --rule-group-name local-athena-blocklist
    aws ec2 describe-network-acls --network-acl-ids ID
For --check-known-good it is what the first prints of each of the IP sets, one
after another, or the Terraform file; with the rule after them, the networks it
leaves alone by number are compared too.

The addresses, or the rule, go to stdout, and all else to stderr. --out names
a folder for the files, with the evidence and the scripts, which show the
change and ask before they make it; only you can read a new one, as the
evidence has what the logs do, such as paths. Rules only count, and turn
nobody away, until you change them, but for a rate limit in Traefik, which
can't only count, and in Cloudflare, where it takes an Enterprise plan. What is
for AWS comes for Terraform too, for those who have their web ACL or firewall
in it: use that instead of the scripts.
The files for AWS WAF are for CloudFront where the logs are its, and for load
balancers where not, unless --scope says.

The range is the last 24 hours of the logs unless --last, or --from and --to,
say otherwise, and --filter narrows it as the dashboard does. Whom the
allowlist covers, known crawlers and your own addresses are left out.

Examples:
  local-athena block ./logs --out blocks/
  local-athena block ./logs --last 7d --filter path=/login --out blocks/
  local-athena block ./logs --network 198.51.100.0/24 --out blocks/
  local-athena block ./alb-logs --for nginx --out blocks/
  local-athena block ./nginx-logs --check /etc/nginx/local-athena-blocklist-nginx.conf
  local-athena block ./flow-logs --scanners --last 7d --out blocks/
  local-athena block ./waf-logs --bots > rule.json
  local-athena block ./logs --country BR,VN --last 7d --out blocks/
  local-athena block ./logs --check blocks/local-athena-country-rule.json --last 7d
  local-athena block ./logs --rate-limit /login --last 7d --out blocks/
  local-athena block ./nginx-logs --rate-limit auto --window 1m --out blocks/
  local-athena block ./nginx-logs --check-limit /login --last 7d
  aws wafv2 get-ip-set --name NAME --id ID --scope REGIONAL | local-athena block ./logs --check - --last 1h
  aws wafv2 get-ip-set --name NAME --id ID --scope REGIONAL | local-athena block ./logs --check-known-good - --last 7d --out blocks/
  aws wafv2 get-ip-set --name NAME --id ID --scope REGIONAL | local-athena block ./logs --unblock - --days 30 --out blocks/

Flags:
`

// maxBlockListFile is the most of a block list that is read, as on the page.
const maxBlockListFile = 1 << 20

// blockFlags are the block command's own flags.
func (c *cli) blockFlags(fs *flag.FlagSet) {
	fs.BoolVar(&c.blockScanners, "scanners", false, "those who scan for open ports in VPC, Transit Gateway or Network Firewall logs, instead of the suspicious clients")
	fs.BoolVar(&c.blockReported, "reported", false, "the addresses that were reported (local-athena abuse, or Report… on the page) and attacked again since")
	fs.BoolVar(&c.blockBots, "bots", false, "a WAF rule that counts the requests with a bot's TLS fingerprint, from the WAF's logs; from Cloudflare's, the expression of a rule of its")
	fs.Var(&c.blockPrints, "fingerprint", "with --bots: this JA4 or JA3 `fingerprint`, instead of those that look like a bot; repeatable")
	fs.Var(&c.blockCountries, "country", "a WAF rule that counts the requests from these `countries`, two-letter codes such as BR,VN; in Cloudflare's logs, the expression of a rule of its; repeatable. 'only US,CA' makes one that lets in no others, and says who from elsewhere it would have turned away; only alone lets in those that --countries names")
	fs.BoolVar(&c.blockSpare, "known-good", false, "with --country: the rule leaves the addresses on the allowlist alone; --out writes the AWS WAF IP sets it names as well")
	fs.StringVar(&c.ratePage, "rate-limit", "", "a limit on how often one address may ask for this `page`, such as /login; auto for the one suspicious clients ask for most")
	fs.StringVar(&c.rateCheck, "check-limit", "", "say whom a rate limit that is in place turned away at this `page`, and who of them looks like a real visitor; all for every page")
	fs.Int64Var(&c.rateRequests, "requests", 0, "with --rate-limit: the most requests in the window (default: worked out from the logs); with --check-limit: those the limit takes")
	fs.StringVar(&c.rateWindow, "window", "", "with --rate-limit: how `long` it counts over, 1m, 2m, 5m or 10m, or 10s for what isn't AWS's (default 5m; for Cloudflare 1m); with --check-limit: how long the limit does, 10s to 1d")
	fs.StringVar(&c.rateBy, "by", "", "with --rate-limit: count by address (the default) or, in the WAF's logs, by `what`: fingerprint")
	fs.StringVar(&c.blockNet, "network", "", "those in this `network`, such as 198.51.100.0/24, that acted together, and who else in it visits")
	fs.BoolVar(&c.blockWhole, "whole", false, "with --network: block all of it")
	fs.StringVar(&c.blockFor, "for", "", "`what` blocks: "+strings.Join(engine.BlockFors, ", ")+" (default: what wrote the logs, if it is one of these, or aws)")
	fs.StringVar(&c.blockScope, "scope", "", "`what` the AWS WAF files are for: regional (load balancers, API Gateway and the like) or cloudfront (default: as the logs are)")
	fs.StringVar(&c.checkList, "check", "", "a `file` with a block list you have, in AWS or elsewhere, or with a rule on countries, or - for stdin: say who still gets through, and why")
	fs.StringVar(&c.unblock, "unblock", "", "a `file` with a block list you have, in AWS or elsewhere, or - for stdin: say who on it went quiet, and make what takes them off")
	fs.StringVar(&c.checkKnown, "check-known-good", "", "a `file` with the AWS WAF IP sets of known-good addresses that your country rule leaves alone, or - for stdin: say what the allowlist has and they don't, and the other way round, and make what puts it right")
	fs.IntVar(&c.unblockDays, "days", engine.UnblockDays, "with --unblock: how many `days` without a trace make an address quiet")
	fs.StringVar(&c.replayFrom, "from", "", "the range's start, a UTC `time` such as 2026-12-10T14:00Z (with --to)")
	fs.StringVar(&c.replayTo, "to", "", "the range's end, a UTC `time` (with --from)")
	fs.StringVar(&c.replayLast, "last", "", "the range: this much up to the newest log line, such as 3h or 7d, or all (default 24h)")
	fs.Var(&c.replayFilter, "filter", "narrow the range as the dashboard does, as `key=value`: path=/login, status=4xx, group, source…, by the names in the dashboard's address; repeatable")
	fs.StringVar(&c.tablesOnly, "tables", "", "the `table` to make it from, when several can (default: the first of them)")
	fs.StringVar(&c.replayOut, "out", "", "the `folder` to write the files in (default: print the addresses, or the rule)")
}

// What the block command makes.
const (
	blockSuspects = "suspicious clients"
	blockScans    = "port scanners"
	blockReported = "reported addresses"
	blockBots     = "a rule on bots' fingerprints"
	blockCountry  = "a rule on countries"
	blockRate     = "a rate limit"
	blockOff      = "what takes quiet ones off"
	blockChecked  = "a check of a block"
	blockLimited  = "a check of a rate limit"
	blockNet      = "clients acting together"
	blockSparing  = "a check of the known-good addresses"
)

// blockWhat is which of them the flags ask for; the error is for several.
func (c cli) blockWhat() (string, error) {
	what, flags := blockSuspects, []string{}
	for _, f := range []struct {
		on         bool
		flag, what string
	}{{c.blockScanners, "--scanners", blockScans}, {c.blockReported, "--reported", blockReported}, {c.blockBots || len(c.blockPrints) > 0, "--bots", blockBots}, {len(c.blockCountries) > 0, "--country", blockCountry},
		{c.ratePage != "", "--rate-limit", blockRate}, {c.rateCheck != "", "--check-limit", blockLimited}, {c.unblock != "", "--unblock", blockOff},
		{c.checkList != "", "--check", blockChecked}, {c.checkKnown != "", "--check-known-good", blockSparing}, {c.blockNet != "", "--network", blockNet}} {
		if f.on {
			what, flags = f.what, append(flags, f.flag)
		}
	}
	if len(flags) > 1 {
		return "", fmt.Errorf("%s make different things: give one at a time", strings.Join(flags, " and "))
	}
	return what, nil
}

// checkBlock vets the block command's flags, and reads the list --unblock
// names, from in if that is stdin.
func checkBlock(c *cli, in io.Reader) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("block answers once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("block doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for block")
	case c.format == "json" && c.replayOut != "":
		return errors.New("--format json prints everything, the files too: leave out --out")
	case c.replayOut == "-":
		return errors.New("--out: give a folder; without --out the addresses, or the rule, are printed")
	}
	if c.replayOut != "" {
		if fi, err := os.Stat(c.replayOut); err == nil && !fi.IsDir() {
			return fmt.Errorf("--out %s is a file: give a folder, as there are several to write", termsafe.Line(c.replayOut))
		}
	}
	what, err := c.blockWhat()
	if err != nil {
		return err
	}
	if what != blockRate && (c.rateBy != "" || what != blockLimited && (c.rateRequests != 0 || c.rateWindow != "")) {
		return errors.New("--requests, --window and --by are for --rate-limit, and the first two for --check-limit")
	}
	if what != blockOff && c.unblockDays != engine.UnblockDays {
		return errors.New("--days is for --unblock")
	}
	if len(c.reportTables()) > 1 {
		return errors.New("--tables: a block list is made from one table: give one")
	}
	if c.blockWhole && what != blockNet {
		return errors.New("--whole is for --network")
	}
	if c.blockSpare && what != blockCountry {
		return errors.New("--known-good is for --country: the lists of addresses leave out what is on the allowlist by themselves")
	}
	if c.blockFor = strings.ToLower(strings.TrimSpace(c.blockFor)); c.blockFor != "" {
		switch {
		case !slices.Contains(engine.BlockFors, c.blockFor):
			return fmt.Errorf("--for %q: give one of %s", c.blockFor, strings.Join(engine.BlockFors, ", "))
		case what != blockSuspects && what != blockNet && what != blockReported && what != blockRate:
			return errors.New("--for is for a rate limit and lists of addresses that made requests: the suspicious clients, --network and --reported; the others are for AWS, --check and --unblock see it from the list, and --check-limit from the logs")
		case c.blockScope != "" && c.blockFor != "aws":
			return errors.New("--scope is for AWS WAF's IP sets: leave it out, or --for")
		}
	}
	if c.blockScope != "" && what != blockSuspects && what != blockNet && what != blockReported {
		return errors.New("--scope is for the addresses of an AWS WAF IP set: the suspicious clients, --network and --reported")
	}
	if (what == blockChecked || what == blockSparing) && (len(c.replayFilter) > 0 || c.tablesOnly != "") {
		return errors.New("--check and --check-known-good look for the addresses in every log: leave out --filter and --tables")
	}
	if (what == blockOff || what == blockReported) && (c.replayFrom != "" || c.replayTo != "" || c.replayLast != "" || len(c.replayFilter) > 0 || c.tablesOnly != "") {
		return errors.New("--unblock and --reported look in all of the logs: leave out --from, --to, --last, --filter and --tables")
	}
	switch what {
	case blockRate:
		_, err = rateRequest(*c)
	case blockLimited:
		_, err = rateCheckRequest(*c)
	case blockCountry:
		if len(c.replayFilter) > 0 {
			return errors.New("--country: a rule on countries has no filters, so its figures are of all requests: leave out --filter")
		}
		codes, only := c.ruleCountries()
		if only && len(codes) == 0 {
			if codes = strings.FieldsFunc(c.countries, func(r rune) bool { return r == ',' || r == ' ' }); len(codes) == 0 {
				return errors.New("--country only: say which to let in, as 'only US,CA', or give them with --countries")
			}
		}
		if _, err = engine.RuleCountries(codes); err != nil {
			err = fmt.Errorf("--country: %w", err)
		}
	}
	if err != nil {
		return err
	}
	if what != blockOff {
		if _, err := blockRequest(*c); err != nil {
			return err
		}
	}
	switch {
	case what == blockChecked:
		c.blockList, err = readBlockList("--check", c.checkList, in, engine.CheckBlocked)
	case what == blockSparing:
		c.blockList, err = readBlockList("--check-known-good", c.checkKnown, in, engine.CheckKnownSets)
	case what != blockOff:
	case c.unblockDays < 1:
		return errors.New("--days: give one or more")
	default:
		c.blockList, err = readBlockList("--unblock", c.unblock, in, engine.CheckBlocked)
	}
	return err
}

// readBlockList reads the block list in the file at path, or from in if that
// is -. flag is what names it, and check says whether it is one.
func readBlockList(flag, path string, in io.Reader, check func(string) error) (string, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("%s: %w", flag, err)
		}
		defer f.Close()
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, maxBlockListFile+1))
	if err != nil {
		return "", fmt.Errorf("%s: %w", flag, err)
	}
	if len(b) > maxBlockListFile {
		return "", errors.New(flag + ": that is over 1 MB, more than a block list")
	}
	if err := check(string(b)); err != nil && (flag != "--check" || !errors.Is(err, engine.ErrCountryList)) {
		return "", fmt.Errorf("%s: %w", flag, err)
	}
	return string(b), nil
}

// blockRequest is the range and filters the block command's flags ask for.
func blockRequest(c cli) (req engine.DashboardRequest, err error) {
	c.replayOut = "" // not a report's file
	r, err := reportRequest(c)
	if err != nil {
		return req, err
	}
	req.From, req.To, req.Last = r.From, r.To, r.Last
	return req, decodeFilters(r.Filter, &req.Filter)
}

// rateRequest is the limit they ask for.
func rateRequest(c cli) (req engine.RateLimitRequest, err error) {
	if req.DashboardRequest, err = blockRequest(c); err != nil {
		return req, err
	}
	if !strings.EqualFold(c.ratePage, "auto") {
		if req.Page = c.ratePage; !strings.HasPrefix(req.Page, "/") {
			return req, fmt.Errorf("--rate-limit %s: give a page's path, such as /login, or auto", termsafe.Line(c.ratePage))
		}
	}
	if c.rateWindow != "" {
		d, err := parseAge(c.rateWindow)
		if req.Window = int(d / time.Second); err != nil || !slices.Contains(engine.RateWindowsOf(c.blockFor), req.Window) {
			if c.blockFor == "aws" {
				return req, fmt.Errorf("--window %q: AWS WAF counts over 1m, 2m, 5m or 10m", c.rateWindow)
			}
			return req, fmt.Errorf("--window %q: a limit counts over 1m, 2m, 5m or 10m, or over 10s for what isn't AWS's", c.rateWindow)
		}
	}
	switch req.By = strings.ToLower(strings.TrimSpace(c.rateBy)); req.By {
	case "", "address", "fingerprint":
	default:
		return req, errors.New("--by: give address or fingerprint")
	}
	req.For = c.blockFor
	if req.Limit = c.rateRequests; req.Limit < 0 {
		return req, errors.New("--requests: give a number of requests")
	}
	return req, nil
}

// rateCheckRequest is the limit in place that they ask about.
func rateCheckRequest(c cli) (req engine.RateCheckRequest, err error) {
	if req.DashboardRequest, err = blockRequest(c); err != nil {
		return req, err
	}
	if !strings.EqualFold(c.rateCheck, "all") {
		if req.Page = c.rateCheck; !strings.HasPrefix(req.Page, "/") {
			return req, fmt.Errorf("--check-limit %s: give a page's path, such as /login, or all", termsafe.Line(c.rateCheck))
		}
	}
	if c.rateWindow != "" {
		d, err := parseAge(c.rateWindow)
		if req.Window = int(d / time.Second); err != nil || req.Window < 1 || d > 24*time.Hour {
			return req, fmt.Errorf("--window %q: give how long the limit counts over, such as 1m, up to 1d", c.rateWindow)
		}
	}
	if req.Limit = c.rateRequests; req.Limit < 0 {
		return req, errors.New("--requests: give a number of requests")
	}
	if req.Limit > 0 && (req.Page == "" || req.Window == 0) {
		return req, errors.New("--requests says what the limit of one page is, with its --window: give both, and the page")
	}
	return req, nil
}

// blockTable is the table to make what from: the one asked for, or the first
// of those that can.
func blockTable(e *engine.Engine, what string, c cli) (string, error) {
	t := e.BlockTables()
	can, from := t.Requests, "HTTP logs"
	switch what {
	case blockScans:
		can, from = t.Flows, "VPC, Transit Gateway or Network Firewall logs"
	case blockBots:
		can, from = t.Prints, "AWS WAF's logs, or Cloudflare's"
	case blockCountry:
		can, from = t.Countries, "HTTP logs, or AWS WAF's"
	case blockRate, blockLimited:
		can, from = t.Pages, "the logs of an ALB, CloudFront, AWS WAF, nginx, HAProxy, Envoy, Traefik or Cloudflare"
	}
	if asked := c.reportTables(); len(asked) > 0 {
		i := slices.IndexFunc(can, func(x string) bool { return strings.EqualFold(x, asked[0]) })
		if i < 0 {
			return "", fmt.Errorf("--tables %s: %s %s made from %s (here: %s)", termsafe.Line(asked[0]), what, isAre(what), from, orNone(can))
		}
		return can[i], nil
	}
	if len(can) == 0 {
		hint := ""
		if what == blockSuspects && len(t.Flows) > 0 {
			hint = "; for the port scanners in " + t.Flows[0] + ": --scanners"
		} else if what == blockSuspects && len(t.Prints) > 0 {
			hint = "; for a rule from " + t.Prints[0] + ": --bots, or --rate-limit auto"
		}
		return "", fmt.Errorf("%s %s made from %s, and there are none here%s", what, isAre(what), from, hint)
	}
	if len(can) > 1 {
		eprintf("From %s; --tables picks another: %s.\n", can[0], strings.Join(can[1:], ", "))
	}
	return can[0], nil
}

func isAre(what string) string {
	if strings.HasPrefix(what, "a ") {
		return "is"
	}
	return "are"
}

// awsToo is what the files are for: --scope alone asks for AWS's.
func (c cli) awsToo() string {
	if c.blockScope != "" {
		return "aws"
	}
	return c.blockFor
}

// runBlock writes a block list, a rule, or what takes addresses off a list:
// the addresses or the rule to w, or the files to --out's folder and their
// names to w; what to know and to do goes to stderr.
func runBlock(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	what, err := c.blockWhat()
	if err != nil {
		return err
	}
	switch what {
	case blockOff:
		u, err := e.Unblock(ctx, engine.UnblockRequest{List: c.blockList, Days: c.unblockDays})
		if err != nil {
			return err
		}
		return c.putUnblock(w, u)
	case blockChecked:
		r, err := blockRequest(c)
		if err != nil {
			return err
		}
		b, err := e.BlockCheck(ctx, engine.BlockCheckRequest{List: c.blockList, Last: r.Last, From: r.From, To: r.To})
		if err != nil {
			return err
		}
		return c.putCheck(w, b)
	case blockSparing:
		r, err := blockRequest(c)
		if err != nil {
			return err
		}
		d, err := e.AllowDrift(ctx, engine.AllowDriftRequest{Sets: c.blockList, Last: r.Last, From: r.From, To: r.To})
		if err != nil {
			return err
		}
		return c.putKnown(w, d)
	case blockReported:
		b, err := e.ReportedBlocklist(ctx, c.awsToo(), c.blockScope)
		if err != nil {
			return err
		}
		return c.putBlocklist(w, b, what)
	}
	table, err := blockTable(e, what, c)
	if err != nil {
		return err
	}
	switch what {
	case blockBots:
		return c.blockBotRule(ctx, w, e, table)
	case blockCountry:
		return c.blockCountryRule(ctx, w, e, table)
	case blockRate:
		req, err := rateRequest(c)
		if err != nil {
			return err
		}
		req.Table = table
		r, err := e.RateLimit(ctx, req)
		if err != nil {
			return err
		}
		return c.putRate(w, r)
	case blockLimited:
		req, err := rateCheckRequest(c)
		if err != nil {
			return err
		}
		req.Table = table
		r, err := e.RateCheck(ctx, req)
		if err != nil {
			return err
		}
		return c.putRateCheck(w, r)
	}
	req, err := blockRequest(c)
	if err != nil {
		return err
	}
	req.Table = table
	ask := engine.BlocklistRequest{DashboardRequest: req, For: c.awsToo(), Scope: c.blockScope, Network: c.blockNet}
	if c.blockNet != "" {
		ask.Whole = &c.blockWhole
	}
	b, err := e.Blocklist(ctx, ask)
	if err != nil {
		return err
	}
	return c.putBlocklist(w, b, what)
}

func (c cli) putBlocklist(w io.Writer, b *engine.Blocklist, what string) error {
	if c.format == "json" {
		return blockJSON(w, b)
	}
	n := len(b.IPv4) + len(b.IPv6)
	if b.Network != nil {
		c.sayNetwork(b)
	}
	in := "that attacked again since"
	if b.Table != "" {
		in = "in " + termsafe.Line(b.Table) + ", " + blockSpan(b.From, b.To)
	}
	if b.Suspects == 0 && (b.Network == nil || !b.Network.Whole) {
		eprintf("There are no %s %s: nobody to block.\n", what, in)
		return nil
	}
	switch {
	case b.Network != nil && b.Network.Whole:
		eprintf("All of %s is blocked by these.\n", b.Network.Network)
	case b.Network != nil && n == b.Suspects:
		eprintf("The list is of those that acted: %s.\n", humanAddresses(n))
	case b.Suspects == 1:
		one := map[string]string{blockSuspects: "suspicious client", blockScans: "port scanner", blockReported: "reported address", blockNet: "client acting together"}[what]
		eprintf("There is one %s %s: it %s be blocked by address.\n", one, in, map[bool]string{true: "can", false: "can't"}[n == 1])
	case n == b.Suspects:
		eprintf("All %s %s %s can be blocked.\n", humanInt(int64(n)), what, in)
	default:
		eprintf("%s of the %s %s %s can be blocked.\n", humanInt(int64(n)), humanInt(int64(b.Suspects)), what, in)
	}
	if b.More {
		eprintf("There were more than %s: the rest are left out, as a block list holds at most that many. Narrow the range to see them.\n", humanInt(int64(b.Suspects)))
	}
	if k := len(b.Skipped); k > 0 {
		eprintf("Left out: %s.\n", humanInt(int64(k)))
		for _, s := range b.Skipped[:min(k, 5)] {
			eprintf("  %s: %s\n", termsafe.Line(s.Client), termsafe.Line(s.Why))
		}
		if k > 5 {
			eprintf("  and %s more, listed in the evidence\n", humanInt(int64(k-5)))
		}
	}
	if n > 0 {
		eprintln("These are leads, not verdicts: look at the evidence before you block anyone. Blocking a shared address (a company proxy, a NAT, a mobile carrier) blocks everyone behind it.")
	}
	return c.putFiles(w, slices.Concat(b.IPv4, b.IPv6), b.Files, b.Steps, b.Notes, engine.BlockFiles())
}

// sayNetwork says who is in the network to block.
func (c cli) sayNetwork(b *engine.Blocklist) {
	n := b.Network
	eprintf("In %s, %s acted together or %s suspicious alone in %s, %s.\n", n.Network, humanAddresses(n.Acting), map[bool]string{true: "was", false: "were"}[n.Acting == 1], termsafe.Line(b.Table), blockSpan(b.From, b.To))
	since := strings.SplitN(blockMoment(n.Since), " ", 2)[0]
	if n.Others == 0 {
		eprintf("Nobody else from it was seen since %s, when these logs start.\n", since)
	} else {
		eprintf("%s of it %s seen in any of the logs since %s, with %s, and did nothing of that kind in that table and range: they can be people in the same office, clinic or mobile network.\n", plural(n.Others, "other"), map[bool]string{true: "was", false: "were"}[n.Others == 1], since, humanRequests(n.Requests))
	}
	for i, x := range n.Clients {
		if i == 20 {
			eprintf("  and %s more, listed in the evidence\n", humanInt(int64(n.Acting+n.Others-i)))
			break
		}
		what := x.What
		if what == "" {
			what = "nothing of that kind"
		}
		eprintf("  %-15s  %s: %s, %s answered, the last at %s\n", termsafe.Line(x.Client), termsafe.Line(what), humanRequests(x.Requests), humanInt(x.Answered), x.Last.UTC().Format("2006-01-02 15:04"))
	}
	switch {
	case n.WhyNot != "":
		eprintf("It can't be blocked whole: %s.\n", termsafe.Line(n.WhyNot))
	case !n.Whole:
		eprintln("--whole blocks all of it, also the addresses that weren't seen yet.")
	}
}

// putCheck says who on a block list still gets through: their addresses go
// to w, or the evidence to --out's folder.
func (c cli) putCheck(w io.Writer, b *engine.BlockCheck) error {
	if c.format == "json" {
		return blockJSON(w, b)
	}
	was := func(n int) string { return map[bool]string{true: "was", false: "were"}[n == 1] }
	of := humanAddresses(len(b.Addresses)) + " on the list"
	if b.Only != nil {
		of = pluralOf(len(b.Addresses), "other country", "other countries") + " seen"
		eprintf("The rule lets in only %s.\n", strings.Join(b.Only, ", "))
	} else if b.Countries {
		of = pluralOf(len(b.Addresses), "country", "countries") + " in the rule"
	}
	eprintf("Of the %s, %s: %s still got through, %s %s stopped, %s %sn't seen.\n", of, blockSpan(b.From, b.To),
		humanInt(int64(b.Through)), humanInt(int64(b.Stopped)), was(b.Stopped), humanInt(int64(b.Unseen)), was(b.Unseen))
	if b.Unread > 0 {
		eprintf("%s on it look like addresses and can't be read as one.\n", plural(b.Unread, "word"))
	}
	var open []string
	for _, a := range b.Addresses {
		if a.State != engine.BlockOpen {
			continue
		}
		if open = append(open, a.Address); len(open) > 20 {
			continue
		}
		eprintf("  %s\n", termsafe.Line(a.Address))
		for _, p := range a.Seen {
			where := p.Table
			if p.Where != "" {
				where += ", " + p.Where
			}
			last := ""
			if p.LastThrough != nil {
				last = ", the last at " + p.LastThrough.UTC().Format("2006-01-02 15:04") + " UTC"
			}
			all := ""
			if b.Countries && (p.Clients == 1 || p.Open == 0) {
				all = ", from " + humanAddresses(p.Clients)
			} else if p.Clients > 1 {
				last += fmt.Sprintf(", from %s of the %s seen", humanInt(int64(p.Open)), humanAddresses(p.Clients))
			}
			eprintf("    %s: %s let in%s; %s stopped%s\n", termsafe.Line(where), humanInt(p.Through), last, humanInt(p.Stopped), all)
			for _, y := range p.Why {
				eprintf("      %s\n", termsafe.Line(y))
			}
			if len(p.Examples) > 0 {
				eprintf("      such as %s\n", termsafe.Line(strings.Join(p.Examples, ", ")))
			}
		}
	}
	if n := len(open) - 20; n > 0 {
		eprintf("  and %s more, listed in the evidence\n", humanInt(int64(n)))
	}
	if b.UsersFrom != "" {
		sayTurnedAway(b)
	}
	if len(b.Fixes) > 0 {
		eprintln("What to look at:")
		for _, f := range b.Fixes {
			eprintf("- %s\n", termsafe.Line(f))
		}
		eprintln("")
	}
	if c.replayOut == "" { // with it, putFiles does
		for _, n := range b.Notes {
			eprintf("- %s\n", termsafe.Line(n))
		}
	}
	return c.putFiles(w, open, b.Files, nil, b.Notes, nil)
}

// putKnown says how the allowlist and the IP sets differ: what is missing from
// them goes to w, or what puts it right to --out's folder.
func (c cli) putKnown(w io.Writer, d *engine.AllowDrift) error {
	if c.format == "json" {
		return blockJSON(w, d)
	}
	is := func(n int) string { return map[bool]string{true: "isn't", false: "aren't"}[n == 1] }
	in, all := "the IP set", 0
	if len(d.Sets) > 1 {
		in = fmt.Sprintf("the %d IP sets", len(d.Sets))
	}
	for _, s := range d.Sets {
		all += s.Count
	}
	eprintf("Of the %s of the allowlist with an address, %s %s in %s. Of the %s in %s, %s %s on the allowlist.\n", pluralOf(d.Entries, "entry", "entries"),
		humanInt(int64(len(d.Missing))), is(len(d.Missing)), in, humanAddresses(all), map[bool]string{true: "it", false: "them"}[len(d.Sets) == 1], humanInt(int64(len(d.Left))), is(len(d.Left)))
	if len(d.Missing) > 0 && d.To != "" {
		eprintf("%s from those missing %s blocked %s.\n", humanRequests(d.Stopped), map[bool]string{true: "was", false: "were"}[d.Stopped == 1], blockSpan(d.From, d.To))
	}
	const show = 50
	var missing []string
	for i, x := range d.Missing {
		if missing = append(missing, x.Address); i == 0 {
			eprintln("Missing from the IP sets, so the rule may block them:")
		}
		if i >= show {
			continue
		}
		says := []string{fmt.Sprintf("line %d", x.Line)}
		if x.Text != x.Address {
			says[0] += ": " + x.Text
		}
		switch {
		case x.Of > 0:
			says = append(says, fmt.Sprintf("%s of its %s ranges", humanInt(int64(x.Ranges)), humanInt(int64(x.Of))))
		case x.Part:
			says = append(says, "a part of it is in them")
		}
		if x.NoSet {
			says = append(says, "there is no IP set for its version")
		}
		if x.Blocked {
			says = append(says, "in "+x.Country+", which the rule blocks")
		} else if x.Country != "" {
			says = append(says, "in "+x.Country)
		}
		if x.Stopped > 0 {
			says = append(says, humanRequests(x.Stopped)+" blocked, the last at "+x.LastStopped.UTC().Format("2006-01-02 15:04")+" UTC")
		}
		eprintf("  %-15s  %s\n", termsafe.Line(x.Address), termsafe.Line(strings.Join(says, "; ")))
	}
	if n := len(missing) - show; n > 0 {
		eprintf("  and %s more, listed in the table\n", humanInt(int64(n)))
	}
	for i, x := range d.Left {
		if i == 0 {
			eprintln("In the IP sets and not on the allowlist, so they still get past the rule:")
		}
		if i == show {
			eprintf("  and %s more, listed in the table\n", humanInt(int64(len(d.Left)-show)))
			break
		}
		says := "the allowlist doesn't have it"
		switch x.Why {
		case engine.DriftEnded:
			says = fmt.Sprintf("its entry ran out on %s (line %d)", x.Until, x.Line)
		case engine.DriftWider:
			if says = "the allowlist has only a part of it"; len(x.Known) > 0 {
				says += ", such as " + strings.Join(x.Known, ", ")
			}
		}
		eprintf("  %-15s  %s\n", termsafe.Line(x.Address), termsafe.Line(says))
	}
	if len(d.Files) == 0 {
		eprintln("There is nothing to change.")
	}
	if c.replayOut == "" || len(d.Files) == 0 { // with it, putFiles does
		for _, n := range d.Notes {
			eprintf("- %s\n", termsafe.Line(n))
		}
	}
	if len(d.Files) == 0 {
		return nil
	}
	return c.putFiles(w, missing, d.Files, d.Steps, d.Notes, engine.AllowDriftFiles())
}

// sayTurnedAway names the users a rule on countries may have turned away.
func sayTurnedAway(b *engine.BlockCheck) {
	n, from := len(b.Users)+b.UsersMore, "there"
	if b.Only != nil {
		from = "another country"
	} else if len(b.Addresses) > 1 {
		from = "these countries"
	}
	if n == 0 {
		if !slices.ContainsFunc(b.Notes, func(s string) bool { return strings.Contains(s, "names of the application's users are hidden") }) {
			eprintf("Nobody %s names was in from %s and then stopped, or hasn't been in since.\n", termsafe.Line(b.UsersFrom), from)
		}
		return
	}
	eprintf("%s that %s names, in from %s before or in this range, may have been turned away:\n", pluralOf(n, "user", "users"), termsafe.Line(b.UsersFrom), from)
	at := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") }
	for i, u := range b.Users {
		if i == 20 {
			eprintf("  and %s more: --format json has them\n", humanInt(int64(n-i)))
			break
		}
		says := "its address wasn't stopped"
		if u.Stopped > 0 {
			says = humanRequests(u.Stopped) + " stopped, the last at " + at(*u.LastStopped)
		}
		since := "not in since"
		if u.Since != nil {
			if since = "in at " + at(*u.Since); u.From != "" {
				since += " from " + u.From
			}
		}
		eprintf("  %s: in from %s (%s), the last at %s; %s; %s\n", termsafe.Line(u.User), strings.Join(u.Countries, ", "), termsafe.Line(strings.Join(u.Addresses, ", ")), at(u.LastIn), says, since)
	}
}

func (c cli) putUnblock(w io.Writer, u *engine.Unblock) error {
	if c.format == "json" {
		return blockJSON(w, u)
	}
	eprintf("%s of the %s on the list %s seen in the %s up to %s, and can come off.\n", humanInt(int64(u.Quiet)), humanAddresses(len(u.Addresses)),
		map[bool]string{true: "wasn't", false: "weren't"}[u.Quiet == 1], plural(u.Days, "day"), blockMoment(u.Through))
	if u.Unread > 0 {
		eprintf("%s on it look like addresses and can't be read as one: they are left as they are.\n", plural(u.Unread, "word"))
	}
	var off []string
	for _, a := range u.Addresses {
		if a.Quiet {
			off = append(off, a.Address)
		}
	}
	if u.Quiet > 0 {
		eprintln("Not seen isn't harmless: whoever it was can come back.")
	}
	return c.putFiles(w, off, u.Files, u.Steps, u.Notes, engine.UnblockFiles())
}

// putRateCheck says whom a rate limit turned away: the addresses of those it
// shouldn't have go to w, or the evidence to --out's folder.
func (c cli) putRateCheck(w io.Writer, r *engine.RateCheck) error {
	if c.format == "json" {
		return blockJSON(w, r)
	}
	eprintf("%s, %s: %s\n", termsafe.Line(r.Table), blockSpan(r.From, r.To), termsafe.Line(r.Says))
	for _, l := range r.Limits {
		if l.Name == "" {
			continue
		}
		is := ""
		if l.Limit > 0 && l.Window > 0 {
			is = fmt.Sprintf(" (%s in %s)", humanRequests(l.Limit), rateSpan(l.Window))
		}
		eprintf("  by %s%s: %s turned away, %s only counted, of %s\n", termsafe.Line(l.Name), is, humanInt(l.Turned), humanInt(l.Counted), humanAddresses(int(l.Addresses)))
	}
	if r.Page == "" {
		for _, p := range r.Pages[:min(len(r.Pages), 10)] {
			eprintf("  at %s: %s, of %s\n", termsafe.Line(p.Page), humanRequests(p.Turned+p.Counted), humanAddresses(int(p.Addresses)))
		}
	}
	var wrong []string
	for _, k := range []struct {
		kind, name string
		k          engine.RateKind
		show       int
	}{{engine.RateVisitor, "Looks like a real visitor", r.Visitors, 20}, {engine.RateGood, "Known to be good", r.Good, 10}, {engine.RateUnclear, "Can't be told", r.Unclear, 5}, {engine.RateSuspect, "Suspicious", r.Suspicious, 5}} {
		if k.k.Addresses == 0 {
			continue
		}
		eprintf("%s: %s, %s\n", k.name, humanAddresses(k.k.Addresses), humanRequests(k.k.Requests))
		n := 0
		for _, a := range r.Clients {
			if a.Kind != k.kind {
				continue
			}
			if k.kind == engine.RateVisitor || k.kind == engine.RateGood {
				wrong = append(wrong, a.Client)
			}
			if n++; n > k.show {
				continue
			}
			eprintf("  %-15s  %s of its requests, %s let in; %s\n", termsafe.Line(a.Client), humanInt(a.Turned+a.Counted), humanInt(a.Let), termsafe.Line(a.Why))
		}
		if more := k.k.Addresses - k.show; more > 0 {
			eprintf("  and %s more, listed in the evidence\n", humanInt(int64(more)))
		}
	}
	if len(r.Fixes) > 0 {
		eprintln("What to look at:")
		for _, f := range r.Fixes {
			eprintf("- %s\n", termsafe.Line(f))
		}
		eprintln("")
	}
	if c.replayOut == "" || len(r.Files) == 0 { // with it, putFiles does
		for _, n := range r.Notes {
			eprintf("- %s\n", termsafe.Line(n))
		}
	}
	if len(r.Files) == 0 {
		return nil
	}
	return c.putFiles(w, wrong, r.Files, nil, r.Notes, nil)
}

// rateSpan is a limit's window in words.
func rateSpan(seconds int) string {
	if seconds%60 != 0 {
		return plural(seconds, "second")
	}
	return plural(seconds/60, "minute")
}

// putFiles prints lines, or writes files to --out's folder and prints their
// names. all are the names of the kind of file this makes: those there that
// weren't written now are from before, for other addresses.
func (c cli) putFiles(w io.Writer, lines []string, files []engine.BlocklistFile, steps []engine.BlockStep, notes, all []string) error {
	if c.replayOut == "" {
		for _, l := range lines {
			if _, err := fmt.Fprintln(w, termsafe.Line(l)); err != nil {
				return err
			}
		}
		var names []string
		for _, f := range files {
			names = append(names, f.Name)
		}
		eprintf("--out FOLDER writes the files: %s.\n", strings.Join(names, ", "))
		return nil
	}
	if err := c.saveFiles(w, files); err != nil {
		return err
	}
	var old []string
	for _, name := range all {
		if !slices.ContainsFunc(files, func(f engine.BlocklistFile) bool { return f.Name == name }) && isFile(filepath.Join(c.replayOut, name)) {
			old = append(old, name)
		}
	}
	if len(old) > 0 {
		eprintf("note: from an earlier run, and not for these addresses: %s\n", strings.Join(old, ", "))
	}
	putSteps("Nothing is blocked or changed yet. Look at the evidence, and then, in "+termsafe.Line(c.replayOut)+":", steps, notes)
	return nil
}

// putSteps prints what to do with files, after what it says first, and what to
// know about them.
func putSteps(first string, steps []engine.BlockStep, notes []string) {
	if len(steps) > 0 {
		eprintf("\n%s\n", first)
		for _, s := range steps {
			end := ":"
			if len(s.Run) == 0 {
				end = "."
			}
			eprintf("  %s%s\n", termsafe.Line(s.What), end)
			for _, r := range s.Run {
				eprintf("    %s\n", termsafe.Line(r))
			}
		}
		eprintln("")
	}
	for _, n := range notes {
		eprintf("- %s\n", termsafe.Line(n))
	}
}

// saveFiles writes files to --out's folder, only for this user to read, and
// their names to w.
func (c cli) saveFiles(w io.Writer, files []engine.BlocklistFile) error {
	if err := os.MkdirAll(c.replayOut, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		name, err := kept.WriteFile(c.replayOut, f.Name, []byte(f.Text))
		if err != nil {
			return err
		}
		eprintf("%s:\n", termsafe.Line(f.What))
		if _, err := fmt.Fprintln(w, termsafe.Line(name)); err != nil {
			return err
		}
	}
	return nil
}

// putRule prints a rule, or writes it, and the same for Terraform if it is for
// AWS, to --out's folder.
func (c cli) putRule(w io.Writer, f, tf *engine.BlocklistFile) error {
	if c.replayOut != "" {
		files := []engine.BlocklistFile{*f}
		if tf != nil {
			files = append(files, *tf)
		}
		for i := range files {
			files[i].What = strings.ToUpper(files[i].What[:1]) + files[i].What[1:]
		}
		return c.saveFiles(w, files)
	}
	text := []byte(strings.TrimRight(f.Text, "\n") + "\n")
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		text = termsafe.JSON(text)
	}
	_, err := w.Write(text)
	return err
}

func blockJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b = termsafe.JSON(b)
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// blockSpan is a range as it is printed; from and to are RFC 3339.
func blockSpan(from, to string) string {
	return strings.TrimSuffix(blockMoment(from), " UTC") + " to " + blockMoment(to)
}

func blockMoment(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return termsafe.Line(s)
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func humanAddresses(n int) string {
	if n == 1 {
		return "1 address"
	}
	return humanInt(int64(n)) + " addresses"
}

func humanRequests(n int64) string {
	if n == 1 {
		return "1 request"
	}
	return humanInt(n) + " requests"
}

// blockWhere names web ACLs, or load balancers and distributions.
func blockWhere(list []engine.BotRuleACL) string {
	var out []string
	for _, a := range list[:min(len(list), 3)] {
		s := termsafe.Line(a.Name)
		switch a.Region {
		case "":
		case "global":
			s += " (CloudFront)"
		default:
			s += " (" + termsafe.Line(a.Region) + ")"
		}
		out = append(out, s)
	}
	s := strings.Join(out, ", ")
	if n := len(list) - 3; n > 0 {
		s += fmt.Sprintf(" and %d more", n)
	}
	return s
}

const (
	blockKnown  = "%s on your allowlist, or of a known crawler, would be caught too, and a rule knows nothing of that list: put it after one that lets those in."
	blockPaste  = "In the AWS console, open the web ACL%s, add a rule of your own to it with the JSON editor and paste the rule. Put it before your other rules: one that lets a request in, or stops it, keeps those after it from counting it."
	blockLookAt = "After a few days, pick the rule %s on the dashboard of the WAF's logs, in What COUNT rules would block: those are the requests it would have turned away."
)

// blockSteps prints what to do with a rule.
func blockSteps(steps ...string) {
	eprintln("\nIt only counts, and nothing is changed in AWS yet:")
	for i, s := range steps {
		eprintf("%d. %s\n", i+1, s)
	}
}

// ruleCountries are the codes that --country has, and whether it is for a rule
// that lets in only those.
func (c cli) ruleCountries() (codes []string, only bool) {
	for _, s := range c.blockCountries {
		codes = append(codes, strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })...)
	}
	if len(codes) > 0 && strings.EqualFold(codes[0], "only") {
		return codes[1:], true
	}
	return codes, false
}

// blockCountryRule writes the rule on countries.
func (c cli) blockCountryRule(ctx context.Context, w io.Writer, e *engine.Engine, table string) error {
	var req engine.CountryRuleRequest
	req.Countries, req.Only = c.ruleCountries()
	var err error
	if req.DashboardRequest, err = blockRequest(c); err != nil {
		return err
	}
	req.Table, req.KnownGood = table, &c.blockSpare
	r, err := e.CountryRule(ctx, req)
	if err != nil {
		return err
	}
	if c.format == "json" {
		return blockJSON(w, r)
	}
	caught, those := r.Countries, "A rule on these countries"
	if r.Only {
		var in []string
		for _, x := range r.Countries {
			in = append(in, fmt.Sprintf("%s (%s)", x.Code, humanRequests(x.Requests)))
		}
		caught, those = r.Others, "A rule that lets in only "+strings.Join(in, ", ")
	}
	eprintf("%s would have caught, of the %s in %s, %s:\n", those, humanRequests(r.Requests), termsafe.Line(r.Table), blockSpan(r.From, r.To))
	let := "answered without an error"
	if r.Kind == "waf" {
		let = "let through"
	}
	var known int64
	var served []string
	for i, x := range caught {
		known += x.Known
		if x.Served {
			served = append(served, x.Code)
		}
		users := ""
		if r.UsersFrom != "" {
			users = ", " + pluralOf(int(x.Users), "user", "users")
		}
		if i >= 20 {
			continue
		}
		eprintf("  %s  %s, %s %s, from %s%s\n", cmp.Or(x.Code, "in no known country"), humanRequests(x.Requests), humanInt(x.Let), let, humanAddresses(int(x.Addresses)), users)
	}
	if r.Only {
		if known = r.Matched.Known; len(caught) == 0 {
			eprintln("  nothing: all of them are from there")
		} else if len(caught) > 1 {
			if n := len(caught) + r.OthersMore - 20; n > 0 {
				eprintf("  and %s more\n", humanInt(int64(n)))
			}
			eprintf("  All together: %s, %s %s, from %s.\n", humanRequests(r.Matched.Requests), humanInt(r.Matched.Let), let, humanAddresses(int(r.Matched.Addresses)))
		}
	}
	if len(served) > 0 {
		eprintf("- %s: among the countries you serve, by --countries.\n", strings.Join(served, ", "))
	}
	if r.Users > 0 {
		where := "there"
		if r.Only {
			where = "elsewhere"
		}
		eprintf("- %s that %s names %s in from %s in this range: with a Block they couldn't get in from there any more.\n", pluralOf(int(r.Users), "user", "users"), termsafe.Line(r.UsersFrom), map[bool]string{true: "was", false: "were"}[r.Users == 1], where)
	}
	there := "there"
	if r.Only {
		there = "elsewhere"
	}
	spare := r.Spare
	if spare != nil && spare.On {
		eprintf("- It leaves your known-good addresses alone: those on the allowlist. %s, by %s %s, %s in the figures.\n", humanRequests(spare.Requests), humanAddresses(int(spare.Addresses)), there, map[bool]string{true: "isn't", false: "aren't"}[spare.Requests == 1])
	}
	if known > 0 {
		how := "put them on the allowlist, and with --known-good the rule leaves them alone."
		if spare != nil && !spare.On && spare.Addresses > 0 {
			how = "with --known-good the rule leaves those on the allowlist alone."
		}
		eprintf("- %s on your allowlist, or of a known crawler, would be caught too: %s\n", humanAddresses(int(known)), how)
	}
	eprintln("- It is for everybody " + there + ", your own people on a trip too, and doesn't stop an attacker who uses a VPN or a cloud " + map[bool]string{true: "in a country you let in.", false: "elsewhere."}[r.Only])
	for _, n := range r.Notes {
		eprintf("- %s\n", termsafe.Line(n))
	}
	if r.File == nil {
		o := c
		if spare != nil && spare.On && len(spare.Files) > 0 {
			o.replayOut = "" // which has those files
		}
		if err := o.putExpression(w, r.Cloudflare); err != nil {
			return err
		}
		if spare != nil && spare.On {
			if err := c.putSpare(w, spare); err != nil {
				return err
			}
		}
		putSteps("Nothing is changed in Cloudflare yet:", []engine.BlockStep{{What: cloudflarePaste},
			{What: "2. Take the action Managed Challenge first: people get in when their browser passes a check. Block turns everybody away"},
			{What: "3. Once it is in place, --check with the expression in a file says whether it works, and whom of your users it turned away"}}, nil)
		return nil
	}
	if err := c.putRule(w, r.File, r.Terraform); err != nil {
		return err
	}
	if spare != nil && spare.On {
		if err := c.putSpare(w, spare); err != nil {
			return err
		}
	}
	acls := ""
	if len(r.WebACLs) > 0 {
		acls = " the requests came to, " + blockWhere(r.WebACLs)
	}
	blockSteps(fmt.Sprintf(blockPaste, acls), fmt.Sprintf(blockLookAt, termsafe.Line(r.Name)),
		"If nobody you want is among them, change its action from Count to Block; or to Challenge, a check that people's browsers pass by themselves, for pages rather than an API's calls.",
		"Then --check "+r.File.Name+" says whether it works, and whom of your users it turned away.")
	return nil
}

// cloudflarePaste is what to do with an expression.
const cloudflarePaste = "1. In its dashboard, in the site's Security rules, make a custom rule and paste this as its expression"

// putExpression prints a rule of Cloudflare's, which has no file.
func (c cli) putExpression(w io.Writer, text string) error {
	if _, err := fmt.Fprintln(w, text); err != nil {
		return err
	}
	if c.replayOut != "" {
		eprintln("There is no file for Cloudflare, so --out has none: the expression is printed.")
	}
	return nil
}

// putSpare writes the lists of known-good addresses that a rule names to --out's
// folder, and says how it gets to name them.
func (c cli) putSpare(w io.Writer, s *engine.CountrySpare) error {
	if len(s.Files) == 0 {
		return nil
	}
	if c.replayOut == "" {
		eprintln("\nThe rule names a list of your known-good addresses, which isn't printed: --out FOLDER writes that too, and how to use it.")
		return nil
	}
	if err := c.saveFiles(w, s.Files); err != nil {
		return err
	}
	putSteps("First, for the addresses it leaves alone:", s.Steps, nil)
	return nil
}

// pluralOf is n of what one is and many are.
func pluralOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return humanInt(int64(n)) + " " + many
}

// blockBotRule writes the rule on the fingerprints of bots.
func (c cli) blockBotRule(ctx context.Context, w io.Writer, e *engine.Engine, table string) error {
	req := engine.BotRuleRequest{}
	var err error
	if req.DashboardRequest, err = blockRequest(c); err != nil {
		return err
	}
	req.Table = table
	if len(c.blockPrints) > 0 {
		picked := []string{}
		for _, p := range c.blockPrints {
			if p = strings.TrimSpace(p); !slices.Contains(picked, p) {
				picked = append(picked, p)
			}
		}
		req.Fingerprints = &picked
	}
	r, err := e.BotRule(ctx, req)
	if err != nil {
		return err
	}
	if req.Fingerprints != nil {
		for _, p := range *req.Fingerprints {
			if !slices.ContainsFunc(r.Fingerprints, func(x engine.BotPrint) bool { return x.In && x.Fingerprint == p }) {
				return fmt.Errorf("--fingerprint %s: no request in this range has it", termsafe.Line(p))
			}
		}
	}
	if c.format == "json" {
		return blockJSON(w, r)
	}
	in := termsafe.Line(r.Table) + ", " + blockSpan(r.From, r.To)
	if r.File == nil && r.Cloudflare == "" {
		if len(r.Fingerprints) == 0 && r.For == "cloudflare" {
			eprintf("No request in %s has a TLS fingerprint. Cloudflare has them for sites on its Enterprise plan with Bot Management, and logs them when the Logpush job has the fields JA4 and JA3Hash.\n", in)
			return nil
		}
		eprintf("No fingerprint in %s looks like a bot that changes address: --fingerprint makes a rule on one you name.\n", in)
		return nil
	}
	eprintf("A rule on these TLS fingerprints would have caught, of the %s requests in %s, whatever the filters:\n", humanInt(r.Requests), in)
	var people, known int64
	ja3 := false
	for _, p := range r.Fingerprints {
		if !p.In {
			continue
		}
		looks := p.LooksLike
		if looks == "" {
			looks = "doesn't look like a bot"
			people++
		}
		known += p.Known
		ja3 = ja3 || p.Kind == "JA3"
		eprintf("  %s  %s; %s, %s let through, from %s\n", termsafe.Line(p.Fingerprint), termsafe.Line(looks), humanRequests(p.Requests), humanInt(p.Let), humanAddresses(int(p.Addresses)))
	}
	if r.More {
		eprintln("More look like a bot than one rule takes: make a second one, with --fingerprint.")
	}
	eprintln("- Everybody with the same software has the same fingerprint, and a bot that drives a real Chrome has Chrome's: look at what the rule " + map[bool]string{true: "counted", false: "matched"}[r.File != nil] + " before you let it block.")
	if people > 0 {
		eprintln("- Those that don't look like a bot's: people, or programs you want, may well have them.")
	}
	if known > 0 {
		eprintf("- "+blockKnown+"\n", humanAddresses(int(known)))
	}
	if ja3 {
		eprintln("- One is a JA3, from logs that have no JA4. A Chrome browser's JA3 is a new one for each connection, so a rule on it catches nobody twice.")
	}
	if r.File == nil {
		if err := c.putExpression(w, r.Cloudflare); err != nil {
			return err
		}
		putSteps("Nothing is changed in Cloudflare yet:", []engine.BlockStep{{What: cloudflarePaste},
			{What: "2. Take the action Log first, which the Enterprise plan has: nobody is turned away, and its logs say which requests the rule matched"},
			{What: "3. After a day or so, click the fingerprint on the dashboard, in TLS fingerprints, and look at who asked for what. If nobody you want is among them, change the action to Block; or to Managed Challenge, which people's browsers mostly pass by themselves, for pages rather than an API's calls"}}, nil)
		return nil
	}
	if err := c.putRule(w, r.File, r.Terraform); err != nil {
		return err
	}
	acls := ""
	if len(r.WebACLs) > 0 {
		acls = " the requests came to, " + blockWhere(r.WebACLs)
	}
	blockSteps(fmt.Sprintf(blockPaste, acls), fmt.Sprintf(blockLookAt, termsafe.Line(r.Name)),
		"If nobody you want is among them, change its action from Count to Block; or to Challenge, a check that people's browsers pass by themselves, for pages rather than an API's calls.")
	return nil
}

// putRate writes the rule that limits how often a page is asked for.
func (c cli) putRate(w io.Writer, r *engine.RateLimit) error {
	if c.format == "json" {
		return blockJSON(w, r)
	}
	in := termsafe.Line(r.Table) + ", " + blockSpan(r.From, r.To)
	page := slices.IndexFunc(r.Pages, func(p engine.RatePage) bool { return p.Page == r.Page })
	if page < 0 {
		eprintf("No request in %s names both an address and a page: there is nothing to limit.\n", in)
		return nil
	}
	prints, who := r.By == "fingerprint", "one address"
	if prints {
		who = "everybody with one " + r.Print + " fingerprint"
	}
	how := "as asked"
	if r.Limit == r.Suggested {
		how = "worked out from the logs"
	} else if c.rateRequests == 0 {
		how = "only a start, as nobody normal asked for this page"
	}
	eprintf("%s in %s from %s, %s, for %s (%s in %s):\n", humanRequests(r.Limit), rateSpan(r.Window), who, how, termsafe.Line(r.Page), humanRequests(r.Pages[page].Requests), in)
	apart := "far above the others"
	if prints {
		apart = "in a burst"
	}
	for _, g := range []struct {
		name string
		g    engine.RateGroup
	}{{"suspicious", r.Flagged}, {apart, r.Apart}, {"known good", r.Known}, {"normal: all others", r.Normal}} {
		if g.g.Addresses == 0 {
			continue
		}
		busiest := ""
		if !prints {
			busiest = ", the busiest " + humanInt(g.g.Busiest) + " in that time"
		}
		eprintf("  %-21s %s, %s%s; it would have caught %s of them, %s\n", g.name, humanAddresses(int(g.g.Addresses)), humanRequests(g.g.Requests), busiest, humanInt(g.g.Over), humanRequests(g.g.OverRequests))
	}
	note := func(on bool, format string, a ...any) {
		if on {
			eprintf("- "+format+"\n", a...)
		}
	}
	aws := r.For == "aws"
	note(r.Stopped, map[bool]string{true: "Cloudflare", false: "The WAF"}[r.WhereWhat == "host"]+" turned away every request for this page in this range: these figures aren't what visitors do when they are let in.")
	few := r.Normal.Addresses < 50
	if prints {
		few = r.NormalPrints == 0
	}
	note(few, "Too few normal visitors asked for this page to say what is normal: take a longer range if there is one, such as --last 7d.")
	note(!few && r.Hours < 24, "The logs here are of less than a day: a limit from a quiet time catches people at a busy one.")
	note(!prints && r.Apart.Addresses > 0, "%s far above the others, and nothing else says it is a bot: that can be many people behind one address, such as an office.", humanAddresses(int(r.Apart.Addresses)))
	note(prints && r.People > 0, "Going by what is usual, about %s of the requests in the bursts are visitors' with the same browser.", humanInt(r.People))
	note(r.Known.Over > 0, blockKnown, humanAddresses(int(r.Known.Over)))
	note(prints && r.NoPrint > 0, "%s had no fingerprint in the logs, as over plain HTTP: the rule doesn't count those.", humanRequests(r.NoPrint))
	note(prints && r.Print == "JA3", "These logs have no JA4 fingerprints, only JA3, and Chrome's JA3 is different for each connection: a limit on it does nothing about a bot that drives Chrome.")
	note(r.CDN >= 10, "%d%% of the requests came from CloudFront's own addresses, which many visitors share: use CloudFront's logs, and put the rule in the web ACL of the distribution.", r.CDN)
	note(aws && len(r.Where) > 1, "The figures are of several together, and a rule counts for the web ACL it is in: --filter group=NAME narrows them to one %s.", r.WhereWhat)
	if prints {
		note(true, "Many of your visitors share a fingerprint, and more visitors make more requests with it: work the limit out again as your traffic grows.")
	} else if aws {
		note(true, "People in one office, or on one mobile network, share an address, and AWS counts roughly: look at what the rule counted before you let it block.")
	} else {
		note(true, "People in one office, or on one mobile network, share an address.")
	}
	if r.File == nil {
		return errors.New("there is no rule for it: " + termsafe.Line(r.NoFile))
	}
	if err := c.putRule(w, r.File, r.Terraform); err != nil {
		return err
	}
	if !aws {
		how := "It only counts at first, and nothing is changed yet"
		if !r.Counts {
			how = "Nothing is changed yet. " + r.Counter + " doesn't only count: it turns away from the start"
		}
		putSteps(how+". In the folder with the file:", r.Steps, r.Notes)
		return nil
	}
	of := " of the " + r.WhereWhat + " " + blockWhere(r.Where)
	switch {
	case len(r.Where) == 0 || r.WhereWhat == "host" || r.WhereWhat == "frontend":
		of = " in front of it"
	case r.WhereWhat == "web ACL":
		of = " the requests came to, " + blockWhere(r.Where)
	}
	last := "If nobody you want is among them, change its action from Count to Block; or to Challenge or CAPTCHA, which people get past, for pages rather than an API's calls."
	if prints {
		last = "If few that you want are among them, change its action from Count to Challenge or CAPTCHA, which people get past, for pages; to Block only for an API's calls, or a fingerprint that is all a bot's."
	}
	blockSteps(fmt.Sprintf(blockPaste, of), fmt.Sprintf(blockLookAt, termsafe.Line(r.Name)), last)
	return nil
}
