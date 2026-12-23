package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

const costUsage = `Usage: local-athena cost <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags]

Estimates what a range's traffic cost on AWS, from the access logs alone,
as the dashboard's cost panel does: for an Application Load Balancer its
hours and its LCUs, with the dimension that set them (new connections,
active connections, processed bytes or rule evaluations); for a Network
Load Balancer the same in NLCUs, of its TLS listeners alone (its access
logs have no TCP or UDP traffic in them, so that isn't counted); for a
Classic Load Balancer its hours and the GB it processed; for CloudFront
its data out to viewers and its requests, by the edge locations' pricing
regions, from its standard or its real-time logs (with the real-time
logs' own charge for each line; --realtime-sampling N says they hold N%
of the requests, and counts them up); for API Gateway its requests, or a
WebSocket API's messages, at the price of the kind of API the logs show
(REST, HTTP or WebSocket), its responses' data out, and a WebSocket
API's connection minutes; for AWS WAF the requests each web ACL inspected
and the web ACL itself, or, from 1 February 2027, when AWS changes how it
bills WAF, the resources it protects; for CloudWatch Logs the GB each log
group took in, with, for a Lambda function's, its invocations and their
GB-seconds; for a transit gateway its attachments and the GB sent into it;
for VPC Lattice each service, its GB and its requests past the free ones;
for Network Firewall each firewall's endpoints and the GB they processed;
for Route 53 Resolver its endpoints, the queries through them and those
DNS Firewall inspected; and for VPC flow logs the NAT gateways they show,
with the GB each processed and those from another Availability Zone (it
takes the flow log fields interface-type or next-hop-interface-type). Each
load balancer, distribution, API, web ACL, log group, transit gateway,
service, firewall, VPC, resolver endpoint or NAT gateway gets a line, and
what the estimate takes as given is said below them.

The prices are AWS's list prices, built in (nothing is fetched): by the
region, which the logs' ARNs, S3 paths, domain names or log groups give,
and by the edge location's region. --alb-price, --nlb-price, --elb-price,
--cloudfront-price, --apigw-price, --waf-price, --logs-price,
--lambda-price, --tgw-price, --lattice-price, --netfw-price,
--resolver-price and --nat-price give your own, for a discount, say.

The range is the last 24 hours of the logs unless --last, or --from and
--to, say otherwise; --last all is everything. --filter group=NAME (a load
balancer, distribution, API or another line's name; for NAT gateways, the
flow log's ID), next_hop=NAME (one NAT gateway) and source=NAME narrow it:
no other filter does, as a load balancer is billed for all it carries.

Examples:
  local-athena cost ./logs
  local-athena cost ./logs --last 7d --format json
  local-athena cost s3://my-alb-logs/AWSLogs/123456789012/elasticloadbalancing/ --since 7d --last all
  local-athena cost ./logs --from 2026-12-01T00:00Z --to 2026-12-08T00:00Z --filter group=app/my-alb/50dc6c495c0c9188
  local-athena cost ./logs --alb-price 0.0225,0.006
  local-athena cost ./logs --tables cloudwatch_logs --lambda-price 0.2,0.0000133334
  local-athena cost ./realtime-logs --realtime-sampling 10

Flags:
`

// costFlags are the cost command's own flags; --alb-price and the other
// price flags, and --realtime-sampling, are everyone's, for the web UI's
// panel too.
func (c *cli) costFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.replayFrom, "from", "", "the range's start, a UTC `time` such as 2026-12-10T14:00Z (with --to)")
	fs.StringVar(&c.replayTo, "to", "", "the range's end, a UTC `time` (with --from)")
	fs.StringVar(&c.replayLast, "last", "", "the range: this much up to the newest log line, such as 6h or 7d, or all (default 24h)")
	fs.Var(&c.replayFilter, "filter", "narrow the range to one load balancer, distribution, API, transit gateway or other line of the estimate, `group=NAME`, or one source, source=NAME; repeatable")
	fs.StringVar(&c.tablesOnly, "tables", "", "only these `tables`, comma-separated (default: every table of "+engine.CostLogs+" logs)")
}

func checkCost(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("cost prints its estimate once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("cost doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	case c.format != "table" && c.format != "json":
		return errors.New("--format is table (the default) or json for cost")
	}
	_, err := costRequest(c)
	return err
}

// costRequest is the engine's request for the cost flags, for every table.
func costRequest(c cli) (engine.DashboardRequest, error) {
	req := engine.DashboardRequest{From: c.replayFrom, To: c.replayTo}
	switch {
	case c.replayLast != "" && (c.replayFrom != "" || c.replayTo != ""):
		return req, errors.New("give the range as --last, or as --from and --to, not both")
	case (c.replayFrom == "") != (c.replayTo == ""):
		return req, errors.New("--from and --to go together")
	case strings.EqualFold(c.replayLast, "all"):
		req.Last = -1
	case c.replayFrom == "":
		last := 24 * time.Hour
		if c.replayLast != "" {
			d, err := parseAge(c.replayLast)
			if err != nil || d < time.Minute {
				return req, fmt.Errorf("--last %q: give a length such as 6h or 7d, or all", c.replayLast)
			}
			last = d
		}
		req.Last = int(last / time.Second)
	}
	seen := map[string]bool{}
	for _, kv := range c.replayFilter {
		k, v, ok := strings.Cut(kv, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch {
		case !ok || v == "":
			return req, fmt.Errorf("--filter %q: give group=NAME, source=NAME or next_hop=NAME", kv)
		case seen[k]:
			return req, fmt.Errorf("--filter %s is given twice", k)
		case k == "group":
			req.Filter.Group = v
		case k == "source":
			req.Filter.Source = v
		case k == "next_hop":
			req.Filter.NextHop = v
		default:
			return req, fmt.Errorf("--filter %s: cost takes group, source and next_hop (a NAT gateway) only, as a load balancer is billed for all it carries", k)
		}
		seen[k] = true
	}
	return req, nil
}

// runCost prints the estimate of each table that gets one.
func runCost(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	req, err := costRequest(c)
	if err != nil {
		return err
	}
	tables := e.CostTables()
	if req.Filter.NextHop != "" { // picks a NAT gateway: nothing else is asked for then
		if tables = e.CostTables("nat"); len(tables) == 0 {
			return errors.New("--filter next_hop picks a NAT gateway in vpc_flow_logs, and there are no VPC flow logs here")
		}
	}
	if c.tablesOnly != "" {
		var want []string
		for _, t := range strings.Split(c.tablesOnly, ",") {
			if t = strings.TrimSpace(t); t == "" {
				continue
			}
			if !slices.ContainsFunc(tables, func(x string) bool { return strings.EqualFold(x, t) }) {
				return fmt.Errorf("--tables: %s is not a table of %s logs (those here: %s)", termsafe.Line(t), engine.CostLogs, orNone(tables))
			}
			want = append(want, t)
		}
		tables = want
	}
	if len(tables) == 0 {
		return errors.New("nothing here to estimate the cost of: cost reads " + engine.CostLogs + " logs (alb_logs, nlb_logs, elb_logs, cloudfront_logs, cloudfront_realtime_logs, apigw_logs, waf_logs, cloudwatch_logs, tgw_flow_logs, vpc_lattice_logs, network_firewall_logs, resolver_query_logs and vpc_flow_logs)")
	}
	var out []*engine.Cost
	for _, t := range tables {
		r := req
		r.Table = t
		est, err := e.Cost(ctx, r)
		if err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
		if est != nil {
			out = append(out, est)
		}
	}
	if c.format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"estimates": out})
	}
	for i, est := range out {
		if i > 0 {
			fmt.Fprintln(w)
		}
		writeCost(w, est)
	}
	return nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// writeCost writes an estimate as text: the sum, a line for each of its
// items, then the prices and assumptions.
func writeCost(w io.Writer, c *engine.Cost) {
	from, _ := time.Parse(time.RFC3339, c.From)
	to, _ := time.Parse(time.RFC3339, c.To)
	what := "the load balancers"
	switch c.Kind {
	case "cloudfront":
		what = "CloudFront"
	case "nlb":
		what = "the load balancers' TLS listeners"
	case "apigw":
		what = "API Gateway"
	case "waf":
		what = "the web ACLs"
	case "cloudwatch":
		what = "the log groups"
		if slices.ContainsFunc(c.Items, func(it engine.CostItem) bool { return it.Invocations > 0 }) {
			what = "the log groups and their Lambda functions"
		}
	case "tgw":
		what = "the transit gateways"
	case "lattice":
		what = "the VPC Lattice services"
	case "netfw":
		what = "the firewalls"
	case "resolver":
		what = "Route 53 Resolver"
	case "nat":
		what = "the NAT gateways"
	}
	fmt.Fprintf(w, "What %s in %s cost, %s to %s UTC (%s):\n", what, termsafe.Line(c.Table),
		from.UTC().Format("2006-01-02 15:04"), to.UTC().Format("2006-01-02 15:04"), costSpan(c.Hours))
	fmt.Fprintf(w, "  %s in all: %s an hour, about %s a month at this rate.\n", dollars(c.Total), dollars(c.PerHour), dollars(c.PerMonth))
	if len(c.Ignored) > 0 {
		fmt.Fprintf(w, "  The %s filter is left out: only group and source apply.\n", strings.Join(c.Ignored, ", "))
	}
	fmt.Fprintln(w)
	var head []string
	var rows [][]string
	right := map[int]bool{}
	switch c.Kind {
	case "alb", "nlb":
		head = []string{"LOAD BALANCER", "REGION", "REQUESTS", "LCU-HOURS", "MOST LCUs", "SET BY", "HOUR COST", "LCU COST", "COST"}
		if c.Kind == "nlb" {
			head = []string{"LOAD BALANCER", "REGION", "CONNECTIONS", "NLCU-HOURS", "MOST NLCUs", "SET BY", "HOUR COST", "NLCU COST", "COST"}
		}
		right = map[int]bool{2: true, 3: true, 4: true, 6: true, 7: true, 8: true}
		for _, it := range c.Items {
			rows = append(rows, []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Requests),
				figure(it.LCUHours), figure(it.PeakLCU), setBy(it), dollars(it.HourCost), dollars(it.LCUCost), dollars(it.Total)})
		}
	case "elb":
		head = []string{"LOAD BALANCER", "REGION", "REQUESTS", "PROCESSED", "HOUR COST", "DATA COST", "COST"}
		right = map[int]bool{2: true, 3: true, 4: true, 5: true, 6: true}
		for _, it := range c.Items {
			rows = append(rows, []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Requests),
				s3sync.HumanBytes(it.Bytes), dollars(it.HourCost), dollars(it.DataCost), dollars(it.Total)})
		}
	case "apigw":
		// Data out and connection minutes only when an API has some.
		data, minutes := false, false
		for _, it := range c.Items {
			data = data || it.Bytes > 0
			minutes = minutes || it.Connections > 0
		}
		head = []string{"API", "KIND", "REGION", "REQUESTS", "BILLED", "A MILLION", "REQUESTS COST"}
		if data {
			head = append(head, "DATA OUT", "DATA OUT COST")
		}
		if minutes {
			head = append(head, "CONN. MINUTES", "MINUTES COST")
		}
		head = append(head, "COST")
		right = map[int]bool{}
		for i := 3; i < len(head); i++ {
			right[i] = true
		}
		for _, it := range c.Items {
			kind := it.APIType
			if it.KindGuessed {
				kind += " (taken as)"
			}
			row := []string{termsafe.Line(it.Name), kind, termsafe.Line(it.Region), humanInt(it.Requests),
				humanInt(it.Billed), dollars(it.PerMillion), dollars(it.RequestCost)}
			if data {
				row = append(row, s3sync.HumanBytes(it.Bytes), dollars(it.TransferCost))
			}
			if minutes {
				m := ""
				if it.Connections > 0 {
					m = humanInt(int64(math.Round(it.ConnMinutes)))
				}
				row = append(row, m, dollars(it.MinuteCost))
			}
			rows = append(rows, append(row, dollars(it.Total)))
		}
	case "waf":
		// Challenges only when some were served.
		challenges := slices.ContainsFunc(c.Items, func(it engine.CostItem) bool { return it.ChallengeCost > 0 })
		head = []string{"WEB ACL", "REGION", "PROTECTS", "REQUESTS", "REQUESTS COST"}
		if challenges {
			head = append(head, "CHALLENGES COST")
		}
		head = append(head, "FEES", "COST")
		for i := 2; i < len(head); i++ {
			right[i] = true
		}
		for _, it := range c.Items {
			row := []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Resources), humanInt(it.Requests), dollars(it.RequestCost)}
			if challenges {
				row = append(row, dollars(it.ChallengeCost))
			}
			rows = append(rows, append(row, dollars(it.FeeCost), dollars(it.Total)))
		}
	case "cloudwatch":
		// Lambda's part only when a function ran.
		lambda := slices.ContainsFunc(c.Items, func(it engine.CostItem) bool { return it.Invocations > 0 })
		head = []string{"LOG GROUP", "REGION", "EVENTS", "TAKEN IN", "LOGS COST"}
		if lambda {
			head = append(head, "INVOCATIONS", "GB-SECONDS", "LAMBDA COST")
		}
		head = append(head, "COST")
		for i := 2; i < len(head); i++ {
			right[i] = true
		}
		for _, it := range c.Items {
			row := []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Events), s3sync.HumanBytes(it.Bytes), dollars(it.LogCost)}
			if lambda {
				cells := []string{"", "", ""}
				if it.Invocations > 0 {
					cells = []string{humanInt(it.Invocations), figure(it.GBSeconds), dollars(it.RequestCost + it.ComputeCost)}
				}
				row = append(row, cells...)
			}
			rows = append(rows, append(row, dollars(it.Total)))
		}
	case "tgw":
		head = []string{"TRANSIT GATEWAY", "REGION", "ATTACHMENTS", "FLOWS", "SENT IN", "ATTACHMENTS COST", "DATA COST", "COST"}
		right = map[int]bool{2: true, 3: true, 4: true, 5: true, 6: true, 7: true}
		for _, it := range c.Items {
			rows = append(rows, []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Units), humanInt(it.Requests),
				s3sync.HumanBytes(it.Bytes), dollars(it.HourCost), dollars(it.DataCost), dollars(it.Total)})
		}
	case "lattice":
		head = []string{"SERVICE", "REGION", "REQUESTS", "BILLED", "DATA", "HOUR COST", "REQUESTS COST", "DATA COST", "COST"}
		right = map[int]bool{2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true}
		for _, it := range c.Items {
			rows = append(rows, []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Requests), humanInt(it.Billed),
				s3sync.HumanBytes(it.Bytes), dollars(it.HourCost), dollars(it.RequestCost), dollars(it.DataCost), dollars(it.Total)})
		}
	case "netfw":
		// TLS inspection only when a firewall does it.
		inspects := slices.ContainsFunc(c.Items, func(it engine.CostItem) bool { return it.InspectCost > 0 })
		head = []string{"FIREWALL", "REGION", "ENDPOINTS", "PROCESSED", "ENDPOINTS COST"}
		if inspects {
			head = append(head, "TLS INSPECTION COST")
		}
		head = append(head, "DATA COST", "COST")
		for i := 2; i < len(head); i++ {
			right[i] = true
		}
		for _, it := range c.Items {
			row := []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Units), s3sync.HumanBytes(it.Bytes), dollars(it.HourCost)}
			if inspects {
				row = append(row, dollars(it.InspectCost))
			}
			rows = append(rows, append(row, dollars(it.DataCost), dollars(it.Total)))
		}
	case "resolver":
		head = []string{"VPC OR ENDPOINT", "REGION", "QUERIES", "BILLED", "INTERFACES", "INTERFACES COST", "QUERIES COST", "COST"}
		right = map[int]bool{2: true, 3: true, 4: true, 5: true, 6: true, 7: true}
		for _, it := range c.Items {
			units := ""
			if it.Endpoint {
				units = humanInt(it.Units)
			}
			rows = append(rows, []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Requests), humanInt(it.Billed), units,
				dollars(it.HourCost), dollars(it.RequestCost), dollars(it.Total)})
		}
	case "nat":
		// What crossed Availability Zones only when some did.
		crosses := slices.ContainsFunc(c.Items, func(it engine.CostItem) bool { return it.CrossBytes > 0 })
		head = []string{"NAT GATEWAY", "REGION", "ZONES", "FLOWS", "PROCESSED", "HOUR COST", "DATA COST"}
		if crosses {
			head = append(head, "FROM OTHER ZONES", "CROSS-ZONE COST")
		}
		head = append(head, "COST")
		for i := 2; i < len(head); i++ {
			right[i] = true
		}
		for _, it := range c.Items {
			row := []string{termsafe.Line(it.Name), termsafe.Line(it.Region), humanInt(it.Units), humanInt(it.Requests), s3sync.HumanBytes(it.Bytes),
				dollars(it.HourCost), dollars(it.DataCost)}
			if crosses {
				row = append(row, s3sync.HumanBytes(it.CrossBytes), dollars(it.CrossCost))
			}
			rows = append(rows, append(row, dollars(it.Total)))
		}
	default:
		head = []string{"DISTRIBUTION", "REQUESTS", "HTTPS", "DATA OUT", "DATA OUT COST", "REQUESTS COST", "COST", "PRICING REGIONS"}
		right = map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true}
		if c.Realtime {
			head = slices.Insert(head, 6, "LOG LINES", "LOG COST")
			right = map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true}
		}
		for _, it := range c.Items {
			row := []string{termsafe.Line(it.Name), humanInt(it.Requests), humanInt(it.HTTPS),
				s3sync.HumanBytes(it.Bytes), dollars(it.TransferCost), dollars(it.RequestCost), dollars(it.Total), termsafe.Line(it.Region)}
			if c.Realtime {
				row = slices.Insert(row, 6, humanInt(it.LogLines), dollars(it.LogCost))
			}
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		none := "requests"
		switch c.Kind {
		case "nlb":
			none = "connections"
		case "cloudwatch":
			none = "events"
		case "tgw":
			none = "flows"
		case "netfw":
			none = "events"
		case "resolver":
			none = "queries"
		case "nat":
			none = "NAT gateways"
		}
		fmt.Fprintf(w, "  No %s in the range.\n", none)
	} else {
		writeColumns(w, head, rows, right)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Prices: %s.\n", termsafe.Line(c.Prices))
	fmt.Fprintln(w, "Taken as given:")
	for _, a := range c.Assumptions {
		fmt.Fprintf(w, "  - %s\n", termsafe.Line(a))
	}
}

// writeColumns writes rows under head, lined up, the columns in right on
// the right; indented two spaces.
func writeColumns(w io.Writer, head []string, rows [][]string, right map[int]bool) {
	width := make([]int, len(head))
	for _, r := range append([][]string{head}, rows...) {
		for i, v := range r {
			width[i] = max(width[i], utf8.RuneCountInString(v))
		}
	}
	for _, r := range append([][]string{head}, rows...) {
		var b strings.Builder
		b.WriteString(" ")
		for i, v := range r {
			pad := strings.Repeat(" ", width[i]-utf8.RuneCountInString(v))
			b.WriteString(" ")
			if i > 0 {
				b.WriteString(" ")
			}
			if right[i] {
				b.WriteString(pad + v)
			} else if i < len(r)-1 {
				b.WriteString(v + pad)
			} else {
				b.WriteString(v)
			}
		}
		fmt.Fprintln(w, b.String())
	}
}

// setBy is the LCU dimension that set a load balancer's LCUs, and how much
// of the time.
func setBy(it engine.CostItem) string {
	if it.LCUHours == 0 {
		return "-"
	}
	if share := it.Drivers[it.Driver]; share < 0.995 {
		return fmt.Sprintf("%s (%.0f%%)", it.Driver, share*100)
	}
	return it.Driver
}

// costSpan is a range's length: 24 hours, 7 days.
func costSpan(h float64) string {
	if h < 48 {
		return strings.TrimSuffix(fmt.Sprintf("%.1f", h), ".0") + " hours"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", h/24), ".0") + " days"
}

// figure is a figure with three digits past the point, or fewer.
func figure(f float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.3f", f), "0"), ".")
}

// dollars is as the web UI writes them: cents, or two significant digits
// past them under $1.
func dollars(d float64) string { return engine.Dollars(d) }
