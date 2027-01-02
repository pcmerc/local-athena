package engine

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/redact"
)

// MaxBlocklist is the most addresses a blocklist holds: as many as an AWS
// WAF IP set takes.
const MaxBlocklist = 10000

// IPSetName is the name the IP set JSON gives a new IP set, with -ipv4 or
// -ipv6 after it.
const IPSetName = "local-athena-blocklist"

// BlocklistRequest is what to make a block list of: the suspicious clients of
// a dashboard's range and filters, or a network.
type BlocklistRequest struct {
	DashboardRequest
	// For is what the files are for, one of BlockFors; "" is as the logs
	// are: those of nginx, HAProxy, Envoy, Traefik and Cloudflare get files
	// for the same, and all others, and several together, for AWS.
	For string `json:"for"`
	// Scope is what an IP set is for: regional (load balancers, API Gateway
	// and the like) or cloudfront; "" is as the logs are.
	Scope string `json:"scope"`
	// Network is one to block instead: all of it if Whole, only those in it
	// that acted together if not; nil is all of it where nobody else in it
	// was seen (blocknet.go).
	Network string `json:"network"`
	Whole   *bool  `json:"whole"`
}

// Blocklist is a dashboard range's suspicious clients, or the reported
// addresses that attacked again (cameback.go), as addresses to block, with
// the evidence for each. local-athena only writes files: the person running
// the commands decides what is blocked.
type Blocklist struct {
	Table string `json:"table,omitempty"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Suspects is how many suspicious clients there are (up to
	// MaxBlocklist); More, that there were more, left out.
	Suspects int      `json:"suspects"`
	More     bool     `json:"more"`
	IPv4     []string `json:"ipv4"` // 203.0.113.13/32
	IPv6     []string `json:"ipv6"` // 2001:db8::1/128
	// Scanners are those that get files for the network too, as they were
	// turned away there: a WAF sees no port scan.
	Scanners []string `json:"scanners"`
	// For is what the files are for, one of BlockFors.
	For string `json:"for"`
	// Scope is the one of the IP set files, REGIONAL or CLOUDFRONT; "" where
	// there are none.
	Scope string `json:"scope,omitempty"`
	// Network is the one that is blocked, if one was asked for.
	Network *BlockedNetwork `json:"network,omitempty"`
	Skipped []SkippedClient `json:"skipped"`
	Files   []BlocklistFile `json:"files"`
	// Steps are what to do with the files, and Notes what to know first.
	Steps []BlockStep `json:"steps"`
	Notes []string    `json:"notes"`
}

// SkippedClient is a suspicious client left off the blocklist, and why.
type SkippedClient struct {
	Client string `json:"client"`
	Why    string `json:"why"`
}

// BlocklistFile is one file to download.
type BlocklistFile struct {
	Name string `json:"name"`
	Type string `json:"type"` // a MIME type
	What string `json:"what"`
	Text string `json:"text"`
}

// blockAddress reads a client column's value as one address to block. It
// returns the address as a CIDR, or why it is left out. Only what parses
// as an address is used, written back in its canonical form, so nothing
// else from a log reaches a script. own is what a private address is told.
func blockAddress(s, own string) (string, string) {
	if redact.StoredRe.MatchString(s) {
		return "", "its address is hidden (--hide-paths): only a label for it is stored"
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		if ap, err2 := netip.ParseAddrPort(strings.TrimSpace(s)); err2 == nil {
			a, err = ap.Addr(), nil
		}
	}
	switch {
	case err != nil:
		return "", "not an IP address"
	case a.Zone() != "":
		return "", "a link-local address"
	}
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		return "", "a loopback address"
	case a.IsPrivate():
		return "", "a private address: " + own
	case !a.IsGlobalUnicast():
		return "", "not a public unicast address"
	}
	return netip.PrefixFrom(a, a.BitLen()).String(), ""
}

// BlockTables are the tables a blocklist or a rule can be made from.
type BlockTables struct {
	Requests []string // HTTP logs: suspicious clients
	Flows    []string // connections: port scanners
	Prints   []string // logs with TLS fingerprints: bots that change address
	Pages    []string // rate limits
	// Countries are those a rule on countries can be made from.
	Countries []string
}

// BlockTables says which tables that have rows it can be done from.
func (e *Engine) BlockTables() (b BlockTables) {
	for _, t := range e.tablesNow() {
		kind := strings.ToLower(t.format.Name)
		if t.format.Dash != nil {
			b.Requests = append(b.Requests, t.name)
		}
		if _, ok := flowLogs[kind]; ok {
			b.Flows = append(b.Flows, t.name)
		}
		if printLogOf(t) != nil {
			b.Prints = append(b.Prints, t.name)
		}
		if _, ok := rateKinds[kind]; ok {
			b.Pages = append(b.Pages, t.name)
		}
		if ruleCounts(t) {
			b.Countries = append(b.Countries, t.name)
		}
	}
	return b
}

// BlockFiles are the names of a blocklist's files that have its addresses
// in them, whichever of them one makes.
func BlockFiles() []string {
	names := []string{IPSetName + "-ipv4.json", IPSetName + "-ipv6.json", wafScriptFile, firewallJSONFile, firewallScriptFile, aclScriptFile, terraformFile}
	for _, to := range BlockFors {
		if name := proxyFiles[to]; name != "" {
			names = append(names, name)
		}
	}
	return append(names, cloudflareCSV, cloudflareJSON)
}

// What a private address is told by the list it is left off.
const (
	ownRequests = "the WAF sees public ones, and blocking your own network rarely helps"
	ownScans    = "one of your own, so find out why it scans rather than block it"
)

// wafScope is the scope asked for as AWS writes it, or auto if none is.
func wafScope(asked, auto string) (string, error) {
	switch s := strings.ToUpper(strings.TrimSpace(asked)); s {
	case "":
		return auto, nil
	case wafRegional, wafCloudFront:
		return s, nil
	}
	return "", errors.New("the scope of an IP set is regional (for load balancers, API Gateway and the like) or cloudfront")
}

// scopeOf is the scope of what tables of requests are logs of.
func scopeOf(tables ...*tableSet) string {
	scope := wafRegional
	for _, t := range tables {
		if t.format.Dash == nil {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(t.format.Name), "cloudfront") {
			return wafRegional
		}
		scope = wafCloudFront
	}
	return scope
}

// Blocklist runs the suspicious clients query over req's range and
// filters, without the panel's limit of 15, and makes the files to block
// them with. In logs of connections it is those who scan for open ports
// (scanBlocklist), and with a network, that one (blockNetwork).
func (e *Engine) Blocklist(ctx context.Context, req BlocklistRequest) (*Blocklist, error) {
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	scope, err := wafScope(req.Scope, scopeOf(sc.tbl))
	if err != nil {
		return nil, err
	}
	to, err := blockFor(req.For, forOf(sc.tbl))
	if err != nil {
		return nil, err
	}
	if req.Network != "" {
		return e.blockNetwork(ctx, sc, req, to, scope)
	}
	if sc.spec == nil {
		if _, ok := flowLogs[strings.ToLower(sc.tbl.format.Name)]; ok {
			if to != blockAWS {
				return nil, fmt.Errorf("who scans for open ports makes no requests, so %s never sees them: those files are for AWS Network Firewall and network ACLs", blockNames[to])
			}
			return e.scanBlocklist(ctx, sc)
		}
		return nil, errors.New("the blocklist is made from HTTP logs' suspicious clients, or from who scans in VPC, Transit Gateway or Network Firewall logs: pick one of those tables")
	}
	allow, err := e.blockAllow()
	if err != nil {
		return nil, err
	}
	res, clientCol, err := e.allSuspects(ctx, sc, allow)
	if err != nil {
		return nil, err
	}
	b := newBlocklist(to)
	b.Table, b.From, b.To = sc.tbl.name, sc.from.Format(time.RFC3339), sc.to.Format(time.RFC3339)
	rows := res.Rows
	if len(rows) > MaxBlocklist {
		rows, b.More = rows[:MaxBlocklist], true
	}
	b.Suspects = len(rows)

	m := e.blockMaker(b, allow, ownOf(to))
	if err := m.head(res.Columns...); err != nil {
		return nil, err
	}
	for _, r := range rows {
		cells := make([]string, len(r))
		for i, v := range r {
			cells[i] = TextValue(v, res.Types[i])
		}
		if _, err := m.add(cells[clientCol], true, cells...); err != nil {
			return nil, err
		}
	}
	return b, m.files(blockWords{
		evidence: "local-athena-suspects.csv",
		what:     "Evidence: every suspicious client, why it was flagged, and whether it is on the blocklist",
		desc:     blockDescription("Suspicious clients", b.Table, sc.from, sc.to),
		scope:    scope,
		who:      "suspicious clients' addresses",
		from:     "from " + blockRange(b.Table, sc.from, sc.to),
		warn: `these clients are leads,
# not verdicts. Blocking a shared address (a corporate proxy, a NAT, a mobile
# carrier) blocks everyone behind it.`,
	})
}

// allSuspects is every suspicious client in a scope, up to one more than a
// block list holds, and which column has the address.
func (e *Engine) allSuspects(ctx context.Context, sc *dashScope, allow *allowlist.List) (*Result, int, error) {
	o := e.suspectOpts(true, MaxBlocklist+1)
	o.allow = allow
	o.taking(e, sc.tbl)
	res, err := e.Query(ctx, e.inScope(sc, suspectsSQL(o)), MaxBlocklist+1, "")
	if err != nil {
		return nil, 0, err
	}
	i := slices.Index(res.Columns, "client_ip")
	if i < 0 {
		return nil, 0, errors.New("the suspicious clients query has no client_ip column")
	}
	return res, i, nil
}

// inScope is a security panel's query over a scope's range and filters.
func (e *Engine) inScope(sc *dashScope, q string) string {
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))
	// The format's fields first, the range and filters last, so a filter
	// value is never read as a placeholder.
	return strings.NewReplacer("{t}", sc.tbl.name, "{from}", tsLiteral(sc.from), "{to}", tsLiteral(sc.to),
		"{where}", strings.Join(append([]string{inRange}, sc.conds...), "\n  AND ")).Replace(e.securityFields(sc.tbl).Replace(q))
}

// scanCols are the port scans panel's columns, as evidence.
var scanCols = []string{"client_ip", "looks_like", "side", "turned_away", "ports", "top_ports", "hosts", "open_ports", "first_seen", "last_seen"}

// scanBlocklist is the list of who scans for open ports or addresses in a
// log of connections, those turned away most first: with files for the
// network, as the WAF never sees them.
func (e *Engine) scanBlocklist(ctx context.Context, sc *dashScope) (*Blocklist, error) {
	allow, err := e.blockAllow()
	if err != nil {
		return nil, err
	}
	b := newBlocklist(blockAWS)
	b.Table, b.From, b.To = sc.tbl.name, sc.from.Format(time.RFC3339), sc.to.Format(time.RFC3339)
	m := e.blockMaker(b, allow, ownScans)
	if err := m.head(scanCols...); err != nil {
		return nil, err
	}
	// What the allowlist covers is left out already, as on the panel.
	q := "SELECT * FROM (" + scansSQL(strings.ToLower(sc.tbl.format.Name), e.sideSQL()) + "\n)\nWHERE " + e.notAllowed("client_ip") +
		fmt.Sprintf("\nORDER BY turned_away DESC, client_ip\nLIMIT %d", MaxBlocklist+1)
	var bad error
	err = e.boardRows(ctx, sc.tbl, sc.filter, sc.from, sc.to, q, func(text func(string) string, _ func(string) int64) {
		if b.Suspects == MaxBlocklist {
			b.More = true
			return
		}
		b.Suspects++
		cells := make([]string, len(scanCols))
		for i, c := range scanCols {
			cells[i] = text(c)
		}
		cidr, err := m.add(cells[0], true, cells...)
		if err != nil {
			bad = err
		}
		m.scans(cidr)
	})
	if err = errors.Join(err, bad); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	return b, m.files(blockWords{
		evidence: "local-athena-scanners.csv",
		what:     "Evidence: every address that scanned for open ports or addresses, what it tried, how many ports let it in (open_ports), and whether it is on the blocklist",
		desc:     blockDescription("Port scanners", b.Table, sc.from, sc.to),
		who:      "addresses that scanned for open ports",
		from:     "from " + blockRange(b.Table, sc.from, sc.to),
		warn: `an address can be
# somebody else's after a while, and a shared one (a NAT, a mobile carrier)
# has others behind it.`,
	})
}

// blockRange is a table and a range as the files name them.
func blockRange(table string, from, to time.Time) string {
	return nameChars.ReplaceAllString(table, "-") + ", " + blockTime(from) + " to " + blockTime(to)
}

func blockTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04Z") }

func newBlocklist(to string) *Blocklist {
	return &Blocklist{For: to, IPv4: []string{}, IPv6: []string{}, Scanners: []string{}, Skipped: []SkippedClient{}, Steps: []BlockStep{}, Notes: []string{}}
}

// blockAllow is the allowlist for a blocklist. A known-good address must
// never go on one: with the allowlist unreadable, there is no telling which
// those are.
func (e *Engine) blockAllow() (*allowlist.List, error) {
	allow, err := e.allowList()
	if err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, and the blocklist leaves its addresses out, so fix it first: %w", err)
	}
	return allow, nil
}

// A blockMaker puts addresses on a blocklist, each with a row of evidence.
type blockMaker struct {
	b      *Blocklist
	allow  *allowlist.List
	lookup allowlist.Lookup
	own    string // what a private address is told
	seen   map[string]bool
	buf    bytes.Buffer
	csv    *csv.Writer
}

// blockWords is what a blocklist's files say of where it is from.
type blockWords struct {
	evidence, what string // the evidence's file, and what is in it
	desc           string // the new IP set's description
	// The scripts' first comment: whose addresses, from which logs, and what
	// to think of before blocking them, after a colon.
	who, from, warn string
	scope           string // the IP set's; "" for no files for the WAF, which can't see them
}

// intro is a script's first comment: it adds to a thing in AWS.
func (w blockWords) intro(to string) string {
	return "# Adds " + w.who + " to\n# " + to + ", keeping what is in it. Made by\n# local-athena " + w.from +
		".\n#\n# Look at the evidence (" + w.evidence + ") first: " + w.warn
}

func (e *Engine) blockMaker(b *Blocklist, allow *allowlist.List, own string) *blockMaker {
	m := &blockMaker{b: b, allow: allow, lookup: e.allowLookup(), own: own, seen: map[string]bool{}}
	m.csv = csv.NewWriter(&m.buf)
	return m
}

func (m *blockMaker) write(cells []string) error {
	for i := range cells {
		cells[i] = FormulaSafe(cells[i])
	}
	return m.csv.Write(cells)
}

// head names the evidence's columns.
func (m *blockMaker) head(cols ...string) error {
	return m.write(append([]string{"address", "blocklist"}, cols...))
}

// scans says that an address add put on the list gets files for the network.
func (m *blockMaker) scans(cidr string) {
	if cidr != "" && !m.seen["scans "+cidr] {
		m.seen["scans "+cidr] = true
		m.b.Scanners = append(m.b.Scanners, cidr)
	}
}

// add puts a client on the blocklist, or says why it is left out, unless
// that was told before. It returns the address as it is on the list, or "".
func (m *blockMaker) add(client string, tell bool, evidence ...string) (string, error) {
	b := m.b
	cidr, why := blockAddress(client, m.own)
	// Requests a partial entry (a user agent or a path) covers are left out
	// already; the address itself is left off too.
	if line := m.allow.Covers(client, m.lookup); why == "" && line > 0 {
		cidr, why = "", fmt.Sprintf("on the allowlist (line %d)", line)
	}
	status := "yes"
	switch {
	case why != "":
		if tell {
			b.Skipped = append(b.Skipped, SkippedClient{Client: client, Why: why})
		}
		status = "left out: " + why
	case m.seen[cidr]:
		status = "yes (listed above)"
	case strings.Contains(cidr, ":"):
		b.IPv6 = append(b.IPv6, cidr)
	default:
		b.IPv4 = append(b.IPv4, cidr)
	}
	if cidr != "" {
		m.seen[cidr] = true
	}
	return cidr, m.write(append([]string{cidr, status}, evidence...))
}

// files makes the blocklist's files.
func (m *blockMaker) files(w blockWords) error {
	b := m.b
	m.csv.Flush()
	if err := m.csv.Error(); err != nil {
		return err
	}
	b.Files = append(b.Files, BlocklistFile{Name: w.evidence, Type: "text/csv", What: w.what, Text: m.buf.String()})
	if b.For != blockAWS {
		return b.proxyList(w)
	}
	if w.scope != "" {
		if err := b.wafFiles(w); err != nil {
			return err
		}
	}
	if err := b.networkFiles(w); err != nil {
		return err
	}
	b.terraform(w)
	return nil
}

// those names the addresses of an IP set: how many there are, or the
// network that is all of it.
func (b *Blocklist) those(version string, addrs []string) string {
	if b.Network != nil && b.Network.Whole {
		return b.Network.Network
	}
	return "the " + counted(int64(len(addrs)), version+" address", version+" addresses")
}

// wafFiles are for an AWS WAF IP set.
func (b *Blocklist) wafFiles(w blockWords) error {
	var create []string
	for _, v := range []struct {
		version, suffix, label string
		addrs                  []string
	}{{"IPV4", "ipv4", "IPv4", b.IPv4}, {"IPV6", "ipv6", "IPv6", b.IPv6}} {
		if len(v.addrs) == 0 {
			continue
		}
		// The two are sets of their own, and AWS WAF takes a name once.
		j, err := ipSetJSON(IPSetName+"-"+v.suffix, w.scope, v.version, w.desc, v.addrs)
		if err != nil {
			return err
		}
		name := IPSetName + "-" + v.suffix + ".json"
		b.Files = append(b.Files, BlocklistFile{Name: name, Type: "application/json",
			What: fmt.Sprintf("A new WAF IP set of %s, for aws wafv2 create-ip-set --cli-input-json", b.those(v.label, v.addrs)),
			Text: string(j)})
		create = append(create, "aws wafv2 create-ip-set "+map[bool]string{true: "--region us-east-1 "}[w.scope == wafCloudFront]+"--cli-input-json file://"+name)
	}
	if len(create) == 0 {
		return nil
	}
	b.Scope = w.scope
	b.Files = append(b.Files, BlocklistFile{Name: wafScriptFile, Type: "text/x-shellscript",
		What: "Adds them to an IP set you have, keeping what is in it; it asks first",
		Text: wafScript(w.intro("an AWS WAF IP set"), w.scope, b.IPv4, b.IPv6, false)})
	b.Steps = append(b.Steps,
		BlockStep{"A new IP set; then block it with a rule in your web ACL", create},
		BlockStep{"Or add them to an IP set you have (it shows the change and asks first)", []string{"sh " + wafScriptFile + " IP_SET_NAME IP_SET_ID " + w.scope}})
	b.Notes = append(b.Notes, map[string]string{
		wafRegional:   "The IP sets are for load balancers, API Gateway and the like (scope REGIONAL), in the region the AWS CLI is set to. CloudFront's web ACLs only take those of the scope CLOUDFRONT.",
		wafCloudFront: "The IP sets are for CloudFront (scope CLOUDFRONT), which has them in us-east-1 wherever you are. The web ACLs of load balancers and API Gateway only take those of the scope REGIONAL."}[w.scope])
	return nil
}

// networkFiles are for AWS Network Firewall and network ACLs.
func (b *Blocklist) networkFiles(w blockWords) error {
	if len(b.Scanners) == 0 {
		return nil
	}
	j, err := firewallJSON(w.desc, b.Scanners)
	if err != nil {
		return err
	}
	n := counted(int64(len(b.Scanners)), "address", "addresses")
	b.Files = append(b.Files,
		BlocklistFile{Name: firewallJSONFile, Type: "application/json",
			What: "A new Network Firewall rule group that drops all traffic from " + n + ", for aws network-firewall create-rule-group --cli-input-json", Text: string(j)},
		BlocklistFile{Name: firewallScriptFile, Type: "text/x-shellscript",
			What: "Adds them to the rule group made from that file before, keeping what is in it; it asks first",
			Text: firewallScript(w.intro("an AWS Network Firewall rule group"), b.Scanners, false)},
		BlocklistFile{Name: aclScriptFile, Type: "text/x-shellscript",
			What: "Denies them in a network ACL, as many as fit; it asks first",
			Text: aclAddScript(w.intro("a network ACL"), b.Scanners)})
	b.Steps = append(b.Steps,
		BlockStep{"AWS Network Firewall: a new rule group; then add it to your firewall's policy", []string{"aws network-firewall create-rule-group --cli-input-json file://" + firewallJSONFile}},
		BlockStep{"Or add them to that rule group, once you have it (it shows the change and asks first)", []string{"sh " + firewallScriptFile + " " + FirewallGroup}},
		BlockStep{"Without a firewall: deny them in the network ACL of the subnets they tried (it asks first)", []string{"sh " + aclScriptFile + " NETWORK_ACL_ID"}})
	b.Notes = append(b.Notes,
		"What your security groups refuse is refused with or without this: it keeps the scanners from the ports that are open too.",
		"The rule group is for a firewall policy with strict rule order: for one with action order, change STRICT_ORDER in the JSON to DEFAULT_ACTION_ORDER.",
		fmt.Sprintf("A network ACL takes %d inbound rules, so only those turned away most fit in one. If AWS raised your quota, give the number after the ACL's ID.", aclRules))
	return nil
}

// nameChars is what a table's name keeps in a description or a comment.
var nameChars = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

// blockDescription is what a new IP set or rule group says of itself.
func blockDescription(who, table string, from, to time.Time) string {
	d := who + " in " + blockRange(table, from, to) + ", from local-athena"
	if len(d) > 256 {
		d = d[:256]
	}
	return strings.TrimSpace(d)
}

// ipSetJSON is the input of aws wafv2 create-ip-set, for --cli-input-json.
// The scope is REGIONAL (load balancers) or CLOUDFRONT, which needs
// us-east-1.
func ipSetJSON(name, scope, version, desc string, addrs []string) ([]byte, error) {
	j, err := json.MarshalIndent(struct {
		Name             string
		Scope            string
		Description      string
		IPAddressVersion string
		Addresses        []string
	}{name, scope, desc, version, addrs}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(j, '\n'), nil
}
