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
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/redact"
)

// MaxBlocklist is the most addresses a blocklist holds: as many as an AWS
// WAF IP set takes.
const MaxBlocklist = 10000

// IPSetName is the name the IP set JSON gives a new IP set.
const IPSetName = "local-athena-blocklist"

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
	Suspects int             `json:"suspects"`
	More     bool            `json:"more"`
	IPv4     []string        `json:"ipv4"` // 203.0.113.13/32
	IPv6     []string        `json:"ipv6"` // 2001:db8::1/128
	Skipped  []SkippedClient `json:"skipped"`
	Files    []BlocklistFile `json:"files"`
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
// else from a log reaches a script.
func blockAddress(s string) (string, string) {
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
		return "", "a private address: the WAF sees public ones, and blocking your own network rarely helps"
	case !a.IsGlobalUnicast():
		return "", "not a public unicast address"
	}
	return netip.PrefixFrom(a, a.BitLen()).String(), ""
}

// Blocklist runs the suspicious clients query over req's range and
// filters, without the panel's limit of 15, and makes the files to block
// them with.
func (e *Engine) Blocklist(ctx context.Context, req DashboardRequest) (*Blocklist, error) {
	sc, err := e.scope(ctx, req)
	if err != nil {
		return nil, err
	}
	if sc.spec == nil {
		return nil, errors.New("the blocklist is made from HTTP logs' suspicious clients: pick an HTTP table")
	}
	allow, err := e.blockAllow()
	if err != nil {
		return nil, err
	}
	o := e.suspectOpts(true, MaxBlocklist+1)
	o.allow = allow
	o.taking(e, sc.tbl)
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))
	where := strings.Join(append([]string{inRange}, sc.conds...), "\n  AND ")
	// The format's fields first, the range and filters last, so a filter
	// value is never read as a placeholder.
	q := e.securityFields(sc.tbl).Replace(suspectsSQL(o))
	q = strings.NewReplacer("{t}", sc.tbl.name, "{from}", tsLiteral(sc.from), "{to}", tsLiteral(sc.to),
		"{where}", where).Replace(q)
	res, err := e.Query(ctx, q, MaxBlocklist+1, "")
	if err != nil {
		return nil, err
	}
	b := newBlocklist()
	b.Table, b.From, b.To = sc.tbl.name, sc.from.Format(time.RFC3339), sc.to.Format(time.RFC3339)
	rows := res.Rows
	if len(rows) > MaxBlocklist {
		rows, b.More = rows[:MaxBlocklist], true
	}
	b.Suspects = len(rows)

	clientCol := -1
	for i, c := range res.Columns {
		if c == "client_ip" {
			clientCol = i
		}
	}
	if clientCol < 0 {
		return nil, fmt.Errorf("the suspicious clients query has no client_ip column")
	}
	m := e.blockMaker(b, allow)
	if err := m.head(res.Columns...); err != nil {
		return nil, err
	}
	for _, r := range rows {
		cells := make([]string, len(r))
		for i, v := range r {
			cells[i] = TextValue(v, res.Types[i])
		}
		if err := m.add(cells[clientCol], true, cells...); err != nil {
			return nil, err
		}
	}
	at := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04Z") }
	return b, m.files(blockWords{
		evidence: "local-athena-suspects.csv",
		what:     "Evidence: every suspicious client, why it was flagged, and whether it is on the blocklist",
		desc:     ipSetDescription(b.Table, sc.from, sc.to),
		intro: `# Adds suspicious clients' addresses to an AWS WAF IP set, keeping the ones
# already in it. Made by local-athena from ` + nameChars.ReplaceAllString(b.Table, "-") + `, ` + at(sc.from) + ` to ` + at(sc.to) + `.
#
# Look at the evidence (local-athena-suspects.csv) first: these clients are
# leads, not verdicts. Blocking a shared address (a corporate proxy, a NAT,
# a mobile carrier) blocks everyone behind it.`,
	})
}

func newBlocklist() *Blocklist {
	return &Blocklist{IPv4: []string{}, IPv6: []string{}, Skipped: []SkippedClient{}}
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
	seen   map[string]bool
	buf    bytes.Buffer
	csv    *csv.Writer
}

// blockWords is what a blocklist's files say of where it is from.
type blockWords struct {
	evidence, what string // the evidence's file, and what is in it
	desc           string // the new IP set's description
	intro          string // the script's first comment
}

func (e *Engine) blockMaker(b *Blocklist, allow *allowlist.List) *blockMaker {
	m := &blockMaker{b: b, allow: allow, lookup: e.allowLookup(), seen: map[string]bool{}}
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

// add puts a client on the blocklist, or says why it is left out, unless
// that was told before.
func (m *blockMaker) add(client string, tell bool, evidence ...string) error {
	b := m.b
	cidr, why := blockAddress(client)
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
	return m.write(append([]string{cidr, status}, evidence...))
}

// files makes the blocklist's files.
func (m *blockMaker) files(w blockWords) error {
	b := m.b
	m.csv.Flush()
	if err := m.csv.Error(); err != nil {
		return err
	}
	b.Files = append(b.Files, BlocklistFile{Name: w.evidence, Type: "text/csv", What: w.what, Text: m.buf.String()})
	for _, v := range []struct {
		version, suffix, label string
		addrs                  []string
	}{{"IPV4", "ipv4", "IPv4", b.IPv4}, {"IPV6", "ipv6", "IPv6", b.IPv6}} {
		if len(v.addrs) == 0 {
			continue
		}
		j, err := ipSetJSON(v.version, w.desc, v.addrs)
		if err != nil {
			return err
		}
		addresses := "addresses"
		if len(v.addrs) == 1 {
			addresses = "address"
		}
		b.Files = append(b.Files, BlocklistFile{Name: IPSetName + "-" + v.suffix + ".json", Type: "application/json",
			What: fmt.Sprintf("A new WAF IP set of the %d %s %s, for aws wafv2 create-ip-set --cli-input-json",
				len(v.addrs), v.label, addresses),
			Text: string(j)})
	}
	if len(b.IPv4)+len(b.IPv6) > 0 {
		b.Files = append(b.Files, BlocklistFile{Name: IPSetName + ".sh", Type: "text/x-shellscript",
			What: "Adds them to an IP set you have, keeping what is in it; it asks first",
			Text: blocklistScript(b, w.intro)})
	}
	return nil
}

// nameChars is what a table's name keeps in a description or a comment.
var nameChars = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func ipSetDescription(table string, from, to time.Time) string {
	d := fmt.Sprintf("Suspicious clients in %s, %s to %s, from local-athena",
		nameChars.ReplaceAllString(table, "-"), from.UTC().Format("2006-01-02 15:04Z"), to.UTC().Format("2006-01-02 15:04Z"))
	if len(d) > 256 {
		d = d[:256]
	}
	return strings.TrimSpace(d)
}

// ipSetJSON is the input of aws wafv2 create-ip-set, for --cli-input-json.
// The scope is REGIONAL (load balancers); CLOUDFRONT needs us-east-1.
func ipSetJSON(version, desc string, addrs []string) ([]byte, error) {
	j, err := json.MarshalIndent(struct {
		Name             string
		Scope            string
		Description      string
		IPAddressVersion string
		Addresses        []string
	}{IPSetName, "REGIONAL", desc, version, addrs}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(j, '\n'), nil
}

// blocklistScript is a POSIX sh script that adds the blocklist to an
// existing IP set, intro being what it says of itself. The addresses in it
// went through blockAddress, so they are canonical CIDRs and nothing else.
func blocklistScript(b *Blocklist, intro string) string {
	var s strings.Builder
	s.WriteString("#!/bin/sh\n" + intro + `
#
# Usage: sh local-athena-blocklist.sh [--yes] IP_SET_NAME IP_SET_ID [REGIONAL|CLOUDFRONT]
#
# It reads the IP set with the AWS CLI, shows what it would change and asks
# before it changes anything (--yes: don't ask). Your AWS credentials need
# wafv2:GetIPSet and wafv2:UpdateIPSet on the IP set.
set -eu

yes=
if [ "${1:-}" = --yes ]; then yes=1; shift; fi
if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: sh $0 [--yes] IP_SET_NAME IP_SET_ID [REGIONAL|CLOUDFRONT]" >&2
  exit 2
fi
name=$1 id=$2 scope=${3:-REGIONAL}
region=
case $scope in
  REGIONAL) ;;
  CLOUDFRONT) region=us-east-1 ;; # CloudFront's IP sets live there
  *) echo "the scope is REGIONAL or CLOUDFRONT, not $scope" >&2; exit 2 ;;
esac

ipv4='`)
	s.WriteString(strings.Join(b.IPv4, "\n"))
	s.WriteString(`'
ipv6='`)
	s.WriteString(strings.Join(b.IPv6, "\n"))
	s.WriteString(`'

ipset() {
  if [ -n "$region" ]; then
    aws wafv2 "$@" --name "$name" --scope "$scope" --id "$id" --region "$region"
  else
    aws wafv2 "$@" --name "$name" --scope "$scope" --id "$id"
  fi
}
# The lock token first: if the set changes after it, the update is refused
# rather than losing the change.
token=$(ipset get-ip-set --query LockToken --output text)
version=$(ipset get-ip-set --query IPSet.IPAddressVersion --output text)
current=$(ipset get-ip-set --query 'IPSet.Addresses[]' --output text | tr '\t' '\n' | sed '/^$/d; /^None$/d')
case $version in
  IPV4) add=$ipv4 ;;
  IPV6) add=$ipv6 ;;
  *) echo "the IP set's address version is $version, not IPV4 or IPV6" >&2; exit 1 ;;
esac
if [ -z "$add" ]; then
  echo "No $version addresses to add to $name: nothing changed."
  exit 0
fi
count() { if [ -z "$1" ]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi; }
merged=$(printf '%s\n%s\n' "$current" "$add" | sed '/^$/d' | sort -u)
before=$(count "$current")
after=$(count "$merged")
if [ "$after" -eq "$before" ]; then
  echo "All of them are in $name already: nothing changed."
  exit 0
fi
if [ "$after" -gt ` + fmt.Sprint(MaxBlocklist) + ` ]; then
  echo "$name would hold $after addresses, more than an IP set takes (` + fmt.Sprint(MaxBlocklist) + `): nothing changed." >&2
  exit 1
fi
if [ -z "$current" ]; then
  added=$add
else
  added=$(printf '%s\n' "$add" | grep -vxF -e "$current" || true)
fi
echo "Adding $((after - before)) $version addresses to $name ($scope, $before in it now):"
printf '%s\n' "$added" | sed 's/^/  /'
if [ -z "$yes" ]; then
  printf 'Update the IP set? [y/N] '
  answer=
  read -r answer </dev/tty || true
  case $answer in
    y|Y|yes|YES) ;;
    *) echo "Nothing changed."; exit 1 ;;
  esac
fi
# The whole list, old and new, as a JSON file: update-ip-set replaces it.
list=$(mktemp "${TMPDIR:-/tmp}/local-athena-blocklist.XXXXXX")
trap 'rm -f "$list"' EXIT
printf '%s\n' "$merged" | sed 's/.*/"&"/' | paste -s -d , - | sed 's/^/[/; s/$/]/' > "$list"
ipset update-ip-set --lock-token "$token" --addresses "file://$list" >/dev/null
echo "Done: $name holds $after addresses."
`)
	return s.String()
}
