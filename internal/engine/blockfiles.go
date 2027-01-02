package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// The files that put addresses on a block list in AWS (blocklist.go), and
// those that take them off again (unblock.go): an AWS WAF IP set, an AWS
// Network Firewall rule group and a network ACL. The WAF sees requests; the
// other two see every connection, so a port scan too.
//
// The scripts are POSIX sh; that a failed command ends them is spelled out
// where a function runs it, as zsh would leave the files behind. Each reads
// what is there now with the AWS CLI, shows what it would change, and asks. The addresses in them are written
// by netip, so they are canonical and nothing else; what comes back from
// AWS is checked before it is sent on.

const (
	// FirewallGroup is the name the JSON gives a new Network Firewall rule
	// group.
	FirewallGroup = "local-athena-blocklist"

	// firewallSet is the rule group's variable with the addresses, and
	// firewallRule its one rule. A script changes only a group with this
	// rule and no other. sid is in the range left to rules of one's own.
	firewallSet  = "LOCAL_ATHENA_BLOCKLIST"
	firewallRule = `drop ip $` + firewallSet + ` any -> any any (msg:"on the local-athena blocklist"; sid:1926001; rev:1;)`

	// aclRules is how many inbound rules a network ACL takes, unless AWS
	// raised the quota (to aclMost at most).
	aclRules, aclMost = 20, 40

	wafScriptFile      = IPSetName + ".sh"
	firewallJSONFile   = "local-athena-firewall.json"
	firewallScriptFile = "local-athena-firewall.sh"
	aclScriptFile      = "local-athena-acl.sh"
	terraformFile      = IPSetName + ".tf"
)

// BlockStep is something to do with the files: the commands to run, and what
// for.
type BlockStep struct {
	What string   `json:"what"`
	Run  []string `json:"run"`
}

// longForm is an IPv6 network as AWS WAF lists it, with every digit; "" for
// one of IPv4, which has one form.
func longForm(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || p.Addr().Is4() {
		return ""
	}
	return fmt.Sprintf("%s/%d", p.Addr().StringExpanded(), p.Bits())
}

// shList is addresses as the scripts hold them: one to a line, with the
// long form of an IPv6 one after it.
func shList(addrs []string) string {
	lines := make([]string, len(addrs))
	for i, a := range addrs {
		lines[i] = strings.TrimSpace(a + " " + longForm(a))
	}
	return strings.Join(lines, "\n")
}

// What the scripts share. $dir/list has the addresses of the script, and
// $dir/now those that are in AWS.
const (
	shStart = `set -eu
LC_ALL=C
export LC_ALL

yes=
if [ "${1:-}" = --yes ]; then yes=1; shift; fi
`
	shTemp = `
dir=$(mktemp -d "${TMPDIR:-/tmp}/local-athena.XXXXXX")
trap 'rm -rf "$dir"' EXIT
count() { wc -l < "$1" | tr -d ' '; }
addresses() { if [ "$1" -eq 1 ]; then echo "1 $2address"; else echo "$1 $2addresses"; fi; }
# From here on, only what is written like an address is sent to AWS.
check() {
  if grep -q '[^0-9a-f:./]' "$1"; then
    echo "$name holds something that isn't an address: nothing changed." >&2
    exit 1
  fi
}
`
	// shNew leaves those of the list that aren't there yet in $dir/add, and
	// shGone those of what is there that are on the list in $dir/off. The
	// file's name tells the two apart: the first can be empty.
	shNew  = `awk 'FILENAME == ARGV[1] { have[$1] = 1; next } !($1 in have) && !($2 in have) { print $1 }' "$dir/now" "$dir/list" > "$dir/add"`
	shGone = `awk 'FILENAME == ARGV[1] { on[$1] = 1; if ($2 != "") on[$2] = 1; next } $1 in on' "$dir/list" "$dir/now" > "$dir/off"`
	shLeft = `awk 'FILENAME == ARGV[1] { off[$1] = 1; next } !($1 in off)' "$dir/off" "$dir/now" > "$dir/after"`
	shJSON = `sed 's/.*/"&"/' "$dir/after" | paste -s -d , - | sed 's/^/[/; s/$/]/'`
)

// shAsk asks before a change.
func shAsk(question string) string {
	return `if [ -z "$yes" ]; then
  printf '` + question + ` [y/N] '
  answer=
  read -r answer </dev/tty || true
  case $answer in
    y|Y|yes|YES) ;;
    *) echo "Nothing changed."; exit 1 ;;
  esac
fi
`
}

// wafScript adds addresses to an IP set or, with off, takes them off it.
// intro is what it says of itself, as comments, and scope the IP set's if it
// isn't given one.
func wafScript(intro, scope string, ipv4, ipv6 []string, off bool) string {
	return wafScriptAs(map[bool]string{false: wafScriptFile, true: unblockWAFFile}[off], intro, scope, ipv4, ipv6, off)
}

// wafScriptAs is that in a file of another name.
func wafScriptAs(file, intro, scope string, ipv4, ipv6 []string, off bool) string {
	none, all := "add to", "All of them are in $name already"
	pick := shNew + "\ncat \"$dir/now\" \"$dir/add\" | sort -u > \"$dir/after\""
	change, doing := "$dir/add", `echo "Adding $(addresses "$n" "$version ") to $name ($scope, $before in it now):"`
	if off {
		none, all = "take off", "None of them is in $name"
		pick = shGone + "\n" + shLeft
		change, doing = "$dir/off", `echo "Taking $(addresses "$n" "$version ") off $name ($scope, $before in it now):"`
	}
	return `#!/bin/sh
` + intro + `
#
# Usage: sh ` + file + ` [--yes] IP_SET_NAME IP_SET_ID [REGIONAL|CLOUDFRONT]
#
# Without a scope it takes ` + scope + `: CLOUDFRONT is for CloudFront,
# REGIONAL for load balancers, API Gateway and the like.
#
# It reads the IP set with the AWS CLI, shows what it would change and asks
# before it changes anything (--yes: don't ask). Your AWS credentials need
# wafv2:GetIPSet and wafv2:UpdateIPSet on the IP set.
` + shStart + `if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: sh $0 [--yes] IP_SET_NAME IP_SET_ID [REGIONAL|CLOUDFRONT]" >&2
  exit 2
fi
name=$1 id=$2 scope=${3:-` + scope + `}
region=
case $scope in
  REGIONAL) ;;
  CLOUDFRONT) region=us-east-1 ;; # CloudFront's IP sets live there
  *) echo "the scope is REGIONAL or CLOUDFRONT, not $scope" >&2; exit 2 ;;
esac

ipv4='` + shList(ipv4) + `'
ipv6='` + shList(ipv6) + `'

ipset() {
  if [ -n "$region" ]; then
    aws wafv2 "$@" --name "$name" --scope "$scope" --id "$id" --region "$region"
  else
    aws wafv2 "$@" --name "$name" --scope "$scope" --id "$id"
  fi
}
` + shTemp + `# The lock token first: if the set changes after it, the update is refused
# rather than losing the change.
token=$(ipset get-ip-set --query LockToken --output text) || exit 1
version=$(ipset get-ip-set --query IPSet.IPAddressVersion --output text) || exit 1
ipset get-ip-set --query 'IPSet.Addresses[]' --output text > "$dir/text" || exit 1
tr '\t' '\n' < "$dir/text" | tr '[:upper:]' '[:lower:]' | sed '/^$/d; /^none$/d' | sort -u > "$dir/now"
check "$dir/now"
case $version in
  IPV4) list=$ipv4 ;;
  IPV6) list=$ipv6 ;;
  *) echo "the IP set's address version is $version, not IPV4 or IPV6" >&2; exit 1 ;;
esac
if [ -z "$list" ]; then
  echo "No $version addresses to ` + none + ` $name: nothing changed."
  exit 0
fi
printf '%s\n' "$list" > "$dir/list"
` + pick + `
before=$(count "$dir/now")
after=$(count "$dir/after")
n=$(count "` + change + `")
if [ "$n" -eq 0 ]; then
  echo "` + all + `: nothing changed."
  exit 0
fi
if [ "$after" -gt ` + fmt.Sprint(MaxBlocklist) + ` ]; then
  echo "$name would hold $after addresses, more than an IP set takes (` + fmt.Sprint(MaxBlocklist) + `): nothing changed." >&2
  exit 1
fi
` + doing + `
sed 's/^/  /' "` + change + `"
` + shAsk("Update the IP set?") + `# The whole list as a JSON file: update-ip-set replaces it.
if [ "$after" -eq 0 ]; then echo '[]'; else ` + shJSON + `; fi > "$dir/addresses.json"
ipset update-ip-set --lock-token "$token" --addresses "file://$dir/addresses.json" >/dev/null || exit 1
echo "Done: $name holds $(addresses "$after" "")."
`
}

// firewallGroup is a rule group's contents, as the API has them.
type firewallGroup struct {
	RuleVariables struct {
		IPSets map[string]struct{ Definition []string }
	}
	RulesSource         struct{ RulesString string }
	StatefulRuleOptions struct{ RuleOrder string }
}

func newFirewallGroup(addrs []string) firewallGroup {
	var g firewallGroup
	g.RuleVariables.IPSets = map[string]struct{ Definition []string }{firewallSet: {addrs}}
	g.RulesSource.RulesString = firewallRule
	g.StatefulRuleOptions.RuleOrder = "STRICT_ORDER"
	return g
}

// firewallJSON is the input of aws network-firewall create-rule-group, for
// --cli-input-json.
func firewallJSON(desc string, addrs []string) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the rule has an arrow in it
	enc.SetIndent("", "  ")
	err := enc.Encode(struct {
		RuleGroupName string
		Type          string
		Description   string
		// Capacity is how many rules it can ever have. It has one: the
		// addresses are in a variable.
		Capacity  int
		RuleGroup firewallGroup
	}{FirewallGroup, "STATEFUL", desc, 10, newFirewallGroup(addrs)})
	return []byte(b.String()), err
}

// firewallScript adds addresses to a rule group made from firewallJSON or,
// with off, takes them off it.
func firewallScript(intro string, addrs []string, off bool) string {
	file, all := firewallScriptFile, "All of them are in $name already"
	pick := shNew + "\ncat \"$dir/now\" \"$dir/add\" | sort -u > \"$dir/after\""
	change, doing := "$dir/add", `echo "Adding $(addresses "$n" "") to $name ($before in it now):"`
	empty := ""
	if off {
		file, all = "local-athena-unblock-firewall.sh", "None of them is in $name"
		pick = shGone + "\n" + shLeft
		change, doing = "$dir/off", `echo "Taking $(addresses "$n" "") off $name ($before in it now):"`
		empty = `if [ "$after" -eq 0 ]; then
  echo "That would be all of them, and its rule needs at least one address: take $name out of the firewall policy and delete it instead. Nothing changed." >&2
  exit 1
fi
`
	}
	return `#!/bin/sh
` + intro + `
#
# Usage: sh ` + file + ` [--yes] RULE_GROUP_NAME
#
# The rule group is one made from ` + firewallJSONFile + `: a script that
# replaced any other's rules could lose some. It reads it with the AWS CLI,
# shows what it would change and asks before it changes anything (--yes:
# don't ask). Your AWS credentials need network-firewall:DescribeRuleGroup and
# network-firewall:UpdateRuleGroup on it.
` + shStart + `if [ $# -ne 1 ]; then
  echo "usage: sh $0 [--yes] RULE_GROUP_NAME" >&2
  exit 2
fi
name=$1

list='` + shList(addrs) + `'
rule='` + firewallRule + `'

group() { aws network-firewall describe-rule-group --type STATEFUL --rule-group-name "$name" --output text --query "$1"; }
` + shTemp + `# The token first: if the group changes after it, the update is refused
# rather than losing the change.
token=$(group UpdateToken) || exit 1
if [ "$(group RuleGroup.RulesSource.RulesString)" != "$rule" ] || [ "$(group 'length(keys(RuleGroup.RuleVariables.IPSets))')" != 1 ]; then
  echo "$name has rules of its own, or isn't made from ` + firewallJSONFile + `: nothing changed." >&2
  exit 1
fi
order=$(group RuleGroup.StatefulRuleOptions.RuleOrder) || exit 1
case $order in
  STRICT_ORDER) ;;
  DEFAULT_ACTION_ORDER|None) order=DEFAULT_ACTION_ORDER ;;
  *) echo "$name has a rule order this script doesn't know, $order: nothing changed." >&2; exit 1 ;;
esac
# What an update would reset if it weren't given again.
desc=$(group RuleGroupResponse.Description) || exit 1
key=$(group RuleGroupResponse.EncryptionConfiguration.KeyId) || exit 1
keytype=$(group RuleGroupResponse.EncryptionConfiguration.Type) || exit 1
group 'RuleGroup.RuleVariables.IPSets.` + firewallSet + `.Definition[]' > "$dir/text" || exit 1
tr '\t' '\n' < "$dir/text" | tr '[:upper:]' '[:lower:]' | sed '/^$/d; /^none$/d' | sort -u > "$dir/now"
check "$dir/now"
printf '%s\n' "$list" > "$dir/list"
` + pick + `
before=$(count "$dir/now")
after=$(count "$dir/after")
n=$(count "` + change + `")
if [ "$n" -eq 0 ]; then
  echo "` + all + `: nothing changed."
  exit 0
fi
` + empty + doing + `
sed 's/^/  /' "` + change + `"
` + shAsk("Update the rule group?") + `# The rule as JSON has it.
quoted=$(printf '%s\n' "$rule" | sed 's/[\\"]/\\&/g')
cat > "$dir/group.json" <<END
{"RuleVariables": {"IPSets": {"` + firewallSet + `": {"Definition": $(` + shJSON + `)}}},
 "RulesSource": {"RulesString": "$quoted"},
 "StatefulRuleOptions": {"RuleOrder": "$order"}}
END
set -- --update-token "$token" --rule-group-name "$name" --type STATEFUL --rule-group "file://$dir/group.json"
case $desc in
  None|''|file://*|fileb://*) ;; # the CLI would send the file
  *) set -- "$@" --description "$desc" ;;
esac
if [ "$keytype" = CUSTOMER_KMS ]; then
  set -- "$@" --encryption-configuration "Type=CUSTOMER_KMS,KeyId=$key"
fi
aws network-firewall update-rule-group "$@" >/dev/null || exit 1
echo "Done: $name holds $(addresses "$after" "")."
`
}

// aclAddScript denies addresses in a network ACL, ahead of what it allows:
// as many as fit, in the order given.
func aclAddScript(intro string, addrs []string) string {
	return `#!/bin/sh
` + intro + `
#
# Usage: sh ` + aclScriptFile + ` [--yes] NETWORK_ACL_ID [MOST_RULES]
#
# A network ACL takes ` + fmt.Sprint(aclRules) + ` inbound rules (MOST_RULES: how many yours takes, if AWS
# raised your quota, up to ` + fmt.Sprint(aclMost) + `), so this adds a deny rule for as many addresses as
# fit, those turned away most first. It reads the ACL with the AWS CLI, shows
# the rules it would add and asks before it changes anything (--yes: don't
# ask). Your AWS credentials need ec2:DescribeNetworkAcls and
# ec2:CreateNetworkAclEntry.
` + shStart + `if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: sh $0 [--yes] NETWORK_ACL_ID [MOST_RULES]" >&2
  exit 2
fi
name=$1 most=${2:-` + fmt.Sprint(aclRules) + `}
case $most in
  ''|*[!0-9]*|???*) echo "MOST_RULES is a number, up to ` + fmt.Sprint(aclMost) + `" >&2; exit 2 ;;
esac
if [ "$most" -gt ` + fmt.Sprint(aclMost) + ` ]; then
  echo "a network ACL takes at most ` + fmt.Sprint(aclMost) + ` inbound rules" >&2
  exit 2
fi

list='` + shList(addrs) + `'
` + shTemp + shACLEntries + `# Room for as many more; each before the first rule that lets something in,
# as the lowest number that matches decides.
printf '%s\n' "$list" > "$dir/list"
awk -F '\t' '$2 == "deny" && $3 == "-1" { print ($4 != "none" ? $4 : $5) }' "$dir/entries" > "$dir/now"
` + shNew + `
have=$(count "$dir/entries")
n=$(count "$dir/add")
if [ "$n" -eq 0 ]; then
  echo "All of them are denied in $name already: nothing changed."
  exit 0
fi
awk -v room=$((most - have)) '
  FILENAME == ARGV[1] { split($0, e, "\t"); used[e[1]] = 1; if (e[2] == "allow" && (!first || e[1] + 0 < first)) first = e[1] + 0; next }
  FNR == 1 { if (!first) first = 32767 }
  room > 0 {
    while (at + 1 < first && (at + 1) in used) at++
    if (at + 1 >= first) exit
    print ++at, $1; room--
  }' "$dir/entries" "$dir/add" > "$dir/rules"
r=$(count "$dir/rules")
if [ "$r" -eq 0 ]; then
  echo "$name has $have inbound rules and no room for another ahead of what it allows (it takes $most): nothing changed." >&2
  exit 1
fi
echo "Adding these inbound rules to $name ($have in it now):"
awk '{ print "  " $1 ": deny all traffic from " $2 }' "$dir/rules"
if [ "$r" -lt "$n" ]; then echo "$((n - r)) more don't fit."; fi
` + shAsk("Add them?") + `while read -r number cidr; do
  case $cidr in
    *:*) aws ec2 create-network-acl-entry --network-acl-id "$name" --ingress --rule-number "$number" --protocol -1 --rule-action deny --ipv6-cidr-block "$cidr" >/dev/null </dev/null ;;
    *) aws ec2 create-network-acl-entry --network-acl-id "$name" --ingress --rule-number "$number" --protocol -1 --rule-action deny --cidr-block "$cidr" >/dev/null </dev/null ;;
  esac
done < "$dir/rules"
echo "Done: $name denies $(addresses "$r" "more ")."
`
}

// shACLEntries reads a network ACL's inbound rules to $dir/entries: number,
// action, protocol, IPv4 and IPv6 network. The ones AWS puts last, which no
// one can change, are left out: they don't count.
const shACLEntries = "aws ec2 describe-network-acls --network-acl-ids \"$name\" --output text --query 'NetworkAcls[0].Entries[?Egress==`false`].[RuleNumber,RuleAction,Protocol,CidrBlock,Ipv6CidrBlock]' > \"$dir/text\" || exit 1\n" +
	`tr '[:upper:]' '[:lower:]' < "$dir/text" | awk -F '\t' 'NF >= 4 && $1 ~ /^[0-9]+$/ && $1 < 32767' > "$dir/entries"
`

// aclRemoveScript takes the rules that deny addresses out of a network ACL.
func aclRemoveScript(intro string, addrs []string) string {
	return `#!/bin/sh
` + intro + `
#
# Usage: sh local-athena-unblock-acl.sh [--yes] NETWORK_ACL_ID
#
# It reads the network ACL with the AWS CLI, shows the inbound rules it would
# delete, only those that deny one of these addresses all traffic, and asks
# before it changes anything (--yes: don't ask). Your AWS credentials need
# ec2:DescribeNetworkAcls and ec2:DeleteNetworkAclEntry.
` + shStart + `if [ $# -ne 1 ]; then
  echo "usage: sh $0 [--yes] NETWORK_ACL_ID" >&2
  exit 2
fi
name=$1

list='` + shList(addrs) + `'
` + shTemp + shACLEntries + `printf '%s\n' "$list" > "$dir/list"
awk '
  FILENAME == ARGV[1] { on[$1] = 1; if ($2 != "") on[$2] = 1; next }
  { split($0, e, "\t"); cidr = e[4] != "none" ? e[4] : e[5] }
  e[2] == "deny" && e[3] == "-1" && cidr in on { print e[1], cidr }' "$dir/list" "$dir/entries" > "$dir/rules"
r=$(count "$dir/rules")
if [ "$r" -eq 0 ]; then
  echo "None of them is denied in $name: nothing changed."
  exit 0
fi
echo "Deleting these inbound rules of $name:"
awk '{ print "  " $1 ": deny all traffic from " $2 }' "$dir/rules"
` + shAsk("Delete them?") + `while read -r number cidr; do
  aws ec2 delete-network-acl-entry --network-acl-id "$name" --ingress --rule-number "$number" >/dev/null </dev/null
done < "$dir/rules"
echo "Done: $name denies $(addresses "$r" "") less."
`
}
