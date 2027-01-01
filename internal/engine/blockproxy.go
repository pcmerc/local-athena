package engine

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Block lists for what is not AWS's: nginx, HAProxy, Envoy and Traefik, and
// Cloudflare. As with AWS's, local-athena only writes the files: nothing here
// reaches a server or an account, and whoever runs the steps decides.
//
// Each address has a line of its own, so that one can be taken out again by
// hand, or by unblock.go, which reads these files back: each but Cloudflare's
// says what it is in its first line.

// What a block list can be for. blockAny is a list that doesn't say: what a
// log can tell of one then goes by the log.
const (
	blockAWS        = "aws"
	blockNginx      = "nginx"
	blockHAProxy    = "haproxy"
	blockEnvoy      = "envoy"
	blockTraefik    = "traefik"
	blockCloudflare = "cloudflare"
	blockAny        = "any"
)

// BlockFors are what the files of a block list can be for.
var BlockFors = []string{blockAWS, blockNginx, blockHAProxy, blockEnvoy, blockTraefik, blockCloudflare}

// blockNames are how those that aren't AWS's are written.
var blockNames = map[string]string{blockNginx: "nginx", blockHAProxy: "HAProxy", blockEnvoy: "Envoy", blockTraefik: "Traefik", blockCloudflare: "Cloudflare"}

const (
	cloudflareCSV  = IPSetName + "-cloudflare.csv"
	cloudflareJSON = IPSetName + "-cloudflare.json"
	// cloudflareList is the list's name in Cloudflare, which takes lower-case
	// letters, digits and underscores.
	cloudflareList = "local_athena_blocklist"
	// nobody is an address that nothing can come from. It keeps a list valid
	// that has no other on it any more.
	nobody = "255.255.255.255"

	unblockList       = "local-athena-unblock"
	unblockCloudflare = unblockList + "-cloudflare.json"
)

// proxyFiles are the names of the block lists, and proxyPlaces where the
// steps put them.
var (
	proxyFiles = map[string]string{blockNginx: IPSetName + "-nginx.conf", blockHAProxy: IPSetName + "-haproxy.lst",
		blockEnvoy: IPSetName + "-envoy.yaml", blockTraefik: IPSetName + "-traefik.yml"}
	proxyPlaces  = map[string]string{blockNginx: "/etc/nginx/", blockHAProxy: "/etc/haproxy/", blockEnvoy: "/etc/envoy/", blockTraefik: "/etc/traefik/dynamic/"}
	unblockFiles = map[string]string{blockNginx: unblockList + "-nginx.conf", blockHAProxy: unblockList + "-haproxy.lst",
		blockEnvoy: unblockList + "-envoy.yaml", blockTraefik: unblockList + "-traefik.yml"}
)

// blockFor is what the files are asked to be for, or auto if nothing is.
func blockFor(asked, auto string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(asked))
	if s == "" {
		return auto, nil
	}
	if !slices.Contains(BlockFors, s) {
		return "", errors.New("the files are made for " + strings.Join(BlockFors[:len(BlockFors)-1], ", ") + " or " + BlockFors[len(BlockFors)-1])
	}
	return s, nil
}

// blockedBy is what a table is the log of, if that can block by itself. The
// logs of nginx and Apache are written alike: they count as nginx's.
func blockedBy(t *tableSet) string {
	if t.format.Dash == nil {
		return ""
	}
	switch name := strings.ToLower(t.format.Name); name {
	case "web":
		return blockNginx
	case blockHAProxy, blockEnvoy, blockTraefik, blockCloudflare:
		return name
	}
	return ""
}

// forOf is what a block list made from tables is for, if nothing else is
// asked: what wrote them, or AWS for its own logs and those of several.
func forOf(tables ...*tableSet) string {
	to := ""
	for _, t := range tables {
		if t.format.Dash == nil {
			continue
		}
		by := blockedBy(t)
		if by == "" || to != "" && by != to {
			return blockAWS
		}
		to = by
	}
	return cmp.Or(to, blockAWS)
}

// ownOf is what a private address is told by a list for to.
func ownOf(to string) string {
	if to == blockAWS {
		return ownRequests
	}
	return "one of your own, such as a load balancer's in front of it"
}

// ------------------------------------------------------------------ making

// bare is an address as a line of a list has it: a network with its length,
// one address without.
func bare(cidr string) string {
	if p, err := netip.ParsePrefix(cidr); err == nil && p.IsSingleIP() {
		return p.Addr().String()
	}
	return cidr
}

// proxyHead is the first comment of a list: which reads it back by.
func proxyHead(to string, w blockWords, more string) string {
	return "# Block list for " + blockNames[to] + ", made by local-athena " + w.from + ":\n# " + w.who +
		".\n#\n# Look at the evidence (" + w.evidence + ") first: " + w.warn + "\n#\n" + more
}

// proxyText is a list for one of the proxies.
func proxyText(to string, w blockWords, addrs []string) string {
	var b strings.Builder
	b.WriteString(proxyHead(to, w, map[string]string{
		blockNginx: `# nginx answers these with 403 where this file is included. To let one in
# again, take its line out and reload nginx.
`,
		blockHAProxy: `# HAProxy reads an address or a network from each line. To let one in again,
# take its line out and reload HAProxy.
`,
		blockEnvoy: `# An HTTP filter that answers these with 403. To let one in again, take its
# line out of a copy, and move that here: Envoy takes in a file that is moved
# into its place, without a restart, and not one that is written over.
`,
		blockTraefik: `# Two routers that go before all others, for HTTP and for TLS, with a
# middleware that answers these with 403. To let one in again, take its line
# out of both: Traefik takes that in by itself.
`}[to]))
	switch to {
	case blockNginx:
		for _, a := range addrs {
			fmt.Fprintf(&b, "deny %s;\n", bare(a))
		}
	case blockHAProxy:
		for _, a := range addrs {
			b.WriteString(bare(a) + "\n")
		}
	case blockEnvoy:
		b.WriteString(`resources:
- "@type": type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig
  name: ` + IPSetName + `
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
    rules:
      action: DENY
      policies:
        ` + IPSetName + `:
          permissions:
          - any: true
          principals:
          # Nobody's, as Envoy takes no empty list.
`)
		for _, a := range append([]string{nobody + "/32"}, addrs...) {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				continue // addrs are written from parsed ones
			}
			fmt.Fprintf(&b, "          - remote_ip: {address_prefix: %q, prefix_len: %d}\n", p.Addr(), p.Bits())
		}
	case blockTraefik:
		// Its own service, which never gets a request: what goes to Traefik's
		// noop@internal isn't in the access log of version 3.
		rule := "        ClientIP(`" + nobody + "`)\n"
		for _, a := range addrs {
			rule += "        || ClientIP(`" + bare(a) + "`)\n"
		}
		router := `      priority: 1000000
      middlewares: [` + IPSetName + `]
      service: ` + IPSetName + "\n"
		b.WriteString("http:\n  routers:\n    " + IPSetName + ":\n      rule: >-\n" + rule + router +
			"    " + IPSetName + "-tls:\n      rule: >-\n" + rule + router + "      tls: {}\n" + `  middlewares:
    ` + IPSetName + `:
      ipAllowList:
        sourceRange: ["` + nobody + `/32"]
  services:
    ` + IPSetName + `:
      loadBalancer:
        servers: []
`)
	}
	return b.String()
}

// proxyList makes the list for what isn't AWS's, and what to do with it.
func (b *Blocklist) proxyList(w blockWords) error {
	addrs := slices.Concat(b.IPv4, b.IPv6)
	if len(addrs) == 0 {
		return nil
	}
	name := blockNames[b.For]
	what := counted(int64(len(addrs)), "address", "addresses")
	if b.Network != nil && b.Network.Whole {
		what = b.Network.Network
	}
	if len(b.Scanners) > 0 {
		b.Notes = append(b.Notes, fmt.Sprintf("Of these, %d scanned for open ports, which %s never sees: the files for AWS Network Firewall and network ACLs are among those for AWS.", len(b.Scanners), name))
		b.Scanners = []string{}
	}
	if b.For == blockCloudflare {
		return b.cloudflare(w, addrs, what)
	}
	file := proxyFiles[b.For]
	b.Files = append(b.Files, BlocklistFile{Name: file, Type: "text/plain", What: "The block list for " + name + ", of " + what, Text: proxyText(b.For, w, addrs)})
	at := proxyPlaces[b.For] + file
	switch b.For {
	case blockNginx:
		b.Steps = append(b.Steps,
			BlockStep{"Put it where nginx can read it", []string{"sudo cp " + file + " " + proxyPlaces[b.For]}},
			BlockStep{"In nginx's configuration, in the http block, or in a server or location", []string{"include " + at + ";"}},
			BlockStep{"Check the configuration, and then have nginx take it in", []string{"sudo nginx -t && sudo nginx -s reload"}})
		b.Notes = append(b.Notes,
			"A server or location with allow or deny lines of its own doesn't take the ones from outside it: include the file in each of those too, before its other lines.",
			"Behind a load balancer, nginx sees that one's address. Have it take the client's from the header first, with set_real_ip_from (the load balancer's network) and real_ip_header X-Forwarded-For.",
			"Apache writes the same logs, and can't read this file: there, the addresses go in Require not ip lines, next to Require all granted in a <RequireAll>.")
	case blockHAProxy:
		b.Steps = append(b.Steps,
			BlockStep{"Put it where HAProxy can read it", []string{"sudo cp " + file + " " + proxyPlaces[b.For]}},
			BlockStep{"In haproxy.cfg, in each frontend, before its other http-request lines", []string{"http-request deny deny_status 403 if { src -f " + at + " }"}},
			BlockStep{"Check the configuration, and then have HAProxy take it in", []string{"sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy"}})
		b.Notes = append(b.Notes,
			"Behind a load balancer, src is that one's address. Write { hdr_ip(x-forwarded-for,-1) -f … } instead, which is the address the load balancer added, and do that only where nobody can get to HAProxy past it.",
			"In a frontend with mode tcp, use tcp-request connection reject if { src -f … } instead.")
	case blockEnvoy:
		b.Steps = append(b.Steps,
			BlockStep{"Put it where Envoy can read it, by a move, as Envoy only takes in a changed file that was moved into its place", []string{"sudo cp " + file + " " + at + ".new && sudo mv " + at + ".new " + at}},
			BlockStep{"In envoy.yaml, in http_filters, before envoy.filters.http.router (once: later lists need no restart)", []string{
				"- name: " + IPSetName,
				"  config_discovery:",
				"    config_source: {path_config_source: {path: " + at + "}}",
				"    type_urls: [type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC]"}})
		b.Notes = append(b.Notes,
			"Envoy only reads such a file if it has a name: node: {id: …, cluster: …} in envoy.yaml, or --service-node and --service-cluster.",
			"Behind a load balancer, Envoy sees that one's address, unless use_remote_address and xff_num_trusted_hops say how many are in front of it.")
		if len(b.IPv6) > 0 {
			b.Notes = append(b.Notes, "On a computer without IPv6, Envoy refuses a file with IPv6 addresses in it: take those lines out there.")
		}
	case blockTraefik:
		b.Steps = append(b.Steps,
			BlockStep{"Put it in the folder that Traefik's file provider watches, and Traefik takes it in by itself", []string{"sudo cp " + file + " " + proxyPlaces[b.For]}},
			BlockStep{"If it has no such folder yet, in traefik.yml (then restart it)", []string{"providers:", "  file:", "    directory: " + strings.TrimSuffix(proxyPlaces[b.For], "/")}})
		b.Notes = append(b.Notes,
			"It is for Traefik from version 2.11 on, version 3 too.",
			"Behind a load balancer, Traefik's ClientIP sees that one's address, and never looks at X-Forwarded-For: use the PROXY protocol between the two (proxyProtocol.trustedIPs of the entry point), or block them at the load balancer, with the files for AWS.")
	}
	return nil
}

// cloudflareItem is an item of a list as Cloudflare's API takes it.
type cloudflareItem struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

const cloudflareItems = "https://api.cloudflare.com/client/v4/accounts/ACCOUNT_ID/rules/lists/LIST_ID/items"

// cloudflareCall is a call of the API, with data, as curl takes it, if there
// is any: @ and a file's name. The token stays out of the command line, where
// others on the computer could read it: printf is the shell's own.
func cloudflareCall(method, url, data string) []string {
	body := ""
	if data != "" {
		body = " -H 'Content-Type: application/json' --data-binary " + data
	}
	return []string{`printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN" | \`, "  curl -sS -X " + method + " -H @-" + body + " \\", "  " + url}
}

// cloudflare makes the lists that Cloudflare takes: CSV in the dashboard, and
// JSON by the API.
func (b *Blocklist) cloudflare(w blockWords, addrs []string, what string) error {
	// Fixed words and the range: the list is read by whoever runs the site.
	note := "local-athena: " + w.who + ", " + w.from
	var buf bytes.Buffer
	c := csv.NewWriter(&buf)
	items := make([]cloudflareItem, 0, len(addrs))
	for _, a := range addrs {
		_ = c.Write([]string{bare(a), note})
		items = append(items, cloudflareItem{bare(a), note})
	}
	if c.Flush(); c.Error() != nil {
		return c.Error()
	}
	j, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	b.Files = append(b.Files,
		BlocklistFile{Name: cloudflareCSV, Type: "text/csv", What: "An IP list of " + what + ", to upload in Cloudflare's dashboard", Text: buf.String()},
		BlocklistFile{Name: cloudflareJSON, Type: "application/json", What: "The same for Cloudflare's API, which adds them to a list you have", Text: string(j) + "\n"})
	b.Steps = append(b.Steps,
		BlockStep{"In Cloudflare's dashboard, under your account's Configurations, Lists, make an IP list with this name, or open the one you have, and upload " + cloudflareCSV + " to it", []string{cloudflareList}},
		BlockStep{"In each site's Security rules, a custom rule with this expression, and the action Block", []string{"(ip.src in $" + cloudflareList + ")"}},
		BlockStep{"Or add them by the API to a list you have, with a token in CLOUDFLARE_API_TOKEN that has the permission Account Filter Lists Edit", cloudflareCall("POST", cloudflareItems, "@"+cloudflareJSON)})
	b.Notes = append(b.Notes,
		"How many lists an account can have, and how many addresses in all, goes by its plan: Cloudflare says so when one is full.",
		"Cloudflare only stops what goes through it: if your servers take requests from others than Cloudflare, those on the list can get to them that way.")
	return nil
}

// ------------------------------------------------------------ reading back

var (
	proxyMark   = regexp.MustCompile(`(?m)^[ \t]*# Block list for (nginx|HAProxy|Envoy|Traefik), made by local-athena`)
	nginxDeny   = regexp.MustCompile(`(?:^|[;{}\s])deny\s+([0-9A-Fa-f.:/]+)\s*;`)
	envoyRange  = regexp.MustCompile(`address_prefix:\s*["']?([0-9A-Fa-f.:]+)["']?\s*,?\s*prefix_len:\s*([0-9]+)`)
	traefikIPs  = regexp.MustCompile(`ClientIP\(([^)]*)\)`)
	cloudflares = regexp.MustCompile(`(?m)^"?[0-9A-Fa-f.:/]+"?,"?local-athena: `)
	itemID      = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)
	addressWord = regexp.MustCompile(`[0-9A-Fa-f.:/]+`)
)

// notePart is told of a list that Cloudflare prints in parts.
const notePart = "That is only a part of the list: Cloudflare's API prints a long one in parts, and the next is asked for with the cursor at its end (?cursor=…). What is on the others isn't looked for."

// uncommented is a configuration without its comments.
func uncommented(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i], _, _ = strings.Cut(line, "#")
	}
	return strings.Join(lines, "\n")
}

// parseProxy reads what is on a block list of one of the proxies, or of
// Cloudflare as CSV; kind is "" if it is none of those. What lets somebody in,
// such as nginx's allow, isn't on it.
func parseProxy(s string) (kind string, addrs []string) {
	mark := ""
	if m := proxyMark.FindStringSubmatch(s); m != nil {
		mark = strings.ToLower(m[1])
	}
	plain := uncommented(s)
	if all := envoyRange.FindAllStringSubmatch(plain, -1); mark == blockEnvoy || mark == "" && all != nil && strings.Contains(plain, "DENY") {
		for _, m := range all {
			addrs = append(addrs, m[1]+"/"+m[2])
		}
		return blockEnvoy, notNobody(addrs)
	}
	if all := traefikIPs.FindAllStringSubmatch(plain, -1); mark == blockTraefik || mark == "" && all != nil {
		for _, m := range all {
			addrs = append(addrs, addressWord.FindAllString(m[1], -1)...)
		}
		return blockTraefik, notNobody(addrs)
	}
	if all := nginxDeny.FindAllStringSubmatch(plain, -1); mark == blockNginx || mark == "" && all != nil {
		for _, m := range all {
			addrs = append(addrs, m[1])
		}
		return blockNginx, addrs
	}
	switch {
	case mark == blockHAProxy:
		return blockHAProxy, addressWord.FindAllString(plain, -1)
	case cloudflares.MatchString(s):
		for _, line := range strings.Split(s, "\n") {
			a, _, _ := strings.Cut(line, ",")
			addrs = append(addrs, addressWord.FindAllString(a, -1)...)
		}
		return blockCloudflare, addrs
	}
	return "", nil
}

func notNobody(addrs []string) []string {
	return slices.DeleteFunc(addrs, func(s string) bool { return strings.TrimSuffix(s, "/32") == nobody })
}

// parseCloudflare reads a list as Cloudflare's API prints it, or takes it:
// each address with its item's ID, if that is there, and whether there is
// more of the list. nil if v is none.
func parseCloudflare(v any) (items map[string]string, more bool) {
	list, ok := v.([]any)
	if m, is := v.(map[string]any); is {
		list, ok = m["result"].([]any)
		if info, is := m["result_info"].(map[string]any); is {
			cursors, _ := info["cursors"].(map[string]any)
			after, _ := cursors["after"].(string)
			more = after != ""
		}
	}
	if !ok {
		return nil, false
	}
	for _, x := range list {
		m, _ := x.(map[string]any)
		ip, ok := m["ip"].(string)
		if !ok {
			continue
		}
		if items == nil {
			items = map[string]string{}
		}
		id, _ := m["id"].(string)
		if !itemID.MatchString(id) {
			id = ""
		}
		items[ip] = id
	}
	return items, more
}

// ------------------------------------------------------------- taking off

// proxyLines match a line that is only one address of a list, by what that is
// for.
var proxyLines = map[string]*regexp.Regexp{
	blockNginx:   regexp.MustCompile(`^\s*deny\s+([0-9A-Fa-f.:/]+)\s*;\s*(?:#.*)?$`),
	blockHAProxy: regexp.MustCompile(`^\s*([0-9A-Fa-f.:/]+)\s*$`),
	blockEnvoy:   regexp.MustCompile(`^\s*-\s*remote_ip:\s*\{\s*address_prefix:\s*["']?([0-9A-Fa-f.:]+)["']?\s*,\s*prefix_len:\s*([0-9]+)\s*\}\s*$`),
	blockTraefik: regexp.MustCompile("^\\s*\\|\\|\\s*ClientIP\\(\\s*`([0-9A-Fa-f.:/]+)`\\s*\\)\\s*$"),
}

// withoutLines is a list of one of the proxies without the addresses in off,
// and how many of those it no longer has: one that shares its line with
// something else stays.
func withoutLines(text, kind string, off map[netip.Prefix]bool) (string, int) {
	var out strings.Builder
	gone := map[netip.Prefix]bool{}
	for _, line := range strings.SplitAfter(text, "\n") {
		if m := proxyLines[kind].FindStringSubmatch(strings.TrimRight(line, "\r\n")); m != nil {
			s := m[1]
			if len(m) > 2 {
				s += "/" + m[2]
			}
			if p, ok := blockedPrefix(s); ok && off[p] {
				gone[p] = true
				continue
			}
		}
		out.WriteString(line)
	}
	// One that is in it in another way too is still on the list.
	if _, left := parseProxy(out.String()); left != nil {
		for _, s := range left {
			if p, ok := blockedPrefix(s); ok {
				delete(gone, p)
			}
		}
	}
	return out.String(), len(gone)
}

// proxyOff makes what takes the quiet ones off a list that isn't AWS's.
func (u *Unblock) proxyOff(list *blockedList, kind string, off map[netip.Prefix]bool) error {
	name := blockNames[kind]
	if kind == blockCloudflare {
		return u.cloudflareOff(list, off)
	}
	text, n := withoutLines(list.text, kind, off)
	file := unblockFiles[kind]
	if n > 0 {
		u.Files = append(u.Files, BlocklistFile{Name: file, Type: "text/plain", What: "Your list for " + name + " without " + counted(int64(n), "address that went quiet", "addresses that went quiet"), Text: text})
		at := proxyPlaces[kind] + proxyFiles[kind]
		run := map[string]string{
			blockNginx:   "sudo cp " + file + " " + at + " && sudo nginx -t && sudo nginx -s reload",
			blockHAProxy: "sudo cp " + file + " " + at + " && sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy",
			blockEnvoy:   "sudo cp " + file + " " + at + ".new && sudo mv " + at + ".new " + at,
			blockTraefik: "sudo cp " + file + " " + at,
		}[kind]
		u.Steps = append(u.Steps, BlockStep{"To take them off: put it in place of the file you gave, here as if that was the one made for " + name, []string{run}})
	}
	if left := len(off) - n; left > 0 {
		u.Notes = append(u.Notes, fmt.Sprintf("Of the quiet ones, %d %s in the file in some other way than on a line of its own: take them out by hand.", left, map[bool]string{true: "is", false: "are"}[left == 1]))
	}
	return nil
}

// cloudflareOff makes the call that deletes the quiet ones from a list, which
// takes the items' IDs: they are in what the API prints of it.
func (u *Unblock) cloudflareOff(list *blockedList, off map[netip.Prefix]bool) error {
	type item struct {
		ID string `json:"id"`
	}
	var body struct {
		Items []item `json:"items"`
	}
	for _, p := range list.addrs { // in the list's order, so that it is the same each time
		if id := list.ids[p]; off[p] && id != "" {
			body.Items = append(body.Items, item{id})
		}
	}
	if n := len(body.Items); n > 0 {
		j, err := json.MarshalIndent(body, "", "  ")
		if err != nil {
			return err
		}
		u.Files = append(u.Files, BlocklistFile{Name: unblockCloudflare, Type: "application/json", What: "What tells Cloudflare's API to delete " + counted(int64(n), "address that went quiet", "addresses that went quiet"), Text: string(j) + "\n"})
		u.Steps = append(u.Steps, BlockStep{"To take them off, with the account's and the list's ID, and a token in CLOUDFLARE_API_TOKEN that has the permission Account Filter Lists Edit", cloudflareCall("DELETE", cloudflareItems, "@"+unblockCloudflare)})
	}
	if len(body.Items) < len(off) {
		u.Notes = append(u.Notes, "To delete several from a list at once, Cloudflare's API asks for their IDs, which this list doesn't have: give it as the API prints it, or take those the evidence names off in the dashboard.")
		u.Steps = append(u.Steps, BlockStep{"How to get the list with the IDs, with a token that may read it", cloudflareCall("GET", cloudflareItems, "")})
	}
	return nil
}

// --------------------------------------------------------------- checking

// What to look at for those that get through one of these.
var proxyFix = map[string]string{
	blockNginx:      "nginx: is the file included where these requests are answered (a server or location with allow or deny lines of its own doesn't take the ones from outside it), was nginx reloaded, and does it see the client's own address rather than a load balancer's?",
	blockHAProxy:    "HAProxy: is the http-request deny line in the frontend they came to, before any line that lets them in, was HAProxy reloaded, and is src the client's own address rather than a load balancer's?",
	blockEnvoy:      "Envoy: is the filter in the http_filters of the listener they came to, before the router, and was the file moved into its place, as Envoy doesn't take in one that is written over?",
	blockTraefik:    "Traefik: is the file in the folder its file provider watches, with no error in Traefik's own log, has no other router a higher priority, and does Traefik see the client's own address rather than a load balancer's?",
	blockCloudflare: "Cloudflare: is there a custom rule in this site with the list in it, turned on and with the action Block, and no rule before it that skips it?",
}

const fixPastCloudflare = "Cloudflare only stops what goes through it: is the site's DNS record proxied, and do your servers take requests from Cloudflare's addresses only?"

// cloudflareLet is SQL, over Cloudflare's logs, for a request none of its
// rules stopped.
const cloudflareLet = "coalesce(security_action NOT IN ('block', 'challenge', 'jschallenge', 'managedChallenge', 'connectionClose'), true)"

// proxyEye is how a log tells who got through a list for one of these. Its
// own says so; that of something else does only if it was asked before or
// after it, which for Cloudflare, in front of everything, is always after.
func proxyEye(t *tableSet, kind string, row func(who, part, in, how string) string) *blockEye {
	d := t.format.Dash
	if d == nil {
		return nil
	}
	name := blockNames[kind]
	says := func(rows, why, fix string) *blockEye {
		return &blockEye{rows: rows, why: func(string) (string, string) { return why, fix }}
	}
	own := blockedBy(t) == kind
	up := cmp.Or(d.Upstream, "CAST(NULL AS INTEGER)")
	switch {
	case kind == blockCloudflare && own:
		return says(row(d.Client, d.Group, cloudflareLet, "''"), "no rule of Cloudflare stopped it", proxyFix[kind])
	case kind == blockCloudflare:
		return says(row(d.Client, d.Group, "true", "''"), "its requests get here past Cloudflare", fixPastCloudflare)
	case own:
		x := says(row(d.Client, d.Group, "CASE WHEN status IN (403, 444) AND coalesce("+up+", 0) = 0 THEN false WHEN status > 0 THEN true END", "''"), name+" answered it", proxyFix[kind])
		x.own = name
		return x
	case d.Upstream != "" && !strings.EqualFold(t.format.Name, "apigw"):
		x := says(row(d.Client, d.Group, "CASE WHEN "+up+" = 403 THEN false WHEN "+up+" > 0 THEN true END", "''"), "a server behind this answered it, and not with 403", proxyFix[kind])
		x.own = name
		return x
	}
	return nil
}
