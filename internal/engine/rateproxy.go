package engine

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Rate limits for what is not AWS's: nginx, HAProxy, Envoy and Traefik, and
// Cloudflare. As with block lists (blockproxy.go), local-athena only writes
// the text, and whoever runs the steps decides. Each starts by counting alone
// where the program can: nginx, HAProxy and Envoy can, Traefik can't, and
// Cloudflare only on an Enterprise plan.
//
// All but Cloudflare and HAProxy count with a bucket: it holds as many
// requests as the limit, and fills again over the window. Someone who stays
// under the limit in every window never finds it empty.

const (
	rateShortest = 10 // seconds: only AWS WAF's windows start at a minute
	// rateCloudflare is Cloudflare's window if none is asked for: what its Pro
	// plan can count over.
	rateCloudflare = 60
	// rateAddresses are how many addresses a program keeps count of.
	rateAddresses = 100_000
	// rateVariable is the longest name of a variable that nginx takes as it
	// comes: for longer ones it has to be told to make more room.
	rateVariable = 40
	// ratePattern is how long a pattern Envoy takes by itself, at the least:
	// what it goes by is the size of the program it makes of one, up to 100,
	// which is about a character each and a few more.
	ratePattern = 85
	envoyLimit  = "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit"
)

// RateWindowsOf are the windows, in seconds, of a limit for one of BlockFors;
// all there are for "".
func RateWindowsOf(to string) []int {
	if to == blockAWS {
		return RateWindows
	}
	return append([]int{rateShortest}, RateWindows...)
}

// rateBy is what counts, as people call it.
func rateBy(to string) string { return cmp.Or(blockNames[to], "AWS WAF") }

var (
	rateEasy  = regexp.MustCompile(`^[A-Za-z0-9/_~:@=%&,!-]$`)
	ratePlain = regexp.MustCompile(`^[A-Za-z0-9/_~:@=&,!.-]+$`)
)

// plainRegex is a rule's pattern with every character of the page that means
// something to a program or a shell written as its code, \x22 for a quote: so
// it can stand in quotes of any kind, in any of their files, and never ends
// them.
func plainRegex(re string) string {
	var b strings.Builder
	char := func(c byte) {
		switch {
		case rateEasy.MatchString(string(c)):
			b.WriteByte(c)
		case c == '.':
			b.WriteString(`\.`)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	for i := 0; i < len(re); i++ {
		switch c := re[i]; {
		case c == '\\' && i+1 < len(re):
			i++
			char(re[i])
		case strings.IndexByte("[]^$()*+?.|{}", c) >= 0:
			b.WriteByte(c)
		default:
			char(c)
		}
	}
	return b.String()
}

// everyPart are the parts of a pattern that stand for anything.
var everyPart = regexp.MustCompile(`\[[^\]]*\]\+|\.\+`)

// pattern is m as one, whichever way it looks for the page.
func (m rateMatched) pattern() string {
	if m.exact != "" {
		return plainRegex("^" + regexp.QuoteMeta(m.exact) + "$")
	}
	return plainRegex(m.regex)
}

// inWords is a limit as people say it: 60 requests in 5 minutes.
func inWords(limit int64, window int) string {
	return counted(limit, "request", "requests") + " in " + windowWords(window)
}

func windowWords(window int) string {
	if window%60 != 0 {
		return counted(int64(window), "second", "seconds")
	}
	return counted(int64(window/60), "minute", "minutes")
}

// proxyRate writes r's rule for what isn't AWS's, and what to do with it.
func proxyRate(r *RateLimit, m rateMatched) error {
	name, re, limit, window := r.Name, m.pattern(), strconv.FormatInt(r.Limit, 10), r.Window
	title := blockNames[r.For]
	head := "# Rate limit for " + title + ", made by local-athena: " + inWords(r.Limit, window) + "\n# from one address, for this page:\n#   " + pathOnly(r.Page) + "\n#\n"
	file := BlocklistFile{Name: name + map[string]string{blockNginx: "-nginx.conf", blockHAProxy: "-haproxy.cfg", blockEnvoy: "-envoy.yaml", blockTraefik: "-traefik.yml", blockCloudflare: "-cloudflare.json"}[r.For],
		Type: "text/plain", What: "the rate limit for " + title}
	step := func(what string, run ...string) {
		r.Steps = append(r.Steps, BlockStep{what, append([]string{}, run...)})
	}
	note := func(s string) { r.Notes = append(r.Notes, s) }
	each := "Each " + title + " counts for itself: with several behind a load balancer, one address can ask as many times more often."
	// What to do where something in front of it asks in its clients' place:
	// the logs may say that it is so here.
	behind := func(do string) {
		s := ", and the limit would be for everybody together. " + do
		switch {
		case !r.own:
			note("These logs aren't " + title + "'s own. If they are of a load balancer in front of it, " + title + " sees that one's address for all of these requests" + s)
		case r.Private >= 10:
			note(strconv.Itoa(r.Private) + "% of the requests here came from private addresses, such as a load balancer's in front of it: it has that one address for many people" + s)
		default:
			note("Behind a load balancer, " + title + " sees that one's address" + s)
		}
	}
	plain := m.exact != "" && ratePlain.MatchString(m.exact) // it can be written as it is, too
	if n := len(r.Where); n > 1 && r.For != blockCloudflare {
		what := r.WhereWhat + "s"
		note("The figures are of " + strconv.Itoa(n) + " " + what + " together. A limit that is put in one of them counts what comes to that one: filter by one to see its own.")
	}
	r.Counts = r.For != blockTraefik && r.For != blockCloudflare
	switch r.For {
	case blockNginx:
		// A rate is whole requests a minute: rounded up, which only lets the
		// bucket fill a little sooner.
		rate := (r.Limit*60 + int64(window) - 1) / int64(window)
		key := name
		if len(key) > rateVariable {
			key = rateNames + fmt.Sprintf("%x", sha256.Sum256([]byte(r.Page)))[:8]
		}
		key = "$" + strings.ReplaceAll(key, "-", "_")
		use := "limit_req zone=" + name
		if r.Limit > 1 {
			use += " burst=" + strconv.FormatInt(r.Limit-1, 10) + " nodelay"
		}
		file.Text = head + `# It only says what is counted, and where: nothing is turned away before a
# limit_req line in a server or location names it. An address may ask for the
# page ` + limit + ` times at once, and gets ` + strconv.FormatInt(rate, 10) + ` more a minute.
map $uri ` + key + ` {
    default "";
    "~` + re + `" $binary_remote_addr;
}
limit_req_zone ` + key + " zone=" + name + ":10m rate=" + strconv.FormatInt(rate, 10) + "r/m;\n"
		step("Put it in the folder nginx's own configuration includes in its http block (if yours doesn't, include it there)", "sudo cp "+file.Name+" /etc/nginx/conf.d/")
		step("In the server, or the location, that answers the page. So it only counts", use+";", "limit_req_status 429;", "limit_req_dry_run on;")
		step("Check the configuration, and then have nginx take it in", "sudo nginx -t && sudo nginx -s reload")
		step("After a few days, see whom it would have turned away", "sudo grep 'dry run.*"+name+"' /var/log/nginx/error.log")
		step("If nobody you want is among them, take out the line limit_req_dry_run on, and have nginx take that in the same way")
		note("limit_req_dry_run goes for every limit_req of that server or location: where you have others, they only count too for as long as it is on. And a location with limit_req lines of its own doesn't take the ones from outside it: put these in it too.")
		note("nginx looks at the path after its rewrites. If one changes this page's, write the new path in the file.")
		behind("Have it take the client's from the header first, with set_real_ip_from (the load balancer's network) and real_ip_header X-Forwarded-For.")
		note(each)
		note("Apache writes the same logs, and can't read this file: it has no such limit of its own.")
	case blockHAProxy:
		over := "{ sc_http_req_rate(2," + name + ") gt " + limit + " }"
		span := strconv.Itoa(window) + "s"
		if window%60 == 0 {
			span = strconv.Itoa(window/60) + "m"
		}
		file.What += ", to paste from into haproxy.cfg"
		file.Text = head + `# 1. What counts, a section of its own:
backend ` + name + `
  stick-table type ipv6 size ` + strconv.Itoa(rateAddresses/1000) + `k expire ` + span + ` store http_req_rate(` + span + `)

# 2. In each frontend that the page is asked for at, before its other
#    http-request lines. The third writes the limit's name in the log of each
#    request over it, among the captured headers. The last, once its # is gone,
#    answers those with 429.
  acl ` + name + ` path,url_dec,regsub(//+,/,g) -m reg '` + re + `'
  http-request track-sc2 src table ` + name + ` if ` + name + `
  http-request capture str(` + name + `) len ` + strconv.Itoa(len(name)) + ` if ` + name + ` ` + over + `
  # http-request deny deny_status 429 if ` + name + ` ` + over + "\n"
		step("Paste the two parts into haproxy.cfg, where the file says. So it only counts")
		step("Check the configuration, and then have HAProxy take it in", "sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy")
		step("After a few days, see whom it would have turned away, with SQL here", "SELECT client_ip, count(*) AS over FROM "+r.logsOf("haproxy_logs")+" WHERE contains(request_headers, '"+name+"') GROUP BY 1 ORDER BY 2 DESC")
		step("If nobody you want is among them, take the # off the last line, and have HAProxy take that in the same way")
		note("It counts with sc2, one of three counters a request has. If your frontend tracks something with that already, write sc1 or sc0 in all of these lines.")
		behind("Track hdr_ip(x-forwarded-for,-1) in place of src, which is the address the load balancer added, and do that only where nobody can get to HAProxy past it.")
		note(each)
	case blockEnvoy:
		stat := strings.ReplaceAll(name, "-", "_")
		at := "/etc/envoy/" + file.Name
		// What it has to fit is the path with its query.
		matches := "rate_limits:"
		page := func(how string) {
			matches += `
    - actions:
      - header_value_match:
          descriptor_value: page
          headers:
          - name: ":path"
            string_match: {` + how + `}
      - remote_address: {}`
		}
		pattern := strings.TrimSuffix(strings.TrimPrefix(re, "^"), "$") + `(\?.*)?`
		if plain {
			pattern = ""
			page("exact: '" + m.exact + "'")
			page("prefix: '" + m.exact + "?'")
		} else {
			page("safe_regex: {regex: '" + pattern + "'}")
		}
		file.Text = head + `# An HTTP filter. An address may ask for the page ` + limit + ` times at once, and as often
# again over ` + windowWords(window) + `. Envoy takes in a file that is moved into its place,
# without a restart, and not one that is written over.
resources:
- "@type": type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig
  name: ` + name + `
  typed_config:
    "@type": ` + envoyLimit + `
    stat_prefix: ` + stat + `
    filter_enabled: {default_value: {numerator: 100, denominator: HUNDRED}}
    # With 0 it only counts; with 100 it answers those over the limit with 429.
    filter_enforced: {default_value: {numerator: 0, denominator: HUNDRED}}
    # For all other pages: no limit.
    token_bucket: {max_tokens: 4294967295, tokens_per_fill: 4294967295, fill_interval: 1s}
    always_consume_default_token_bucket: false
    # How many addresses it keeps count of.
    max_dynamic_descriptors: ` + strconv.Itoa(rateAddresses) + `
    ` + matches + `
    descriptors:
    - entries:
      - {key: header_match, value: page}
      - {key: remote_address}
      token_bucket: {max_tokens: ` + limit + `, tokens_per_fill: ` + limit + `, fill_interval: ` + strconv.Itoa(window) + `s}
`
		step("Put it where Envoy can read it, by a move, as Envoy only takes in a changed file that was moved into its place. So it only counts", "sudo cp "+file.Name+" "+at+".new && sudo mv "+at+".new "+at)
		step("In envoy.yaml, in http_filters, before envoy.filters.http.router (once: later changes of the file need no restart)",
			"- name: "+name,
			"  config_discovery:",
			"    config_source: {path_config_source: {path: "+at+"}}",
			`    default_config: {"@type": `+envoyLimit+`, stat_prefix: none}`,
			"    type_urls: ["+envoyLimit+"]")
		if len(pattern) > ratePattern {
			step("And, as Envoy takes no pattern this long by itself, in envoy.yaml too (with layers there already, as one more of them)",
				"layered_runtime:",
				"  layers:",
				"  - {name: local-athena, static_layer: {re2.max_program_size.error_level: 1000}}")
		}
		step("After a few days, ask Envoy's admin page (here on port 9901) how many it would have turned away: rate_limited", "curl -s 'http://localhost:9901/stats?filter="+stat+"'")
		step("If that is no more than the logs led you to expect, have it turn them away", "sed 's/numerator: 0,/numerator: 100,/' "+at+" | sudo tee "+at+".new > /dev/null && sudo mv "+at+".new "+at)
		note("It is for Envoy from version 1.34 on: the ones before can't count for each address by themselves.")
		note("Envoy looks at the path as it was sent: with normalize_path and merge_slashes set to true in the http_connection_manager, /%6cogin and //login aren't ways around it.")
		note("default_config is for when it can't read the file: there is no limit then, rather than an error for every request. Envoy's log says so: config update rejected.")
		note("Envoy only reads such a file if it has a name: node: {id: …, cluster: …} in envoy.yaml, or --service-node and --service-cluster.")
		behind("Say how many are in front of it in the http_connection_manager, with use_remote_address: true and xff_num_trusted_hops, and it takes the client's from X-Forwarded-For.")
		note(each)
	case blockTraefik:
		rule := "PathRegexp(`" + re + "`)"
		if plain {
			rule = "Path(`" + m.exact + "`)"
		}
		file.Text = head + `# A middleware, which does nothing before a router has it. An address may ask
# for the page ` + limit + ` times at once, and as often again over ` + windowWords(window) + `. Traefik can't
# only count: it answers those over the limit with 429 from the start.
http:
  middlewares:
    ` + name + `:
      rateLimit:
        average: ` + limit + `
        period: ` + strconv.Itoa(window) + `s
        burst: ` + limit + "\n"
		step("Put it in the folder that Traefik's file provider watches, and Traefik takes it in by itself", "sudo cp "+file.Name+" "+proxyPlaces[r.For])
		step("A router has it for all of its pages, so make a second one for this page: a copy of the one that answers it now, with all its middlewares, such as the one that asks for a login, its service and its tls, and these two lines changed",
			"rule: '(THE RULE IT HAS) && "+rule+"'",
			"middlewares: [THE ONES IT HAS, "+name+"@file]")
		step("Ask for the page, and see in Traefik's log that the new router answered it, and that it still asks for a login where it did")
		note("As it turns away at once, look at the figures above first, and start with a higher limit if you aren't sure.")
		note("Traefik takes the longer of two rules that fit, so the copy goes first, unless the router it is of has a priority: then give the copy a higher one.")
		if !plain {
			i := 0
			v2 := everyPart.ReplaceAllStringFunc(strings.ReplaceAll(strings.Trim(re, "^$"), `\.`, "."), func(p string) string { i++; return "{p" + strconv.Itoa(i) + ":" + p + "}" })
			if s := "Version 2 has no PathRegexp."; strings.ContainsAny(v2, `?\`) {
				note(s + " There, write the rule for this page by hand.")
			} else {
				note(s + " There it is: Path(`" + v2 + "`)")
			}
		}
		behind("Add sourceCriterion: {ipStrategy: {depth: 1}} under rateLimit, which takes the address the load balancer added to X-Forwarded-For, and do that only where nobody can get to Traefik past it.")
		note(each)
	case blockCloudflare:
		return cloudflareRate(r, m, file)
	}
	r.File = &file
	return nil
}

// logsOf is the table with the logs of what the limit is for: the one it was
// made from, or if that is of something else, the one such logs mostly have.
func (r *RateLimit) logsOf(table string) string {
	if r.own {
		return r.Table
	}
	return table
}

type cloudflareRateRule struct {
	Description string `json:"description"`
	Expression  string `json:"expression"`
	Action      string `json:"action"`
	RateLimit   struct {
		Characteristics   []string `json:"characteristics"`
		Period            int      `json:"period"`
		RequestsPerPeriod int64    `json:"requests_per_period"`
		MitigationTimeout int      `json:"mitigation_timeout"`
	} `json:"ratelimit"`
}

const cloudflareZone = "https://api.cloudflare.com/client/v4/zones/ZONE_ID/rulesets"

func cloudflareRate(r *RateLimit, m rateMatched, file BlocklistFile) error {
	field := "http.request.uri.path"
	rule := cloudflareRateRule{Description: r.Name, Action: "managed_challenge"}
	if m.exact != "" {
		rule.Expression = "(" + field + ` eq "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(m.exact) + `")`
	} else {
		rule.Expression = "(" + field + ` matches r"` + m.pattern() + `")`
	}
	rule.RateLimit.Characteristics = []string{"cf.colo.id", "ip.src"}
	rule.RateLimit.Period, rule.RateLimit.RequestsPerPeriod = r.Window, r.Limit
	action := "Managed Challenge"
	if r.Window < rateCloudflare {
		// The window of the Free plan, which only blocks. A rule that blocks
		// does so for a time; one that challenges does for each request over
		// the limit, and takes no time but 0.
		rule.Action, action, rule.RateLimit.MitigationTimeout = "block", "Block for "+windowWords(r.Window), r.Window
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rule); err != nil {
		return err
	}
	file.Type, file.Text, file.What = "application/json", b.String(), "the rate limit for Cloudflare's API"
	r.File = &file
	r.Steps = append(r.Steps,
		BlockStep{"In Cloudflare's dashboard, in the site's Security rules: a rate limiting rule that counts by IP, with " + inWords(r.Limit, r.Window) + ", the action " + action + ", and this expression", []string{rule.Expression}},
		BlockStep{"Or by the API, with a token in CLOUDFLARE_API_TOKEN that has the permission Zone WAF Edit. First, the ID of the site's rate limiting rules", cloudflareCall("GET", cloudflareZone+"/phases/http_ratelimit/entrypoint", "")},
		BlockStep{"Then add the rule to them", cloudflareCall("POST", cloudflareZone+"/RULESET_ID/rules", "@"+file.Name)},
		BlockStep{"Or, if the first says there are none yet, make them with it", cloudflareCall("POST", cloudflareZone, `'{"name": "Rate limits", "kind": "zone", "phase": "http_ratelimit", "rules": ['"$(cat `+file.Name+`)"']}'`)},
		BlockStep{"After a few days, see whom it turned away, with SQL here", []string{"SELECT client_ip, count(*) AS stopped FROM " + r.logsOf("cloudflare_logs") + " WHERE security_rule_description = '" + r.Name + "' GROUP BY 1 ORDER BY 2 DESC"}})
	r.Notes = append(r.Notes,
		"It acts from the start: only an Enterprise plan has the action Log, which just counts. Begin with that if you have it.")
	if r.Window < rateCloudflare {
		r.Notes = append(r.Notes, "How long a rule may count, and for how long it may block, goes by your plan: 10 seconds on Free, which has one such rule and only blocks; up to a minute on Pro, and 10 minutes on Business.")
	} else {
		r.Notes = append(r.Notes,
			"People's browsers pass a Managed Challenge, mostly by themselves. An app's or an API's calls don't: for a page only those ask for, the action is Block.",
			"How long a rule may count goes by your plan: 10 seconds on Free, which only has Block, up to a minute on Pro, and 10 minutes on Business. Pick another time here to get the limit for that.")
	}
	if re := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(m.pattern(), "$"), "/?"), "^"); m.regex != "" {
		s := "matches needs a Business plan."
		if !strings.Contains(re, `\x`) {
			s += " Without one, write (" + field + ` wildcard r"` + everyPart.ReplaceAllString(strings.ReplaceAll(re, `\.`, "."), "*") + `") instead, which takes in the pages under it too.`
		}
		r.Notes = append(r.Notes, s)
	}
	if !r.own {
		r.Notes = append(r.Notes, "These logs aren't Cloudflare's own. Behind it, they can have its addresses in place of the visitors', and the figures above are wrong then: use Cloudflare's logs if you have them.")
	}
	if n := len(r.Where); n > 1 {
		r.Notes = append(r.Notes, "The figures are of "+strconv.Itoa(n)+" "+r.WhereWhat+"s together, and so is the rule. For one alone, filter by it, and add to the expression: and http.host eq "+`"NAME"`)
	}
	r.Notes = append(r.Notes,
		"Cloudflare counts in each of its data centers by itself, and a visitor mostly gets to the same one.",
		"See that URL normalization is on in the site's Rules settings, or /%6cogin may be a way around it.",
		"Cloudflare only counts what goes through it: if your servers take requests from others than Cloudflare, those get to them without a limit.")
	return nil
}
