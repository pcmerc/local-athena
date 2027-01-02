// Command local-athena queries AWS Application Load Balancer access logs
// with SQL, from a local folder or straight from S3, in the browser or the
// terminal.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/ask"
	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/notify"
	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/repl"
	"github.com/pcmerc/local-athena/internal/routes"
	"github.com/pcmerc/local-athena/internal/s3sync"
	"github.com/pcmerc/local-athena/internal/sample"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/team"
	"github.com/pcmerc/local-athena/internal/termsafe"
	"github.com/pcmerc/local-athena/internal/uitoken"
	"github.com/pcmerc/local-athena/internal/whois"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

const usage = `local-athena: query AWS logs with SQL, locally: load balancer (ALB,
NLB, Classic), CloudFront (standard and real-time), S3 server access, API
Gateway, VPC Lattice, VPC and Transit Gateway flow logs, WAF, Network
Firewall, Route 53 Resolver and CloudTrail; Amazon GuardDuty and AWS Security
Hub findings; Nginx and Apache access logs; and HAProxy, Envoy (Istio), Traefik
and Cloudflare logs: from folders, S3, or CloudWatch Logs log
groups.

Usage:
  local-athena [flags] <folder | file | s3://bucket/prefix | cloudwatch:GROUP>...
  local-athena sample <folder> [--log-format F|all]   write demo logs
  local-athena check <source> --alert RULE [flags]    check alert rules (or --slo burn rates) once; exit 1 if any fires
  local-athena backtest <source> --alert RULE [flags] replay alert rules over the logs: when each would have fired, how often
  local-athena export <source> --to DIR [flags]       write the tables as Parquet, a folder per day, for Athena or Spark
  local-athena routes <source> [flags] > routes.txt   draft a --routes file from the paths in the logs
  local-athena hide <source> [flags] > hide-paths.txt  draft a --hide-paths file from what looks like personal data in the logs
  local-athena hide words <source> [flags]             list the words "strict messages" hides, to allow your own services' names
  local-athena replay <source> --base URL > replay.js  a k6 load test that sends a range's requests again
  local-athena cost <source> [flags]                  what load balancers, CloudFront, API Gateway, WAF, CloudWatch Logs and Lambda cost on AWS, at list prices
  local-athena report <source> [flags]                write the web UI's incident report to a file, without a browser
  local-athena compare <source> --at TIME [flags]     how the logs did before and after a deploy or a rule change
  local-athena digest <source> [--day DAY] [flags]    sum up a day of logs, against the day before, with what the security checks found
  local-athena findings [close | reopen] <source>...   list what GuardDuty and Security Hub found that is open; close all of a type or on a resource
  local-athena abuse <source> --client IP [flags]     write a report on a client to its network's abuse contact, for you to send
  local-athena block <source> [flags]                 files that block suspicious clients, port scanners and bots with AWS WAF, Network Firewall and network ACLs
  local-athena trace <source> --id ID [flags]         follow one request through every log, printed or saved as a report
  local-athena opened <source> [--path PATH] [flags]  which users and addresses asked for a record, such as a patient's page, and when
  local-athena watch [add | remove] <source>...       records to be told about when somebody opens one, such as a well-known patient's page
  local-athena notify-test <destination>...          send a test message to --notify destinations
  local-athena geoip download                         fetch free GeoIP databases
  local-athena ipranges download [LISTS]...           fetch crawler and cloud IP ranges, and known-bad and Tor exit lists
  local-athena whois <ip>...                          who holds an address: network, organization, abuse contact (asks its registry)
  local-athena cache [prune | clear | rekey | decrypt] list what is cached, or remove what has not been used, one source's or all of it; change its key, or turn its encryption off
  local-athena team add|list|link|rights|revoke|log   who the web UI is shared with in team mode (--team)
  local-athena token reset                            a new link token for --keep-token; the old link stops working
  local-athena queries export FOLDER|-                write your saved queries as .sql files, or print them; from an encrypted cache too
  local-athena reports list|export                    list the reports kept with alerts, or write them out; encrypted ones too
  local-athena settings print|replace FILE            read or edit the encrypted hide-paths or allowlist file
  local-athena version

Opens a SQL editor in your browser. The first run parses every log file
into a cache; later runs import only new files. Each file's format is
worked out from its name or first lines, and each format gets its own
table: alb_logs, alb_connection_logs, alb_health_check_logs, nlb_logs,
elb_logs, cloudfront_logs, cloudfront_realtime_logs, s3_access_logs,
web_logs, apigw_logs, vpc_lattice_logs, vpc_lattice_resource_logs,
haproxy_logs, envoy_logs, traefik_logs, cloudflare_logs, vpc_flow_logs,
tgw_flow_logs, waf_logs, network_firewall_logs, resolver_query_logs,
cloudtrail_logs, guardduty_findings and securityhub_findings; a log group of any
other kind goes to cloudwatch_logs.
cloudwatch:GROUP reads a log group, cloudwatch:PREFIX* every group whose
name starts with PREFIX, in --region (or the AWS profile's region): new
events are pulled into --cache-dir on every run. CloudTrail calls that change
infrastructure are marked on the dashboard's charts (--cloudtrail-marks). Give several sources and they are read
together: one table per format, with source_file (and log_source(source_file),
a short name) saying which source a row came from. An s3:// or cloudwatch:
source can end in ?profile=NAME&role=ARN&region=REGION&label=NAME, to read
each AWS account with its own credentials in one run; log_account(source_file) gives
a row's account, and --sources FILE reads the sources from a file. An s3://
source's &queue=URL names an SQS queue its bucket's event notifications go to:
--follow then fetches each new file as it lands.

Examples:
  local-athena ./logs
  local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --since 2026-12-01
  local-athena ./logs --repl
  local-athena ./logs -e "SELECT elb_status_code, count(*) FROM alb_logs GROUP BY 1" --format csv
  local-athena ./exports --log-format cloudfront
  local-athena s3://prod-logs/AWSLogs/111111111111/ s3://prod-logs/AWSLogs/222222222222/ --since 1d
  local-athena 'cloudwatch:/aws/lambda/*' 'cloudwatch:aws-waf-logs-*' --region us-east-1 --since 7d
  local-athena 's3://prod-logs/AWSLogs/111111111111/?profile=prod&label=prod' 's3://stage-logs/AWSLogs/222222222222/?profile=staging&label=staging'
  local-athena --sources accounts.txt --since 1d
  local-athena ./logs --follow --alert '5xx>2%' --maintenance 'Sun 02:00-04:00 Europe/Berlin'
  local-athena s3://my-bucket/AWSLogs/123456789012/CloudTrail/ --follow --alert 'cloudtrail findings,cloudtrail denied>20' --notify env:SLACK_HOOK
  local-athena s3://my-findings/AWSLogs/123456789012/GuardDuty/ ./logs --follow --alert 'guardduty findings' --notify env:SLACK_HOOK
  local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --keep 14d,20GB --keep-preview

Flags take one dash or two (--follow and -follow are the same). Every flag
can also come from the environment as LOCAL_ATHENA_<FLAG>
(e.g. LOCAL_ATHENA_PORT=9000, LOCAL_ATHENA_NO_BROWSER=true), and the source
from LOCAL_ATHENA_SOURCE, when no other is given. Flags on the command line win.
LOCAL_ATHENA_ALERT, _DIGEST and _NOTIFY turn --follow on too, unless
LOCAL_ATHENA_FOLLOW=false; several destinations in _NOTIFY have a space between.

Flags:
`

const backtestUsage = `Usage: local-athena backtest <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --alert RULE [flags]

Replays alert rules over the logs, as --follow would have checked them while
the logs came in: once a minute of logs (anomaly rules as each 5 minutes
closes; cost, and the rules that tell of what is new, such as suspects,
walking, unhidden, cloudtrail findings, guardduty findings or securityhub
findings, once a window), each rule over its window up to then, with the same minimum of requests and the same quiet time
(--alert-quiet). Says when each would have fired, for how long, how often, and
the worst it measured: how close it came, if it never fired. An objective (--slo) is tested as its fast and slow burn
alerts.

It reads the logs as local-athena always does, through the same cache;
--since and --until pick the days to replay. Nothing is sent and no events
are added: tune a rule here, then watch with it.

Examples:
  local-athena backtest ./logs --alert '5xx>2%' --alert 'p95>800ms/10m'
  local-athena backtest ./logs --alert '/checkout p95>500ms' --alert-quiet 10m --since 7d
  local-athena backtest ./logs --slo 'availability=99.9%' --format json
  local-athena backtest ./logs --alert 'cost>2/h' --alert newpaths --alert unhidden
  local-athena backtest ./logs --alert 'cloudtrail findings' --alert 'cloudwatch errors>5%'

Flags:
`

const exportUsage = `Usage: local-athena export <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... --to DIR [flags]

Writes each log table as Parquet, a folder per table and a folder per day
inside it (DIR/alb_logs/day=2026-12-15/data_0.parquet), which Athena, Spark,
pandas and DuckDB read as they are. Next to each folder goes
<table>.athena.sql, a CREATE TABLE for Athena over the files once uploaded.

It reads the logs as local-athena always does, through the same cache, so
--since, --until and --log-format work here too. A table already in DIR is
left alone unless --overwrite is given, and then only if it is an earlier
export. --redact writes a redacted copy, as the web UI's are: addresses as
labels, paths as patterns, no names of uploaded files or of people in them,
user agents or query strings.

Examples:
  local-athena export ./logs --to ./parquet
  local-athena export ./logs --redact --to ./parquet-to-share
  local-athena export s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/ --since 7d --to ./parquet --tables alb_logs

Flags:
`

const routesUsage = `Usage: local-athena routes <folder | file | s3://bucket/prefix/ | cloudwatch:GROUP>... [flags] > routes.txt

Drafts a --routes file from the request paths in the HTTP logs: the parts
of a path that vary (IDs, UUIDs, hashes, tokens, dates, email addresses,
and slugs or file names when there are many of them) become a {name}, so
/users/7/orders and /users/8/orders are /users/{user_id}/orders. Paths
written out beside a pattern that would take them (/users/me beside
/users/{user_id}) are kept. Requests answered 404 are left out, and so are
paths already matched by --routes, if given: the draft is what to add.

The draft goes to stdout and holds only patterns, with how many requests
and paths each covers: no path from the logs is copied into it. Read it
through before you use it; then: local-athena --routes routes.txt ./logs

It reads the logs as local-athena always does, through the same cache, so
--since, --until and --log-format work here too.

Examples:
  local-athena routes ./logs > routes.txt
  local-athena routes s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/ --since 7d --tables alb_logs > routes.txt
  local-athena routes ./logs --routes routes.txt > more-routes.txt

Flags:
`

type cli struct {
	port      int
	host      string
	noBrowser bool
	repl      bool
	execute   string
	format    string
	limit     int

	dbPath     string
	noCache    bool
	encrypt    cachekey.Flag
	lazy       bool
	rebuild    bool
	table      string
	logFormat  string
	webFormat  string
	cfRealtime string
	since      string
	until      string
	cacheDir   string
	cacheAge   string
	keep       string
	rollups    string
	geoip      string
	ipranges   string
	queries    string
	allowlist  string
	hidePaths  string
	// keepDownloads: --keep-downloads.
	keepDownloads bool
	hideGiven     bool // on the command line, not in the environment
	loginPaths    string
	trapPaths     string
	blocklist     string
	countryRule   string
	knownSets     string // --known-good-sets
	countries     string
	whois         string
	abuseKey      string // --abuseipdb-key: env:NAME or a file

	follow    bool
	check     bool // the check command: the --alert rules once, then exit
	backtest  bool // the backtest command: replay the --alert rules over the logs, then exit
	export    bool // the export command: write the tables as Parquet, then exit
	suggest   bool // the routes command: draft a routes file, then exit
	hide      bool // the hide command: draft a hide-paths file, then exit
	words     bool // hide words: list the words strict messages hides, then exit
	replay    bool // the replay command: write a k6 script, then exit
	cost      bool // the cost command: print what the traffic cost on AWS, then exit
	report    bool // the report command: write the web UI's incident report, then exit
	trace     bool // the trace command: follow one request through the logs, then exit
	opened    bool // the opened command: who asked for a record, then exit
	watch     bool // the watch command: list, add or remove watched records, then exit
	compare   bool // the compare command: the logs before and after a moment, then exit
	digestNow bool // the digest command: print the summary of a day, then exit
	abuse     bool // the abuse command: write a report on an address, then exit
	block     bool // the block command: make a block list or a rule for AWS, then exit
	findings  bool // the findings command: list, close or reopen findings, then exit
	exportTo  string
	overwrite bool

	replayBase, replayFrom, replayTo, replayLast, replayMethods, replayOut string
	replayTool                                                             string
	replayDropQuery                                                        bool
	replayMax                                                              int
	replayFilter                                                           listFlag
	reportCompare, reportExplain, reportAs                                 string
	traceID, traceTime, traceClient                                        string
	recordPath                                                             string // --path of opened: it can be personal data
	recordUser                                                             string // --user of opened
	recordNumber                                                           int    // --watched of opened, --number of watch remove
	recordNote                                                             string // --note of watch add
	watchDo                                                                string // "" (list them), "add" or "remove"
	abuseNetwork, abuseSent, abuseList                                     bool
	blockScanners, blockReported, blockBots                                bool
	blockPrints                                                            listFlag
	blockCountries                                                         listFlag
	ratePage, rateWindow, rateBy, rateCheck                                string
	rateRequests                                                           int64
	unblock, checkList, checkKnown, blockList                              string // --unblock, --check or --check-known-good, and what is in that file
	blockNet, blockFor, blockScope                                         string // --network, --for, --scope
	blockWhole                                                             bool   // --whole
	blockSpare                                                             bool   // --known-good
	unblockDays                                                            int
	compareAt, compareWindow, digestDay                                    string
	findingsDo                                                             string // "" (list them), "close" or "reopen"
	pick                                                                   engine.FindingPick
	pickLevels, closeNote                                                  string
	pickIDs                                                                listFlag
	closed, keepClosed, yes                                                bool
	exitCode                                                               bool
	compression                                                            string
	tablesOnly                                                             string
	followEvery                                                            time.Duration
	events                                                                 string
	routes                                                                 string
	ctMarks                                                                string
	alerts                                                                 alertFlags
	alertQuiet                                                             time.Duration
	alertCauses                                                            bool
	maintenance                                                            maintFlags
	notify                                                                 listFlag
	slos                                                                   sloFlags
	digest                                                                 string
	abuseContact                                                           string
	nameSites                                                              bool
	alertReport, alertReportDir, alertReportKeep, alertLink                string

	sources     string
	profile     string
	region      string
	s3Endpoint  string
	s3AllowHTTP bool
	cwEndpoint  string

	threads     int
	memoryLimit string
	verbose     bool
	showVersion bool
	allowHosts  string

	metrics      bool
	metricsToken string
	keepToken    bool
	keepPreview  bool
	ask          bool

	athenaCost    bool
	athenaPrice   float64
	albPrice      string
	nlbPrice      string
	elbPrice      string
	cfPrice       string
	apigwPrice    string
	wafPrice      string
	tgwPrice      string
	natPrice      string
	latticePrice  string
	netfwPrice    string
	resolverPrice string
	logsPrice     string
	lambdaPrice   string
	rtSampling    int
	redact        bool

	teamAddr string
	teamURL  string
	teamCert string
	teamKey  string
	teamDir  string
	// Single sign-on on the team address (see internal/sso).
	ssoIssuer, ssoClientID, ssoClientSecret, ssoURL, ssoClaim string
}

// command is whether this run is one of the commands that do one thing and
// exit, rather than the web UI or the terminal.
func (c cli) command() bool {
	return c.check || c.backtest || c.export || c.suggest || c.hide || c.replay || c.cost || c.report || c.trace || c.opened || c.watch || c.compare || c.digestNow || c.findings || c.abuse || c.block
}

// once is whether this run only reads the logs: it can work beside another
// local-athena on a copy of the cache. The web UI can't: what it imports is
// for the runs after it.
func (c cli) once() bool {
	return c.command() || c.keepPreview || c.execute != "" || c.repl
}

func (c *cli) flags(fs *flag.FlagSet) {
	fs.IntVar(&c.port, "port", 8642, "port for the web UI (the next free one is used if taken)")
	fs.StringVar(&c.host, "host", "127.0.0.1", "address to listen on; keep it on loopback unless you mean to share")
	fs.StringVar(&c.allowHosts, "allow-host", "", "extra host names the web UI may be reached by, comma-separated (e.g. behind a proxy; * allows any)")
	fs.BoolVar(&c.noBrowser, "no-browser", false, "do not open a browser; just print the URL")
	fs.BoolVar(&c.repl, "repl", false, "query in the terminal instead of the browser (reads a script if stdin is not a terminal)")
	fs.StringVar(&c.execute, "e", "", "run these SQL statements, print the results and exit; @NAME runs the saved query NAME")
	fs.StringVar(&c.execute, "execute", "", "same as -e")
	fs.StringVar(&c.format, "format", "table", "terminal output: "+strings.Join(repl.Modes, ", "))
	fs.IntVar(&c.limit, "limit", -1, "most rows printed in the terminal (0 = all; default 1000 for table, all otherwise)")

	fs.StringVar(&c.dbPath, "db", "", "DuckDB file to cache parsed logs in (default: one per source under --cache-dir)")
	fs.BoolVar(&c.noCache, "no-cache", false, "keep parsed logs in memory only; every start re-reads every file")
	fs.BoolVar(&c.lazy, "lazy", false, "do not import: parse the files on every query (no cache, slower queries)")
	fs.Var(&c.encrypt, "encrypt-cache", "encrypt the cache (AES-256-GCM, DuckDB's own encryption) and read s3:// logs in place instead of downloading them, so no log line is left on disk in plain text; the notes, silences, closed findings and saved queries you add, the reports kept with alerts (--alert-report-dir), the patterns to hide, the allowlist, the team list and its access log, and what the browser keeps of the page, are encrypted too, and the plain ones from before are taken over (local-athena cache decrypt turns it all back); a file or --queries folder of your own that a flag names stays as it is. Alone, the key is made the first time and kept in this machine's keychain; --encrypt-cache=env:NAME or =file:PATH gives a key of your own (32 characters or more), which local-athena never stores. Fetches DuckDB's signed httpfs extension the first time")
	fs.BoolVar(&c.rebuild, "rebuild", false, "throw away the cache and import every file again")
	fs.StringVar(&c.logFormat, "log-format", "", "read every file as this kind of log instead of detecting it: "+strings.Join(logformat.Names(), ", "))
	fs.StringVar(&c.webFormat, "web-log-format", "", "how web server logs are laid out: your nginx `log_format` or Apache LogFormat (as in the config file, quotes and all), or "+strings.Join(logformat.WebPresets(), ", ")+" (default: combined and common, as found)")
	fs.StringVar(&c.cfRealtime, "cloudfront-realtime-fields", "", "the `fields` your CloudFront real-time log configuration takes, comma-separated, as aws cloudfront get-realtime-log-config lists them (the order the lines hold them in); without it, lines must hold all 43")
	fs.StringVar(&c.table, "table", "", "name of the table of parsed logs, when there is one kind (default: alb_logs, cloudfront_logs, ...)")
	fs.StringVar(&c.since, "since", "", "only files from this UTC day on (YYYY-MM-DD, or e.g. 7d for the last 7 days)")
	fs.StringVar(&c.until, "until", "", "only files up to this UTC day (YYYY-MM-DD)")
	fs.StringVar(&c.cacheDir, "cache-dir", defaultCacheDir(), "where S3 downloads, CloudWatch events and cache databases live")
	fs.StringVar(&c.keep, "keep", "", "keep only the logs within this `limit`, counted back from the newest: an age such as 14d or 36h, a size such as 20GB (the cache file and the S3 downloads; at least 100MB), or both, as 14d,20GB (whichever keeps less). Older rows leave the cache and its summaries, and older S3 downloads are deleted and not fetched again; files in your own folders are never touched")
	fs.BoolVar(&c.keepPreview, "keep-preview", false, "with --keep: say where it would cut the logs already here, and how many rows and S3 downloads it would delete, then stop. Nothing is deleted or downloaded; with --format json, as JSON")
	fs.StringVar(&c.cacheAge, "cache-max-age", "30d", "at start, remove the cache database and S3 downloads of sources no run has used for this long: an `age` such as 30d or 12h (off keeps everything)")
	fs.StringVar(&c.rollups, "rollups", "auto", "per-minute and hourly summaries of HTTP log tables, which the dashboard reads for ranges over 3 hours (counts exact, p50/p95/p99 within a few percent): auto (tables of 5 million rows or more), on (every table) or off")
	fs.StringVar(&c.allowlist, "allowlist", allowlist.DefaultPath(), "`file` of known-good clients, which the suspicious clients panel and the lists of what clients did wrong under it, the blocklist, the suspects, exposed, attacks, guessed, walking, bulk, traps, steady, groups, smuggling, repeat, countries, scans, newplaces, guessing, travel and newlogins alerts and the digest leave out: an address or range a line, list:NAME (a crawler list), asn:N, path:/p, or ua:\"…\" with an address, and until:YYYY-MM-DD to end one; read again when it changes, and Known good… on the dashboard adds to it; --encrypt-cache encrypts the default one (local-athena settings prints and replaces it); off to turn it off")
	fs.BoolVar(&c.keepDownloads, "keep-downloads", false, "keep the logs downloaded from S3 and CloudWatch even with something hidden (--hide-paths), which they still have. Without this they are deleted once the cache has their rows")
	fs.StringVar(&c.hidePaths, "hide-paths", hidepaths.DefaultPath(), "`file` of what to hide, such as paths with patient data in them, a pattern a line: /patients/* (and all beneath it), /search?name (only that parameter), strict (every path --routes doesn't name), text MRN-\\d+ (what a regular expression matches, in any text), field patient_name (the value under that name), files (the names of documents, scans and the like, which often say who they are about), strict messages (all of what programs log but its fixed wording), or addresses (public IP addresses, as labels). They read as {hidden} before anything is stored, so no view, SQL, export, report or alert has them; the requests still count. Your log files aren't changed; downloads from S3 and CloudWatch are deleted once read (--keep-downloads). To still tell of a client that opens one hidden record after another, each request for one keeps a scrambled code of it, one of 1,024. A change reads the logs again. local-athena hide drafts the file, and Hide… on the dashboard adds to it; --encrypt-cache encrypts the default one (local-athena settings prints and replaces it); off hides nothing")
	fs.StringVar(&c.loginPaths, "login-paths", "", "more `paths` logins are sent to, comma-separated, each exact or ending in * for every path under it (/api/v2/authenticate,/account/*): the login abuse panel and the logins and guessed alert rules add them to /login, /signin, /session, /oauth/token and the like")
	fs.StringVar(&c.blocklist, "blocklist", "", "a `file` with a block list you have, for the blocklist alert rule and the digest, which tell when an address on it still gets in, and the digest also when one can come off: what aws wafv2 get-ip-set, aws network-firewall describe-rule-group, aws ec2 describe-network-acls or Cloudflare's API prints, a Terraform file, a list made here for nginx, HAProxy, Envoy or Traefik, or just the addresses. It is read again whenever it changes, and local-athena remembers since when each address is on it. Without this, Check a block… on the dashboard keeps one")
	fs.StringVar(&c.countryRule, "country-rule", "", "a `rule` for countries you have, for the blockedcountries and turnedaway alert rules and the digest, which tell when a country it blocks still gets in, and when it may have turned away one of your application's users: the codes of those it blocks (BR,VN), 'only US,CA' for one that lets in no others, with 'except allowlist' after them if it leaves those on your allowlist alone, or a file with the rule as the AWS CLI, Terraform or Cloudflare has it, read again whenever it changes. local-athena remembers since when each country is in it. Without this, Check a block… on the dashboard keeps one")
	fs.StringVar(&c.knownSets, "known-good-sets", "", "a `file` with the AWS WAF IP sets of known-good addresses that your country rule leaves alone, for the digest, which says when the allowlist and they don't match any more, in numbers and without addresses: what aws wafv2 get-ip-set prints of each, one after another, or a Terraform file. It is read again whenever it changes. Without this, Compare with AWS… in the allowlist's Review… on the dashboard keeps them, and says what differs, as local-athena block --check-known-good does")
	fs.StringVar(&c.trapPaths, "trap-paths", "", "`paths` that nothing links to and no person would open, comma-separated, each exact or ending in * for every path under it (/old-admin/*,/staff-only): whoever asks for one is a suspicious client from the first request, with a panel and the traps alert rule. Don't name one that is hidden (--hide-paths)")
	fs.StringVar(&c.countries, "countries", "", "the `countries` you serve, comma-separated two-letter codes (US,CA): requests and logins from any other get a panel and the countries and countries:logins alert rules. Needs a GeoIP database (local-athena geoip download)")
	fs.StringVar(&c.abuseKey, "abuseipdb-key", "", "where your AbuseIPDB API `key` comes from: env:NAME or a file holding it (never the key itself, which ps would show). With it, clients on AbuseIPDB's list of the most reported addresses are suspicious clients (the list is downloaded when the copy here is over 20 hours old, and compared with on this machine), and the AbuseIPDB buttons ask it about a client's address when you click one, sending that address (and nothing else) to it over HTTPS, at most 20 a minute, kept for a day under --cache-dir; Report… can publish a report on an address there too, once you say so. A free key does: "+abuseipdb.Site)
	fs.StringVar(&c.whois, "whois", "on", "on: the web UI's Whois buttons look up who holds a client's address when you click one, sending that address (and nothing else) to its internet registry over HTTPS, at most 20 a minute, kept for a day under --cache-dir; off turns them off")
	fs.StringVar(&c.abuseContact, "abuse-contact", "", "who the abuse reports on clients that you write (Report… in the web UI, local-athena abuse) are from, as `NAME` <ADDRESS>: 'Example Security <security@example.com>'. It signs them, and answers go there")
	fs.StringVar(&c.queries, "queries", queries.DefaultDir(), "`folder` of saved queries, one .sql file each (say, one kept in git with your project); --encrypt-cache encrypts those in the default folder, not in one of your own; off to turn saving off")
	fs.StringVar(&c.ipranges, "ipranges", "", "`folder` of IP range lists, for spotting fake crawlers, labelling cloud addresses and Tor exits and flagging known-bad clients, and servers of yours that connect to known-bad addresses (default: what local-athena ipranges download saved under --cache-dir, if anything; off to disable)")
	fs.StringVar(&c.geoip, "geoip", "", "GeoIP `files`: .mmdb files or folders, comma-separated, for geo_country() and friends (default: what local-athena geoip download saved under --cache-dir, if anything; off to disable)")

	fs.BoolVar(&c.follow, "follow", false, "keep checking the source for new logs and import them as they come (web UI only); the dashboard refreshes itself; an s3:// source ending in ?queue=URL (an SQS queue its bucket's event notifications go to) has each new file fetched as it lands")
	fs.DurationVar(&c.followEvery, "follow-every", time.Minute, "how often --follow checks, e.g. 30s or 5m (at least 10s)")

	fs.DurationVar(&c.alertQuiet, "alert-quiet", 5*time.Minute, "with --alert: how long an alert must stay clear to be resolved; one back sooner is the same alert (0 to resolve at once)")
	fs.Var(&c.alerts, "alert", "with --follow or check: a `rule` to watch, such as 5xx>2%, p95>800ms/10m, requests<100/10m, stale>20m (no new logs for 20 minutes), logins>50/5m (failed logins), security (every rule below that tells of an attacker, a bot or stolen data, or of a rule of AWS WAF or Cloudflare that turns real visitors away, on whatever logs there are, but those that need a setting or a list that isn't there; it says which; leave some out with a minus: security,-bulk,-vpc scans,-netfw; one given besides is used instead of its own: security,walking/6h), suspects (each new scanner, prober, attacker or fake crawler in the newest 15 minutes), exposed (each file or page only scanners ask for, such as /.env, that was answered 2xx in the newest 15 minutes), attacks (each client whose attack was answered 2xx in the newest 15 minutes), guessed (each login that worked after 10 or more failed, in the newest hour), walking (each client that opens one record after another, such as /patients/1, /patients/2, in the newest hour), bulk (each client that takes 10 times the data or files a busy one does, in the newest hour), traps (each client that asks for one of --trap-paths, in the newest 15 minutes), steady (each client that opens page after page at an even pace for hours, in the newest 6 hours), groups (clients in one network, or with one user agent, that do together what is too little to flag of one, in the newest 6 hours), smuggling (each client whose requests an ALB marked as crafted to confuse the server behind it, in the newest 15 minutes), mistaken (each rule of Cloudflare's that turned away people who look like real visitors, in the newest 6 hours), rotating (each bot that changes address, told by the TLS fingerprint Cloudflare logs of its clients where it has Bot Management, in the newest hour), repeat (each client flagged for something serious in the newest hour that was on 2 or more of the 29 days before too), cameback (each address an abuse report was sent about, or noted as sent, that attacked again in the newest hour), blocklist (each address on the block list that --blocklist names, or Check a block… keeps, that still gets in, in the newest hour), blockedcountries (each country that the rule --country-rule gives, or Check a block… keeps, blocks and that still gets in, in the newest hour), turnedaway (each user that an application's log names whom that rule may have turned away: in from there in the month before, and then somebody at that address was stopped, in the newest hour), watched (each user or client that opened one of the records local-athena watch or Who opened a record… on the page has watched, in the newest hour), countries (each country not in --countries that was given something, in the newest hour; countries:logins for those someone logged in from), newcountries (each country that sent nothing in the week before, or 3 times as much as in any hour of it, 50 more requests at least, in the newest hour; with local-athena geoip download), newpaths (each path answered in the newest 15 minutes that no earlier log line went to), unhidden (what looks like personal data in the newest 15 minutes of any of the logs, a patient's name or record number say, and no pattern of --hide-paths hides: it says what kind, in which column and on how many lines, and never what), cost>2/h (a load balancer, distribution, API, transit gateway or other line of the cost estimate over $2 an hour, over the newest hour of logs, at list prices or --alb-price and the like; cost>2/h/30m) or anomaly (the 5xx rate or p95 above its normal range for the time of day, or requests below it, for 15 minutes; anomaly:p95/30m); a route first watches its requests alone: '/checkout p95>500ms'; a kind of log first (cloudtrail, guardduty, cloudwatch, waf, vpc, tgw, netfw, resolver, nlb, alb-conn or alb-health) watches those logs: 'cloudtrail findings' (each new call worth a look), 'guardduty findings' (each new finding of Amazon GuardDuty of medium severity and above), 'securityhub findings' (each new finding of AWS Security Hub: threats, sensitive data in S3 files and exposures of medium severity and above, vulnerabilities and failed checks of high), 'guardduty high>0', 'cloudtrail denied>20', 'cloudwatch newerrors' (each error message not logged before), 'cloudwatch guessing' (each address, or user, that 10 or more logins failed for in the newest hour, by what an application's log says of its users' logins), 'cloudwatch guessed' (a login that worked after them), 'cloudwatch travel' (each user who was in from two countries in less time than it takes to fly; with local-athena geoip download), 'cloudwatch newlogins' (each user who was in from a country, or with a browser, that none of their earlier days in the logs had; 'cloudwatch newlogins:countries' for countries alone, which security turns on, and 'cloudwatch newlogins:browsers', without GeoIP data), 'cloudwatch manyrecords' (each user who opened 30 or more different records of one kind in a day, and 3 times as many as they usually do, by what the application's log says of who was where and what the request logs say was opened), 'cloudwatch newcountries' (each country that somebody was in from for the first time in 30 days, or far more people than before), 'cloudwatch errors>5%/1h', 'waf blocked>10%', 'vpc knownbad>0' (connections your side opened to an address on a known-bad list; also tgw, netfw and resolver, with local-athena ipranges download known-bad), 'vpc scans' (each address turned away from 20 or more ports or addresses in the newest hour; 'vpc scans:inside' for your own servers alone; also tgw and netfw), 'resolver tunnels' (each domain with 20 or more long, random names looked up under it in the newest hour, as data sent out in DNS has), 'waf rotating' (each bot that changes address, told by the TLS fingerprint AWS WAF logs of its clients, in the newest hour), 'waf mistaken' (each AWS WAF rule that turned away people who look like real visitors, in the newest 6 hours), 'cloudtrail newplaces' (each user, role or root that calls AWS from a country or network they never did before, as a stolen access key is; 'cloudtrail newplaces:countries' for countries alone; with local-athena geoip download), 'alb-conn failed>5%', 'alb-health failed>10%', 'cloudtrail anomaly' (more denied or failed calls than usual for the time of day; 'cloudtrail anomaly:denied' for one figure); key=value before the rule watches that part of the logs alone: 'cloudwatch function=checkout errors>5%', 'group=app/web/50dc6c495c0c9188 5xx>1%' (one load balancer), 'vpc tag=web rejected>20%'; repeat it or separate rules with commas")
	fs.BoolVar(&c.alertCauses, "alert-causes", true, "with --alert, --slo or --digest: an alert on 5xx, 4xx or latency, and the digest, also say what is behind the failed or slow requests, when those logs are here too: the errors your applications logged for them in CloudWatch Logs (cut short, and what looks like a secret hidden), and the targets failing their health checks; --alert-causes=false leaves it out, here and in what --notify sends")
	fs.Var(&c.maintenance, "maintenance", "with --alert or --slo: a `window` when alerts are silenced, still shown but not sent: Sun 02:00-04:00, Mon-Fri 22:00-06:00 Europe/Berlin (past midnight), daily 03:00-03:30, weekdays, weekends, or once: 2026-12-24 18:00-24:00; UTC unless a zone is named; repeat it or separate with commas")
	fs.Var(&c.slos, "slo", "an `objective` to track: availability=99.9% (requests without a 5xx) or latency=p95<500ms, over 30 days or e.g. /7d, and with a route first for its requests alone: '/checkout latency=p95<500ms'; a kind of log first (nlb, alb-conn, alb-health, tgw, resolver, cloudtrail or cloudwatch) is an objective for those logs: 'nlb availability=99.9%' (TLS handshakes that succeed), 'cloudwatch availability=99%' (Lambda runs that don't fail), 'cloudwatch latency=p95<3s'; key=value before the objective makes it for that part of the logs alone: 'cloudwatch function=checkout availability=99%', 'group=app/web/50dc6c495c0c9188 availability=99.9%' (one load balancer); the dashboard shows the error budget left, and with --follow or check a fast or slow burn is an alert; repeat it or separate with commas")
	fs.Var(&c.notify, "notify", "with --alert or --digest: also send each alert, and when it resolves, to this `destination`: a Slack, Teams or Discord webhook, or any other HTTPS URL as JSON (slack:, teams:, discord: or json: in front picks); pagerduty:KEY, opsgenie:KEY (pagerduty-eu:, opsgenie-eu:); or email:ADDRESS,... through the mail server in $LOCAL_ATHENA_SMTP_HOST. env:NAME in place of the URL or key reads it from that environment variable, out of your shell history; repeat for more")
	fs.StringVar(&c.alertReport, "alert-report", "", "with --follow and --alert, --slo or --digest: make the incident report the page's Report menu saves for each alert, when it starts and when it resolves, and for each table of the digest, and attach it to what --notify email: sends; `full`, with everything as logged, or redacted, as the page's redacted reports are; add ,md for Markdown instead of a page, and ,link for mail to link to the report instead, which takes --alert-report-dir and --alert-link or --team. With --encrypt-cache mail links to it wherever it can, unless you add ,attach. The other destinations' messages link to the report, or name its file, with --alert-report-dir")
	fs.StringVar(&c.alertReportDir, "alert-report-dir", "", "with --alert-report: keep the reports in this `folder` (made if it isn't there), which the web UI lists, and link to each in the messages, or name it where they have no link (see --alert-link); --encrypt-cache encrypts them, and local-athena reports exports them")
	fs.StringVar(&c.alertReportKeep, "alert-report-keep", "off", "with --alert-report-dir: remove each report from the folder once it is this old, an `age` such as 30d or 12h; only files named as reports are go, incident-….html and .md (off keeps every one)")
	fs.StringVar(&c.alertLink, "alert-link", "", "with --notify: the web UI's `address` as those who get the messages reach it, such as https://athena.example.com:8643/: each alert and digest then links to the dashboard there, at the moment and the table it is about, and to the report --alert-report-dir kept of it; or off (default: the team address, with --team). The links hold no token: people open them with their own link or sign-in")
	fs.StringVar(&c.digest, "digest", "", "with --follow and --notify: send a summary of the last day to the webhooks each day at this `time`, HH:MM on this machine's clock, or in a time zone: '09:00 Europe/Berlin'")
	fs.StringVar(&c.ctMarks, "cloudtrail-marks", "", "CloudTrail calls to mark on the charts, as `service:Call` rules, comma-separated (* matches anything): they replace the defaults (infrastructure changes), with + before each they add to them, and off marks none")
	fs.StringVar(&c.routes, "routes", "", "group the dashboard's paths by your app's routes: a `file` of patterns, one per line, such as /users/{id}/orders ({id} is one segment, a * at the end the rest), or an OpenAPI description (JSON or YAML); paths no route matches keep {n} and {uuid}")
	fs.StringVar(&c.events, "events", "", "CSV `files` of events to mark on the charts, one per line: time,label (e.g. 2026-12-15T14:05Z,Deploy v1.4.2); comma-separated; read again on every reload")

	fs.StringVar(&c.sources, "sources", "", "a `file` of sources, one a line, read after those on the command line (blank lines and lines starting with # are skipped); an s3:// or cloudwatch: source can end in ?profile=NAME&role=ARN&region=REGION&label=NAME (and for s3://, &queue=URL), so that one run reads several AWS accounts")
	fs.StringVar(&c.profile, "profile", "", "AWS profile for s3:// and cloudwatch: sources without ?profile= of their own (default: AWS_PROFILE or default)")
	fs.StringVar(&c.region, "region", "", "AWS region, for sources without ?region= of their own: the log groups' for cloudwatch: sources (default: the profile's), and the bucket's for s3:// sources (default: detected)")
	fs.StringVar(&c.cwEndpoint, "cloudwatch-endpoint", "", "custom CloudWatch Logs endpoint URL, e.g. LocalStack; https, or http on this machine")
	fs.StringVar(&c.s3Endpoint, "s3-endpoint", "", "custom S3 endpoint URL, e.g. MinIO or LocalStack; https, or http on this machine")
	fs.BoolVar(&c.s3AllowHTTP, "s3-allow-http", false, "allow a plain http:// --s3-endpoint on another host (the logs cross the network unencrypted)")

	fs.IntVar(&c.threads, "threads", 0, "DuckDB threads (default: all cores)")
	fs.StringVar(&c.memoryLimit, "memory-limit", "", "DuckDB memory limit, e.g. 8GB (default: 80% of RAM)")
	fs.BoolVar(&c.keepToken, "keep-token", false, "keep the web UI's link token in --cache-dir and use it again on every run, so a page left open, or a refresh, keeps working after a restart; local-athena token reset makes a new one (default: a new one each run)")
	fs.BoolVar(&c.metrics, "metrics", false, "serve Prometheus metrics at /metrics (web UI only), behind a bearer token of their own that reads nothing else")
	fs.StringVar(&c.metricsToken, "metrics-token", "", "where /metrics' bearer `token` comes from: env:NAME or a file holding it (default: a new one each run, printed at start); turns on --metrics")
	fs.BoolVar(&c.athenaCost, "athena-cost", false, "with -e or --repl: after each query, print about what it would cost on Amazon Athena over the same files in S3 (the web UI always shows it)")
	fs.BoolVar(&c.redact, "redact", false, "with -e, --repl, export, report, digest, findings, trace, opened or compare: redact what they write as the web UI's redacted copies are: addresses become labels (the same for the same address, made with the key in --cache-dir), paths become patterns, the names of uploaded files {file} and people's in them {person}, and user agents, query strings and cookies are left out")
	fs.Float64Var(&c.athenaPrice, "athena-price", engine.DefaultAthenaPrice, "Athena's `price` in dollars a TB scanned, for the cost estimates (it differs in some regions)")
	fs.StringVar(&c.albPrice, "alb-price", "", "the ALB `prices` the cost panel and the cost command use, in dollars an hour and an LCU-hour, such as 0.0225,0.008 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each load balancer's region)")
	fs.StringVar(&c.nlbPrice, "nlb-price", "", "the NLB `prices` the cost command uses, in dollars an hour and an NLCU-hour, such as 0.0225,0.006 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each load balancer's region)")
	fs.StringVar(&c.elbPrice, "elb-price", "", "the Classic Load Balancer `prices` the cost panel and the cost command use, in dollars an hour and a GB processed, such as 0.025,0.008 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each load balancer's region)")
	fs.StringVar(&c.cfPrice, "cloudfront-price", "", "the CloudFront `prices` the cost panel and the cost command use, in dollars a GB out and 10,000 HTTPS and HTTP requests, such as 0.085,0.01,0.0075 (default: AWS's pay-as-you-go list prices of "+engine.CostPricesAsOf+", by each edge location's region and volume)")
	fs.StringVar(&c.apigwPrice, "apigw-price", "", "the API Gateway `prices` the cost panel and the cost command use, in dollars a million REST API requests, HTTP API requests and WebSocket messages, such as 3.5,1,1; "+
		"then, if you like, a million WebSocket connection minutes and a GB of data out, such as 3.5,1,1,0.25,0.09 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each API's region and the month's count)")
	fs.StringVar(&c.wafPrice, "waf-price", "", "the AWS WAF `prices` the cost panel and the cost command use, in dollars a million requests, such as 0.6; "+
		"then, if you like, a web ACL a month (until 31 January 2027) and a protected resource an hour (from 1 February 2027), such as 0.6,5,0.01 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each web ACL's region)")
	fs.StringVar(&c.logsPrice, "logs-price", "", "the CloudWatch Logs `price` the cost panel and the cost command use, in dollars a GB taken in, such as 0.5, or 0.25 for the Infrequent Access class (default: AWS's list prices of "+engine.CostPricesAsOf+", by each log group's region)")
	fs.StringVar(&c.lambdaPrice, "lambda-price", "", "the Lambda `prices` the cost panel and the cost command use, in dollars a million requests and a GB-second, such as 0.2,0.0000133334 for functions on Arm (default: AWS's list prices of "+engine.CostPricesAsOf+" for x86 functions, by each one's region and the month's count)")
	fs.StringVar(&c.tgwPrice, "tgw-price", "", "the Transit Gateway `prices` the cost panel and the cost command use, in dollars an attachment an hour and a GB sent into it, such as 0.05,0.02 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each gateway's region)")
	fs.StringVar(&c.natPrice, "nat-price", "", "the NAT gateway `prices` the cost panel and the cost command use, in dollars an hour and a GB processed; then, if you like, a GB each way between Availability Zones, such as 0.045,0.045,0.01 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each gateway's region)")
	fs.StringVar(&c.latticePrice, "lattice-price", "", "the VPC Lattice `prices` the cost panel and the cost command use, in dollars a service an hour, a GB and a million requests past the free ones, such as 0.025,0.025,0.1 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each service's region)")
	fs.StringVar(&c.netfwPrice, "netfw-price", "", "the Network Firewall `prices` the cost panel and the cost command use, in dollars an endpoint an hour and a GB, such as 0.395,0.065; "+
		"then, if you like, an endpoint an hour for TLS inspection, such as 0.395,0.065,0.38 (default: AWS's list prices of "+engine.CostPricesAsOf+", by each firewall's region)")
	fs.StringVar(&c.resolverPrice, "resolver-price", "", "the Route 53 Resolver `prices` the cost panel and the cost command use, in dollars an endpoint's network interface an hour, a million queries through an endpoint and a million that DNS Firewall inspects, such as 0.125,0.4,0.6 "+
		"(default: AWS's list prices of "+engine.CostPricesAsOf+", by each region and the month's count)")
	fs.IntVar(&c.rtSampling, "realtime-sampling", 0, "the `percent` of requests CloudFront's real-time logs sample (their configuration's sampling rate, 1 to 100), so the cost panel and the cost command count them up: with 10, each line is 10 requests (default: they hold every request)")
	fs.BoolVar(&c.ask, "ask", false, "web UI: an Ask box that turns a question in plain English into SQL with Claude, for you to read and run; sends the question and the tables' column names, types and descriptions to the Anthropic API (never a row of the logs), with ANTHROPIC_API_KEY or the sign-in that \"ant auth login\" saved")
	fs.StringVar(&c.teamAddr, "team", "", "team mode: also serve the web UI at this `address` (such as :8643, or 192.168.1.20:8643), over HTTPS only, to the people on the team list (local-athena team add NAME), each with a link of their own and the rights you gave them; every request there goes to an access log")
	fs.StringVar(&c.teamURL, "team-url", "", "with --team: the team `address` as browsers reach it, such as https://athena.example.com:8643/, when it isn't this computer's own: by a DNS name, through a proxy or in a container. Teammates' links, alerts' links, the self-signed certificate and single sign-on go by it (default: this computer's address on the network)")
	fs.StringVar(&c.teamCert, "team-cert", "", "with --team: the certificate `file` (PEM) to serve, from your CA or mkcert, say, with --team-key (default: a self-signed one kept in --team-dir, whose fingerprint is printed for teammates to check)")
	fs.StringVar(&c.teamKey, "team-key", "", "with --team-cert: its private key `file` (PEM)")
	fs.StringVar(&c.teamDir, "team-dir", team.DefaultDir(), "`folder` the team list, its access log and the self-signed certificate are kept in; --encrypt-cache encrypts the list and the log")
	fs.StringVar(&c.ssoIssuer, "sso-issuer", "", "with --team: sign teammates in with single sign-on, from this OpenID Connect `issuer` (Okta, Entra ID, Google and the like: see the README), as the email address the team list has for them (team add NAME --email ADDRESS); people with no address keep using links")
	fs.StringVar(&c.ssoClientID, "sso-client-id", "", "with --sso-issuer: the client `id` the provider gave local-athena's app")
	fs.StringVar(&c.ssoClientSecret, "sso-client-secret", "", "with --sso-issuer: where the app's client `secret` comes from: env:NAME or a file holding it (never the secret itself, which ps would show); leave it out for a provider that takes PKCE alone")
	fs.StringVar(&c.ssoURL, "sso-url", "", "with --sso-issuer: the team address as browsers reach it, if it isn't what --team-url says (default: the team address printed); its sso/callback is the redirect URI to give the provider")
	fs.StringVar(&c.ssoClaim, "sso-verified-claim", "email_verified", "with --sso-issuer: the ID token `claim` that says the email address is verified (Entra ID: xms_edov)")
	fs.BoolVar(&c.verbose, "v", false, "log each HTTP request")
	fs.BoolVar(&c.showVersion, "version", false, "print the version and exit")
}

func defaultCacheDir() string {
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "local-athena")
	}
	// No HOME (some services): a folder of this user's own in the temp
	// folder. Someone else can make it first, but useCacheDir then refuses
	// it rather than using it.
	name := "local-athena"
	if uid := os.Getuid(); uid >= 0 {
		name = fmt.Sprintf("local-athena-%d", uid)
	}
	return filepath.Join(os.TempDir(), name)
}

// useCacheDir makes the cache folder if create says so, and checks that it
// and what local-athena reads from it are this user's alone. Cache
// databases, downloads, GeoIP databases, events and the REPL history all
// live there, and are read (or removed) as this user.
func useCacheDir(dir string, create bool) error {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	fail := func(err error) error {
		return fmt.Errorf("%w\nlocal-athena keeps cache databases, downloads and history there and uses them as you; pass --cache-dir to use another folder", err)
	}
	if err := cache.Check(dir); err != nil {
		return fail(err)
	}
	for _, sub := range []string{"geoip", "ipranges", "events", "whois", "abuseipdb"} {
		if err := private.CheckDir(filepath.Join(dir, sub)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(fmt.Errorf("the cache folder is not safe to use: %w", err))
		}
	}
	if err := private.CheckFile(filepath.Join(dir, "history")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("the cache folder is not safe to use: %w", err))
	}
	return nil
}

// parseArgs lets flags and the positional argument come in any order.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		code := 1
		var ce codeError
		if errors.As(err, &ce) {
			code, err = ce.code, ce.err
		}
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			eprintln("local-athena:", err)
		}
		os.Exit(code)
	}
}

// codeError ends the program with code, after printing err if it is set.
type codeError struct {
	code int
	err  error
}

func (c codeError) Error() string {
	if c.err == nil {
		return fmt.Sprintf("exit %d", c.code)
	}
	return c.err.Error()
}

func (c codeError) Unwrap() error { return c.err }

// runCheck is the check command: exit 0 when no rule fires, 1 when one
// does, 2 when the logs can't be checked.
func runCheck(args []string) error {
	err := runMain(args, "check")
	var ce codeError
	if err == nil || errors.As(err, &ce) {
		return err
	}
	return codeError{2, err}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "sample":
			return runSample(args[1:])
		case "check":
			return runCheck(args[1:])
		case "backtest":
			return runOrTwo(args[1:], "backtest")
		case "export":
			return runMain(args[1:], "export")
		case "routes":
			return runMain(args[1:], "routes")
		case "hide":
			return runMain(args[1:], "hide")
		case "replay":
			return runMain(args[1:], "replay")
		case "cost":
			return runMain(args[1:], "cost")
		case "report":
			return runMain(args[1:], "report")
		case "trace":
			return runMain(args[1:], "trace")
		case "opened":
			return runMain(args[1:], "opened")
		case "watch":
			return runMain(args[1:], "watch")
		case "compare":
			return runOrTwo(args[1:], "compare")
		case "digest":
			return runMain(args[1:], "digest")
		case "findings":
			return runMain(args[1:], "findings")
		case "abuse":
			return runMain(args[1:], "abuse")
		case "block":
			return runMain(args[1:], "block")
		case "cache":
			return runCache(args[1:])
		case "notify-test":
			return runNotifyTest(args[1:])
		case "geoip":
			return runGeoIP(args[1:])
		case "ipranges":
			return runIPRanges(args[1:])
		case "whois":
			return runWhois(args[1:], os.Stdout)
		case "team":
			return runTeam(args[1:], os.Stdout)
		case "token":
			return runToken(args[1:], os.Stdout)
		case "queries":
			return runQueries(args[1:], os.Stdout)
		case "reports":
			return runReports(args[1:], os.Stdout)
		case "settings":
			return runSettings(args[1:], os.Stdin, os.Stdout)
		case "version":
			fmt.Println("local-athena", version)
			return nil
		}
	}
	return runMain(args, "")
}

// runOrTwo is the backtest or compare command: exit 0 once it has its
// answer, 2 when the logs can't give one (1 is an answer too).
func runOrTwo(args []string, mode string) error {
	err := runMain(args, mode)
	var ce codeError
	if err == nil || errors.As(err, &ce) || errors.Is(err, flag.ErrHelp) {
		return err
	}
	return codeError{2, err}
}

// runMain runs local-athena in mode: "" (the UI or the terminal), "check",
// "backtest", "export", "routes", "hide", "replay", "cost", "report", "trace", "opened", "watch", "compare", "digest", "findings", "abuse" or "block".
func runMain(args []string, mode string) error {
	c := cli{check: mode == "check", backtest: mode == "backtest", export: mode == "export", suggest: mode == "routes", hide: mode == "hide", replay: mode == "replay", cost: mode == "cost", report: mode == "report", trace: mode == "trace", opened: mode == "opened", watch: mode == "watch", compare: mode == "compare", digestNow: mode == "digest", findings: mode == "findings", abuse: mode == "abuse", block: mode == "block"}
	fs := flag.NewFlagSet("local-athena", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		printFlags(fs)
	}
	c.flags(fs)
	if c.export {
		fs.Init("local-athena export", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), exportUsage)
			printFlags(fs)
		}
		c.exportFlags(fs)
	}
	if c.backtest {
		fs.Init("local-athena backtest", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), backtestUsage)
			printFlags(fs)
		}
	}
	if c.suggest {
		fs.Init("local-athena routes", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), routesUsage)
			printFlags(fs)
		}
		fs.StringVar(&c.tablesOnly, "tables", "", "only the paths of these `tables`, comma-separated (default: every table of HTTP logs)")
	}
	if c.hide {
		fs.Init("local-athena hide", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), hideUsage)
			printFlags(fs)
		}
	}
	if c.replay {
		fs.Init("local-athena replay", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), replayUsage)
			printFlags(fs)
		}
		c.replayFlags(fs)
	}
	if c.cost {
		fs.Init("local-athena cost", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), costUsage)
			printFlags(fs)
		}
		c.costFlags(fs)
	}
	if c.report {
		fs.Init("local-athena report", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), reportUsage)
			printFlags(fs)
		}
		c.reportFlags(fs)
	}
	if c.trace {
		fs.Init("local-athena trace", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), traceUsage)
			printFlags(fs)
		}
		c.traceFlags(fs)
	}
	if c.opened {
		fs.Init("local-athena opened", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), openedUsage)
			printFlags(fs)
		}
		c.openedFlags(fs)
	}
	if c.watch {
		fs.Init("local-athena watch", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), watchUsage)
			printFlags(fs)
		}
		c.watchFlags(fs)
	}
	if c.compare {
		fs.Init("local-athena compare", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), compareUsage)
			printFlags(fs)
		}
		c.compareFlags(fs)
	}
	if c.digestNow {
		fs.Init("local-athena digest", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), digestUsage)
			printFlags(fs)
		}
		c.digestFlags(fs)
	}
	if c.findings {
		fs.Init("local-athena findings", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), findingsUsage)
			printFlags(fs)
		}
		c.findingsFlags(fs)
	}
	if c.abuse {
		fs.Init("local-athena abuse", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), abuseUsage)
			printFlags(fs)
		}
		c.abuseFlags(fs)
	}
	if c.block {
		fs.Init("local-athena block", flag.ContinueOnError)
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), blockUsage)
			printFlags(fs)
		}
		c.blockFlags(fs)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if c.showVersion {
		fmt.Println("local-athena", version)
		return nil
	}
	if err := c.fromEnv(fs, os.Getenv); err != nil {
		return err
	}
	if c.sources != "" {
		more, err := readSourcesFile(c.sources)
		if err != nil {
			return err
		}
		pos = append(pos, more...)
	}
	if c.hide && len(pos) > 0 && pos[0] == "words" { // a folder of that name is ./words
		c.words, pos = true, pos[1:]
		// It reads the logs afresh, into a cache of its own.
		c.lazy, c.noCache, c.rebuild = false, false, false
	}
	if c.findings && len(pos) > 0 && (pos[0] == "close" || pos[0] == "reopen") { // a folder of that name is ./close
		c.findingsDo, pos = pos[0], pos[1:]
	}
	if c.watch && len(pos) > 0 && (pos[0] == "add" || pos[0] == "remove") { // a folder of that name is ./add
		c.watchDo, pos = pos[0], pos[1:]
	}
	if src := os.Getenv(envPrefix + "SOURCE"); len(pos) == 0 && src != "" {
		// The Docker image's /data, unless sources are given.
		pos = []string{src}
	}
	if len(pos) == 0 {
		fs.Usage()
		return errors.New("give a folder, file or s3:// URI to read logs from (or several)")
	}
	if !repl.ValidMode(c.format) {
		return fmt.Errorf("--format must be one of %s", strings.Join(repl.Modes, ", "))
	}
	if err := checkEncrypt(&c, pos); err != nil {
		return err
	}
	if err := useCacheDir(c.cacheDir, true); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dates, err := parseDates(c.since, c.until, time.Now())
	if err != nil {
		return err
	}
	if err := logformat.ConfigureWeb(c.webFormat); err != nil {
		return err
	}
	if err := logformat.ConfigureCloudFrontRealtime(c.cfRealtime); err != nil {
		return err
	}
	targets, err := notifyTargets(c, os.Getenv)
	if err != nil {
		return err
	}
	reportSpec, err := checkAlertReport(c, targets)
	if err != nil {
		return err
	}
	inContainer := os.Getenv("LOCAL_ATHENA_CONTAINER") != ""
	links, err := newAlertLinks(c, inContainer)
	if err != nil {
		return err
	}
	if err := checkAsk(c); err != nil {
		return err
	}
	if err := checkTeam(c); err != nil {
		return err
	}
	var digest *digestAt
	if c.digest != "" {
		d, err := parseDigest(c.digest)
		if err != nil {
			return err
		}
		digest = &d
	}
	callRules, err := engine.ParseCallRules(c.ctMarks)
	if err != nil {
		return fmt.Errorf("--cloudtrail-marks: %w", err)
	}
	maxAge, err := parseCacheAge(c.cacheAge)
	if err != nil {
		return fmt.Errorf("--cache-max-age: %w", err)
	}
	keep, err := parseKeep(c.keep)
	if err != nil {
		return fmt.Errorf("--keep: %w", err)
	}
	if _, err := c.whoisOn(); err != nil {
		return err
	}
	if _, err := c.abuseSigner(); err != nil {
		return err
	}
	if err := checkRedactAndCost(c); err != nil {
		return err
	}
	if keep.on() && c.lazy {
		return errors.New("--keep trims the imported tables, and --lazy imports nothing: use --since to read fewer days")
	}
	if err := checkKeepPreview(c, keep); err != nil {
		return err
	}
	rollupRows, err := parseRollups(c.rollups)
	if err != nil {
		return err
	}
	metricsToken, metricsFrom, metricsMade, err := c.metricsTokenFor(os.Getenv)
	if err != nil {
		return err
	}
	if len(c.maintenance) > 0 && len(c.alerts) == 0 && len(c.slos) == 0 {
		return errors.New("--maintenance silences alerts: give the rules with --alert or --slo")
	}
	switch {
	case c.export:
		if err := checkExport(c); err != nil {
			return err
		}
	case c.check:
		if err := checkCheck(c); err != nil {
			return err
		}
	case c.backtest:
		if err := checkBacktest(c); err != nil {
			return err
		}
	case c.suggest:
		if err := checkSuggest(c); err != nil {
			return err
		}
	case c.hide:
		if err := checkHide(c); err != nil {
			return err
		}
	case c.replay:
		if err := checkReplay(c); err != nil {
			return err
		}
	case c.cost:
		if err := checkCost(c); err != nil {
			return err
		}
	case c.report:
		if err := checkReport(c); err != nil {
			return err
		}
	case c.trace:
		if err := checkTrace(c); err != nil {
			return err
		}
	case c.opened:
		if err := checkOpened(&c, os.Stdin); err != nil {
			return err
		}
	case c.watch:
		if err := checkWatch(&c, os.Stdin); err != nil {
			return err
		}
	case c.compare:
		if err := checkCompare(c); err != nil {
			return err
		}
	case c.digestNow:
		if err := checkDigest(c); err != nil {
			return err
		}
	case c.findings:
		if err := checkFindings(c); err != nil {
			return err
		}
	case c.abuse:
		if err := checkAbuse(c); err != nil {
			return err
		}
	case c.block:
		if err := checkBlock(&c, os.Stdin); err != nil {
			return err
		}
	case c.follow || len(c.alerts) > 0 || c.digest != "" || len(c.notify) > 0:
		if err := checkFollow(c, dates, time.Now()); err != nil {
			return err
		}
	}
	if c.follow || c.check || c.backtest {
		// An objective's fast and slow burns are alerts like the others.
		c.alerts = append(c.alerts, engine.BurnRules(c.slos)...)
	}
	// following is set once the first import is done and --follow takes
	// over: from then on an S3 check is quiet unless it finds something.
	var following atomic.Bool
	var notifier *notify.Notifier
	if len(targets) > 0 {
		notifier = notify.New(targets, notify.Options{
			UserAgent: "local-athena/" + version,
			Logf: func(f string, a ...any) {
				eprintf("%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
			},
		})
		defer func() {
			// What is queued gets a few seconds to go out.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			notifier.Close(ctx)
		}()
	}
	if c.encrypt.On {
		// Before the key is read: it may be about to change.
		release, err := holdKey(c.cacheDir)
		if err != nil {
			return err
		}
		defer release()
	}
	enc, err := c.cacheKey()
	if err != nil {
		return err
	}
	reports, err := newAlertReports(reportSpec, c.alertReportDir, enc, targets, notifier, links)
	if err != nil {
		return err
	}
	defer reports.close() // before the notifier closes
	var saved *queries.Store
	if !c.command() && !c.keepPreview || c.report || c.trace { // the others run none
		if saved, err = openSaved(c.queries, c.cacheDir, c.teamDir, enc); err != nil {
			return err
		}
	}
	// -e @NAME: found now, so that a wrong name fails before the logs load.
	var runSaved *queries.Query
	if name, ok := strings.CutPrefix(strings.TrimSpace(c.execute), "@"); ok {
		if saved == nil {
			return errors.New("-e @NAME runs a saved query, but saved queries are off (--queries off)")
		}
		q, err := saved.Get(name)
		if err != nil {
			if note := lockedNote(saved); note != "" {
				eprintln(note)
			}
			return fmt.Errorf("-e @%s: %w", name, err)
		}
		runSaved = &q
	}
	if !c.command() && c.execute == "" {
		if enc != nil && saved != nil && !saved.Sealed() {
			eprintf("note: the saved queries in %s stay in plain text, as it is a folder of your own (--queries).\n", saved.Dir())
		}
		if note := lockedNote(saved); note != "" {
			eprintln(note)
		}
	}
	costPrices, err := c.costPrices()
	if err != nil {
		return err
	}
	var notifySource string
	opts := engine.Options{
		Table:       c.table,
		Format:      c.logFormat,
		Lazy:        c.lazy,
		Rebuild:     c.rebuild,
		Dates:       dates,
		Keep:        keep.Age,
		KeepBytes:   keep.Bytes,
		AthenaPrice: c.athenaPrice,
		CostPrices:  costPrices,
		Threads:     c.threads,
		MemoryLimit: c.memoryLimit,
		Alerts:      c.alerts,
		AlertQuiet:  c.alertQuiet,

		NoAlertCauses: !c.alertCauses,
		Maintenance:   c.maintenance,
		SLOs:          c.slos,
		CallRules:     callRules,
		RollupRows:    rollupRows,
		OnAlert: func(a engine.AlertChange) {
			if a.Silenced != "" {
				// Shown here and on the page, but not sent.
				eprintf("%s %s (silenced: %s)%s\n", time.Now().Format("15:04:05"), a.Message, a.Silenced, causeLines(a.Causes))
				return
			}
			eprintf("%s %s%s\n", time.Now().Format("15:04:05"), a.Message, causeLines(a.Causes))
			m := alertMessage(a, notifySource, time.Now())
			m.Link = links.alert(a)
			if reports != nil {
				reports.send(a, m)
			} else {
				notifier.Send(m)
			}
		},
	}
	// --realtime-sampling: the percent the real-time logs hold.
	opts.RealtimeSampling = c.rtSampling
	interactive := term.IsTerminal(int(os.Stderr.Fd()))
	specs, err := parseSourceSpecs(pos)
	if err != nil {
		return err
	}
	cws, closeCWs, err := openCloudWatchSources(ctx, &c, specs, enc, dates, interactive)
	if err != nil {
		return err
	}
	defer closeCWs() // their relays, which DuckDB reads sealed files through
	var syncs []func(context.Context, engine.DateRange) error
	// keepDirs are the S3 download and log group folders this run uses;
	// ids tell the sources apart in cache file names (sourcesKey). Neither
	// they nor labels, which name the sources in alerts, say which profile
	// read a source: that is this machine's business.
	var keepDirs, labels, ids []string
	for i, sp := range specs {
		if !cwlogs.IsCloudWatch(sp.Source) {
			ids = append(ids, sp.Source)
		} else if cws[i] != nil { // nil: groups another source reads
			ids = append(ids, cws[i].Identity())
		}
	}
	scratch := "" // the folder of a run that keeps nothing
	switch {
	case c.lazy, c.noCache:
	case c.words:
		if scratch, err = scratchDir(c.cacheDir); err != nil {
			return err
		}
		defer os.RemoveAll(scratch)
		opts.DBPath = filepath.Join(scratch, "words.duckdb")
		opts.RollupRows = -1
		opts.Ear = hidepaths.NewEar()
	case c.dbPath != "":
		opts.DBPath = c.dbPath
	case enc != nil:
		plain := defaultDBPath(c.cacheDir, ids...)
		opts.DBPath = strings.TrimSuffix(plain, ".duckdb") + ".enc.duckdb"
		warnPlain(plain, "The logs imported by runs without --encrypt-cache", filepath.Base(plain))
	default:
		opts.DBPath = defaultDBPath(c.cacheDir, ids...)
	}
	if c.routes != "" {
		rs, err := routes.Load(c.routes)
		if err != nil {
			return fmt.Errorf("--routes: %w", err)
		}
		eprintf("%s from %s (%s)\n", plural(rs.Len(), "route"), c.routes, rs.Kind())
		for _, w := range rs.Warnings() {
			eprintf("--routes: %s\n", w)
		}
		opts.Routes = rs
	}
	if opts.Hide, err = c.openHide(opts.Routes, enc); err != nil {
		return err
	}
	opts.HideOff = opts.Hide == nil
	if c.watch { // it needs no logs
		return runWatch(os.Stdout, c, specs, ids, opts.Hide != nil && opts.Hide.Rules().Paths(), enc)
	}
	if c.words && (opts.Hide == nil || !opts.Hide.Rules().Messages) {
		return errNotStrict
	}
	// With something hidden, what is downloaded goes once it is read; with
	// --encrypt-cache nothing is, and without a cache it is read at each start.
	hiding := opts.Hide != nil && opts.Hide.Rules().Active()
	down := downloads{dir: c.cacheDir}
	if enc == nil && c.words {
		down = c.wordsDownloads(scratch, ids)
		down.place(cws)
	} else if enc == nil && !c.keepPreview {
		down = c.placeDownloads(opts.DBPath, hiding && !c.keepDownloads, specs, cws)
	} else if enc == nil {
		down = downloadsFor(c.cacheDir, opts.DBPath, false)
		down.place(cws)
	}
	defer down.hold(specs, enc != nil)()
	opts.KeepDownloads, opts.SharedDownloads = c.keepDownloads, !down.own
	// The SQS queues sources name (?queue=), by URL: one reader each, with
	// the credentials of the sources it tells of.
	queues := map[string]*queueUse{}
	var queueOrder []*queueUse
	for i, sp := range specs {
		src := sp.Source
		if cwlogs.IsCloudWatch(src) {
			cw := cws[i]
			if cw == nil {
				continue // groups another source reads
			}
			groups, err := cw.Sources()
			if err != nil {
				return err
			}
			for _, s := range groups {
				s.Name = sp.Label
				opts.Sources = append(opts.Sources, s)
			}
			keepDirs = append(keepDirs, cw.Dirs()...)
			labels = append(labels, src)
			syncs = append(syncs, func(ctx context.Context, dates engine.DateRange) error {
				if engine.Woken(ctx) {
					return nil // a queue's news, for an S3 source; this one keeps to its interval
				}
				// dates is --since and --until, narrowed by --keep.
				return pullCloudWatch(ctx, cw, src, dates, following.Load())
			})
			continue
		}
		if !s3sync.IsS3(src) {
			abs, err := filepath.Abs(src)
			if err != nil {
				return err
			}
			if _, err := os.Stat(abs); err != nil {
				return err
			}
			opts.Sources = append(opts.Sources, engine.Source{Path: abs})
			labels = append(labels, abs)
			continue
		}
		profile, region := c.profile, c.region
		if sp.Profile != "" {
			profile = sp.Profile
		}
		if sp.Region != "" {
			region = sp.Region
		}
		u, err := s3sync.ParseURI(src)
		if err != nil {
			return err
		}
		if c.s3Endpoint != "" {
			if err := s3sync.CheckEndpoint(c.s3Endpoint, c.s3AllowHTTP); err != nil {
				return err
			}
		}
		so := s3sync.Options{
			URI: u, CacheDir: filepath.Join(down.dir, "s3"), Dates: dates, Keep: keep.Age, KeepBytes: keep.Bytes,
			Profile: profile, Role: sp.Role, Region: region, Endpoint: c.s3Endpoint, AllowHTTP: c.s3AllowHTTP,
			Progress: syncProgress(interactive),
			Logf:     func(f string, a ...any) { eprintf(f+"\n", a...) },
		}
		if sp.Queue != "" && c.follow {
			qu := queues[sp.Queue]
			if qu == nil {
				q, err := s3sync.NewQueue(ctx, s3sync.QueueOptions{URL: sp.Queue, Profile: profile, Role: sp.Role, Region: region})
				if err != nil {
					return fmt.Errorf("%s: %w", sp.Source, err)
				}
				qu = &queueUse{q: q, profile: profile, role: sp.Role}
				queues[sp.Queue] = qu
				queueOrder = append(queueOrder, qu)
			} else if qu.profile != profile || qu.role != sp.Role {
				return fmt.Errorf("%s: the queue %s is named by sources that read with other credentials: give them the same profile and role, or a queue each", sp.Source, sp.Queue)
			}
			so.Feed = qu.q.Feed(u)
			qu.sources = append(qu.sources, u.String())
		}
		dir := s3sync.LocalDir(so.CacheDir, u)
		if enc != nil {
			// Read in place: nothing is downloaded.
			r, err := s3sync.NewRemote(ctx, so)
			if err != nil {
				return err
			}
			defer r.Close() // its relay, which DuckDB reads through
			r.Narrow = func(d engine.DateRange) engine.DateRange {
				if following.Load() {
					return recentDates(d, time.Now())
				}
				return d
			}
			warnPlain(dir, "Logs downloaded from "+u.String()+" by runs without --encrypt-cache", u.String())
			opts.Sources = append(opts.Sources, engine.Source{
				Path:       r.Path(),
				NamePrefix: strings.TrimPrefix(u.Prefix, u.DirPrefix()),
				Name:       sp.Label,
				Remote:     r,
			})
			labels = append(labels, u.String())
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		opts.Sources = append(opts.Sources, engine.Source{
			Path:       dir,
			Label:      "s3://" + u.Bucket + "/" + u.DirPrefix(),
			NamePrefix: strings.TrimPrefix(u.Prefix, u.DirPrefix()),
			Name:       sp.Label,
			Mirror:     true, // downloads: --keep deletes the old ones
			Fetched:    &engine.Fetched{Dir: down.using("s3")},
		})
		keepDirs = append(keepDirs, dir)
		labels = append(labels, u.String())
		syncs = append(syncs, func(ctx context.Context, dates engine.DateRange) error {
			if so.Feed == nil && engine.Woken(ctx) {
				return nil // another source's queue: this one keeps to its interval
			}
			// dates is --since and --until, narrowed by --keep.
			o, quiet := so, following.Load()
			o.Dates = dates
			if quiet {
				// New logs land in today's folder (yesterday's, just after
				// midnight UTC), so only those are listed again.
				o.Narrow = func(d engine.DateRange) engine.DateRange { return recentDates(d, time.Now()) }
				o.Progress = nil
			} else {
				eprintf("Checking %s for new logs%s…\n", u, asWho(sp))
			}
			res, err := s3sync.Sync(ctx, o)
			if err != nil {
				return err
			}
			if !res.Unlisted && (!quiet || res.Downloaded > 0) {
				eprintf("%d log files in %s, %d downloaded (%s)\n", res.Listed, u, res.Downloaded, s3sync.HumanBytes(res.Bytes))
			}
			if quiet && res.Missed > 0 {
				eprintf("%s its queue had not told of: check that the bucket's event notification covers %s (its prefix and suffix filters)\n",
					plural(res.Missed, "file"), u)
			}
			return nil
		})
	}
	if c.keepPreview {
		// The preview is of the logs already here: nothing is downloaded,
		// the cut an earlier --keep made stays as it is, and nothing is cut.
		syncs = nil
		opts.Keep, opts.KeepBytes, opts.KeepHold = 0, 0, true
	}
	if len(syncs) > 0 {
		opts.Refresh = func(ctx context.Context, dates engine.DateRange) error {
			for _, sync := range syncs {
				if err := sync(ctx, dates); err != nil {
					return err
				}
			}
			return nil
		}
	}
	notifySource = strings.Join(labels, ", ")
	srcText := termsafe.Line(notifySource)

	progress := loadProgress(interactive)
	// Events added in the dashboard are kept per source, next to the cache
	// (even with --no-cache: they are notes, not parsed logs).
	notes := filepath.Join(c.cacheDir, "events", sourcesKey(ids))
	opts.EventsPath = notes + ".json"
	// Silences set on the page, beside them; check honours them too.
	opts.SilencesPath = notes + ".silences.json"
	// And the findings closed there, which every command leaves out.
	opts.ClosedPath = notes + ".closed.json"
	// And the block list that is watched, with since when each is on it, and
	// the watched records.
	opts.BlockedPath = notes + ".blocklist.json"
	if enc != nil {
		cleanup, err := enc.apply(&opts, c.cacheDir)
		if err != nil {
			return err
		}
		defer cleanup()
		opts.EventsWere, opts.SilencesWere, opts.ClosedWere, opts.BlockedWere = opts.EventsPath, opts.SilencesPath, opts.ClosedPath, opts.BlockedPath
		opts.EventsPath, opts.SilencesPath, opts.ClosedPath, opts.BlockedPath = notes+".sealed", notes+".silences.sealed", notes+".closed.sealed", notes+".blocklist.sealed"
		// A web UI may have the encrypted ones open next to a command.
		opts.LeavePlain = c.once()
	} else if (c.findings || c.block && !c.blockReported && c.unblock == "" && c.checkList == "" && c.checkKnown == "") && isFile(notes+".closed.sealed") {
		return errors.New("the findings closed in these logs are encrypted: add --encrypt-cache, as the web UI has it, or those closed there would count as open here. To have them in plain text for good: local-athena cache decrypt")
	} else if (c.abuse || c.blockReported) && isFile(notes+".sealed") {
		// Both ask whether a client was reported before.
		if c.abuseSent || c.blockReported {
			return errors.New("the notes on the timeline, with the reports sent, are encrypted: add --encrypt-cache, as the web UI has it. To have them in plain text for good: local-athena cache decrypt")
		}
		eprintln("note: the notes on the timeline are encrypted, so this can't say whether the address was reported before: add --encrypt-cache for that")
		opts.EventsRead = true // and one it sends isn't noted in plain text beside them
	} else if !c.once() && (isFile(notes+".sealed") || isFile(notes+".silences.sealed") || isFile(notes+".closed.sealed") || isFile(notes+".blocklist.sealed")) {
		eprintln("note: the events, notes, silences, closed findings, block list and watched records kept with --encrypt-cache are encrypted: this run, without it, doesn't have them. To have them in plain text for good: local-athena cache decrypt")
	}
	if opts.BlockedSealed = enc == nil && isFile(notes+".blocklist.sealed"); opts.BlockedSealed && c.blocklist+c.countryRule+c.knownSets != "" {
		flag := "--blocklist"
		if c.blocklist == "" {
			flag = "--country-rule"
		}
		if c.blocklist+c.countryRule == "" {
			flag = "--known-good-sets"
		}
		return errors.New(flag + ": the block list and country rule kept in this cache are encrypted: add --encrypt-cache, or have them in plain text for good: local-athena cache decrypt")
	}
	if !c.command() || c.check || c.backtest || c.digestNow {
		if c.blocklist != "" {
			if opts.Blocklist, err = filepath.Abs(c.blocklist); err != nil {
				return fmt.Errorf("--blocklist: %w", err)
			}
		}
		opts.CountryRule = c.countryRule
		if c.knownSets != "" {
			if opts.KnownSets, err = filepath.Abs(c.knownSets); err != nil {
				return fmt.Errorf("--known-good-sets: %w", err)
			}
		}
	}
	if c.report || c.abuse || c.blockReported {
		opts.OnAlert = nil // the events here are in the report, or say what was reported
	} else if c.check || c.backtest || c.digestNow {
		// They say which addresses that were reported attacked again.
		opts.EventsRead, opts.OnAlert = true, nil
		opts.EventsSealed = enc == nil && isFile(notes+".sealed")
		if opts.EventsSealed && c.digestNow {
			eprintln("note: the notes on the timeline are encrypted, so this can't say whether an address you reported attacked again: add --encrypt-cache for that")
		}
		if opts.BlockedSealed && c.digestNow {
			eprintln("note: the block list, country rule or records that are watched are encrypted, so this can't say who still gets in, or opened one: add --encrypt-cache for that")
		}
	} else if c.command() || c.keepPreview {
		// These report on stdout and leave no events behind.
		opts.EventsPath, opts.OnAlert = "", nil
	}
	for _, p := range strings.Split(c.events, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		evs, err := engine.ReadEventsFile(p)
		if err != nil {
			return fmt.Errorf("--events: %w", err)
		}
		eprintf("%s from %s\n", plural(len(evs), "event"), p)
		opts.EventFiles = append(opts.EventFiles, p)
	}
	if opts.LoginPaths, err = engine.ParseLoginPaths(c.loginPaths); err != nil {
		return fmt.Errorf("--login-paths: %w", err)
	}
	if opts.TrapPaths, err = engine.ParseTrapPaths(c.trapPaths); err != nil {
		return fmt.Errorf("--trap-paths: %w", err)
	}
	if opts.Countries, err = engine.ParseCountries(c.countries); err != nil {
		return fmt.Errorf("--countries: %w", err)
	}
	// The key the labels of hidden addresses are made with: the one redacted
	// copies are, so the page and every command here agree on them. Read,
	// or made, only when there are some.
	opts.HideKey = sync.OnceValues(func() (*redact.Redactor, error) { return redact.Open(c.cacheDir) })
	opts.Progress = func(p engine.LoadProgress) {
		if !following.Load() { // a --follow check prints one line when it is done
			progress(p)
		}
	}

	geo, err := openGeoIP(c.geoip, c.cacheDir)
	if err != nil {
		return err
	}
	if geo != nil {
		defer geo.Close()
		opts.GeoIP = geo
	} else if len(opts.Countries) > 0 {
		eprintf("--countries: %v\n", engine.ErrNoGeoIP)
	}
	// The web UI and check take in what AbuseIPDB lists now; the other
	// commands use the copy there is. Hidden addresses can't be looked up.
	abuseKey := ""
	if c.abuse && c.abuseList {
		if abuseKey, err = c.abuseIPDBKey(os.Getenv); err != nil {
			return err
		}
	}
	if !c.once() || c.check {
		if abuseKey, err = c.abuseIPDBKey(os.Getenv); err != nil {
			return err
		}
		if abuseKey != "" && strings.TrimSpace(c.ipranges) == "" && !(opts.Hide != nil && opts.Hide.Rules().Addresses()) {
			refreshAbuseIPDB(ctx, ipranges.NewClient(), c.cacheDir, abuseKey)
		}
	}
	if opts.IPRanges, err = openIPRanges(c.ipranges, c.cacheDir); err != nil {
		return err
	}
	if opts.Allowlist, err = c.openAllowlist(engine.AllowlistOptions(opts.IPRanges, opts.GeoIP), enc); err != nil {
		return err
	}
	if opts.KnownSets != "" && opts.Allowlist == nil {
		return errors.New("--known-good-sets: the digest compares them with the allowlist, which is off (--allowlist off)")
	}
	// The web UI's redacted copies are labelled with a key of this user's
	// own, in the cache folder; made the first time.
	if c.execute == "" && !c.repl && !c.command() && !c.keepPreview {
		rd, err := redact.Open(c.cacheDir)
		if err != nil {
			eprintf("Redacted reports, downloads and links are off: %v\n", err)
		}
		opts.Redactor = rd
		if reports != nil && reports.redact && rd == nil {
			return errors.New("--alert-report redacted needs the key redacted copies are made with")
		}
	} else if c.redact {
		// Asked for: without the key nothing is written.
		rd, err := redact.Open(c.cacheDir)
		if err != nil {
			return fmt.Errorf("--redact: %w", err)
		}
		opts.Redactor = rd
	} else if c.opened && redact.PersonRe.MatchString(strings.TrimSpace(c.recordUser)) {
		// A label, from an alert: the key says whose it is.
		rd, err := redact.Open(c.cacheDir)
		if err != nil {
			return fmt.Errorf("--user %s: %w", c.recordUser, err)
		}
		opts.Redactor = rd
	}

	if down.own {
		keepDirs = []string{down.dir}
	}
	// This run's cache is marked as used before anything unused is removed,
	// and again while it runs, so another local-athena never removes it.
	if err := cache.Use(c.cacheDir, opts.DBPath, keepDirs, time.Now()); err != nil {
		eprintf("Could not mark the cache as used: %v\n", err)
	}
	if maxAge > 0 && !c.keepPreview { // a preview deletes nothing
		pruneCache(c.cacheDir, maxAge, opts.DBPath, keepDirs)
	}
	go cache.KeepUsing(context.Background(), c.cacheDir, opts.DBPath, keepDirs)
	if err := cache.PruneCopies(c.cacheDir, time.Now()); err != nil {
		eprintf("Cache cleanup: %v\n", err)
	}
	opts.Background = !c.once()
	if c.once() {
		opts.CopyDir = filepath.Join(c.cacheDir, "db")
	}

	e, err := engine.Open(opts)
	if err != nil {
		if enc != nil && !c.encrypt.Own() && errors.Is(err, engine.ErrOtherKey) && cachekey.HasPrevious() {
			err = fmt.Errorf("%w\nThe key in the keychain was changed since, for another cache folder: to give what is in %s the new one too, run local-athena cache rekey --to keychain, with the --cache-dir this was run with", err, c.cacheDir)
		}
		return err
	}
	defer e.Close()
	defer reports.close() // it reads the logs
	if cp := e.CacheCopy(); cp != nil {
		eprintln(copyLine(cp))
		go cache.KeepUsing(context.Background(), c.cacheDir, cp.Path, nil)
	}
	if p := e.ClosedProblem(); p != "" {
		eprintln("warning: " + p + ". Every finding counts as open, and none can be closed, until that is put right")
	}
	for _, l := range takenLines(e.TakenOver()) {
		eprintln(l)
	}

	what := "Importing"
	if c.lazy {
		what = "Mapping"
	}
	if c.words {
		what = "Reading"
	}
	eprintf("%s logs from %s\n", what, srcText)
	st, err := e.Load(ctx)
	if err != nil {
		if errors.Is(err, engine.ErrNoLogs) && st.Rows > 0 {
			eprintln("warning:", err)
		} else if errors.Is(err, engine.ErrNoLogs) && c.keepPreview {
			return fmt.Errorf("%w\n--keep-preview looks at the logs already here and downloads none; a run with --keep downloads only the days it keeps", err)
		} else if errors.Is(err, engine.ErrNoLogs) {
			return fmt.Errorf("%w\nPoint local-athena at the folder you synced with `aws s3 sync`, or try `local-athena sample ./demo-logs` for demo data", err)
		} else {
			return err
		}
	}
	if c.words {
		return runHideWords(os.Stdout, opts.Ear, st, c)
	}
	printStats(st, opts, e.CacheCopy() != nil)
	for _, l := range downloadsLines(st, down.dir, !e.HidePaths().Active()) {
		eprintln(l)
	}
	if st.Rebuilt == engine.HideRebuilt && e.HidePaths().Active() {
		other := "caches of other sources"
		if !down.own {
			other = "S3 downloads, CloudWatch logs, " + other
		}
		eprintf("note: the log files still have what is hidden, as do copies of them under %s (%s) and reports saved before now.\n", c.cacheDir, other)
	}
	if c.keepPreview {
		p, err := e.KeepPreview(ctx, keep.Age, keep.Bytes)
		if err != nil {
			return err
		}
		return reportKeepPreview(os.Stdout, p, keep, c.format == "json")
	}
	if c.export {
		return runExport(ctx, os.Stdout, e, c)
	}
	if c.suggest {
		return runSuggest(ctx, os.Stdout, e, c)
	}
	if c.hide {
		return runHide(ctx, os.Stdout, e, c)
	}
	if c.replay {
		return runReplay(ctx, os.Stdout, e, c)
	}
	if c.cost {
		return runCost(ctx, os.Stdout, e, c)
	}
	if c.report {
		return runReport(ctx, os.Stdout, e, saved, st, c)
	}
	if c.trace {
		return runTrace(ctx, os.Stdout, e, saved, c)
	}
	if c.opened {
		return runOpened(ctx, os.Stdout, e, c)
	}
	if c.compare {
		return runCompare(ctx, os.Stdout, e, st, c)
	}
	if c.digestNow {
		return runDigest(ctx, os.Stdout, e, c)
	}
	if c.findings {
		return runFindings(ctx, os.Stdout, e, c, c.askFinding())
	}
	if c.abuse {
		return runAbuse(ctx, os.Stdout, e, c.whoisClient(enc != nil), c.abuseIPDBClient(abuseKey, enc != nil), c.askAbuse(), c)
	}
	if c.block {
		return runBlock(ctx, os.Stdout, e, c)
	}
	if c.backtest {
		return runBacktest(ctx, os.Stdout, e, c)
	}
	if c.check {
		slos, err := e.SLOs(ctx, "")
		if err != nil {
			return err
		}
		if len(e.Alerts()) > 0 {
			warnUnwatched(ctx, e, "not checked")
		}
		return reportCheck(os.Stdout, e.Alerts(), slos, c.format == "json")
	}

	limit := c.limit
	if limit < 0 {
		limit = 0
		if c.format == "table" {
			limit = 1000
		}
	}
	r := &repl.REPL{Engine: e, Mode: c.format, Limit: limit, Queries: saved, Cost: c.athenaCost,
		HistoryPath: filepath.Join(c.cacheDir, "history")}
	if enc != nil {
		r.HistoryPath = "" // what is typed can quote the logs
	}
	if c.redact {
		r.Redactor = e.Redactor()
	}

	switch {
	case runSaved != nil:
		return r.RunSaved(ctx, *runSaved)
	case c.execute != "":
		return r.RunScript(ctx, strings.NewReader(c.execute))
	case c.repl && !term.IsTerminal(int(os.Stdin.Fd())):
		return r.RunScript(ctx, os.Stdin)
	case c.repl:
		// The prompt handles Ctrl+C itself; stop treating it as "quit".
		stop()
		return r.Interactive(context.Background(), engine.TablesLine(st)+
			". Type .help for commands, .samples for example queries.")
	}

	srv := server.New(e)
	if c.keepToken {
		tok, err := uitoken.Open(c.cacheDir)
		if err != nil {
			return fmt.Errorf("--keep-token: %w", err)
		}
		srv.Token, srv.TokenKept = tok, true
	}
	srv.Verbose = c.verbose
	srv.Queries = saved
	srv.ParseKeep = func(v string) (time.Duration, int64, error) {
		k, err := parseKeep(v)
		return k.Age, k.Bytes, err
	}
	srv.MetricsToken, srv.Version = metricsToken, version
	srv.PageKey = enc.pageKeys()
	srv.Reports = reports.served()
	srv.ReportKeep, srv.ReportRule = reportSpec.keep, reportRules(e.Rules())
	srv.Whois = c.whoisClient(enc != nil)
	if srv.AbuseContact, err = c.abuseSigner(); err != nil {
		return err
	}
	if srv.Mailer, err = notify.NewMailer(os.Getenv, notify.Options{}); err != nil {
		// No reason not to start: alerts that need it say so themselves.
		eprintf("note: abuse reports can't be sent from the web UI: %s\n", termsafe.Line(err.Error()))
	}
	srv.AbuseIPDB = c.abuseIPDBClient(abuseKey, enc != nil)
	if c.ask {
		a, err := ask.New(ask.Options{})
		if err != nil {
			return err
		}
		srv.Asker = a
	}
	for _, h := range strings.Split(c.allowHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			srv.AllowedHosts = append(srv.AllowedHosts, h)
		}
	}
	var teamSetup *teamStart
	if c.teamAddr != "" {
		// The name browsers reach the team address by: the web UI answers to
		// it, and a self-signed certificate is for it.
		srv.TeamAddress = teamAddress(c)
		for _, v := range []string{c.teamURL, c.ssoURL} {
			if v != "" {
				u, _ := url.Parse(v) // checked by checkTeam
				srv.AllowedHosts = append(srv.AllowedHosts, u.Hostname())
			}
		}
		if teamSetup, err = startTeam(c, srv, opts.Sources, enc, inContainer); err != nil {
			return err
		}
		defer teamSetup.close()
	}
	// From here on SQL can read only the logs being served: the web API
	// answers anything that holds the token, not only what was typed here.
	if err := e.Sandbox(ctx); err != nil {
		return err
	}
	if err := srv.Listen(c.host, c.port); err != nil {
		return err
	}
	if teamSetup != nil {
		if err := teamSetup.listen(c.teamAddr); err != nil {
			return err
		}
		if err := teamSetup.startSSO(c, os.Getenv); err != nil {
			return err
		}
	}
	url := srv.OpenURL()
	kept := "it is new each run, unless --keep-token"
	if c.keepToken {
		kept = "--keep-token keeps it from run to run, until local-athena token reset"
		// A reset while this runs takes effect at once.
		go uitoken.Watch(ctx, c.cacheDir, srv.Token, func(tok string, err error) {
			srv.SetToken(tok)
			if err != nil {
				eprintf("\n--keep-token: %v\nThe kept link no longer works. For the rest of this run, use this one:\n  %s\n", err, srv.OpenURL())
				return
			}
			eprintf("\nThe link's token was reset (local-athena token reset): the old link no longer works. The new one:\n  %s\n", srv.OpenURL())
		})
	}
	eprintf("\nlocal-athena is running at %s\nOpen that link (the token after # is what lets the page query; %s); press Ctrl+C to stop.\n", url, kept)
	switch {
	case inContainer:
		// The Docker image listens on every interface inside the container;
		// what is reachable from outside is decided by how the port is published.
		eprintln("(In a container: the URL assumes the port is published as is, e.g. -p 127.0.0.1:8642:8642.)")
	case !isLoopbackHost(c.host):
		if c.keepToken {
			eprintln("warning: listening beyond this machine over plain HTTP; anyone who can see the traffic can take the token from it and query your logs, and with --keep-token it keeps working after a restart")
		} else {
			eprintln("warning: listening beyond this machine over plain HTTP; anyone who can see the traffic can take the token from it and query your logs")
		}
	}
	if teamSetup != nil {
		teamSetup.report()
	}
	switch {
	case metricsMade:
		eprintf("Prometheus metrics at %s/metrics, with this bearer token (a new one each run; keep one with --metrics-token):\n  %s\n", strings.TrimSuffix(srv.URL(), "/"), metricsToken)
	case metricsToken != "":
		eprintf("Prometheus metrics at %s/metrics, with the bearer token from %s.\n", strings.TrimSuffix(srv.URL(), "/"), metricsFrom)
		if tokenFileReadable(strings.TrimSpace(c.metricsToken)) {
			eprintln("warning: other users on this machine can read the metrics token file; run chmod o-r on it")
		}
	}
	if c.ask {
		eprintf("Ask box on: each question goes to Claude (%s) with the tables' column names, types and descriptions; no log data is sent, and the SQL that comes back runs only when you run it.\n", srv.Asker.Model())
		if !ask.HasCredentials(os.Getenv) {
			eprintln("warning: --ask found no Claude API credentials: run `ant auth login`, or set ANTHROPIC_API_KEY, then start local-athena again")
		}
		if base := os.Getenv("ANTHROPIC_BASE_URL"); base != "" {
			// The SDK sends questions and credentials wherever this points.
			u, err := parseURL(base)
			if err != nil || u.Host == "" {
				eprintln("warning: ANTHROPIC_BASE_URL isn't a URL; questions will fail")
			} else {
				eprintf("Questions go to %s://%s (ANTHROPIC_BASE_URL), not api.anthropic.com.\n", u.Scheme, u.Host)
				if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
					eprintln("warning: ANTHROPIC_BASE_URL is plain HTTP: your Claude API credentials cross the network unencrypted")
				}
			}
		}
	}
	origin := strings.TrimSuffix(srv.URL(), "/")
	switch {
	case links.base != "":
		origin = links.base // where those who get the reports open the page
	case c.ssoURL != "":
		origin = originOf(c.ssoURL)
	}
	reports.start(e, saved, origin)
	if c.follow {
		following.Store(true)
		eprintf("Following %s: checking for new logs every %s.\n", srcText, shortDuration(c.followEvery))
		if len(c.alerts) > 0 {
			quiet := "."
			if c.alertQuiet > 0 {
				quiet = fmt.Sprintf("; resolved after %s clear.", shortDuration(c.alertQuiet))
			}
			eprintf("Alerts: %s (a line here when one starts or ends%s)\n", strings.ReplaceAll(c.alerts.String(), ",", ", "), strings.TrimSuffix(quiet, "."))
			if on, _ := e.Security(); len(on) > 0 {
				eprintf("Security watches for: %s\n", strings.Join(on, ", "))
			}
			warnUnwatched(ctx, e, "not watched yet")
			for _, m := range e.MaintenanceStatus(time.Now()) {
				eprintf("Maintenance %s: %s\n", m.Window, maintenanceText(m))
			}
		}
		if len(targets) > 0 {
			eprintf("%s\n", sendingTo(targets, len(c.alerts) > 0, digest != nil))
			if s := links.text(c, inContainer); s != "" {
				eprintln(s)
			}
		}
		if reports != nil {
			eprintln(reports.text())
			if s := reports.plainMail(enc != nil); s != "" {
				eprintln(s)
			}
		}
		if digest != nil {
			eprintf("Daily digest at %s, next on %s.\n", digest, digest.next(time.Now()).Format("Mon 2 Jan 15:04 MST"))
			go runDigests(ctx, *digest, time.Minute, time.Now, func(from, to time.Time) {
				sendDigest(ctx, e, notifier, reports, links, from, to, notifySource)
			})
		}
		for _, qu := range queueOrder {
			qu.q.Wake, qu.q.ListEvery = e.Wake, max(15*time.Minute, c.followEvery)
			qu.q.Logf = func(f string, a ...any) { eprintf(f+"\n", a...) }
			eprintf("Reading the queue %s for new logs in %s, as they land (and listing them every %s all the same).\n",
				qu.q.URL(), strings.Join(qu.sources, ", "), shortDuration(qu.q.ListEvery))
		}
		go e.Follow(ctx, c.followEvery, followReport(e.Stats(), keep))
		for _, qu := range queueOrder {
			go qu.q.Run(ctx)
		}
	} else if queued := queuedSources(specs); queued != "" {
		eprintf("%s: the queue is read with --follow only, and left as it is.\n", queued)
	}
	if !c.noBrowser {
		defer openBrowser(url, c.cacheDir)()
	}
	return srv.Serve(ctx)
}

// queueUse is an SQS queue some sources name, and the credentials it is
// read with: theirs.
type queueUse struct {
	q             *s3sync.Queue
	profile, role string
	sources       []string
}

// queuedSources lists the sources that name a queue.
func queuedSources(specs []sourceSpec) string {
	var q []string
	for _, sp := range specs {
		if sp.Queue != "" {
			q = append(q, sp.Source)
		}
	}
	return strings.Join(q, ", ")
}

// listFlag collects a flag given more than once.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("give a value")
	}
	*l = append(*l, v)
	return nil
}

// exportFlags are the export command's own flags.
func (c *cli) exportFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.exportTo, "to", "", "`folder` to write to: a folder per table goes in it (made if missing)")
	fs.BoolVar(&c.overwrite, "overwrite", false, "replace tables exported to --to before (only folders of day=… Parquet files are replaced)")
	fs.StringVar(&c.compression, "compression", "snappy", "Parquet compression: "+strings.Join(engine.ExportCodecs, ", ")+" (snappy is what every reader takes)")
	fs.StringVar(&c.tablesOnly, "tables", "", "only these `tables`, comma-separated (default: every log table)")
}

// costPrices are --alb-price and the other price flags, nil for none.
func (c cli) costPrices() (*engine.CostPrices, error) {
	if c.albPrice == "" && c.nlbPrice == "" && c.elbPrice == "" && c.cfPrice == "" && c.apigwPrice == "" &&
		c.wafPrice == "" && c.logsPrice == "" && c.lambdaPrice == "" &&
		c.tgwPrice == "" && c.latticePrice == "" && c.netfwPrice == "" && c.resolverPrice == "" && c.natPrice == "" {
		return nil, nil
	}
	p := &engine.CostPrices{}
	var err error
	if c.albPrice != "" {
		if p.ALB, err = engine.ParseALBPrice(c.albPrice); err != nil {
			return nil, err
		}
	}
	if c.nlbPrice != "" {
		if p.NLB, err = engine.ParseNLBPrice(c.nlbPrice); err != nil {
			return nil, err
		}
	}
	if c.elbPrice != "" {
		if p.ELB, err = engine.ParseELBPrice(c.elbPrice); err != nil {
			return nil, err
		}
	}
	if c.cfPrice != "" {
		if p.CloudFront, err = engine.ParseCloudFrontPrice(c.cfPrice); err != nil {
			return nil, err
		}
	}
	if c.apigwPrice != "" {
		if p.APIGW, err = engine.ParseAPIGWPrice(c.apigwPrice); err != nil {
			return nil, err
		}
	}
	if c.wafPrice != "" {
		if p.WAF, err = engine.ParseWAFPrice(c.wafPrice); err != nil {
			return nil, err
		}
	}
	if c.logsPrice != "" {
		if p.Logs, err = engine.ParseLogsPrice(c.logsPrice); err != nil {
			return nil, err
		}
	}
	if c.lambdaPrice != "" {
		if p.Lambda, err = engine.ParseLambdaPrice(c.lambdaPrice); err != nil {
			return nil, err
		}
	}
	if c.natPrice != "" {
		if p.NAT, err = engine.ParseNATPrice(c.natPrice); err != nil {
			return nil, err
		}
	}
	if c.tgwPrice != "" {
		if p.TGW, err = engine.ParseTGWPrice(c.tgwPrice); err != nil {
			return nil, err
		}
	}
	if c.latticePrice != "" {
		if p.Lattice, err = engine.ParseLatticePrice(c.latticePrice); err != nil {
			return nil, err
		}
	}
	if c.netfwPrice != "" {
		if p.Netfw, err = engine.ParseNetfwPrice(c.netfwPrice); err != nil {
			return nil, err
		}
	}
	if c.resolverPrice != "" {
		if p.Resolver, err = engine.ParseResolverPrice(c.resolverPrice); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// checkRedactAndCost checks --redact and --athena-price.
func checkRedactAndCost(c cli) error {
	if c.redact && c.execute == "" && !c.repl && !c.export && !c.report && !c.trace && !c.opened && !c.compare && !c.digestNow && !c.findings {
		return errors.New("--redact is for -e, --repl, export, report, digest, findings, trace, opened and compare: in the web UI, reports, downloads and links have a Redacted choice of their own")
	}
	if !(c.athenaPrice > 0 && c.athenaPrice <= 1000) {
		return errors.New("--athena-price: dollars a TB scanned, more than 0 and at most 1000")
	}
	if c.rtSampling < 0 || c.rtSampling > 100 {
		return errors.New("--realtime-sampling: the percent of requests the real-time logs sample, 1 to 100")
	}
	return nil
}

func checkExport(c cli) error {
	switch {
	case strings.TrimSpace(c.exportTo) == "":
		return errors.New("say where the Parquet files go: --to DIR")
	case strings.Contains(c.exportTo, "://"):
		return errors.New("--to is a folder on this machine; upload it afterwards (say, with aws s3 sync)")
	case !slices.Contains(engine.ExportCodecs, strings.ToLower(strings.TrimSpace(c.compression))):
		return fmt.Errorf("--compression must be one of %s", strings.Join(engine.ExportCodecs, ", "))
	case c.follow || c.execute != "" || c.repl:
		return errors.New("export writes the files once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("export doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	}
	return nil
}

func checkSuggest(c cli) error {
	switch {
	case c.follow || c.execute != "" || c.repl:
		return errors.New("routes writes the draft once and exits: leave out --follow, -e and --repl")
	case len(c.alerts) > 0 || len(c.slos) > 0 || len(c.notify) > 0 || c.digest != "":
		return errors.New("routes doesn't watch anything: leave out --alert, --slo, --notify and --digest")
	}
	return nil
}

// runSuggest writes the drafted routes file to w, and what it is to stderr.
func runSuggest(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	var tables []string
	for _, t := range strings.Split(c.tablesOnly, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tables = append(tables, t)
		}
	}
	d, err := e.SuggestRoutes(ctx, tables)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, d.Text); err != nil {
		return err
	}
	st := d.Stats
	msg := fmt.Sprintf("%s from %s distinct paths", plural(len(d.Suggestions), "route"), humanInt(int64(st.Paths)))
	if st.Covered > 0 {
		msg += fmt.Sprintf(" (%s already covered by --routes)", humanInt(int64(st.Covered)))
	}
	if st.Skipped > 0 {
		msg += fmt.Sprintf("; %s skipped, being too long or holding characters a route can't", plural(st.Skipped, "path"))
	}
	eprintln(msg + ".")
	if term.IsTerminal(int(os.Stdout.Fd())) && len(d.Suggestions) > 0 {
		eprintln("Save it to a file (local-athena routes ... > routes.txt), read it through, then run with --routes routes.txt.")
	}
	return nil
}

// runExport writes the tables and lists what it wrote.
func runExport(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	var tables []string
	for _, t := range strings.Split(c.tablesOnly, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tables = append(tables, t)
		}
	}
	started := time.Now()
	got, err := e.ExportParquet(ctx, engine.ExportOptions{
		Dir: c.exportTo, Tables: tables, Compression: c.compression, Overwrite: c.overwrite, Redact: c.redact,
		Progress: func(table string, rows int64) {
			eprintf("Writing %s (%s rows)…\n", table, humanInt(rows))
		},
	})
	if err != nil {
		return err
	}
	// Names on the left, figures lined up on the right, then the folder.
	cells := make([][]string, len(got))
	width := make([]int, 5)
	var notes []string
	for i, x := range got {
		cells[i] = []string{termsafe.Line(x.Table), humanInt(x.Rows) + " rows", plural(x.Days, "day"), plural(x.Files, "file"), s3sync.HumanBytes(x.Bytes)}
		for j, v := range cells[i] {
			width[j] = max(width[j], utf8.RuneCountInString(v))
		}
		if x.DDLNote != "" {
			notes = append(notes, fmt.Sprintf("No Athena CREATE TABLE for %s: %s.", x.Table, x.DDLNote))
		}
	}
	for i, x := range got {
		fmt.Fprintf(w, "%-*s", width[0], cells[i][0])
		for j := 1; j < len(cells[i]); j++ {
			fmt.Fprintf(w, "  %*s", width[j], cells[i][j])
		}
		fmt.Fprintf(w, "  %s\n", termsafe.Line(x.Dir))
	}
	for _, n := range notes {
		eprintln(n)
	}
	dir, _ := filepath.Abs(c.exportTo)
	eprintf("Done in %s. For Athena, upload the folder (aws s3 sync %s s3://YOUR-BUCKET/YOUR-PREFIX/)\nand run the <table>.athena.sql next to each table folder, with that location filled in.\n",
		time.Since(started).Round(100*time.Millisecond), dir)
	return nil
}

// humanInt writes n with thousands separators.
func humanInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

const cacheUsage = `Usage:
  local-athena cache                        list each source's cache database, S3 downloads and log groups' events
  local-athena cache prune [--older-than 30d] [--dry-run]
                                            remove what no run has used for that long
  local-athena cache clear <source>... | --all [--dry-run] [--yes]
                                            remove what is cached of a source, or all of it, however lately it was used
  local-athena cache rekey [--to KEY]       change the key of what --encrypt-cache encrypted
  local-athena cache decrypt                turn --encrypt-cache off: put what it encrypted in plain text again

Every run marks the cache of the source it reads as used, and at start
removes what no run has used for --cache-max-age (30 days unless set).
GeoIP databases, dashboard events, saved queries and the REPL history are
never removed.

Flags:
`

// runCache is the cache command.
func runCache(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "clear":
			return runCacheClear(args[1:])
		case "rekey":
			return runCacheRekey(args[1:])
		case "decrypt":
			return runCacheDecrypt(args[1:])
		}
	}
	prune := len(args) > 0 && args[0] == "prune"
	if prune {
		args = args[1:]
	}
	fs := flag.NewFlagSet("local-athena cache", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), cacheUsage)
		printFlags(fs)
	}
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	maxAge := fs.String("cache-max-age", "30d", "what local-athena removes at start, as the main command takes it")
	olderThan := fs.String("older-than", "", "with prune: remove what no run has used for this long (default: --cache-max-age, or 30d if that is off)")
	dryRun := fs.Bool("dry-run", false, "with prune: list what would go, and remove nothing")
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected %q", pos[0])
	}
	auto, err := parseCacheAge(*maxAge)
	if err != nil {
		return fmt.Errorf("--cache-max-age: %w", err)
	}
	if err := useCacheDir(*cacheDir, false); err != nil {
		return err
	}
	if !prune {
		if *olderThan != "" || *dryRun {
			return errors.New("--older-than and --dry-run go with local-athena cache prune")
		}
		return listCache(os.Stdout, *cacheDir, auto, time.Now())
	}
	age := auto
	if *olderThan != "" {
		if age, err = parseAge(strings.ToLower(strings.TrimSpace(*olderThan))); err != nil {
			return fmt.Errorf("--older-than: %w", err)
		}
		if age < cache.MinAge {
			return fmt.Errorf("--older-than: at least %s; a running local-athena marks its cache as used every %d minutes", humanDuration(cache.MinAge), int(cache.KeepEvery/time.Minute))
		}
	} else if age == 0 {
		age = 30 * 24 * time.Hour
	}
	gone, err := cache.Prune(*cacheDir, cache.PruneOptions{OlderThan: age, DryRun: *dryRun})
	if err != nil && len(gone) == 0 {
		return err
	}
	var bytes int64
	for _, g := range gone {
		fmt.Printf("%-10s  %9s  %s\n", g.Kind, s3sync.HumanBytes(g.Bytes), termsafe.Line(g.Name))
		bytes += g.Bytes
	}
	verb := "Removed"
	if *dryRun {
		verb = "Would remove"
	}
	if len(gone) == 0 {
		eprintf("Nothing in the cache has gone unused for %s.\n", humanDuration(age))
	} else {
		eprintf("%s %s (%s) that no run used in %s.\n", verb, entries(len(gone)), s3sync.HumanBytes(bytes), humanDuration(age))
	}
	return err
}

// listCache prints what is cached, most recently used first.
func listCache(w io.Writer, cacheDir string, auto time.Duration, now time.Time) error {
	list, err := cache.List(cacheDir)
	if err != nil {
		return err
	}
	abs, _ := filepath.Abs(cacheDir)
	fmt.Fprintf(w, "Cache folder: %s\n\n", termsafe.Line(abs))
	if len(list) == 0 {
		fmt.Fprintln(w, "Nothing cached yet.")
		return nil
	}
	var total int64
	for _, en := range list {
		note := ""
		if auto > 0 && now.Sub(en.LastUsed) >= auto {
			note = "  (goes at the next start)"
		}
		fmt.Fprintf(w, "%-16s  %9s  %-10s  %s%s\n", usedAgo(en.LastUsed, now), s3sync.HumanBytes(en.Bytes), en.Kind, termsafe.Line(en.Name), note)
		total += en.Bytes
	}
	fmt.Fprintf(w, "\n%s in %s.", s3sync.HumanBytes(total), entries(len(list)))
	if auto > 0 {
		fmt.Fprintf(w, " What no run uses for %s is removed when local-athena starts (--cache-max-age).\n", humanDuration(auto))
	} else {
		fmt.Fprintln(w, " Nothing is removed by itself (--cache-max-age off); local-athena cache prune does it.")
	}
	return nil
}

func entries(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return strconv.Itoa(n) + " entries"
}

// usedAgo says when something was last used, roughly.
func usedAgo(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Hour:
		return "in the last hour"
	case d < 24*time.Hour:
		return plural(int(d/time.Hour), "hour") + " ago"
	case d < 48*time.Hour:
		return "yesterday"
	}
	return plural(int(d/(24*time.Hour)), "day") + " ago"
}

// parseCacheAge reads --cache-max-age: 0 for off.
func parseCacheAge(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "off" || s == "0" || s == "" {
		return 0, nil
	}
	d, err := parseAge(s)
	if err != nil {
		return 0, err
	}
	if d < cache.MinAge {
		return 0, fmt.Errorf("at least %s, or off", humanDuration(cache.MinAge))
	}
	return d, nil
}

// keepSpec is --keep: an age, a size, or both (whichever keeps less).
type keepSpec struct {
	Age   time.Duration
	Bytes int64
}

func (k keepSpec) on() bool { return k.Age > 0 || k.Bytes > 0 }

// String says what is kept: "14 days", "at most 20 GB", or both.
func (k keepSpec) String() string {
	var parts []string
	if k.Age > 0 {
		parts = append(parts, humanDuration(k.Age))
	}
	if k.Bytes > 0 {
		parts = append(parts, "at most "+humanSize(k.Bytes))
	}
	return strings.Join(parts, ", ")
}

const (
	minKeepBytes = 100 << 20 // below this, the cache file's own room is much of it
	maxKeepBytes = 1 << 50
)

// parseKeep reads --keep: an age of an hour or more, a size of 100MB or
// more, both with a comma between them, or off.
func parseKeep(s string) (keepSpec, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "off" || s == "0" || s == "" {
		return keepSpec{}, nil
	}
	var k keepSpec
	parts := strings.Split(s, ",")
	if len(parts) > 2 {
		return keepSpec{}, fmt.Errorf("%q: an age, a size, or one of each, as 14d,20GB", s)
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasSuffix(p, "b") {
			n, err := parseSize(p)
			switch {
			case err != nil:
				return keepSpec{}, err
			case k.Bytes > 0:
				return keepSpec{}, errors.New("one size, not two")
			case n < minKeepBytes:
				return keepSpec{}, fmt.Errorf("%q: at least 100MB, as the cache file's own room is a few MB", p)
			}
			k.Bytes = n
			continue
		}
		d, err := parseAge(p)
		switch {
		case err != nil:
			return keepSpec{}, fmt.Errorf("%q is not an age such as 14d or 36h, or a size such as 20GB", p)
		case k.Age > 0:
			return keepSpec{}, errors.New("one age, not two")
		case d < time.Hour:
			return keepSpec{}, errors.New("at least 1h, or off")
		}
		k.Age = d
	}
	return k, nil
}

// parseSize reads a size such as 20GB, 1.5TB or 500 MiB. KB, MB, GB and
// TB count in 1024s, as du -h and local-athena's own messages do, and are
// the same as KiB, MiB, GiB and TiB.
func parseSize(s string) (int64, error) {
	bad := fmt.Errorf("%q is not a size such as 20GB or 500MB", s)
	num, unit := s, ""
	for i, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			num, unit = s[:i], strings.TrimSpace(s[i:])
			break
		}
	}
	mult := map[string]float64{"kb": 1 << 10, "kib": 1 << 10, "mb": 1 << 20, "mib": 1 << 20, "gb": 1 << 30, "gib": 1 << 30, "tb": 1 << 40, "tib": 1 << 40}[unit]
	n, err := strconv.ParseFloat(num, 64)
	if mult == 0 || err != nil || n < 0 || strings.Count(num, ".") > 1 {
		return 0, bad
	}
	b := n * mult
	if b > maxKeepBytes {
		return 0, fmt.Errorf("%q: at most 1024TB", s)
	}
	return int64(b), nil
}

// checkKeepPreview: --keep-preview previews a --keep, in a run of its own.
func checkKeepPreview(c cli, keep keepSpec) error {
	switch {
	case !c.keepPreview:
		return nil
	case !keep.on():
		return errors.New("--keep-preview shows what a --keep would delete: give one too, as --keep 14d, --keep 20GB or --keep 14d,20GB")
	case c.command():
		return errors.New("--keep-preview is a run of its own: leave it out with check, backtest, export, routes, replay, cost, report, compare and digest")
	case c.follow || c.execute != "" || c.repl || c.digest != "" || c.teamAddr != "" || c.ask:
		return errors.New("--keep-preview reports and stops: leave out --follow, --digest, -e, --repl, --team and --ask")
	case c.rebuild:
		return errors.New("--keep-preview reads the cache as it is: leave out --rebuild")
	}
	return nil
}

// reportKeepPreview writes what a --keep would cut and delete.
func reportKeepPreview(w io.Writer, p *engine.KeepPreview, keep keepSpec, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	minute := func(ts string) string {
		if len(ts) > 16 {
			ts = ts[:16]
		}
		return ts
	}
	fmt.Fprintf(w, "--keep %s, previewed (nothing was deleted):\n", keep)
	switch {
	case p.Rows == 0:
		fmt.Fprintln(w, "  There are no logs here to cut.")
	case p.Cut == "":
		line := "  It would cut nothing: every log here is within it"
		if p.SizeNow > 0 {
			line += fmt.Sprintf(" (about %s of %s)", humanSize(p.SizeNow), humanSize(p.Bytes))
		}
		fmt.Fprintln(w, line+".")
	default:
		by := "the age"
		if p.By == "size" {
			by = "the size"
		}
		line := fmt.Sprintf("  It would keep the logs from %s UTC on (%s cuts there", minute(p.Cut), by)
		if p.AgeCut != "" && p.By == "size" {
			line += fmt.Sprintf("; %s alone would cut at %s", humanDuration(keep.Age), minute(p.AgeCut))
		}
		if p.SizeCut != "" && p.By == "age" {
			line += fmt.Sprintf("; %s alone would cut at %s", humanSize(keep.Bytes), minute(p.SizeCut))
		}
		fmt.Fprintf(w, "%s), counted back from the newest log, %s UTC.\n", line, minute(p.Newest))
		if p.Drop == 0 && p.Copies == 0 {
			fmt.Fprintln(w, "  None of the logs here is older: it would delete nothing.")
			break
		}
		width := 0
		for _, t := range p.Tables {
			width = max(width, len(t.Table))
		}
		for _, t := range p.Tables {
			line := fmt.Sprintf("  %-*s  %s of %s rows would go", width, t.Table, commas(int(t.Drop)), commas(int(t.Rows)))
			if t.Drop > 0 && t.Oldest != "" {
				line += "; oldest now " + minute(t.Oldest)
			}
			fmt.Fprintln(w, line)
		}
		if len(p.Tables) > 1 {
			fmt.Fprintf(w, "  In all, %s of %s rows would go.\n", commas(int(p.Drop)), commas(int(p.Rows)))
		}
		switch {
		case p.Copies > 0:
			fmt.Fprintf(w, "  %s (%s) from before %s would be deleted, and not downloaded again.\n", plural(p.Copies, "S3 download"), humanSize(p.CopyBytes), p.From)
		case p.Mirrors:
			fmt.Fprintf(w, "  No S3 downloads are from before %s: none would be deleted.\n", p.From)
		}
	}
	if p.SizeNow > 0 && p.Cut != "" {
		fmt.Fprintf(w, "  About %s of the %s the logs take now would be kept.\n", humanSize(p.SizeKept), humanSize(p.SizeNow))
	}
	if p.Over {
		fmt.Fprintf(w, "  The newest hour alone takes more than %s; it would be kept all the same.\n", humanSize(p.Bytes))
	}
	switch {
	case p.KeptFrom != "" && p.Cut != "" && p.Cut < p.KeptFrom:
		// The same layout, so the strings sort as the times do.
		fmt.Fprintf(w, "  An earlier --keep cut these logs at %s UTC; this one would import again what it cut that is still in your folders, and download again what it deleted.\n", minute(p.KeptFrom))
	case p.KeptFrom != "":
		fmt.Fprintf(w, "  An earlier --keep cut these logs at %s UTC: what it cut is not counted.\n", minute(p.KeptFrom))
	}
	fmt.Fprintln(w, "  Files in your own folders are never deleted; their old rows only leave the cache.")
	return nil
}

// humanSize is HumanBytes, without the .0 of a whole number.
func humanSize(n int64) string {
	h := s3sync.HumanBytes(n)
	if strings.Contains(h, ".0 ") {
		h = strings.Replace(h, ".0 ", " ", 1)
	}
	return h
}

// keptLine says what --keep did on a load, or "" if it did nothing.
func keptLine(st engine.LoadStats, keep keepSpec) string {
	if st.KeptFrom == "" {
		if keep.Bytes > 0 && st.KeptBytes > 0 {
			return fmt.Sprintf("Keeping %s (--keep): all of the logs fit, about %s", keep, humanSize(st.KeptBytes))
		}
		return ""
	}
	from := strings.TrimSuffix(st.KeptFrom, ":00")
	var did []string
	if st.RowsDropped > 0 {
		did = append(did, humanInt(st.RowsDropped)+" older rows dropped")
	}
	if st.CopiesDeleted > 0 {
		did = append(did, fmt.Sprintf("%s deleted (%s)", plural(st.CopiesDeleted, "older S3 download"), s3sync.HumanBytes(st.CopyBytesDeleted)))
	}
	line := fmt.Sprintf("Keeping %s (--keep): logs from %s UTC on", keep, from)
	if keep.Bytes > 0 && st.KeptBytes > 0 {
		line += ", about " + humanSize(st.KeptBytes)
	}
	if len(did) > 0 {
		line += "; " + strings.Join(did, ", ")
	}
	if st.KeepOver {
		line += fmt.Sprintf("; the newest hour alone takes more than %s, and is kept", humanSize(keep.Bytes))
	}
	return line
}

// parseAge reads an age such as 30d, 36h or 1h30m.
func parseAge(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 || days > 3650 {
			return 0, fmt.Errorf("%q is not an age such as 30d or 12h", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q is not an age such as 30d or 12h", s)
	}
	return d, nil
}

// humanDuration writes d in days when it is whole days, else as Go does.
func humanDuration(d time.Duration) string {
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		return plural(int(d/(24*time.Hour)), "day")
	}
	if d%time.Hour == 0 {
		return plural(int(d/time.Hour), "hour")
	}
	return d.String()
}

// pruneCache removes what has not been used for maxAge, keeping this run's
// own cache, and says what went. It never stops the run.
func pruneCache(cacheDir string, maxAge time.Duration, db string, keepDirs []string) {
	gone, err := cache.Prune(cacheDir, cache.PruneOptions{OlderThan: maxAge, Keep: append([]string{db}, keepDirs...)})
	if len(gone) > 0 {
		var names []string
		var bytes int64
		for _, g := range gone {
			names = append(names, g.Name)
			bytes += g.Bytes
		}
		eprintf("Cache: removed what no run used in %s (%s): %s. --cache-max-age changes this.\n",
			humanDuration(maxAge), s3sync.HumanBytes(bytes), strings.Join(names, ", "))
	}
	if err != nil {
		eprintf("Cache cleanup: %v\n", err)
	}
}

// openAllowlist reads the --allowlist file: nil when it is off.
func (c *cli) openAllowlist(o allowlist.Options, enc *encryption) (*allowlist.File, error) {
	path, abs, err := allowlistPath(c.allowlist)
	if err != nil || abs == "" {
		return nil, err
	}
	if o.Seal, err = enc.settings(abs, allowlist.DefaultPath(), c.cacheDir, allowPurpose); err != nil {
		return nil, err
	}
	f, err := allowlist.Open(abs, o)
	if err != nil {
		return nil, settingsProblem("--allowlist", "leave nobody out", abs, err)
	}
	c.encryptSettings(f, "allowlist", enc)
	l, _ := f.Current()
	switch {
	case !l.Empty():
		n := fmt.Sprintf("%d entries", len(l.Entries))
		if len(l.Entries) == 1 {
			n = "1 entry"
		}
		eprintf("Allowlist: %s of known-good clients from %s, left out of the suspicious clients and the blocklist\n", n, abs)
	case path != allowlist.DefaultPath():
		eprintf("Allowlist: %s is empty or not there yet; the dashboard's Mark as known good adds to it\n", abs)
	}
	return f, nil
}

// openHide reads the --hide-paths file: nil when hiding is off.
func (c *cli) openHide(rs *routes.Set, enc *encryption) (*hidepaths.File, error) {
	if strings.TrimSpace(c.hidePaths) == "" && c.hideGiven {
		return nil, errors.New("--hide-paths: name the file, or off")
	}
	mounted := os.Getenv("LOCAL_ATHENA_CONTAINER") != ""
	path, abs, def, err := hidePath(c.hidePaths, c.cacheDir, mounted)
	if err != nil || abs == "" {
		return nil, err
	}
	if c.hideGiven {
		if _, err := os.Stat(abs); errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("--hide-paths %s: there is no such file, so nothing would be hidden; make it, with a pattern such as /patients/* on each line", path)
		}
	}
	seal, err := enc.settings(abs, def, c.cacheDir, hidePurpose)
	if err != nil {
		return nil, err
	}
	f, err := hidepaths.OpenSealed(abs, rs, mounted, seal)
	if err != nil {
		return nil, settingsProblem("--hide-paths", "hide nothing", abs, err)
	}
	c.encryptSettings(f, "hide-paths", enc)
	r := f.Rules()
	switch {
	case r.Active() && r.Strict:
		eprintf("Hiding every path that --routes doesn't name, and what %s, from %s\n", matchWhat(r.Len()), abs)
	case r.Active():
		eprintf("Hiding what %s, from %s\n", matchWhat(r.Len()), abs)
	case path != def:
		eprintf("Hiding nothing: %s is empty or not there yet\n", abs)
	}
	if r.Addresses() {
		eprintln("IP addresses read as labels (ip-…), so whois, AbuseIPDB, countries and networks, crawler, cloud and known-bad lists, the blocklist, and the allowlist's addresses can't be used on them.")
	}
	return f, nil
}

// matchWhat is "2 patterns match".
func matchWhat(n int) string {
	if n == 1 {
		return "1 pattern matches"
	}
	return plural(n, "pattern") + " match"
}

// notifyTargets reads the --notify webhooks, and refuses them where no alert
// would ever be sent.
func notifyTargets(c cli, getenv func(string) string) ([]notify.Target, error) {
	if len(c.notify) == 0 {
		return nil, nil
	}
	switch {
	case c.check:
		return nil, errors.New("--notify is for --follow: check reports on stdout and in its exit code, so a script decides what to send")
	case c.backtest:
		return nil, errors.New("--notify is for --follow: backtest only reports what would have been sent")
	case c.digestNow:
		return nil, errDigestSends
	case len(c.alerts) == 0 && len(c.slos) == 0 && c.digest == "":
		return nil, errors.New("--notify sends alerts: give the rules with --alert or --slo (and --follow), or ask for a daily summary with --digest")
	}
	var out []notify.Target
	digests := false
	for _, spec := range c.notify {
		t, err := notify.Parse(spec, getenv)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		digests = digests || t.Kind.TakesDigest()
	}
	if c.digest != "" && !digests {
		return nil, errors.New("--digest: PagerDuty and Opsgenie take alerts only (a summary isn't an incident); add a Slack, Teams, email or JSON destination for it")
	}
	return out, nil
}

// sendingTo says where alerts and the digest go, for the terminal.
func sendingTo(targets []notify.Target, alerts, digest bool) string {
	var all, alertsOnly []string
	for _, t := range targets {
		if digest && !t.Kind.TakesDigest() {
			alertsOnly = append(alertsOnly, t.Label)
			continue
		}
		all = append(all, t.Label)
	}
	what := "alerts"
	switch {
	case digest && !alerts:
		what = "the daily digest"
	case digest:
		what = "alerts and the daily digest"
	}
	out := fmt.Sprintf("Sending %s to %s", what, strings.Join(all, ", "))
	if len(alertsOnly) > 0 && alerts {
		out += "; alerts only to " + strings.Join(alertsOnly, ", ")
	}
	return out + "."
}

// alertMessage is an alert change as a notification.
func alertMessage(a engine.AlertChange, source string, now time.Time) notify.Message {
	m := notify.Message{State: "resolved", Rule: a.Rule, Table: a.Table, Value: a.Value, Detail: a.Detail,
		Text: a.Message, Since: a.Started, Lasted: a.Lasted, Peak: a.Peak, Causes: a.Causes, At: now, Source: source}
	if a.Firing {
		m.State = "firing"
	}
	return m
}

// causeLines is what is behind an alert, for the terminal: a line each,
// under the alert's own.
func causeLines(causes []string) string {
	var b strings.Builder
	for _, c := range causes {
		b.WriteString("\n         " + c)
	}
	return b.String()
}

// runNotifyTest sends a test message to each destination given, or to the
// one LOCAL_ATHENA_NOTIFY names, and says which got there.
func runNotifyTest(args []string) error {
	fs := flag.NewFlagSet("local-athena notify-test", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: local-athena notify-test <destination>...

Sends a test message to each destination, as --notify would send an alert:
a webhook URL (slack:, teams:, discord: or json: in front to pick the format),
pagerduty:KEY, opsgenie:KEY, or email:ADDRESS, and env:NAME in place of
the URL or key. With none given, uses LOCAL_ATHENA_NOTIFY.

PagerDuty gets a change event, which shows on the service and pages no
one. Opsgenie gets a P5 alert, closed again a few seconds later.
`)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		if v := os.Getenv(envPrefix + "NOTIFY"); v != "" {
			pos = notify.Split(v)
		}
	}
	if len(pos) == 0 {
		fs.Usage()
		return errors.New("give a destination: a webhook URL, pagerduty:KEY, opsgenie:KEY or email:ADDRESS, or env:NAME for a URL or key in an environment variable")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := 0
	for _, spec := range pos {
		t, err := notify.Parse(spec, os.Getenv)
		if err != nil {
			return err
		}
		m := notify.Message{Rule: "test", Text: "local-athena can post here: a test of --notify", At: time.Now()}
		if err := notify.Test(ctx, t, m, notify.Options{UserAgent: "local-athena/" + version}); err != nil {
			failed++
			eprintf("%s: %v\n", t.Label, err)
			continue
		}
		switch t.Kind {
		case notify.PagerDuty:
			eprintf("%s: sent a change event (it shows on the service's page, and pages no one)\n", t.Label)
		case notify.Opsgenie:
			eprintf("%s: sent a P5 alert, \"local-athena test of --notify\", and closed it\n", t.Label)
		default:
			eprintf("%s: sent\n", t.Label)
		}
	}
	if failed > 0 {
		return codeError{1, nil}
	}
	return nil
}

// sloFlags collects --slo objectives, from repeated flags or a comma list.
type sloFlags []engine.SLO

func (s *sloFlags) String() string {
	var out []string
	for _, o := range *s {
		out = append(out, o.Text)
	}
	return strings.Join(out, ",")
}

func (s *sloFlags) Set(v string) error {
	for _, part := range splitRules(v) {
		if strings.TrimSpace(part) == "" {
			continue
		}
		o, err := engine.ParseSLO(part)
		if err != nil {
			return err
		}
		*s = append(*s, o)
	}
	return nil
}

// splitRules splits a comma list of rules or objectives. A comma in quotes
// is part of a name: cloudwatch group="a,b" errors>5%.
func splitRules(v string) []string {
	quoted := false
	return strings.FieldsFunc(v, func(r rune) bool {
		quoted = quoted != (r == '"')
		return r == ',' && !quoted
	})
}

func days(d float64) string {
	if d == 1 {
		return "1 day"
	}
	return strconv.FormatFloat(d, 'f', -1, 64) + " days"
}

// budgetText says how an objective stands: "99.95% good of 5790 requests;
// 48% of the error budget left (3.2 days of logs)".
func budgetText(st engine.SLOStatus) string {
	if st.Good == nil || st.BudgetLeft == nil {
		return "no " + st.Unit + " to judge"
	}
	s := fmt.Sprintf("%s good of %d %s; ", pct(*st.Good), st.Requests, st.Unit)
	switch left := *st.BudgetLeft; {
	case left >= 1:
		s += fmt.Sprintf("%.0f%% of the error budget left", math.Floor(left))
	case left > 0:
		s += "under 1% of the error budget left"
	default:
		s += fmt.Sprintf("error budget spent (%.0f%% of it used)", 100-left)
	}
	if covered := st.CoveredSeconds / 86400; covered < st.PeriodDays*0.99 {
		s += fmt.Sprintf(", from %.1f days of logs", covered)
	}
	if st.State != "ok" && st.State != "exhausted" {
		s += "; " + st.State
	}
	return s
}

// pct writes a share of good requests with enough digits to tell 99.9 from
// 99.95.
func pct(v float64) string {
	switch {
	case v >= 99.99 && v < 100:
		return strconv.FormatFloat(math.Floor(v*1000)/1000, 'f', 3, 64) + "%"
	case v >= 99:
		return strconv.FormatFloat(math.Floor(v*100)/100, 'f', 2, 64) + "%"
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + "%"
}

// alertFlags collects --alert rules, from repeated flags or a comma list.
type alertFlags []engine.AlertRule

func (a *alertFlags) String() string {
	var s []string
	for _, r := range *a {
		s = append(s, r.Text)
	}
	return strings.Join(s, ",")
}

func (a *alertFlags) Set(v string) error {
	for _, part := range splitRules(v) {
		if strings.TrimSpace(part) == "" {
			continue
		}
		r, err := engine.ParseAlertRule(part)
		if err != nil {
			return err
		}
		*a = append(*a, r)
	}
	return nil
}

// maintFlags collects --maintenance windows, from repeated flags or a
// comma list.
type maintFlags []engine.Maintenance

func (m *maintFlags) String() string {
	var s []string
	for _, w := range *m {
		s = append(s, w.Text)
	}
	return strings.Join(s, ",")
}

func (m *maintFlags) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		w, err := engine.ParseMaintenance(part)
		if err != nil {
			return err
		}
		*m = append(*m, w)
	}
	return nil
}

// maintenanceText says when a maintenance window is: now, until when, or
// next.
func maintenanceText(m engine.MaintenanceStatus) string {
	end, _ := time.Parse(time.RFC3339, m.End)
	start, _ := time.Parse(time.RFC3339, m.Start)
	switch {
	case m.Active:
		return "on now, alerts silenced until " + end.Local().Format("Mon 2 Jan 15:04 MST")
	case m.Start != "":
		return "next " + start.Local().Format("Mon 2 Jan 15:04") + " to " + end.Local().Format("15:04 MST")
	}
	return "over"
}

// checkFollow refuses --follow where it could not do anything.
func checkFollow(c cli, dates engine.DateRange, now time.Time) error {
	switch {
	case c.execute != "" || c.repl:
		return errors.New("--follow is for the web UI; leave it out with -e and --repl")
	case len(c.alerts) > 0 && !c.follow:
		return errors.New("--alert needs --follow: alerts are checked each time new logs are looked for")
	case c.digest != "" && !c.follow:
		return errors.New("--digest needs --follow: the digest sums up the logs as they come in")
	case len(c.notify) > 0 && !c.follow:
		return errors.New("--notify needs --follow: alerts are checked each time new logs are looked for")
	case c.digest != "" && len(c.notify) == 0:
		return errors.New("--digest sends the summary somewhere: give a Slack, Teams, email or JSON destination with --notify")
	case c.followEvery < 10*time.Second:
		return fmt.Errorf("--follow-every %s is too often: give 10s or more", c.followEvery)
	case c.alertQuiet < 0 || c.alertQuiet > 24*time.Hour:
		return fmt.Errorf("--alert-quiet %s: give 0 to 24h", c.alertQuiet)
	case !dates.Until.IsZero() && dates.Until.Before(now.UTC().Truncate(24*time.Hour)):
		return errors.New("--follow looks for new logs, but --until ends before today")
	}
	return nil
}

// recentDates narrows a date range to today and yesterday (UTC), for the
// S3 listing of a --follow check.
func recentDates(d engine.DateRange, now time.Time) engine.DateRange {
	since := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	if d.Since.Before(since) {
		d.Since = since
	}
	return d
}

// followReport prints what each --follow check found: new files, and a
// failure once (not every minute while it lasts), then when it is over.
func followReport(last engine.LoadStats, keep keepSpec) func(engine.LoadStats, error) {
	var failing string
	problem, left := last.HideProblem, last.DownloadsLeft != ""
	// What the terminal calls new logs: more or fewer rows or files, or a
	// newer entry. The generation also moves for event markers, which aren't.
	logs := func(st engine.LoadStats) string { return fmt.Sprint(st.Rows, st.FilesTotal, st.MaxTime) }
	seen := logs(last)
	return func(st engine.LoadStats, err error) {
		at := time.Now().Format("15:04:05")
		if err != nil {
			if err.Error() != failing {
				eprintf("%s checking for new logs failed (trying again later): %v\n", at, err)
			}
			failing = err.Error()
			return
		}
		if failing != "" {
			eprintf("%s checking for new logs works again\n", at)
			failing = ""
		}
		if st.HideProblem != problem {
			if problem = st.HideProblem; problem != "" {
				eprintf("%s warning: hiding: %s\n", at, problem)
			} else {
				eprintf("%s what to hide is read again\n", at)
			}
		}
		if now := st.DownloadsLeft != ""; now != left {
			if left = now; left {
				eprintf("%s warning: %s\n", at, downloadsLeft(st))
			} else {
				eprintf("%s the downloaded files that still had what is hidden are deleted\n", at)
			}
		}
		if st.Rebuilt == engine.HideRebuilt {
			eprintf("%s read the logs again: %s\n", at, st.Rebuilt)
		}
		if st.RowsDropped > 0 || st.CopiesDeleted > 0 {
			eprintf("%s %s\n", at, keptLine(st, keep))
		}
		if logs(st) == seen {
			return // nothing new (--lazy maps every file on each check)
		}
		seen = logs(st)
		eprintf("%s new logs: %d rows from %s in all\n", at, st.Rows, plural(st.FilesTotal, "file"))
	}
}

// shortDuration writes 1m for 1m0s and 1h for 1h0m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// printFlags prints fs's flags as PrintDefaults does, with two dashes
// before each name longer than a letter, as the README writes them (Go's
// flag package takes one dash or two alike; its help shows one).
func printFlags(fs *flag.FlagSet) {
	var b strings.Builder
	out := fs.Output()
	fs.SetOutput(&b)
	fs.PrintDefaults()
	fs.SetOutput(out)
	for _, line := range strings.SplitAfter(b.String(), "\n") {
		// A flag's line starts "  -name"; its description goes on lines
		// starting "    \t", or after a tab for a one-letter flag.
		if len(line) > 4 && strings.HasPrefix(line, "  -") && !strings.ContainsRune(" \t\n", rune(line[4])) {
			line = "  --" + line[3:]
		}
		fmt.Fprint(out, line)
	}
}

// parseRollups reads --rollups as engine.Options.RollupRows.
func parseRollups(s string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "auto", "":
		return 0, nil
	case "on":
		return 1, nil
	case "off":
		return -1, nil
	}
	return 0, fmt.Errorf("--rollups %q: give auto, on or off", s)
}

// checkTeam checks the team flags: --team is for the web UI, a
// certificate comes with its key, and single sign-on is for --team.
func checkTeam(c cli) error {
	sso := c.ssoIssuer != "" || c.ssoClientID != "" || c.ssoClientSecret != "" || c.ssoURL != ""
	if c.teamAddr == "" {
		if c.teamCert != "" || c.teamKey != "" {
			return errors.New("--team-cert and --team-key are for --team")
		}
		if c.teamURL != "" {
			return errors.New("--team-url is where the team address (--team) is reached: give --team too")
		}
		if sso && !(c.command() || c.execute != "" || c.repl) {
			return errors.New("--sso-issuer and the other --sso flags are for --team: single sign-on is how teammates reach the team address")
		}
		return nil
	}
	if c.teamURL != "" && !browserAddress(c.teamURL) {
		return errors.New("--team-url: give the team address as browsers reach it, such as https://athena.example.com:8643/, with nothing after it")
	}
	if sso {
		if c.ssoIssuer == "" || c.ssoClientID == "" {
			return errors.New("single sign-on needs --sso-issuer and --sso-client-id (and --sso-client-secret, for most providers): see the README's Single sign-on")
		}
		if c.ssoURL != "" && !browserAddress(c.ssoURL) {
			return errors.New("--sso-url: give the team address as browsers reach it, such as https://athena.example.com:8643/, with nothing after it")
		}
		if c.ssoClaim != "" && !claimName.MatchString(c.ssoClaim) {
			return errors.New("--sso-verified-claim: give the name of a claim, such as email_verified or xms_edov")
		}
	}
	if c.command() || c.execute != "" || c.repl {
		return errors.New("--team shares the web UI: leave it out with check, backtest, export, routes, replay, cost, report, trace, opened, compare, digest, -e and --repl")
	}
	if (c.teamCert == "") != (c.teamKey == "") {
		return errors.New("--team-cert and --team-key go together: the certificate and its key")
	}
	return nil
}

// browserAddress is whether v is an https:// address with nothing after its
// host and port, and nothing in those that could end a link in a message.
func browserAddress(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && linkHost.MatchString(u.Host) &&
		u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/")
}

// teamAddress is where browsers reach the team address, https://host:port/,
// as --team-url or else --sso-url says; "" to go by this computer's own.
func teamAddress(c cli) string {
	for _, v := range []string{c.teamURL, c.ssoURL} {
		if v != "" && browserAddress(v) {
			u, _ := url.Parse(v)
			return "https://" + strings.ToLower(u.Host) + "/"
		}
	}
	return ""
}

// checkAsk refuses --ask where there is no web UI to ask from.
func checkAsk(c cli) error {
	if c.ask && (c.command() || c.execute != "" || c.repl) {
		return errors.New("--ask is for the web UI's Ask box: leave it out with check, backtest, export, routes, replay, cost, report, trace, opened, compare, digest, -e and --repl")
	}
	return nil
}

// parseURL is url.Parse, for where a variable named url hides the package.
func parseURL(s string) (*url.URL, error) { return url.Parse(s) }

func isLoopbackHost(h string) bool {
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

var safeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// defaultDBPath gives each source its own cache file.
func defaultDBPath(cacheDir string, srcs ...string) string {
	return filepath.Join(cacheDir, "db", sourcesKey(srcs)+".duckdb")
}

// sourceIdentity is what tells sources apart: a local path made absolute,
// the S3 URI, or the log groups as cwlogs writes them (once open, a
// cloudwatch: source's identity is its Client's: account, region and
// groups).
func sourceIdentity(src string) string {
	if cwlogs.IsCloudWatch(src) {
		if spec, err := cwlogs.ParseSpec(src); err == nil {
			return spec.String()
		}
		return src
	}
	if !s3sync.IsS3(src) {
		if abs, err := filepath.Abs(src); err == nil {
			return abs
		}
	}
	return src
}

// sourcesKey names a set of sources' files under --cache-dir: the one
// source's key, or the first's name, how many more, and a hash of the set.
// Their order does not matter.
func sourcesKey(srcs []string) string {
	if len(srcs) == 1 {
		return sourceKey(srcs[0])
	}
	ids := make([]string, len(srcs))
	for i, s := range srcs {
		ids[i] = sourceIdentity(s)
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
	first := sourceKey(ids[0])
	first = first[:strings.LastIndex(first, "-")]
	return fmt.Sprintf("%s-and-%d-more-%s", first, len(ids)-1, hex.EncodeToString(sum[:])[:10])
}

// sourceKey names a source's files under --cache-dir: a readable part of its
// path and a hash of the whole.
func sourceKey(src string) string {
	key := src
	if !s3sync.IsS3(src) && !cwlogs.IsCloudWatch(src) {
		if abs, err := filepath.Abs(src); err == nil {
			key = abs
		}
	}
	sum := sha256.Sum256([]byte(key))
	base := filepath.Base(strings.TrimRight(strings.TrimPrefix(key, "s3://"), "/"))
	if cwlogs.IsCloudWatch(key) {
		// The group's name, or the prefix: cloudwatch://account/region//aws/lambda/checkout.
		base = path.Base(strings.TrimRight(strings.TrimPrefix(key, cwlogs.Scheme), "/"))
	}
	base = strings.Trim(safeName.ReplaceAllString(base, "-"), "-")
	if base == "" || base == "." {
		base = "logs"
		if cwlogs.IsCloudWatch(key) {
			base = "cloudwatch" // cloudwatch:*, every group
		}
	}
	if len(base) > 40 {
		base = base[:40]
	}
	return base + "-" + hex.EncodeToString(sum[:])[:10]
}

var relDays = regexp.MustCompile(`^(\d+)d$`)

func parseDay(s string, now time.Time) (time.Time, error) {
	if m := relDays.FindStringSubmatch(s); m != nil {
		var n int
		fmt.Sscan(m[1], &n)
		today := now.UTC().Truncate(24 * time.Hour)
		return today.AddDate(0, 0, -(n - 1)), nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return t, fmt.Errorf("bad date %q: use YYYY-MM-DD or Nd (last N days)", s)
	}
	return t, nil
}

func parseDates(since, until string, now time.Time) (engine.DateRange, error) {
	var r engine.DateRange
	var err error
	if since != "" {
		if r.Since, err = parseDay(since, now); err != nil {
			return r, err
		}
	}
	if until != "" {
		if r.Until, err = parseDay(until, now); err != nil {
			return r, err
		}
	}
	if !r.Since.IsZero() && !r.Until.IsZero() && r.Until.Before(r.Since) {
		return r, errors.New("--until is before --since")
	}
	return r, nil
}

func syncProgress(tty bool) func(s3sync.Progress) {
	var last time.Time
	return func(p s3sync.Progress) {
		if !tty || time.Since(last) < 150*time.Millisecond {
			return
		}
		last = time.Now()
		if p.Listing {
			fmt.Fprintf(os.Stderr, "\r\033[KListing… %d log files found", p.Listed)
		} else if p.ToDownload > 0 {
			fmt.Fprintf(os.Stderr, "\r\033[KDownloading %d/%d files (%s / %s)", p.Downloaded, p.ToDownload,
				s3sync.HumanBytes(p.BytesDownloaded), s3sync.HumanBytes(p.BytesToDownload))
			if p.Downloaded == p.ToDownload {
				fmt.Fprintln(os.Stderr)
			}
		} else {
			fmt.Fprint(os.Stderr, "\r\033[K")
		}
	}
}

func loadProgress(tty bool) func(engine.LoadProgress) {
	started := time.Now()
	return func(p engine.LoadProgress) {
		if p.FilesTotal == 0 {
			return
		}
		pct := 100.0
		if p.BytesTotal > 0 {
			pct = 100 * float64(p.BytesDone) / float64(p.BytesTotal)
		}
		msg := fmt.Sprintf("Parsed %d/%d files (%s / %s, %.0f%%)", p.FilesDone, p.FilesTotal,
			s3sync.HumanBytes(p.BytesDone), s3sync.HumanBytes(p.BytesTotal), pct)
		if p.FilesDone > 0 && p.FilesDone < p.FilesTotal {
			el := time.Since(started)
			left := time.Duration(float64(el) / float64(p.BytesDone+1) * float64(p.BytesTotal-p.BytesDone))
			msg += fmt.Sprintf(", about %s left", left.Round(time.Second))
		}
		if tty {
			fmt.Fprintf(os.Stderr, "\r\033[K%s", msg)
			if p.FilesDone == p.FilesTotal {
				fmt.Fprintln(os.Stderr)
			}
		} else if p.FilesDone == p.FilesTotal || p.FilesDone == 0 {
			eprintln(msg)
		}
	}
}

// copyLine says that this run works beside another, and on what.
func copyLine(c *engine.CacheCopy) string {
	const open = "Another local-athena has this cache open, "
	switch c.Fresh {
	case "--rebuild":
		return open + "so this one rebuilds one of its own, removed at the end: the other's stays as it is."
	case "":
		return fmt.Sprintf(open+"so this one reads a copy of it (%s), removed at the end.", s3sync.HumanBytes(c.Bytes))
	}
	return fmt.Sprintf(open+"and this one can't use a copy of it (%s): it reads the logs again, into a cache of its own, removed at the end.", c.Fresh)
}

func printStats(st engine.LoadStats, o engine.Options, copied bool) {
	if st.Rebuilt != "" {
		eprintf("Rebuilt the cache: %s.\n", st.Rebuilt)
	}
	eprintf("%d rows from %d files", st.Rows, st.FilesTotal)
	if !o.Lazy && o.DBPath != "" {
		eprintf(" (%d new", st.FilesLoadedNow)
		switch {
		case st.FilesRemoved > 0 && (o.Keep > 0 || o.KeepBytes > 0):
			eprintf(", %d gone or older than --keep", st.FilesRemoved)
		case st.FilesRemoved > 0:
			eprintf(", %d gone", st.FilesRemoved)
		}
		eprint(")")
	}
	if st.MinTime != nil {
		eprintf(", %v to %v UTC", st.MinTime, st.MaxTime)
	}
	eprintf(" in %.1fs\n", st.Seconds)
	if st.HideProblem != "" {
		eprintf("warning: hiding: %s\n", st.HideProblem)
	}
	if line := keptLine(st, keepSpec{o.Keep, o.KeepBytes}); line != "" {
		eprintln(line)
	}
	if len(st.Tables) > 1 {
		w := 16
		for _, t := range st.Tables {
			w = max(w, len(t.Table))
		}
		for _, t := range st.Tables {
			eprintf("  %-*s %10d rows from %s (%s)\n", w, t.Table, t.Rows, plural(t.Files, "file"), t.Title)
		}
	}
	if len(st.RollupsBuilt) > 0 {
		eprintf("Summed %s by the minute, and by the hour per path and target, in %.1fs: the dashboard reads these summaries for ranges over 3 hours.\n",
			strings.Join(st.RollupsBuilt, ", "), st.RollupSeconds)
	}
	for _, t := range st.Tables {
		switch {
		case t.UnparsedRows >= engine.MaxUnparsedKept && !o.Lazy:
			eprintf("note: at least %s did not parse as %s entries; table %s keeps the first %s\n",
				plural(int(t.UnparsedRows), "line"), t.Title, t.ErrorsTable, humanInt(engine.MaxUnparsedKept))
		case t.UnparsedRows > 0:
			eprintf("note: %s did not parse as %s entries; see table %s\n", plural(int(t.UnparsedRows), "line"), t.Title, t.ErrorsTable)
		}
		if t.UnparsedRows > 0 && t.Format == logformat.CloudFrontRealtime.Name {
			// A line has only the fields its configuration takes, and no
			// header says which.
			if logformat.CloudFrontRealtimeFields() == "" {
				eprintln("  A real-time log configuration that doesn't take every field writes shorter lines: name its fields with --cloudfront-realtime-fields, as aws cloudfront get-realtime-log-config lists them.")
			} else {
				eprintln("  Their number of fields isn't what --cloudfront-realtime-fields names: check it against aws cloudfront get-realtime-log-config.")
			}
		}
	}
	if st.FilesUnknown > 0 {
		eprintf("note: left out %s in no log format local-athena knows, such as %s (--log-format reads them as one; --web-log-format gives a web server's own layout)\n",
			plural(st.FilesUnknown, "file"), st.Unknown[0])
	}
	if st.FilesSkipped > 0 {
		eprintf("warning: skipped %d unreadable files (they are retried on the next start):\n", st.FilesSkipped)
		for i, f := range st.Skipped {
			if i == 5 {
				break
			}
			eprintf("  %s: %s\n", f.Path, f.Reason)
		}
		if st.FilesSkipped > 5 {
			eprintf("  ...and %d more\n", st.FilesSkipped-5)
		}
	}
	if o.DBPath != "" && !copied {
		eprintf("Cache: %s\n", o.DBPath)
	}
}

// openBrowser opens url, which carries the token, in the default browser.
// A command line can be read by every user of the machine (ps), so on
// macOS and Linux the browser is given a file that only this user can
// read, which sends it on to url, as Jupyter does. Browsers in a snap or a
// flatpak cannot read that file, so they get url itself. The returned
// function removes the file.
// eprintf, eprintln and eprint write to stderr with nothing a terminal
// would act on: messages carry file names, S3 keys, and error text from
// DuckDB and remote servers, all of which may hold escape sequences.
func eprintf(format string, a ...any) {
	fmt.Fprint(os.Stderr, termsafe.Text(fmt.Sprintf(format, a...)))
}

func eprintln(a ...any) { fmt.Fprint(os.Stderr, termsafe.Text(fmt.Sprintln(a...))) }

func eprint(a ...any) { fmt.Fprint(os.Stderr, termsafe.Text(fmt.Sprint(a...))) }

func openBrowser(url, privateDir string) func() {
	target, cleanup := url, func() {}
	if runtime.GOOS != "windows" && !sandboxedBrowser() {
		if f, err := redirectFile(url, privateDir); err == nil {
			target, cleanup = f, func() { os.Remove(f) }
		}
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "windows":
		// Other users cannot read a process's command line on Windows.
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	if err := cmd.Start(); err == nil {
		go cmd.Wait()
	}
	return cleanup
}

// redirectFile writes a page that sends the browser on to url, readable by
// this user only.
func redirectFile(url, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "open-*.html") // 0600
	if err != nil {
		return "", err
	}
	u := html.EscapeString(url)
	_, err = fmt.Fprintf(f, `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s">
<title>local-athena</title></head>
<body><p><a href="%s">Open local-athena</a></p></body></html>
`, u, u)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// sandboxedBrowser reports whether the default browser on Linux is a snap
// or a flatpak, which cannot open files in hidden folders such as ~/.cache.
func sandboxedBrowser() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	out, err := exec.Command("xdg-settings", "get", "default-web-browser").Output()
	if err != nil {
		return false
	}
	name := strings.TrimSpace(string(out))
	if name == "" || strings.ContainsAny(name, "/\\") {
		return false
	}
	dirs := []string{"/var/lib/snapd/desktop/applications", "/var/lib/flatpak/exports/share/applications"}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".local/share/flatpak/exports/share/applications"))
	}
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, name)); err == nil {
			return true
		}
	}
	return false
}

func runSample(args []string) error {
	fs := flag.NewFlagSet("local-athena sample", flag.ContinueOnError)
	days := fs.Int("days", 3, "days of logs")
	rows := fs.Int("rows", 10000, "log lines (of each format)")
	seed := fs.Int64("seed", 7, "random seed")
	format := fs.String("log-format", "alb", "kind of log: "+strings.Join(sample.Formats, ", ")+", or all")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: local-athena sample <folder> [--days N] [--rows N] [--log-format alb|...|all]\n\nWrites synthetic AWS logs laid out the way S3 stores them, with an incident on the last day.")
		printFlags(fs)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return errors.New("give the folder to write to")
	}
	files, err := sample.Write(pos[0], sample.Options{Days: *days, Rows: *rows, Seed: *seed, Format: *format, Scanners: true})
	if err != nil {
		return err
	}
	eprintf("Wrote %d files to %s\nTry: local-athena %s\n", len(files), pos[0], pos[0])
	return nil
}

// openGeoIP opens the GeoIP databases named by --geoip, or the downloaded
// ones under the cache folder when there are any. It returns nil, nil when
// there are none to use.
func openGeoIP(flagValue, cacheDir string) (*geoip.DB, error) {
	var paths []string
	switch v := strings.TrimSpace(flagValue); strings.ToLower(v) {
	case "off", "none", "false":
		return nil, nil
	case "":
		dir := filepath.Join(cacheDir, "geoip")
		if found, _ := filepath.Glob(filepath.Join(dir, "*.mmdb")); len(found) == 0 {
			return nil, nil
		}
		paths = []string{dir}
	default:
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				paths = append(paths, p)
			}
		}
	}
	db, err := geoip.Open(paths...)
	if err != nil {
		return nil, fmt.Errorf("--geoip: %w", err)
	}
	var names []string
	for _, f := range db.Files() {
		names = append(names, f.Name+" ("+f.Built.Format("2006-01-02")+")")
	}
	eprintf("GeoIP: %s\n", strings.Join(names, ", "))
	if a := db.Attribution(); a != "" {
		eprintln("      ", a)
	}
	return db, nil
}

const geoipUsage = `Usage: local-athena geoip download [--cache-dir DIR]

Downloads the free DB-IP Lite country and ASN databases (refreshed
monthly) into --cache-dir/geoip, where local-athena finds them by itself.
Run it again to update them.

Only the database files are downloaded; your logs and their IP addresses
never leave this machine. The data is DB-IP's, under CC BY 4.0
(https://db-ip.com): credit them if you publish what you find with it.

To use other .mmdb files (MaxMind GeoLite2, IPinfo Lite), pass them with
--geoip instead.

Flags:
`

func runGeoIP(args []string) error {
	fs := flag.NewFlagSet("local-athena geoip", flag.ContinueOnError)
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), geoipUsage)
		printFlags(fs)
	}
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "download" {
		fs.Usage()
		return errors.New("the geoip command takes one action: download")
	}
	if err := useCacheDir(*cacheDir, true); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dir := filepath.Join(*cacheDir, "geoip")
	eprintf("Downloading DB-IP Lite databases into %s\n", dir)
	logf := func(f string, a ...any) { eprintf(f, a...) }
	if _, err := geoip.Download(ctx, geoip.NewClient(), geoip.DBIPBase, dir, time.Now(), logf); err != nil {
		return err
	}
	eprintf("Done. %s\nlocal-athena now looks client addresses up in them: try geo_country(client_ip) in SQL.\n", geoip.Attribution)
	return nil
}

// abuseIPDBKey is the API key --abuseipdb-key names, or "". Errors never
// repeat it: it may have been given where a file's name was expected.
func (c cli) abuseIPDBKey(getenv func(string) string) (string, error) {
	if strings.TrimSpace(c.abuseKey) == "" {
		return "", nil
	}
	return readAbuseIPDBKey(c.abuseKey, getenv)
}

// abuseIPDBClient asks AbuseIPDB, and reports to it; nil without a key. With
// an encrypted cache, what it learns isn't kept, as with whois.
func (c cli) abuseIPDBClient(key string, encrypted bool) *abuseipdb.Client {
	if key == "" {
		return nil
	}
	dir := abuseipdb.DefaultDir(c.cacheDir)
	if encrypted {
		dir = ""
	}
	return abuseipdb.New(abuseipdb.Options{Key: key, Dir: dir, UserAgent: "local-athena/" + version})
}

func readAbuseIPDBKey(spec string, getenv func(string) string) (string, error) {
	k, err := secretFrom("--abuseipdb-key", spec, "API key", getenv)
	if err != nil {
		return "", err
	}
	if err := abuseipdb.CheckKey(k); err != nil {
		return "", fmt.Errorf("--abuseipdb-key: %w", err)
	}
	return k, nil
}

// abuseIPDBEvery is how old AbuseIPDB's list gets before a start with a
// key fetches it again: under a day, so a restart at the same time each
// morning always does.
const abuseIPDBEvery = 20 * time.Hour

// refreshAbuseIPDB downloads AbuseIPDB's list if there is none under the
// cache folder, or it is abuseIPDBEvery old. A failure is said, and stops nothing:
// the copy there is used, if there is one.
func refreshAbuseIPDB(ctx context.Context, client *http.Client, cacheDir, key string) {
	sources, err := ipranges.SourcesFor([]string{ipranges.AbuseIPDB}, true)
	if err != nil {
		return
	}
	dir := filepath.Join(cacheDir, "ipranges")
	fi, err := os.Stat(filepath.Join(dir, sources[0].File()))
	if err == nil && time.Since(fi.ModTime()) < abuseIPDBEvery {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	why := ""
	said := func(f string, a ...any) { why += fmt.Sprintf(f, a...) }
	if _, derr := ipranges.Download(ctx, client, sources, dir, key, said); derr != nil {
		eprintf("AbuseIPDB's list wasn't downloaded: %s\n", termsafe.Line(strings.TrimPrefix(strings.TrimSpace(why), ipranges.AbuseIPDB+": ")))
		if err == nil {
			eprintf("       the copy from %s is used\n", fi.ModTime().Format(time.DateOnly))
		}
	}
}

// openIPRanges loads the IP range lists from --ipranges, or the downloaded
// ones under the cache folder when there are any. It returns nil, nil when
// there are none to use.
func openIPRanges(flagValue, cacheDir string) (*ipranges.Set, error) {
	dir := strings.TrimSpace(flagValue)
	switch strings.ToLower(dir) {
	case "off", "none", "false":
		return nil, nil
	case "":
		dir = filepath.Join(cacheDir, "ipranges")
		if _, err := os.Stat(dir); err != nil {
			return nil, nil
		}
	}
	set, err := ipranges.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("--ipranges: %w", err)
	}
	if set == nil {
		if flagValue != "" {
			return nil, fmt.Errorf("--ipranges: no lists in %s: run local-athena ipranges download", dir)
		}
		return nil, nil
	}
	var names, stale, staleNames []string
	oldest := time.Time{}
	for _, l := range set.Lists() {
		names = append(names, l.Name)
		switch l.Kind {
		case ipranges.KindBad, ipranges.KindTor:
			// These change by the hour: a week-old copy misses much of
			// what is on them now, and still names addresses taken off.
			g, name := "known-bad", "known-bad"
			switch {
			case l.Kind == ipranges.KindTor:
				g, name = "tor", "Tor exit"
			case l.Name == ipranges.AbuseIPDB:
				g, name = ipranges.AbuseIPDB, "AbuseIPDB"
			}
			if time.Since(l.Fetched) > staleLists && !slices.Contains(stale, g) {
				stale = append(stale, g)
				staleNames = append(staleNames, name)
			}
		default:
			if !l.Built.IsZero() && (oldest.IsZero() || l.Built.Before(oldest)) {
				oldest = l.Built
			}
		}
	}
	eprintf("IP ranges: %s\n", strings.Join(names, ", "))
	if !oldest.IsZero() && time.Since(oldest) > 30*24*time.Hour {
		eprintf("       some are over a month old: run local-athena ipranges download to refresh them\n")
	}
	if len(stale) > 0 {
		eprintf("       the %s lists were fetched over a week ago, and they change by the hour: run local-athena ipranges download %s\n",
			strings.Join(staleNames, " and "), strings.Join(stale, " "))
	}
	return set, nil
}

// staleLists: how old a downloaded known-bad or Tor list may get before
// a run says to fetch it again.
const staleLists = 7 * 24 * time.Hour

const whoisUsage = `Usage: local-athena whois [--cache-dir DIR] <ip>...

Says who holds each address, as its internet registry (ARIN, RIPE NCC,
APNIC, LACNIC or AFRINIC) has it over RDAP: the network's name and range,
the organization, the country and where to send abuse reports.

Each address is sent to the registry IANA's list names for it, over
HTTPS, and nowhere else; private, shared and reserved addresses are never
sent. Answers are kept for a day in --cache-dir/whois.
`

// runWhois is the whois command.
func runWhois(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("local-athena whois", flag.ContinueOnError)
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), whoisUsage)
		printFlags(fs)
	}
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 || len(pos) > whois.PerMinute {
		fs.Usage()
		return fmt.Errorf("give from 1 to %d addresses", whois.PerMinute)
	}
	var addrs []netip.Addr
	for _, p := range pos {
		a, err := whois.ParseIP(p)
		if err != nil {
			return fmt.Errorf("%s: %w", termsafe.Line(p), err)
		}
		addrs = append(addrs, a)
	}
	if err := useCacheDir(*cacheDir, true); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := whois.New(whois.Options{Dir: whois.DefaultDir(*cacheDir), UserAgent: "local-athena/" + version})
	failed := 0
	for i, a := range addrs {
		if i > 0 {
			fmt.Fprintln(out)
		}
		r, err := c.Lookup(ctx, a)
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s: %s\n", a, termsafe.Line(err.Error()))
			continue
		}
		writeWhois(out, r)
	}
	if failed > 0 {
		return fmt.Errorf("%s not looked up", plural(failed, "address"))
	}
	return nil
}

// writeWhois writes a lookup's answer, a field a line, each made safe for
// a terminal (a registry's text is anyone's).
func writeWhois(out io.Writer, r whois.Result) {
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(out, "  %-12s %s\n", k, termsafe.Line(v))
		}
	}
	fmt.Fprintln(out, termsafe.Line(r.IP))
	line("network", strings.TrimSpace(r.Network+" "+paren(r.Handle)))
	line("range", r.Range)
	line("prefixes", r.CIDR)
	line("type", r.Type)
	line("org", r.Org)
	line("country", r.Country)
	line("abuse", strings.Join(r.Abuse, ", "))
	line("registered", r.Registered)
	line("changed", r.Changed)
	from := "from " + r.Registry + " at " + r.Fetched.Format("2006-01-02 15:04 UTC")
	if r.Cached {
		from += " (kept)"
	}
	line("source", from)
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return "(" + s + ")"
}

const iprangesUsage = `Usage: local-athena ipranges download [--cache-dir DIR] [LISTS]...

Downloads lists of IP addresses into --cache-dir/ipranges, where
local-athena finds them by itself. LISTS are any of:

  crawlers   the ranges Google, Bing, Apple and OpenAI publish for their
             crawlers: a client that says it is Googlebot (or bingbot,
             Applebot, GPTBot, …) from an address its company doesn't
             list is a suspicious client. SQL: ip_crawler(ip) and
             fake_bot(user_agent, ip).
  clouds     AWS's and Google Cloud's ranges: clients show which cloud
             and region they are in (AWS EC2 us-east-1). SQL: ip_cloud(ip).
  known-bad  Spamhaus DROP (networks hijacked or run by criminals) and
             abuse.ch Feodo Tracker (botnet control servers online now):
             a client on one is a suspicious client, and the dashboard
             can show only them. SQL: ip_known_bad(ip).
  abuseipdb  the addresses AbuseIPDB's members reported most for attacks,
             each with its score (0 to 100). It takes an API key of yours,
             which --abuseipdb-key names; a free one gets the 10,000 with
             the highest score. A client on it is a suspicious client.
             SQL: ip_known_bad(ip).
  tor        the Tor Project's list of Tor exit addresses: clients are
             labelled, and the dashboard can show only them, but being a
             Tor exit alone doesn't make a client suspicious. SQL:
             is_tor(ip).
  all        every list above (AbuseIPDB's if there is a key).

With none named it fetches crawlers and clouds, and AbuseIPDB's when
--abuseipdb-key is given. Only the lists are
downloaded: your logs and their IP addresses never leave this machine,
and looking addresses up in the lists happens here. The known-bad and Tor
lists change by the hour: fetch them again daily, from cron, say (a list
fetched less than an hour ago, or 5 minutes for Feodo Tracker, is kept,
as its publisher asks; AbuseIPDB's for 5 hours, as a free key may fetch it
5 times a day).

Flags:
`

func runIPRanges(args []string) error {
	fs := flag.NewFlagSet("local-athena ipranges", flag.ContinueOnError)
	cacheDir := fs.String("cache-dir", defaultCacheDir(), "the cache folder local-athena runs with")
	abuseKey := fs.String("abuseipdb-key", "", "where your AbuseIPDB API `key` comes from: env:NAME or a file holding it (never the key itself, which ps would show)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), iprangesUsage)
		printFlags(fs)
	}
	if err := flagsFromEnv(fs, os.Getenv); err != nil {
		return err
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 || pos[0] != "download" {
		fs.Usage()
		return errors.New("the ipranges command takes one action: download")
	}
	key := ""
	if strings.TrimSpace(*abuseKey) != "" {
		if key, err = readAbuseIPDBKey(*abuseKey, os.Getenv); err != nil {
			return err
		}
	}
	groups := pos[1:]
	if len(groups) == 0 {
		groups = ipranges.DefaultGroups
		if key != "" {
			groups = append(slices.Clone(groups), ipranges.AbuseIPDB)
		}
	}
	sources, err := ipranges.SourcesFor(groups, key != "")
	if err != nil {
		return err
	}
	if key == "" && slices.ContainsFunc(sources, ipranges.Source.NeedsKey) {
		return fmt.Errorf("AbuseIPDB's list takes an API key: give --abuseipdb-key env:NAME, or a file that holds it (a free one does: %s)", abuseipdb.Site)
	}
	if err := useCacheDir(*cacheDir, true); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dir := filepath.Join(*cacheDir, "ipranges")
	eprintf("Downloading %s lists into %s\n", strings.Join(groups, ", "), dir)
	logf := func(f string, a ...any) { eprintf(f, a...) }
	files, err := ipranges.Download(ctx, ipranges.NewClient(), sources, dir, key, logf)
	if err != nil {
		if len(files) == 0 {
			return err
		}
		eprintf("%v; the others are saved.\n", err)
	}
	kinds := map[string]bool{}
	for _, f := range files {
		for _, src := range sources {
			if filepath.Base(f) == src.File() {
				kinds[src.Kind] = true
			}
		}
	}
	eprintf("Done. %s\n", strings.Join(listsDone(kinds), "\n"))
	return nil
}

// listsDone says what each kind of list downloaded lets local-athena do.
func listsDone(kinds map[string]bool) []string {
	var out []string
	switch {
	case kinds[ipranges.KindCrawler] && kinds[ipranges.KindCloud]:
		out = append(out, "local-athena now spots fake crawlers and labels cloud addresses: try fake_bot(user_agent, client_ip) in SQL.")
	case kinds[ipranges.KindCrawler]:
		out = append(out, "local-athena now spots fake crawlers: try fake_bot(user_agent, client_ip) in SQL.")
	case kinds[ipranges.KindCloud]:
		out = append(out, "local-athena now labels cloud addresses: try ip_cloud(client_ip) in SQL.")
	}
	if kinds[ipranges.KindBad] {
		out = append(out, "Clients on the known-bad lists are now suspicious clients: try ip_known_bad(client_ip) in SQL.")
	}
	if kinds[ipranges.KindTor] {
		out = append(out, "Tor exits are now labelled: try is_tor(client_ip) in SQL.")
	}
	if kinds[ipranges.KindBad] || kinds[ipranges.KindTor] {
		out = append(out, "These lists change by the hour: fetch them again daily.")
	}
	return out
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// checkCheck vets the flags of the check command.
func checkCheck(c cli) error {
	switch {
	case len(c.alerts) == 0 && len(c.slos) == 0:
		return errors.New("check needs a rule: --alert '5xx>1%', say, or an objective: --slo 'availability=99.9%' (repeat them or separate with commas)")
	case c.follow || c.execute != "" || c.repl || c.digest != "":
		return errors.New("check runs once and exits: leave out --follow, --digest, -e and --repl")
	}
	return nil
}

func checkBacktest(c cli) error {
	switch {
	case len(c.alerts) == 0 && len(c.slos) == 0:
		return errors.New("backtest needs a rule: --alert '5xx>1%', say, or an objective: --slo 'availability=99.9%' (repeat them or separate with commas)")
	case c.follow || c.execute != "" || c.repl || c.digest != "":
		return errors.New("backtest replays the logs once and exits: leave out --follow, --digest, -e and --repl")
	case c.alertQuiet < 0 || c.alertQuiet > 24*time.Hour:
		return fmt.Errorf("--alert-quiet %s: give 0 to 24h", c.alertQuiet)
	}
	return nil
}

// runBacktest replays the rules over the logs and reports on w.
func runBacktest(ctx context.Context, w io.Writer, e *engine.Engine, c cli) error {
	res, err := e.Backtest(ctx, e.Rules(), engine.BacktestOptions{})
	if err != nil {
		return codeError{2, err}
	}
	warnUnwatched(ctx, e, "not tested")
	return reportBacktest(w, res, e.AlertQuiet(), c.format == "json")
}

// warnUnwatched names the rules that no table loaded is watched by, on
// stderr, so a rule for logs that aren't there doesn't pass for a quiet one,
// and those for a load balancer, function or other part the logs don't have.
// It says first which rules the security setting can't turn on, and why.
func warnUnwatched(ctx context.Context, e *engine.Engine, what string) {
	_, left := e.Security()
	for _, s := range left {
		eprintf("Security leaves out %s\n", s)
	}
	if rules := e.Unwatched(); len(rules) > 0 {
		eprintf("warning: %s, as none of their logs are loaded: %s\n", what, strings.Join(rules, ", "))
	}
	if rules := e.Unmatched(ctx); len(rules) > 0 {
		eprintf("warning: the logs have nothing yet of what these are for (check the name): %s\n", strings.Join(rules, ", "))
	}
}

// backtestListed: how many of a rule's alerts the text report lists, the
// newest; JSON has them all (up to the engine's limit).
const backtestListed = 20

// reportBacktest prints what each rule would have done (or JSON); exit code
// 2 if none could be replayed.
func reportBacktest(w io.Writer, res []engine.Backtest, quiet time.Duration, asJSON bool) error {
	failed := 0
	for _, r := range res {
		if r.Error != "" {
			failed++
		}
	}
	if asJSON {
		b, err := json.MarshalIndent(map[string]any{"quiet_seconds": quiet.Seconds(), "results": res}, "", "  ")
		if err != nil {
			return err
		}
		if _, err := w.Write(append(termsafe.JSON(b), '\n')); err != nil {
			return err
		}
	} else {
		for _, r := range res {
			for _, line := range backtestLines(r) {
				fmt.Fprintln(w, termsafe.Line(line))
			}
		}
		if quiet > 0 {
			fmt.Fprintf(w, "An alert is resolved once clear for %s (--alert-quiet); back sooner, it is the same alert.\n", shortDuration(quiet))
		}
	}
	if len(res) > 0 && failed == len(res) {
		return codeError{2, nil}
	}
	return nil
}

// backtestLines is one rule's report: what it would have done, each time it
// fired (the newest backtestListed), and how it was checked.
func backtestLines(r engine.Backtest) []string {
	head := r.Rule + " on " + r.Table + ": "
	if r.Error != "" {
		return []string{head + "can't test: " + r.Error}
	}
	from, _ := time.Parse(time.RFC3339, r.From)
	to, _ := time.Parse(time.RFC3339, r.To)
	span := to.Sub(from)
	of := " in " + spanText(span) + " of logs"
	var lines []string
	if r.Fired == 0 {
		line := head + "would not have fired" + of
		if r.Worst != "" {
			line += "; at worst " + r.Worst + " (" + clock(r.WorstAt) + ")"
		}
		lines = append(lines, line)
	} else {
		line := head + "would have fired " + times(r.Fired) + of + ", for " + spanText(time.Duration(r.FiringSeconds*float64(time.Second))) + " in all"
		if span > 0 {
			line += fmt.Sprintf(" (%s of the time)", pctText(100*r.FiringSeconds/span.Seconds()))
		}
		if r.Again > 0 {
			line += fmt.Sprintf(", and %s more while firing", times(r.Again))
		}
		if r.Silenced > 0 {
			line += fmt.Sprintf("; %d of them in a --maintenance window, so not sent", r.Silenced)
		}
		lines = append(lines, line)
		eps := r.Episodes
		if len(eps) > backtestListed {
			eps = eps[len(eps)-backtestListed:]
		}
		for _, ep := range eps {
			line := "  " + clockSpan(ep.Start, ep.End) + " (" + spanText(time.Duration(ep.Seconds*float64(time.Second))) + "): " + ep.Value
			if ep.Peak != ep.Value {
				line += "; at worst " + ep.Peak
			}
			if ep.Flaps > 0 {
				line += fmt.Sprintf("; cleared and came back %s", times(ep.Flaps))
			}
			if ep.Silenced != "" {
				line += "; in " + ep.Silenced
			}
			lines = append(lines, line)
		}
		if earlier := len(r.Episodes) - len(eps) + r.More; earlier > 0 {
			lines = append(lines, fmt.Sprintf("  … and %d earlier", earlier))
		}
	}
	how := fmt.Sprintf("  checked %s times, %s", commas(r.Checks), everyText(time.Duration(r.EverySeconds)*time.Second))
	if r.Unknown > 0 && r.Checks > 0 {
		why := r.UnknownWhy
		if why == "" {
			why = "too few requests"
		}
		how += fmt.Sprintf("; %s of checks couldn't judge: %s", pctText(100*float64(r.Unknown)/float64(r.Checks)), why)
	}
	if r.Note != "" {
		how += "; " + r.Note
	}
	return append(lines, how)
}

// everyText is how often a rule was checked: once a minute, once every 15 min.
func everyText(d time.Duration) string {
	switch d {
	case time.Minute:
		return "once a minute"
	case time.Hour:
		return "once an hour"
	}
	return "once every " + spanText(d)
}

// clock is an RFC 3339 time as 2026-12-14 10:05 UTC.
func clock(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

// clockSpan is when an alert fired: 2026-12-14 10:05-10:40 UTC within a
// day, 2026-12-14 23:50 UTC to 2026-12-15 00:20 UTC across one, and
// 2026-12-14 10:05 UTC, still firing at the end, with no end.
func clockSpan(start, end string) string {
	if end == "" {
		return clock(start) + ", still firing at the end"
	}
	a, errA := time.Parse(time.RFC3339, start)
	b, errB := time.Parse(time.RFC3339, end)
	if errA != nil || errB != nil {
		return start + " to " + end
	}
	a, b = a.UTC(), b.UTC()
	if a.Format(time.DateOnly) == b.Format(time.DateOnly) {
		return a.Format("2006-01-02 15:04") + "-" + b.Format("15:04") + " UTC"
	}
	return clock(start) + " to " + clock(end)
}

func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return commas(n) + " times"
}

// spanText is a length of time: 40 s, 12 min, 5.5 h, 2.9 days.
func spanText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Round(time.Minute)/time.Minute))
	case d < 48*time.Hour:
		return strconv.FormatFloat(math.Round(d.Hours()*10)/10, 'f', -1, 64) + " h"
	}
	return strconv.FormatFloat(math.Round(d.Hours()/24*10)/10, 'f', -1, 64) + " days"
}

func pctText(p float64) string {
	switch {
	case p > 0 && p < 0.1:
		return "under 0.1%"
	case p >= 10:
		return fmt.Sprintf("%.0f%%", p)
	}
	return strconv.FormatFloat(math.Round(p*10)/10, 'f', -1, 64) + "%"
}

// commas writes n with thousands separators: 4,180.
func commas(n int) string {
	s := strconv.Itoa(n)
	if n < 0 {
		return "-" + commas(-n)
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// reportCheck prints how each rule stands, a line each (or JSON), then each
// objective's error budget, and ends with exit code 1 if any rule fires. The
// security setting's rules with nothing to tell are one line for each table.
func reportCheck(w io.Writer, alerts []engine.Alert, slos []engine.SLOStatus, asJSON bool) error {
	if len(alerts) == 0 {
		return codeError{2, fmt.Errorf("nothing to check: %w", engine.ErrNoAlertTable)}
	}
	firing := 0
	type result struct {
		Status string `json:"status"` // firing, ok, or unknown (too few requests, or an error)
		engine.Alert
	}
	var out []result
	for _, a := range alerts {
		r := result{Status: "ok", Alert: a}
		switch {
		case a.Error != "":
			r.Status = "unknown"
		case a.Firing && a.Silenced != "":
			// It fires, but a silence or maintenance window holds it back.
			r.Status = "silenced"
		case a.Firing:
			r.Status = "firing"
			firing++
		case a.Value == "":
			r.Status = "unknown"
		}
		out = append(out, r)
	}
	if asJSON {
		v := map[string]any{"firing": firing, "results": out}
		if slos != nil {
			v["slos"] = slos
		}
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		// Means the same JSON, with no C1 or bidi controls left raw.
		if _, err := w.Write(append(termsafe.JSON(b), '\n')); err != nil {
			return err
		}
	} else {
		calm := map[string][]string{} // by table
		var tables []string
		for _, r := range out {
			if r.Security && r.Status == "ok" {
				if calm[r.Table] == nil {
					tables = append(tables, r.Table)
				}
				calm[r.Table] = append(calm[r.Table], r.Rule)
			}
		}
		for _, r := range out {
			if r.Security && r.Status == "ok" && len(calm[r.Table]) > 1 {
				continue
			}
			what := r.Value
			switch {
			case r.Error != "":
				what = "can't check: " + r.Error
			case what == "":
				what = "too few to judge"
			}
			if r.Detail != "" {
				what += " (" + r.Detail + ")"
			}
			if r.Status == "silenced" {
				what += "; " + r.Silenced
			}
			fmt.Fprintln(w, termsafe.Line(fmt.Sprintf("%-7s %s on %s: %s", strings.ToUpper(r.Status), r.Rule, r.Table, what)))
			for _, c := range r.Causes {
				fmt.Fprintln(w, termsafe.Line("        "+c))
			}
		}
		for _, t := range tables {
			if rules := calm[t]; len(rules) > 1 {
				fmt.Fprintln(w, termsafe.Line(fmt.Sprintf("%-7s security on %s: nothing new (%s)", "OK", t, strings.Join(rules, ", "))))
			}
		}
		for _, st := range slos {
			fmt.Fprintln(w, termsafe.Line(fmt.Sprintf("%-7s %s over %s on %s: %s", "BUDGET", st.Name, days(st.PeriodDays), st.Table, budgetText(st))))
		}
	}
	if firing > 0 {
		return codeError{1, nil}
	}
	return nil
}
