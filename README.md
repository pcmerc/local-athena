# local-athena

Query AWS logs with SQL on your own machine: point it at a folder (or an
`s3://` prefix, or CloudWatch Logs log groups) and a SQL editor opens in your
browser. It reads Application,
Network and Classic Load Balancer access logs, CloudFront standard and
real-time logs, S3 server access logs, API Gateway and VPC Lattice access
logs, VPC and Transit Gateway flow logs, AWS WAF, AWS Network Firewall, Route
53 Resolver query logs, CloudTrail logs, [Amazon GuardDuty findings](#amazon-guardduty-findings) and
[AWS Security Hub findings](#aws-security-hub-findings), and
Nginx, Apache, HAProxy, Envoy (and Istio), Traefik and Cloudflare
logs too, and works out which is which by itself. It works like Athena, without the Glue table, partitions or per-query
bill.

```bash
local-athena ./logs
```

Under the hood it's a single Go binary with [DuckDB](https://duckdb.org)
built in. The first run parses every log file into a local cache, so queries take milliseconds. Later runs import only the files that
are new. Paths and messages that may hold patient data or the like can be
[kept out of sight](#hidden-paths) from the start, and it can
[look for what to hide](#finding-what-to-hide).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
  <img src="docs/images/dashboard-light.png" alt="The dashboard for a day of load balancer logs: requests, error rates, response times and clients at the top, an error budget, and charts with the deploys and changes marked on them">
</picture>

## What it looks like

<table>
  <tr>
    <td colspan="2" valign="top">
      <a href="docs/images/map.png"><img src="docs/images/map.png" alt="A map of the world with each country shaded by its requests, five countries outlined as well up on the day before, and the same figures in a table beside it"></a><br>
      <b><a href="#the-map">Where they come from</a></b><br>
      Clients, errors, failed logins or attacks by country, with an outline around what is new or well up. Click a country for its addresses.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/explain.png"><img src="docs/images/explain.png" alt="Explain a spike: one of three targets was failing its health checks and had 72 of the 77 errors"></a><br>
      <b><a href="#explain-a-spike">Explain a spike</a></b><br>
      Drag across a bad stretch of a chart, and it says what stands out: here one failing target had 72 of the 77 errors.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/suspects.png"><img src="docs/images/suspects.png" alt="Suspicious clients: eight addresses, each with a risk score from 15 to 100 and the reasons for it"></a><br>
      <b><a href="#risk-scores-and-repeat-offenders">Suspicious clients</a></b><br>
      Scanners, guessed passwords, record walking and slow bots, each with a risk score and the reasons.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/client.png"><img src="docs/images/client.png" alt="The page of one client: what GuardDuty found, its country on a small map, a timeline across ten logs and its TLS fingerprint"></a><br>
      <b><a href="#everything-about-one-client">Everything about one client</a></b><br>
      One address across every log you have: timeline, fingerprint, findings and requests.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/report.png"><img src="docs/images/report.png" alt="An abuse report about one address, ready to copy, save as a mail or send, with a note for the sender alone above it"></a><br>
      <b><a href="#reporting-a-client-to-its-network">Report it to its network</a></b><br>
      A letter to the network's abuse contact with the evidence. Nothing goes out until you say so.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/trace.png"><img src="docs/images/trace.png" alt="One failed request in the load balancer's log, the WAF's log and the application's own log, where a query timed out"></a><br>
      <b><a href="#following-a-request-into-the-application-logs">Follow one request</a></b><br>
      From the load balancer through the WAF to the line your application logged when it failed.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/findings.png"><img src="docs/images/findings.png" alt="The GuardDuty dashboard: 16 findings, 5 of them high or critical, on a timeline with the deploys and security group changes"></a><br>
      <b><a href="#amazon-guardduty-findings">GuardDuty and Security Hub</a></b><br>
      Findings on a timeline, next to deploys and security group changes from CloudTrail.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/digest.png"><img src="docs/images/digest.png" alt="The digest of one day: requests, errors and their cause, suspicious clients, logins that worked after many failed, and more"></a><br>
      <b><a href="#a-digest-of-any-day">A digest of any day</a></b><br>
      What a day's logs had to say, on one page, or sent to you every morning.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/sql.png"><img src="docs/images/sql.png" alt="The SQL editor with a query for errors per hour and its result as a line chart"></a><br>
      <b><a href="#sql-dialect">SQL when you want it</a></b><br>
      Panels open in the editor as queries, which can take over the dashboard's range and filters. It suggests tables, columns and functions as you type, and results can be charts or CSV files.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/side.png"><img src="docs/images/side.png" alt="The dashboard with one suspicious client marked in its list, and all the logs say of it in a panel at the side: a timeline, its TLS fingerprint and its findings"></a><br>
      <b><a href="#the-browser-ui">Details at the side</a></b><br>
      A client or a request opens beside the list it is in, so you keep your place. Drag its edge for more room.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/search.png"><img src="docs/images/search.png" alt="The search with errors typed in it: a section, panels and charts of this dashboard, and panels of other logs"></a><br>
      <b><a href="#the-browser-ui">Find anything</a></b><br>
      <code>Ctrl/⌘+K</code> goes to any log, panel, time range, saved query, address or request.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/opened.png"><img src="docs/images/opened.png" alt="Who opened one customer's record: five users at five addresses in 14 requests, each with when, from where, with which browser, and how sure the name is"></a><br>
      <b><a href="#who-opened-a-record">Who opened a record</a></b><br>
      Give a path, and the logs tell which users and addresses asked for it, and when.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/user-new-place.png"><img src="docs/images/user-new-place.png" alt="A user's page: in from Australia with Firefox on Linux, both for the first time, after days in the United States with Chrome on Windows, with both countries on a small map and a timeline"></a><br>
      <b><a href="#logins-from-a-new-place">Logins from a new place</a></b><br>
      Who is in from a country, or with a browser, that they never used before.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/user-records.png"><img src="docs/images/user-records.png" alt="The records one user opened: seven lines, each with when, which record, how sure it is that it was them, and from where"></a><br>
      <b><a href="#records-a-user-opened">What a user opened</a></b><br>
      The other way round: the records somebody asked for, and who else did.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/watched.png"><img src="docs/images/watched.png" alt="One watched record, known by a number and a note, and the five users who asked for it"></a><br>
      <b><a href="#watched-records">Watched records</a></b><br>
      Be told when anyone opens one of a few records you name. Their paths aren't kept.
    </td>
  </tr>
</table>

Click a picture to see it full size. They all show made-up logs, which you can
[make yourself](#try-it-without-aws) with `--log-format all`; the network in the
abuse report is made up too, and so is which country an address is in.

## Install

With [Homebrew](https://brew.sh), on macOS or Linux:

```bash
brew install pcmerc/tap/local-athena
```

With [Scoop](https://scoop.sh), on Windows:

```powershell
scoop install https://github.com/pcmerc/local-athena/releases/latest/download/local-athena.json
```

`brew upgrade local-athena` and `scoop update local-athena` get new
releases. Both install the same binaries as the releases page, checked
against their SHA-256.

Or download a binary from the [releases page](../../releases): Linux and macOS
(amd64 and arm64) and Windows (amd64, a single `.exe` in a zip). The Linux
builds run on any distro with glibc 2.28 or newer, such as Ubuntu 20.04+,
Debian 10+, RHEL 8+ and Amazon Linux 2. There is also a [Docker
image](#docker). Or build it yourself with Go 1.27.5+ and a C compiler (DuckDB
needs cgo):

```bash
go install github.com/pcmerc/local-athena@latest
```

## Use it

### Logs you already downloaded

```bash
aws s3 sync s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/ ./logs
local-athena ./logs
```

Any folder layout works, and one folder can hold several kinds of log: each
kind gets its own table (see [The tables](#the-tables)). Hidden files and
folders are skipped.

### Straight from S3

```bash
local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --since 7d
```

This uses your normal AWS credentials (environment variables,
`~/.aws/config`, SSO, `--profile`). It needs `s3:ListBucket` and
`s3:GetObject`, and it detects the bucket's region. New files are downloaded
to `--cache-dir` (default `~/.cache/local-athena/s3/…`) and then imported;
files you already have are never downloaded again. With something
[hidden](#hidden-paths), each is [deleted once read](#downloads-with-something-hidden).
With [`--encrypt-cache`](#encrypting-the-cache) nothing is downloaded: the files
are read from S3 in place, into an encrypted cache. An object larger than
4 GB is skipped with a warning (AWS writes log files of megabytes; one that
size would fill the disk). With `--since` and a
prefix that ends at the region folder, it lists only the day folders it
needs, not the bucket's whole history. Press **Reload logs** in the UI to
pull new files.

`--s3-endpoint http://localhost:9000` points it at MinIO, LocalStack and
similar services. An endpoint must be `https://`, or plain `http://` on this
machine (`localhost`, `127.0.0.1`, `::1`): over plain HTTP anyone on the
network reads the logs and could change them. For a server on a network you
trust, `--s3-allow-http` lets an `http://` endpoint on another host through.

### Straight from CloudWatch Logs

```bash
local-athena cloudwatch:/aws/lambda/checkout --region us-east-1
local-athena 'cloudwatch:aws-waf-logs-*' cloudwatch:/aws/vpc/flow-logs --since 7d
```

`cloudwatch:NAME` reads a log group, `cloudwatch:PREFIX*` every group whose
name starts with `PREFIX` (quote it, so the shell leaves the `*` alone), and
`cloudwatch:*` every group in the region. The region is `--region`'s, or
your AWS profile's. A name without the `*` that only starts some groups'
names is refused, with the `*` form to use instead.

Give the group's name, not its ARN: for
`arn:aws:logs:us-west-2:123456789012:log-group:Prod_App_Logs:*` that is
`cloudwatch:Prod_App_Logs` with `--region us-west-2`. Next to sources in other
regions, the region goes behind the name, in quotes:
`'cloudwatch:Prod_App_Logs?region=us-west-2'`.

The events are pulled with the CloudWatch Logs API into `--cache-dir`
(`cloudwatch/<account>/<region>/<group>/`, a gzip file per UTC hour) and
imported from there like any folder of logs. local-athena keeps track of the
times it has pulled, so the next run, and each [`--follow`](#following-new-logs)
check, pulls only what is new. With something [hidden](#hidden-paths), those
files are [deleted once read](#downloads-with-something-hidden). Each group's
events go where they belong:

- VPC and Transit Gateway flow logs (in their default formats), AWS WAF,
  Route 53 Resolver query logs, Network Firewall, API Gateway and VPC Lattice
  access logs, Nginx and Apache access logs, CloudTrail, and the GuardDuty and
  Security Hub findings an EventBridge rule sends to a log group go to their own
  tables and boards, as if they had come
  from S3;
- anything else, such as the output of Lambda functions, ECS tasks and your
  own apps, goes to [`cloudwatch_logs`](#cloudwatch-logs-events), a row per
  event, with the level, request ID and Lambda's durations picked out.

**How far back.** Without `--since`, the first run pulls the last day, and
later runs carry on from where the last one stopped (up to a week later;
after that, the last day again, with a note). `--since 7d` pulls the last 7
days, and a later run with a longer `--since` pulls only the days still
missing. `--until` stops at the end of that day. Nothing older than the
group keeps is asked for.

**How long it takes.** CloudWatch Logs hands out events about 1 MB a
request, a few requests a second, so a busy group's month can take a while.
A progress line says how far a pull has got (in Docker, a line every 30
seconds), and if a pull looks like taking more than 10 minutes, local-athena
says so and suggests a shorter `--since` to start with. A pull you stop
(Ctrl+C) keeps what it got, and the next run carries on from there. Two runs
on the same cache don't pull the same group at once: the second reads what
the first has kept so far.

**Events that arrive late.** An event can reach CloudWatch some minutes
after it happened. Each pull goes back over the last few minutes (further
when the group's events have been arriving later than that) and skips the
events it already has, so late ones are picked up and none is kept twice.

**Permissions.** `logs:FilterLogEvents` on the groups, and
`logs:DescribeLogGroups` to find them and how long they keep events (a group
named in full is read without it, with a note). The account comes from the
groups' ARNs, or `sts:GetCallerIdentity` when they can't be listed. A group
encrypted with a KMS key needs nothing more: CloudWatch Logs decrypts its
events itself, as long as the key is enabled and its policy still lets
CloudWatch Logs use it.

`--cloudwatch-endpoint http://localhost:4566` points it at LocalStack and
similar services, with the same rule as `--s3-endpoint`: `https://`, or
`http://` on this machine.

Good to know:

- A VPC flow log in a custom format has no header line in CloudWatch to
  say what its fields are, so its events go to `cloudwatch_logs`, each
  record in `message`. The default format goes to `vpc_flow_logs`. The same
  goes for a transit gateway's, and `tgw_flow_logs`.
- `PREFIX*` finds its groups when local-athena starts: a group made while it
  runs is read from the next start. One source reads at most 1,000 groups.
- [`--keep`](#keeping-only-recent-logs) deletes the pulled events from
  before its cut, and they aren't pulled again unless a later run asks for
  them. With [`--encrypt-cache`](#encrypting-the-cache) the events are kept
  encrypted.

### Several sources at once

```bash
local-athena s3://prod-logs/AWSLogs/111111111111/elasticloadbalancing/us-east-1/ \
             s3://prod-logs/AWSLogs/222222222222/elasticloadbalancing/us-east-1/ \
             ./downloaded-logs --since 1d
```

Give any number of folders, files, `s3://` locations and `cloudwatch:` log
groups, and they are read
together, as if they were one folder: the logs of each kind go into one
table (`alb_logs` holds every account's load balancers), so the dashboard,
traces, alerts and queries cover all of them. `source_file` says which file
a row came from, and `log_source(source_file)` gives its source's short
name: the `s3://` location, or the folder's name (with the folders above it
when two have the same name). Above the dashboard a **Source** picker charts
one of them, "What changed" can point at one, and the samples gain
**Rows per source**:

```sql
SELECT log_source(source_file) AS source, count(*) FROM alb_logs GROUP BY 1;
```

An Application Load Balancer's access logs, its
[connection logs](#alb-connection-logs) and its
[health check logs](#alb-health-check-logs) usually sit side by side, under
prefixes of their own; give each, down to the region folder, and they
go to `alb_logs`, `alb_connection_logs` and `alb_health_check_logs`:

```bash
local-athena s3://my-alb-logs/access-logs/AWSLogs/123456789012/elasticloadbalancing/us-west-2/ \
             s3://my-alb-logs/connection-logs/AWSLogs/123456789012/elasticloadbalancing/us-west-2/ \
             s3://my-alb-logs/health-check-logs/AWSLogs/123456789012/elasticloadbalancing/us-west-2/ \
             --since 7d
```

A prefix that goes on to a month (`…/us-west-2/2026/12/`) works too, but
then each sync lists the whole month; one that stops at the region folder
lists only the days `--since` asks for.

Each `s3://` location is synced on its own. A source inside another (a
folder and one of its subfolders, or `s3://b/AWSLogs/` and
`s3://b/AWSLogs/111111111111/`) is refused, since its files would be read
twice; the same one given twice is read once. A set of sources has its own
cache, whatever order they come in.

#### Several AWS accounts in one run

Each account's logs usually need that account's credentials. An `s3://` or
`cloudwatch:` source can name its own AWS profile, so one run reads every
account, and their logs land in the same tables, side by side:

```bash
local-athena 's3://prod-alb-logs/AWSLogs/111111111111/elasticloadbalancing/us-east-1/?profile=prod&label=prod' \
             's3://staging-alb-logs/AWSLogs/222222222222/elasticloadbalancing/us-east-1/?profile=staging&label=staging' \
             'cloudwatch:aws-waf-logs-shop?profile=prod&region=us-east-1&label=prod' --since 1d
```

Quote them, as the shell reads `?` and `&` itself. After the `?`, joined by
`&`:

- `profile=NAME`: the AWS profile, from `~/.aws/config`, that reads this
  source. Without it, the source reads with `--profile` (or `AWS_PROFILE`, or
  the default credentials).
- `role=ARN`: an IAM role to assume with those credentials, such as
  `arn:aws:iam::111111111111:role/LogReader`; its sessions are called
  `local-athena` in the account's CloudTrail, and they are renewed as they run
  out. One set of credentials then reads every account whose role trusts it,
  with no profile per account (handy in a container). The role needs
  `s3:ListBucket` and `s3:GetObject` on the bucket, or for log groups
  `logs:DescribeLogGroups` and `logs:FilterLogEvents`.
- `region=REGION`: for `cloudwatch:`, the region the log groups are in; for
  `s3://`, the bucket's (found by itself otherwise). Without it, `--region`.
- `queue=URL`: for `s3://`, an SQS queue the bucket's event notifications go
  to, which `--follow` reads to fetch new logs as they land (see
  [New logs as they land](#new-logs-as-they-land-from-an-sqs-queue)).
- `label=NAME`: the source's short name, which `log_source(source_file)`
  gives its rows and the **Source** picker lists. Sources may share one: label
  each account's load balancers, WAF and log groups with the account's name,
  and the picker, **What changed** and **Rows per source** go by account.

With more than a few, put them in a file, one a line, and give
`--sources FILE` (or `LOCAL_ATHENA_SOURCES=FILE`); blank lines and lines
starting with `#` are skipped:

```text
# accounts.txt: every account's load balancers, and the WAF in front of prod
s3://prod-alb-logs/AWSLogs/111111111111/elasticloadbalancing/us-east-1/?profile=prod&label=prod
s3://staging-alb-logs/AWSLogs/222222222222/elasticloadbalancing/us-east-1/?profile=staging&label=staging
cloudwatch:aws-waf-logs-shop?profile=prod&region=us-east-1&label=prod
```

```bash
local-athena --sources accounts.txt --since 1d
```

`log_account(source_file)` gives the account a row's logs are from: the one
in its path, as AWS writes logs to S3 (`AWSLogs/ACCOUNT/`, or
`AWSLogs/o-ORGANIZATION/ACCOUNT/` for an organization's trail), or the one a
log group is in. It is NULL for logs copied out of their `AWSLogs` folders.
**Rows per source** shows it, and it makes correlating across accounts one
query:

```sql
-- Who reached more than one account in the last hour?
SELECT client_ip, count(DISTINCT log_account(source_file)) AS accounts,
       list(DISTINCT log_account(source_file)) AS which, count(*) AS requests
FROM alb_logs
WHERE time > now() - INTERVAL 1 HOUR
GROUP BY 1 HAVING accounts > 1
ORDER BY requests DESC;
```

The [client page](#everything-about-one-client) and traces already look in
every source.

Good to know:

- With [IAM Identity Center](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)
  (SSO), profiles that share one `sso-session` need a single
  `aws sso login`. A profile can also assume a role in each account from one
  set of credentials (`role_arn` and `source_profile`). Either way, each
  source asks for its own credentials when the run starts, and the SDK renews
  them as they run out.
- Profile names and roles stay on this machine. They are not part of the
  cache's file names, the page, alerts or what [team mode](#team-mode)
  shows; only this run's own messages name them (`Checking s3://… for new logs
  as profile prod…`). A bucket is in one account, so an `s3://` location given
  twice with other options is refused.
- Log groups of one name in two accounts are two groups. When a run reads
  log groups from more than one account or region, their `source_file` starts
  with `cloudwatch://ACCOUNT/REGION/NAME` in place of `cloudwatch:NAME`, so
  their rows stay apart. The same groups reached through two profiles (both
  into one account) are read once.
- Only `s3://` and `cloudwatch:` sources take options: a `?` in a folder's
  name is part of it. In `--sources`, local paths are taken from the folder
  local-athena runs in, the file's sources come after any on the command
  line, and it holds at most 256 of them.
- With [`--encrypt-cache`](#encrypting-the-cache), each `s3://` source is read
  in place with its own credentials.

### Following new logs

During an incident, start it with `--follow` and it keeps checking for new
logs, every minute (`--follow-every 30s` to change that; 10s at least):

```bash
local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --since 1d --follow
```

- Each check is what **Reload logs** does: an S3 source is listed again and
  new files downloaded, then whatever is new is imported. For S3 only today's
  and yesterday's (UTC) day folders are listed again, so a check stays cheap
  however much history the prefix holds.
- A **Live** badge in the top bar says when the last check ran and when new
  logs last came in. It turns red if a check fails (expired credentials, say).
  The logs already loaded stay, and the check is retried, waiting longer
  each time, up to 15 minutes. The terminal prints a line when new logs come
  in, and one when checks fail, not every minute.
- The dashboard reloads itself when new logs come in, for a range that ends
  at the newest log (*Last 15 minutes* to *All of the logs*). A fixed range (From … to) stays as it
  is. The menu next to the time range sets how often: *As logs arrive* (the
  default), at most *Every 30 s*, *1 min*, *5 min* or *15 min* (for a busy
  feed, or a heavy dashboard), or *Off* to keep the dashboard still while you
  read it. The choice is kept in the browser. The dashboard also waits while
  you are dragging across a chart or reading a tooltip.
  The SQL editor never re-runs a query by itself.
- The page checks for news every few seconds (a cheap request that runs no
  query), and not at all while its tab is hidden.

*Live* is as fresh as AWS delivers the logs: load balancers write theirs
every 5 minutes, CloudFront several times an hour, and S3 server access
logging on a best-effort basis that can run hours late. In Docker, set
`LOCAL_ATHENA_FOLLOW=true` (and `LOCAL_ATHENA_FOLLOW_EVERY`) like any flag.

#### New logs as they land, from an SQS queue

Rather than list the bucket every minute, `--follow` can be told of each new
log file by the bucket itself: point the bucket's event notifications for
new objects at an SQS queue, and name the queue on the source:

```bash
local-athena 's3://my-alb-logs/AWSLogs/111111111111/elasticloadbalancing/us-east-1/?queue=https://sqs.us-east-1.amazonaws.com/111111111111/alb-logs' --since 1d --follow
```

- Each file is downloaded, and imported, a moment after S3 says it is there
  (or read in place, with `--encrypt-cache`). The prefix is still listed
  every 15 minutes (or `--follow-every`, if longer) in case a notification
  went astray; the terminal says so if that finds files the queue had not
  told of, which most often means the notification's prefix or suffix filter
  leaves them out.
- S3 event notifications sent straight to the queue, through an SNS topic
  (with or without raw message delivery), or through EventBridge
  ("Object Created" events) all work. `s3:TestEvent` messages are ignored.
- **The queue is local-athena's own.** Each message is deleted once the
  files it tells of are here; one whose file could not be fetched is left,
  and comes again when its visibility timeout runs out. Messages about
  objects no source reads (another bucket, another prefix, a removal) are
  deleted as they come, and the first few are named in the terminal. Give
  each run of local-athena a queue of its own: two runs reading one queue
  would take each other's messages.
- One queue can serve several sources, such as a bucket's load balancer and
  WAF prefixes: name it on each. They must read with the same credentials
  (`profile=` and `role=`), which the queue is read with too; that takes
  `sqs:ReceiveMessage` and `sqs:DeleteMessage` on the queue, and the queue's
  access policy must let S3 (or SNS, or EventBridge) send to it.
- Only queue URLs on an SQS endpoint are taken: `https://sqs.REGION.amazonaws.com/…`,
  the older `https://REGION.queue.amazonaws.com/…`, a VPC endpoint's
  `https://vpce-….sqs.REGION.vpce.amazonaws.com/…`, or one on this machine
  (LocalStack). The queue's region is read from its URL.
- Without `--follow` the queue is left as it is.

#### Alerts

With `--follow`, `--alert` watches the newest logs and tells you when
something goes wrong:

```bash
local-athena s3://my-bucket/AWSLogs/... --since 1d --follow --alert '5xx>2%,p95>800ms,stale>20m'
```

| Rule | Fires when |
|---|---|
| `5xx>2%` | over 2% of requests in the newest 5 minutes of logs got a 5xx (`4xx>…` likewise) |
| `p95>800ms` | the 95th percentile response time is over 800 ms (also `p50`, `p99`; `ms` or `s`) |
| `requests<100/10m` | fewer than 100 requests came in during the newest 10 minutes (or `requests>…` for a surge) |
| `stale>20m` | no new log entry for 20 minutes: traffic stopped, or the logs did |
| `logins>50/5m` | over 50 [logins failed](#attacks-logins-and-secrets-in-urls) (401, 403 or 429) in the newest 5 minutes, from anyone: password guessing or credential stuffing |
| `security` | any of the rules below that tell of an attacker, a bot or stolen data does, or of a rule of AWS WAF or Cloudflare that turns real visitors away, on whatever logs you have: [all of them in one](#all-the-security-alerts-at-once) |
| `suspects` | a new scanner, prober, attacker, fake crawler or client on a [known-bad list](#known-bad-addresses-and-tor-exits) turns up in the newest 15 minutes of logs (`suspects/1h` for an hour) |
| `exposed` | [a file or page only scanners ask for](#what-got-through-and-who-takes-too-much) (`/.env`, `/.git/config`, `/wp-admin`…) is answered 2xx in the newest 15 minutes of logs |
| `attacks` | an [attack](#attacks-logins-and-secrets-in-urls) in a URL or user agent is answered 2xx in the newest 15 minutes: it may have worked |
| `guessed` | a login works after 10 or more that failed, in the newest hour: a password may have been guessed |
| `walking` | a client opens [one record after another](#what-got-through-and-who-takes-too-much) (`/patients/1`, `/patients/2`…) in the newest hour |
| `bulk` | a client takes [far more data or files](#what-got-through-and-who-takes-too-much) than the busy ones, in the newest hour |
| `traps` | a client asks for one of your [trap paths](#trap-paths) (`--trap-paths`) in the newest 15 minutes of logs |
| `steady` | a client opens page after page [at an even pace for hours](#slow-steady-bots), in the newest 6 hours (`steady/3h` at the least) |
| `groups` | clients in one network, or with one user agent, [do together](#groups-acting-together) what is too little to flag of one, in the newest 6 hours |
| `smuggling` | a client sends requests an ALB marks as [crafted to confuse a server](#request-smuggling), in the newest 15 minutes of logs |
| `mistaken` | a rule of Cloudflare's [turns away people who look like real visitors](#blocked-by-mistake), in the newest 6 hours (`waf mistaken` for AWS WAF's) |
| `rotating` | [a bot changes its address](#bots-that-change-address), and Cloudflare's logs tell it by its TLS fingerprint, in the newest hour (`waf rotating` for AWS WAF's) |
| `repeat` | a client is flagged for something serious in the newest hour that was on [2 or more earlier days](#risk-scores-and-repeat-offenders) too |
| `cameback` | an address you [reported to its network](#when-one-comes-back) attacks again, in the newest hour of any of the logs a report is made from |
| `blocklist` | an address on a [block list you have](#when-a-blocked-address-gets-in) still gets in, in the newest hour of any of the logs that can tell |
| `blockedcountries` | somebody from a country [your rule blocks](#when-a-blocked-country-gets-in) still gets in, in the newest hour of any log of requests |
| `turnedaway` | that rule [may have turned away one of your users](#when-a-blocked-country-gets-in), in the newest hour |
| `watched` | somebody opens one of the [records you have watched](#watched-records), such as a well-known patient's, in the newest hour |
| `countries` | a country you [don't serve](#unexpected-countries) (`--countries`) is answered 2xx, in the newest hour |
| `countries:logins` | someone logs in from a country you don't serve, in the newest hour |
| `newcountries` | [a country sends requests for the first time, or far more than it did](#an-alert-on-a-country), in the newest hour (`waf newcountries` and `nlb newcountries` for those logs alone) |
| `newpaths` | a path that no earlier log line went to is answered (2xx or 3xx from a target) in the newest 15 minutes of logs (`newpaths/1h` for an hour) |
| `unhidden` | [what looks like personal data](#an-alert-on-personal-data), a patient's say, and isn't [hidden](#hidden-paths) turns up in the newest 15 minutes of any of the logs (`unhidden/1h` for an hour) |
| `cost>2/h` | a load balancer, distribution, transit gateway or other line of the [cost estimate](#what-the-traffic-cost-on-aws) is over $2 an hour over the newest hour of logs (`cost>2/h/30m` for 30 minutes) |
| `anomaly` | for 15 minutes, the 5xx rate or p95 stays above its normal range, or requests below it (`anomaly/30m` for 30 minutes) |
| `anomaly:5xx` | the 5xx rate alone stays above its normal range (also `anomaly:p95`; `anomaly:requests` both ways, drops and spikes) |

- A window other than 5 minutes goes after a slash: `5xx>1%/15m` (1m to 24h).
  It ends at the newest log entry, not at the clock, since logs arrive late.
- Rates and percentiles need 20 requests in the window to judge; with fewer,
  an alert stays as it was, so a quiet hour doesn't flap.
- An alert is resolved only once it has stayed clear for 5 minutes
  (`--alert-quiet 10m` to change that, `0` to resolve at once). One that
  comes back sooner carries on as the same alert: one start, one end, and
  no pile of events from a rule on the edge.
- Each rule is checked after every import, for each table with a dashboard
  (ALB, Classic ELB, CloudFront, S3 access, Nginx/Apache, API Gateway, VPC
  Lattice, HAProxy, Envoy, Traefik and Cloudflare logs); `cost` for each
  table with a [cost estimate](#what-the-traffic-cost-on-aws) (ALB, NLB,
  Classic ELB, CloudFront, API Gateway, WAF, CloudWatch, Transit Gateway, VPC
  Lattice, Network Firewall and Route 53 Resolver logs), `cameback` also for
  AWS WAF, VPC, Transit Gateway, Network Firewall and CloudTrail logs and
  GuardDuty's and Security Hub's findings, `blocklist` for every log that shows
  [whether a block works](#checking-that-a-block-works), and `unhidden` for
  every table with text in it. Repeat `--alert`, or separate rules with commas.
- <a id="causes-in-alerts"></a>**What is behind it**: an alert on a count, share or percentile of
  HTTP logs (`5xx`, `4xx`, `p95`…, `anomaly`), and on an
  [objective](#objectives-and-error-budgets), says under the message what the
  other logs here know of the cause:

  ```text
  Alert 5xx>2%: 5xx 21.2%, over 2% (59 of 278 requests in the newest 5 min of logs) in alb_logs
    40 of the 59 requests with a 5xx: `query failed: canceling statement due to lock timeout`, logged by `/ecs/demo-app`
    `10.0.3.74:8080` in `demo-targets` has been failing its health checks since 14:05 UTC (`TimedOut`); requests sent to it had 52 of the 59 5xx
  ```

  First, for 5xx and 4xx, what the application logged for those requests (the
  three commonest errors), from
  [CloudWatch logs](#following-a-request-into-the-application-logs) loaded
  next to the load balancer's or API's. Then, for 5xx and slow requests, an
  ALB's targets that were failing their health checks, from its
  [health check logs](#alb-health-check-logs). Without those logs the alert
  is as before. When they arrive after the alert was sent, as they often do,
  the message for its end carries them.
  Numbers and IDs are taken out of messages, and what looks like a password,
  key or token is hidden, but the rest is your application's own words: mind
  where `--notify` sends it. `--alert-causes=false` leaves causes out.
- `suspects` flags clients as the dashboard's **Suspicious clients**
  [panel](#the-browser-ui) does, but only the sure signs: a scanning tool's
  user agent, three or more probe paths (`/.env`, `/wp-login.php`…), an
  attack attempt (`5 attack attempts (SQL injection; Log4Shell (JNDI))`), a crawler's name from
  an address its company doesn't list ([fake crawlers](#fake-crawlers-and-cloud-addresses)), or
  an address on a [known-bad list](#known-bad-addresses-and-tor-exits) (`on Spamhaus DROP SBL256894`).
  It tells of each client once, naming the first three of a check
  (`Alert suspects: 2 new suspicious clients: 203.0.113.13 (nuclei user
  agent, 48 probes), 3.88.14.201 (fake Googlebot from AWS EC2 us-east-1), in
  the newest 15 min of logs in alb_logs`), and again whenever a later check
  finds more while it fires. A client counts as new again after a day
  unflagged. Paths the scanner asked for aren't in the message: they're
  its own words, and the panel shows them.
- `exposed`, `attacks`, `guessed`, `walking`, `bulk`, `traps`, `steady`,
  `groups`, `smuggling`, `mistaken`, `rotating`, `repeat`, `cameback`, `blocklist`, `blockedcountries`, `turnedaway`, `watched`, `countries` and `newcountries` work the same way: each tells
  once of a client (or a path, a group, a rule, a fingerprint, a country, a user, a user and a record), names the first three, and
  counts it as new again after a day without it. Give another window after a
  slash (`walking/6h`, `exposed/1h`). A scanner is news every day; these say
  that something was given out, or that it is after you:

  ```text
  Alert exposed: 1 new secret file or admin page answered: `/.git/HEAD` (1 time to 203.0.113.13), in the newest 15 min of logs in alb_logs
  Alert attacks: 1 new client whose attack was answered: 198.51.100.66 (SQL injection; cross-site scripting; template injection; 3 of 7 answered 2xx), in the newest 15 min of logs in alb_logs
  Alert guessed: 1 new login that worked after many failed: 192.0.2.44 (120 failed logins, then 1 worked), in the newest 1 h of logs in alb_logs
  Alert walking: 1 new client walking through records: 198.51.100.77 (90 different records in `/api/orders/{n}`, 84 opened, 100% in order), in the newest 1 h of logs in alb_logs
  Alert bulk: 1 new client taking far more than the others: 198.51.100.88 (241 MB, a busy client under 1 MB), in the newest 1 h of logs in alb_logs
  Alert traps: 1 new client that asked for a trap path: 203.0.113.210 (`/old-admin/login`), in the newest 15 min of logs in alb_logs
  Alert steady: 1 new client at a steady pace for hours: 198.51.100.111 (95 different pages, one every 2 min, for 3.1 hours), in the newest 6 h of logs in alb_logs
  Alert groups: 1 new group of clients acting together: 198.51.100.0/24 (16 clients, 160 different records, such as `/api/invoices/{n}`), in the newest 6 h of logs in alb_logs
  Alert smuggling: 1 new client sending requests that could smuggle another: 203.0.113.222 (3 requests, 1 passed on to a target; BothTeClPresent; MultipleContentLength; SuspiciousTeClPresent), in the newest 15 min of logs in alb_logs
  Alert repeat: 1 new client flagged on earlier days that is back: 203.0.113.13 (nuclei user agent, 6 probes, flagged on 3 of the last 30 days), in the newest 1 h of logs in alb_logs
  Alert cameback: 1 new reported address that attacked again: 198.51.100.23 (12 probes, 3 blocked requests; reported 28 Dec 2026), in the newest 1 h of logs in alb_logs
  Alert blocklist: 1 new blocked address that still gets in: 198.51.100.23 (14 requests let in: only counted by the rule BlockedAddresses, at `shop-acl`), in the newest 1 h of logs in waf_logs
  Alert blockedcountries: 1 new blocked country that still gets in: Brazil (3 requests from 2 addresses let in: no web ACL is in front of this load balancer, at `app/legacy/50dc6c495c0c9188`; its country is by the GeoIP database here), in the newest 1 h of logs in alb_logs
  Alert turnedaway: 1 new user your country rule may have turned away: user-39a8930d (in from Brazil before; 4 requests from the same address stopped since), in the newest 1 h of logs in alb_logs
  Alert watched: 1 new opening of a watched record: record 1, by user-62430b27 (5 requests from 13.236.8.21), in the newest 1 h of logs in alb_logs
  Alert countries:logins: 1 new country you don't serve that someone logged in from: Germany (1 of 1 login worked, most from 3.120.0.10), in the newest 1 h of logs in alb_logs
  ```

  What each goes by is under
  [What got through, and who takes too much](#what-got-through-and-who-takes-too-much)
  and the sections after it.
  Your [allowlist](#known-good-clients-allowlist) has the last word on all of
  them but `blocklist`, `blockedcountries` and `turnedaway`, which go by what you block alone, and
  `watched`: an address you know can still open a record it shouldn't.
- `anomaly` needs no threshold: it compares the newest logs with the
  [normal range](#the-browser-ui) the charts shade, the same time of day on
  each of the previous 7 days. It looks at the newest whole 5-minute
  buckets up to the newest log entry (three for 15 minutes; give how long in
  5-minute steps, `/5m` to `/24h`), and fires when a figure is outside the
  range the bad way in every one of them, by the margin the charts mark a
  bucket out with. A spike in traffic alone doesn't fire the bare rule:
  campaigns, crawlers and retries make plenty. With logs from fewer than 3
  earlier days at that time there is no normal range yet, and it stays
  quiet. (`Alert anomaly: 5xx 6.1% (normal up to 0.4%), outside the normal
  range for 15 min (the newest 15 min of logs, to 10:45 UTC, against the
  same time on the previous 7 days) in alb_logs`)
  For the logs with boards, put the kind first: see
  [below](#anomaly-rules-for-other-logs).
- When an alert starts, and when it is resolved:
  - the terminal prints a line (`Alert 5xx>2%: 5xx 6.1%, over 2% (31 of 509 requests in the newest 5m of logs) in alb_logs`);
  - an [event marker](#the-browser-ui) is added at that time, so the chart
    and the report show when it happened;
  - the **Live** badge turns red with the alert in it, and the tab title
    starts with ⚠. Click the badge for every rule and where it stands, and
    the alerts so far: when each started, how long it lasted, the worst it
    got, and how often it cleared and came back;
  - after you click **Notify me** in the top bar and allow it, the browser
    shows a desktop notification, also while the tab is in the background.
    Browsers allow these on `localhost` only (or HTTPS), not over plain HTTP
    on another address.
- The checks run in the local-athena process: the browser doesn't need to be
  open. Nothing is sent anywhere else unless you add `--notify` (below), to
  Slack, Teams, Discord, PagerDuty, Opsgenie, email or a webhook. In
  Docker, `LOCAL_ATHENA_ALERT='5xx>2%,stale>20m'`; with Docker Compose,
  [`ALERT` in `.env`](#alerts-with-docker-compose).

**One route.** Put a route before a rule, with a space, and it watches the
requests to that route alone:

```bash
local-athena ./logs --follow --routes routes.txt --alert '/checkout p95>500ms,/login anomaly,/users/{id} 5xx>1%/15m'
```

The route is a path as the dashboard's Paths list shows it: one of your
[`--routes`](#route-rules) patterns, a path they don't match, or without
`--routes`, a path with numbers as `{n}` and UUIDs as `{uuid}`
(`/orders/{n}`). One the dashboard never shows is refused at start, with
what it shows instead (`/orders/7` is `/orders/{n}`). The window still ends
at the table's newest log entry, and a rate or percentile still needs 20 of
the route's requests in it. `stale`, `security`, `suspects` and the rules after it in the
table, down to `unhidden`, are about all the requests, so they take no route. (`Alert /checkout p95>500ms: p95 1.21 s, over 500 ms
(84 timed requests to /checkout in the newest 5 min of logs) in alb_logs`)
To watch one load balancer or one source, see
[Rules for a part of the logs](#rules-for-a-part-of-the-logs).

<a id="all-the-security-alerts-at-once"></a>**All the security alerts at once.** `security` turns on every rule that
tells of an attacker, a bot or stolen data, or of a rule of AWS WAF or Cloudflare that
turns real visitors away, for the logs you have:

```bash
local-athena ./logs --follow --alert '5xx>2%,security'
```

| Logs | Rules it turns on |
|---|---|
| HTTP logs | `suspects`, `exposed`, `attacks`, `guessed`, `walking`, `bulk`, `traps`, `steady`, `groups`, `smuggling`, `repeat`, `countries`, `countries:logins`, `newcountries` |
| Every log a [report](#reporting-a-client-to-its-network) is made from | `cameback` |
| Every log that shows [whether a block works](#checking-that-a-block-works) | `blocklist`, and of requests `blockedcountries`, `turnedaway` and `watched` |
| Cloudflare | `mistaken` and `rotating` too |
| AWS WAF | `waf rotating`, `waf mistaken`, `newcountries` |
| Network Load Balancer | `newcountries` |
| CloudTrail | `cloudtrail findings`, `cloudtrail newplaces` |
| CloudWatch Logs | `cloudwatch guessing`, `cloudwatch guessed`, `cloudwatch travel`, `cloudwatch newlogins:countries`, `cloudwatch manyrecords`, `cloudwatch newcountries` |
| Amazon GuardDuty | `guardduty findings` |
| AWS Security Hub | `securityhub findings` |
| VPC, Transit Gateway and Network Firewall | `vpc scans` and `vpc knownbad>0`, and the same for `tgw` and `netfw` |
| Route 53 Resolver | `resolver tunnels`, `resolver knownbad>0` |

- **Leave one out** with a minus: `security,-bulk`. A name without its kind of
  log goes for all of them (`-scans`, `-knownbad`), and a kind of log for all
  its rules (`-netfw`). `-countries` leaves out `countries:logins` too.
- **Change one** by giving it as well: `security,walking/6h,vpc scans:inside`
  uses those in place of its own `walking` and `vpc scans`.
- Some need a setting or a list: `traps` your [`--trap-paths`](#trap-paths),
  `countries` your [`--countries`](#unexpected-countries), `newplaces`, `travel`, `newlogins:countries` and
  `newcountries` a [GeoIP database](#where-clients-are-geoip), `knownbad` the
  [known-bad lists](#known-bad-addresses-and-tor-exits), `repeat` and `manyrecords` what
  `--lazy` doesn't keep, and `cameback` and `blocklist` addresses that aren't
  [hidden](#hidden-text-and-addresses). (`blocklist` waits for a
  [list to be kept](#when-a-blocked-address-gets-in), `blockedcountries` and `turnedaway` for a
  [country rule](#when-a-blocked-country-gets-in), and `watched` for a [record to watch](#watched-records),
  and they say nothing until then.) Without it the rule is left out, and the start
  says so and what it needs, rather than stop as it does for a rule you name:

  ```text
  Security leaves out countries and countries:logins: no countries are set: list the ones you serve with --countries, such as US,CA
  ```

- Rules with a number only you can choose aren't in it (`logins>50/5m`,
  `waf blocked>10%`, `cloudtrail denied>20`), nor is
  [`unhidden`](#an-alert-on-personal-data), which is about what your own app logs.
- On a site open to the internet, `suspects` and `vpc scans` have somebody new
  to tell of every day. `security,-suspects,-vpc scans` keeps to the rest; the
  [daily digest](#daily-digest) still has both.
- Each rule is an alert of its own, with its own message, silence and
  history. The list under the **Live** badge keeps those with nothing to say in
  one row for each table, and [`check`](#checking-from-a-script) in one line.
  [`backtest`](#testing-a-rule-against-the-logs) takes `security` too.

**Other logs.** The rules above watch HTTP logs. For the logs with
[boards of their own](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs),
put the kind of log before the rule, with a space:

```bash
local-athena 's3://my-bucket/AWSLogs/123456789012/CloudTrail/' 'cloudwatch:/aws/lambda/*' --since 7d --follow \
  --alert 'cloudtrail findings,cloudtrail denied>20,cloudwatch newerrors,cloudwatch errors>5%'
```

| Logs | What a rule can watch |
|---|---|
| `cloudtrail` | `findings`, `newplaces` and `newplaces:countries` ([someone calls AWS from where they never did](#aws-accounts-used-from-a-new-place)), `denied`, `failed`, `changes`, `root` (calls by the root user), `signins` (failed console sign-ins), `calls` |
| `guardduty` | `findings` (each new one, of medium severity and above), `high` (high or critical), `medium` and `low` (how many there are of that severity) |
| `securityhub` | `findings` (each new one worth telling of, as below), `high` (high or critical), `medium` and `low`, and, by kind, `threats`, `sensitive` (sensitive data in S3 files), `exposures`, `vulnerabilities` and `failed` (checks) |
| `cloudwatch` | `newerrors`, `errors`, `warnings`, `timeouts` and `crashes` (Lambda), `p50`, `p95`, `p99` (Lambda's duration), `events`, and of [its users' logins](#logins-in-your-applications-log): `guessing` (many that failed), `guessed` (one that worked after them), `travel` (one user in two distant places), `newlogins` ([a user is in from a country, or with a browser, new for them](#logins-from-a-new-place)), `newlogins:countries` and `newlogins:browsers` (only one of the two), `manyrecords` ([a user opens far more records in a day than they usually do](#users-opening-far-more-records-than-usual)), and `newcountries` ([somebody is in from a country](#an-alert-on-a-country) nobody was in from before) |
| `waf` | `blocked`, `challenged`, `counted` (matched a COUNT rule), `rotating` ([a bot that changes its address](#bots-that-change-address)), `mistaken` ([a rule that turns away people who look like real visitors](#blocked-by-mistake)), `newcountries` ([a country that is new or well up](#an-alert-on-a-country)), `requests` |
| `vpc` | `rejected`, `knownbad` (connections your side opened to a [known-bad address](#your-servers-and-known-bad-addresses)), `scans` ([somebody looks for open ports](#port-scans)) and `scans:inside` (a server of yours does), `flows` |
| `tgw` | `lost` (flows that lost packets), `noroute` and `blackhole` (those lost for a route that is missing or leads nowhere), `knownbad`, `scans` and `scans:inside`, `flows` |
| `netfw` | `alerts`, `blocked`, `knownbad`, `scans` and `scans:inside`, `events` |
| `resolver` | `nxdomain`, `servfail`, `blocked` (by DNS Firewall), `knownbad` (names that resolved to a known-bad address), `tunnels` ([data sent out in DNS lookups](#data-in-dns)), `queries` |
| `nlb` | `failed` (TLS handshakes), `alerts` (TLS alerts), `newcountries` (as for `waf`), `connections` |
| `alb-conn` | `failed` (TLS handshakes), `oldtls` (TLS 1.0 and 1.1), `p50`, `p95`, `p99` (the TLS handshake's time), `connections` |
| `alb-health` | `failed` (health checks), `timeouts` (those with no answer in time), `p50`, `p95`, `p99` (how long the checks that passed took), `checks` |
| each of them | `anomaly` (but for `guardduty` and `securityhub`, which themselves tell what is out of the ordinary), `stale` |

- Each is a number (`cloudtrail denied>20`) or a share (`waf blocked>10%`),
  with a window after a slash (`vpc rejected>1000/5m`). A share needs 20 log
  lines to judge, and is of all the logs of that kind, except that
  `signins` is of the console sign-ins and `timeouts` and `crashes` are of
  the Lambda invocations.
- The window is **15 minutes** unless you give one, not 5: AWS delivers
  these logs later and in larger batches.
- `stale` works for each too (`cloudtrail stale>2h`).
- `vpc knownbad>0` fires when a server of yours connects to an address on a
  [known-bad list](#your-servers-and-known-bad-addresses), which it may be
  controlled from. It needs the lists
  (`local-athena ipranges download known-bad`), and says so when they aren't
  there rather than find nothing.
- <a id="anomaly-rules-for-other-logs"></a>`anomaly` needs no threshold here
  either: `cloudtrail anomaly` fires when there are more denied calls,
  failed calls, root calls or failed sign-ins than usual, and `cloudwatch
  anomaly`, `waf anomaly` and the rest go by their own figures. It counts
  the newest 15 minutes (`/1h` for an hour) and compares them with the same
  time of day on the previous 7 days, give or take up to an hour, so it
  needs logs from at least 3 of them: `--since 7d` or more. A figure is out
  when it is well above the most of any of those days, by at least 5, and
  its share of the logs is above normal too, so a busier hour alone is no
  alert. A slow Lambda p95 counts as well. Changes, COUNT-rule matches and
  how many log lines there are only count when named (`cloudtrail
  anomaly:changes`), and the last goes both ways (`waf anomaly:requests`):
  a drop fires it too.
- `cloudtrail findings` tells of each new call that the board's **Worth a
  look** lists: the root user, logging or detection turned off, a security
  group opened to everyone, a console sign-in without MFA, and changes to
  credentials, permissions, bucket access or keys. It says what, who and
  from where, once a day for the same call by the same caller. A failed
  sign-in alone isn't one: `signins` counts those.
- `guardduty findings` tells of each finding once: when it is new, and again if
  GuardDuty finds it more serious later. Low ones aren't told of, nor are those
  marked archived or [closed](#closing-a-finding); `guardduty low>50/24h` watches how
  many there are. It names the
  type, the resource or user, and the address, but not the finding's own words,
  which can have a file's name in them.
- `securityhub findings` does the same for Security Hub: threats, sensitive data
  and exposures of medium severity and above, and vulnerabilities and failed checks
  from high, since those are a list to work through rather than news. `securityhub
  sensitive>0/24h` or `securityhub failed>10/24h` watch one kind. For sensitive data
  it names the bucket, never the file. A GuardDuty finding that both tables have is
  told of once, by the `guardduty` rule.
- `cloudwatch newerrors` tells of each error message that no earlier log
  line has, with numbers and IDs taken out (`#`), so it needs logs from
  before to compare with: `--since 7d` rather than `1d`. What looks like a
  password, key or token in a message is hidden (`{secret}`), but the rest
  is what your application logged, so mind where `--notify` sends it.
- All of these look back an hour (`cloudtrail findings/24h` for longer), and always
  to an hour before the last check, so a file that comes late, or a laptop
  that slept, doesn't hide one. So does `cloudtrail newplaces`.
- `scans`, `tunnels`, `rotating`, `mistaken`, `newplaces`, `guessing`, `guessed`, `travel`, `newlogins`, `manyrecords` and `newcountries`
  need no threshold: each tells once of an address, a domain, a bot, a WAF rule, a user, a country, or
  somebody and the place they called from, over the newest hour (six for `mistaken`;
  `vpc scans/6h` for longer), and counts it as new again after a day without it. Your
  [allowlist](#known-good-clients-allowlist) covers addresses in `scans`, `rotating`,
  `newplaces`, `guessing`, `guessed`, `travel`, `newlogins` and `newcountries`.
- A rule for logs that aren't loaded isn't watched, and local-athena says
  so at the start.
- One function, load balancer or tag alone: see
  [Rules for a part of the logs](#rules-for-a-part-of-the-logs).

```text
Alert cloudtrail findings: 1 new finding: logging or detection turned off (`StopLogging` on `main-trail` by `alice` from 203.0.113.50), in the newest 1 h of logs in cloudtrail_logs
Alert guardduty findings: 1 new finding: high severity (`Backdoor:EC2/C&CActivity.B` on `i-0badc0ffee0000001` to 198.51.100.240, 21 times), in the newest 1 h of logs in guardduty_findings
Alert cloudtrail newplaces: 1 new place an account is used from: `backup-job` of account 123456789012 (4 calls from Germany, `Example Hosting`, 203.0.113.80, with key `…MPLE`; 2 denied; before mostly US), in the newest 1 h of logs in cloudtrail_logs
Alert cloudwatch guessed: 1 new login that worked after many failed: 192.0.2.44 (120 failed logins for 20 users, then got in as user-7f3a9c21), in the newest 1 h of logs in cloudwatch_logs
Alert cloudwatch newlogins: 1 new user in from a country or with a browser new for them: user-7f3a9c21 (in from Australia, `Example Hotel Wi-Fi`, 13.236.8.21 with Firefox on Linux, both new for them; before mostly US with Chrome on Windows), in the newest 1 h of logs in cloudwatch_logs
Alert cloudwatch manyrecords: 1 new user opening far more records than usual: user-5b0c7d1e (64 different records in `/customers/{n}` on Dec 15, usually 5 a day and 7 at most), in the newest 1 h of logs in cloudwatch_logs
Alert vpc scans:inside: 1 new address of yours scanning: 10.0.3.99 (port scan: tried 59 ports on 3 addresses, 3 open), in the newest 1 h of logs in vpc_flow_logs
Alert waf rotating: 1 new bot that changes address: `t13d1713h1_5b57614c22b0_eca864cca44a` (turned away or probing at 36 of 36 addresses, 288 requests let through, most for `/api/login`), in the newest 1 h of logs in waf_logs
Alert waf mistaken: 1 new WAF rule that may block real visitors: `SizeRestrictions_BODY` of `AWS-AWSManagedRulesCommonRuleSet` (turned away 7 visitors 11 times, most at `/returns/photo`), in the newest 6 h of logs in waf_logs
Alert resolver tunnels: 1 new domain that may carry data out: `example.net` (80 different names, 37 characters long on average, in 80 queries, most from 10.0.3.99), in the newest 1 h of logs in resolver_query_logs
Alert netfw knownbad>0/24h: 10 events to known-bad addresses (of 3,000 events in the newest 24 h of logs, most from `10.0.3.41`) in network_firewall_logs
```

##### Rules for a part of the logs

One function that fails hides among a hundred that don't. Put `key=value`
before the rule, and after the kind of log or the route if there is one, to
watch only that part of the logs:

```bash
local-athena ./logs --follow --alert 'cloudwatch function=checkout errors>5%' \
  --alert 'group=app/web/50dc6c495c0c9188 5xx>1%' \
  --alert 'nlb group=net/api/50dc6c495c0c9188 failed>5%' \
  --alert '/checkout source=prod p95>500ms'
```

| Logs | The part can be |
|---|---|
| each of them | `group`: what the picker at the top left of the dashboard lists (a load balancer, a distribution, a log group, …); `source`: a [source](#several-sources-at-once) |
| `cloudwatch` | `function`: a Lambda function |
| `waf` | `host`, `fingerprint` (a client's [TLS fingerprint](#bots-that-change-address)) |
| `vpc` | `port`, `tag` (a [tag's value](#tags-and-next-hops-in-vpc-flow-logs)), `cluster`, `namespace`, `pod`, `label` (of a [Kubernetes pod](#kubernetes-pods-in-vpc-flow-logs)) |
| `netfw` | `port`, `host` (the server name) |
| `nlb` | `listener`, `port`, `host` (the server name) |
| `alb-conn` | `port` (the listener's) |
| `alb-health` | `target_group` |
| `cloudtrail` | `service` (`ec2`), `event` (`RunInstances`), `region` |
| `guardduty` | `event` (the finding's type), `service` (the resource's type, `Instance`), `resource` (`i-0badc0ffee0000001`), `region` |
| `securityhub` | `kind` (`"sensitive data"`), `product` (`Inspector`), `event` (the type, control or CVE), `service` (`AwsS3Bucket`), `resource` (`demo-uploads`), `region` |
| `resolver` | `qtype` (`A`, `TXT`, …) |
| `tgw` | `attachment`, `vpc` (at either end), `port` |

- The names are the dashboard's own, so a value can be copied from a panel
  or from the address after a click on it. **Test an alert…** suggests a rule
  for the filters on show. Put a value with a space or a comma in it in double
  quotes (`event="Some Call"`), and give several for what has all of them
  (`nlb group=net/api/50dc6c495c0c9188 port=443 failed>5%`).
- A share is of that part's log lines, and needs 20 of them in the window.
  The window still ends at the table's newest log entry.
- `stale` goes by the part's own newest entry: `group=app/web/50dc6c495c0c9188
  stale>20m` fires when that load balancer goes quiet, though others don't.
- `anomaly` compares the part with its own past, `cloudwatch newerrors` tells
  of messages that are new to the part, and
  [`cost`](#an-alert-on-cost) takes a `group` or a `source`
  (`group=app/web/50dc6c495c0c9188 cost>2/h`).
- `security`, `suspects`, `newpaths`, and the rules from `exposed` to `countries:logins` in
  [the table](#alerts) watch every client and path of a table, and `cameback`, `blocklist`, `blockedcountries`,
  `turnedaway`, `watched` and `unhidden` all the logs, so they take no part.
- With several kinds of HTTP log, a rule for a load balancer or a source is
  only checked on the tables it is in. A name that isn't in the logs isn't an
  error, as a function may not have run yet, but local-athena warns of it at
  the start, in case it is mistyped.
- The alert says what it is for, and its link opens the dashboard filtered to
  it. A [silence](#silences-and-maintenance-windows) and
  [`backtest`](#testing-a-rule-against-the-logs) take the same rules.

```text
Alert cloudwatch function=checkout errors>5%: errors 12.5%, over 5% (9 of 72 events of function checkout in the newest 15 min of logs) in cloudwatch_logs
```

#### Silences and maintenance windows

A deploy, a migration or a known outage brings alerts you already expect.
A **silence** holds one back for a while; a **maintenance window** holds
every alert back at set times:

```bash
local-athena s3://my-bucket/AWSLogs/... --follow --alert '5xx>2%,stale>20m' \
  --maintenance 'Sun 02:00-04:00,Mon-Fri 22:00-06:00 Europe/Berlin'
```

- A silenced alert still shows on the page, in the alerts so far and as a
  marker on the charts, with what silences it. What it holds back is the
  sending: no [`--notify`](#sending-alerts-slack-teams-discord-pagerduty-opsgenie-email-or-a-webhook)
  message and no desktop notification, and the terminal line ends
  `(silenced: …)`. While every alert that fires is silenced, the **Live**
  badge says so (`Live · silenced`) rather than turning red.
- An alert that starts while silenced and still fires when the silence
  ends is sent then, once (`Alert 5xx>2%: still firing now that its
  silence is over`). One that cleared in the meantime is never sent. One
  whose start was sent before the silence began has its end sent too, so
  a page always gets its resolve.
- In the **Live** badge's list, **Silence…** next to an alert silences
  that rule on that table for 30 minutes, an hour, 4 hours, a day or 7
  days, and **Every alert** silences them all. The list shows the
  silences in force, with **End** to end one early, and the maintenance
  windows, with when the next one is. Silences are kept per source,
  beside the cache (sealed with [`--encrypt-cache`](#encrypting-the-cache)),
  so they outlast a restart, and `check` honours them. Setting one is for
  the owner's link: in [team mode](#team-mode) teammates see them but
  can't add or end them.
- `--maintenance` takes days and a time of day, `HH:MM-HH:MM`: `daily`,
  `weekdays`, `weekends`, a day (`Sun` or `Sunday`) or a range of days
  (`Mon-Fri`, `Fri-Mon`), or a date for a one-off window
  (`2026-12-24 18:00-24:00`). A window that ends at or before its start
  runs past midnight into the next day. Times are UTC unless a zone is
  named (`Europe/Berlin`, `America/New_York`), which keeps to its daylight
  saving time. Repeat the flag, or separate windows with commas. The start
  says when each is next (`Maintenance Sun 02:00-04:00: next Sun 27 Dec
  02:00 to 04:00 UTC`), and the `--alert` or `--slo` rules it silences go
  with it.
- `check` prints a silenced rule as `SILENCED`, with what silences it, and
  that doesn't fail the check. `backtest` says how often a rule would have
  fired inside a window (`3 of them in a --maintenance window, so not
  sent`). On [/metrics](#prometheus-metrics),
  `local_athena_alert_silenced` is 1 for each alert that fires while
  silenced.

#### Objectives and error budgets

`--slo` sets service level objectives. The dashboard shows how much of each
one's error budget is left, and with `--follow` (or `check`) a budget
burning fast is an alert:

```bash
local-athena ./logs --slo 'availability=99.9%,latency=p95<500ms/7d'
```

| Objective | Means |
|---|---|
| `availability=99.9%` | 99.9% of requests don't get a 5xx, over 30 days |
| `latency=p95<500ms` | 95% of timed requests take under 500 ms (`latency=95%<500ms` says the same) |
| `…/7d` | over 7 days instead (1d to 90d) |
| `/checkout latency=p95<500ms` | the objective for the requests to one route alone, written as for [`--alert`](#alerts) |
| `nlb availability=99.9%` | the objective for another kind of log, named first ([below](#objectives-for-other-logs)) |
| `cloudwatch function=checkout availability=99%` | the objective for one function, load balancer or other part of the logs ([below](#objectives-for-a-part-of-the-logs)) |

- The error budget is the bad requests the objective allows: 0.1% of them
  for 99.9%. The period ends at the newest log entry and covers what logs
  there are in it; the tile says when that is less than the whole period.
  An objective is for the whole table, or for its route or part: the
  dashboard's filters don't apply. Click the tile of one with a route or a
  part to see only its requests.
- The **burn rate** is how fast the budget goes: 1× spends it exactly over
  the period, 14.4× spends 2% of a 30-day budget in an hour. The tile shows
  it over the newest 5 minutes, 30 minutes, 1 hour and 6 hours.
- Two alerts come with each objective, the usual [multiwindow burn-rate
  alerts](https://sre.google/workbook/alerting-on-slos/): a **fast burn**
  (over 14.4× for the newest hour and the newest 5 minutes) and a **slow
  burn** (over 6× for 6 hours and 30 minutes). Needing the short window too
  ends the alert soon after the burning stops. They behave like any other
  `--alert` rule: the terminal, the charts, the Live badge and `--notify`.
- `check` prints each objective's budget after the rules (`BUDGET
  availability 99.9% over 30 days on alb_logs: 99.95% good of 1.2M requests;
  48% of the error budget left`) and exits 1 if one burns fast or slow.
- Each burn rate needs 20 requests in both of its windows to judge; with
  fewer, the alert stays as it was.

##### Objectives for other logs

An objective that starts with a kind of log is for those logs. Everything
above works the same: the tiles, on that log's
[board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs), the
burn alerts, `check`, `backtest` and the daily digest.

```bash
local-athena ./logs --slo 'nlb availability=99.9%' --slo 'cloudwatch availability=99%,cloudwatch latency=p95<3s/7d'
```

| Kind | `availability` is the share of | `latency` is the time of |
|---|---|---|
| `nlb` | connections that finish their TLS handshake | the TLS handshake |
| `alb-conn` | connections over TLS whose handshake succeeds | the TLS handshake |
| `alb-health` | health checks that pass | the check |
| `tgw` | flows through a transit gateway that lose no packets | |
| `resolver` | DNS queries that get an answer: one that says the name doesn't exist (`NXDOMAIN`) is an answer, `SERVFAIL` and the like aren't, and what DNS Firewall blocks isn't counted | |
| `cloudtrail` | API calls that worked, neither denied nor failed | |
| `cloudwatch` | Lambda runs that didn't fail: no timeout, no crash and no error the function let through | the run (its `REPORT` line's duration) |

- `waf`, `vpc` and `netfw` take none. What those logs show turned away is
  your rules at work, not something failing, so there is no budget for it
  to spend; watch it with [`--alert`](#alerts) (`waf blocked>10%`, `vpc
  anomaly`).
- An error a Lambda function logs and goes on from isn't a failed run. One
  it lets through is, and is read from the function's logs: from the
  `REPORT` event's status in the JSON log format, for every runtime, and
  from the runtime's own error line in the text format, for Python and
  Node.js. Functions in other languages need the [JSON log
  format](https://docs.aws.amazon.com/lambda/latest/dg/monitoring-cloudwatchlogs-logformat.html)
  for their errors to count; their timeouts and crashes always do.

##### Objectives for a part of the logs

An objective can be for a part of the logs too, as a
[rule](#rules-for-a-part-of-the-logs) can. Put `key=value`
before the objective, and after the kind of log or the route if there is one,
to hold only that part of the logs to it:

```bash
local-athena ./logs --slo 'cloudwatch function=checkout availability=99%' \
  --slo 'group=app/web/50dc6c495c0c9188 availability=99.9%' \
  --slo '/checkout source=prod latency=p95<500ms'
```

| Logs | The part can be |
|---|---|
| each of them | `group`: what the picker at the top left of the dashboard lists (a load balancer, a distribution, a log group, …); `source`: a [source](#several-sources-at-once) |
| `cloudwatch` | `function`: a Lambda function |
| `nlb` | `listener`, `port`, `host` (the server name) |
| `alb-conn` | `port` (the listener's) |
| `alb-health` | `target_group` |
| `cloudtrail` | `service` (`ec2`), `event` (`RunInstances`), `region` |
| `resolver` | `qtype` (`A`, `TXT`, …) |
| `tgw` | `attachment`, `vpc` (at either end), `port` |

- The names are the dashboard's own, so a value can be copied from a panel or
  from the address after a click on it. Put one with a space in it in double
  quotes (`event="Some Call"`), and give several for what has all of them
  (`nlb group=net/api/50dc6c495c0c9188 port=443 availability=99.9%`).
- Its tile, its burn alerts and its `BUDGET` line say what it is for, and a
  click on the tile filters the dashboard to it.
- With several kinds of HTTP log, one for a load balancer or a source is only
  for the tables it is in.
- A name that isn't in the logs isn't an error: a function may not have run
  yet. Its budget then says that there is nothing to judge.

#### Sending alerts: Slack, Teams, Discord, PagerDuty, Opsgenie, email or a webhook

`--notify` also sends each alert, and its end, somewhere:

```bash
export SLACK_HOOK='https://hooks.slack.com/services/…'   # or keep it in a secrets manager
local-athena s3://my-bucket/AWSLogs/... --since 1d --follow --alert '5xx>2%,stale>20m' --notify env:SLACK_HOOK
local-athena notify-test env:SLACK_HOOK                   # check it works first
```

| `--notify` | Goes to |
| --- | --- |
| `https://hooks.slack.com/…` | a Slack [incoming webhook](https://api.slack.com/messaging/webhooks): a readable message with the rule, the table, the value against the threshold, and for the end how long it lasted and the worst it got |
| `teams:https://…` | a Microsoft Teams channel, through the Teams workflow *Post to a channel when a webhook request is received*: the same as a card. `teams:` can be left out for a workflow address on `*.api.powerplatform.com` |
| `https://discord.com/api/webhooks/…` | a Discord channel's [webhook](https://support.discord.com/hc/en-us/articles/228383668) (channel settings, *Integrations*, *Webhooks*): the same message as Slack's. It pings no one, whatever the logs hold (`@everyone` and mentions are switched off), links get no preview, and paths and other text from the logs can't turn into links or formatting. `discord:` in front is for a relay on another host |
| `pagerduty:KEY` | PagerDuty: an alert triggers an incident, and its end resolves it. The key is the *Integration Key* of an Events API v2 integration on the service |
| `opsgenie:KEY` | Opsgenie: an alert opens an alert (P3), and its end closes it. The key is that of an Opsgenie *API* integration |
| `email:ops@example.com,…` | email, through your mail server (below): one when an alert starts, and a reply to it when it ends |
| any other `https://` URL | JSON (below) |

- `pagerduty-eu:` and `opsgenie-eu:` are for accounts in the EU service
  region.
- Other URLs get JSON:

  ```json
  {"type": "alert", "state": "resolved", "rule": "5xx>2%", "table": "alb_logs",
   "value": "5xx 0.4%", "detail": "85 of 20400 requests in the newest 5 min of logs",
   "peak": "5xx 21.2%", "since": "2026-12-19T09:20:20Z", "lasted_seconds": 20,
   "at": "2026-12-19T09:20:40Z", "source": "s3://my-bucket/AWSLogs/…",
   "message": "Resolved 5xx>2% after 20 s: …",
   "causes": ["40 of the 59 requests with a 5xx: `query failed: canceling statement due to lock timeout`, logged by `/ecs/demo-app`"],
   "reports": ["/srv/reports/incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-5xx-over-2.html"],
   "report_links": ["https://athena.example.com:8643/#report=incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-5xx-over-2.html"],
   "link": "https://athena.example.com:8643/#dashboard&table=alb_logs&from=…&to=…&xfrom=…&xto=…"}
  ```

  `causes` is there when the logs say [what is behind
  it](#causes-in-alerts); the other destinations get the same lines under the
  message. `reports` is there with [`--alert-report-dir`](#a-report-with-each-alert)
  (the path of each file, or the report's name when they are
  [encrypted](#encrypted-reports)), and `link` and `report_links` with
  [an address to link to](#a-link-to-the-dashboard).
  `state` is `firing`, `resolved`, or `test` from `notify-test` (and
  `digest` for the [daily digest](#daily-digest)). Put
  `slack:` or `json:` in front of the URL to pick the format yourself (for a
  Slack-compatible service, or JSON to a Slack workflow).
- A webhook URL, a PagerDuty or Opsgenie key, and a mail password are
  passwords: anyone who has one can post. `env:NAME` in place of the URL or
  key reads it from an environment variable, so it stays out of your shell
  history and the process list (`LOCAL_ATHENA_NOTIFY` works too):
  `--notify pagerduty:env:PD_KEY`. local-athena never prints them: the
  terminal says `Slack (hooks.slack.com)` or `PagerDuty
  (events.pagerduty.com)`, and errors name only the host.
- An alert is the same PagerDuty incident and Opsgenie alert for as long as
  it lasts, and after a restart: they are keyed by the logs, the table and
  the rule. If local-athena stops while one is firing, it stays open there
  until someone resolves it.
- Only `https://` URLs are accepted, and redirects aren't followed (a
  redirect would send the alert somewhere you didn't name). The proxy
  settings in `HTTPS_PROXY` apply.
- Teams gets the text as written: nothing from the logs becomes a link or
  formatting in the card. Slack's text is escaped the same way.
- Sending happens in the background, so a slow destination doesn't hold up
  the checks. A failed send is tried again 3 times over about 40 seconds
  (longer if the server asks with `Retry-After`), then the terminal says it
  wasn't sent. At most 10 messages a minute go to each destination; past
  that, the terminal says so and they resume once the minute allows.
- Repeat `--notify` for more than one destination (in `LOCAL_ATHENA_NOTIFY`,
  put a space between them). It needs `--follow`, and
  `--alert`, `--slo` or `--digest`; `check` doesn't send anything, its exit
  code is for your script.
- `notify-test` sends each destination a test message. For PagerDuty that
  is a change event, which shows on the service and pages no one; for
  Opsgenie, a P5 alert named `local-athena test of --notify`, closed a few
  seconds later.

**Email.** The mail server is set in the environment, the password with it;
the command line names only who it goes to:

```bash
export LOCAL_ATHENA_SMTP_HOST=smtp.example.com:587     # 465 for TLS from the start
export LOCAL_ATHENA_SMTP_USER=alerts@example.com
export LOCAL_ATHENA_SMTP_PASSWORD='…'
export LOCAL_ATHENA_SMTP_FROM='local-athena <alerts@example.com>'   # defaults to the user
local-athena ./logs --follow --alert '5xx>2%' --notify email:ops@example.com,oncall@example.com
```

- Mail goes only over TLS: from the start on port 465, and on any other
  port after STARTTLS, which the server must offer; the server's
  certificate must be one the system trusts (`SSL_CERT_FILE` adds your
  own). Nothing is sent, the password least of all, when it isn't. Only a
  mail server on this machine (`localhost`) is used without TLS, as nothing
  leaves the machine then.
- The mail is plain text, with the [report](#a-report-with-each-alert)
  attached if you ask for it, to up to 20 addresses (a mailing list can take
  more). The subject says what happened (`[local-athena] Alert 5xx>2% on
  alb_logs: 5xx 3.4%`); the mail for its end answers the first, so mail
  programs put them together. It is marked as sent by a program, so
  out-of-office replies leave it be.
- It connects to the mail server directly: `HTTPS_PROXY` doesn't apply.

#### A link to the dashboard

In [team mode](#team-mode), each alert and digest ends with a link that opens
the dashboard at what it is about: the alert's table, its route if the rule
has one, the stretch it fired over [explained](#explain-a-spike), and enough
time before it to compare with. A digest's opens on its day.

```bash
local-athena s3://my-bucket/AWSLogs/... --since 1d --follow --alert '5xx>2%' --notify env:SLACK_HOOK --team :8643
```

- **It holds no token.** A teammate opens it with the link or the sign-in
  they already have, in a browser that has used it before; anyone else gets a
  page that shows nothing until they sign in, and then opens what the link was
  about. That goes for you too: your own link works only on this computer, so
  add yourself to the team to open the ones in your alerts.
- **Where it goes**: the team address, or [`--team-url`](#team-mode) when people
  reach it by another name or through a proxy. `--alert-link` says otherwise.
  Without team mode there is no link unless you give it an address:
  `--alert-link http://localhost:8642/` is for alerts only you get. Any other
  address must be `https://`, as a page opened over plain HTTP would send its
  token unencrypted.
- `--alert-link off` leaves it out.
- Slack, Discord and Teams show it as *Open the dashboard*, PagerDuty as a
  link on the incident, email and Opsgenie as the address, and JSON has it in
  `link`. The [report](#a-report-with-each-alert) kept of it is linked to next
  to it, and links back to the same address.
- A container can't tell what address it is reached at, so in Docker team
  mode has no link until `--team-url` (or `--alert-link`) says.

#### A report with each alert

`--alert-report` makes the [incident report](#reports-from-the-command-line)
for each alert, when it starts and when it resolves, and attaches it to the
email, or [links to it there](#a-link-instead-of-the-report). Say whether it
shows everything as logged (`full`) or is [redacted](#redacted-copies)
(`redacted`); there is no default, as it leaves this machine:

```bash
local-athena ./logs --follow --alert '5xx>2%' --notify email:ops@example.com --alert-report redacted
local-athena ./logs --follow --alert '5xx>2%' --notify env:SLACK_HOOK --alert-report full --alert-report-dir /srv/reports
```

- An [`unhidden`](#an-alert-on-personal-data) alert gets no report: it would
  send on the very logs the alert warns of.
- **Slack, Teams, Discord and JSON** can't carry a file. With
  `--alert-report-dir` the reports are kept in that folder, and the messages
  link to them. It works with email too, or with no `--notify` at all.
- **Open the report** in a message opens it in the web UI, at the address
  [the dashboard's link](#a-link-to-the-dashboard) goes to: the team address, or
  where `--alert-link` says. It holds no token either. Everyone on the team can
  open it, with the link or sign-in they have, and the access log says who did.
  **Download** saves the file, and its *Open in local-athena* goes on to the
  dashboard. With no address to link to, the message names the file instead
  (`Report: /srv/reports/incident-….html`).
- **Reports**, on the left of the web UI, lists every report in the folder, for
  when the message is long gone: when it was made, its log, its rule and the
  time it covers. Sort by any of them, or type a log, a rule or a date in the
  box. The reports of the daily digest have no rule, and a redacted one says
  `alert 2: p95`, as its name does. The list has an address of its own
  (`#reports`), and shows new reports as they come, the newest 1,000 of them.
- **Delete…**, next to each report in the list and above an open one, removes
  it from the folder for good, after asking. Links to it in messages stop
  working, so only you can, not your team.
- **`--alert-report-keep 30d`** removes each report once it is that old (an hour
  or more); without it they stay until you delete them. It looks when
  local-athena starts and every hour, by the file's own date, and says in the
  terminal how many went. It removes only what the list shows: files straight
  in that folder with a report's name.
- What the web UI lists and opens is any file straight in that folder called
  `incident-….html` or `incident-….md`, as reports are, so keep there only
  what the team may see. It runs nothing in them and fetches nothing for them.
- **PagerDuty and Opsgenie** are told at once, without a report.
- **What it covers**: the alert's table, and its route if the rule has one,
  from about eleven times what the rule looks at (an hour at least, a day at
  most) before the alert to the newest log line, compared with the time
  before. The stretch the alert is about is
  [explained](#explain-a-spike) first. For a resolved alert that is the
  whole of it, from its start.
- **The [daily digest](#daily-digest)** gets one for each table that had logs
  that day, over the digest's day. One mail carries up to 7 MB of them, and
  says when some were left out.
- **An alert comes first.** It waits for its report a minute at most (a
  report usually takes a few seconds), then goes without, and says so. A
  mail the server refuses with the report attached (too large, or no HTML
  allowed: try `redacted,md`) is sent again without it. Silenced alerts get
  no report.
- **The files** are yours alone (`0600`, in a `0700` folder if local-athena
  makes it; a folder made to share with a group, `chmod 2770`, has files that
  group can read) and hold what the logs do. With
  [`--encrypt-cache`](#encrypting-the-cache) they are [encrypted](#encrypted-reports).
- `redacted` covers the report. The message around it is the alert as it
  always was, with the paths, callers and addresses its rule names.
- In Docker, make a folder your group shares with the container, and mount it
  (or let [Docker Compose](#alerts-with-docker-compose) do it):

  ```bash
  mkdir -p reports && chmod 2770 reports
  docker run --rm -p 127.0.0.1:8642:8642 -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
    -v "$PWD/reports:/reports" --group-add "$(id -g)" \
    ghcr.io/pcmerc/local-athena --follow --alert '5xx>2%' --alert-report redacted --alert-report-dir /reports
  ```

  The messages name the path inside the container. With
  `--alert-link http://localhost:8642/` they link to the report instead, which
  opens in your own page.

##### A link instead of the report

A report attached to an email stays in every inbox it reaches, whatever becomes of
the logs. With `link`, email has only a link to it, as chat messages do:

```bash
local-athena ./logs --follow --alert '5xx>2%' --notify email:ops@example.com --alert-report full,link --alert-report-dir /srv/reports --team :8643
```

- The link opens the report on the dashboard, for those on your team, or for you at the
  address `--alert-link` gives. So it needs a folder to keep the reports in, and one of
  those two.
- **With [`--encrypt-cache`](#encrypting-the-cache) that is what email does by itself**,
  once it has both. If either is missing the report is attached, unencrypted as email is,
  and local-athena says at start what to add. `attach` has it attached all the same:
  `--alert-report full,attach`.
- The email still says what the alert does: the rule, the figures, and the paths, callers
  and addresses the rule names.
- If the report can't be written to the folder, the email says so, and nothing is attached
  in its place.

##### Encrypted reports

With [`--encrypt-cache`](#encrypting-the-cache) every report in `--alert-report-dir`
is encrypted, its name included: a rule's name can have a path in it. The files are
called `incident-….sealed`, with nothing in the name about what they are. Nothing
changes in the web UI: the list, the links in messages, **Download** and **Delete…**
work as before, for your team too. To open one without the web UI, or to hand some on:

```bash
local-athena reports list --alert-report-dir /srv/reports --encrypt-cache
```

```bash
local-athena reports export ./handover --alert-report-dir /srv/reports --encrypt-cache
```

Names after the folder export only those, and `reports export - NAME` prints one.

- **Reports from before**, in plain text, are encrypted when local-athena next starts
  with the flag, and keep their dates. The plain copy is deleted once the encrypted
  one has been read back.
- Without the key, or with another one, they aren't lost: the list says how many there
  are that it can't open. `--alert-report-keep` removes those as they get old too.
- A message with no link to the web UI names the report instead of its file, as no
  other program can open that.
- Email [links to the report](#a-link-instead-of-the-report) where it can, and doesn't
  carry it.
- **What a message carries isn't encrypted**: the report attached to an email is as
  readable as before. Pick `redacted` if that matters.

#### Daily digest

`--digest` sends a summary of the last day, each day at a time you pick:

```bash
local-athena s3://my-bucket/AWSLogs/... --since 2d --follow --digest '09:00 Europe/Berlin' --notify env:SLACK_HOOK
```

```text
Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET
alb_logs: 2,760 requests (+38% on the day before) · 5xx 3.6% (was 4.5%) · p95 392 ms (was 469 ms)
  Most 5xx: `/api/items` 18, `/static/app.js` 15, `/api/items/{n}` 13
  4 suspicious clients, such as 203.0.113.13 (nuclei user agent, 49 probes with 1 answered 2xx, 98% answered 4xx, 1 blocked by the WAF); 3.88.14.201 (fake Googlebot from AWS EC2 us-east-1); 198.51.100.150 (200 requests in a minute)
  1 login that worked after many failed: 192.0.2.44 (120 failed logins, then 1 worked)
  1 client walking through records: 198.51.100.77 (90 different records in `/api/orders/{n}`, 84 opened, 100% in order)
  1 client flagged on earlier days that is back: 203.0.113.13 (nuclei user agent, 49 probes, flagged on 3 of the last 30 days)
  1 target change (deploys, scaling or failing health checks)
1 reported address that attacked again: 198.51.100.23 (12 probes, 3 blocked requests; reported 28 Dec 2026)
1 blocked address that still gets in: 198.51.100.23 (14 requests let in: only counted by the rule BlockedAddresses, at `shop-acl`)
1 alert: 5xx>2% on alb_logs (12 min)
Objective availability 99.9% on alb_logs: 72% of the error budget left
```

- For each HTTP table: requests, the 5xx rate and p95 against the day
  before, the three paths with the most 5xx (ids folded to `{n}` and
  `{uuid}`), the suspicious clients (as the [dashboard](#the-browser-ui)
  has them) and the target changes. Then the alerts that fired during the day and how each
  [objective](#objectives-and-error-budgets) stands. A table with no logs in
  the day says when its newest entry is from, which is how a stopped log
  delivery shows.
- Under a table's 5xx, [what was behind them](#causes-in-alerts) over the day,
  when the application's logs or the load balancer's health check logs are
  here too: the errors logged for most of them, and the targets that failed
  their health checks.
- Under the suspicious clients, what each of the other
  [security checks](#all-the-security-alerts-at-once) found over the day, a line
  for each that found something: the first three, and how many more. For
  HTTP logs that is what got through, records walked, bulk downloads, trap
  paths, steady bots, groups, smuggling, unexpected countries, countries that are
  new or well up and who came back; for the others port scans, data in DNS, bots that change address (in
  Cloudflare's logs too), AWS accounts used from a new place, and login attacks and users in from
  [two distant places](#logins-in-your-applications-log) or from
  [a country new for them](#logins-from-a-new-place), and [users opening far more records than
  usual](#users-opening-far-more-records-than-usual). Openings of [watched records](#watched-records) are told
  once for all the logs. It has them whether or not you have
  alerts on them, and also the ones you leave out of `security`. They go by
  the whole day, as the panels do with the day picked, so they can have more
  than an alert's newest hour did. What needs a setting or a list is left out
  without it. They are looked for last: should a day be too much to read in
  the five minutes a digest has, it goes out all the same and says what it
  couldn't look for.
- After the tables, the addresses you [reported](#when-one-comes-back) that
  attacked again over the day: one line for all the logs together. Then one for those on the
  [block list you gave it](#when-a-blocked-address-gets-in) that still got in, and one for
  those on it that [went quiet](#taking-addresses-off-again), and can come off. And for a
  [country rule](#when-a-blocked-country-gets-in), a line for the countries that got in
  all the same and one for your users it may have turned away. If that rule leaves your known-good
  addresses alone and you [watch its IP sets](#when-your-allowlist-changes), one or two lines say how
  many entries of the allowlist are missing from them, and how many addresses in them aren't on it any more.
- For each table with a [board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs):
  how many log lines, the figures its [alert rules](#alerts) know (what the
  WAF blocked, denied calls, errors…) against the day before, and what most
  of them were. CloudTrail adds the calls worth a look, GuardDuty and Security
  Hub their new findings, and CloudWatch the errors that no earlier log line has:

  ```text
  cloudtrail_logs: 5,016 calls (as many as the day before) · 646 changes (was 676) · denied 13.1% (was 12.6%) · 6 failed console sign-ins (was 0)
    Most denied: `audit-bot` 649, `alice` 6
    Worth a look: root user (`ConsoleLogin` from 198.51.100.77); logging or detection turned off (`StopLogging` on `main-trail` by `alice` from 203.0.113.50); …; and 2 more
  cloudwatch_logs: 5,013 events (as many as the day before) · errors 0.7% (was 0.1%) · 9 Lambda timeouts (was 0) · 2 Lambda crashes (was 0) · Lambda p95 1.17 s (was 999 ms)
    Most errors: `checkout failed: invocation of checkout timed out or failed` 11, `Task timed out after # seconds` 9, `Error: card declined for order #` 7
    4 new errors: `checkout failed: invocation of checkout timed out or failed` (11 in `/ecs/demo-app`); `Task timed out after # seconds` (9 in `/aws/lambda/checkout`); …; and 1 more
  ```
- The time is `HH:MM` on this machine's clock, or with a time zone after it
  (`'18:30 UTC'`, `'09:00 America/New_York'`). The day runs from that time
  yesterday to that time today, 23 or 25 hours when the clocks change. A
  machine that slept through it sends one digest when it wakes, for the
  latest day.
- It needs `--follow` and `--notify`, and goes to the same destinations as
  the alerts (it may be the only thing sent there), except PagerDuty and
  Opsgenie, which take alerts only: a summary isn't an incident. The
  terminal prints it too. Slack and Teams get it as a message, email as a
  mail; JSON webhooks get `"type": "digest"`, the text in `message`, and
  the figures in `digest`, with what the security checks found in each
  table's `found` (`{"rule": "vpc scans", "count": 4, "top": […]}`), and the
  reported addresses in `came_back`, written the same way.
- Like alerts, it carries no log line whole: counts, names and addresses,
  with paths, callers and error messages in backticks (where Slack makes no
  links or mentions of them), cut short, and with what looks like a
  password, key or token in a message hidden and `{user}` for the user it names.
  In Docker, `LOCAL_ATHENA_DIGEST='09:00 Europe/Berlin'`.

#### A digest of any day

`local-athena digest` prints the same summary now, for the last 24 hours of
the logs or for a day you name, without following them or sending anything:

```bash
local-athena digest ./logs
local-athena digest ./logs --day 2026-12-15
local-athena digest s3://my-bucket/AWSLogs/... --since 3d --day 'yesterday Europe/Berlin' --slo availability=99.9%
```

- `--day` is a date or `yesterday`, from midnight to midnight in UTC, or in
  the time zone after it. Read the day before too (with `--since`), as that is
  what it is compared with. Without `--day` it is the 24 hours up to the newest
  log line, whenever that was.
- `--tables alb_logs,waf_logs` sums up only those. `--slo` adds how an
  objective stood when that day was over, not how it stands now.
- There is no line about alerts in it: the command has watched for none. To see
  when a rule would have fired, [test it against the logs](#testing-a-rule-against-the-logs).
- The security checks use the same [allowlist](#known-good-clients-allowlist),
  `--trap-paths`, `--countries`, `--blocklist`, `--country-rule`, `--known-good-sets`, GeoIP database and address lists as the web UI.
- `--format json` prints what JSON webhooks get as `digest`.
- It names addresses and callers, as the daily one does. **`--redact`** makes one
  to pass on: addresses, callers, account IDs and access keys are
  [labels](#redacted-copies) such as `client-7f3a9c21`, the same ones as in every
  other redacted copy, and paths are patterns without the names of files and people.
- It works next to a [web UI that is open](#commands-while-the-web-ui-is-open).
  With Docker Compose:
  `docker compose run --rm -T local-athena digest --day yesterday`.

```bash
local-athena digest ./logs --day yesterday --redact
```

**In the browser**, the **Digest** tab has the same thing: pick a day,
step to the one before or after, or read the last 24 hours of the logs; the
picker beside it has one kind of log at a time. A day is from midnight to midnight
**in your time zone**, as your browser has it, so your evening is in the day you
had it; pick UTC next to the day for the other. A day has to be over, as half of
one would look like a drop next to the day before. Click an address for
[everything the logs say about it](#everything-about-one-client), or a table's
name for its dashboard on that day. **Copy digest** copies the text, for a chat or
a ticket, and **Copy link** a link to that day, which names its time zone, so that it is the same
day for whoever opens it. While **Redact** is on, the page
shows the redacted digest, and so that is what you copy.

#### Checking from a script

`local-athena check` runs the same rules once, prints how each stands, and
exits **1** if any fires (0 if none does, 2 if the logs can't be checked):
a smoke test after a deploy, or a cron job.

```bash
local-athena check s3://my-bucket/AWSLogs/... --since 1d --alert '5xx>1%/10m,p95>800ms/10m'
```

```text
FIRING  5xx>1%/10m on alb_logs: 5xx 3.4% (51 of 1500 requests in the newest 10 min of logs)
OK      p95>800ms/10m on alb_logs: p95 212 ms (1449 timed requests in the newest 10 min of logs)
```

A rule with too few requests to judge prints `UNKNOWN` and doesn't fail
the check. Under a rule that fires, the check says [what is behind
it](#causes-in-alerts), as an alert does. `--format json` prints the results
as JSON instead. It takes
the usual flags (`--since`, `--cache-dir`, `--profile`…), imports what is
new into the cache, and leaves no events behind. `stale>20m` checks against
the clock: no new logs for 20 minutes.

#### Testing a rule against the logs

Before a rule pages anyone, see what it would have done. `local-athena
backtest` replays rules over the logs as `--follow` would have checked them
while the logs came in: each rule over its window up to that minute, with
the same minimum of requests and the same quiet time (`--alert-quiet`). It
says when each would have fired, for how long, and how often, or how close
it came if it never did:

```bash
local-athena backtest ./logs --alert '5xx>2%,p95>800ms/10m,anomaly,suspects'
```

```text
5xx>2% on alb_logs: would have fired 37 times in 8 days of logs, for 7.9 days in all (99% of the time)
  2026-12-12 00:49-12:46 UTC (12 h): 5xx 3.5%; at worst 5xx 9.8%; cleared and came back 33 times
  …
  2026-12-15 15:46 UTC, still firing at the end (8.2 h): 5xx 3.0%; at worst 5xx 10.1%; cleared and came back 25 times
  … and 17 earlier
  checked 11,516 times, once a minute
p95>800ms/10m on alb_logs: would have fired once in 8 days of logs, for 40 min in all (0.3% of the time)
  2026-12-15 14:09-14:49 UTC (40 min): p95 899 ms; at worst p95 2.22 s
  checked 11,511 times, once a minute; percentiles within 1%
anomaly on alb_logs: would have fired once in 8 days of logs, for 25 min in all (0.2% of the time)
  2026-12-15 14:20-14:45 UTC (25 min): 5xx 29.6% (normal up to 9.1%), p95 up to 2.07 s (normal up to 626 ms); at worst 5xx 30.3% (normal up to 10.1%), p95 up to 2.46 s (normal up to 566 ms)
  checked 2,301 times, once every 5 min; 38% of checks couldn't judge: no normal range yet (it needs logs from 3 earlier days at those times); as each 5 minutes of logs closes
suspects on alb_logs: would have fired once in 8 days of logs, for 30 min in all (0.3% of the time)
  2026-12-15 03:15-03:45 UTC (30 min): 1 new suspicious client: 203.0.113.13 (nuclei user agent, 48 probes, 100% answered 4xx)
  checked 768 times, once every 15 min; windows end to end, not overlapping
An alert is resolved once clear for 5m (--alert-quiet); back sooner, it is the same alert.
```

Here a 2% threshold would have paged all week (the sample runs at about 3%
5xx), while the p95 rule caught only the incident. Some details:

- Every kind of rule can be tested: counts and percentiles, per route
  (`/checkout p95>500ms`), `stale`, `anomaly`, `suspects`, and objectives:
  `--slo 'availability=99.9%'` (or `--slo 'nlb availability=99.9%'`) is
  tested as its fast and slow burn alerts.
  So can the rules for other logs (`cloudtrail denied>20`, `cloudwatch
  newerrors`, `waf anomaly`); every rule that tells of what is new, such as
  `exposed`, `walking`, `cloudtrail findings` or `vpc scans`, is checked as
  `suspects` is. `steady` is checked over windows that
  overlap by half, as what it looks for goes on for hours.
- Percentiles are worked out from a fine histogram, within 1% of the exact
  figure. `anomaly` rules are checked as each 5 minutes of logs closes,
  against the same normal ranges a live check reads. `suspects` is checked
  once a window, the windows end to end, so what begins just before one ends
  and carries on in the next can be missed; a live check's window moves along,
  and has both. `stale` goes by the gaps between
  log entries, up to the newest.
- A minute with no logs at all leaves the rule as it was, as a live check
  would; a check with too few requests doesn't count either way, and the
  report says how many there were.
- `--since` and `--until` pick the days to replay (at most the newest 366
  days); the text lists the newest 20 times a rule fired, and `--format
  json` has them all (up to 200), with when each started and ended, its
  first and worst values, and how often it cleared and came back.
- Nothing is sent and no events are added, so it takes no `--notify`. It
  exits 2 if no rule could be tested.

In the browser, **Test an alert** on the dashboard does the same: see
[The browser UI](#the-browser-ui).

#### Prometheus metrics

With `--metrics`, the web UI also serves `/metrics` for Prometheus: what is
loaded, how far behind the logs are, how `--follow` and each `--alert` rule
stand, and the queries run. Scraping runs no query over the logs: these are
figures local-athena already holds.

`/metrics` has a bearer token of its own. That token reads these figures and
nothing else (no logs, no SQL), and the page's token doesn't open
`/metrics`. Give it from a variable or a file, so it stays out of `ps` and
your shell history:

```bash
(umask 077; openssl rand -base64 32 > metrics-token)
local-athena ./logs --follow --alert '5xx>2%' --metrics-token ./metrics-token
local-athena ./logs --follow --metrics-token env:LA_METRICS   # set by your service manager or container
```

`--metrics` alone makes a new token for each run and prints it at start.
A file that every user can change is refused, and one that every user can
read gets a warning.

```yaml
scrape_configs:
  - job_name: local-athena
    authorization:
      credentials_file: /etc/prometheus/local-athena-token   # the same token
    static_configs:
      - targets: ["127.0.0.1:8642"]
```

| Metric | |
|---|---|
| `local_athena_rows`, `local_athena_files`, `local_athena_unparsed_rows` | per `table` (and `format`) |
| `local_athena_newest_log_time_seconds` | the newest entry per table: `time() - local_athena_newest_log_time_seconds` is how far behind the logs are |
| `local_athena_files_unknown`, `local_athena_files_skipped` | files left out: no known format, or unreadable |
| `local_athena_data_changes_total`, `local_athena_data_changed_time_seconds` | loads that changed the data, and when the last one did |
| `local_athena_follow_last_check_time_seconds`, `local_athena_follow_failures`, `local_athena_follow_interval_seconds` | with `--follow`: the last check for new logs, and checks in a row that failed |
| `local_athena_alert_firing`, `local_athena_alert_value`, `local_athena_alert_fired_total`, `local_athena_alert_check_failed` | with `--alert` (and `--slo` burn rates), per `rule`, `table` and `metric`: firing or not, the last value (percent for 5xx and 4xx, seconds for latency and `stale`, a count for `requests`, for `anomaly` how many times the normal range's edge, 0 within it), how often it fired |
| `local_athena_queries_total`, `local_athena_query_failures_total`, `local_athena_query_seconds_total` | SQL run from the UI, pinned panels and the terminal |
| `local_athena_info`, `local_athena_start_time_seconds` | versions (labels), and when it started |

Beyond this machine (`--host 0.0.0.0`), the scrape is plain HTTP like the
UI, so anyone who can watch the traffic can take that token. It still opens
only `/metrics`. A Prometheus that reaches local-athena by a DNS name needs
that name in `--allow-host`.

### Converting to Parquet

`local-athena export` writes each table as Parquet: a folder per table and
a folder per day inside it, Hive style, which Athena, Spark, pandas and
DuckDB read as they are. The files are a fraction of the size of the
gzipped logs, and much faster to query.

```bash
local-athena export ./logs --to ./parquet
local-athena export s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/ --since 7d --to ./parquet --tables alb_logs
```

```text
alb_logs  20,560 rows  3 days  3 files  1.6 MB  /home/me/parquet/alb_logs
waf_logs  39,984 rows  3 days  3 files  2.9 MB  /home/me/parquet/waf_logs
```

```text
parquet/
  alb_logs/
    day=2026-12-13/data_0.parquet
    day=2026-12-14/data_0.parquet
  alb_logs.athena.sql
```

Next to each table folder goes `<table>.athena.sql`: a `CREATE EXTERNAL
TABLE` for Athena with partition projection, so new `day=` folders show up
without `MSCK REPAIR TABLE`. Upload the folder (`aws s3 sync parquet
s3://your-bucket/prefix/`), put that location in the file where it says
`s3://YOUR-BUCKET/YOUR-PREFIX`, and run it in Athena.

- It reads the logs as every other mode does, through the same cache, so
  `--since`, `--until`, `--log-format` and the S3 flags work here too.
  `--tables` picks tables (comma-separated), `--compression` picks `snappy`
  (the default, which every reader takes), `zstd`, `gzip` or `none`.
- `source_file` is written relative to the source folder (or as the
  `s3://` URI), so the files don't carry your machine's folder names.
- A table that is already in `--to` stops the export before anything is
  written. `--overwrite` replaces it, but only if it looks like an earlier
  export (nothing but `day=…` folders of `.parquet` files); anything else is
  left alone. A table is written to a hidden folder first, checked to hold
  every row, and only then swapped in, so a failed or cancelled export
  leaves the previous one as it was. A new `--to` folder is made `0700`.
- `--to` can't be inside the logs folder, where the next run would read the
  export as more logs.
- `--redact` writes a [redacted copy](#redacted-copies): addresses as labels,
  paths as patterns, no user agents or query strings.

### Try it without AWS

```bash
local-athena sample ./demo-logs --days 3 --rows 50000
local-athena ./demo-logs
```

That writes ALB logs. `--log-format cloudfront` (or `alb-conn`, `alb-health`, `nlb`, `elb`, `s3`,
`vpc`, `waf`, `cloudtrail`, `guardduty`, `securityhub`, `web`, `apigw`, `cloudfront-realtime`,
`resolver`, `netfw`, `haproxy`, `envoy`, `traefik`, `cloudflare`, `cloudwatch`,
`tgw`, `lattice`, `lattice-resource`) writes another kind, and `--log-format all` writes every kind
side by side, each in the folders and file names AWS uses. With `all`, the
WAF also logs each request it let through to the load balancer under the
request's trace ID, as AWS does, so the trace view has something to follow,
and the CloudTrail logs hold a daily deploy and a security group change just
before the incident, marked on the charts. The ALB connection logs have the
connections the requests came on (under the same `conn_trace_id`), a
partner on a mutual-TLS listener whose client certificate runs out at 11:00
on the last day, after which every call fails (`ClientCertExpired`), and a
scanner trying the same listener with a self-signed one. The ALB health
check logs show the incident's target failing its checks from 14:05, and
each deploy's new targets answering 503 while they start.
During the incident the WAF logs also show a botnet on the login page (and in
the last night [two bots that change address](#bots-that-change-address), and at
15:25 one that asks for `/api/search` from 230 addresses, for
[a rate limit by fingerprint](#counting-by-fingerprint)), and
the VPC Flow Logs a port scan from 198.51.100.66 (and in the night before,
one from a server inside, 10.0.3.99), the transit gateway's route
to the data VPC turns into a blackhole, an instance at 10.0.3.99
sends data out over DNS (long, never-seen names under `exfil.example.net` in
the Resolver logs, for the *Possible DNS tunneling* query) while the Network
Firewall blocks its calls home, and every day a Bot
Control rule in COUNT mode flags HTTP libraries, for the WAF board's *What
COUNT rules would block*. The CloudWatch logs show a Lambda function that
can't reach its database then, timing out or failing, and the service that
calls it, and what the applications behind the load balancer and the API
logged about the orders placed and the requests that failed, for a
[trace](#following-a-request-into-the-application-logs) to follow, and in
`/app/portal` [who signed in from where](#who-was-at-the-address), with an office
of five behind one address. On the last day it has [what the load balancer can't
tell](#logins-in-your-applications-log) of the logins below: which users the one at 192.0.2.44
tries from 08:00 to 10:00 and whose password works, that 40 addresses all try `priya.nair` at 13:00,
one of them with success, that `ana.lopez` is in from Virginia at 22:38 and from Frankfurt nine
minutes later (with a [GeoIP database](#where-clients-are-geoip)), and that `sofia.lind`, every other
day at home with Chrome on Windows, is [in from Sydney with Firefox on Linux](#logins-from-a-new-place) at 20:31.
Some of them open the record `/customers/20418`, for you to ask [who did](#who-opened-a-record), or to
[have it watched](#watched-records). With `--days 6` or more, `rita.valdez` opens a few customers' pages a day, and on the last
day [64 of them](#users-opening-far-more-records-than-usual) from 13:11 to 15:07. The CloudTrail logs hold a break-in on the last night: from 02:14
someone guesses a user's password, signs in without MFA, stops the trail,
makes an administrator and opens SSH to everyone. The GuardDuty findings have
AWS's word on that break-in, on 10.0.3.99 and on 198.51.100.66, among the port
probes and SSH guesses of every day. The Security Hub findings have the same again,
and besides them three files with personal data or keys in a bucket, one of which
anyone can read, a few known vulnerabilities, and checks that fail.
When there are ALB logs, their last day also has a few suspicious clients
to find: a scanning tool probing for secrets, whose `/.git/HEAD` is
answered; a client guessing passwords, one of which works at 10:00; a burst; at
16:20 one that opens 90 orders in a row; at 17:45 one that downloads 48 exports,
240 MB; and at 11:05 UTC someone at 198.51.100.66 trying SQL
injection, cross-site scripting, SSRF, template injection, path traversal
and Log4Shell by hand, one SQL injection answered 200 and one 500. At 13:00
40 addresses sharing one browser's user agent try three passwords each on
`/api/login` (credential stuffing; one gets in), and through the day an
app sends its token in the URL, a report link carries an AWS key, and
password-reset links carry email addresses. The logs of nginx, HAProxy, Envoy, Traefik and
Cloudflare have the same clients, so that **Block…** and **Rate limit…** can be tried on each,
and Cloudflare's also have a few people whose photo of what they return its managed rules
[block by mistake](#blocked-by-mistake) at 17:05, and the two [bots that change
address](#bots-that-change-address) of the WAF's. The WAF's have those too, and an office that
its [limit for the login](#checking-that-a-rate-limit-works) turns away with the bots at 09:01. A deploy replaces the targets every day at 13:55
UTC; on the last day, one of the new ones fails from 14:05.

## Docker

Each release is also an image for amd64 and arm64 on the GitHub Container
Registry:

```bash
docker run --rm -p 127.0.0.1:8642:8642 \
  -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  ghcr.io/pcmerc/local-athena
```

Then open the link it prints, `http://localhost:8642/#token=…`. The
container reads logs from `/data` and
keeps the parsed-log cache, S3 downloads, saved queries and REPL history in `/cache`; with a
named volume there, later runs import only new files. Pin a version with a
tag such as `ghcr.io/pcmerc/local-athena:0.3`.

Arguments go straight to `local-athena`, so every mode and flag works:

```bash
# terminal SQL prompt
docker run --rm -it -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache ghcr.io/pcmerc/local-athena --repl

# one query, CSV out
docker run --rm -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache ghcr.io/pcmerc/local-athena \
  -e "SELECT elb_status_code, count(*) FROM alb_logs GROUP BY 1" --format csv > status.csv
```

[GeoIP databases](#where-clients-are-geoip) and the lists of
[crawler and cloud](#fake-crawlers-and-cloud-addresses) and
[known-bad and Tor](#known-bad-addresses-and-tor-exits) addresses live in the
cache volume too. Download them into the volume the web UI runs with:

```bash
docker run --rm -v local-athena-cache:/cache ghcr.io/pcmerc/local-athena geoip download
```

```bash
docker run --rm -v local-athena-cache:/cache ghcr.io/pcmerc/local-athena ipranges download all
```

`all` is every list; `ipranges download` on its own is the crawler and cloud
ones, and `ipranges download known-bad tor` the other two. The web UI can be
running meanwhile, but reads them when it starts: stop its container and start
it again to have them. The known-bad and Tor lists change by the hour, so
repeat that daily if you go by them. For [AbuseIPDB](#abuseipdb), hand the web
UI's container your key and it fetches that list itself, at a start when the
copy is over 20 hours old:

```bash
docker run --rm -p 127.0.0.1:8642:8642 \
  -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  -e ABUSEIPDB_API_KEY \
  ghcr.io/pcmerc/local-athena --abuseipdb-key env:ABUSEIPDB_API_KEY
```

For S3 and CloudWatch Logs, hand the container your credentials as
environment variables. This works for SSO and assumed roles too:

```bash
eval "$(aws configure export-credentials --format env)"   # add --profile NAME if needed
docker run --rm -p 127.0.0.1:8642:8642 -v local-athena-cache:/cache \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  ghcr.io/pcmerc/local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --since 7d
```

A log group takes its region from `--region` (or `-e AWS_REGION`), as the
container has no AWS profile to read it from:

```bash
docker run --rm -p 127.0.0.1:8642:8642 -v local-athena-cache:/cache \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  ghcr.io/pcmerc/local-athena 'cloudwatch:/aws/lambda/*' --region us-east-1 --follow
```

Those variables hold one account's credentials. For
[several accounts in one container](#several-aws-accounts-in-one-run), give
each source a role in its account that they can assume, in a file of
sources:

```text
s3://prod-alb-logs/AWSLogs/111111111111/elasticloadbalancing/us-east-1/?role=arn:aws:iam::111111111111:role/LogReader&label=prod
s3://staging-alb-logs/AWSLogs/222222222222/elasticloadbalancing/us-east-1/?role=arn:aws:iam::222222222222:role/LogReader&label=staging
```

```bash
eval "$(aws configure export-credentials --format env)"
docker run --rm -p 127.0.0.1:8642:8642 -v local-athena-cache:/cache \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/accounts.txt:/config/accounts.txt:ro" \
  ghcr.io/pcmerc/local-athena --sources /config/accounts.txt --since 1d --follow
```

The roles' sessions are renewed as they run out, but credentials from
`export-credentials` last only as long as their own session: when they run
out, export them again and restart the container. With no role to assume,
give it your AWS profiles instead: run it as yourself, with your `~/.aws` and
a cache folder of yours, and sources that name their profiles:

```bash
mkdir -p ~/.cache/local-athena
docker run --rm -p 127.0.0.1:8642:8642 --user "$(id -u):$(id -g)" \
  -e HOME=/home/me -v "$HOME/.aws:/home/me/.aws" \
  -v "$HOME/.cache/local-athena:/cache" \
  -v "$PWD/accounts.txt:/config/accounts.txt:ro" \
  ghcr.io/pcmerc/local-athena --sources /config/accounts.txt --since 1d --follow
```

Run `aws sso login` on your machine first if your profiles use SSO; the
container renews the credentials as they run out, which is why `~/.aws` is
not read-only there (it is enough for access keys and roles). The image's
`/data` is read only when no source is given.

Good to know:

- Inside the container the UI listens on `0.0.0.0` so the published port can
  reach it. `-p 127.0.0.1:…` keeps it on your machine; `-p 8642:8642` would
  share it with your network, where the token travels in plain HTTP. Either
  way it answers only to `localhost`, IP addresses and the host's own name;
  reaching it by another DNS name (say, behind a proxy) needs
  `--allow-host that.name`.
- Open the link it prints (with `-d`, find it with `docker logs`): the
  `#token=…` part is what lets the page query. The link uses the container's
  port. If you publish another one (`-p 127.0.0.1:9000:8642`), change the
  port and keep the rest. With a volume for `/cache`,
  `-e LOCAL_ATHENA_KEEP_TOKEN=true` keeps the link across container
  restarts ([more](#keeping-the-link-across-restarts)).
- It runs as a non-root user (uid 65532) on a distroless base, with no shell.
  Your logs only need to be world-readable. To write into a bind mount, as
  `sample` does or with a host folder for `/cache`, add
  `--user "$(id -u):$(id -g)"`.
- The image sets its defaults through environment variables
  (`LOCAL_ATHENA_SOURCE=/data`, `LOCAL_ATHENA_HOST=0.0.0.0`,
  `LOCAL_ATHENA_NO_BROWSER=true`, `LOCAL_ATHENA_CACHE_DIR=/cache`,
  `LOCAL_ATHENA_QUERIES=/cache/queries`,
  `LOCAL_ATHENA_ALLOWLIST=/cache/allowlist.txt`,
  `LOCAL_ATHENA_HIDE_PATHS=/cache/hide-paths.txt`,
  `LOCAL_ATHENA_TEAM_DIR=/cache/team`). Every
  flag works that way, e.g. `-e LOCAL_ATHENA_MEMORY_LIMIT=4GB`. A command run
  in the same container (`docker exec NAME /usr/local/bin/local-athena check`)
  leaves the settings of the web UI (following, alerts to send, the digest,
  team mode…) to it, and takes the rest.

### Hiding personal data with `docker run`

[Hidden](#hidden-paths) paths, names and numbers work in the container as they do
elsewhere, from a file that it can see. [Draft one](#finding-what-to-hide) from your
logs, and read it through:

```bash
docker run --rm -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  ghcr.io/pcmerc/local-athena hide > hide-paths.txt
```

Leave out `-t` and `-it` there: with a terminal, Docker puts what the command says of its
progress into the file too. Then mount the file and name it:

```bash
docker run --rm -p 127.0.0.1:8642:8642 \
  -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  -v "$PWD/hide-paths.txt:/config/hide-paths.txt:ro" \
  ghcr.io/pcmerc/local-athena --hide-paths /config/hide-paths.txt
```

The container runs as another user, so when it says `permission denied`, let everyone
read the file: `chmod 644 hide-paths.txt`.

**Hide…** on the dashboard can't add to a file that is mounted like that. To add patterns
there, copy the file into the cache volume instead, once:

```bash
docker run --rm -i -v local-athena-cache:/cache \
  ghcr.io/pcmerc/local-athena settings replace hide-paths - < hide-paths.txt
```

From then on it is read at every start with that volume, with no mount and no
`--hide-paths`. `settings print hide-paths` prints it.

- Use one volume for all of it. The draft reads your logs before anything is hidden, and
  they are in the cache as they were until the next start with the patterns, which reads
  them again and [clears the old text](#hidden-paths).
- For S3, give both commands your credentials in place of the `/data` mount, as above, and
  the source: `hide s3://my-bucket/AWSLogs/… --since 7d` for the draft.

### Docker Compose

[`docker-compose.yml`](docker-compose.yml) sets all of that up: the port on
`127.0.0.1`, your logs read-only on `/data`, and a named volume for the cache.

```bash
LOGS=./logs docker compose up        # then open the link it prints
```

Settings come from your shell or a `.env` file next to `docker-compose.yml`.
[`.env.example`](.env.example) has every one, explained and commented out. If
you have no `.env` yet, copy it, and take the `#` off the lines you want:

```bash
cp .env.example .env && chmod 600 .env
```

`docker compose up -d` applies them, now and after each change. Git ignores
`.env`, as it can hold secrets.

`LOGS`, `SOURCE` (an `s3://` prefix or a `cloudwatch:` group instead of a
folder; `AWS_REGION` says where the group is), `SOURCES`, `SINCE`, `PORT` and
`IMAGE` are the basic ones, and AWS credentials in your shell pass
through when set. `SOURCES` names a [file of sources](#several-aws-accounts-in-one-run)
on your machine, which is mounted read-only and read in place of `LOGS` and
`SOURCE`; with a role in each account, one set of credentials reads them all:

```bash
eval "$(aws configure export-credentials --format env)"
SOURCES=./accounts.txt SINCE=1d docker compose up
```

`HIDE_PATHS` and `ROUTES` name files on your machine too, read-only in the
container: the [paths](#hidden-paths) and
[text](#hidden-text-and-addresses) to hide, and your app's
[routes](#route-rules). They must be readable by everyone (`chmod 644`), as
the container runs as another user. Without `HIDE_PATHS`, the patterns are in
`/cache/hide-paths.txt`, in the cache volume, where **Hide…** on the dashboard
adds to them. To [draft one](#finding-what-to-hide) from the same logs:
`docker compose run --rm -T local-athena hide > hide-paths.txt`. And to
[list the words](#only-the-wording-of-messages) that `strict messages` hides:
`docker compose run --rm -T local-athena hide words`.

`docker compose up --build` builds the image from your
checkout instead of pulling it; `docker compose down -v` also deletes the
cache, with all that is in its volume. To [clear](#clearing-the-cache) the logs alone,
and keep the team, saved queries and patterns:

```bash
docker compose stop
```

```bash
docker compose run --rm local-athena cache clear --all
```

To build the image yourself: `docker build -t local-athena .`

#### Address lists with Docker Compose

Countries and networks, fake crawlers, clouds, known-bad addresses and Tor
exits need lists, which go into the cache volume. Get them from the folder
that has `docker-compose.yml`, whether local-athena is up or not:

```bash
docker compose run --rm local-athena geoip download
```

```bash
docker compose run --rm local-athena ipranges download all
```

It reads them when it starts, so if it was up, restart it, and open the new link
the second command shows:

```bash
docker compose restart local-athena
```

```bash
docker compose logs --tail 20 local-athena
```

For the same link after every restart, add `LOCAL_ATHENA_KEEP_TOKEN: "true"`
under `environment:` in `docker-compose.yml` (see
[Keeping the link across restarts](#keeping-the-link-across-restarts)).

- **Known-bad and Tor lists** change by the hour. To have new ones each
  morning, put this in your crontab, on one line and with your own path
  (`-T` is for cron, which has no terminal):

  ```
  15 6 * * * cd /srv/local-athena && docker compose run --rm -T local-athena ipranges download known-bad tor && docker compose restart local-athena
  ```

- **Crawler and cloud lists** change every few days, and the **GeoIP
  databases** monthly: run their downloads again now and then.
- **AbuseIPDB** takes an [API key](#abuseipdb): put `ABUSEIPDB_API_KEY=…` in
  `.env`. Its list is fetched when local-athena starts and the copy is over 20
  hours old, so a restart each morning has a new one too.

`docker compose down -v` deletes the lists with the rest of the cache volume.
Plain `docker run` has a volume of its own, so lists downloaded that way
aren't in this one.

#### An encrypted cache with Docker Compose

`LOG_CACHE_KEY` in `.env` [encrypts the cache](#encrypting-the-cache) in the volume,
with that key, and keeps S3 logs out of it altogether:

```bash
echo "LOG_CACHE_KEY=$(openssl rand -base64 32)" >> .env && chmod 600 .env
```

The log says `The cache is encrypted` when it next starts. That start reads the logs
again, into a cache of its own. To remove the plain one from before:

```bash
docker compose run --rm local-athena cache clear --all --plain
```

- To change the key later, make a new one, and keep a copy of it. Stop local-athena, have
  it change the key, then put the new one in `.env` in the old one's place:

  ```bash
  export NEW_KEY="$(openssl rand -base64 32)" && echo "$NEW_KEY"
  ```

  ```bash
  docker compose stop
  ```

  ```bash
  docker compose run --rm -e NEW_KEY local-athena cache rekey --to env:NEW_KEY
  ```

  ```bash
  docker compose up -d
  ```

  [Changing the encryption key](#changing-the-encryption-key) says what that covers.
- To [turn encryption off](#turning-encryption-off), stop local-athena, have it put
  everything in plain text, and take `LOG_CACHE_KEY` out of `.env`:

  ```bash
  docker compose stop
  ```

  ```bash
  docker compose run --rm local-athena cache decrypt
  ```

  ```bash
  docker compose up -d
  ```
- Keep a copy of the key where you keep passwords. Without it the cache can't be read,
  and the logs are read from S3 again. What isn't in the logs is lost with it: the
  events and notes you added on the dashboard, which findings are closed, the saved
  queries, the patterns to hide, the allowlist, the team list and its access log, and the reports in `REPORTS`.
- The key is in `.env`, on the same machine as the volume. So it protects copies and
  backups of the volume alone, but not from anyone who has `.env` as well: someone who
  can read it or run Docker on this machine, or a backup of the whole disk.
- What was there before is taken over: events, notes and silences you added on the
  dashboard, closed findings, the block list, the country rule and the IP sets that are watched, saved queries, the patterns and the allowlist in the volume, the team list,
  its access log, and the reports in `REPORTS`. That start encrypts them, checks that it
  can read them back, and deletes the plain copies. The log says how many.
- Once the patterns or the allowlist are encrypted, it doesn't start without the key:
  with no patterns to go by, it would show what they hide.
- To have the saved queries in plain text again, in one file on your machine:

  ```bash
  docker compose run --rm -T local-athena queries export - > queries.sql
  ```
- The [kept reports](#encrypted-reports) open in the web UI. To have one as a file, take
  its name from the list:

  ```bash
  docker compose run --rm -T local-athena reports list
  ```

  ```bash
  docker compose run --rm -T local-athena reports export - NAME > report.html
  ```
- To read or change the patterns to hide by hand (`allowlist` works the same way):

  ```bash
  docker compose run --rm -T local-athena settings print hide-paths > patterns.txt
  ```

  ```bash
  docker compose run --rm -T local-athena settings replace hide-paths - < patterns.txt
  ```
- The container downloads DuckDB's httpfs extension from `extensions.duckdb.org` the
  first time, into the volume.
- What stays in plain text is [listed below](#encrypting-the-cache). Here that is mostly
  the files you mount: your logs, and `HIDE_PATHS`, `ROUTES` and `SOURCES`.

#### Alerts with Docker Compose

[Alerts](#alerts), the [daily digest](#daily-digest) and [reports](#a-report-with-each-alert)
are settings in `.env`, next to `docker-compose.yml`:

```ini
SOURCE=s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/
SINCE=1d
ALERT=5xx>2%, stale>20m
NOTIFY=https://hooks.slack.com/services/T000/B000/XXXX email:ops@example.com
DIGEST=09:00 Europe/Berlin
SMTP_HOST=smtp.example.com:587
SMTP_USER=alerts@example.com
SMTP_PASSWORD='…'
ALERT_REPORT=redacted
REPORTS=./reports
REPORTS_KEEP=30d
RESTART=unless-stopped
```

```bash
docker compose run --rm local-athena notify-test    # a test message to each NOTIFY
```

```bash
docker compose up -d
```

| Setting | |
| --- | --- |
| `ALERT`, `SLO`, `MAINTENANCE` | the rules, objectives and quiet hours, as `--alert`, `--slo` and `--maintenance` take them, separated by commas |
| `NOTIFY` | where to send them, as [`--notify`](#sending-alerts-slack-teams-discord-pagerduty-opsgenie-email-or-a-webhook) takes it, with a space between several |
| `DIGEST` | the time of the [daily digest](#daily-digest); UTC unless it names a zone |
| `ALERT_LINK` | the address the [messages' links](#a-link-to-the-dashboard) open: `http://localhost:8642/` (or your `PORT`) if they are for you alone. With [team mode](#team-mode-with-docker-compose) it is `TEAM_URL` unless you say otherwise |
| `ALERT_REPORT` | `redacted` or `full`: an [incident report](#a-report-with-each-alert) with each, attached to email. `redacted,link` has email [link to it](#a-link-instead-of-the-report) instead, as it does with `LOG_CACHE_KEY`, given `REPORTS` and an address (`TEAM_URL` or `ALERT_LINK`) |
| `REPORTS` | a folder on your machine to keep those reports in, which the web UI lists and the messages link to |
| `REPORTS_KEEP` | how long to keep each, such as `30d`; for good unless it is set |
| `REPORTS_GROUP` | the group that folder is shared with, on Linux (below) |
| `SMTP_HOST`, `SMTP_FROM`, `SMTP_USER`, `SMTP_PASSWORD` | the mail server for `email:` and for sending [abuse reports](#reporting-a-client-to-its-network), the `LOCAL_ATHENA_SMTP_…` [variables](#sending-alerts-slack-teams-discord-pagerduty-opsgenie-email-or-a-webhook) |
| `FOLLOW`, `FOLLOW_EVERY` | looking for new logs: on with `ALERT`, `NOTIFY` or `DIGEST` unless `FOLLOW=false`, every minute unless `FOLLOW_EVERY` says otherwise |
| `RESTART` | `unless-stopped` starts it again after a crash or a reboot (Compose's own setting; `no` by default) |

- `.env` then holds secrets: git ignores it here, and `chmod 600 .env` keeps it
  from others on the machine. Put single quotes around a value with a `$` or a
  `#` in it. The webhook goes in as it is, not as `env:NAME`, which would name
  a variable the container doesn't have.
- On Linux the container runs as a user of its own (65532), so make the
  reports folder first, for your group to share with it. You can then read
  what it writes there, and others can't:

  ```bash
  mkdir -p reports && chmod 2770 reports && echo "REPORTS_GROUP=$(id -g)" >> .env
  ```

  Docker Desktop on macOS and Windows needs no `REPORTS_GROUP`.
- `docker compose logs` shows the rules being watched, where they are sent,
  and every alert. A setting that can't be right stops the container (with
  `RESTART`, again and again), and the log says which and why.
- `docker compose exec local-athena /usr/local/bin/local-athena check` checks
  the same rules at once, next to the running one.

#### Team mode with Docker Compose

[Team mode](#team-mode) shares the web UI with a few people over HTTPS, each
with a link or a sign-in of their own. In `.env`, say which port your team
reaches it at, and at what address:

```ini
TEAM=8643
TEAM_URL=https://athena.example.com:8643/
```

```bash
docker compose up -d
```

```bash
docker compose exec local-athena /usr/local/bin/local-athena team add "Alice Ng"    # prints Alice's link, once
```

`docker compose logs` shows the certificate's fingerprint, for teammates to
check. The other [`team` commands](#team-mode) work the same way, and so does
the **Team** button on your own page, which stays on `localhost`.

| Setting | |
| --- | --- |
| `TEAM` | the port on your machine for the team address, which turns team mode on: `8643`, or `192.168.1.20:8643` for one of its addresses only |
| `TEAM_URL` | that address as your team's browsers have it: `https://athena.example.com:8643/`, or `https://192.168.1.20:8643/` with no name for it. Their links, [alerts' links](#a-link-to-the-dashboard), the self-signed certificate and single sign-on go by it, and `TEAM` needs it |
| `TEAM_CERT`, `TEAM_KEY` | a certificate and its key (PEM files) from your own CA, in place of the self-signed one |
| `TEAM_GROUP` | on Linux, the number of the group that can read `TEAM_KEY` (below) |
| `SSO_ISSUER`, `SSO_CLIENT_ID`, `SSO_CLIENT_SECRET` | [single sign-on](#single-sign-on). The redirect URI to give the provider is `TEAM_URL` and then `sso/callback` |
| `SSO_VERIFIED_CLAIM` | the claim that says the address is verified: `xms_edov` for Entra ID |

- The team list, its access log and the self-signed certificate are in the
  cache volume, so they outlast the container, and `docker compose down -v`
  deletes them.
- On Linux the container reads `TEAM_KEY` as a user of its own (65532), by the
  key's group:

  ```bash
  chmod 640 team.key && echo "TEAM_GROUP=$(id -g)" >> .env
  ```

  One group serves for this and for `REPORTS`: if `REPORTS_GROUP` is set, it is
  the one used. Docker Desktop on macOS and Windows needs neither.
- With `ALERT` and `NOTIFY` too, each message opens the dashboard for whoever on
  the team clicks it, and with `ALERT_REPORT` and `REPORTS` the
  [report](#a-report-with-each-alert) kept of it.
- The access log has each request's address as the container sees it. With
  Docker Desktop, and some other setups, that is Docker's own for everyone, and
  then twenty wrong links in a minute from one person hold everyone off for the
  rest of it.

## The browser UI

**`Ctrl/⌘+K`**, or **Search** at the top left, goes anywhere by some of its
name: a log, a panel or chart (of this dashboard or another log's), a time range,
a saved query or an example, and what the buttons do, such as saving a report or
dark colors. Type an IP address for [all your logs say of
it](#everything-about-one-client), a request's ID to [trace it](#trace-a-request), or
a day (`2026-12-15`) for its digest, or a path (`/customers/20418`) for [who opened
it](#who-opened-a-record). It looks through what the page has already:
what you type is neither sent nor kept until you open an address, an ID, a day or a path.

**A client or a request you click** opens at the side, over the page you were on,
which stays as it was. Another one, on the page or in the panel, takes its place;
**←** or the browser's Back goes to the one before, and `Esc` or **✕** closes it. The
panel has the same [trace](#trace-a-request) or [client page](#everything-about-one-client)
as the views of those names, with a link to copy and, for a trace, its report;
**⤢** opens it as a page of its own. Drag the panel's left edge to make it wider or
narrower (or use `←` and `→` when the edge has the focus): the browser remembers the
width, and a double-click on the edge brings back the usual one. In a narrow window
it takes the whole width.

**Long values are there in full** in these lists, a log line (its first 4,000
characters) or a URL on as many lines as it needs. A column that says the same in every row, such as the log group,
is told of once over the list (*The same in every row*), and an empty one is named
there too, which leaves the room to the rest. On a phone a log line comes under its
time and client, not beside them.

<img src="docs/images/user-lines.png" width="900" alt="What the application's log says of one user: each line in full beside its time, address and login, with the log group and stream, the same in every row, told of once above the list">

**On the left** are the views (Dashboard, [Map](#the-map), Trace, Client, Digest, SQL, and Reports
when some are kept), and under them your logs by kind, with how many entries
each holds: click one for its dashboard. The button at the top folds the list
away to icons. At the foot are the source and its dates, **Reload logs**,
light or dark, and the text size. In a narrow window the list opens from ☰.

**On top** is what the view needs: for the dashboard the time range, **Copy
link**, **Report**, and **⋯** for the rest (**Events**, **Test an alert**, **Load
test**, [**Who opened a record**](#who-opened-a-record)). **Redact** is at the right end.

It opens on the **Dashboard**, built for "what just happened?". Its panels are in
sections (Overview, Errors, Speed, Security, Clients and so on, as the kind of log
has them). The row of names over them jumps to one, and says how many of the
Security lists found something; click a section's heading to fold it away, which
the browser remembers. **ⓘ** on a panel explains what it shows and how it counts,
and **SQL** opens its query in the editor. On show are:

- Six figures for the time range: requests, 5xx and 4xx rates (5xx split into
  the load balancer's own and the targets'), p95 and p99 target response
  time, and distinct clients, each compared with the same length of time just
  before.
- With `--slo`, a tile per [objective](#objectives-and-error-budgets): the
  error budget left, the share of good requests, and the burn rate over the
  newest 5 minutes to 6 hours. Hover it for the numbers behind it. A
  [board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs) shows
  the objectives for its own logs.
- **Compare with**, in the time range, picks what those figures and **What changed**
  compare against: the period just before (the default), the same hours **a
  day earlier** or **a week earlier**, which tells a normal Monday-morning
  peak from a real problem, or a period **from a time** you pick, as long as
  the range. The two never overlap: a day earlier can't be compared with a
  week-long range, so that falls back to the period just before and says so.
  Links and the incident report keep the choice.
- **Side by side**, under it, puts a second, dashed line on the charts:
  **the period compared with**, moved onto the same times, so this afternoon
  and the same hours yesterday (or last week) share one axis; or **another
  load balancer** (bucket, distribution, API, host; on the boards, web ACL,
  flow log, firewall, VPC, account or log group) over the same range and filters. The request
  chart gets the other's total, the error rate chart its 5xx rate and the
  response time chart its p95; on the boards of the other logs, the total
  and each line. Hovering a bucket shows both.
  Pick the load balancer to look at above the panels, and the one to
  compare it with here: with **All load balancers** picked, it is all of
  them beside one. Links keep the choice (`side=compare` or
  `side=group:<name>`).
- Charts of requests by status, error rate and p50/p95/p99 response time,
  with the worst bucket called out. **Where the time goes** splits the
  average request into its parts, as the logs time them: the load balancer
  taking the request, the target (or back end) answering, and the response
  going back for ALB and Classic ELB; to the first byte and the rest for
  CloudFront; S3's own processing and the transfer for S3. A slowdown at
  the target and one in the load balancer or on the network look the same
  on the response time chart, not on this one. A panel lists the paths that
  took the most time all told (requests × time), each split the same way:
  where a slowdown costs most.
- The **normal range**, a grey band behind the request, error rate and p95
  charts: the lowest to highest at the same time of day over the previous
  7 days of logs, with the same filters. It tells a Monday-morning peak or a
  nightly batch's errors from something new. A red dot marks a bucket well
  outside it: past it by more than chance would put it (two standard errors
  for the 5xx rate, a quarter for p95, and only with 20 requests or more in
  the bucket), so the dots stay on what is unusual. **What changed** sums
  them up, and hovering a bucket shows its normal range. It needs logs from
  3 earlier days at those times, and shows for ranges up to 2 days.
- **5xx by target** is a heatmap: a row per target (edge location for
  CloudFront, operation for S3), a column per slice of the range, darker
  the higher that slice's 5xx rate (full at 25%). One bad instance stands
  out as a dark row even when the total error rate looks mild. It shows the
  8 busiest targets and the 4 with the most 5xx. Hover a cell for its
  figures; click it to zoom in on that target then, or click a name to
  filter by it. Drag across a chart to [explain](#explain-a-spike) or zoom
  in on that stretch, or click a bar to look at the few minutes around it
  at finer resolution. **Back** (or `Esc`) undoes a zoom.
- **How long requests took** is a heatmap of response times: a column per
  slice of the range, a row per band of times (1–2.5 ms up to 60 s and
  slower), darker the more of that slice's requests took that long. It
  shows what a p95 line smooths over: two speeds of request (a cache hit and
  a miss), a slow minority, or requests piling up at a timeout. A cell where
  most requests were 5xx is red. Click a cell to see only those requests,
  in that slice of time: every panel then answers *which paths, targets and
  clients were slow*. The **Response time** filter (`latency=0.5-1` in a
  link, in seconds; `10-` for 10 s and slower) stays until you remove it.
  With the target filter on, it is that target's heatmap.
- **What changed**: the range against the period it is compared with. It
  lists what moved most: a target whose 5xx rate jumped, a path that got
  slow, a status code that appeared, a client, user agent or
  [kind of client](#kinds-of-client) that turned up with a flood of
  requests or went quiet. A rate counts only when it rose
  above both its own rate before and everyone else's now. So when one
  target fails and every path fails with it, the target is listed, not each
  path. Click a row to filter by it. Over a long range a short spike can be
  lost; drag across it on a chart and pick **Explain this** (below).
- <a id="application-errors"></a>**Application errors behind the 5xx**: with
  [CloudWatch Logs](#straight-from-cloudwatch-logs) among the sources, the
  errors your applications logged for the requests that failed, and how many
  requests each one is behind. It [follows](#following-a-request-into-the-application-logs)
  every request with a 5xx into the logs, as a trace does for one, and
  counts it under the first error logged for it, since the later ones mostly
  follow from that. Errors that differ only in their numbers and IDs are one
  row, as on the CloudWatch board. Under a message is the warning that most
  often came just before it: *Task timed out after # seconds*, after *no
  answer from inventory.internal*. Click an error to see its lines on the
  CloudWatch board over the same range, or **Trace** for the newest request
  with it.
  - The rows add up to every request that failed. Those with lines but no
    error in them have a row, and so do those that no line names: the load
    balancer may have answered itself, or the application doesn't log the
    request's ID. When that is all of them, the panel says what to log.
  - The filters pick the requests, so it can be for one path or target. With
    a 4xx status picked, it is for those.
  - It reads the newest 5,000 of the requests that failed, and says so when
    there are more. The panel is there for the logs whose requests have an
    ID: ALB, API Gateway, CloudFront, S3, Envoy and Cloudflare.
- **New paths**: paths asked for in the range that no earlier log line went
  to, as the other panels group them (`/orders/{n}`, or your
  [routes](#route-rules)). They come in two groups. **Answered** paths got a
  2xx or 3xx from a target: a new endpoint that went out with a deploy, or
  something that shouldn't be reachable at all (`/.env` answered 200). The
  load balancer's own redirects, HTTP to HTTPS say, don't count, so a probe
  on port 80 isn't taken for an answer. **Not answered** paths got only
  4xx or 5xx: mostly scanners trying their list. Each row gives when it was
  first asked for, the requests, the statuses and the clients; click it to
  filter by it. It needs logs from before the range to compare with, so a
  range that starts at the first log line has none; the dashboard's
  filters apply to both the range and what came before it.
- Tables of errors by status and reason, paths with the most errors and the
  slowest paths (numbers and UUIDs grouped, so `/orders/{n}`, or by your
  app's own [routes](#route-rules)), targets,
  clients and user agents (each with its kind, software and operating
  system). Click a row to filter the whole dashboard by it;
  **SQL** takes the panel's query to the editor. Headings say what a column
  is (**Target 5xx**), and the query has its name in the logs.
- **Kinds of client**: requests by browsers, phones and tablets, bots and
  scripts, with each kind's busiest software. Click one to see only that
  kind. See [Kinds of client](#kinds-of-client).
- **Suspicious clients**: clients flagged for what they did, not how much.
  The signals are probing for secrets and admin pages (`/.env`, `/.git/`,
  `/wp-login.php`, `/phpmyadmin`, backups, path traversal and the like), an
  [attack](#attacks-logins-and-secrets-in-urls) in the URL or user agent
  (SQL injection, Log4Shell, …; one request is enough), a
  scanning tool's user agent (sqlmap, Nikto, Nuclei, zgrab, …), mostly 4xx
  answers (20+ requests, at least half 4xx), a burst (60+ requests in a
  minute and 10× the usual client's busiest minute), requests the WAF
  blocked, when WAF logs are loaded alongside, with the crawler lists,
  saying it is Googlebot (or bingbot, Applebot, GPTBot, …) from an address
  that crawler's company doesn't publish (see
  [Fake crawlers and cloud addresses](#fake-crawlers-and-cloud-addresses)), or,
  with the known-bad lists, an address on Spamhaus DROP, Feodo Tracker or
  [AbuseIPDB's list](#abuseipdb)
  (see [Known-bad addresses and Tor exits](#known-bad-addresses-and-tor-exits)), or,
  with GuardDuty's or Security Hub's findings among the logs, an address
  [one of them names](#amazon-guardduty-findings). Each row says why it was
  flagged, and how much there is to it: a
  [risk score](#risk-scores-and-repeat-offenders) from 0 to 100, highest first.
  These are leads to look at, not verdicts: an uptime checker
  polling a missing page looks like a failing client. **Block…** turns
  them into files for an AWS WAF IP set, or for nginx, HAProxy, Envoy, Traefik or
  Cloudflare, and **Check a block…** says who on a list
  you have [still gets through](#checking-that-a-block-works), or
  [has gone quiet](#taking-addresses-off-again); see
  [Blocking suspicious clients](#blocking-suspicious-clients). **Rate limit…**
  works out [a limit for a page](#a-rate-limit-for-one-page) that bots hammer, and says
  [whom one in place turned away](#checking-that-a-rate-limit-works).
  **Whois** on a row says who holds the address; see
  [Who holds an address (whois)](#who-holds-an-address-whois), and
  **AbuseIPDB**, with an API key, what people have reported of it.
  **Report…** writes to [its network's abuse contact](#reporting-a-client-to-its-network),
  and **Reports sent** says whether those you reported came back, and
  makes files to block those that did.
  **Client** on a row shows everything every log says about the address;
  see [Everything about one client](#everything-about-one-client).
- **Repeat offenders**: the clients that were flagged on earlier days too. See
  [Risk scores and repeat offenders](#risk-scores-and-repeat-offenders).
- **What got through**, **Record walking** and **Bulk downloads**: of all that
  scanners and attackers try, what was given something; the clients that open
  one patient, document or order after another; and those that take far more
  than the rest. A client in them is a suspicious client too. See
  [What got through, and who takes too much](#what-got-through-and-who-takes-too-much).
- **Slow, steady bots** and **Groups acting together**: clients that stay under
  every limit, by going slowly or by sharing the work. See
  [Slow bots and groups](#slow-bots-and-groups-of-addresses).
- **Request smuggling**, for ALB logs: requests crafted so that the load
  balancer and the server behind it read them differently. See
  [Request smuggling](#request-smuggling).
- **Visitors who may be blocked by mistake**, for Cloudflare's logs: its rules that turn away
  people who do nothing wrong. See [When a rule turns away real visitors](#blocked-by-mistake).
- **TLS fingerprints**, for Cloudflare's logs: the clients by their software rather than their
  address, first those that look like one bot at many addresses. See [Bots that change
  address](#bots-that-change-address).
- **Trap paths** and **Unexpected countries**, once you say which
  [paths nobody would open](#trap-paths) and which
  [countries you serve](#unexpected-countries).
- **Attack attempts**, **Login abuse** and **Secrets and personal data in
  URLs**: requests carrying SQL injection, cross-site scripting, Log4Shell
  and the like (any that got a 2xx or a 5xx first), clients guessing
  passwords and credential stuffing spread over many addresses (any with a
  2xx first), and URLs that leak a password, token, key or email address.
  See [Attacks, logins and secrets in URLs](#attacks-logins-and-secrets-in-urls).
- **Hide…** on a path keeps it, and those like it, out of every view from
  then on: for paths with patient data or the like in them. Their requests
  still count. **Hide…** at the top looks through the logs for
  [names, record numbers and the like](#finding-what-to-hide) too. See
  [Hidden paths](#hidden-paths), [hidden text and addresses](#hidden-text-and-addresses)
  and [only the wording of messages](#only-the-wording-of-messages).
- **TLS**, for the question before tightening a load balancer's security
  policy: who would it cut off? **TLS versions and ciphers** lists what
  clients connected with (`none` is plain HTTP), noting old protocols (TLS
  1.0 and 1.1), TLS 1.2 ciphers without forward secrecy (no ECDHE) and CBC
  ciphers. **What a stricter TLS policy would turn away** counts the
  requests and clients that a TLS 1.2 minimum, a strict TLS 1.2 policy
  (forward secrecy and GCM or ChaCha20 only, like AWS's `…-Res-…` policies)
  and TLS 1.3 only would each refuse. **Clients on TLS 1.0 and 1.1** names
  them, with their user agent: often one old integration rather than many
  browsers. Click a version to filter by it (`tls=TLSv1` in a link, or
  `none`). For ALB, Classic ELB, CloudFront, S3 access, VPC Lattice, HAProxy, Envoy,
  Traefik and Cloudflare logs, where they record TLS; NLB TLS logs have SQL
  samples for the same. Check the cipher list of the AWS policy you have in
  mind before you switch.
- **Your own panels**: pin a [saved query](#saved-queries) and it runs on the
  dashboard over the range and filters on show, as a table, bars or a line.
- Ranges from the last 15 minutes to the last 7 days *of the logs* (not of the
  clock, since logs are often a few days old), all of them, or exact UTC
  times. With several load balancers in the logs, a picker narrows to one.
- The address bar keeps the range, filters and table
  (`#dashboard&last=3600&status=5xx`), so a reload or a bookmark comes back
  to the same view. **Copy link** copies a link with the exact times on show
  (`from=…&to=…`), for an incident channel: anyone running local-athena on
  the same logs sees the same minutes. The link holds no token or data, only
  the view, and it opens on whatever port local-athena is running on there
  (8642 unless changed), in a browser that has opened that run's printed
  link. With [`--encrypt-cache`](#encrypting-the-cache) the address bar has only
  the view (`#dashboard`), as [the browser writes it down](#what-the-browser-keeps):
  a reload still comes back to the same view, a bookmark doesn't, and **Copy
  link** works as always.
- **Events** mark moments on the charts (a deploy, a config change, when
  someone was paged) as dashed lines with their labels, and list them in a
  chart's tooltip. **Shift+click** a chart to mark that minute, or open
  **Events** in the **⋯** menu to add one at any time, or delete one.
  - **Timeline notes:** an event you add can carry a note of what you saw
    and what you tried, in as many lines as it takes (up to 4,000
    characters). **Edit** (or **Add note**) changes an event's time, label
    or note later, and the list says when it was edited. A chart's tooltip
    shows the start of the note, and reports have it in full: the HTML in
    the events table, the Markdown as a quote under each event. A redacted
    report redacts notes as any text, so an address in one becomes a label.
  - Events you add are saved for this source under `--cache-dir/events/`
    (readable by you only), so they are there next time.
  - `--events deploys.csv` reads more from a CSV file, one per line (`time,label`),
    for example from a CI pipeline. The file is read again with every
    reload, and with `--follow` every check, so new lines show up by
    themselves. These are read-only in the UI. Example:

    ```csv
    time,label
    2026-12-15T14:05Z,Deploy v1.4.2
    2026-12-15 14:40,"Rollback to v1.4.1, cache flushed"
    ```

    Times are UTC (`2026-12-15T14:05Z`, `2026-12-15 14:05`, or RFC 3339
    with any offset).
  - **Copy link** carries the events in the range (up to 20), so whoever
    opens it sees them too, greyed until they **Save** them. Reports list
    them and show them on the charts.
  - In SQL they are the `events` view (`time`, `label`, `source`, `note`,
    `author`), to line them up with the logs.
  - **Deploys are found by themselves** in ALB and Classic ELB logs: new
    targets starting to take requests and old ones stopping, close
    together, show as green dotted lines ("Deploy? 3 targets in, 3 out",
    or "Targets added" / "Targets gone" for scaling). The tooltip and the
    report list which targets. A target counts as coming or going after 30
    minutes without a request from it (more for one that is seldom asked),
    so check a busy one's health too: a target failing its health checks
    also goes quiet. They are worked out from the logs each time, so links
    don't carry them; untick **Mark target changes** in **Events** to hide
    them.
  - <a id="cloudtrail-marks"></a>**Infrastructure changes from CloudTrail**: with CloudTrail logs among
    the sources (`AWSLogs/<account>/CloudTrail/…`), the calls that changed
    something show as purple dotted lines, such as
    "RevokeSecurityGroupIngress (ec2)", with who made the call, what it
    changed (the security group, target group, service, role, …), the
    region and the account in the tooltip and the report. Only calls that
    worked and wrote something are marked, never reads or calls that were
    denied, and the latest 200 in the range at most; the dashboard's filters
    don't apply to them. Which calls count is up to `--cloudtrail-marks`.
    By default it is changes to networking (security groups, routes, network
    ACLs, gateways, endpoints, WAF, CloudFront distributions), load
    balancers and auto scaling, compute and containers (instances, launch
    templates, ECS services and task definitions, EKS, Lambda functions),
    IAM, Route 53, certificates and deployments (CodeDeploy,
    CloudFormation, Elastic Beanstalk, API Gateway). Rules are
    `service:Call`, with `*` matching anything; given as they are they
    replace the defaults, with `+` before each they add to them, and `off`
    marks none:

    ```bash
    local-athena ./logs --cloudtrail-marks +rds:Modify*,+s3:PutBucketPolicy   # the defaults and these
    local-athena ./logs --cloudtrail-marks ecs:UpdateService,codedeploy:*     # only deploys
    ```

    Untick **Mark infrastructure changes** in **Events** to hide them.
  - **Targets that failed their health checks**: with
    [ALB health check logs](#alb-health-check-logs) among the sources, each
    stretch a target kept failing shows on the ALB charts as a red dotted
    line where it began, next to your 5xx errors, with why it failed, how
    many checks and for how long in the tooltip and the report. **Checks**,
    next to it in **Events**, opens that target's health checks. A target
    has to fail three checks to be marked, a new one that fails for less
    than 10 minutes while it starts isn't, and at most the 50 longest in
    the range are. The dashboard's load balancer and target filters apply.
    Untick **Mark failed health checks** to hide them.
- **Before/after**: next to each event, deploy and change in **Events**, it
  compares the requests either side of that moment (30 minutes by default,
  from 15 minutes to a day) and says in plain words whether things got
  worse, better or neither:
  - When new targets started taking requests then (a deploy found in the
    logs, or your own event at the same time), *after* is their requests,
    so the new version is measured on its own. The old targets still
    serving after it (a rolling deploy) are shown alongside: if they got
    worse too, the cause may be something other than the deploy, and it
    says so. With no new targets, every request after is compared with
    every request before.
  - The verdict looks at the 5xx rate (worse when the rise is clear by a
    two-proportion test, at least half a point, and half as much again)
    and at p95 (a quarter longer and at least 20 ms). With fewer than 50
    requests either side it says there are too few to tell; pick a longer
    window.
  - It names the path with the most extra 5xx and, with several new
    targets, one that answered most of them.
  - A table of the figures either side (requests, 5xx, 4xx, p50, p95,
    p99), then **Paths** (the most extra 5xx first, with what changed:
    more or fewer 5xx, slower, faster, new) and **Targets** (new, kept or
    gone, with their 5xx and p95 after). Click a path or target to filter
    the dashboard by it; the comparison follows the filters, but for status
    and response time, which would decide the answer.
  - The [boards](#before-and-after-on-the-boards) for the other logs have
    it too, for their own figures.
  - Links carry it (`deploy=` and `dwin=`), so it opens again for whoever
    you send them to. The sample's last-day deploy shows one new target
    failing (pick **2 h either side**: the sample is small).
- <a id="explain-a-spike"></a>**Explain a spike**: drag across a stretch of
  any chart, and a small menu offers **Explain this** and **Zoom in**.
  Explain compares the stretch with the rest of the range on show, with the
  same filters, by the measure *What changed* uses: a path, target, client
  or user agent whose error rate (or, for paths and targets, share of slow
  responses) rose above both its own rate in the rest of the range and
  everyone's in the stretch, and values whose share of the requests (or of
  the error responses, for status codes) is far off the usual. Requests are
  compared as shares of each side, since the stretch is shorter than the
  rest. So a ten-minute spike in a day gets the other 23 hours as its
  baseline, not just the minutes before.
  - Above the list, the stretch and the rest of the range side by side:
    requests, requests per minute, 5xx and 4xx rates, and p95, with the
    worse ones marked.
  - For an ALB with its [health check logs](#alb-health-check-logs) here too,
    **Health checks** says whether a target was failing them in the stretch,
    why, since when, and how many of the 5xx were for requests sent to it:
    *1 of the 3 targets checked in this stretch was failing its health
    checks: requests sent to it got 30 of the 31 5xx.* When none was, it says
    that, which rules it out. A single failed check doesn't count, nor does a
    new target that failed only while it was starting. **Checks** opens the
    target's own checks.
  - Click a row to filter the dashboard by it; the explanation follows the
    filters. **Zoom in** shows only the stretch, **SQL** takes the
    query to the editor, and × closes it.
  - Links carry it (`xfrom=` and `xto=`), so it opens again after a reload
    or for whoever you send the link to. It closes when the range no longer
    holds the stretch, or holds nothing else.
  - The sample's last-day incident (about 14:05 to 14:35 UTC) shows one
    target answering with 502s and 504s.
  - On the [boards of the logs that aren't HTTP requests](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs)
    it goes by what was turned away or failed: requests blocked (WAF),
    flows rejected (VPC), events blocked (Network Firewall), lookups that
    failed or DNS Firewall blocked (Resolver), handshakes that failed (NLB
    and ALB connections), health checks that failed (ALB health checks),
    calls denied or failed (CloudTrail), high or critical findings
    (GuardDuty and Security Hub) or error events (CloudWatch) in place of errors, and the
    board's own dimensions. For WAF: action, the rule that decided, client,
    country, path, host, user agent and web ACL; for VPC: source,
    destination, port, protocol, network interface, tag, next hop, action
    and flow log;
    for Network Firewall: action, signature, source, destination, port,
    protocol, server name and firewall; for Resolver: response code, DNS
    Firewall action, zone, client, record type and VPC; for CloudTrail:
    outcome, error, call, service, caller, where from, region and account
    (with a GeoIP database, country and network too, on each of these); for
    GuardDuty: severity, finding type, resource and its type, who, address,
    region and account; for Security Hub those, the kind and the product; for
    CloudWatch: level, message, function, log stream and log group; for ALB
    connections: error, client certificate, client, TLS version and
    listener port; for ALB health checks: reason, target, target group,
    code and load balancer node. The sample's WAF incident shows the
    botnet on `/login`: its user agent, its country and the rate rule that
    blocked it; the VPC one, the address running a port scan; the Network
    Firewall one, the instance calling home; the Resolver one, the same
    instance's lookups under `exfil.example.net`.
  - **When there are only a few** errors, rates say little: four 502s or two
    Lambda crashes aren't a spike. So for 20 or fewer (5xx, or 4xx when
    there is no 5xx; on a board, what it counts as turned away or failed),
    a second list says what they have in common: each value at least half of
    them share, and more of them than chance would explain. *Usually* is how
    common the value is in the whole range, and the last column how many of
    the other errors in the range have it. For a single one, it says what it
    was, less what most requests are. `Nothing in particular` means they
    look unrelated.
- **Test an alert**, in the **⋯** menu, replays a rule (as `--alert` or `--slo` takes it) over
  the range on show, or all the logs, as
  [`backtest`](#testing-a-rule-against-the-logs) does: when it would have
  fired, for how long, and how close it came if it never did. The rules you
  run with are suggested. Each time it would have fired is listed, and
  shaded on the charts (and named in the tooltip); click one to zoom to it.
  On the [boards](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs)
  it takes the rules for their kind of log, such as `waf blocked>10%`.
  A rule reads every request of the table (or of its route), whatever the
  filters on show. One test runs at a time, for at most 2 minutes.
- **Report** saves the dashboard as on show for a postmortem or a ticket:
  the range and what it is compared with, the filters, the events, the
  figures, the charts and every panel but *Latest requests*, each with its
  SQL. An explanation open on the page goes first, with its figures for
  the stretch and the rest of the range. The
  [boards](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs) have
  it too, there with the latest rows (up to 50): what was blocked, denied
  or logged is often the point. `local-athena report` writes the same file
  [without a browser](#reports-from-the-command-line).
  - **Download HTML** is one file that opens in any browser, offline: the
    charts are drawn in it (SVG), and it has no script and loads nothing
    (its own Content-Security-Policy says so).
  - **Download Markdown** and **Copy Markdown** give the same as text with
    tables, for GitHub, GitLab or a wiki. Markdown has no charts.

  Values from the logs (paths, user agents, network names) go in as text,
  escaped, so a crafted one can't add markup to the report; in Markdown
  they sit in code spans, so a URL or an `@name` in one is not made a link
  or a mention once pasted into GitHub or Jira. A report holds
  what the dashboard shows, which can include client IPs and user agents:
  check it before posting it anywhere public, or [redact](#redacted-copies) it.

#### Redacted copies

**Redact** (top right, and in the **Report** menus) makes what you share
from the browser safe to hand to someone outside: reports on the dashboard or
[a trace](#trace-a-request), a day's [digest](#a-digest-of-any-day),
**Download CSV**, **Copy link** and curl commands. The screen keeps showing the
logs as they are, but for the digest, which is text to pass on; the buttons that
share say *redacted* while it is on.

- **IP addresses become labels**, such as `client-7f3a9c21`,
  `target-1b2c3d4e:8080` or `ip-…`: the same address gets the same label
  everywhere in a report and in every report, so you can still tell one
  client from another. An address in an EC2 name (`ip-10-0-1-23.ec2.internal`)
  counts. So do user names (`user-…`, CloudTrail's *who*),
  e-mail addresses, AWS account IDs and access key IDs, the callers an
  alert or a chart's event names, the users a call changed, and client
  certificates' subjects.
- **Logged messages** (CloudWatch) keep their words, with addresses, the
  [user a line names](#who-was-at-the-address) and the like as labels, and
  browsers' user agents and what looks like a password, key or token left out.
- **Query strings and user agents are left out**, and so are cookies,
  headers, WAF match details, CloudTrail's request parameters, the
  title, description and details of a GuardDuty or Security Hub finding, the note one
  was [closed](#closing-a-finding) with, and the raw
  event of a Network Firewall log. A [TLS fingerprint](#bots-that-change-address)
  is a label in its panel (`tls-…`), and left out of the logs' own columns.
- **Paths are patterns**: `/orders/{n}`, `/u/{uuid}/avatar`,
  `/reset/{token}` (long hex, JWT-like or mixed-case-and-digits segments),
  `{email}` and `{ip}`. A path one of your [routes](#route-rules) matches
  is the route, such as `/users/{id}/orders`.
- **The names of uploaded files are left out**, in paths and in messages, as
  they often say who a report is about:
  `/documents/Jane_Roe_EEG%2012-17.pdf` is `/documents/{file}.pdf`. So is any
  other part of a path with a space in it. [Which files](#the-names-of-files)
  that is about.
- **People's names in a path, or joined in a message**, are `{person}`:
  `/clinics/Jane_Roe/scans` is `/clinics/{person}/scans`. [How it tells
  one](#peoples-names), and what it misses. A name written as *Jane Roe* in a message
  stays: hide those with `names`.
- Reports leave out each panel's SQL (it holds the filters' values), and
  folders on this computer show only their last name.
- A report [kept with an alert](#a-report-with-each-alert) is as it was made,
  whatever this says: **Download** there asks first.
- Copied curl commands keep the method, host and path pattern and tell you
  to put the real values back before running one.
- A **redacted link** carries the labels in its filters. It opens the same
  dashboard here, where local-athena turns a label back into the address or
  user agent it stands for; anywhere else the label matches nothing.

The labels are an HMAC of the value with a key made the first time, kept
as `redact.key` in the cache folder (readable by you only; local-athena
refuses one others can read). Without the key nobody can tell which address
a label stands for, even by trying every IPv4 address. Delete the file to
start over with new labels. Redaction replaces the values it knows the
shape or column of; a name typed into free text, or in a path segment that
looks like a word (`/patients/jane-doe`), stays, so give a report a last look
before it goes out.

From the terminal, `--redact` does the same to what `-e`, `--repl` and
[`export`](#converting-to-parquet) write, by each column's name, with the
same key: an address gets the label it gets in the browser. A
[`report`](#reports-from-the-command-line) and
[`trace`](#tracing-from-the-command-line) take it too, and so does a
[`digest`](#a-digest-of-any-day); a report is then the browser's redacted one.

```bash
local-athena ./logs --redact --format csv -e "SELECT client_ip, request_url, user_agent, elb_status_code FROM alb_logs" > share.csv
local-athena export ./logs --redact --to ./parquet-redacted
```

```text
client_ip,request_url,user_agent,elb_status_code
client-78ab3ccc,https://shop.example.com:443/api/items/{n},(redacted),200
```

Numbers, times and days stay as they are. A redacted export keeps every
column's type, so its `.athena.sql` still fits. Nested values such as a
firewall event or CloudTrail's resources have their addresses and account
IDs labelled inside them, and values left out whole are `NULL`, such as WAF's
`httprequest` and CloudTrail's `useridentity`. Without the key, `--redact`
writes nothing.

The dashboard works for ALB, Classic Load Balancer, CloudFront (standard and
real-time), S3 access, Nginx/Apache, API Gateway, VPC Lattice, HAProxy, Envoy,
Traefik and Cloudflare logs, with each one's own columns and words: CloudFront shows edge
locations and *time taken* per distribution, S3 shows operations and *total
time* per bucket, Classic shows back-end instances, API Gateway shows routes
and splits API Gateway's time from the integration's, VPC Lattice shows
services and which requests an auth policy denied, Traefik shows routers, and
Cloudflare shows its data centers and splits its own time from the
origin's. When the logs hold more than one of these, a picker at the top left
switches between them. AWS WAF, VPC Flow Logs, Transit Gateway, Network
Firewall, Route 53 Resolver, NLB, ALB connection, ALB health check, CloudTrail and CloudWatch logs, and GuardDuty and Security Hub findings, get boards of
their own in the same picker (below); CloudTrail's changes also show on
every other dashboard's charts.

### Boards for WAF, network, DNS, CloudTrail and CloudWatch logs

Pick `waf_logs`, `vpc_flow_logs`, `tgw_flow_logs`, `network_firewall_logs`,
`resolver_query_logs`, `nlb_logs`, `alb_connection_logs`,
`alb_health_check_logs`, `cloudtrail_logs`, `guardduty_findings`,
`securityhub_findings` or `cloudwatch_logs` on the left, where they go by their
own names (**AWS WAF**, **VPC flow logs** and so on), for a board of what the
WAF decided, what the network let through, what a transit gateway passed on or
lost, what the firewall's rules caught, what your VPCs looked up in DNS, how a
Network Load Balancer's TLS connections went, or an Application Load
Balancer's, which of its targets were failing, who did what in your AWS
account, what GuardDuty and Security Hub found in it, or what your applications
and Lambda functions logged. The time range, what it is compared with, filters,
links, events, CloudTrail changes and your pinned panels work as on the HTTP
dashboard. Click a row in any panel to filter by it.

The **WAF** board:

- Figures: requests, the share blocked and by how many rules, the clients
  blocked, CAPTCHAs and challenges, and requests that matched a rule in
  COUNT mode, each against the period compared with.
- Requests over time by what the WAF did (allowed, matched a COUNT rule,
  CAPTCHA or challenge, blocked), and the block rate.
- **Rules that blocked or challenged**, with the path each saw most.
- **What COUNT rules would block**: rules in COUNT mode, in the web ACL or
  a rule group (a managed group you are trying out, or one rule overridden
  to Count), with the requests they matched and how many of those nothing
  else stopped. That is what the rule would start blocking if you set it to
  Block: check those requests before you do. The **Rule** filter matches the
  rule that decided a request or any COUNT rule it matched, so clicking one
  shows exactly those requests.
- <a id="blocked-by-mistake"></a>**Visitors who may be blocked by mistake**: the rules that turned away people who
  otherwise look real; see [When a rule turns away real visitors](#when-a-rule-turns-away-real-visitors).
- Paths, countries (as the WAF saw them), top clients and the labels rules
  added, each with how much was blocked.
- **TLS fingerprints**: the clients by their software rather than their
  address, first those that look like one bot at many addresses, with **WAF
  rule…** to block them; see [Bots that change address](#bots-that-change-address).
- **Latest blocked and challenged requests**, which open in the trace view
  (with the load balancer's entry for the same request) or copy as curl.
  Pick an action (`action=ALLOW` in a link) to list those instead.

The **VPC Flow Logs** board:

- Figures: flows, the share rejected, the sources turned away and how many
  ports they tried, and the traffic.
- Flows over time, accepted and rejected, and the bytes accepted.
- **Known-bad addresses**: servers of yours that connected to one, and those
  let in; see [Your servers and known-bad addresses](#your-servers-and-known-bad-addresses).
- **Port scans and sweeps**: who looks for open ports, your own servers first;
  see [Port scans](#port-scans).
- **Sources turned away most**, with the ports and hosts they tried: many
  ports is marked as a port scan, many hosts as an address sweep.
- **Destination ports**, **network interfaces** and **top talkers** (accepted
  traffic by source and destination, most bytes first), and, with GeoIP,
  where the sources are.
- **Traffic by tag** and **where traffic went next**, when the flow log has
  [those fields](#tags-and-next-hops-in-vpc-flow-logs).
- **Latest rejected flows**, or of the action you pick.

<a id="the-transit-gateway-board"></a>The **Transit Gateway** board is about the packets that didn't get through,
which a transit gateway's flow logs count for each flow, with the reason:

- Figures: flows, the share that lost packets, the packets lost and why, the
  destinations not reached and from how many sources, and the traffic into
  the gateway and out of it.
- Flows over time, passed on and lost, and the bytes in and out.
- **Port scans and sweeps**: who tries ports or addresses that don't answer, your
  own servers first; see [Port scans](#port-scans).
- **Where packets were lost**: each reason at each attachment, with the VPC
  the packets came from and where most were going. *No route*: the
  attachment's route table has no route to the destination. *Blackhole
  route*: it has one, to an attachment that is gone, or one set to drop.
  *MTU exceeded*: the packets were larger than the way out takes. *TTL
  expired*: often a routing loop. A reason AWS adds later shows under its
  own name.
- **Known-bad addresses**, as on the VPC board.
- **Destinations that lost packets**, **traffic between VPCs** (`-` is a VPN,
  a Direct Connect gateway or a peered gateway, or a destination with no
  route), **attachments**, **top talkers** and **destination ports**.
- **Latest flows that lost packets**, or of the outcome you pick.
- A flow that got through is logged at both attachments, in at one and out at
  the other. The flows are counted as logged; the megabytes between two
  addresses or VPCs count once.
- A custom format without the `packets-lost-…` fields has nothing to say what
  was lost, and the board says so.

The **Network Firewall** board reads alert and flow logs together (TLS logs
count as events):

- Figures: events, the alerts raised and by how many rules, how many were
  blocked, the sources raising alerts, and the traffic in the flow logs.
- Events over time (flows, alerts let through, blocked), and the bytes.
- **Port scans and sweeps**: who was blocked on many ports or addresses, your own
  servers first; see [Port scans](#port-scans).
- **Alerts by signature**: each rule that raised alerts, what it did, how
  many sources tripped it and where they went most.
- **Known-bad addresses**, as on the VPC board, with what the firewall blocked.
- **Top sources** (alerts first, then traffic), **destinations** with the
  name asked for, **server names** (TLS SNI or HTTP Host), **destination
  ports** and, with GeoIP, where the sources are.
- **Latest alerts**, or every event of the action you pick.

The **Resolver** board, for Route 53 Resolver query logs:

- Figures: lookups and clients, the NXDOMAIN and SERVFAIL rates (marked
  past 20% and 5%), the names looked up, and what DNS Firewall blocked or
  flagged.
- Lookups over time by the answer they got (answered, NXDOMAIN, SERVFAIL,
  other failures, blocked by DNS Firewall), and the failure rates: an error
  spike shows as a jump in either line.
- **Names at known-bad addresses**: what your servers looked up that led to an
  address on a [known-bad list](#your-servers-and-known-bad-addresses).
- **Possible data in DNS (tunneling)**: zones with many long,
  random-looking names under them, each asked for once, which is how data
  is sent out in DNS lookups and how some malware finds its servers. `bits`
  is how random the names are, per character: about 3 for words, near 4 for
  hex, more for base32 and base64. Zones with at least 20 such names,
  averaging 20 characters and 3.5 bits, are marked *data in DNS?*; see
  [Data in DNS](#data-in-dns) for the alert, and for what isn't.
  Reverse lookups (`in-addr.arpa`, `ip6.arpa`) are left out.
- **Failing lookups** by zone (a flood of made-up names, each failing once,
  is one row), with the name failing most and the client asking most.
- **Top domains**, **top clients** (failed and blocked lookups first, with
  the instance), **response codes**, **record types** and **DNS Firewall**.
- **Latest failed and blocked lookups**, or every lookup of the response
  code you pick.

The **NLB** board, for Network Load Balancer access logs (a line for each
connection to a TLS listener, written when it closed; TCP and UDP
listeners aren't logged):

- Figures: connections and clients, the share whose TLS handshake failed
  (marked past 5%) and from how many clients, the TLS handshake time (p95
  and median), TLS alerts after the handshake, connections on TLS 1.0 or
  1.1, and the bytes in and out.
- Connections over time by how they went (completed, a TLS alert after
  the handshake, handshake failed), and the handshake time: an expired or
  wrong certificate shows as failures and a slower handshake.
- **What went wrong**: the failed handshakes and alerts by the alert
  (`certificate_expired`, `unknown_ca`, `protocol_version`, …; *none* when
  the client stopped) and the server name, with the clients and the one
  failing most.
- **Server names (SNI)**, **targets** (with how long connections stayed
  open), **TLS versions and ciphers** and **what a stricter TLS policy would
  turn away**, as on the HTTP dashboards, **top clients** (failures first),
  **listeners** and, with GeoIP, where the clients are.
- **Latest failed connections and alerts**, or every connection of the
  outcome you pick.
- **What the TLS listeners cost**: the NLB [cost estimate](#what-the-traffic-cost-on-aws)
  for the range.

The **ALB connections** board, for [ALB connection logs](#alb-connection-logs)
(a line for each connection a client opened, before any request):

- Figures: connections and clients, the share that failed (marked past 5%)
  and from how many clients, the TLS handshake time (p95 and median),
  connections on TLS 1.0 or 1.1, those not encrypted (a plain HTTP
  listener), and the client certificates that got in, with those expired or
  within 30 days of it (marked if there are any).
- Connections over time by how they went (over TLS, not encrypted, failed),
  and the handshake time.
- **Why connections failed**: AWS's error for each failed handshake
  (`ClientCertExpired`, `ClientCertUntrusted`, …), with the client and the
  certificate it happened to most. None of these reach the access logs.
- **Client certificates** (mutual TLS): when each runs out, soonest first,
  with how many connections used it and how many failed. A renewed one
  shows its new date.
- **TLS versions and ciphers** and **what a stricter TLS policy would turn
  away**, **top clients** (failures first, then old TLS), **listeners** by
  port and, with GeoIP, where the clients are.
- **Latest failed connections**, or every connection of the outcome you
  pick.

The **ALB health checks** board, for [ALB health check logs](#alb-health-check-logs)
(a line for each check a load balancer node makes of a target):

- Figures: how many targets are failing now, how many failed a check, the
  share of checks that failed, how many there were, and how long those that
  passed took (p95 and median).
- Checks over time, passed and failed, and how many targets were checked
  and how many failed one.
- **Outages**: each stretch a target kept failing, with why, how long, how
  many of its checks failed and whether it is **still failing**, **passing
  again** or **no longer checked** (taken out). Those that go on come first.
  A target that failed when it was added, as while an app starts, says so.
  One that is down for one load balancer node alone points at the network
  between them.
- **Why checks failed**: AWS's reason (`TimedOut`, `ConnectionReset`,
  `TargetError`, `ResponseCodeMismatch`, …), with the target it happened to
  most, and the **codes** targets answered with.
- **Targets**, failing ones first; **target groups**, with how many of
  their targets were down at once, which is what turns a slow target into an
  outage; and the **load balancer's nodes**.
- **Latest failed checks**, or every check of the outcome or target you
  pick.

The **CloudTrail** board:

- Every call is one of four: **denied** (the caller wasn't allowed, or a
  console sign-in failed), **failed** (any other error), a **change** that
  worked, or a **read**.
- Figures: calls, callers and services, changes and who made them, the
  share denied (marked past 10%), other failures, calls by the root user
  (marked if there are any), and console sign-ins, with those that failed
  or used no MFA. AWS services acting as root aren't counted as root, nor
  is single sign-on without MFA: that is your identity provider's to know.
- Calls over time by how they went, and the denied and failed rates.
- **Worth a look**: root use; logging or detection turned off (CloudTrail,
  VPC Flow Logs, GuardDuty, Config, Security Hub); a security group opened
  to everyone; console sign-ins without MFA; new users, access keys and
  passwords, and MFA turned off; permissions changed; bucket access
  changed; encryption keys disabled; and failed sign-ins. Many are routine
  once you know who made them. Only calls that worked are listed, other
  than the sign-ins; an attempt that was turned away is under Denied calls.
- **Accounts used from a new place**: who called from a country or network they
  never did before, as a stolen access key is; see
  [AWS accounts used from a new place](#aws-accounts-used-from-a-new-place).
- **What changed** (the call, who made it, and the thing it changed most),
  **denied calls**, **who made the calls**, **errors**, **services**,
  **calls**, **regions**, **where calls came from** and, with GeoIP, the
  countries.
- **Latest changes, sign-ins and failed calls**: pick an outcome or a call to list
  reads as well.

The **GuardDuty** board ([setting it up](#amazon-guardduty-findings)):

- GuardDuty writes a finding again each time it sees more of the same. The
  board counts each **once**, as its newest entry in the range has it, and only
  those still open: one [archived in AWS or closed here](#closing-a-finding) is in
  **Closed findings** at the end instead.
- Figures: findings, with how many are new and of how many types; high or
  critical (marked if there are any) and on how many resources; medium; low;
  and the resources named. Samples, which you can have GuardDuty make to try
  it out, are counted apart.
- Findings over time by severity, and the new ones: what was found when, closed
  since or not.
- **Findings**: each with its severity, type and title, the resource or user it
  is about, the address at the other end, how often it was seen and from when to
  when. **Close…** takes one that is dealt with [out of all this](#closing-a-finding).
- **Addresses in findings**: who was at the other end, with the country and
  network GuardDuty gives, and *requests_here*: how many requests the address
  made in your load balancer, CloudFront or other web logs over the same time.
  **Client** opens [everything your logs say of it](#everything-about-one-client).
- **Resources**, **users, roles and database users**, **finding types**,
  **severity**, **resource types** and **regions**, and the **latest findings**
  with every update.

The **Security Hub** board ([setting it up](#aws-security-hub-findings)) has the same,
and what only it has:

- Each finding has a **kind**: a *threat* (something happened: GuardDuty's), *sensitive
  data* (in an S3 file: Macie's), an *exposure* (several weak spots that together let
  someone in: Security Hub's own), a *vulnerability* (Inspector's) or *posture* (a
  check of how something is set up, which failed). Within a severity they are listed
  in that order. Checks that passed are among the closed ones.
- Figures: open findings; high or critical; files with sensitive data, and how many of
  them anyone can read; threats and exposures; vulnerabilities, and how many have a
  known way to use them; and failed checks.
- **Files with sensitive data**: the bucket, the file, the kinds of data found in it
  and how many, and whether it is public.
- **Known vulnerabilities**, those with a known way to use them first, with the package
  and whether an update has it fixed; **what was found most**, by type, control or
  vulnerability; **kinds of finding**; and **found by**, the tools they came from.

The **CloudWatch** board:

- An event is an **error** or a **warning** by its level. One with no level
  is an error when it starts, after its time, as an exception or a crash does,
  or is Lambda's word that a function timed out or died. That covers how
  Python, Java, Kotlin, Scala, Node.js, Deno, Dart, Ruby (and Rails), PHP (and
  PHP-FPM), Go, Rust, .NET, Elixir, Erlang, Swift, Perl, R, Clojure, Zig, C and
  C++ write one, what a shell or the kernel says of a process that died, and
  the marks of loggers that write no plain level: Monolog and Laravel, Ruby's
  Logger, Serilog, the .NET console, glog and klog, nginx and Apache. One that
  only mentions an error further on isn't counted.
- Figures: events and log groups, errors (marked past 5%), warnings and how
  much text there is; with Lambda logs, also the invocations and cold
  starts, how long they took, and the timeouts and crashes (marked if there
  are any).
- Events over time by how serious they are, and the error rate.
- **Errors and warnings**, with numbers and IDs shown as `#` so the same
  message is one row, and how many there were in the period compared with:
  0 under `before` is a new one.
- **Login attacks** and **Users in two distant places**, where the log names its users:
  see [Logins in your application's log](#logins-in-your-applications-log).
- **Lambda functions**: invocations, errors, timeouts, crashes, duration,
  cold starts, peak memory and GB-seconds. **Slowest invocations**: click
  one to see everything it logged, or **Trace** to see the
  [request it was for](#following-a-request-into-the-application-logs) too.
- **Log groups**, **levels**, **log streams**, and the **latest errors and
  warnings**, or every event of the level, message or request you pick. Where
  there are no errors or warnings, as in a log of who signed in, it is the
  **latest events** of any kind. One that names a client's address shows it, and
  **Trace** [leads to what that address did next](#who-was-at-the-address).
- These logs have no column for a client address, so the client, country and
  network filters aren't for them. Messages hold whatever your code writes:
  [redaction](#redacted-copies) labels addresses, emails, ARNs, keys and, where a
  line says whose it is (`User: jane`), the user in them, but can't know a name
  anywhere else, so read a redacted download through before you share it.

<a id="before-and-after-on-the-boards"></a>**Before/after** in **Events** works on every board, and
[from the command line](#before-and-after-from-the-command-line). A security group
opened, a WAF rule changed (both are marked from
[CloudTrail](#cloudtrail-marks)), a deploy of yours: it compares everything
the board counts either side of that moment.

- **The figures** are those the board's [alert rules](#alerts) know, such
  as WAF's blocked requests, Resolver's `NXDOMAIN` answers or CloudWatch's
  errors, each as a share of the whole. One has changed when its share is
  clearly different (a two-proportion test, and at least half as much
  again) and there were at least a fifth more, or fewer, of them a minute:
  as many errors beside twice the debug lines is no change. p95 is compared
  too where the logs have a time (TLS handshakes, health checks, Lambda
  runs).
- **The verdict** is worse, better or no clear change, going by what
  failed. What your own rules turned away (WAF's blocked requests, rejected
  flows, Network Firewall's alerts, DNS Firewall's blocks) and the changes
  in CloudTrail are neither good nor bad in themselves, so for those it says
  what **changed**: "more blocked requests, most by rule `block-scrapers`"
  is what you wanted if you had just added that rule. The same goes for
  twice as many requests, or half.
- **On CloudWatch** it names the error messages that no earlier log line
  has, and counts them as worse when they were logged five times or more
  between them. **On CloudTrail** it names the calls worth a look (as the
  board's list has them) that weren't made in the time before, and **on
  GuardDuty and Security Hub** the new findings.
- **What changed most**, then a list or two for each board either side: the
  rules and paths, ports and sources, domains and clients, server names and
  targets, reasons checks or handshakes failed, calls and callers, or
  messages and functions. Click a row to filter by it. The comparison
  follows the filters, but for those on how things turned out (**action**,
  **rcode**, **level**, **error**), which would decide the answer.

Filters only these boards take: **action** (`ALLOW`, `BLOCK`, `CAPTCHA`,
`CHALLENGE`; `ACCEPT`, `REJECT`; `allowed`, `blocked`; DNS Firewall's
`BLOCK`, `ALERT`), **rule**, **label** and **host** (WAF, and **rule** and
**host** on Network Firewall too, where rule is a signature or its ID),
**fingerprint** (WAF, and the dashboard of Cloudflare's logs: a client's [TLS
fingerprint](#bots-that-change-address), JA4 or JA3);
**dest**, **port** and **protocol** (`TCP`, `UDP`, …) on VPC and Network
Firewall, and on VPC **interface**, **tag** (a tag's value), **next_hop**
(an interface's ID, or a kind such as `nat_gateway`), and **cluster**,
**namespace**, **pod** and **label** (`app=checkout`) for Kubernetes pods; on Transit Gateway, **action** is
`passed` or `lost`, with **error** (the reason, `no route`), **dest**,
**port**, **protocol**, **attachment** and **vpc** (at either end);
**domain** (the name and every name
under it: `example.com` takes in `www.example.com`), **rcode** (`NXDOMAIN`,
`SERVFAIL`, …) and **qtype** (`A`, `TXT`, …) on Resolver; on NLB,
**action** is the outcome (`completed`, `alert`, `failed`), with **host**
(the server name), **dest**, **port**, **listener** and **tls** (`TLSv1.2`,
…, `none` for handshakes that didn't finish); on ALB connections,
**action** is `completed`, `plain` or `failed`, with **error**, **port**
(the listener's), **tls** and **actor** (the client certificate's subject);
on ALB health checks, **action** is `passed` or `failed`, with **error**
(the reason), **target**, **target_group**, **node** (the load balancer's)
and **rcode** (what the target answered); on CloudTrail, **action** is
the outcome (`read`, `change`, `denied`, `failed`), with **service**
(`ec2`), **event** (the call, `RunInstances`), **actor** (who made it),
**region** and **error** (`AccessDenied`); on GuardDuty, **level** (the
severity, `high`), **event** (the finding's type), **resource**, **service**
(the resource's type), **actor**, **action** (`NETWORK_CONNECTION`), **region**
and **domain**, and **client_ip** is any address at the other end; on Security Hub
the same but for **action**, with **kind** (`sensitive data`) and **product**
(`Macie`); on CloudWatch, **action** is
`error`, `warning` or `other`, with **level** (`ERROR`, …, `-` for none),
**function**, **stream**, **pattern** (a message as the board shows it) and
**request** (a request ID). Records with no
flow in them (`NODATA`, `SKIPDATA`) aren't counted. The group picker lists
web ACLs, flow logs by the ID in their file names, firewalls, VPCs,
load balancers, accounts, or log groups.

`local-athena sample` stages a 30-minute outage at 14:05 UTC on its last day
(one target failing, the rest slowing down) to try this on.

**Latest requests**, the last panel, lists requests one by one, newest first,
with the range and filters above. Click one to **trace** it, or **curl** to
copy a command that sends it again, to reproduce a 5xx:

```bash
curl -sS -i -g -A 'Mozilla/5.0 (…)' 'https://shop.example.com:443/api/search?q=shoes&page=2'
```

It repeats the method, URL and user agent, which is all a log has: no
cookies, other headers or body, so a POST goes without its body (and the
command says to check what it does before you run it). URLs and user agents
come from strangers, so the command is built to be safe to paste into a
POSIX shell (bash, zsh, sh): every value is single-quoted, control and
non-ASCII characters in the URL are percent-encoded, and `-g` stops curl
reading `[]` and `{}` as patterns. It is for POSIX shells, not PowerShell
or `cmd`. Logs that keep only the path (web servers) get `HOST` to replace,
and S3's requests are signed, so without credentials they get a 403.

<a id="trace-a-request"></a>The **Trace** view follows one request through the logs:

- **The request**: every field of its log entry, and **Copy as curl**.
- **The same request in every log**: ALB logs carry the request's X-Ray trace
  ID (`trace_id`, `Root=1-…`). Each load balancer the request passed logs the
  same root, an internal one behind another adding its own `Self=` ID, and
  AWS WAF logs it as `httprequest.requestid`. So a trace shows each hop and the
  WAF's decision on it. CloudFront and S3 requests are matched on their
  request IDs. Classic Load Balancer logs have no request ID, so there it
  shows only the last part.
- **What the application logged**: the lines about it in CloudWatch Logs, when
  they name it ([below](#following-a-request-into-the-application-logs)).
- **Who was at this address**: the users the application's log names at the
  client's address before the request ([below](#who-was-at-the-address)). **Who opened it**, on
  the request, asks it the other way round: [everyone who asked for that path](#who-opened-a-record).
- **This client around it**: the same client's requests 5 minutes either
  side, the traced one marked. Click any row to trace that request instead.

Paste an ID into the box to find a request directly: an ALB trace ID (`Root=1-…`,
`1-…`, the whole header, or its 32 hex digits as OpenTelemetry writes them),
a CloudFront, S3, API Gateway or WAF request ID, or a Lambda function's. A WAF
request ID finds the load balancer's entry when there is one, and the WAF's
own (a blocked request never reached the load balancer) when there isn't.
A request you click on a dashboard opens [at the side](#the-browser-ui); there and
in this view it has a link of its own (`#trace&id=…`) to copy. The browser's Back
button returns to where you were.

**Report** saves the trace for someone who has neither the logs nor
local-athena: a page that needs no server and no network to open (HTML), or
Markdown, downloaded or copied, for a ticket. It has all that the view shows,
with the queries behind it. With [**Redact**](#redacted-copies) on (it is in the
menu too), addresses are labels in every part of it, the application's log lines
included, and the SQL, query strings and user agents are left out.

#### Tracing from the command line

`local-athena trace` prints the same in the terminal, or saves that report:

```bash
local-athena trace ./logs --id 1-67d2f1a3-4b1c0de25a7f3c9912ab34cd
```

```bash
local-athena trace ./logs --id 1-67d2f1a3-4b1c0de25a7f3c9912ab34cd --redact --out ticket.md
```

- **Which request**: `--id` takes what the box in the browser does. For logs
  without IDs, give `--time`, to the last digit the log has, and `--client`.
  `--tables elb_logs` looks in that table alone, and `--tables cloudwatch_logs`
  starts from [a log line that names the client](#who-was-at-the-address).
- **What comes out**: text, or `--format json` for the whole trace as JSON.
  `--as html` or `--as md` saves the report instead, in this folder or where
  `--out` says: a file, a folder (ending in `/`), or `-` for stdout. Only you can
  read the file (`0600`), as it holds what the logs do.
- **`--redact`** labels addresses in any of them.
- It works [while the web UI is open](#commands-while-the-web-ui-is-open) on the
  same logs, and exits with an error when no log has the request.

CloudFront logs don't carry the ALB trace ID, so a request through CloudFront
to an ALB isn't joined across the two.

#### Following a request into the application logs

With [CloudWatch Logs](#straight-from-cloudwatch-logs) among the sources, a trace also shows
**what the application logged** about the request: every line within 16
minutes of it that names it, and with those, every line that has the same
request ID, and all that a Lambda function wrote while it handled the request,
even lines with no ID in them. For a Lambda function, a line above them says
how long it ran, its cold start and memory, and whether it timed out or
crashed. So a 504 from API Gateway leads to the function's *Task timed out
after 30.00 seconds* and what it was waiting for.

For every request that failed at once, see
[Application errors behind the 5xx](#application-errors) on the dashboard.

It works from the other end too. Paste a Lambda request ID, or click **Trace**
on the CloudWatch board's slowest invocations and latest errors, and the trace
is of the request the function was called for. When no log here has that
request, it shows the function's lines alone.

Lines are found by the request's IDs, so something has to log one:

- **API Gateway to Lambda**: log `$context.integration.requestId` as
  `integrationRequestId` in the stage's access log format. It is the request
  ID that Lambda puts on the function's own lines, so the function needs no
  change. `$context.xrayTraceId` as `xrayTraceId` works too when tracing is
  on, since Lambda ends each invocation with its trace ID.
- **An Application Load Balancer's targets**: have the application log the
  `X-Amzn-Trace-Id` header it is sent, whole or the `1-…` in it, or the trace
  ID OpenTelemetry's X-Ray propagator reads from it. A second ID the
  application puts on each of its lines, as `requestId` or `request_id`,
  brings in the rest.
- **CloudFront**: log the `X-Amz-Cf-Id` header. **Web servers and proxies**:
  log the `$request_id` or `X-Request-ID` they pass on.

#### Who was at the address

A load balancer and a firewall know the address a request came from, not who sent
it. The application behind them often logs both, when someone signs in:

```text
2026-12-10T09:01:30.300Z  5608:36  User:emma.stone  IP Address: 198.51.100.24  Mozilla/5.0 (Windows NT 10.0; …
```

With such a log among the [CloudWatch sources](#straight-from-cloudwatch-logs),
a trace has **Who was at this address**: the users its lines name at the client's
address in the 12 hours before the request (and 5 minutes after it), with how many
lines, how many of them tell of something that failed, and the last before the
request. Nothing has to be set up, and no request ID has to be in those lines.

```bash
local-athena ./alb-logs ./waf-logs 'cloudwatch:Prod_App_Logs?region=us-west-2' --since 1d
```

**It says who may have sent the request, not who did.** An office, a clinic or a
phone network puts many people behind one address, and an address passes from one
to the next. So everyone named there is listed. When the line has the browser's user
agent, those with the request's browser come first and are marked:

![A trace's part on who was at the address: five users named there in the 12 hours before the request, one of them with the request's browser, and the log lines that name them](docs/images/logins.png)

**From a login to what came after it.** **Trace** on a line that names an address,
on the CloudWatch board and on the [client's page](#everything-about-one-client),
finds the request of that address nearest to it, in any of the other logs: within 5
minutes either side, or else the next one within 12 hours, with the line's browser
first. What the address did around it is below it, as in any trace. In the terminal,
give the line's time and its address:

```bash
local-athena trace ./logs 'cloudwatch:Prod_App_Logs?region=us-west-2' --tables cloudwatch_logs --time 2026-12-10T09:01:30.300 --client 198.51.100.24
```

**Which lines it reads.** Those that give both in one line:

- **The user**, under a name for it: `User: jane`, `user=jane`, `User Name: Jane Roe`,
  `"username": "jane"`, `"user": {"id": 7, "email": "…"}`, `remote_user=…`. Or in the
  sentences logins are told in: `user jane logged in`, `signed in as jane`, `login
  failed for jane`, sshd's `Accepted password for jane from …`.
- **The address**, under `IP Address`, `client_ip`, `remote_addr`, `X-Forwarded-For`
  and the like, after `from`, or otherwise the first public one in the line.

To see what it makes of yours, or for questions of your own, SQL has the same as
[`log_user(message)` and `log_ip(message)`](#users-in-log-lines).

**Names are personal data.** A [redacted](#redacted-copies) trace has labels
(`user-7f3a9c21`), the same for one person everywhere, and leaves the browser out of
the lines. The [hide rules](#hidden-text-and-addresses) go for these lines as for any
other: with `field user` the name is never stored, and the trace says only that
someone was named there. Alerts, digests and [abuse
reports](#reporting-a-client-to-its-network) never give a name: where an
[alert is about a user](#logins-in-your-applications-log) it has their label, and an
error message that an alert or a digest quotes has `{user}` for the user it names.

**User** next to a name opens [everything about them](#everything-about-one-user).

### Everything about one client

**Client** next to an address (in the Suspicious clients, Attack attempts
and Login abuse panels, and on a traced request) opens what every log says of
it [at the side](#the-browser-ui), on one timeline. Or type an address in the
**Client** view's box, or into the search (`Ctrl/⌘+K`); a redacted label from a
shared link (`client-7f3a9c21`) works in the view too, while this run has the
address behind it.

- **What it is**, from the databases on this machine: where it is
  ([GeoIP](#where-clients-are-geoip)), whose cloud or crawler it is from
  ([Fake crawlers and cloud addresses](#fake-crawlers-and-cloud-addresses)),
  whether it is on a [known-bad list](#known-bad-addresses-and-tor-exits)
  or a Tor exit, and whether the [allowlist](#known-good-clients-allowlist)
  covers it. **Whois** asks its registry, if you like. With a GeoIP database, a small
  map shows the country.
- **A timeline**: its entries in each log, stacked, a colour a log, from
  the first to the last time any log names it.
- **Its TLS fingerprint**, when AWS WAF's or Cloudflare's logs have it: how its software opens a
  connection, which stays the same when [a bot changes
  address](#bots-that-change-address). For one that looks like such a bot, the
  other addresses that had it, up to 25, those with the most let through first:
  how much each did, when it was last seen, and where and whose it is. So too
  when 25 others or fewer have it, which can be one program moving about. When
  more do, it is everyone's with the same browser, and nobody is named. It looks
  a day either side of the address's own requests (8 days at most), and leaves
  out the addresses on the allowlist and known crawlers'.
- **What GuardDuty found**, with its [findings](#amazon-guardduty-findings) among
  the logs, and [Security Hub](#aws-security-hub-findings), with what GuardDuty didn't
  say already: how many name the address, the worst of them, when it was last seen, and
  how many are [closed](#closing-a-finding).
  It says when the address is one of your own servers, or one that a server of
  yours went to, so that the server is what to look at. The findings are the first
  of the logs below, each once.
- **The users named at it**, where an application's log
  [names them with their address](#who-was-at-the-address): how many lines each has,
  how many of them tell of something that failed, and when they were first and last
  there. **User** next to one opens [all there is about them](#everything-about-one-user),
  and **SQL** finds all their lines, from any address.
- **Each log's part**: how many entries, from when to when, and, for HTTP
  logs, its statuses, the paths it asked for most and its user agents.
  Then its newest 50 entries; pick a request to trace it, or **SQL**
  for the query that finds them all.

It looks in every table: as the client of HTTP logs, either end of VPC
Flow Logs, NLB and ALB connection logs, the target and the load balancer's
node in ALB health check logs, Network Firewall's `src_ip` and
`dest_ip`, Resolver's `srcaddr`, CloudTrail's `sourceipaddress`, GuardDuty's
and Security Hub's `remote_ips` and `local_ip`, and, in
CloudWatch Logs events with no columns of their own, the message text,
where it must stand as a whole address (`10.1.1.1` doesn't match
`10.1.1.10`). The range on the dashboard is not applied: it is the whole
of the logs. A view has a link of its own (`#client&ip=…`), redacted when
**Redact** is on.

### Everything about one user

A client's page starts from an address. When you have a person instead, one who says
they were signed out, or whose password may be known, type their name in the same
view's box, as your application's log has it, or `user jane` into the search
(`Ctrl/⌘+K`). **User** next to a name, in a trace, on a client's page and in the
two panels [on logins](#logins-in-your-applications-log), does the same. It takes an
application's log that [names its users with their addresses](#who-was-at-the-address).

![A user's page: they were in from countries too far apart for the time between, each pair joined by a line on a small map, and 44 of 45 failed logins came from 40 addresses they were never in from](docs/images/user.png)

- **Their logins**: how many worked and how many failed, and from how many addresses
  they were never in from: somebody else's tries. With a [GeoIP
  database](#where-clients-are-geoip), a warning when they were in from two places too
  far apart for the time between, and a map of the countries they were in from, with a
  line between two such places. Countries where every login failed have a colour of
  their own. It also says when they were first in from [a country, or with a
  browser](#logins-from-a-new-place), they had never used.
- **A timeline** of the lines that name them, those of failed logins in red, and of
  what their addresses asked for.
- **Every address they used**: where and whose it is, logins that worked and failed
  there, when they were first and last there, how many other users were named there in
  that time and how many of those failed to log in, and how many requests it made in the other logs, how
  many were answered with an error and how many AWS WAF blocked. First come the
  addresses they were in from, then those where every login failed. **Client** opens all
  there is about one. Where the user got in, and everyone else who was tried there
  failed, the number is red: that is what somebody who tries passwords looks like.
- **The newest lines that name them**, and **the newest requests** of those addresses in
  each log, each a click from its [trace](#trace-a-request).
- **[Records they opened](#records-a-user-opened)**: patients' pages, documents and the like.

**Whose requests they are is a guess**, as in [a trace](#who-was-at-the-address): those
an address made from a line that names the user until a line that names someone else,
for 12 hours at most. A failed login says whom someone tried to be, not who was there,
so it only counts where nobody was in.

Names match whole, in small or capital letters. When nobody has the one you typed, the
page lists users who have it in theirs. It is the whole of the logs, whatever range the
dashboard shows. The page has a link of its own (`#user&name=…`), with a label for the name
when **Redact** is on; the browser doesn't keep a name you looked up. In
[team mode](#team-mode) everyone who can open a client's page can open a user's.

### Who opened a record

Somebody asks who looked at a patient's chart, a contract or a customer's page. You have its path, and
the logs have who asked for it. **⋯ → Who opened a record** on the dashboard takes the path, or a whole
URL, and lists the users and addresses that asked for it, and when. So does a path typed into the search
(`Ctrl/⌘+K`), **Who opened it** on a [traced request](#trace-a-request), and a command:

```bash
local-athena opened ./alb-logs 'cloudwatch:Prod_App_Logs?region=us-west-2' --since 30d
```

![Who opened a record: five users at five addresses asked for /customers/20418 in 14 requests, each row with when, who and how sure that is, the address and its country, the browser and how many requests](docs/images/opened.png)

- **The path** is the record's as the logs have it: `/customers/20418`. End it in `/*` for everything under it
  (`/customers/20418/*`, the record itself too). Of a URL's query only what says which record it
  is counts: `/report?patientId=17`. Capitals have to be as the application writes them; a `/` at the end makes no difference.
- **Who** is whom the [application's log names](#who-was-at-the-address) at the address in the 12 hours before, by
  the request's browser where several people were there. How sure that is stands next to the name: **likely**;
  **maybe**, when others there may have the same browser, or they logged in with another one; or **doubt**, when
  they only failed to log in. The line under it says why. Logs that say themselves who asked, as S3's do, are taken
  at their word. With no such log among the sources, you get addresses, without names.
- **Each row** is one user at one address on one day, in one log. Errors (a 403 or a 404), and requests that were sent
  to another page, such as one to log in, are counted apart: those didn't get to see it.
- **Where it looks**: in the logs of load balancers, CloudFront, S3, API Gateway, web servers and proxies, in
  all of the time they cover or a part of it you choose.

**It says who may have opened it, not who did.** People share addresses, one of them may use another's
computer, and a name comes from the last login seen at the address. Before you hold it against anyone, check it
against the application's own records. An application that fetches records in the background, or shows them
inside another page (`POST /graphql`), doesn't have their path in the request, so it can't be found this way; and
nobody is here whose requests the logs don't cover. To be told of the next one who opens it, **Watch it…** puts the
record among [those you watch](#watched-records).

**A path can say whom it is about**, so local-athena keeps what you type nowhere: not in a file, the page's
address, its history or the browser's storage, nor in the files you save from it (but for what was found under
it, when you end it in `/*`). A shell does keep commands: leave
`--path` out, as above, and it asks for it, or give `--path -` to read it from standard input.

```bash
local-athena opened ./logs --path '/customers/20418/*' --from 2026-12-01 --to 2026-12-16
```

```bash
local-athena opened ./logs --format csv > opened.csv < path.txt
```

**Save as CSV** on the page, and `--format csv` or `json`, have the rows with every column. With
[**Redact**](#redacted-copies) on, or `--redact`, names and addresses are labels. Past 5,000 requests, only the newest
5,000 are looked at, and it says so. In [team mode](#team-mode) only the owner can ask.

<a id="who-opened-a-hidden-record"></a>**When the path is [hidden](#hidden-paths)**, type it as your application writes it, not as the logs show
it, and it can still be found. Nothing more is stored for this: each request for a hidden path has [a short
code](#counting-hidden-records), and the path you type gives the code it would have had for every client and day.

- **Other records can share a code**, one in 1,024 by chance. So each row has how likely it is that the client
  opened **another record**: under 1% for somebody who opened a few that day, much more for an address behind which
  hundreds were opened. And it says how many matches chance alone would give.
- **Ask for the record itself**: `/*` doesn't work here, as a code is for one whole path. Give the path of the page
  you mean, `/customers/20418/invoices` as well as `/customers/20418`.
- It takes the key on this machine, in `--cache-dir`. Rows whose files were [deleted once
  read](#downloads-with-something-hidden) keep the code they got then: those from before addresses were hidden
  too, or with another key, can't be found, and the answer says so.

#### Records a user opened

The other way round: an account was taken over, or somebody left, and you need to know which records they saw.
**Records they opened** on [the user's page](#everything-about-one-user) lists them, and so does the same command with a name:

```bash
local-athena opened ./alb-logs 'cloudwatch:Prod_App_Logs?region=us-west-2' --user ana.lopez --since 30d
```

![Records they opened: one customer's page, invoices and export, on three days, each line with when, how many requests, how sure it is that it was this user, and the address, country and browser they came from](docs/images/user-records.png)

- **A record** is a page with a number or an ID in its path (`/patients/17/labs`), or a document, whatever its name.
  Lists, searches, pictures and scripts aren't.
- **How sure** it is that it was them goes by the same as above: **likely**, **maybe** or **doubt**, and why.
- **Who else** asks who opened that record besides.
- **Of a hidden path** it shows that it was one (`/patients/{hidden}`), when, and how many different ones, but not which.
- It has the records' paths, which can say whom they are about, and so has the file that **Save as CSV** or `--format csv`
  writes. With **Redact** on, or `--redact`, paths are patterns (`/patients/{n}`), and names and addresses labels. In
  [team mode](#team-mode) only the owner sees it.
- `--user` takes the label of an alert as well (`user-3f9c2a71`). Past 5,000 requests, only the newest 5,000 are looked at, and it says so.

### Watched records

A few records draw the curious: a well-known patient's, a colleague's, that of a family in the news. Have them
watched, and you are told when anyone opens one. Type the path in [**Who opened a record**](#who-opened-a-record) and click
**Watch it…**, or use the command, which asks for it:

```bash
local-athena watch add ./logs --note 'ticket 4711'
```

```bash
local-athena ./logs --follow --alert watched --notify env:SLACK_HOOK
```

![Watched records: one of them, known by its number and a note, and under it the five users who asked for it, each with when, from where and how sure it is that it was them](docs/images/watched.png)

- **The alert** `watched` looks at the newest hour of logs (`watched/6h` for longer) each time new ones come in, and tells
  once a day of the same user and record. `security` has it in it. The [daily digest](#daily-digest) says who
  opened one that day, with or without the alert: the newest three, and how many more.

  ```text
  Alert watched: 1 new opening of a watched record: record 1, by user-62430b27 (5 requests from 13.236.8.21), in the newest 1 h of logs in alb_logs
  ```

- **It has no path and no name in it**, as it goes to chats and mailboxes: the record has its number, the user their
  label. **Who opened it…** next to the alert, on the page, has who it was and everyone before them.
- **Everything under the path counts**: `/patients/17` is for `/patients/17/labs` and its documents too. Capitals make no
  difference here. Of a query only what says which record it is counts (`/report?patientId=17`).
- **A request that got an error**, or was sent to log in, isn't told of: they didn't see it. The list says it with the rest.
- **Who it was** is known as it is [above](#who-opened-a-record): a likely name, *perhaps by* one, or only an address.
  Nobody is left out for being on your [allowlist](#known-good-clients-allowlist), so those who treat that patient are told of as well.

**The list has codes, not paths.** Each record is kept as a number and a code made from its path with the key on this machine, in
`--cache-dir`. Nobody reads the path back from that, you neither, so write a note to know which is which: a ticket's number,
not a name. Notes show in the list alone. Who has both the key and the list could try out paths, one after another, so keep that
folder to yourself, or [encrypt it](#encrypting-the-cache).

```bash
local-athena watch ./logs
```

```bash
local-athena opened ./logs --watched 1
```

```bash
local-athena watch remove ./logs --number 1
```

- **When the paths are [hidden](#hidden-paths)**, a request for a watched record is marked with its number while its log is
  read, before the path is hidden. That is certain, unlike [the codes](#who-opened-a-hidden-record), but it only works for logs
  read after you added it: for those before, look up the path, or start once with `--rebuild` if the logs are still there.
  The cache then says who opened that record. Removing it leaves the marks it has made, and no later record gets its number.
- The list is kept for the sources it was made with: give the command the ones you give the web UI. A page that is open
  has a change within moments. With [Docker Compose](#docker-compose), put `watched` or `security` in `ALERT`, and use the page or
  `docker compose run --rm local-athena watch add --note 'ticket 4711'`. In [team mode](#team-mode) only the owner sees it. It holds up to 1,000 records.
- [`check`](#checking-from-a-script) and [`backtest`](#testing-a-rule-against-the-logs) take the rule too.

### Reports from the command line

`local-athena report` writes the file that **Report** on the dashboard
downloads, without opening a browser: attach it to a ticket, or schedule
one.

```bash
local-athena report ./logs                                   # the last 24 hours, in this folder
local-athena report ./logs --from 2026-12-10T14:00Z --to 2026-12-10T15:00Z --explain 2026-12-10T14:20Z/2026-12-10T14:35Z
local-athena report ./logs --last 3h --redact --out ticket.md   # Markdown, to paste
```

```text
The incident report (231.2 KB) took 1.8s:
incident-alb_logs-2026-12-10T14-00-2026-12-10T15-00.html
```

- **The range** is the last 24 hours of the logs, or `--last` (`3h`, `7d`,
  `all`), or `--from` and `--to` in UTC. `--filter key=value` narrows it as
  the dashboard's filters do, by the names in the dashboard's address
  (`path=/orders/{n}`, `status=5xx`, `group=…`, `source=…`; repeatable), and
  `--compare` picks what it is compared with: `previous` (the default),
  `day`, `week`, or a time.
- **`--explain START/END`** puts [Explain](#explain-a-spike) for that
  stretch of the range first among the report's panels, with the health
  checks that failed in it.
- **`--before-after TIME`** puts [Before/after](#before-and-after-on-the-boards)
  for that moment in the report: the verdict on a deploy or a rule change,
  the figures either side, and what changed most. `--window 1h` compares an
  hour either side rather than 30 minutes (5 minutes to 24 hours). In the
  browser, a report made while a comparison is open has it too.
- **`--tables`** picks the logs, such as `waf_logs`; several, or `all`, make
  a report each. Without it, it is the ones the dashboard opens with.
- **A map** of [where the clients were](#a-map-in-the-report) is in it, if there is a
  [GeoIP database](#where-clients-are-geoip).
- **The file** goes in the current folder, named after the logs and the
  range, or where `--out` says: a file, a folder (ending in `/`, made if it
  isn't there), or `-` for stdout. It is a page (HTML), or Markdown with
  `--as md` or an `--out` that ends in `.md`. Only you can read a new one
  (`0600`), as it holds what the logs do; [`--redact`](#redacted-copies)
  makes one to hand to someone outside. Its name is all that goes to stdout,
  so a script can pick it up.
- What the web UI takes from flags, the report does too: objectives
  (`--slo`), `--events`, `--routes`, `--allowlist`, your prices,
  [pinned queries](#saved-queries), and the events you added on the page for
  the same logs.

A report every morning, with cron, of the day before (`%` needs a backslash
there):

```text
5 6 * * *  local-athena report s3://my-bucket/AWSLogs/... --since 2d --last 24h --slo availability=99.9\% --out /srv/reports/ 2>>/var/log/local-athena-report.log
```

It works while the web UI is open on the same logs, too
([how](#commands-while-the-web-ui-is-open)). For a report on each alert, sent
with it, see [below the alerts](#a-report-with-each-alert).

The command runs the page's own script in an interpreter built into
local-athena ([goja](https://github.com/dop251/goja)), so the report is the
browser's, panel for panel. The script is the one local-athena serves; it
gets no files and no network, only this program's own answers, and the web
UI isn't served while it runs.

### Before and after from the command line

`local-athena compare` says how a deploy, a rule change or anything else went:
the logs just before a moment against those just after it, as **Before/after**
does in the browser.

```bash
local-athena compare ./logs --at 2026-12-15T14:05Z
local-athena compare ./logs --at 2026-12-15T14:05Z --window 1h --tables waf_logs,alb_logs
local-athena compare s3://my-bucket/AWSLogs/... --since 1d --at 2026-12-15T14:05Z --tables all --exit-code
```

```console
$ local-athena compare ./logs --at 2026-12-15T14:05Z --tables cloudwatch_logs
cloudwatch_logs, 30 minutes either side of 2026-12-15 14:05:00 UTC
Worse after: more errors and 2 new error messages
  - Events: 125 before, 80 after.
  - Errors: 1.6% of events before (2 of 125), 16.2% after (13 of 80), most in `/ecs/demo-app`.
  - Lambda timeouts: 0.0% of Lambda invocations before (0 of 20), 30.8% after (4 of 13).
  - p95 Lambda duration: 237 ms before, 30.00 s after.
  …
```

- After the verdict come the figures either side, what changed most, and the
  lists the browser has (paths, rules, targets, messages, …).
- **`--exit-code`** makes it a check for a deploy script: it ends with status
  1 when any of the logs is worse after, 0 otherwise, and 2 when it couldn't
  compare. Too few requests to tell is not worse. Give the logs time to
  arrive first: a load balancer writes them every 5 minutes.
- **`--window`** is how long before and after (30 minutes unless you say, 5
  minutes to 24 hours). **`--tables`** picks the logs, or `all` of those with a
  dashboard. **`--filter key=value`** narrows them by the dashboard's names,
  but not by how a request turned out (`status`, `action`, `error`), which
  would decide the answer.
- **`--format json`** prints it all for a script, and
  [`--redact`](#redacted-copies) puts labels in place of addresses and names.
- For a page or Markdown to share, it goes in an incident report:
  `local-athena report --before-after 2026-12-15T14:05Z`.

### Replaying a range as a load test

**Load test**, in the dashboard's **⋯** menu (HTTP logs), writes a script for
[k6](https://k6.io) that sends the requests of the range on show, as
filtered, again: the same paths and query strings, in the order they came,
at the pace they came, with the user agents that sent them. You give the
base URL they go to, such as a staging copy; each logged path goes after
it. local-athena sends nothing: you download the script and run it with k6,
from a machine that can reach the target. `local-athena replay` writes the
same script from the command line.

```bash
local-athena replay ./logs --base https://staging.example.com --from 2026-12-10T14:00Z --to 2026-12-10T15:00Z > replay.js
local-athena replay ./logs --base https://staging.example.com --last 15m --filter 'path=/api/search' > replay.js
k6 run replay.js
k6 run -e BASE_URL=https://other.example.com -e RATE=2 replay.js   # elsewhere, at twice the pace
```

**vegeta** ([vegeta](https://github.com/tsenart/vegeta)) is the other
choice: pick *vegeta targets* in the dialog, or give `--tool vegeta`. You
get the same requests, in the same order and with the same user agents, as
vegeta's JSON targets (an object a line), and the command to send them:

```bash
local-athena replay ./logs --base https://staging.example.com --last 15m --tool vegeta --out replay.json
vegeta attack -format=json -targets=replay.json -rate=38/1s -duration=15m -redirects=-1 | vegeta report
```

vegeta sends at one steady rate, so the command's `-rate` is the range's
average, and the notes say how busy its busiest stretch was, to raise the
rate for a peak. vegeta goes through the targets in order and starts again
from the first if it runs out. `-redirects=-1` keeps it from following
redirects, as with k6. Each value from the logs is a JSON string in the
file, so a user agent can't add a header line or another target.

- **The command's flags:** `--base` (required), the range as `--from` and
  `--to` or `--last` (the last hour of the logs by default), `--filter
  key=value` as the dashboard's filters (`path=/orders/{n}`, `status=5xx`,
  `client_ip=…`, `source=…`; repeatable), `--tables` for the table,
  `--methods`, `--drop-query`, `--max`, `--tool k6` or `--tool vegeta`, and
  `--out FILE` in place of stdout (a new file is made `0600`).
- **Pace:** the script keeps how many requests came in each 10 seconds of
  the range (for ranges up to 15 minutes), each minute (up to 3 hours) or
  each 5 minutes (up to 24 hours, the most a replay covers), and k6's
  arrival-rate executor sends that many in each, however slow the target
  answers. `RATE` scales it, from 0.01 to 100 times, and the requests keep
  their order and mix.
- **What is replayed:** GET and HEAD, unless you pick every method
  (`--methods all`, or a list such as `GET,HEAD,OPTIONS`). Logs keep no
  request bodies, cookies or other headers, so a POST goes without its
  body, and the script says so. Redirects aren't followed, as a client's
  next request is in the logs, and in the script. Requests whose URL can't
  be sent again (ones the load balancer couldn't read, WebSockets, URLs over
  8 KB) are left out and counted.
- **Big ranges:** a script holds up to 20,000 requests (`--max`, up to
  100,000). A range with more is sampled, every nth request, and still sent
  at the full pace. A script whose data would pass 32 MB (long URLs) is
  refused rather than cut short: hold fewer requests or leave out the query
  strings.
- **Checks:** the base URL must be `http` or `https` with a host, and no
  user name, password, query or fragment, as the script is a file that gets
  passed around. Put an `Authorization` header for a test account in the
  script's `HEADERS` instead. When the base URL is the site the logs came
  from, the script and the page warn that it puts the load on that site.
  When the logs name several hosts, they all go to the base URL's host: set
  a `Host` header, or replay one at a time with a filter.
- **Figures:** each request is tagged with its path pattern, as the
  dashboard groups them, so k6's results are per route. The script's header
  has what the range recorded (requests, 5xx share, p95) to compare with.
- **Safety:** every value from the logs is in the script as JSON data
  (escaped, and kept to printable ASCII), never as code, so a hostile URL
  or user agent can't change what the script does. The script holds the
  logged paths, query strings and user agents: keep it as you keep the
  logs, or leave the query strings out (`--drop-query`). A teammate needs
  the right to run SQL to make one (see [Team mode](#team-mode)).

### What the traffic cost on AWS

The ALB, Classic ELB, CloudFront (standard and real-time), API Gateway and
VPC Lattice dashboards, and the NLB, WAF, CloudWatch, Transit Gateway,
Network Firewall, Route 53 Resolver and VPC boards, have a panel above the
lists that estimates what the range's traffic cost on AWS, from the logs
alone: the total, the cost an hour and a month at that rate, and a line for
each load balancer, distribution, API and so on, which you click
to filter by it. An
incident report of the dashboard (**Report**) carries the panel too, with
what it takes as given. `local-athena cost` prints the same for a range, as
text or JSON.

```bash
local-athena cost ./logs                       # the last 24 hours of the logs
local-athena cost ./logs --last 7d --format json
local-athena cost s3://my-alb-logs/AWSLogs/123456789012/elasticloadbalancing/ --since 7d --last all
local-athena cost ./logs --from 2026-12-01T00:00Z --to 2026-12-08T00:00Z --filter group=app/my-alb/50dc6c495c0c9188
```

```console
$ local-athena cost ./logs --last 6h
What the load balancers in alb_logs cost, 2026-12-15 17:59 to 2026-12-15 23:59 UTC (6 hours):
  $0.14 in all: $0.023 an hour, about $16.48 a month at this rate.

  LOAD BALANCER                  REGION     REQUESTS  LCU-HOURS  MOST LCUs  SET BY           HOUR COST  LCU COST   COST
  app/demo-alb/50dc6c495c0c9188  us-east-1     2,560      0.059      0.011  processed bytes      $0.14  $0.00047  $0.14
```

- **An Application Load Balancer** is billed for each hour it runs and for
  its LCUs (load balancer capacity units) each hour: the most, that hour, of
  four dimensions, each a rate that makes one LCU. From the logs:
  - *new connections* (25 a second): the client address and port pairs of
    the hour, as the requests a keep-alive connection carries share one;
  - *active connections* (3,000 a minute): each of those open from its first
    request to its last, and the default 60-second idle timeout after;
  - *processed bytes* (1 GB an hour, or 0.4 GB for Lambda targets): the
    bytes received and sent;
  - *rule evaluations* (1,000 a second, after 10 a request free): the
    listener rules a request went through, in priority order, to the one
    that matched, of those the logs show matching.

  The panel and the command say which dimension set each load balancer's
  LCUs, and the row's tooltip gives each one's average.
- **A Network Load Balancer** is billed the same way, in NLCUs, but **only
  its TLS listeners are estimated**: an NLB's access logs are of TLS
  connections alone, so the traffic of its TCP and UDP listeners isn't in
  them, and isn't counted. A TLS NLCU is 50 new connections a second, 3,000
  active a minute, or 1 GB processed an hour. Each log line is one
  connection, written when it closed: it is open from when it was made to
  then, and its bytes are spread over that time, so a connection over two
  hours counts in both. Connections still open at the end of the range
  aren't in the logs yet.
- **A Classic Load Balancer** is billed for each hour it runs and each GB it
  processes, received and sent.
- **CloudFront** is billed for the bytes it sends to viewers, by the
  pricing region of the edge location that sent them (`IAD89-C1` is in the
  US, `FRA56-P2` in Europe), and in volume tiers: the tier is the one this
  rate would reach in a month. Each HTTP and HTTPS request is billed too.
- **CloudFront real-time logs** are estimated the same way, with their own
  charge, $0.01 a million log lines. A real-time log configuration can
  sample: give its sampling rate with `--realtime-sampling 10` (10% of
  requests logged), and each line counts as 10 requests, its bytes as many
  times; without it, every request is taken to be logged, and the estimate
  says it is low if they were sampled. Fields the configuration leaves out
  are said too: without `sc-bytes` data out isn't counted, without
  `cs-protocol` a request is priced as HTTPS, without `x-edge-location` as
  the US.
- **API Gateway** is billed for each request to a REST or HTTP API and each
  message to a WebSocket API, by the million, in tiers by the month's count
  in a region (REST in us-east-1: $3.50 a million for the first 333
  million, then less; HTTP: $1.00; WebSocket: $1.00). Each API's kind is
  read from what its logs log: a WebSocket API's `eventType` or
  `connectionId`, an HTTP API's `routeKey` (`GET /items`), a REST API's
  `resourcePath` (`/items/{id}`). An API whose logs say none of them is
  priced as REST, the costliest, and the estimate says so: log
  `$context.resourcePath` or `$context.routeKey` to tell. Its region comes
  from an `execute-api` domain name or the CloudWatch log group the logs
  came from (a private API's `….execute-api.REGION.vpce.amazonaws.com`
  name too). An HTTP API request over 512 KB, and a WebSocket message over
  32 KB, is billed as more than one; the logs don't give a request's size,
  so each counts once. Requests refused with 401, 403 or 429 are counted,
  and the estimate says how many. Messages sent to clients through the
  `@connections` API aren't in the access logs, so aren't counted.
  - **Data out** is the response bodies the logs give
    (`$context.responseLength`), at the region's internet data-out price
    (us-east-1: $0.09 a GB for the first 10 TB a month, then less), in
    tiers by this range's rate over a month. AWS's tiers add up an
    account's data out across its services, so at high volume the
    estimate may be a little high; the responses' headers aren't in their
    size, so it may be a little low. A private API called by its VPC
    endpoint's name has no data-out charge and isn't counted. Without
    `responseLength` in the logs, data out isn't counted, and the estimate
    says so.
  - **Connection minutes** (a WebSocket API's, $0.25 a million in
    us-east-1) run from each connection's `CONNECT` to its `DISCONNECT`, to
    the second, as `$context.eventType` and `$context.connectionId` give
    them. A connection opened before the range is counted from the API's
    first entry in it, one still open at its end to its last, and none for
    more than 2 hours, the longest API Gateway keeps one open. AWS may
    round each connection up to a minute. Without connection IDs or
    connect and disconnect events in the logs, they aren't counted, and
    the estimate says so.
  - **Not counted:** data in (free), the first 100 GB of data out a month
    (free across an account), the API cache's hours, the free tier, and
    what the integrations cost.
- **AWS WAF** is billed for each request a web ACL inspects ($0.60 a million
  in most regions), those it blocks too, and for each web ACL ($5 a month).
  **That changes on 1 February 2027:** web ACLs and their rules then cost
  nothing, and each resource a web ACL protects is billed instead ($0.01 an
  hour). Each hour of the range is priced by the model of its day, and the
  resources are those the logs show requests to. Requests the DDoS
  protection rule group blocked aren't billed, so aren't counted.
  - **Not counted, and named under the estimate:** the web ACLs' rules and rule
    groups ($1 a month each until then; the logs don't say how many there
    are), CAPTCHA attempts, the fees of Bot Control and the fraud control
    rule groups, extra capacity and larger bodies, and what a Shield Advanced
    subscription includes. If the web ACL's logging has a filter, the
    requests it leaves out are billed and not seen here.
- **CloudWatch Logs** is billed for each GB of events a log group takes in
  (us-east-1: $0.50 a GB, and Lambda's logs less in volume). The size is that
  of the messages; the estimate says what it would be with the 26 bytes an
  event counts on top. Keeping the logs, and queries, aren't counted. A log
  group of the Infrequent Access class costs about half: `--logs-price 0.25`.
- **A Lambda function** is charged with its log group: each `REPORT` line is one
  request, and its billed duration times the function's memory, in
  GB-seconds, at the price of x86 functions on demand. A function on Arm
  costs about 20% less a GB-second, and the logs don't say which it is.
  Provisioned concurrency, ephemeral storage over 512 MB and streamed
  responses aren't counted.
- **A transit gateway** is billed for each hour of each attachment (us-east-1:
  $0.05) and each GB sent into it ($0.02). A flow logged at both of its
  attachments is counted once, where it went in, and what the gateway dropped
  counts too. The attachments are those the logs show, with those a `NODATA`
  line names. It is what the gateway costs all of its accounts together: a VPC's
  owner pays for its attachment and, as a rule, for what it sends. Data from a peered
  gateway or a Connect attachment isn't billed, but the logs don't tell one
  from a VPN, so the estimate says how much came from attachments with no VPC.
- **A NAT gateway** is billed for each hour it is there (us-east-1: $0.045),
  and for each GB it processes, both ways ($0.045). The estimate comes from
  VPC flow logs, and is there when they say what a NAT gateway is: with
  `interface-type` or `next-hop-interface-type`
  ([version 11's fields](#tags-and-next-hops-in-vpc-flow-logs)), or
  `resource-id` for a regional one.
  - **From the gateway's own interface**, when the flow log covers it: what
    that sent on, to the internet and back, is what it processed.
  - **From what is behind it**, otherwise: what the interfaces of the flow log
    sent to it and got back. If the log doesn't say what came back through
    it, that is found by the addresses each interface sent to; if there is
    nothing of it in the logs, the estimate says that the bill is likely
    much higher.
  - **Other Availability Zones:** what went between the gateway and an
    interface in another zone, at $0.01 a GB on each side, so $0.02. This
    takes `az-id` and `next-hop-az-id`. AWS says that data between zones is
    charged for in both directions; that this holds for the hop to a NAT
    gateway is taken as given here.
  - A regional NAT gateway pays the hours of each zone it is in: here, each
    one the logs show.
  - **Not counted:** data out to the internet, the public IPv4 addresses,
    provisioned bandwidth, and gateways with no traffic in the range.
- **VPC Lattice** is billed for each service by the hour (us-east-1: $0.025),
  each GB to and from it ($0.025), and its requests past the first 300,000 of
  each hour ($0.10 a million). A service called by several names is one line,
  under the name used most, and any of its names picks it.
- **Network Firewall** is billed for each endpoint by the hour (us-east-1:
  $0.395) and each GB it processes ($0.065). A firewall's endpoints are taken
  as one in each Availability Zone its logs show, and the GB are those of its
  **flow logs**: with only alert logs, they aren't counted, and the estimate
  says so. What the stateless rules pass or drop is billed too, but AWS
  doesn't log it. A firewall with TLS logs inspects TLS, which costs more by
  the hour ($0.38 an endpoint). Secondary endpoints and advanced threat
  protection aren't counted.
- **Route 53 Resolver** charges nothing for what a VPC asks its own resolver.
  It bills an endpoint for each hour of its network interfaces (us-east-1:
  $0.125 each, two at least) and the queries through it ($0.40 a million), and
  DNS Firewall for the queries it inspects ($0.60 a million).
  - An endpoint serves every VPC that uses it, so it has a line of its own
    beside the VPCs', which no filter picks. With one VPC picked, the endpoints its queries went
    through count in full.
  - The logs name DNS Firewall only where a rule matched, so a VPC with a match
    anywhere in the logs, in the range or not, is taken to have it on, for all of
    its queries.
  - Answers from the resolver's cache aren't logged, so aren't counted: with
    DNS Firewall on, the bill may be higher.
- **The prices are AWS's list prices, built in**, as of December 2026:
  nothing is fetched. A load balancer's region comes from the target group
  or certificate ARNs in its logs, or the S3 path they were read from, and
  is taken as `us-east-1` (and said so) when none gives it; the other logs
  name theirs, or are read from a path or log group that does. Give your own
  prices, for a discount, say, with `--alb-price HOUR,LCU` (dollars an hour
  and an LCU-hour, such as `0.0225,0.006`), `--nlb-price HOUR,NLCU`
  (`0.0225,0.006`), `--elb-price HOUR,GB` (`0.025,0.008`),
  `--cloudfront-price GB,HTTPS,HTTP` (dollars a GB out, and 10,000 HTTPS
  and HTTP requests) and `--apigw-price REST,HTTP,MESSAGES` (dollars a
  million, such as `3.5,1,1`, and if you like a million connection
  minutes and a GB of data out after them, `3.5,1,1,0.25,0.09`: what you
  leave off is the list price), `--waf-price REQUESTS` (a million, `0.6`, and
  if you like a web ACL a month and a protected resource an hour after it,
  `0.6,5,0.01`), `--logs-price GB` (`0.5`), `--lambda-price
  REQUESTS,GB-SECOND` (a million requests, `0.2,0.0000166667`), `--tgw-price
  ATTACHMENT,GB` (an hour, `0.05,0.02`), `--lattice-price
  SERVICE,GB,REQUESTS` (an hour, and a million, `0.025,0.025,0.1`),
  `--netfw-price ENDPOINT,GB` (an hour, `0.395,0.065`, and if you like an
  endpoint an hour for TLS inspection after it), `--resolver-price
  INTERFACE,QUERIES,FIREWALL` (an hour, and a million each, `0.125,0.4,0.6`)
  and `--nat-price HOUR,GB` (`0.045,0.045`, and if you like a GB each way
  between Availability Zones after it); every region then gets them.
- **Filters:** a load balancer is billed for all it carries, so only the
  filter that picks a line (a load balancer, distribution, transit gateway,
  a NAT gateway as `next_hop` and so on) and the source filter apply; the panel
  names the others it leaves out, and the command refuses them.
- **What isn't counted:** free tiers, LCU reservations, CloudFront's
  flat-rate plans and savings bundles, data transfer out of the region,
  data to the origin, invalidations, CloudFront Functions,
  Lambda@Edge and Origin Shield. Hours are counted for the range, part hours
  in part, where AWS bills each hour or part of one. It is an estimate, not
  a bill: the panel's "How this is worked out" says what it takes as given.

For an NLB and a Classic Load Balancer, the command looks like this:

```console
$ local-athena cost ./logs --last 6h --tables nlb_logs,elb_logs
What the load balancers' TLS listeners in nlb_logs cost, 2026-12-15 17:59 to 2026-12-15 23:59 UTC (6 hours):
  $0.14 in all: $0.023 an hour, about $16.47 a month at this rate.

  LOAD BALANCER                  REGION     CONNECTIONS  NLCU-HOURS  MOST NLCUs  SET BY                    HOUR COST  NLCU COST   COST
  net/demo-nlb/c6e77e28c25b2234  us-east-1        2,500       0.068       0.012  active connections (84%)      $0.14   $0.00041  $0.14

What the load balancers in elb_logs cost, 2026-12-15 17:59 to 2026-12-15 23:59 UTC (6 hours):
  $0.15 in all: $0.025 an hour, about $18.31 a month at this rate.

  LOAD BALANCER  REGION     REQUESTS  PROCESSED  HOUR COST  DATA COST   COST
  demo-clb       us-east-1     2,501    61.2 MB      $0.15   $0.00048  $0.15
```

#### An alert on cost

`--alert 'cost>2/h'` fires when one load balancer, distribution, API,
transit gateway, NAT gateway or other line of the estimate costs more than $2 an hour: its
estimate over the newest hour of logs, as the panel works it out, as an hourly
rate. `cost>2/h/30m` takes the newest 30 minutes instead (a window from 1m to
24h). It watches every table with an estimate, and the alert names the
costliest one and how many more are over:

```text
Alert cost>2/h: app/my-alb/50dc6c495c0c9188 at $6.10 an hour, over $2.00 an hour (the costliest of 3 load balancers in the newest 1 h of logs; its LCUs set by processed bytes; 2 are over $2.00 an hour: app/my-alb/50dc6c495c0c9188, app/api-alb/8f2e1b7c9d0a4e36) in alb_logs
```

For one of them alone, put its `group` in front, or a `source`:
`group=app/web/50dc6c495c0c9188 cost>2/h`.

Until the logs cover the window, it can't judge, and says so. `local-athena
backtest ./logs --alert 'cost>2/h'` (or **Test an alert…**) replays it over
the logs, a window at a time, end to end.

### Where clients are (GeoIP)

With a GeoIP database, the dashboard adds **Countries** and **Networks**
panels (click one to filter by it, `#dashboard&country=DE` or `asn=AS16509`
in a link), Top clients shows each client's country and network, and a trace
says where its client is. SQL gets functions which take an address as
text (`1.2.3.4`, `1.2.3.4:443` or `[2001:db8::1]:443`) and return NULL for
private and unknown ones, and one for how far apart two countries are:

```sql
SELECT geo_country(client_ip) AS country, geo_org(client_ip) AS network, count(*)
FROM alb_logs
WHERE elb_status_code >= 500
GROUP BY ALL ORDER BY 3 DESC;
```

| Function | Returns |
|---|---|
| `geo_country(ip)` | ISO country code, such as `US` |
| `geo_country_name(ip)` | country name, in English |
| `geo_asn(ip)` | autonomous system number, such as `16509` |
| `geo_org(ip)` | who runs the network, such as `Amazon.com, Inc.` |
| `geo_km(a, b)` | of two country codes: how many km apart the countries are at the least, between large cities of theirs, such as `geo_km('US', 'DE')`; 0 for most neighbours |

Lookups happen on your machine, in a database file: no address in your logs
is sent anywhere. To get the free DB-IP Lite country and ASN databases:

```bash
local-athena geoip download
```

That saves them under `--cache-dir/geoip`, where local-athena finds them by
itself from then on; run it again for the monthly update. The data is
[DB-IP](https://db-ip.com)'s, licensed CC BY 4.0, so credit them if you
publish what you find with it (the UI shows the credit line).

To use other `.mmdb` files instead, such as MaxMind GeoLite2 (free with an
account) or IPinfo Lite, pass them, or the folder they're in, with
`--geoip`. Several files work as one: a country database and an ASN
database together give both. `--geoip off` turns GeoIP off.

### The map

**Map**, under Dashboard, shades each country by how much came from there, for
any log that has addresses of clients. It has the dashboard's log, time range and
filters, and changing them on one changes them on the other. It takes the
country database of [the last section](#where-clients-are-geoip) (`local-athena
geoip download`, once).

The row of names over it picks what the shading shows:

| | |
|---|---|
| **Requests**, **Clients**, **Server errors**, **Client errors** | the traffic of the log on show; the boards of other logs have theirs, such as flows and rejected flows, or users |
| **Suspicious clients** | those of the [panel of that name](#risk-scores-and-repeat-offenders) |
| **Attack attempts** | requests with an [attack](#attacks-logins-and-secrets-in-urls) in the URL or the user agent |
| **Failed logins** | logins that failed in [your application's log](#logins-in-your-applications-log) |
| **Blocked by the WAF** | requests AWS WAF turned away |

The last four say more than the first: a map of all traffic mostly shows where
your customers are. **Failed logins** and **Blocked by the WAF** are there from any
log, over the same time, when you have those logs too; the filters are about the
log on show, so those two aren't narrowed by them.

![The map of failed logins: Brazil is picked, and its addresses are listed under the map, each with Known good and Report buttons, and Block above them](docs/images/map-attacks.png)

- **Click a country**, on the map or in the table beside it, and its addresses are
  listed underneath, the most active first, with a link to [all your logs say of
  each](#everything-about-one-client). It is the filter **Country** on the dashboard
  too: **On the dashboard** goes there with it. Click it again to take it back.
- **An outline** marks what changed on the period the dashboard [compares
  with](#the-browser-ui): a solid one is a country that is new, a dashed one is *well
  up*, with at least twice as many as then. A country counts when it has at least 10
  more than before (3 for clients and users, one for suspicious clients), and when
  your traffic grew everywhere, it has to have grown twice as much as the other
  countries did. The names are under the map, and
  the table has the change for each country. If the logs begin in the middle of
  that earlier period, nothing is marked, and it says so.
- **Block…**, over a country's addresses, writes [a rule for everybody from
  there](#blocking-a-country), and **Let in only…**, over the table, one for everybody
  [but the countries you serve](#letting-in-only-some-countries).
- **Zoom** with **+** and **−**, or with `Ctrl/⌘` and the wheel over the map (a pinch on a
  trackpad), and drag to move it. Small countries such as Singapore have a dot.
- **Map** on the dashboard's **Countries** panel leads here, and a link
  (`#map&country=BR&layer=logins`) opens it as it was.

**Nothing leaves your machine for it**: the outlines come with local-athena, and the
country of an address is looked up in the database file on it. GeoIP is mostly
right about the country, and says where a network is: with a VPN, a proxy or a cloud
in between, that isn't where the person is. There are no cities on the map,
because GeoIP is often wrong about those. The borders are those of the country codes
GeoIP data goes by (ISO 3166), no opinion on them.

<a id="a-map-in-the-report"></a>**In an incident report**, the one **Report** saves, `local-athena report` writes
or an [alert sends](#a-report-with-each-alert), the same map is a panel of its own,
*Where the clients were*. It is of the log's requests (or flows, calls or users), in the
report's range and with its filters, with the countries that are new or well up outlined and
a table of the first twelve and of all that changed:

![The map in an incident report: each country shaded by its requests, India outlined as new, and a table of the countries with their addresses and the change on the day before](docs/images/report-map.png)

Where the attacks came from is often another picture, so the report has the map's [other
layers](#the-map) as well, one after the other, each where there was something of it in the range: *Where
the suspicious clients were*, *Where the attack attempts came from*, *Where the failed logins came
from* and *Where the blocked requests came from*. Each country is shaded by how many there were, and the
table under it has the figures:

![Two maps in an incident report: where the suspicious clients were and where the requests AWS WAF blocked came from, each with its countries shaded in red and a table of them with the change on the day before](docs/images/report-map-attacks.png)

They have countries and figures and no addresses, so a [redacted copy](#redacted-copies) has them
too. The file is about 100 KB larger with a map, whose outlines all of them share, and still opens without
the internet. In Markdown they are the tables alone.

<a id="an-alert-on-a-country"></a>**An alert on a country.** The map marks a country that is new or well up when you
look at it. The alert `newcountries` tells you when you don't, and takes no list of the
countries you serve:

```bash
local-athena ./logs --follow --alert 'newcountries,cloudwatch newcountries'
```

```text
Alert newcountries: 2 countries new or well up: Vietnam (1,204 requests from 38 addresses, 1,180 answered with an error; none in the 7 days before), Brazil (507 requests from 76 addresses; at most 41 in an hour of the 7 days before), in the newest 1 h of logs in alb_logs
Alert cloudwatch newcountries: 1 country new or well up: Brazil (1 user in from there; nobody in the 30 days before), in the newest 1 h of logs in cloudwatch_logs
```

<img src="docs/images/alert-country.png" width="540" alt="The alert list under the Live badge: newcountries on alb_logs fires because of India, with 95 requests from 9 addresses and none in the 3 days before, and its Map… button opens the map">

- `newcountries` is about requests, in HTTP logs and AWS WAF's, and a Network Load Balancer's
  connections. A country is told of when the newest hour had at least 50 more than any hour of the
  7 days before, and three times as many, from three addresses or more. When your traffic grew
  everywhere, it has to have grown three times as much as the rest did. Two logs that have the same
  requests, a load balancer's and WAF's, tell of a country once.
- `cloudwatch newcountries` is about the users [your application's log](#logins-in-your-applications-log)
  says were in. Those are few, so one is enough from a country that nobody was in from in the
  30 days before; from others it takes three more than on any hour before, and three times as
  many. It never says who it was.
- It needs a [GeoIP database](#where-clients-are-geoip), and a day of logs before the hour it
  looks at: with `--since 7d` it knows what a week is like. Known crawlers and the addresses on
  your [allowlist](#known-good-clients-allowlist) don't count. `newcountries/6h` looks at six hours
  at a time, and compares them with six.
- `security` has both, the [daily digest](#daily-digest) has a line for them, and the alert's link
  and its **Map…** under the **Live** badge open the map over that hour.
  [`backtest`](#testing-a-rule-against-the-logs) says how often it would have told you of one.

Attackers in the [sample logs](#try-it-without-aws) have addresses set aside for
documentation, which are in no country, so they are all under *Private or unknown*;
**Blocked by the WAF** has countries, as WAF's log names one itself.

### Fake crawlers and cloud addresses

Anyone can call their scraper Googlebot. Google, Bing, Apple and OpenAI
publish the addresses their crawlers use, and AWS and Google Cloud publish
theirs by service and region. To get those lists:

```bash
local-athena ipranges download
```

That saves them under `--cache-dir/ipranges`, where local-athena finds them
by itself from then on. Only the lists are downloaded; addresses are looked
up on your machine. The lists change often (cloud ones every few days), so
run it again now and then: local-athena says when they are over a month
old. `--ipranges FOLDER` reads them from elsewhere, `--ipranges off` turns
them off.

With them:

- **Suspicious clients** flags a client that says it is a crawler from an
  address its company doesn't list: *says it is Googlebot but isn't (from
  AWS EC2 us-east-1)*. The real crawler, from its company's addresses, isn't
  flagged, and a crawler whose company's lists didn't download isn't
  judged either way.
- **Top clients** and Suspicious clients show each client's cloud, service
  and region, and a trace says whose cloud its client is in, or that its
  address is a Google (Bing, …) crawler's, and warns when the request only
  says it is a crawler.
- SQL gets three functions, and the sidebar two sample queries (*Fake
  crawlers*, *Requests from clouds*):

| Function | Returns |
|---|---|
| `ip_crawler(ip)` | the company whose crawlers use the address: `Google`, `Bing`, `Apple` or `OpenAI` |
| `ip_cloud(ip)` | the cloud, service and region, such as `AWS EC2 us-east-1` or `Google Cloud europe-west1`; the most specific range wins |
| `fake_bot(user_agent, ip)` | the crawler the user agent names (`Googlebot`, `bingbot`, `GPTBot`, …) when its company's lists don't have the address; NULL for the real one, for a user agent naming none, and when that company's lists aren't there |

```sql
SELECT fake_bot(user_agent, client_ip) AS says_it_is, client_ip, ip_cloud(client_ip) AS cloud, count(*)
FROM alb_logs
WHERE user_agent ILIKE '%bot%'
GROUP BY ALL HAVING says_it_is IS NOT NULL ORDER BY 4 DESC;
```

Each function looks up one address at a time, so for big tables group by
client first, as the sample queries do. The sample logs have a real
Googlebot (66.249.66.1) and a fake one in AWS (3.88.14.201).

### Known-bad addresses and Tor exits

Some addresses have earned a bad name: networks hijacked or run by
criminals, and servers that control botnets. Others are Tor exits, which
anyone can send requests through. To get those lists:

```bash
local-athena ipranges download known-bad tor
```

| List | Group | What is on it |
|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (IPv4 and IPv6) | `known-bad` | netblocks hijacked or leased to spammers and criminals, each with its Spamhaus id (`SBL256894`) |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) (recommended list) | `known-bad` | command-and-control servers of the Dridex, Emotet, TrickBot, QakBot and BazarLoader botnets, active in the past hours |
| [Tor exit list](https://check.torproject.org/torbulkexitlist) | `tor` | the addresses Tor exit relays send from |

[AbuseIPDB's list](#abuseipdb) of the addresses people report most is a
known-bad list too, and takes an API key.

They are saved next to the crawler and cloud lists, under
`--cache-dir/ipranges`, and as with those only the lists are downloaded:
addresses are looked up on your machine. `ipranges download` on its own
still fetches only the crawler and cloud lists; `ipranges download all`
fetches every list. These lists change by the hour, so fetch them again
daily, from cron, say; local-athena says when they are over a week old. A
list fetched less than an hour ago (5 minutes for Feodo Tracker, 30 for
Tor) is kept rather than fetched again, as its publisher asks. Ranges that
aren't public internet addresses (private, documentation and reserved
space), and ranges wider than a /8 (a /16 for IPv6), are left out of every
list, so a bad entry can't flag a whole swathe of addresses.

With them:

- **Suspicious clients** flags a client on a known-bad list, naming the
  list: *on a known-bad list: Spamhaus DROP SBL256894*. So does the
  `suspects` [alert](#alerts), and the blocklist takes them in. Your
  [allowlist](#known-good-clients-allowlist) still has the last word.
- A Tor exit is labelled but not flagged: plenty of people use Tor for
  privacy, and it says nothing about what the request did. A Tor exit that
  probes or attacks is flagged for that, as anyone would be.
- **Known-bad addresses and Tor exits**, a dashboard panel, counts the
  requests, clients and errors from each kind of listed client, and which
  lists they are on. Click a row to see only them (`#dashboard&listed=tor`,
  `listed=known-bad`, or `listed=none` for everyone else); the filter works
  in `replay --filter` too.
- **Top clients** has a `listed` column, and a trace says when its client
  is a Tor exit and warns when it is on a known-bad list.
- SQL gets two functions:

| Function | Returns |
|---|---|
| `ip_known_bad(ip)` | the known-bad lists the address is on, as `Spamhaus DROP SBL256894; Feodo Tracker`, or NULL |
| `is_tor(ip)` | whether the address is a Tor exit |

```sql
WITH c AS (SELECT client_ip, count(*) AS requests FROM alb_logs GROUP BY 1)
SELECT client_ip, ip_known_bad(client_ip) AS lists, is_tor(client_ip) AS tor, requests
FROM c WHERE lists IS NOT NULL OR tor ORDER BY requests DESC;
```

As with the crawler functions, group by client first, as here, so each
address is looked up once.

Being on a list is a lead, like the other signals: a Spamhaus range can be
reassigned to a new, honest holder before the list catches up. Spamhaus
provides DROP free of charge under its
[terms of use](https://www.spamhaus.org/drop/terms/), and abuse.ch has
[its own](https://abuse.ch/terms-of-use/) for Feodo Tracker.

#### Your servers and known-bad addresses

A scanner on one of these lists that knocks at your door is an ordinary day. A
server of yours that connects **out** to one is not: it may be controlled from
there. The boards for VPC Flow Logs, Transit Gateway flow logs and Network
Firewall logs have a **Known-bad addresses** panel, once the known-bad lists are
downloaded:

- first the servers that connected out to one, with the list, the ports, how
  many flows and how much data, and how many of them were stopped. A server
  that tried and was stopped is still one to look at;
- then the known-bad addresses that connected in and weren't stopped.

The answers to a connection look like connections themselves, so what counts is
which side began. The TCP flags tell where the log has them (`tcp-flags` in a
[custom VPC format](#tags-and-next-hops-in-vpc-flow-logs)), otherwise the ports
do: a client's port is a high one, a service's is not. The **Resolver** board
lists the **names at known-bad addresses**: what your servers looked up that
led to one, often a step before connecting.

`vpc knownbad>0`, `tgw knownbad>0`, `netfw knownbad>0` and `resolver
knownbad>0` are the [alert rules](#alerts) for it, for connections out only. The
allowlist doesn't apply here: it is about clients of your applications.

#### Port scans

Everything open to the internet is scanned all day. A server of yours that scans
its neighbours is another matter: whoever broke into it is looking for the next.
**Port scans and sweeps**, on the boards for VPC Flow Logs, Transit Gateway flow
logs and Network Firewall logs, lists the addresses that were turned away from

- 20 or more different ports (a *port scan*), or
- 20 or more different addresses (an *address sweep*: the same port on each),

in the range on show, those on private addresses (`inside`) first. The rows have
what they tried most and how many ports did take a connection from them
(*open_ports*). Turned away is a rejected flow, one whose packets the transit
gateway lost, or one the firewall blocked. **Block…** on the panel makes files that
[keep the scanners out](#port-scanners). Only connections they began count, told
as [above](#your-servers-and-known-bad-addresses): the late answers to your own
connections come in on many ports too. Nor is it a sweep when a server of yours
isn't let out to the web (ports 80 and 443) and tries many addresses there, as
software does that looks for its updates.

`vpc scans` (or `tgw`, `netfw`) is the [alert](#alerts) for all of them, and
`vpc scans:inside` the one to have wake somebody. A scan slower than 20 ports an
hour takes a longer window, `vpc scans:inside/24h`. Put a vulnerability scanner of
your own on the [allowlist](#known-good-clients-allowlist).

#### Data in DNS

A server that may not connect out can nearly always look up names, and a name can
carry data: `4d616e7920746861.example.net`, a few characters at a time.
**Possible data in DNS (tunneling)** on the **Resolver** board shows the domains
with such names, and `resolver tunnels` is the [alert](#alerts) for those it marks
*data in DNS?*: 20 or more different names under one domain in an hour, 20
characters long on average and as random as hex or more, asked for 4 times each at
the most.

Not marked, though listed: the domains of cloud providers and content networks
(`amazonaws.com`, `cloudfront.net`, `windows.net`…), whose own names look like
that, and of services that mail and virus scanners look an address or a hash up in
(`spamhaus.org`, `sophosxl.net`…). A new one of those, or an analytics service
with a name per visitor, can still show up: look at who asked.

### AWS accounts used from a new place

A stolen access key works from anywhere, and is nearly always used from somewhere
its owner never was. **Accounts used from a new place**, on the **CloudTrail**
board, lists each user, role and root whose calls came from

- a **country** none of their earlier calls in the logs came from, or
- a **network** (an internet provider or hosting company) that is new for them, in
  a country that isn't,

with the address, how many calls, how many of them changed something or were
denied, where they usually call from, and the last four characters of the access
key when it is one that doesn't expire. It takes a [GeoIP](#where-clients-are-geoip)
database, and looks addresses up on this machine:

```bash
local-athena geoip download            # once: where addresses are
local-athena 's3://my-bucket/AWSLogs/123456789012/CloudTrail/' --since 30d --follow --alert 'cloudtrail newplaces'
```

What to do about one: ask them. If it wasn't them, deactivate the key (or revoke
the role's sessions), then click the row to see everything called from there.

- Somebody is known once the logs have a day and 10 calls of theirs, so more
  history helps: with `--since 1d` nobody is. Newly made users aren't listed.
- A role is one, whatever sessions it has, except the ones people get from IAM
  Identity Center (`AWSReservedSSO_…`), where the session is who they are.
- All of Amazon's networks count as one, since a role is used from many. A key
  stolen and used from another AWS account in the same country isn't seen.
- Somebody who already used 5 networks, a travelling laptop say, is told of only
  for a new country. `cloudtrail newplaces:countries` tells of countries alone,
  for everybody.
- Calls AWS services make, and those through a VPC endpoint, come from no place.
  Put your VPN's address on the [allowlist](#known-good-clients-allowlist).
- With [client addresses hidden](#hidden-text-and-addresses) it can't be told, and
  the panel and the alert say so.

### Attacks, logins and secrets in URLs

Three dashboard panels look at what requests carry rather than how many
there are. Everything is matched on your machine, by pattern.

**Attack attempts** lists requests with an attack in the URL or the user
agent, by kind: SQL injection, NoSQL injection, cross-site scripting, path
traversal (`../../etc/passwd`), file inclusion (`php://`, `file:/`),
command injection, template injection (`{{7*7}}`), SSRF to a cloud's
metadata service or to `localhost`, Log4Shell (`${jndi:…}` and its
disguises), Shellshock and header injection (CRLF). The URL is decoded
first, so `%27%20OR%20` counts as `' OR `. Each row has the requests, the
clients, how many got a 2xx and a 5xx, the path most of them went to, and
when the last came. A 2xx may mean one worked and a 5xx that it broke
something, so those kinds come first. Click a row to filter by that path.
Every client that sent one is also a [suspicious client](#the-browser-ui),
whose row names the kinds (*3 attack attempts (SQL injection, path
traversal)*). The patterns are written to be specific, so a search for
"select" or "union" is not an attack; a scanner that hides its payload well
goes unnoticed.

**Login abuse** looks at login attempts: a `POST` (where the logs keep
the method) to a path such as `/login`, `/signin`, `/sign_in`, `/logon`,
`/session`, `/auth`, `/authenticate`, `/oauth/token`, `/wp-login.php` or
`/j_security_check`, at the end of the path. A login failed when it was
answered 401, 403 or 429; an app that answers a wrong password with a 200
or a redirect can't be told from one that let the user in. It lists:

- **one client** that failed 10 times or more, most of the times it
  tried: someone guessing passwords;
- **many clients, one user agent**: 10 or more clients with the same user
  agent that failed 30 times or more in all, 80% of the time or more.
  Credential stuffing spreads a leaked password list over many addresses,
  so no one address stands out, but the tool's user agent often does.

Rows with a 2xx among the attempts come first: that may be a password that
was guessed. Click a row to filter by the client or the user agent. If your
app logs in somewhere else, `--login-paths` adds paths, each exact or
ending in `*` for every path under it:

```bash
local-athena ./logs --login-paths /api/v2/authenticate,/account/login/*
```

The [`guessed` alert rule](#alerts) tells of a login that worked after many
that failed. The [`logins` alert rule](#alerts) counts the same failures: `logins>50/5m`
fires on over 50 failed logins in the newest 5 minutes of logs, whoever
sent them (the allowlist's clients too, as with the other threshold rules),
and `backtest` and **Test an alert** replay it.

**Secrets and personal data in URLs** lists URLs that carry a password,
token, API key or secret, session ID, JWT, AWS access key, GitHub, GitLab,
Slack or Stripe token, Google API key, signed URL (`X-Amz-Signature`), email
address or card number (one that passes the Luhn check). A URL is written
whole into load balancer and CDN logs, browser history and the `Referer`
header sent to other sites, so these have leaked: move them into a header
or the request body, and change any credential. A parameter counts by its
name (`password=`, `access_token=`, `api_key=`) and a key or token by its
look wherever it is. The panel says what kind, in which parameter, the path,
and how many requests and clients; it never shows the value. A path that
holds one is shown with it as `{secret}`, and its rows can't be clicked, so
a value can't end up in a filter or a link. **Hide…** on a row keeps the
path [out of sight](#hidden-paths) altogether. The allowlist doesn't apply
here: a leak from a known-good client is still a leak.

In SQL, these come as three functions (`.functions` in the terminal lists
them):

| Function | Returns |
|---|---|
| `attack_kinds(url, user_agent)` | the kinds of attack in a request, comma-separated, such as `SQL injection, path traversal`; NULL for none |
| `url_secrets(url)` | what in a URL looks like a credential or personal data, a line each of the kind, a tab and the parameter (none for the path); NULL for nothing; never the values |
| `mask_secrets(url)` | the URL with what `url_secrets` finds in it written as `{secret}`, to show or share |

```sql
SELECT attack_kinds(request_url, user_agent) AS kinds, elb_status_code, count(*)
FROM alb_logs
WHERE kinds IS NOT NULL
GROUP BY 1, 2 ORDER BY 3 DESC;
```

### Logins in your application's log

**Login abuse** above goes by requests: many answered 401 on a login page. A load balancer
can't know whom a login was for, nor that it failed when the page answers 200 with "wrong
password" on it. An application's log often says both. With one that [names its users and
their addresses](#who-was-at-the-address) among the
[CloudWatch sources](#straight-from-cloudwatch-logs), the **CloudWatch** board has four more panels:

```bash
local-athena 'cloudwatch:Prod_App_Logs?region=us-west-2' ./alb-logs --since 7d --follow \
  --alert 'cloudwatch guessing,cloudwatch guessed,cloudwatch travel,cloudwatch newlogins,cloudwatch manyrecords'
```

![Login attacks: one address that tried 20 users and got in as one of them, and one user tried from 41 addresses, one of which got in. Below it, a user in Germany nine minutes after the United States](docs/images/guessing.png)

**Login attacks** lists who fails to log in 10 times or more within an hour, and more often
than they get in:

- **one address, several users**: someone goes through a list of names;
- **one address, one user**: someone goes through a list of passwords, or an app has an
  old one;
- **one user, many addresses**: 5 or more try the same user, each too few times to notice;
- **one user**: the log gives no address, only whom it was for.

**Got in** is how many users someone got in as after that, and comes first in the list: at
an address where logins had failed before, and not where that user was in already, so that
somebody who gets their own password wrong isn't one. Change that password, end the
sessions, and see what came next: **User** opens [everything about the
user](#everything-about-one-user), **Client** everything about the address.

**Users in two distant places** lists who was in from two countries in less time than an
airliner takes (1,000 km an hour), within a day: a password someone else has too. It takes a
[GeoIP database](#where-clients-are-geoip). The distance is the least there is between large
cities of the two countries, so neighbours never count, and nor do two places in one country.
A VPN does look like this: put its addresses on the
[allowlist](#known-good-clients-allowlist).

<a id="logins-from-a-new-place"></a>**Users in from a new place** lists who was in from a country they never were in from before, or
with a browser they never used. A stolen password is used from somewhere else, and with something
else, than its owner's, and this shows it at whatever hour, where two distant places take two that
are too close in time:

![Users in from a new place: one user in from Australia with Firefox on Linux, both new for them, who was mostly in from the United States with Chrome on Windows](docs/images/new-logins.png)

- **Both new at once** comes first, then a new country, then a new browser. Most of these are a
  trip, a VPN or a new phone, so ask the user before you lock them out. **Usual** and **Usual browser**
  are what most of their days before had.
- **It has to know them first.** A country is new for somebody who was in on 2 earlier days or more,
  a browser for somebody on 5, as many people have a computer and a phone. So it needs logs from before:
  `--since 30d` rather than `1d`. Who used 5 countries already isn't told of for another (nor for
  a sixth browser).
- **Browsers** come from the user agent, when the line has one: `Chrome on Windows`, so a new version
  is no new browser. The user's page has the same, for that user alone.
- **Countries** take a [GeoIP database](#where-clients-are-geoip); without one it is browsers only. Put a VPN's
  addresses on the [allowlist](#known-good-clients-allowlist) and they don't count.
- The alert rule is `cloudwatch newlogins`, or `newlogins:countries` or `newlogins:browsers` for one of
  the two. `security` has the countries only: new browsers are far more often a new phone.

<a id="users-opening-far-more-records-than-usual"></a>**Users opening far more records than usual** lists who opened many more patients' pages,
documents or other records in a day than on their own days before. That is what a stolen password is used for, and
what somebody does who takes a list of customers along to the next job. [Record walking](#what-got-through-and-who-takes-too-much)
compares addresses with one another, so it doesn't see one person in an office that shares an address:

![Users opening far more records than usual: one user with 64 customers' pages on 15 December, usually 5 a day and 7 at most](docs/images/many-records.png)

- **Far more** is 30 different records of one kind (`/customers/{n}`) or more, 3 times as many as on a usual day of
  theirs, and half as many again as on their busiest in the 30 days before.
- **It has to know them first**: somebody counts once they opened records on 5 earlier days, so give it
  `--since 30d`. A new colleague, or an account that never opened any, isn't told of.
- **Only requests that are likely theirs** count. Where several people at one address have the same browser, nobody can
  tell whose a request was, unless the log names somebody right before it, and it is left out: in such an office the
  numbers are low, or there are none.
- Only what was shown counts, once for each record: not errors, nor somebody who opens the same one all day.
- **A different task explains many**: a month's end, a handover, a day of calling people back. Ask before you judge.
  **User** opens [what they opened](#records-a-user-opened).
- The alert rule is `cloudwatch manyrecords`, and `security` has it. It gives the kind of record and how many, never which,
  nor a name. Addresses on your [allowlist](#known-good-clients-allowlist) count like any other, as your own office is often on it.
- It needs the logs of requests as well as the application's, and doesn't work with `--lazy`, as what each
  user opened in a day is counted once and kept in the cache: a user, a day, a kind of record and a number.

**Which lines count.** One that says a login worked or failed, in the words programs use for
it: `Login failed`, `authentication failure`, `invalid password`, `LoginFailed`, `logged in`,
`login succeeded`, `"event":"login","success":false` and so on. And one that only names a
user at work, which tells that they are in, unless a failed login of theirs follows within 10
seconds. SQL has the same as [`log_login(message)`](#users-in-log-lines), to see what it makes
of yours.

[Alert rules](#alerts) tell of the same as it happens: `cloudwatch guessing` of each
attacker, `cloudwatch guessed` of those who got in, `cloudwatch travel` of each user in two
places, `cloudwatch newlogins` of each in from a new one, and `cloudwatch manyrecords` of each who opens far more records than usual. Another, `cloudwatch newcountries`, tells of
[a country nobody was in from before](#an-alert-on-a-country). `security` has them all (of `newlogins` the
countries), and the [daily digest](#daily-digest) has a line for each.
**They never give a user's name**, as they go to chats and mailboxes: they have its label
(`user-7f3a9c21`), which the **Client** view's box takes and looks up here, or just "a user"
where there is no dashboard running. With [names hidden](#hidden-text-and-addresses) before
they are stored, the addresses are still told of, but not the users.

### What got through, and who takes too much

Scanners ask every site for `/.env`, all day long, and nearly always get a 404.
Three dashboard panels are about the rest: what was given out, and to whom.
Each has [alert rules](#alerts) of its own, and a client in one of them is a
[suspicious client](#the-browser-ui) too, so the blocklist takes it in.

**What got through** lists, the surest first:

- **a login after many failed**: one that worked (2xx, or a redirect that the
  failed ones didn't get) once 10 or more of the same client's had failed, most
  of what it had tried; or one of many clients with the same user agent that
  guess together. Someone may have the password now: change it, and look at
  what the client did next;
- **a secret file or admin page** (`/.env`, `/.git/config`, `/wp-admin`,
  `/phpmyadmin`, a backup…) that a target answered 2xx, with how long the
  answer was. Fetch it yourself: if it is what its name says, take it down and
  change every password and key in it;
- **an attack** in a URL or user agent that was answered 2xx: it may have
  worked, or the page may have ignored it.

Many sites answer any path at all with their home page and a 200. An answer as
long as the home page's, or as long as the answers to other such paths, is
marked *looks like the page for any path*; those rows come last and no alert
tells of them, and an attack answered with the home page isn't listed. The
alerts are `guessed`, `exposed` and `attacks`.

**Record walking** lists the clients that opened 30 or more different records of
one kind: patients, documents, orders, whatever has a number or a UUID in its
path (`/patients/1017`, `/documents/{uuid}/pdf`) or in a parameter
(`?patientId=1017`). One is listed when at least half of its numbers came one
after the other (up to 5 apart), or when it asked for 10 times as many as a
busy client does. When nobody else opened that kind at all, in a quiet hour, and
the order can't tell, it takes 60. Asking again for the same record doesn't
count, nor do a page's files, the pages of a list (`/items/page/7`) or uploads
(POST, PUT and PATCH), as a device that sends in its recordings takes nothing.
The rows have how many it asked for and got, and what share came in order. The
alert is `walking`.

**Bulk downloads** lists the clients that took 10 times what a busy client did,
or more: 100 MB or more of data, or 100 or more different files and pages. The
alert is `bulk`.

A **busy client** is the one that nine in ten others stay under, so who takes
everything isn't measured by themselves. An export job, a backup or a partner's
nightly sync looks just like someone helping themselves: put those you know on
your [allowlist](#known-good-clients-allowlist). With a single client in the
logs, a proxy's address say, there is nobody to compare with. Verified crawlers
aren't listed, when their [lists](#fake-crawlers-and-cloud-addresses) are here.

These work when paths are [hidden](#counting-hidden-records) too.

### Slow bots and groups of addresses

The checks above look for one client that does a lot. These two look for those
that keep under that, by taking their time or by sharing the work.

<a id="slow-steady-bots"></a>**Slow, steady bots** lists clients that opened one
new page or record after another at an even pace: 60 or more, over two hours or
more. People pause for three seconds on one page and ten minutes on the next. A
program that waits between requests, even for a time it picks at random, keeps
within a narrow band. The rows have how many pages, the usual pause (*every s*),
how far half of the pauses are from it (*vary %*) and for how many hours. Such a
client is a [suspicious client](#the-browser-ui) too. The alert is `steady`.

Only the first request for each page or record counts, so a dashboard left open
that asks for the same thing every 30 seconds isn't one, nor is an uptime
monitor. Uploads don't count either, as a device that sends what it recorded
every few minutes is steady by design. A program whose pauses do vary as much as
a person's isn't found this way.

<a id="groups-acting-together"></a>**Groups acting together** puts clients
together by the network they are in (a /24, or a /48 of IPv6) and by the exact
user agent they share, and counts only those that did too little to be flagged
alone:

| What they did | A network is listed from | A user agent from |
|---|---|---|
| **failed logins**: fewer than 10 each | 5 clients, 30 in all, 80% of those they tried | (see [Login abuse](#attacks-logins-and-secrets-in-urls)) |
| **probes**: one or two each for `/.env`, `/wp-login.php` and the like | 5 clients, 10 in all | 10 clients, 20 in all |
| **4xx answers** to anything else: under 20 requests each, half or more of them 4xx | 5 clients and half of all in it, 100 in all | 10 clients and half of all that have it, 100 in all |
| **different records**: under 30 of a kind each | 5 clients, 100 in all, 10 times what a busy network opened (or of a kind no other did, with more than 5 networks in the logs) | |

Click a row to see all that the group did: the dashboard then shows the network's
clients, or the user agent's, and the row itself can be gone, with no others left
to compare with. In a link or a filter, a client can be a network
too: `198.51.100.0/24`. The alert is `groups`; it names a network, but not a user
agent, which is the clients' own words. **Report…**, on a network that guessed
passwords or probed, writes [one mail on all of
them](#reporting-a-client-to-its-network) to whoever holds it.

An office, a clinic or a mobile carrier can have many people behind one network,
so a group isn't among the suspicious clients and their blocklist doesn't take it
in. Look at it first: **Block…** on a network says who else in it visits you, and
makes files to [block all of it, or only those that
acted](#blocking-a-network). Bots spread over many networks that share a common
browser's user agent, and only read pages, can't be told from people here.

In SQL, two functions do the grouping:

| Function | Returns |
|---|---|
| `ip_network(ip)` | the network an address is in: its /24, or for IPv6 its /48 |
| `ip_in(ip, network)` | whether the address is in the network, such as `10.0.0.0/8` |

```sql
SELECT ip_network(client_ip) AS network, count(DISTINCT client_ip) AS clients, count(*) AS requests
FROM alb_logs
GROUP BY 1 ORDER BY 2 DESC LIMIT 20;
```

### Bots that change address

Block an address and the bot is back from another a minute later. What stays the
same is how its software opens a TLS connection, and AWS WAF logs a hash of that
for each request: the **TLS fingerprint**, JA4 (`t13d1713h1_5b57614c22b0_eca864cca44a`)
and the older JA3. So does [Cloudflare](#bots-that-change-address-in-cloudflares-logs), for some of its customers.
The **TLS fingerprints** panel of the
[WAF board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs), and of the
dashboard of Cloudflare's logs, lists them, with how many addresses each came from, at how many it was turned away
(blocked, or given a CAPTCHA or a challenge), how much was let through all the
same, what it says it is, and the page it asked for most. *looks like* says which
may be one bot:

| Looks like | When |
|---|---|
| **changes address** | it was blocked, or asked for `/.env` and the like, at 3 or more of its 5 or more addresses and at least a fifth of them, for a fifth of its requests and three times the usual fingerprint's share; and 10 or more of its requests were let through |
| **claims several browsers** | it came from 20 or more addresses with 3 requests or fewer each, two thirds of them for one page, and says it is browsers of different makers, such as Chrome and Firefox, which don't open a connection alike |

Click one and the board shows all it did, at every address. The
[alert](#alerts) is `waf rotating`, or `rotating` for Cloudflare's logs; it tells of each once, over
the newest hour. To be told of one fingerprint whenever it is back:

```bash
local-athena ./logs --follow --alert 'waf fingerprint=t13d1713h1_5b57614c22b0_eca864cca44a requests>0'
```

**To block one**, press **WAF rule…** on the panel. It writes a rule for your
web ACL that matches the fingerprints you tick, those that look like a bot to
begin with (10 at most), whichever address they come from:

```json
{
  "Name": "local-athena-bots-2026-12-15",
  "Priority": 1,
  "Action": {"Count": {}},
  "VisibilityConfig": {"SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "local-athena-bots-2026-12-15"},
  "Statement": {
    "ByteMatchStatement": {
      "FieldToMatch": {"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}},
      "SearchString": "t13d1713h1_5b57614c22b0_eca864cca44a",
      "PositionalConstraint": "EXACTLY",
      "TextTransformations": [{"Priority": 0, "Type": "NONE"}]
    }
  }
}
```

1. Look at what it would have matched: next to each fingerprint are all the
   requests with it in the range, whatever the filters, how many of them nothing
   else turned away, from how many addresses, and how many of those are on your
   allowlist or a known crawler's. A rule matches those too.
2. In the AWS console, add a rule of your own to the web ACL with the JSON
   editor, and paste it. local-athena never calls AWS. If you have the web ACL in
   Terraform, **For Terraform** saves the same rule for its file. Put it before your other
   rules: one that lets a request in or stops it keeps those after it from
   counting it.
3. It only **counts**. After a day or so, pick the rule by its name in *What COUNT
   rules would block* on the board, and see who it would have turned away.
4. If nobody you want is among them, change its action in the console to
   *Block*. Everybody with the same software has the same fingerprint, and a bot
   that drives a real Chrome has Chrome's: for one of those, *Challenge*, or
   [a rate limit for the page](#a-rate-limit-for-one-page) it is after, does less
   harm.

**Who else is it?** The [client page](#everything-about-one-client) of an address
in the WAF's or Cloudflare's logs has its fingerprint, and names the other addresses of one that
looks like a bot.

<a id="bots-that-change-address-in-cloudflares-logs"></a>**In Cloudflare's logs**, **Cloudflare rule…** on the
panel takes the place of **WAF rule…**. It shows the same figures, and the rule is an expression:

![TLS fingerprints in Cloudflare's logs: two fingerprints that look like a bot's are ticked, with how many requests and addresses each had, and under them the expression of a Cloudflare rule and how to put it in](docs/images/cloudflare-bot.png)

```text
(cf.bot_management.ja4 in {"t13d1713h1_5b57614c22b0_eca864cca44a" "t13d1311h1_f57a46bbacb6_ab7e3b40a677"})
```

1. In Cloudflare's dashboard, in the site's Security rules, make a custom rule and paste it as
   the rule's expression. local-athena never calls Cloudflare.
2. Take the action *Log* first, which [the Enterprise plan
   has](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/): nobody is turned away.
3. After a day or so, click the fingerprint in the panel and look at who asked for what. If nobody
   you want is among them, change the action to *Block*, or to *Managed Challenge* for a bot that
   drives a real browser.

Cloudflare works the fingerprints out only for sites [on its Enterprise plan with Bot
Management](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/), and only logs
them when the Logpush job asks for them: add the fields `JA4` and `JA3Hash` to [its
`http_requests` job](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/).
Without them the panel is empty and says so. A rate limit that [counts by
fingerprint](#counting-by-fingerprint) is made for AWS WAF alone.

- WAF logs fingerprints for CloudFront, Application Load Balancers and Elastic
  Load Balancing for Envoy proxies, and only for requests over TLS. Cloudflare has none for
  requests over plain HTTP either. Theirs are the only logs local-athena reads them from.
- The panel goes by JA4, and by JA3 for logs from before AWS added JA4. A
  Chrome browser's JA3 is a new one for each connection, so a rule on it catches
  nobody twice.
- A company that inspects its staff's web traffic gives all their browsers one
  fingerprint, and so does a virus scanner that does. That is why many browsers
  under one fingerprint aren't enough for *claims several browsers*. If one is
  flagged all the same, put its addresses on the
  [allowlist](#known-good-clients-allowlist). With the lists of
  [crawlers' addresses](#fake-crawlers-and-cloud-addresses), a real Googlebot and
  the like aren't flagged either.
- A fingerprint names software, not a person. A [redacted copy](#redacted-copies)
  has a label in its place all the same (`tls-3f9a2c17`).

### A rate limit for one page

Some bots can't be told from people by who they say they are: they drive a real
browser, from many or from new addresses. What gives them away is how often they
ask for one page, such as a login or a search. **Rate limit…**, on **Suspicious
clients**, **Login abuse**, the paths and the **TLS fingerprints**, works out from your
logs a limit that normal visitors stay under, and writes the rule for it: for AWS WAF, as
here, or for [nginx, HAProxy, Envoy, Traefik or Cloudflare](#rate-limits-beyond-aws):

```json
{
  "Name": "local-athena-rate-api-search-2026-12-15",
  "Priority": 1,
  "Action": {"Count": {}},
  "VisibilityConfig": {"SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "local-athena-rate-api-search-2026-12-15"},
  "Statement": {
    "RateBasedStatement": {
      "Limit": 20,
      "EvaluationWindowSec": 300,
      "AggregateKeyType": "IP",
      "ScopeDownStatement": {
        "ByteMatchStatement": {
          "FieldToMatch": {"UriPath": {}},
          "SearchString": "/api/search",
          "PositionalConstraint": "EXACTLY",
          "TextTransformations": [{"Priority": 0, "Type": "URL_DECODE"}, {"Priority": 1, "Type": "NORMALIZE_PATH"}]
        }
      }
    }
  }
}
```

It opens on the page a limit does something for, or on the one the dashboard is
filtered to. Pick another page, count over 1, 2, 5 or 10 minutes (or 10 seconds, but not for
AWS), or try a limit of your own: the figures are what it would have done to the requests in the range.

| Addresses that are | Who |
|---|---|
| suspicious | those in **Suspicious clients**, but for the ones that were only busy for a minute, as how busy is what is judged here; for the WAF's logs, those with [a bot's fingerprint](#bots-that-change-address), those turned away 10 times or more and for half of their requests, and those that look for files that aren't there |
| far above the others | not flagged, but with 100 requests or more in that time and 10 times what the busy ones of the others make: a bot, or many people behind one address |
| known good | on your [allowlist](#known-good-clients-allowlist), or a [known crawler's](#fake-crawlers-and-cloud-addresses) |
| normal | all others |

The limit it suggests is twice what all but one in a thousand of the normal ones
stayed at, more than the busiest of them made, and a round number. AWS takes no
less than 10.

1. Read what it says first. A bot that goes slowly, or has many addresses with a few
   requests each, stays under any limit that people stay under too, and it says so:
   for that one, [count by fingerprint](#counting-by-fingerprint), use the rule on its
   [fingerprint](#bots-that-change-address), or *Challenge*.
2. In the AWS console, add a rule of your own to the web ACL with the JSON editor, and
   paste it, before your other rules. local-athena never calls AWS. If you have the web
   ACL in Terraform, **For Terraform** saves the same rule for its file.
3. It only **counts**. After a few days, pick the rule by its name in *What COUNT rules
   would block* on the WAF board, and see who it would have turned away.
4. If nobody you want is among them, change its action to *Block*, or, for a page
   rather than an API, to *Challenge* or *CAPTCHA*, which people get past.

- It works from the logs of an ALB, of CloudFront (the standard ones), of AWS WAF, and of nginx,
  Apache, HAProxy, Envoy, Traefik and Cloudflare: they have each address and every request.
  Pick a range with your busiest hours in it, a week if you can.
- WAF logs that keep only what was turned away say nothing of normal visitors. It says
  so; use the load balancer's logs instead.
- Of the dashboard's filters, only the load balancer (or web ACL, or distribution) and the
  source count, as a rule has none of the others.
- This rule counts by address. People in one office or on one mobile network share one,
  and behind CloudFront or another proxy, a load balancer sees only the proxy's: put
  the rule on CloudFront's web ACL, and work it out from CloudFront's logs. With
  [AWS's address ranges](#fake-crawlers-and-cloud-addresses) here, it warns you.
- AWS's own count is an estimate and can take a minute or so to act, so a limit isn't
  exact.
- A page with something that varies in its path, `/orders/{n}` or a
  [route](#route-rules) of yours, gets a pattern: `^/orders/[0-9]+$`. The rule names the
  page as the logs do, also while **Redact** is on, as it has to match it.

#### Rate limits beyond AWS

From the logs of nginx, HAProxy, Envoy, Traefik or Cloudflare, **Rate limit…** writes one for
the same. **Limit in** picks another, such as nginx from the logs of the load balancer in front of it. The
page shows the file, and the lines to put in your configuration next to it; for nginx:

```nginx
map $uri $local_athena_rate_login {
    default "";
    "~^/login$" $binary_remote_addr;
}
limit_req_zone $local_athena_rate_login zone=local-athena-rate-login:10m rate=2r/m;
```

| For | What you get | At first |
|---|---|---|
| nginx | a file for `/etc/nginx/conf.d/`, and the `limit_req` lines for your `server` | only counts (`limit_req_dry_run`), in nginx's error log |
| HAProxy | a `stick-table`, and the lines for your `frontend` | only counts: each request over the limit has the limit's name in HAProxy's log |
| Envoy 1.34 or newer | an HTTP filter in a file that Envoy takes in without a restart | only counts, in Envoy's statistics |
| Traefik | a middleware for its file provider, and the router that uses it | **turns away at once**: Traefik has no way to only count |
| Cloudflare | a rate limiting rule, for the dashboard or the API | **acts at once**, with a Managed Challenge, which people's browsers pass; just counting takes an Enterprise plan |

Each comes with its steps: where it goes, how to check it before it is live, how to see whom it
would have turned away after a few days, and the line that makes it do so. local-athena changes
none of them itself.

- **Behind a load balancer or a CDN**, every request can seem to come from the one in front, and
  the limit would be for everybody together. Each says how to have it count the client's address,
  and if the logs show that it is so here, with how much of them.
- Several nginx (or HAProxy, Envoy, Traefik) next to each other count each for itself, and
  Cloudflare counts in each of its data centers by itself.
- How long Cloudflare may count goes by your plan: 10 seconds on Free, which only blocks, up to
  a minute on Pro and 10 minutes on Business. A page with something that varies in its path needs a Business
  plan, or the simpler expression it gives.
- Apache has no such limit of its own, so from its logs make one for what is in front of it.
- A page whose path is written with codes (`%20`) gets no file, as these programs see it another way.

#### Counting by fingerprint

A bot with a new address for every few requests stays under a limit that counts by
address. All of it opens connections the same way, though, so AWS can count by
[TLS fingerprint](#bots-that-change-address) instead: for the WAF's logs, which have
those, choose **count by** *TLS fingerprint*. The rule then has

```json
"AggregateKeyType": "CUSTOM_KEYS",
"CustomKeys": [{"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}],
```

in place of `"AggregateKeyType": "IP"`.

**Everyone with the same browser has the same fingerprint**, so this is a limit on
all of them together, and while a bot that drives Chrome is over it, people with that
Chrome are turned away with it. So it shows what that would have come to:

- The limit it suggests is at least twice the most that normal visitors with any one
  fingerprint asked for together, bursts aside. A *burst* is a stretch in which a
  fingerprint made 100 requests or more, and 10 times what it does three quarters of
  the time.
- For each kind of address, how many of its requests would have been turned away; for
  the bursts, in which a bot's and people's can't be told apart, about how many were
  people's, going by what is usual; and in how many minutes, so when.
- For each fingerprint, what it says it is, how many addresses had it, what is usual
  for it and its busiest stretch.

Use it for a bot that comes in floods and has a browser's fingerprint. If nobody else
has the fingerprint, [the rule on that](#bots-that-change-address) is simpler and
catches it at any pace. And:

- Choose *Challenge* over *Block*: a person's browser passes it unseen, and most
  bots don't.
- Traffic grows, and this limit is on everyone's together: work it out again now and
  then, and before a busy day.
- AWS has these fingerprints for CloudFront and Application Load Balancers, and only
  for requests over TLS. Others aren't counted, and it says how many there were.
- It takes more of a web ACL's capacity: 32 units, and those of the page's match.

#### Checking that a rate limit works

A limit that stops a bot can stop an office too: everybody in it has one address, and
at nine they all log in. Traefik's and Cloudflare's act at once, so look soon after you put
one in. **Rate limit…** has **Check one in place** at the top: whom the limits turned away in this
range, or would have if they only count, and **what each address looks like by what else it did**.

| It looks | When |
|---|---|
| like a real visitor | it opened several pages in a browser and was given more than it was refused, or it is hardly ever turned away; and it did nothing a scanner or an attacker does |
| known good | it is on your [allowlist](#known-good-clients-allowlist), or a [known crawler's](#fake-crawlers-and-cloud-addresses) |
| suspicious | it would be in **Suspicious clients** without what the limit turned away, it is on a [known-bad list](#known-bad-addresses-and-tor-exits), it sent an attack or looked for what only scanners do, or it was given nothing it asked for |
| unclear | it did too little else to say |

That it was turned away counts for nothing in this, or everybody who was would look bad.
The visitors come first; click an address for [all it did](#everything-about-one-client). Then it says what to
look at:

- **A higher limit** that would have let those visitors through, and how many of the others it would
  still have stopped. **Work out a limit** goes on with that one, to its rule.
- **An address that several people share**, by how many browsers it has: what counts by more than
  the address, such as a session cookie, does better there than a higher limit.
- **A known good address**: how to leave it out of the limit, in what you have.
- **Who should have been turned away and wasn't**, when a page and its limit are given: over
  twice the limit, since it first turned somebody away. Then there may be a way to the page
  that the limit isn't in front of.
- **Mostly private addresses, or CloudFront's own**: the limit counts the proxy in front, and takes
  everybody behind it for one.

```bash
local-athena block ./nginx-logs --check-limit /login --requests 20 --window 1m --last 7d
```

`--check-limit all` is for every page, and `--out` writes all the addresses to a CSV file. What a
log can tell:

| Logs | Turned away is | One that only counts |
|---|---|---|
| AWS WAF | a block, CAPTCHA or challenge by a rate-based rule, by its name, with its limit | yes |
| Cloudflare | the same, by a rate limiting rule or a 429 | yes, its *Log* action |
| HAProxy | a 429: HAProxy answers 403 unless `deny_status 429` is set | yes, if **Rate limit…** wrote it |
| Envoy | a 429, or the flag `RL` | no: in Envoy's statistics |
| nginx, Apache | a 429: nginx answers 503 unless `limit_req_status 429` is set | no: in nginx's error log |
| Traefik, an ALB, CloudFront | a 429; AWS WAF in front of the last two answers 403, so use its own logs | no |

What an address looks like is a guess: look at one before you let it past.

### Trap paths

Name a few paths that nothing on your site links to and nobody would open, such as
an old admin page's. Whoever asks for one is looking around, so one request is
enough:

```bash
local-athena ./logs --trap-paths '/old-admin/*,/staff-only'
```

Each is exact, or ends in `*` for every path under it; upper and lower case and a
`/` at the end make no difference. A client that asks for one is a
[suspicious client](#the-browser-ui) at once, so the blocklist takes it in, and
**Trap paths** lists who asked for what, and how many got a 2xx. The alert is
`traps`. With [Docker Compose](#docker-compose), set `TRAP_PATHS`.

To catch more than guesses, put one in `robots.txt`: crawlers that keep to the
rules stay away from it, and those that read it for ideas don't.

```text
User-agent: *
Disallow: /staff-only
```

Your site doesn't have to answer them: a 404 is in the log all the same. A trap
path can't be one that is [hidden](#hidden-paths), since requests for it would
read like all the others there; local-athena says so when it starts.
[Known-good clients](#known-good-clients-allowlist), your own security scanner
say, and verified crawlers aren't listed.

### Unexpected countries

If you serve one country, or a few, say which. Then requests and logins from
everywhere else get a list of their own:

```bash
local-athena geoip download            # once: where addresses are
local-athena ./logs --countries US,CA
```

**Unexpected countries** has, for each other country, how many requests and clients
came from it, how many were answered 2xx, how many logins were tried and how many
worked, and the client that logged in or sent most. A country where a login worked
comes first. There are two alerts: `countries` when one is answered 2xx, and
`countries:logins` when someone logs in from one, which is the quieter of the two.
Another needs no list: `newcountries` tells of [one that is new, or sends far more than
it did](#an-alert-on-a-country).
To keep the others out, make [a rule that lets in only these](#letting-in-only-some-countries):
it starts with the countries you list here.
With [Docker Compose](#docker-compose), set `COUNTRIES`.

The codes are the two-letter ones of ISO 3166 (`GB`, not `UK`). The addresses are
looked up in the [GeoIP](#where-clients-are-geoip) database on this machine, and
nothing is sent anywhere. With either alert and no such database, local-athena
says so and stops, rather than watch for what it can't see. Three things to know:

- An address whose country isn't known, such as a private one, isn't listed.
- A VPN, a cloud server or a mobile carrier can be in another country than the
  person using it. Someone who is travelling is a person all the same, so these
  clients aren't among the suspicious ones, and the blocklist doesn't take them in.
- A login counts as one that worked when it was answered 2xx, 302 or 303. Some
  forms send a wrong password on to a page too, and then count.

With [client addresses hidden](#hidden-text-and-addresses), their countries can't be
told, and the panel says so.

### Risk scores and repeat offenders

Ten clients on a list of suspicious ones aren't equally worth your time. Each has
a **risk** from 0 to 100, and the list is in its order:

| For | Points |
|---|---|
| each thing hardly anyone does by accident: probing, an attack, a scanning tool, a fake crawler, a known-bad address, [request smuggling](#request-smuggling), a [trap path](#trap-paths), [record walking or a bulk download](#what-got-through-and-who-takes-too-much), a login guessed, a [GuardDuty](#amazon-guardduty-findings) or [Security Hub](#aws-security-hub-findings) finding of medium severity or above | 30 |
| each that a busy or broken client can do too: mostly 4xx answers, a burst, blocked by the WAF, an [even pace](#slow-steady-bots), a GuardDuty or Security Hub finding of low severity | 15 |
| something it tried was given a 2xx, or a login of its worked | 20 |
| each other day it was flagged on, of the 30 up to the range's last | 5, at most 30 |

It orders a list; it isn't a probability, and a low one isn't a clean bill.

**Repeat offenders** lists the clients seen in the range that had a risk of 30 or
more, before anything for other days, on 2 or more of those 30 days: how many days,
the first and the last, the highest risk, and all they were flagged for. A scanner
that comes by once is noise; one that is back every night is looking at *you*.
`repeat` is the [alert](#alerts): somebody flagged now who was on 2 or more earlier
days too. **Block…** has the score and the days in its evidence file.

local-athena works each day out once and keeps the result in its cache: the client,
the day, the score, what for, and how many requests. With many logs the first
time takes a while, so the page shows its lists at once and says which days are
still to come. A day is worked out again when its logs, your allowlist or what is
hidden change, and goes when [`--keep`](#keeping-only-recent-logs) drops its logs.
With [client addresses hidden](#hidden-text-and-addresses) the record has what is
shown in their place. `--lazy` keeps none.

An address changes hands: a mobile phone's in hours, a cloud server's in days.
Look at the last day before you block one for good.

### Request smuggling

An HTTP request says how long it is, and there are two ways to say it. When one
carries both, or says it oddly, the load balancer and the server behind it can
disagree on where it ends. The rest is then read as the start of the *next*
request, which is another visitor's: that is
[request smuggling](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html#desync-mitigation-mode).
An ALB marks such requests in its log, as *Ambiguous* or *Severe*, with the reason.

**Request smuggling** on the ALB dashboard lists who sent them, how many were
*passed on* to a target, how many a target answered 2xx, and AWS's names for what
was wrong (`BothTeClPresent`, `MultipleContentLength`…). *smuggling* is for reasons
about a request's length, which no browser or library gets wrong; *malformed* is for
the other severe ones, such as a bad header or URL, which broken clients send too.
A client that smuggles is a [suspicious client](#the-browser-ui), and `smuggling`
is the [alert](#alerts).

What the load balancer does with them is its *desync mitigation mode*: `monitor`
passes on all of them, `defensive` (the default) the ambiguous ones, `strictest`
none. If some were passed on, `strictest` is worth trying where your own clients
send no such requests, which the panel tells you.

### Hidden paths

A request's path can say who it was about: `/patients/jane-doe`,
`/records/MRN-1234567`, `/reset?email=…`. Name the ones that may hold
patient data, or anything else nobody should see here, and local-athena
hides them **before it stores anything**. No real path reaches its database,
so none can show on the dashboard, in New paths, a trace, SQL, a download, a
report, an alert, or to your [team](#team-mode).

```bash
# ~/.config/local-athena/hide-paths.txt: one pattern a line
/patients/*                     # /patients, and everything beneath it
/orgs/{org}/members/{id}        # {name} is any one part
/files/report-{id}.pdf          # or a piece of one
/**/ssn/*                       # /**/ in front: at any depth
/search?*                       # only the query string: the path still shows
/book?name&dob                  # only these parameters of it
```

```bash
local-athena ./logs                              # reads that file by itself
local-athena ./logs --hide-paths ./phi-paths.txt # or one you name
```

Not sure what is in there? Have local-athena
[look for personal data](#finding-what-to-hide) and draft the file.

A hidden path reads as its pattern, with `{hidden}` for each part that
varies: `/patients/jane-doe/labs?dob=1971-03-11` is `/patients/{hidden}`. Its
query string and its referrer are hidden with it (`/reset/*` has
`/reset?email=…` read as `/reset`), as is what else the log
has of the request that could repeat them (cookies, headers, fields without a
column of their own). The request itself **still counts**, in the traffic,
errors, latency, clients, costs and alerts, so a rise in 5xx on
`/patients/{hidden}` still shows and you can filter by it. An
[alert rule](#alerts) or an [objective](#objectives-and-error-budgets) for one
path names it as it reads, `/patients/{hidden} 5xx>2%`; one for a path that is
hidden while local-athena runs says that it isn't checked any more, in the
terminal and at the top of the page. Hidden paths are
left out of [New paths](#the-browser-ui) and its alert, of drafted routes and
of [replays](#replaying-a-range-as-a-load-test), and have no curl command.

**Only the query string.** With `?*` after it, a pattern leaves the path as it
is and hides its query string: `/search?name=jane&page=2` reads as
`/search?{hidden}`. With names, only their values go:
`/book?name={hidden}&page=2`. The rest of the request (its referrer, cookies
and the like) is left alone. `/*?*` hides every query string there is.

A pattern covers what is beneath it too, and matches in any case,
percent-encoded or not, with doubled slashes or with dots in it. When in
doubt it hides. One in which nothing varies (`/reports/smith`) hides its
last part. The same patterns hide the paths in referrers and redirects of
other requests, in WAF, Network Firewall and CloudTrail records, in GuardDuty and
Security Hub findings, in S3 keys
(`/patients/*` hides `patients/1.pdf`), and in the text of application logs,
as far as a path can be told apart there.

**From the dashboard.** **Hide…** on a path's row, and on a request's trace,
suggests patterns for it (`/patients/*`, `/patients/{id}/chart`, or
`/patients/*?*` for its query string alone); pick one or write your own. **Hide…**
at the top does the same for anything, and lists the patterns. Before anything
is hidden, the window shows what the pattern would do to the logs you have: how
many requests and paths it matches, the busiest of them, and how each would
read. **Hide** then puts it at the end of the file, and the logs are read again.
Only you, the person running local-athena, have the patterns and the preview:
teammates see that something is hidden, not what.

The same list changes a pattern (**Edit**) or takes one out (**Remove…**). What
only that pattern hid then comes back into view, on the dashboard, in SQL, in
new reports and alerts, and for your team, so it says so and asks first. The
line is gone from the file for good, not kept as a comment. If you or an editor
changed the file since the window opened, nothing is changed and the list is
read again. Three things it can't do: a `strict` line for paths is changed only in
the file; a file that can't be written, such as `HIDE_PATHS` in Docker Compose,
is changed where it is; and the rows of downloads that were
[deleted once read](#downloads-with-something-hidden) stay hidden until a
`--rebuild` downloads them again.

**Only the paths you know.** With a list, a path nobody thought of still
shows. A line that says `strict` turns it round: only paths your
[routes](#route-rules) match are shown, as the route
(`/patients/{id}/chart`), and everything else is `/{hidden}`, with every
query string hidden. It needs `--routes`. A good way there: start with a list
of patterns, [draft a routes file](#drafting-routes-from-the-logs) from the
logs, read it through, then add the `strict` line.

```bash
local-athena routes ./logs > routes.txt
local-athena ./logs --routes routes.txt          # with strict in hide-paths.txt
```

<a id="counting-hidden-records"></a>**Counting hidden records.** A client that opens a hundred patients in a row is
what you most want to hear of, and with the paths hidden it reads as a hundred
requests for `/patients/{hidden}`. So that
[record walking and bulk downloads](#what-got-through-and-who-takes-too-much)
still show, each request with a hidden path keeps a short scrambled code in
place of it: a number from 0 to 1,023, in the column `hidden_record`, made from
the client, the day and the path with the key on this machine (the one
[redacted copies](#redacted-copies) use, in `--cache-dir`).

- One client's different patients of a day nearly always have different codes,
  so they can be counted: nearly right, by the day, and without their order.
- A code can't be turned back into a patient. Many paths share each of the
  1,024, and the same patient has another code for every client and every day,
  so it doesn't show by itself that two people opened the same record. When you already know a
  path, you can ask [who opened it](#who-opened-a-hidden-record): its code is worked out for
  every client and day there is, and compared. Someone who has
  both your cache and the key could check a guess of who a client looked at on
  a day, though one wrong guess in 1,024 would fit as well: keep them as you
  keep the logs, or [encrypt the cache](#encrypting-the-cache).
- A request for a [watched record](#watched-records) has that record's number besides, in the column
  `watched_record`: who opened that one record is then in the cache for sure, and not by a guess.
- Logs that already had hidden paths are read again once, at the first start
  with a version that counts them, and those with addresses hidden as well once more with the first version
  that can look one up. The rows of downloads that were
  [deleted once read](#downloads-with-something-hidden) have no path left to
  make a code from, and don't count.

**When the patterns change**, or the routes do under `strict`, the tables are
dropped and the logs imported again, which takes as long as the first time;
hiding paths makes an import about a tenth slower. While local-athena runs with
`--follow`, it looks at the file each time it looks for new logs; otherwise
**Reload logs** or the next start does. A mistake in the file, or a file that
is gone or emptied while it runs, never shows more: it goes on hiding what it
hid, and says so in the terminal and at the top of the page. A cache made with
paths hidden doesn't open without patterns either, unless you say
`--hide-paths off`. The file must be yours (or root's) and not writable by
anyone else, and holds at most 1,000 patterns. With
[`--encrypt-cache`](#encrypting-the-cache) the default file is encrypted, and
[edited with `settings`](#editing-encrypted-settings) or from the dashboard.

While anything is hidden, SQL in the browser is read-only for you too, as it
always is for a team, since other SQL can read your log files: no `CREATE`,
`COPY`, `ATTACH` or `read_csv`. SQL in the terminal (`-e`, `--repl`) isn't
held back, as whoever runs that can open the files anyway.

**What still has the paths:**

- your log files themselves, which local-athena never changes. What it
  downloads from S3 and CloudWatch Logs it [deletes once read](#downloads-with-something-hidden);
- reports, exports and messages made before you hid them, and the caches of
  other sources until you open those again;
- what you typed: saved queries, notes on the charts, the browser's own
  history, the terminal's, and the team's access log;
- the patterns: write `/patients/*`, not a patient's name;
- a version of local-athena from before this, which doesn't know the file: run
  on the same logs, it shows every path.

A path's pattern hides **paths**, not patients. A name or a record number in the
words of an application's log message, in a host name or in a user agent stays,
and so does a path in a message that isn't written as one: those are for
[hidden text](#hidden-text-and-addresses).
[Secrets and personal data in URLs](#attacks-logins-and-secrets-in-urls)
is a good place to look for paths to hide: a hidden path is no longer checked
for secrets, attacks, logins or what only scanners ask for, as nothing of it is
left to check. Which records a client opens is still
[counted](#counting-hidden-records).

### Hidden text and addresses

The same file hides text wherever it is: in application log messages, host
names, user agents, paths, query strings, JSON and the lines that couldn't be
read. All of it before anything is stored, and none of it until you add a line:

```bash
# ~/.config/local-athena/hide-paths.txt, next to the patterns for paths
text MRN-\d+                    # what a regular expression matches: "chart {hidden} opened"
text patient (\w+ \w+)          # with ( ) in it, only what is in them
text {email}                    # ready-made: {email}, {ssn}, {phone}, {date}, {name}
field patient_name dob mrn      # the value under a name, wherever it has one
files                           # the names of the files people upload
names                           # people's names, also joined: Jane_Roe
addresses                       # public IP addresses, as labels
```

- **`text`** takes a [regular expression](https://github.com/google/re2/wiki/Syntax),
  in any case. `{name}` is two or more words that start with a capital, so it
  hides `Jane Doe`, and `Internal Server Error` too; [`names`](#peoples-names) knows
  the two apart. `{date}` and `{phone}` are
  guesses of the same kind: preview them. For digits alone, say where they end:
  `\b\d{8}\b`, not `\d{8}`, which would also match inside longer numbers.
- **`field`** hides a value by the name it is under: `"patient_name": "…"` in
  JSON, at any depth; `dob=1971-03-11` in a query string or a message; a header;
  and the column of that name, if a log has one (`field user_agent`). `-`, `_` and
  case don't matter: `field patient_name` hides `patientName` and `patient-name`.
- **`files`** hides [the names of files](#the-names-of-files) and keeps their
  endings: `/documents/{hidden}.pdf`.
- **`names`** hides [people's names](#peoples-names), told by a list of names, in
  folders and text: `/clinics/{hidden}/scans`.
- **`addresses`** gives each public address one label, `ip-7f3a9c21b04d`, in
  every log, column and message. The same address always has the same label, so
  Top clients, Suspicious clients, traces, filters and a client's page still
  work, by the label. Private addresses, such as your load balancers' targets',
  stay; `addresses all` labels those too.

What an address is needed for stops working with it hidden: **whois**, abuse
reports, countries
and networks, the crawler, cloud and known-bad lists (and the alerts that go by
them), the blocklist, and addresses on the allowlist. The page leaves those out
or says why. Text and field patterns don't have that cost.

The labels are made with the key in `redact.key` in `--cache-dir`, which never
leaves your machine. Whoever has that file can find out which address a label
stands for, by trying them all; without it, nobody can. Delete it and the labels
change, and the logs are read again. On a client's page you can also type the
address itself; a teammate can't, as that would tell them its label.

Every column of every line is looked through, so an import takes longer: about a
third with a few text patterns, about half with addresses too.

**What text patterns don't cover:** the names of log files, load balancers, log
groups and buckets, ARNs, and the IDs of requests and traces, which the logs are
matched up by. A text pattern sees a message as it was written: a name spelled
another way, or split over two events, isn't it. So look through **Latest** and a
few searches after adding one, or hide everything in messages but their wording:

### The names of files

What people call the files they upload often says who they are about:
`/clinics/77/documents/Jane_Roe_Monitoring%20Log%2012_17-24.pdf`. The line `files`
hides those names in every log and keeps the ending:
`/clinics/77/documents/{hidden}.pdf`.

```bash
# ~/.config/local-athena/hide-paths.txt
files
```

It hides, in paths, query strings, referrers, S3 keys, headers, JSON and messages:

- the names of **documents, spreadsheets, scans, recordings, exports and archives**,
  whatever they are called: `.pdf`, `.docx`, `.xlsx`, `.csv`, `.tif`, `.dcm`, `.edf`,
  `.hl7`, `.zip` and many more;
- those of **pictures, films, sound, `.txt` and `.xml`**, unless every word in the name is
  an everyday one, as in `logo-dark@2x.png` or `robots.txt`;
- in a path, **any part with a space in it** (`/scans/Jane%20Roe/3`), and in a folder
  called `documents`, `uploads`, `attachments`, `files` or the like, any part that isn't
  a number, an ID or everyday words: `/documents/JaneRoe`, but not `/documents/search`.

What an app is made of (`.js`, `.css`, `.html`, fonts, icons) stays. In a message, a name
with spaces has no clear start: after a quote, `/`, `=` or words such as *Failed to open*
all of it is hidden, and otherwise what is in front of it is too, rather than a part of
the name shown.

It doesn't hide a file's name without an ending in a message (*opened Jane Roe EEG*), nor
one with an ending it doesn't know: for those write a pattern, such as `/**/{name}.xyz`,
or [`text`](#hidden-text-and-addresses). A folder that is itself called by a patient's
name, without a space, is for [`names`](#peoples-names), next.
[`local-athena hide`](#finding-what-to-hide) and **Hide…** suggest `files` where the logs
have such names. [Redacted copies](#redacted-copies) leave the names out whether or not
the line is there.

### People's names

Apps put people's names in more places than files, and join them in many ways. The
line `names` hides them:

```bash
# ~/.config/local-athena/hide-paths.txt
names
```

| In the logs | Is stored as |
|---|---|
| `/clinics/77/Jane_Roe/scans` | `/clinics/77/{hidden}/scans` |
| `/clinics/77/roe-jane/3`, `/clinics/77/JaneRoe/3`, `/clinics/77/ROE%5EJANE/3` | `/clinics/77/{hidden}/3` |
| `/clinics/Roe/Jane` | `/clinics/{hidden}/{hidden}` |
| `/find?who=Roe%2C+Jane` | `/find?who={hidden}` |
| `opened the chart of Jane Roe` | `opened the chart of {hidden}` |
| `{"user": "jane.roe"}` | `{"user": "{hidden}"}` |

It works like the other lines: in every log, before anything is stored. It tells a
name by two lists, of 5,700 first names and 9,000 surnames, by the capitals, and by
words that logs are full of not being names:

- **Two names next to each other** are somebody, however they are joined or written,
  and also when only one of them is on a list and the other is a word it doesn't know.
- In **a part of a path, or a word joined with `_` or `-`**, one name with a capital is
  enough: `Roe_EEG_2024`. All of that part is hidden, but for a file's ending.
- **An initial and a surname** are too: `J_Roe`, `JRoe`, and `j.roe` when the surname is
  on a list. `jroe` isn't.

**What it misses.** It is a guess, made to hide when in doubt, and not a promise. Of
20,000 names drawn as they are spread in the United States, it missed 0.1% written as
`Jane_Roe`, 0.3% as `Jane Roe` in a message, 0.5% in capitals, 1.5% as `jane-roe`, 2.6%
as `JaneRoe`, 5% as two folders and a third as `j.roe`. It misses more of the names that
are rare there. And it leaves alone, on purpose:

- **one name by itself**, `/clinics/Roe/` or *opened by Roe*: write
  [`/clinics/*`](#hidden-paths), or [`text patient (\w+)`](#hidden-text-and-addresses);
- two names in small letters with a space between them **in a message**: *chart of jane
  roe*. In a path or a query string it hides those;
- names in letters other than the Latin ones.

So where patients have their own folder, `/patients/*` is the surer line, and
[`strict messages`](#only-the-wording-of-messages) is for messages. `names` is for the
places you didn't think of.

**What it hides by mistake.** In local-athena's sample logs, nothing. A product or a
place called like a person can be hidden (`Isaac_Newton_Prize`, `New_Roman`): **Preview**
in **Hide…** shows what it would hide in your logs. Name the words that aren't people
after `words`, and it leaves them alone:

```bash
names
words carmen roman
```

[`local-athena hide`](#finding-what-to-hide) and **Hide…** suggest `names` where the logs
have a first name and a surname together, both on the lists. [Redacted
copies](#redacted-copies) have `{person}` for a name in a path or a joined word whether
or not the line is there.

### Only the wording of messages

An application's messages can have anything in them, and a list of patterns only
hides what somebody thought of. The line `strict messages` turns that round: of
each message only its fixed wording is shown, the part that is the same each time.

| Written | Reads as |
|---|---|
| `Error: order 8814 not found for Jane Doe` | `Error: order {hidden} not found for {hidden}` |
| `saved chart for jane doe (MRN-4471829) in 35 ms` | `saved chart for {hidden} (MRN-{hidden}) in {hidden} ms` |
| `{"level":"error","msg":"payment failed for Jane Doe","order_id":8814}` | `{"level":"error","msg":"payment failed for {hidden}","order_id":"{hidden}"}` |
| `SQLException: Duplicate entry 'jane@example.org' for key 'users.email'` | `SQLException: Duplicate entry '{hidden}' for key '{hidden}'` |

A word is shown if it is on a list of words that logs use, and hidden if it isn't;
numbers, quoted text, paths, addresses and values are always hidden. Names of
fields, log levels and the errors of common languages and AWS services stay, and so
do the lines Lambda writes itself (`REPORT`, `Task timed out`), so errors are still
counted, grouped and found behind the 5xx. Lines that couldn't be read are treated
the same way. If it hides too many words of your own, list them:

```bash
# ~/.config/local-athena/hide-paths.txt
strict messages
words orbitdb Falcon shards   # shown wherever they are in a message
```

To see which of them are hidden, have it list them:

```bash
local-athena hide words 'cloudwatch:/aws/lambda/*' --since 1d --hide-paths hide-paths.txt
```

```text
# Likely your code's: the same word in the same place each time.

# 1,204 messages: saved chart to {hidden} for {hidden} in {hidden} ms
#words orbitdb

# May be yours, or somebody's name: with a capital, after a word such as by or
# user, or one of a few in the same place.

# 311 messages: Connected to {hidden}
#words falcon
```

It tells your words from people's names by where they stand: `orbitdb` is in the
same place in every such message, and the name after it is another one each time.
Words that are rare, differ from message to message, or come after *patient* and
the like are only counted.

**A person's name can still be in the list**: of somebody many messages are about, or
one of a few users. So it is for whoever may read the logs themselves. It is printed in
the terminal alone, never on the page or to teammates, and every line is commented out.
Copy the ones you want into the file without the `#`, and don't keep the rest.

- The cache doesn't have the hidden words, so the logs are read again, into a folder in
  `--cache-dir` that is deleted when the command ends. In there the messages are masked
  as ever; the words are only in memory.
- Logs from S3 and CloudWatch are downloaded again for it, and deleted with that folder,
  unless `--keep-downloads` kept them. `--since 1d` is usually enough. With
  `--encrypt-cache` S3 logs are read in place, and the folder is encrypted too.
- `--format json` has every word; the list stops at the 200 hidden most often.

What `strict messages` covers, and what it doesn't:

- It covers what programs write: the messages in CloudWatch Logs, the errors AWS
  adds to CloudTrail and API Gateway records, the titles, descriptions and notes
  of GuardDuty and Security Hub findings, and unread lines. Paths, hosts, user
  agents and the like in other logs keep to the patterns for those.
- A name that is an everyday word can stay when it is written like one, without a
  capital: `saved for grant` shows, `saved for Grant` doesn't.
- It knows English. Messages in another language are hidden almost whole.
- Reading messages the first time takes about half as long again.

### Finding what to hide

`local-athena hide` looks through every column of your logs for what looks like
personal data and isn't hidden yet, and drafts the file:

```bash
local-athena hide ./logs > hide-paths.txt        # read it through, then
local-athena ./logs --hide-paths hide-paths.txt
```

```text
# Record numbers: 6,185 in alb_logs.request_url, cloudwatch_logs.message and 10 more
text \bMRN(?: (?:number|no\.?|id|is))*[\W_]{0,3}((?:\b[A-Z]{1,3}-?)?\d{4,})

# Dates of birth: 2,158 in cloudwatch_logs.fields, alb_logs.request_url
field dob

# What may be people's names: words with capitals that aren't everyday ones: 4,230 in cloudwatch_logs.message
#text {name}
```

**Hide…**, at the foot of the list on the left, does the same: **Look for personal data** lists
what it found, with the likely ones ticked. **Preview** shows what a pattern would
hide; **Hide the chosen** adds them together, so that the logs are read again once.

- It knows e-mail addresses, phone and Social Security numbers, dates of birth,
  record, member and claim numbers after a word that says so, patients and the
  like in paths, names under such fields as `patient_name` or `last_name`, names
  after *patient* or *Dr*, [files](#the-names-of-files) called by what may be
  somebody's name or number, [people's names](#peoples-names) on its lists, and
  other words that look like one.
- What is likely personal data is on. What may be something else (a product's
  name, a build's number, a search) is commented out, or unticked: look at it
  first.
- It gives patterns, counts and columns, and no text from the logs. The one
  exception is the letters in front of numbers, when many numbers share them: `EP`
  for `EP-0048213`.
- Finding nothing isn't proof that there is none: it knows common forms, not
  every one. [`strict messages`](#only-the-wording-of-messages) and
  [`strict`](#hidden-paths) don't depend on finding it.
- Client IP addresses aren't looked for, as every request has one: `addresses`
  hides them.

The command looks at every row; the page at up to 2 million of each log, picked from
all over it, for at most 40 seconds, and says so when it left some out. To add to a
file you have, use `>>`, not `>`, which empties the file before local-athena reads
it: `local-athena hide ./logs --hide-paths hide-paths.txt >> hide-paths.txt`.
`--format json` prints the same for a script. In Docker, the commands are
[here](#hiding-personal-data-with-docker-run).

### An alert on personal data

An app changes, and names or record numbers turn up where there were none. The
`unhidden` [alert](#alerts) looks for them in new logs as they come in, so you don't
have to run the scan yourself:

```bash
local-athena ./logs --follow --hide-paths hide-paths.txt --alert unhidden --notify env:SLACK_HOOK
local-athena check ./logs --alert unhidden/24h         # once, for a script: exit 1 if there is any
local-athena backtest ./logs --alert unhidden          # when it would have told you, so far
```

With [Docker Compose](#alerts-with-docker-compose), it is `ALERT=unhidden` in `.env`.

```text
Alert unhidden: what looks like personal data isn't hidden: patients in paths (path, url; 2 lines), phone numbers (lines that couldn't be read; 1 line), in the newest 15 min of logs in web_logs
```

- It looks where `hide` does, in every table and column with text in it, but tells
  only of what is likely personal data: the lines that `hide` leaves on, not those it
  comments out. Of names in a message it tells when first and last are both names people
  have (*Zelda Quimby*), not when one of them could be anything.
- The message has the kind, the columns and how many lines, and **nothing of what
  was found**, as it goes to chats and mailboxes. For the same reason no
  [report](#a-report-with-each-alert) is attached.
- It tells of each kind in each column once, and again after a day without any.
  *Resolved* means that nothing new came for a while, not that what was found is
  hidden now.
- What to do then: **Hide…** next to the alert on the page (or `local-athena hide`)
  finds the pattern for it. What you hide is hidden in the logs already read too.
- When more lines come in than there is time for in a few seconds, it looks at a part
  of them, another part at each check, and says so (`looking at one line in 4`).
  Lines that couldn't be read have no time of their own: it looks at those in the
  files of the newest logs, and in new files of which no line could be read.
  `backtest` leaves them out, and says so.
- As with `hide`, no alert isn't proof that there is nothing.

### Downloads with something hidden

The logs that local-athena downloads from S3, and the events it pulls from
CloudWatch Logs, have in them what you hide. So with anything to hide, each file is
deleted from `--cache-dir` as soon as its rows are stored. Later runs know what they
have read, and download only what is new, as before. A new pattern is put on the rows
that are stored, so it needs no new download either.

What that changes:

- **`--rebuild` downloads the logs again**, and so does going back to days you had
  left out, with an earlier `--since` or a longer `--keep`. What the bucket or the log
  group doesn't have any more is gone then.
- **Taking a pattern away** doesn't bring back what it hid: rows already read stay as
  they are until a `--rebuild`. For the same reason, a new pattern can't find what an
  earlier one has hidden part of.
- The first pattern you add while the page is open hides at once, but the downloads
  from before are deleted at the next start. The page says so.
- The downloads are kept apart from those of runs that hide nothing. The same bucket
  read with and without `--hide-paths off`, or in two different lists of sources,
  is downloaded for each.

A file that can't be read is kept, for you to look at. `--keep-downloads` keeps them
all, with what is hidden still in them; `--no-cache` and `--lazy` do too, as they read
the files each time. [`--encrypt-cache`](#encrypting-the-cache) never stores a
download in plain text to begin with. Files in your own folders are never touched.

### AbuseIPDB

[AbuseIPDB](https://www.abuseipdb.com) collects reports of addresses that
attacked somebody: brute force, port scans, web attacks, spam. Give
local-athena an API key of yours for it, and **Suspicious clients** flags
the clients it lists, with a red **AbuseIPDB 100** on the row. A
[free account](https://www.abuseipdb.com/register) does; the key is under
API on it.

```bash
export ABUSEIPDB_API_KEY=…        # or keep the key in a file
local-athena ./logs --abuseipdb-key env:ABUSEIPDB_API_KEY
```

`--abuseipdb-key` takes `env:NAME` or the path of a file that holds the key,
never the key itself, which `ps` and your shell history would show. The key
goes to `api.abuseipdb.com` over HTTPS and nowhere else: it isn't logged,
kept or shown on the page, and a redirect to anywhere isn't followed.
With [Docker Compose](#docker-compose), put `ABUSEIPDB_API_KEY=…` in `.env`
and leave out the flag.

It does three things. The first sends no address, and the others only when you
click:

- **The list.** AbuseIPDB publishes the addresses reported most, each with a
  score from 0 to 100: how sure it is that the address is abusive. For a free
  key that is the 10,000 at the top. The web UI and `check` download it when
  they start, if the copy here is over 20 hours old, and compare every client with
  it on your machine. It is one of the
  [known-bad lists](#known-bad-addresses-and-tor-exits), so a client on it is a
  suspicious client, with *on a known-bad list: AbuseIPDB score 100* as the
  reason; the `suspects` [alert](#alerts), the blocklist, the *Known-bad
  addresses* panel, the `listed=known-bad` filter and `ip_known_bad(ip)` in SQL
  have it too, and your [allowlist](#known-good-clients-allowlist) still has the
  last word. If the download fails, local-athena says why and goes on with the
  copy it has.
- **The AbuseIPDB button**, next to **Whois** on a row, on a trace and on a
  client's page, asks AbuseIPDB about that one address: its score, how many
  people reported it in the last 90 days and when last, its provider and what it
  is used for. A suspicious client you asked about shows its score on the row
  from then on. That matters for the ones that are not on the list, which is
  only the top of what AbuseIPDB knows.
- **Reporting to it**, so that others are warned: see
  [below](#reporting-an-address-to-abuseipdb).

As with whois, an address is sent only when you click, on its own, at most 20
a minute; private, shared, documentation and other reserved addresses are never
sent, nor are [hidden ones](#hidden-text-and-addresses); and answers are kept for
a day under `--cache-dir/abuseipdb`, so asking again sends nothing (with
`--encrypt-cache` they are kept in memory only). In [team mode](#team-mode) it
goes by the `whois` right, and everyone's checks count against your key.

A free key has 1,000 checks and 5 downloads of the list a day; local-athena says
when they are used up and for how long. To fetch the list yourself, from cron,
say, for a machine whose web UI runs for weeks (it reads the list when it
starts):

```bash
local-athena ipranges download abuseipdb --abuseipdb-key env:ABUSEIPDB_API_KEY
```

A copy under 5 hours old is kept. `-e`, `report` and the other commands use the
copy there is and need no key. With `--ipranges` naming a folder of your own, the
list isn't fetched for you.

A score is a lead, not proof: an address changes hands, or is a whole office's or
mobile network's.

#### Reporting an address to AbuseIPDB

With a key, [**Report…**](#reporting-a-client-to-its-network) on a client can go to
AbuseIPDB as well: open **Report it to AbuseIPDB too**, under the mail. It shows the
report it would send, and asks once more before it does. **AbuseIPDB shows its reports
to everybody**, so there is little in one:

```text
198.51.100.23  Brute-Force, Web App Attack; last at 2026-12-10 20:59 UTC
11 requests for files and pages that only somebody looking for a way in asks for (2026-12-10 20:53:35 to 20:54:45). 40 failed logins (2026-12-10 20:55:06 to 20:59:39). Times are UTC.
```

- That is all: the address, AbuseIPDB's categories for what it did, how often it did
  what, and when. There is never a path, a site, a user name, a request or anything
  else from your logs, nor what you changed in the mail above it.
- A report on several addresses is sent as one for each. AbuseIPDB takes one on the
  same address every 15 minutes; one it didn't take is named, with why, and can be
  sent again.
- What was sent is noted on the timeline, so **Reports sent** has it, and says whether
  the address came back.
- Only you can publish, not your [team](#team-mode), as the reports are in your
  account's name.

From the terminal, which prints it and asks as well (`--yes` doesn't ask):

```bash
local-athena abuse ./logs --client 198.51.100.23 --abuseipdb --abuseipdb-key env:ABUSEIPDB_API_KEY
```

With Docker Compose the key is in `.env` already:

```bash
docker compose run --rm local-athena abuse --client 198.51.100.23 --abuseipdb
```

### Who holds an address (whois)

**Whois**, on the rows of Suspicious clients, Top clients, Login abuse and
any other panel of clients, and on a trace, says who holds the client's
address, as its internet registry (ARIN, RIPE NCC, APNIC, LACNIC or
AFRINIC) has it: the network's name and range, the organization, the
country, when it was registered and changed, and the abuse contact, where to
report what the address did. From the terminal:

```bash
local-athena whois 3.88.14.201 66.249.66.1     # the sample's fake and real Googlebot
```

This, which [**Report…**](#reporting-a-client-to-its-network) asks too, and the
[AbuseIPDB](#abuseipdb) buttons are what sends an address off your machine, and only
when you ask for it:

- The address, and nothing else, goes over HTTPS to the registry that
  IANA's list names for it ([RDAP](https://about.rdap.org), the successor
  of the whois protocol). IANA's list is fetched once a week. Redirects are
  followed only to other registries on that list.
- Private, shared, loopback, documentation and other reserved addresses
  are never sent.
- Answers are kept for a day under `--cache-dir/whois`, so asking again
  sends nothing, and at most 20 lookups go out a minute.
- What a registry says is what the holder told it, shown as text: a name
  in it can't add markup to the page or escape codes to a terminal.

`--whois off` takes the buttons away. In [team mode](#team-mode) a
teammate needs the `whois` right to look an address up.

### Reporting a client to its network

**Report…**, on the rows of Suspicious clients, on a client's page and in
the Whois box, writes the email that tells a client's network what its address
did to you. It looks up the abuse contact the internet registry has for the
address, gathers the evidence from every log, and shows you the whole mail to
read and change:

```text
Subject: Abuse report: web attacks and password guessing from 198.51.100.23, 2026-12-10

The address 198.51.100.23, in your network EXAMPLE-HOSTING
(198.51.100.0/24), attacked servers of ours. Please look into it and stop
it.
…
  * 11 requests for files and pages that only somebody looking for a way in
    asks for (2026-12-10 20:53:35 to 20:54:45)
  * 40 failed logins (2026-12-10 20:55:06 to 20:59:39)
…
  2026-12-10 20:53:35  40301  GET /.env
  2026-12-10 20:54:24  40308  GET /patients/{masked}/.env
  2026-12-10 20:54:52  40312  GET /patients/{masked}   (SQL injection: union select)
```

It covers all of the logs, or the dashboard's range if you pick that, or what the
address did since you last reported it. Then:

- **Copy** it, or **Save as a mail**: an `.eml` file that opens in your own mail
  program as a new message. Programs differ in how they open one; if yours shows
  it as a mail that came in, use Copy.
- **Send…** is there when a [mail server](#sending-alerts-slack-teams-discord-pagerduty-opsgenie-email-or-a-webhook)
  is set for alerts (`LOCAL_ATHENA_SMTP_HOST`), for you, not your teammates. It
  asks before it sends, sends one mail, only to an abuse contact the registry
  itself gives for that address, with a copy to you, and at most 20 an hour.
  Nothing is ever sent on its own.
- **I sent it: note that** puts a note on the timeline, as Send… does by itself.
  The next time you open a report on the address it says when it was reported,
  and so does the mail if the address has gone on since.

Say who it is from with `--abuse-contact`; answers go there:

```bash
local-athena ./logs --abuse-contact 'Example Security <security@example.com>'
```

**One report for a whole network.** Attackers often use many addresses of one
network, and the same company is responsible for all of them. A box above the
mail says how many others in the network attacked too: open it, tick those you
want, and **Write it about the ticked** writes one mail on all of them, with what
each did, up to 20 addresses in one. Nothing is ticked until you do.

- The network is the range the registry gives for the address, so only that
  address is looked up. If the registry can't be asked, it is the address's /24
  (/48 for IPv6). Send… only takes addresses inside the registry's range.
- Each of them did something a report is about. Those that did only a little,
  such as three wrong passwords each, are in the list if enough of their
  neighbors did the same, as in [Groups acting together](#groups-acting-together),
  and the mail says so. Your [known-good clients](#known-good-clients-allowlist)
  and the real crawlers of search engines are not.
- One that failed to log in like its neighbors and **then got in** isn't in the
  list either, as it can be a person who mistyped. It can also be the guess that
  worked, so the box names it, for you alone: look into it.
- **Report…** on a row of Groups acting together writes the mail on the whole
  group at once, where it guessed passwords or probed from one network.

**Reports sent**, in the header of Suspicious clients and in the report itself,
lists every report you sent: when, about which addresses, to whom, and whether
each address came back.

| It says | The address |
| --- | --- |
| Came back | did more of what a report is about, however little, and what that was |
| Still sends requests, none of them an attack | is there, but behaves |
| Not seen since | sent nothing since |
| Can't tell | has no logs after the report: load newer ones |

**Report again…** writes a new mail on those that came back, about what they did
since. **Block…** makes files to block all of them, as
[on Suspicious clients](#blocking-suspicious-clients). The list is the notes on the
timeline, so deleting a note there takes the report off it.

<a id="when-one-comes-back"></a>**When one comes back**, the `cameback` [alert](#alerts) tells you, so you don't have
to open the list to find out:

```bash
local-athena ./logs --follow --alert cameback --notify env:SLACK_HOOK
```

`security` has it in it, and the [daily digest](#daily-digest) has a line on them
with or without the alert. It only tells you: nothing is reported again or
blocked by itself.

- It starts **an hour after the report**, as the attack you reported often goes on
  for a while. Reports sent has no such pause, so an address can be *Came back*
  there with no alert.
- An attack that was **stopped counts too**: a request AWS WAF blocked, a connection
  your network refused.
- It tells of an address **once**, though several logs may show it, and again after
  a day without it, or when you have reported it again since.
- Addresses on your [allowlist](#known-good-clients-allowlist) are left out. With
  [addresses hidden](#hidden-text-and-addresses) it can't work, and says so.
- [`check`](#checking-from-a-script), [`backtest`](#testing-a-rule-against-the-logs)
  and `digest` know of the reports too. If the cache is
  [encrypted](#encrypting-the-cache), give them `--encrypt-cache` as well.

**What is in it.** Only what the address did that nobody does by accident:
attacks in the URL, probes for secrets and admin pages, 10 or more failed
logins, failed sign-ins to the AWS console, scanning tools, a false crawler
name, request smuggling, floods of 1,000 or more requests a minute, requests
AWS WAF blocked, connections refused by your network, and password guessing or
port scans that GuardDuty saw. An address with none of that gets no report, and
the page says so. One you reported before needs less: what it did since counts
even if it is a single probe.

**What is not.** The mail goes to a company you don't know, and they often pass
it on to their customer, who may be the attacker. So:

- **Paths** show what scanners look for (`/.env`, `/wp-login.php`) and everyday
  words (`/patients/`, `/api/login`). Every other part is `{masked}`: a name, a
  record number, an ID, a file somebody uploaded. Query strings are left out; of
  an attack it shows the piece that makes it one, such as `union select`, with
  any word that isn't part of attacks left out.
- **Whether anything worked** is never in it: no status codes, no "logged in". If
  something did, a red box above the mail tells you, and only you.
- **Your sites, servers, load balancers and AWS account numbers** aren't named.
  Some abuse desks ask which site it was: **Name the sites it attacked** adds
  the host names, masked as paths are in front of the domain
  (`{masked}.shop.example.com`).

Read it before it goes out all the same: what you add is not checked. With
[addresses hidden](#hidden-text-and-addresses) there is nothing to report, as
local-athena doesn't know the address.

From the terminal, `local-athena abuse` prints the same mail, and what is for you
alone beside it. It doesn't send the mail:

```bash
local-athena abuse ./logs --client 198.51.100.23
```

```bash
local-athena abuse ./logs --client 198.51.100.23 --from 2026-12-10T00:00Z --to 2026-12-11T00:00Z --out report.eml
```

It says how many others in the network attacked too. `--network` puts them in the
same mail, those that did most first; or name the ones you want:

```bash
local-athena abuse ./logs --client 198.51.100.23 --network --out report.eml
```

```bash
local-athena abuse ./logs --client 198.51.100.23,198.51.100.40
```

And the reports sent, with what each address did since:

```bash
local-athena abuse ./logs --sent
```

With Docker Compose, put `ABUSE_CONTACT='Example Security <security@example.com>'`
in `.env`, and for the terminal:

```bash
docker compose run --rm -T local-athena abuse --client 198.51.100.23 > report.txt
```

`--whois off` takes **Report…** away with the Whois buttons, and has the command
leave out who to write to. In [team mode](#team-mode) it goes by the `whois`
right, and so does Reports sent; only you can use Send….

An address changes hands, and may be a hacked machine or a whole office: the
mail asks them to look into it, and blames nobody. Report soon; many networks
keep their own records for a few days only.

### Blocking suspicious clients

**Block…** on the Suspicious clients panel makes files from the
suspicious clients in the range and filters on show (all of them, up to
10,000, not just the 15 the panel lists). **Block…** in
[Reports sent](#reporting-a-client-to-its-network) makes the same from every address you
reported that attacked again, whatever the range. [Port scanners](#port-scanners) have
their own, as have [a network](#blocking-a-network) whose addresses act together and
[a country](#blocking-a-country). The files are for AWS WAF, or for
[nginx, HAProxy, Envoy, Traefik or Cloudflare](#nginx-haproxy-envoy-traefik-and-cloudflare)
where the logs are theirs: *Files for*, in the dialog, switches. Once a
list is in place, **Check a block…** says [whether it works](#checking-that-a-block-works),
can [keep an eye on it](#when-a-blocked-address-gets-in),
and says who on it [can come off again](#taking-addresses-off-again).
[`local-athena block`](#block-lists-from-the-terminal) does it all without a browser.

For AWS WAF:

| File | What it is |
|---|---|
| `local-athena-suspects.csv` | The evidence: every suspicious client, why it was flagged, its requests, busiest minute, 4xx share, WAF blocks, when it was first and last seen, and whether it is on the blocklist. From Reports sent it is `local-athena-reported.csv`: each address, when and to whom you reported it, and what it did since |
| `local-athena-blocklist-ipv4.json` (and `-ipv6`) | A new WAF IP set of the addresses, as `aws wafv2 create-ip-set` takes it |
| `local-athena-blocklist.sh` | A script that adds the addresses to an IP set you have |
| `local-athena-blocklist.tf` | The IP sets [for Terraform](#with-terraform), instead of the other two |

local-athena blocks nobody itself, in AWS or elsewhere: you look at the evidence, then run the
commands yourself. To make a new IP set:

```bash
aws wafv2 create-ip-set --cli-input-json file://local-athena-blocklist-ipv4.json
```

then add a rule to your web ACL that blocks requests from it (an IP set
reference statement).

AWS WAF keeps what is for CloudFront apart. From CloudFront's logs the files are for it
(scope `CLOUDFRONT`, and the commands have `--region us-east-1`); from any others they are
for load balancers, API Gateway and the like (`REGIONAL`). *The AWS WAF files are for*, in
the dialog, switches between the two.

To add the addresses to an IP set you already have:

```bash
sh local-athena-blocklist.sh IP_SET_NAME IP_SET_ID REGIONAL
```

`update-ip-set` replaces a set's whole list, so the script reads the set
first and sends the old addresses and the new together. It takes the IPv4
or IPv6 addresses to match the set, shows what it would add, and asks
before it changes anything (`--yes` skips the question). It needs the AWS
CLI and `wafv2:GetIPSet` and `wafv2:UpdateIPSet`. If the set changes while
it runs, AWS refuses the update rather than losing the change.

Only addresses go on the list, each checked and written back as a `/32` or
`/128`, so nothing else from a log reaches the files. Private, loopback and
other non-public addresses are left out (the CSV says so): a WAF in front
of an internet-facing load balancer sees public ones, and blocking your own
network is rarely the fix. Blocking a shared address, such as a company
proxy, a NAT or a mobile carrier's, blocks everyone behind it. Addresses
on your [allowlist](#known-good-clients-allowlist) are left out too. For a bot
that changes address faster than you can list them, block its software instead:
see [Bots that change address](#bots-that-change-address). For one that looks like
people in everything but how often it asks for a page, there is
[a rate limit](#a-rate-limit-for-one-page).

#### nginx, HAProxy, Envoy, Traefik and Cloudflare

From the logs of one of these, **Block…** makes a list for the same one. From any other HTTP
log, such as that of a load balancer in front of your nginx, pick it under *Files for*. The
dialog has the commands and the lines to put in your configuration:

| For | File | How it gets there |
|---|---|---|
| nginx | `local-athena-blocklist-nginx.conf` | `deny` lines: copy it to `/etc/nginx/`, `include` it in the `http` block, and reload nginx |
| HAProxy | `local-athena-blocklist-haproxy.lst` | one address a line: copy it to `/etc/haproxy/`, name it in an `http-request deny` line in each frontend, and reload HAProxy |
| Envoy | `local-athena-blocklist-envoy.yaml` | an RBAC filter: name it once in `http_filters`. Later lists need no restart, if you **move** them into place: Envoy doesn't notice a file that was copied over |
| Traefik | `local-athena-blocklist-traefik.yml` | a router that answers 403: put it in the folder that the file provider watches. For Traefik 2.11 and later, version 3 too |
| Cloudflare | `local-athena-blocklist-cloudflare.csv` | upload it to an IP list on the dashboard, and block `(ip.src in $local_athena_blocklist)` in a custom rule |
| | `local-athena-blocklist-cloudflare.json` | the same for Cloudflare's API, which adds it to a list you have |

`local-athena-suspects.csv` comes with each, as the evidence. The next list replaces the file, so
put those you want to keep in it too; Cloudflare's upload and API add to what is there.

- **Behind a load balancer**, nginx and the others see that one's address, and block nobody,
  until you tell them where the client's is. The dialog says how for each. Trust the header
  only where nobody can get to them past the load balancer, or anyone can write what they like in it.
  Traefik can't do it from a header: block in front of it instead.
- **nginx** takes the `deny` lines from outside only where there are none inside: include the file as
  well in each `server` or `location` with `allow` or `deny` lines of its own.
- **Apache** writes the same logs as nginx, and needs the addresses as `Require not ip` lines.
- **Cloudflare** stops what goes through it. If your servers answer others too, those on the
  list can get to them that way.
- **Check a block…** and [taking addresses off](#taking-addresses-off-again) read these files
  too. Cloudflare's logs say what it did with a request. The others' don't say why somebody was
  refused, so a 403 counts as stopped, unless the log has it from a server behind them.

local-athena asks Cloudflare nothing, and needs no token. The commands for its API read yours from
`CLOUDFLARE_API_TOKEN` in the terminal where you run them; it needs the permission *Account
Filter Lists Edit*.

#### Port scanners

AWS WAF sees requests to a load balancer, never a port scan. **Block…** on
[Port scans and sweeps](#port-scans), on the boards of VPC Flow Logs, Transit Gateway
flow logs and Network Firewall logs, makes files for what does see it. So does the one
in Reports sent, for the addresses that came back scanning:

| File | What it is |
|---|---|
| `local-athena-scanners.csv` | The evidence: every address that scanned, what it tried, how many ports let it in, and whether it is on the blocklist |
| `local-athena-firewall.json` | A new AWS Network Firewall rule group that drops all traffic from them, as `aws network-firewall create-rule-group` takes it. Then add it to your firewall's policy |
| `local-athena-firewall.sh` | A script that adds them to that rule group once you have it |
| `local-athena-acl.sh` | A script that denies them in a network ACL, for those without a firewall |

Your security groups refuse most of what a scanner tries already. This keeps it from
the ports that are open, too.

- The rule group is for a policy with **strict rule order**. For one with action order,
  change `STRICT_ORDER` in the JSON to `DEFAULT_ACTION_ORDER`.
- A **network ACL takes 20 inbound rules** by default, those it has included, so only the
  scanners turned away most fit. The script says how many it leaves out, and takes the
  number after the ACL's ID if AWS raised your quota (to 40 at most):
  `sh local-athena-acl.sh NETWORK_ACL_ID 40`.
- Its rules go before yours, in numbers that are free: the lowest number decides.
- An address of your own network isn't blocked: find out why it scans.

`local-athena-blocklist.tf` has the rule group [for Terraform](#with-terraform).

The scripts read what is there with the AWS CLI, show what they would change, and ask.
They need `network-firewall:DescribeRuleGroup` and `UpdateRuleGroup`, or
`ec2:DescribeNetworkAcls` and `CreateNetworkAclEntry`.

#### Blocking a network

**Block…** on a network in [Groups acting together](#groups-acting-together) looks for
everybody from that network in **all of the logs**, not only the range on show. It lists
those that acted together, or were suspicious alone, in the table and range on show, and
the others: how often each came, how many of its requests were answered, and when it was
first and last seen. Another table or an earlier day can have more on one of those. Then
choose:

- **only those that acted**, one address each. This is where it starts if anybody else
  was seen: they can be people in the same office, clinic or mobile network.
- **all of it**, such as `198.51.100.0/24`, also the addresses that weren't seen yet. This
  is where it starts if nobody else was. It can't be picked with an address on your
  [allowlist](#known-good-clients-allowlist) or a [known
  crawler's](#fake-crawlers-and-cloud-addresses) in it, and it says which.

`local-athena-network.csv` is the evidence, with everybody seen. Your logs only know who
came while they were kept: a longer time says more of who else is there. The largest
network it takes is a /16, or a /32 of IPv6.

#### Blocking a country

Where you have no customers, a whole country can be one rule. Pick it on [the
map](#the-map), then **Block…** over its addresses. First it says what the rule would have
done to the log on show, over the whole range and whatever the filters:

- how many requests it would have matched, from how many addresses, and how many of them
  were answered;
- how many users of yours were in from there, where an [application's
  log](#who-was-at-the-address) names them, in red: with a block they can't get in any more;
- how many of the addresses are on your [allowlist](#known-good-clients-allowlist) or a
  [known crawler's](#fake-crawlers-and-cloud-addresses).

![Block Brazil and Vietnam: how many requests, addresses and users of each the rule would have matched, warnings about who else it is for, and the AWS WAF rule to paste](docs/images/block-country.png)

*Another country in the same rule…* adds more, up to the 50 AWS takes. Below is the rule,
`local-athena-country-rule.json`, to paste into your web ACL, and **For Terraform** has the
same as a `rule` block. **It only counts** at first: look at what it matched on the [AWS WAF
dashboard](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs) after a day or so, and then change Count to
Block yourself. local-athena changes nothing in AWS. For Cloudflare's logs it is an
expression for a custom rule, such as `(ip.src.country in {"BR" "VN"})`.

<a id="leaving-your-known-good-addresses-alone"></a>**Leaving your known-good addresses alone.** A country rule turns
away a payment provider's calls, an uptime check or a partner's server as it does anyone else from there. If
any of the addresses it would match are on your [allowlist](#known-good-clients-allowlist), *Leave my
known-good addresses alone* is ticked, and the rule doesn't match them. The figures are
without them too, and say how many there were:

![A rule that lets in only the United States, with Leave my known-good addresses alone ticked: 114 requests from 15 addresses elsewhere are by those on the allowlist, and not in the figures](docs/images/country-known-good.png)

- **It is part of the rule**, and not a rule before it that lets those addresses in. AWS WAF and
  Cloudflare look no further once a rule lets a request in, so they would get past your rules against attacks
  as well. This way they get past the country rule alone.
- **For AWS WAF** the addresses go in an IP set, which you make first: download
  `local-athena-known-good-ipv4.json` (and `-ipv6.json`, if you have such), run the command the dialog has,
  and put the ARN it prints in the rule, in place of `ARN_OF_local-athena-known-good-ipv4`. **For
  Terraform** has the IP set in a file of its own, and the rule names it as it is. Networks by
  number (`asn:64500`) are in the rule itself.
- **For Cloudflare** they are in the expression, and only when there are too many for it in a list to upload.
- **They don't follow your allowlist.** When you add an address to it, add it to the IP set, the list
  or the expression too. An entry that [runs out](#known-good-clients-allowlist) (`until:`) has to be taken out
  there on its day. For AWS, local-athena [finds what differs](#when-your-allowlist-changes), and makes what
  puts it right. An entry for a path alone says no address, so it isn't in the rule.
- In the terminal it is `--known-good`, which `--out` writes the IP sets for:

```bash
local-athena block ./logs --country BR,VN --known-good --last 7d --out blocks/
```

In [team mode](#team-mode) the allowlist is yours alone, so teammates get the rule without it, and aren't
told that there are such addresses.

<a id="when-your-allowlist-changes"></a>**When your allowlist changes.** A new partner goes on the allowlist, and
nobody thinks of the IP set: the country rule turns them away. Or a load test is over, and its addresses still
get past the rule. **Compare with AWS…**, in the allowlist's [Review…](#known-good-clients-allowlist), finds both.
Give it the IP sets as the AWS CLI prints them, or the Terraform file they are in; *How to get them* has the
command, which reads and changes nothing:

![The allowlist compared with two IP sets: two entries are missing from them, in countries the rule blocks, with 37 of their requests blocked, and two addresses in them aren't on the allowlist, one because its entry ran out](docs/images/known-good-compare.png)

- **Missing from the IP sets**: each entry with its line, its country and how many of its requests were
  blocked, by any rule, in the time you pick. *The rule blocks it* is there when local-athena knows your rule:
  [watch it](#when-a-blocked-country-gets-in), or give it after the IP sets. Without AWS WAF's logs, or those of a
  load balancer that say what it blocked, there is no count.
- **Not on the allowlist any more**: an entry that ran out or was taken off, a range that is wider than the
  allowlist's, or an address that somebody put in the IP set by hand. If you know who it is, **Known good…** puts it
  on the allowlist.
- **To put it right** there are two scripts, one that adds and one that takes off. Each shows what it would
  change and asks first. Run the one that adds first. For a Terraform file you get that file with the lists
  changed, and all else in it as it was.
- It compares what each covers, and not how it is written: a `/24` on the allowlist is there if its two halves are.
  For a [crawler's list](#fake-crawlers-and-cloud-addresses) it says how many of its ranges are missing. Networks by number
  (`asn:64500`) are in the rule itself, so give that as well to compare them.
- local-athena asks AWS nothing. It knows the IP sets as you gave them.

**Watch these IP sets** keeps them on this computer, and the [daily digest](#daily-digest) then says when the allowlist
and they don't match any more. An entry that runs out tonight is in tomorrow's. The digest has numbers alone, and
no address of the allowlist; teammates who read it on the page don't see that line. Once you have changed the IP sets in AWS, give them again. On a server, name a file with them:

```bash
aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope REGIONAL > known-good.json
```

```bash
local-athena ./logs --follow --digest 09:00 --known-good-sets known-good.json --notify env:SLACK_HOOK
```

Put the second IP set in the same file, after the first (`>>`), if you have one for IPv6. The file is read again when it
changes, so a job that writes it each night keeps the digest right. With [Docker Compose](#docker-compose) it is
`KNOWN_GOOD_SETS`. In the terminal, this prints the entries that are missing, and `--out` writes the scripts:

```bash
local-athena block ./logs --check-known-good known-good.json --last 7d --out blocks/
```

Once it is in place, **Check that it works** in the same dialog says [whether it
does](#checking-that-a-country-rule-works), and which of your users it turned away. The
terminal makes the same files:

```bash
local-athena block ./logs --country BR,VN --last 7d --out blocks/
```

<a id="letting-in-only-some-countries"></a>**Letting in only some countries.** If you serve two countries, a rule that
names those two and blocks everybody else is shorter than a list of all others, and has no gaps. **Let in
only…**, over the map's table, or *Let in only some* in the same dialog, makes one. It starts with your
[`--countries`](#unexpected-countries), or else with the country most of your users are in from. Under
it is everybody it would have turned away, the most requests first, with a **Let in** button for
each that belongs on your side:

![Let in only the United States and Canada: the two countries it lets in, and a table of the countries it would have turned away, with their requests, addresses and users and a Let in button for each](docs/images/only-countries.png)

```bash
local-athena block ./logs --country 'only US,CA' --last 7d --out blocks/
```

- The file is `local-athena-only-countries.json`. It only counts as well, and here that matters
  more: a payment provider's calls, an uptime check, a partner's server or a certificate
  authority looking at `/.well-known/acme-challenge/` can come from anywhere. Look at a
  week of what it counts, put those you know on your allowlist, and have the rule [leave them
  alone](#leaving-your-known-good-addresses-alone).
- It also stops addresses that are in no country as far as AWS knows, such as private ones.
- For Cloudflare's logs it is `(not ip.src.country in {"US" "CA"})`.

A country is a blunt tool: your own people on a trip are in it, and an attacker with a VPN or
a cloud server elsewhere isn't. To stop attackers alone, block [their
addresses](#blocking-suspicious-clients). AWS WAF and Cloudflare look the country up in data
of their own, so for a few addresses they see another one than your GeoIP database.

#### With Terraform

If you have your web ACL or firewall in Terraform, don't use the scripts: Terraform doesn't
know what they changed, and undoes it the next time it runs. `local-athena-blocklist.tf`
has the same IP sets (and, for port scanners, the rule group) to put with your other files.
Look at what it would do, then apply it as you do your own:

```bash
terraform plan
```

An IP set blocks nobody by itself. The file has the rule for your `aws_wafv2_web_acl` in a
comment, or the reference for your `aws_networkfirewall_firewall_policy`; put it in with a
priority of its own. The next list replaces the file, so to add to one you have, copy the
addresses over. A network ACL's rules have no such file, as Terraform has them in more than
one way: take the script's numbers for yours.

[Bot rules](#bots-that-change-address), [rate limits](#a-rate-limit-for-one-page) and
[countries](#blocking-a-country) have **For Terraform** beside Download. That is a `rule`
block to paste into your `aws_wafv2_web_acl`, and it only counts, as theirs does.

#### Checking that a block works

A block can be in AWS and stop nobody: its rule only counts, one before it lets people in,
or the web ACL isn't in front of every load balancer. **Check a block…**, beside Block… and
on the AWS WAF board, takes a block list you have and says who on it still got
through, in the last 24 hours of the logs or another time you pick, and what let them in.
Give it the file you made here for
[nginx and the like](#nginx-haproxy-envoy-traefik-and-cloudflare), a Terraform file with the list,
just the addresses, or, as local-athena doesn't ask AWS, what one of these prints:

```bash
aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope REGIONAL
```

```bash
aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope CLOUDFRONT --region us-east-1
```

```bash
aws network-firewall describe-rule-group --type STATEFUL --rule-group-name local-athena-blocklist
```

```bash
aws ec2 describe-network-acls --network-acl-ids NETWORK_ACL_ID
```

Each address is one of three, for each log and load balancer (or web ACL) it was seen in:

| | Means |
|---|---|
| **gets through** | its requests were let in, and nothing says the block started since |
| **stopped** | all of them were turned away, or the last five or more were: it was added in between |
| **not seen** | it isn't in the logs. A block that works can be why, if it is in front of what the logs are of |

| What let it in | What to do |
|---|---|
| only counted by a rule | change the rule's action from *Count* to *Block*, or take away the override of a rule group's rule |
| let in by a rule | that rule comes first: give the one that blocks a lower priority number |
| no rule stopped or counted it | is a rule with this IP set in that web ACL, and does it look at the source address? |
| no web ACL is in front of this load balancer | associate the web ACL with it |
| AWS WAF let it in | the load balancer's log knows no more: load the WAF's logs too |
| nginx, HAProxy, Envoy or Traefik answered it, or a server behind did | is the list in the configuration that is running, was it reloaded, and does it see the client's own address, not a load balancer's? |
| it came past Cloudflare | your server took a request that didn't come from Cloudflare: let in only [Cloudflare's addresses](https://www.cloudflare.com/ips/) |

- **AWS WAF's logs tell the most.** The load balancer's say whether a web ACL let a request
  in, not which rule. CloudFront's and API Gateway's don't say what WAF did: a 403 of their
  own counts as stopped, and any other answer as let in.
- WAF can't be in front of a Classic or Network Load Balancer, or a bucket, so whoever is
  in their logs got through.
- For a firewall's or a network ACL's list it looks at VPC and Transit Gateway flow logs,
  Network Firewall's, and the load balancers'. Give all that the AWS CLI prints, as that is
  how it knows. In flow logs an address gets through a firewall if it was answered, as they
  have what the firewall drops too.
- A block takes a few minutes to start everywhere, so give it some, and check a time after.
- `local-athena-block-check.csv` has all of it.

#### Checking that a country rule works

**Check a block…** takes a [rule on countries](#blocking-a-country) too: the rule as the AWS
console's JSON editor has it, a whole web ACL with one in it, its Terraform, the expression of
Cloudflare's rule, or just the two letters of each country, such as `BR, VN`. It needs the logs
of requests, and a [GeoIP database](#where-clients-are-geoip) unless AWS WAF's or
Cloudflare's own logs are there.

![A check of a rule on Brazil and Vietnam: Brazil still gets in through a load balancer that has no web ACL, and four users the rule may have turned away are listed, with when they were last in and how often they were stopped](docs/images/check-country.png)

It says two things:

- **Whether requests from there still get in**, for each country, in each load balancer or web
  ACL: how many were let in and stopped, when the last was, from how many addresses, what let
  them in, and three of the addresses. The reasons are [those of a block
  list](#checking-that-a-block-works). A rule from here that still only counts is named.
- **Which of your users it may have turned away**, where an [application's
  log](#who-was-at-the-address) says who was in from where. It lists those who were in from one
  of the countries, in the time you check or the 30 days before, and since then were stopped at
  an address they had there, or haven't been in from anywhere. Somebody else at the same
  address, such as an office's, can be who was stopped.

- Which country an address is in is taken from AWS WAF's or Cloudflare's own log where one
  names it, as that is what the rule goes by. For all other addresses it is your GeoIP
  database, which doesn't always agree: when only a few get in next to very many that
  are stopped (one for each 50), it takes them for those, and says so.
- A rule that blocks everywhere *but* some countries, or `only US, CA` in the box, is checked
  the same way: every other country that got in is listed, and your users who were in from one
  before. Addresses in no known country, such as private ones, are left out, and it says so: to AWS
  and Cloudflare they are elsewhere, so the rule stops them too.
- A rule that [leaves your known-good addresses alone](#leaving-your-known-good-addresses-alone) is known by
  that, and those on your allowlist who got in don't count against it. With just the codes, write
  `BR, VN except allowlist`.
- **Watch this rule** keeps it, to tell you when [it stops
  working](#when-a-blocked-country-gets-in).
- `local-athena-country-check.csv` has the countries. The users' names are left out of it.

In the terminal, `--check` takes the same, in a file or from stdin, and prints the countries
that still get in:

```bash
local-athena block ./logs --check blocks/local-athena-country-rule.json --last 7d
```

#### When a blocked country gets in

A rule on countries stops working as quietly as a list of addresses does: somebody sets it
back to *Count*, puts a rule that lets people in before it, or adds a load balancer with no web
ACL. And while it works it can keep out someone it shouldn't: a user of yours on a trip sees an
error, and you hear of it days later, if at all. local-athena can keep your rule and tell you of both,
by two [alerts](#alerts) and two lines in the [daily digest](#daily-digest):

| Alert | Tells of |
|---|---|
| `blockedcountries` | a country the rule blocks that got in: how many requests, from how many addresses, in which load balancer or web ACL, and what let them in |
| `turnedaway` | a user your [application's log](#who-was-at-the-address) names who was in from such a country in the 30 days before, and then somebody at the address they had there was stopped |

![The alert list under the Live badge: blockedcountries fires because Brazil still gets in through a load balancer with no web ACL, and turnedaway names two users by their labels, each with a Check the rule… button](docs/images/alert-rule.png)

After [a check](#checking-that-a-country-rule-works), **Watch this rule** keeps the one you
checked. On a server, say the countries when you start it, or name a file with the rule:

```bash
local-athena ./logs --follow --alert blockedcountries,turnedaway --country-rule BR,VN --notify env:SLACK_HOOK
```

```bash
local-athena ./logs --follow --alert security --country-rule 'only US,CA' --notify env:SLACK_HOOK
```

```bash
aws wafv2 get-web-acl --name WEB_ACL_NAME --id WEB_ACL_ID --scope REGIONAL > country-rule.json
```

```bash
local-athena ./logs --follow --alert security --country-rule country-rule.json --notify env:SLACK_HOOK
```

`security` has both alerts in it, and the digest has its lines with or without them. With [Docker
Compose](#docker-compose), set `COUNTRY_RULE`, such as `COUNTRY_RULE=BR,VN` or
`COUNTRY_RULE=only US,CA`. If the rule [leaves your known-good addresses
alone](#leaving-your-known-good-addresses-alone), put `except allowlist` after the codes; in a file with the
rule, it is seen from that.

- **From when on.** As for a [list](#when-a-blocked-address-gets-in), only what gets in after
  the rule was there counts. On the page you say from when; on the command line it is ten minutes
  after local-athena first had the country, or the file was written. A country that stays in the
  rule keeps its time when you add another.
- **Users are named by a label**, such as `user-39a8930d`, in both the alert and the digest, as those go
  out of this machine. It is the label a [redacted copy](#redacted-copies) has for them, and the **Client**
  view's box takes it; where there is none, as from the `digest` command, it is just "a user". **Check
  the rule…** beside the alert on the page has their names.
- `turnedaway` is a hint, and no proof. Somebody else at the same address, such as an
  office's, can be who was stopped. It can't tell of a user whom no log of yours has seen there
  before: that one was turned away before they could log in.
- It tells of a country or a user once, and again after a day without it. A few requests that
  get in next to very many that are stopped are addresses AWS has in another country than your
  GeoIP database does, and don't count.
- They need the logs of requests, a [GeoIP database](#where-clients-are-geoip) unless AWS WAF's
  or Cloudflare's own logs are there, and `turnedaway` your application's log as well. With
  [addresses hidden](#hidden-text-and-addresses) neither works, and it says so.
- One rule is kept for each source, beside the block list and [encrypted](#encrypting-the-cache)
  as that is. In [team mode](#team-mode) teammates can check it, and only the owner can change it.
  [`check`](#checking-from-a-script), [`backtest`](#testing-a-rule-against-the-logs) and `digest` go by it too.
- local-athena doesn't ask AWS for the rule. When you change it there, give it here again, or
  write to the same file, which is read at the next look for new logs.

#### When a blocked address gets in

A block that works today can stop working: somebody sets its rule to *Count* to try
something, puts another rule first, or adds a load balancer with no web ACL. Or a new nginx
comes up without the file. local-athena can keep your block list and tell you when somebody on it still gets in, by an
[alert](#alerts) and a line in the [daily digest](#daily-digest).

After a check, **Watch this list** keeps the one you checked. Or name a file with it, which
suits a server. That can be the file nginx or another reads, or what the AWS CLI printed:

```bash
aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope REGIONAL > blocklist.json
```

```bash
local-athena ./logs --follow --alert blocklist --blocklist blocklist.json --notify env:SLACK_HOOK
```

`security` has the `blocklist` rule in it. The digest has its line with or without the alert.
With [Docker Compose](#docker-compose), set `BLOCKLIST` to the file's name; everyone must be able
to read it (`chmod 644`), as the container runs as another user.

- **From when on.** What an address did before it was blocked is no failing of the block. On
  the page you say whether to count from now on, or from the start of the time you checked. With a
  file, an address counts from ten minutes after the file first had it, as a change takes AWS a
  few minutes; local-athena remembers when that was for each.
- **When the list changes**, write to the same file again: it is read at the next look for new logs, and the
  addresses that were on it keep their time. A list kept from the page changes when you watch another
  one. local-athena never asks AWS for it, so an address you only took off in AWS is
  still told of.
- It tells of an address **once**, with what let it in, and again after a day without it. An
  address whose last five requests or more were turned away counts as stopped, as in a check.
- The alert has **Check the block…** on the page, which runs the whole check of the list
  that is kept. **Stop watching it**, in the same dialog, deletes that list. One from a
  file is only changed there.
- One list is kept for each source, in the cache folder, and encrypted if
  [the cache is](#encrypting-the-cache). In [team mode](#team-mode) teammates
  can check it, and only the owner can change it.
- [`check`](#checking-from-a-script), [`backtest`](#testing-a-rule-against-the-logs) and
  `digest` go by the list that is kept, or by `--blocklist`. If the cache is encrypted, give them
  `--encrypt-cache` as well.
- With [addresses hidden](#hidden-text-and-addresses) it can't work, and says so.

#### When a rule turns away real visitors

A rule meant for attacks can stop somebody who does nothing wrong: a report they upload is larger
than a managed rule lets in, or has text in it that looks like an attack. They see an
error and may never tell you. **Visitors who may be blocked by mistake**, on the
[AWS WAF board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs) and on the dashboard
of Cloudflare's logs, lists the rules that did so, with how many visitors, what they were after, and one
of them to look at.

A visitor counts as real if all of this is so, over the whole range:

- they opened two pages or more in a browser, or are an app that was let in 50 times or more
  and blocked for 5% of that at most;
- they were let in five times or more, and at least twice for each time they were turned
  away; and after being turned away three times or more, they were let in again;
- they asked for nothing that scanners or attackers do, aren't a crawler, and aren't on a
  [known-bad list](#known-bad-addresses-and-tor-exits).

`of all %` is how much of what the rule stopped at those paths was theirs. Near 100, the rule stops
hardly anybody else there. Low, it mostly stops others, and these may be what it
is for.

1. Click the rule to see the requests it blocked, and the address to see what else that
   visitor did. For Cloudflare, a click shows that visitor's requests.
2. If they are real, change that one rule and not its whole group: in the AWS console, set
   it to *Count* in the rule group's rule overrides, or keep the path out of the group with a
   scope-down statement.
3. If you set it to *Count*, watch it in *What COUNT rules would block*.

For Cloudflare, `product` is what of its the rule belongs to. In its dashboard, add an exception for that
path if that is the managed rules, or make the expression narrower if it is a rule of your own.

**To be told of it**, watch the [alert](#alerts) `waf mistaken`, or for Cloudflare's logs `mistaken`. Both are
in [`security`](#all-the-security-alerts-at-once) too:

```bash
local-athena ./waf-logs --follow --alert 'waf mistaken' --notify env:SLACK_HOOK
```

It tells of each rule once it turned away three or more such visitors, or five or more of
their requests, in the newest 6 hours of logs, and again after a day without it. The
[digest](#daily-digest) has the same for the whole day, with or without the alert.

- It is a guess from how they behave. Neither AWS WAF's logs nor Cloudflare's have what was sent, so
  they can't tell you that an upload was harmless.
- Rules that limit how often somebody asks, CAPTCHAs and challenges aren't counted: people
  who meet one can go on in a moment. Whom a limit turned away is in
  [its own check](#checking-that-a-rate-limit-works).
- It needs logs that keep allowed requests too. With only the blocked ones there is nothing
  to tell a real visitor by, and the list stays empty.
- Cloudflare's logs need the `Security…` fields in your Logpush job: `SecurityAction`, `SecurityRuleID`,
  `SecurityRuleDescription`, `SecurityRuleIDs` and `SecuritySources`.
- With [addresses hidden](#hidden-text-and-addresses) it goes by their labels, and works all the same.

#### Taking addresses off again

An address can be somebody else's after a while, and a list has room for only so many. In
the same dialog, **Look for them** says which addresses on the list your logs haven't seen
for 30 days, or as many as you say.

It makes `local-athena-unblock.csv`, with when each was last seen and where, and a
script for the kind of list it is, which takes the quiet ones off and asks first. A
Terraform file comes back as `local-athena-unblock.tf`, without them, and so does
[a file for nginx, HAProxy, Envoy or Traefik](#nginx-haproxy-envoy-traefik-and-cloudflare).
Cloudflare takes addresses off by their IDs there, so give it what its API prints of the list; the
dialog has the command.

For the list that [is watched](#when-a-blocked-address-gets-in), the [digest](#daily-digest) does
the looking: it names each address on the day it has been on the list for 30 days and
no log has seen it for as long. That takes more than 30 days of logs, so `--keep 32d` or longer;
with less it says nothing of them.

- It looks in **all of the logs**, not the range on show. They must go back as far as the
  days you ask about, or it says so rather than call somebody quiet.
- What is blocked is in the logs of **whatever blocks it**, and in none behind that. For
  a web ACL on a load balancer, both the WAF's logs and the load balancer's show it; on
  CloudFront, CloudFront's or the WAF's. For a firewall or a network ACL it takes VPC or
  Transit Gateway flow logs, or Network Firewall's own.
- Not seen isn't harmless: whoever it was can come back.
- With [addresses hidden](#hidden-text-and-addresses) it can't tell, and says so.

#### Block lists from the terminal

`local-athena block` makes the same files, and the WAF rules for
[bots](#bots-that-change-address), [countries](#blocking-a-country) and [rate
limits](#a-rate-limit-for-one-page). It prints the addresses, or the rule, or writes the files to a folder with `--out`:

```bash
local-athena block ./logs --out blocks/
```

| With | It makes | From |
|---|---|---|
| | an IP set of the suspicious clients, or a list for nginx and the like | HTTP logs |
| `--scanners` | the files for [port scanners](#port-scanners) | VPC, Transit Gateway or Network Firewall logs |
| `--network 198.51.100.0/24` | the files for those of [a network](#blocking-a-network) that acted, and who else is in it; `--whole` blocks all of it | HTTP logs |
| `--reported` | the files for the addresses you reported that attacked again | all of the logs |
| `--country BR,VN` | a [rule on countries](#blocking-a-country), with how many requests, addresses and users of yours are from there; `'only US,CA'` for one that [lets in no others](#letting-in-only-some-countries); `--known-good` [leaves alone](#leaving-your-known-good-addresses-alone) those on your allowlist; for Cloudflare's logs, the expression of one | HTTP logs, or AWS WAF's |
| `--bots` | a rule on the fingerprints that look like a bot's; `--fingerprint` names one yourself | AWS WAF's logs, or [Cloudflare's](#bots-that-change-address-in-cloudflares-logs) |
| `--rate-limit /login` | a rule on how often one address may ask for the page (`auto` picks one), with `--requests`, `--window` and `--by fingerprint` to choose, for AWS WAF or [what else limits](#rate-limits-beyond-aws) | ALB, CloudFront, AWS WAF, nginx, HAProxy, Envoy, Traefik or Cloudflare logs |
| `--check-limit /login` | whom a rate limit that is in place [turned away](#checking-that-a-rate-limit-works), and who of them looks like a real visitor (`all` for every page); with the limit's `--requests` and `--window`, also whom it missed | the same |
| `--check FILE` | who on a list you have [still gets through](#checking-that-a-block-works), and why, or whether a [rule on countries](#checking-that-a-country-rule-works) works; `-` reads the list from stdin | every log that tells |
| `--check-known-good FILE` | whether the IP sets that a country rule [leaves alone](#when-your-allowlist-changes) still match your allowlist: who is missing from them, who shouldn't be in them any more, and the scripts to put it right; `-` reads them from stdin | your allowlist, and every log that tells what was blocked |
| `--unblock FILE` | who [went quiet](#taking-addresses-off-again), for `--days 30`; `-` reads the list from stdin | all of the logs |

```bash
local-athena block ./logs --last 7d --filter path=/login --out blocks/
```

```bash
local-athena block ./alb-logs --for nginx --out blocks/
```

```bash
local-athena block ./nginx-logs --rate-limit auto --window 1m --out blocks/
```

```bash
local-athena block ./nginx-logs --check-limit /login --last 7d
```

```bash
local-athena block ./nginx-logs --check /etc/nginx/local-athena-blocklist-nginx.conf
```

```bash
local-athena block ./waf-logs --bots > rule.json
```

```bash
local-athena block ./logs --country BR > rule.json
```

```bash
local-athena block ./logs --country 'only US,CA' > rule.json
```

```bash
aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope REGIONAL \
  | local-athena block ./logs --check - --last 1h
```

```bash
aws wafv2 get-ip-set --name IP_SET_NAME --id IP_SET_ID --scope REGIONAL \
  | local-athena block ./logs --unblock - --out blocks/
```

`--for nginx`, `haproxy`, `envoy`, `traefik`, `cloudflare` or `aws` says
[what blocks](#nginx-haproxy-envoy-traefik-and-cloudflare), or limits. Without it, the logs of the first five
get a list or a limit for the same, and all others one for AWS.

With `--out` the files for AWS come with those for [Terraform](#with-terraform). `--scope cloudfront` or
`--scope regional` says what the AWS WAF files are for, where the logs don't.

The range is the last 24 hours of the logs unless `--last`, or `--from` and `--to`, say
otherwise. What it would have done, what to know first and the commands to run go to
stderr, so stdout has only the addresses (for `--check`, those, or the countries, that get through; for `--check-known-good`, those that are missing; for `--check-limit`, those it shouldn't have turned away), the rule
or the names of the files;
`--format json` has all of it. It changes nothing, in AWS or elsewhere, and rules for AWS WAF
only count until you change them there; so do rate limits, but for Traefik's and Cloudflare's. The evidence has paths in it as the logs do, so the files are yours
alone to read, unless the folder is shared as below.

With Docker, the addresses or the rule are easiest:

```bash
docker run --rm -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  ghcr.io/pcmerc/local-athena block > addresses.txt
```

For the files, share a folder with the container's user:

```bash
mkdir -p blocks && chmod 2770 blocks
docker run --rm -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  -v "$PWD/blocks:/blocks" --group-add "$(id -g)" \
  ghcr.io/pcmerc/local-athena block --out /blocks
```

And with Docker Compose:

```bash
docker compose run --rm -T local-athena block > addresses.txt
```

### Known-good clients (allowlist)

Your own office, NAT gateways, uptime monitors, load tests and real crawlers
can look like scanners. An allowlist names them, so they stay out of the
**security views** only: the Suspicious clients, What got through, Trap paths,
Groups acting together, Record walking, Bulk downloads, Slow, steady bots,
Request smuggling, Repeat offenders, Unexpected countries, Attack attempts and
Login abuse panels, the blocklist, the `suspects` alert and those from `exposed` to
`countries:logins` in the [table of rules](#alerts), and the daily digest. An
address or range on it also stays out of [Port scans](#port-scans),
[Accounts used from a new place](#aws-accounts-used-from-a-new-place) and what
[TLS fingerprints](#bots-that-change-address) marks as a bot, and their alerts.
Everywhere else (traffic, latency, errors, the other alerts, the URL
secrets panel, objectives) their requests count as before.

The list is a text file with one entry a line; `#` starts a comment. Every
condition on a line must hold:

```text
# our office and the NAT gateway
203.0.113.7
198.51.100.0/24
2001:db8:42::/48
list:googlebot                    # Google's published crawler addresses
asn:64500                         # a network, by GeoIP (AS64500 works too)
ua:"UptimeRobot/" 192.0.2.0/24    # this user agent, from these addresses only
path:/health                      # requests for this path, from anyone
path:/internal/* 10.0.0.0/8       # requests under /internal/, from these
198.51.100.9 until:2027-01-31     # the pen test, through the end of January 31 (UTC)
```

| Entry | Covers |
|---|---|
| an address or range | every request from it; IPv4 or IPv6, a range no wider than `/8` (IPv4) or `/16` (IPv6) |
| `list:NAME` | the addresses on one of the [crawler lists](#fake-crawlers-and-cloud-addresses): `googlebot`, `google-special-crawlers`, `google-user-fetchers`, `google-user-fetchers-google`, `bingbot`, `applebot`, `openai-gptbot`, `openai-searchbot`, `openai-chatgpt-user` (needs `ipranges download`) |
| `asn:N` | the addresses of one network, from the GeoIP data (needs `geoip download`) |
| `ua:"TEXT"` | requests whose user agent has this text in it, any case; only with an address, range, list or network on the same line |
| `path:/P` | requests for exactly this path; `path:/P/*` for the paths under it. Alone it covers that path from anyone |
| `until:YYYY-MM-DD` | added to any entry, it counts through the end of that day (UTC), then is left out as if its line were gone: for a pen test, a load test or a vendor's visit, so the list doesn't keep a blind spot nobody remembers |

local-athena refuses entries that would vouch for strangers, and says on
which line:

- a user agent on its own, as anyone can send any user agent;
- the clouds' lists (`list:aws`, `list:google-cloud`) and networks where
  anyone can rent an address (AWS, Google Cloud, Microsoft, Oracle, DigitalOcean,
  Linode, Vultr, OVH, Hetzner, Cloudflare, Alibaba, Tencent). List your own
  addresses there instead;
- ranges wider than `/8` or `/16`, a range with host bits set (`10.0.0.1/8`),
  `path:/*` alone, and more than one address, range, list or network on a
  line;
- a list that isn't downloaded, or `asn:` without GeoIP data.

If the file has a mistake, nothing is left out until it is fixed: the
dashboard says what is wrong and on which line, and **Block…** refuses to
run, so a typo can't hide a scanner or let a known-good address onto the
blocklist. local-athena reads the file again within a few seconds of a
change, so you can edit it while the UI is open. The file must be yours and
not writable by anyone else, as the saved queries folder must be. With
[`--encrypt-cache`](#encrypting-the-cache) the default file is encrypted, and
[edited with `settings`](#editing-encrypted-settings).

`--allowlist FILE` names the file; the default is `local-athena/allowlist.txt`
in your config folder (`~/.config` on Linux, `~/Library/Application Support`
on macOS, `%AppData%` on Windows), and `--allowlist off` turns it off. It is
at most 1 MB and 10,000 entries, 200 of them with `ua:` or `path:`.

On the dashboard:

- Suspicious clients says how many known-good clients it left out, with a
  **Show them** switch that lists them too, marked *known good*, so you can check
  the list isn't hiding more than you meant. The switch doesn't change the
  blocklist, the alert or the digest.
- **Known good…** on a row of Suspicious clients adds its address to the end
  of the file, with the date and a note you give, and keeps everything else
  in the file as it was. Pick how long for: for good, or for a day, 7, 30 or
  90 days, which writes an `until:` date. Only you, the person running
  local-athena, get the button: in [team mode](#team-mode) nobody else can
  change the list, see where it is, or read its mistakes.
- **Review…**, beside the count, lists every entry with the requests and
  clients it covered in the range on show, and the last request it covered
  in the 30 days up to the newest log. An entry that covered nothing in
  that time is marked *stale*: a blind spot that hides nobody you know of.
  Entries past their `until:` date are marked *ran out*. **Remove…** (click
  twice) takes an entry off by making its line a comment that says when,
  so the file keeps a record and the other lines keep their numbers; if the
  line was edited since the list was read, it refuses rather than change
  the wrong one. Each request counts for the first entry that covers it.
  The owner-only rule of **Known good…** holds here too.
- **Compare with AWS…**, in Review…, says whether the IP sets of a country rule that
  leaves these addresses alone [still match the list](#when-your-allowlist-changes).
- **Block…** leaves out any address an entry's addresses cover, even an
  entry with `ua:` or `path:` (the CSV says *on the allowlist (line N)*):
  blocking an address blocks everything from it.

An address you trust is still only an address: a NAT or a proxy puts many
clients behind one, and a range can be wider than you think. Keep entries
as narrow as you can, and as short-lived: give a test's addresses an
`until:` date, and look at **Review…** now and then.

### Kinds of client

The **Kinds of client** panel sorts requests by what each client's
User-Agent header says it is:

| Kind | What counts |
|---|---|
| `browser` | a browser (or an app that names itself) on a desktop or laptop |
| `mobile` | a browser or app on a phone or tablet |
| `bot` | a crawler, monitor or other bot that says it is one: Googlebot, bingbot, ELB-HealthChecker, kube-probe, uptime checkers, Censys |
| `script` | an HTTP library, command-line tool or scanner: curl, wget, python-requests, Go, Java, okhttp, the AWS CLI and SDKs, sqlmap, Nuclei, … |
| `other` | a user agent the rules don't know |
| `none` | no user agent at all (empty or `-`) |

Click a row to filter the dashboard by that kind (`#dashboard&ua_kind=bot`
in a link); the filter takes those six words and nothing else. A user agent
is only what the client says it is: a scanner can call itself Chrome, so a
kind is a lead, not proof. The **Suspicious clients** panel goes by what
clients did instead.

SQL gets five functions over a User-Agent header. They take text and
return NULL for NULL:

```sql
SELECT ua_kind(user_agent) AS kind, ua_family(user_agent) AS software, count(*)
FROM alb_logs
GROUP BY ALL ORDER BY 3 DESC;
```

| Function | Returns |
|---|---|
| `ua_kind(ua)` | `browser`, `mobile`, `bot`, `script`, `other`, or `none` for no header |
| `ua_family(ua)` | the browser, bot or library, such as `Chrome`, `Googlebot` or `curl`; `Other` if not known |
| `ua_version(ua)` | the family's version, such as `120.0.6099` |
| `ua_os(ua)` | the operating system, such as `Windows`, `Mac OS X`, `iOS` or `Android`; `Other` if not known |
| `ua_device(ua)` | the device, such as `iPhone`, `Mac` or `Spider` (a bot); `Other` if not known |

Headers are read on your machine with [ua-parser](https://github.com/ua-parser/uap-core)'s
rules (uap-core v0.18.0, Apache License 2.0). The rules are bundled in
`internal/useragent`, and their license, `LICENSE-uap-core`, ships in every
release archive and in the image. The kinds are local-athena's own on
top of them: ua-parser names the software, and local-athena sorts it.
Only the first 2,048 bytes of a header are read. Each header is read once
and remembered (up to 100,000 of them), and the panels and the filter read
each distinct header once, not each request.

The **SQL** view:

- SQL editor with highlighting, tabs that survive a page reload, and
  `Ctrl/⌘+Enter` to run (it runs the selection if there is one).
- Suggestions as you type: tables after `FROM` and `JOIN`, the columns of the
  tables the query names (after `a.`, those of `a` alone, and the columns of a
  `WITH` or a subquery too), and functions with what they do. `Tab` or `Enter`
  puts one in, `↑` and `↓` pick another, `Esc` closes the list, and `Ctrl+Space`
  asks for it anywhere. They come from the list of tables the page has. `{` lists
  the placeholders that [take over the dashboard's range and
  filters](#the-dashboards-range-in-the-editor).
- Tables sidebar: every column with its type and meaning. Click a column to
  insert it, or *preview* to see the first rows.
- Sample queries for each kind of log: requests per day, status codes, top
  IPs, p50/p95/p99 by path, 5xx errors, rejected flows, WAF blocks, and more.
- Results grid: click a header to sort, click a cell to expand it, **Copy**
  as tab-separated text, **Download CSV** for every row (not just the ones
  shown). In both, text that starts with `=`, `+`, `-`, `@`, a tab or a CR
  gets a `'` in front, so a spreadsheet shows it rather than running it as a
  formula (log fields are anyone's); numbers and a bare `-` stay as they
  are. The CLI's `--format csv` writes values unchanged. With **Redact** on,
  the download is [redacted](#redacted-copies) by column name: `client_ip`,
  `remoteip`, `srcaddr` and the like become labels, `request_url` and `path`
  patterns, `user_agent` and `query_string` are left out, and any other text
  loses the addresses, e-mail addresses and account IDs in it.
- **Chart** any result: a line over time when there's a time column, bars per
  value otherwise. Pick the X column and which number columns to plot; each
  tab remembers its choice.
- Progress bar and **Cancel** for long queries, plus a history of what you ran.
- **Save** (`Ctrl/⌘+S`) keeps a query by name; the **Saved** tab lists them
  to open again. See [Saved queries](#saved-queries).
- **Ask Claude** (with `--ask`): a question in plain English becomes a query
  in the editor, for you to read and run. See
  [Asking Claude for a query](#asking-claude-for-a-query).

#### The dashboard's range in the editor

A query can take the time range, the filters and the table from the dashboard, with the
[placeholders](#saved-queries) a pinned panel has: `{from}`, `{to}`, `{filter}`, `{table}`
and `{bucket}`. Set the dashboard to what you look into, such as the errors of one hour,
and run the same query on that:

```sql
SELECT elb_status_code, count(*) AS n
FROM {table}
WHERE time >= {from} AND time < {to}
  AND {filter}
GROUP BY 1 ORDER BY n DESC
```

![The SQL editor with that query, and above its result what the placeholders stood for: the ALB log, one day and one filter, with a link to see it filled in](docs/images/sql-range.png)

Over the result it says what they stood for, and **See it filled in** opens the query with
the values in their places, to keep or to take to Athena. **Edit** on a pinned panel, then
**Run**, gives what the panel shows. Download CSV has the rows of the run on show, also when
the dashboard has moved on since. In the terminal there is no dashboard: put a time there
yourself, such as `time >= (SELECT max(time) FROM alb_logs) - INTERVAL 1 DAY`.

### Route rules

The dashboard groups paths so that `/orders/123` and `/orders/456` count as
one, `/orders/{n}`: numbers become `{n}` and UUIDs `{uuid}`. `--routes`
groups them the way your app names them instead, so `/users/alice/orders`
and `/users/bob/orders` are `/users/{id}/orders`, and `/static/js/app.js`
is `/static/*`:

    local-athena ./logs --routes routes.txt
    local-athena ./logs --routes openapi.yaml

A routes file has one pattern per line (`#` starts a comment):

    # routes.txt
    /users/me
    /users/{id}
    /users/{id}/orders
    /files/{name}.{format}
    /static/*

- `{name}` is any one segment (`123`, `alice`); `report.{format}` is a
  segment of that shape.
- `*` is any one segment, and as the last one, the rest of the path, one
  segment or more.
- Anything else is the segment as it is; case matters, a trailing slash
  doesn't.
- When several routes match, the most specific wins: at each segment, one
  written out (`/users/me`) before one with `{name}` in it, then `{name}`
  or `*`, then a trailing `*`. The order in the file doesn't matter.

An **OpenAPI description** (3.x or Swagger 2, JSON or YAML) works too: its
paths are the routes, under the path of each server URL (or `basePath`), so
`/pets/{petId}` with a server `https://api.example.com/v1` is
`/v1/pets/{petId}`. Only the paths and servers are read, and YAML must be
in block style, as tools write it.

Paths no route matches keep `{n}` and `{uuid}`. The routes apply wherever
the dashboard groups paths: its lists, the path filter (a route in a link,
such as `path=/users/{id}/orders`, shows the requests it matches), **What
changed**, the deploy comparison, the WAF board, the daily digest,
[redacted copies](#redacted-copies) and the hourly
[summaries](#big-tables-summaries), which are built again when the routes
change. In SQL, `route_path(path)` groups a path the same way, with or
without `--routes`:

```sql
SELECT route_path(url_extract_path(request_url)) AS route, count(*) AS requests,
       round(100.0 * count(*) FILTER (WHERE elb_status_code >= 500) / count(*), 2) AS pct_5xx
FROM alb_logs GROUP BY 1 ORDER BY 2 DESC
```

The file is read once at start (at most 4 MiB and 10,000 routes). A line
that can't be read stops the start with its line number; a pattern that
matches the same paths as one before it is left out with a note.

#### Drafting routes from the logs

No routes file yet? Let local-athena draft one from the paths it has seen,
and read it through:

```bash
local-athena routes ./logs > routes.txt
local-athena routes ./logs --routes routes.txt > more-routes.txt   # only what the routes don't cover yet
```

or click **Suggest routes…** on the dashboard's Paths list, for the paths
in its table and range. The parts of paths that vary become a `{name}`:
numbers, UUIDs, hashes, tokens and prefixed IDs (`cus_9s6XKzkN`) under
`/users` become `{user_id}`; dates `{date}`; email addresses `{email}`; and
where one place has 25 or more different segments, nearly all of them rare,
they are `{slug}` (or `{file}`, when they look like file names). A path
written out beside such a pattern is kept when it is used often
(`/users/me` beside `/users/{user_id}`); paths that never vary need no
route and are left out.

    # Routes drafted by local-athena from alb_logs:
    # 48,210 distinct paths, 3,904,117 requests.
    ...
    /api/v1/items/{item_id}             # 812,331 requests, 9,720 paths
    /users/me                           # 201,554 requests, 1 path
    /users/{user_id}                    # 99,870 requests, 30,118 paths
    /users/{user_id}/orders/{order_id}  # 8,412 requests, 7,999 paths

Requests answered 404 are left out, so a scanner's probes of paths that
aren't there don't become routes, and the top segment is never folded. The
draft holds only patterns and counts: no path, ID, token or address from
the logs is copied into it. It is made from the 200,000 busiest distinct
paths, and holds at most 2,000 routes. Paths with characters a route can't
have (spaces, `{`, `}`, `#`) are skipped. `routes` reads the logs as
local-athena always does, so `--since`, `--until` and `--log-format` work
with it, and `--tables` picks the tables to read.

### Saved queries

Saved queries are plain `.sql` files, one per query, in a folder: by default
`local-athena/queries` in your config folder (`~/.config` on Linux,
`~/Library/Application Support` on macOS, `%AppData%` on Windows). Point
`--queries` at a folder in your project to keep them in git with the rest of
the team's work, or give `--queries off` to turn saving off.

```bash
local-athena ./logs --queries ./queries     # the UI's Saved tab reads and writes ./queries
local-athena ./logs -e @"slow targets" --format csv   # run one from a script
```

With [`--encrypt-cache`](#encrypting-the-cache) they are encrypted, names and all,
unless `--queries` names a folder of your own. `queries export` writes them as
`.sql` files again, to keep in git or to go on without encryption, or prints them
all as one script, each under a comment with its name. They stay saved as well:

```bash
local-athena queries export ./queries --encrypt-cache
```

```bash
local-athena queries export - --encrypt-cache > queries.sql
```

A `--` comment on a query's first line shows in the Saved tab as what it is
for. Saving under a name that's taken asks before replacing it; saving the
query a tab was opened from replaces it without asking. In the terminal,
`.saved` lists them, `.run NAME` runs one and `.save NAME` saves the last
query you ran (`.save! NAME` replaces one).

**Your own dashboard panels.** A saved query can sit on the dashboard, above
the built-in panels, and run over whatever range and filters are on show. Pin
it with ☆ in the Saved tab, or put a `-- panel:` line among the comments it
starts with:

```sql
-- Slowest paths
-- panel: bar
SELECT request_url AS path, count(*) AS requests,
       round(quantile_cont(target_processing_time, 0.95), 3) AS p95
FROM {table}
WHERE time >= {from} AND time < {to} AND {filter}
GROUP BY 1 ORDER BY p95 DESC NULLS LAST LIMIT 10
```

`table` shows the rows, `bar` adds a bar behind the first number column that
measures something (not a status code or an id), and `line` draws up to four
number columns along the first time column (without one, along the text
column that tells rows apart best). The panel's menu switches
between the three and its × unpins it; both rewrite that one line of the file.
The dashboard fills in the placeholders before it runs the query, and so does the
[SQL editor](#the-dashboards-range-in-the-editor), with the range and filters the
dashboard has:

| Placeholder | Becomes |
|---|---|
| `{from}`, `{to}` | the range's ends, as `TIMESTAMP '…'` |
| `{filter}` | the dashboard's filters (status, target, client, source…) as a condition on the table's columns; `true` when there are none |
| `{table}` | the table on show (`alb_logs`, `cloudfront_logs`, …) |
| `{bucket}` | the charts' bucket, as `INTERVAL n SECOND`: `time_bucket({bucket}, time)` lines up with them |

The dashboard runs the first 12 pinned queries by name, three at a time.
Each one shows up to 500 rows and has 30 seconds to finish. **Edit** opens the
saved query; **SQL** opens it as it ran, with the placeholders
filled in. Pinned panels are in the incident report too. Because the
dashboard runs them on its own, often from files someone else wrote, a
pinned query must be a single `SELECT` (`WITH`, `FROM …` and `VALUES` are
fine). Anything else (`DROP`, `COPY … TO`, a second statement) shows as an
error and doesn't run. With the queries folder kept in git, the team shares
its panels the same way it shares its queries.

Names are letters, digits, spaces and `_ - .`, up to 64, starting with a
letter or digit, so a name is always one file in that folder and never a
path. Files are written as `0600` in a `0700` folder, by writing a new file
and renaming it over the old one, so a save is never half done. Links and
anything else that isn't a plain file are left alone. As `ssh` does with
its keys, a folder or a query file that someone else owns, or that other
users can change, is refused: a query someone else put there would run as
you. (Group write is fine when the group is your own.) For a team's
queries, keep your own copy, such as a git checkout.

**Aa**, at the foot of the list on the left, sets the text size for the whole UI
(90% to 150%; `Ctrl/⌘+Alt+=` and `Ctrl/⌘+Alt+−` step it, `Ctrl/⌘+Alt+0` resets
it). The button beside it picks light, dark, or whichever your system has. The
browser remembers both.

The server listens on `127.0.0.1` only, and every query needs a random
token made on each run (or kept from run to run, with
[`--keep-token`](#keeping-the-link-across-restarts)). The token is in the link local-athena prints and
opens (`http://localhost:8642/#token=…`), never in the page itself, so other
users of the machine, or anything else that can reach the port, can load the
page but not query. The page keeps the token for this browser and takes it
out of the address bar; a page opened without it says to open the printed
link. On macOS and Linux the browser is opened through a file only you can
read, so the token never appears in a command line that `ps` shows.

The server also checks the `Host` header, so other websites can't reach it
through DNS rebinding. That check stays on with `--host 0.0.0.0` too:
besides `localhost` it accepts IP addresses and the machine's hostname, plus
any names you give with `--allow-host`. Beyond this machine the traffic is
plain HTTP, so anyone who can watch it can take the token.

SQL from the web UI runs fenced in: it can read only the logs being served,
cannot read or write other files, install or load DuckDB extensions, or
change settings. It can still write inside the logs folder (with `COPY …
TO`). SQL typed in [the terminal](#the-terminal) runs without the fence,
except that DuckDB's community extensions are off everywhere. The fence goes
by path: a link inside the logs folder that leads out of it can still be
read through SQL, which is one more reason the import leaves such links out.

Values from the logs are shown as they are, except for characters that
change how the text around them is shown rather than showing themselves:
bidi overrides (which can make `exe.jpg` read `gpj.exe`), line separators
and other controls appear as `\u202e`-style escapes in the grid, the panels,
the trace view and the reports.

### Keeping the link across restarts

The token is new each run, so after a restart a page left open, or a
refresh, says to open the new link. With `--keep-token`, local-athena keeps
the token in the cache folder (`ui.token`, readable by you alone: one that
others can read or change is refused) and uses it again on every run, so a
bookmarked link, a page left open and a refresh all keep working:

```bash
local-athena ./logs --keep-token
export LOCAL_ATHENA_KEEP_TOKEN=true   # every run, from your shell profile
```

`local-athena token reset` makes a new token, and the old link stops working
in every tab that holds it. A local-athena running with `--keep-token` takes
the new one within a few seconds and prints its link. If the file becomes
readable by others while it runs, it stops taking the kept token and prints
a link of the run's own instead.

The trade-off: without `--keep-token`, a restart cuts off any copy of the
link that got out; with it, a copy works until you reset it. Either way the
token works only on this machine's own address, never on the team address,
and teammates' links stay the same from run to run. A page keeps working
only at the same address: if port 8642 is taken and local-athena moves to
8643, open the link it prints.

When the page can't reach local-athena (it stopped or is restarting, or the
network in between is down), a bar at the bottom says so and tries again:
every few seconds at first, then every 30 seconds, with **Try now** to try
at once. When local-athena answers, the bar says so and the page catches
up: the figures, the tables and the dashboard or trace on show. A query
that was cut off says so; run it again. If local-athena answers but no
longer takes the page's link (it restarted without `--keep-token`, or the
link was reset or revoked), the page says which link to open. A refresh
while local-athena is down shows the browser's own error page; refresh
again once it is back.

### Asking Claude for a query

With `--ask`, the SQL view has a box above the tabs. Type a question in plain
English, such as "which paths got the most 5xx in the last hour?", and Claude
writes a DuckDB query for it. The query goes in the editor, under the
question and Claude's explanation as `--` comments. **Nothing runs until you
press Run**, so read it first. A query that isn't a plain read (`DROP`,
`COPY … TO`) or that holds more than one statement comes with a warning,
and the web UI's fence still applies when it runs.

```bash
ant auth login        # or set ANTHROPIC_API_KEY
local-athena ./logs --ask
```

**What is sent** to the Anthropic API: your question, the name of the table
on the dashboard, and every table's name, column names, types and
descriptions, plus the names of the extra SQL functions. **Never** a row of
the logs, the logs' path or the page's token. The question goes as you typed
it, so leave secrets out of it.

- **Credentials:** what `ant auth login` saved (a sign-in to the Claude
  Console, with no key to make) or `ANTHROPIC_API_KEY`. local-athena warns at
  start when it finds neither. `ANTHROPIC_BASE_URL` sends questions to
  another endpoint, such as your gateway; the start-up message names it, and
  warns when it is plain HTTP on another machine.
- **Which model:** the start-up message and the note under the box name it.
  The request turns on the API's server-side fallback: if the model declines
  a question, another model answers, and the note names that one.
- **Limits:** one question at a time, 60 an hour per run, and up to two
  minutes each (**Cancel** stops one). An answer that isn't in the form
  asked for, a query over 20,000 characters, or a query holding hidden
  characters (bidi marks, controls) is refused.
- **Cost:** questions are billed to your Anthropic account. The note under
  the box shows the tokens each one used. Most are the schema, which the API
  caches between questions.

`--ask` is for the web UI: `check`, `export`, `-e` and `--repl` refuse it.

### Team mode

`--team` serves the same web UI to a few people on your network, each with a
link of their own (or signing in with [single sign-on](#single-sign-on)) and
only the rights you give them. Your own page stays on
`127.0.0.1` as before. The team gets a second address, served over HTTPS
only, and every request there is written to an access log.

```bash
local-athena team add "Alice Ng"               # prints Alice's link, once
local-athena team add Bob --can view           # Bob can look but not run SQL
local-athena ./logs --team :8643               # every address of this computer, port 8643
```

At start, local-athena prints the team address and the certificate's
SHA-256 fingerprint. Unless you give `--team-cert` and `--team-key` (from
your own CA or `mkcert`, say), it makes a self-signed certificate. It keeps
that certificate in the team folder, for this computer's names and
addresses, valid for 397 days, and makes a new one a month before it runs
out. Browsers warn about a self-signed certificate. **Have teammates check
that the fingerprint their browser shows is the one printed** before they go
on: that check is what keeps someone else on the network from standing in
for you. A new certificate (the first run, a new address, or the old one
running out) has a new fingerprint, which the start-up message points out.

**Another address.** When teammates reach it at something other than this
computer's own address (a DNS name, a proxy in front, a container), say so with
`--team-url https://athena.example.com:8643/`. Their links, [alerts'
links](#a-link-to-the-dashboard) and single sign-on then use it, the team
address answers to its name, and the self-signed certificate is made for it.
[Docker Compose](#team-mode-with-docker-compose) has it as `TEAM_URL`.

**Links.** `team add NAME` makes a person's link,
`https://THIS-COMPUTER:8643/#token=…`, and shows it once. Send it to them
privately: it is how local-athena knows who they are. Only a SHA-256 hash
of it is kept, so a lost link can't be shown again: make a new one with
`team link NAME`, and the old one stops working. The **Team** button, at
the foot of the list on the left, does the same from the page: add people,
change their rights, make a new link, revoke one, and read the access log.
Changes reach a running local-athena at once, and a revoked link stops working
at its next request.

```bash
local-athena team list                         # who, their rights, when last seen
local-athena team rights Bob --can sql,notes
local-athena team link "Alice Ng"              # a new link; the old one stops working
local-athena team revoke Bob
local-athena team log --who Bob -n 100         # Bob's newest requests
```

**Rights.** Everyone on the team sees the dashboards, the boards, traces,
copy as curl, redacted copies, the saved queries and the
[reports kept with alerts](#a-report-with-each-alert). `--can` adds some of
these (`all`, the default, is the four; `view` is none):

- **sql**: run their own SQL in the SQL view, and download the results.
  It runs read-only, under the same fence as yours (no files but the logs,
  no network, no settings), and tighter still: one `SELECT` (`WITH`, `FROM …`
  and `VALUES` are fine), using only the table functions that read
  (`read_csv`, `read_json`, `read_parquet`, `glob`, `range`, `unnest`,
  `json_each`, the `duckdb_tables()` family and the like). Functions that
  write, take a checkpoint, run other SQL (`query()`), read settings
  (`current_setting`) or stall the server (`sleep_ms`) are refused, with a
  message that says so. Each person can have two queries running at once,
  each for up to 10 minutes, and they can stop only their own.
- **notes**: add timeline notes to the charts, and change or delete their
  own. Notes show who wrote them.
- **queries**: save [queries](#saved-queries) that everyone on this
  local-athena sees, and change or delete their own. They can't change or
  delete yours or anyone else's. Their queries pass the read-only check when
  saved.
- **whois**: [look up](#who-holds-an-address-whois) who holds a client's
  address, which sends the address to its internet registry; and with an
  [AbuseIPDB](#abuseipdb) key what is reported of it, which sends it there.
  Lookups by everyone share the limit of 20 a minute for each. They can also
  write an [abuse report](#reporting-a-client-to-its-network) on it, to send
  from their own mail program, and see the reports sent. They can't publish one
  on AbuseIPDB.

Someone added before a right existed keeps the rights they had, so people
added before `whois` don't have it: `team rights NAME --can all` gives it.

Some things are yours alone: reloading the logs, sending an abuse report, deleting a kept report, the [Ask box](#asking-claude-for-a-query),
the team list and its log, and [`/metrics`](#prometheus-metrics). Your own
link works only on `127.0.0.1`, and teammates' links only on the team
address, so a link that leaks from one can't be used on the other.

[Alerts](#a-link-to-the-dashboard) sent with `--notify` link to the team
address, at the moment, table and route they are about, and to the
[report](#a-report-with-each-alert) kept of each.

**The access log** is `access.log` in the team folder, one JSON line per
request: the time, who, their IP address, the request, its status and how
long it took, with the SQL a query ran (cut at 4 KB). The page's own
progress and status polls are left out. It moves to `access.log.1` at
10 MB. Wrong or missing links are logged too, and an address that sends 20
in a minute is held off for the rest of that minute.
`local-athena team log` prints it. With [`--encrypt-cache`](#encrypting-the-cache)
it is encrypted, line by line, in `access.sealed.log`, and so is the team list. Give
every `team` command the same `--encrypt-cache` then. Without the key they stop with an
error, and so does `--team`.

**The team folder** (`--team-dir`, by default `local-athena/team` in your
config folder) holds the list, the log and the self-signed certificate, as
`0600` files in a `0700` folder, and is refused if others can change it, as
[saved queries](#saved-queries) are. It must be outside the logs being
served, so SQL can't read it. Teammates see the names of the logs' folders,
as the `source_file` column holds each row's path.

The team address checks the `Host` header as your own page does (this
computer's names and addresses, plus `--allow-host`), and refuses plain
HTTP. `--team 127.0.0.1:8643` keeps it on this computer, to try it out.
`--team` is for the web UI: `check`, `export`, `-e` and `--repl` refuse it.

#### Single sign-on

With `--sso-issuer`, teammates sign in with your identity provider instead of
using links. That can be Okta, Microsoft Entra ID, Google or any other OpenID
Connect provider. The team list still decides who gets in: give someone an
email address, and they sign in as that address.

```bash
local-athena team add "Alice Ng" --email alice@example.com --can sql
local-athena team email Bob bob@example.com    # Bob's link stops working; he signs in instead
SSO_SECRET=… local-athena ./logs --team :8643 \
  --sso-issuer https://example.okta.com \
  --sso-client-id 0oa1b2c3d4e5 --sso-client-secret env:SSO_SECRET \
  --team-url https://athena.example.com:8643/
```

At start, local-athena prints the redirect URI to register with the provider.
It is the team address it prints, which `--team-url` sets, followed by
`sso/callback` (`--sso-url` gives sign-ins another address). Register
local-athena with the provider as a web app (the authorization code flow) with
that redirect URI and the `openid`, `email` and `profile` scopes. local-athena
asks the provider for its settings and keys at the first sign-in, and again
after a failure, so it starts even when the provider can't be reached.

How a sign-in is checked:

- The browser goes to the provider with PKCE (S256), a nonce, and a state
  held in a cookie that only this browser has. The cookie is `HttpOnly`,
  `Secure`, `SameSite=Lax`, for `/sso/` only, and lasts ten minutes. A
  sign-in is refused if it finishes in another browser, finishes a second
  time, or takes longer than that.
- local-athena exchanges the code with the provider itself, then checks the
  ID token. The token must:
  - be signed by one of the provider's keys (RSA, ECDSA or Ed25519, never
    `none` or a shared secret);
  - come from the issuer;
  - be for this client (with more than one audience, issued to it: `azp`);
  - not have expired;
  - carry this sign-in's nonce.
- The token must give an email address and say it is verified, in
  `email_verified` or the claim `--sso-verified-claim` names. The address
  must belong to someone on the team list who isn't revoked.
- The first account that signs in as an address (the issuer and its `sub`)
  is the only one that can from then on. If the address passes to someone
  else, such as a renamed or reused mailbox, their sign-in is refused until
  you set the address again with `team email`.

A sign-in lasts twelve hours, or until local-athena stops. Sign-ins are kept
in memory, as hashes. Each request checks the team list again, so revoking
someone, or changing their address or rights, takes effect at their next
request. **Sign out**, at the foot of the list on the left, ends a sign-in. The
access log gets every sign-in and every refusal, with its reason. Refusals count toward
holding an address off, as bad links do.

People with no address keep using links, so you can move the team over one
person at a time. `team email NAME none` gives someone a link again, and
the Team dialog does the same as these commands. Your own page on
`127.0.0.1` is unchanged: single sign-on is for the team address only.

**The client secret** comes from `env:NAME` or a file, never the command
line itself, which `ps` would show. A file that every user can change is
refused. Leave `--sso-client-secret` out for a provider that registers
local-athena as a public client with PKCE alone.

**Providers:**

- **Okta**: create an OIDC web application. The issuer is your Okta domain,
  `https://example.okta.com` (the org authorization server), or a custom
  authorization server, such as `https://example.okta.com/oauth2/default`.
  It must match the issuer in the tokens exactly.
- **Microsoft Entra ID**: register an app with a Web redirect URI. The
  issuer is your tenant's, `https://login.microsoftonline.com/TENANT-ID/v2.0`.
  The multi-tenant `common` and `organizations` endpoints aren't supported,
  as any tenant could sign in through them. Entra's ID tokens don't carry
  `email_verified`. Under Token configuration, add the optional claims
  `email` and `xms_edov`, and run with `--sso-verified-claim xms_edov`.
  `xms_edov` says whether the email domain's owner has been verified, and
  comes only with `email`.
- **Google**: create an OAuth client ID of type Web application. The issuer
  is `https://accounts.google.com`. Google takes only https redirect URIs on
  a host name, not an IP address (localhost aside). So give the team address
  a DNS name, with `--team-url https://athena.example.com:8643/`. The team
  address then answers to that name, and its self-signed certificate
  covers it.

## The terminal

```bash
local-athena ./logs --repl                     # interactive prompt
local-athena ./logs -e "SELECT count(*) FROM alb_logs"
local-athena ./logs -e "SELECT * FROM alb_logs WHERE elb_status_code >= 500" --format csv > errors.csv
local-athena ./logs --repl < report.sql        # run a script
```

Statements end with `;`. Ctrl+C cancels a running query. Tab completes
table, column and function names. Dot commands:

| Command | Does |
|---|---|
| `.tables`, `.schema [table]` | list tables / columns with descriptions |
| `.samples`, `.sample N` | list / run the sample queries |
| `.saved`, `.run NAME`, `.save NAME` | list / run [saved queries](#saved-queries), save the last query (`.save!` replaces) |
| `.mode table\|csv\|tsv\|json\|jsonl\|line` | output format |
| `.limit N` | most rows shown (0 = all) |
| `.output FILE` | write results to a file (`.output` alone to go back) |
| `.timer on` | show query times |
| `.cost on` | show what each query would cost on Athena (see [What it would cost on Athena](#what-it-would-cost-on-athena)) |
| `.reload` | import new log files |

## The tables

Each kind of log gets its own table, one row per log line, named and laid out
like the table in AWS's Athena guide for it, so queries written for Athena
mostly run unchanged:

| Logs | Table | Notes |
|---|---|---|
| Application Load Balancer | `alb_logs` | columns below; text or Parquet |
| Application Load Balancer connection logs | `alb_connection_logs` | a row per connection: `client_ip`, `listener_port`, `tls_protocol`, `tls_cipher`, `tls_handshake_latency` (seconds), the mutual-TLS client certificate's `leaf_client_cert_subject`, `…_serial_number` and validity (`…_not_before`, `…_not_after`), `tls_verify_status` and `tls_verify_error`, and `conn_trace_id`, which `alb_logs` has too (see [below](#alb-connection-logs)) |
| Application Load Balancer health check logs | `alb_health_check_logs` | a row per check: `target_addr` (and `target_ip`, `target_port`), `target_group_id`, `status` (`PASS`, `FAIL`), `status_code` (what the target answered), `reason_code` (why it failed), `latency` (seconds), `ip_address` (the load balancer node's) (see [below](#alb-health-check-logs)) |
| Network Load Balancer (TLS listeners) | `nlb_logs` | `tls_handshake_time_ms`, `tls_protocol_version`, `alpn_*`, … |
| Classic Load Balancer | `elb_logs` | `elb_name`, `request_ip`, `backend_ip`, `elb_response_code`, … |
| CloudFront standard logs | `cloudfront_logs` | the `#Fields:` header decides the columns, so logs v1 and v2 (with fields picked and reordered) both read; `date`, `location`, `request_ip`, `status`, `uri`, `time_taken`, `x_edge_result_type`, … |
| CloudFront real-time logs | `cloudfront_realtime_logs` | as Firehose writes them to S3 from the logs' Kinesis stream; the same columns as `cloudfront_logs` (and the same dashboard), plus `cache_behavior_path_pattern`, `origin_fbl` and `origin_lbl` (seconds to the origin's first and last byte), `c_country`, `asn`, the CMCD fields, … (see [below](#cloudfront-real-time-logs)) |
| S3 server access logs | `s3_access_logs` | `bucket_name`, `operation`, `key`, `httpstatus`, `errorcode`, `totaltime` (ms), … |
| Nginx and Apache access logs | `web_logs` | the same columns whatever the layout, `NULL` where it doesn't log that: `client_ip`, `method`, `url`, `path`, `query`, `status`, `bytes_sent`, `referrer`, `user_agent`, `request_time` and `upstream_time` (seconds), `upstream_addr`, `upstream_status`, `host`, `request_id`, and `fields` for the rest (see [below](#web-server-and-api-gateway-logs)) |
| HAProxy | `haproxy_logs` | `option httplog` and `httpslog` lines, from syslog or standard output: the web table's columns (`client_ip`, `method`, `url`, `path`, `status`, `bytes_sent`, `request_time`, `upstream_time`, `upstream_addr`, `upstream_status`, `host`, `ssl_protocol`, …) and HAProxy's own: `frontend`, `backend`, `server`, the timers (`time_queue_ms`, `time_connect_ms`, …), `termination_state`, the connection counts and queues, and the captured headers (see [below](#haproxy-envoy-traefik-and-cloudflare-logs)) |
| Envoy and Istio access logs | `envoy_logs` | Envoy's default line, Istio's, or JSON with Istio's names: the web table's columns and `response_flags`, `response_code_details`, `upstream_cluster`, `route_name`, `sni`, the addresses, and for JSON the whole entry as `record` |
| Traefik access logs | `traefik_logs` | the common format or JSON: the web table's columns and `router`, `service`, `service_url`, `entrypoint`, `retries`, `request_count`, and for JSON the whole entry as `record` |
| Cloudflare HTTP requests (Logpush) | `cloudflare_logs` | a JSON object a line, whatever fields the job picked: the web table's columns and `request_id` (the Ray ID), `colo`, `cache_status`, `security_action`, `security_rule_id`, `bot_score`, `ja4fingerprint`, `country`, `asn`, `zone`, …, and the whole entry as `record` |
| API Gateway access logs | `apigw_logs` | JSON, by the field names AWS's examples use: `request_id`, `client_ip`, `method`, `path`, `route`, `status`, `response_latency_ms`, `integration_latency_ms`, `integration_status`, `error_message`, `domain_name`, `stage`, …, and the whole entry as `record` (`record->>'yourField'`) |
| VPC Lattice access logs | `vpc_lattice_logs` | JSON, an entry a request: the web table's columns and `service_id`, `service_network_id`, `target_group_id`, `source_vpc_id`, `destination_vpc_id`, `resolved_user` (who called), `auth_denied_reason`, `failure_reason`, …, and the whole entry as `record` (see [below](#vpc-lattice-and-transit-gateway-logs)) |
| VPC Lattice resource access logs | `vpc_lattice_resource_logs` | JSON, an entry a connection: `client_ip`, `source_vpc_id`, `resource_configuration_id`, `resource_ip`, `resource_port`, `gateway_ip`, `vpc_endpoint_id`, `service_network_id`, …, and the whole entry as `record` (see [below](#vpc-lattice-and-transit-gateway-logs)) |
| VPC Flow Logs | `vpc_flow_logs` | the default format or a custom one (read from the header line); `srcaddr`, `dstaddr`, `dstport`, `protocol`, `action`, the [tags and next hops](#tags-and-next-hops-in-vpc-flow-logs) of version 11 and the [Kubernetes pods](#kubernetes-pods-in-vpc-flow-logs) of version 12, plus `protocol_name`, `end_time`, and `fields` for any field without a column |
| Transit Gateway flow logs | `tgw_flow_logs` | the default format or a custom one (read from the header line); `tgw_id`, `tgw_attachment_id`, `tgw_src_vpc_id`, `tgw_dst_vpc_id`, `srcaddr`, `dstaddr`, `dstport`, `flow_direction`, the `packets_lost_…` counts, plus `packets_lost` (all of them), `loss_reason`, `protocol_name`, `end_time`, and `fields` for any field AWS added since (see [below](#vpc-lattice-and-transit-gateway-logs)) |
| AWS WAF | `waf_logs` | the JSON fields, `httprequest` as a struct (`httprequest.clientip`), plus shortcuts `client_ip`, `country`, `host`, `uri`, `user_agent` |
| AWS Network Firewall | `network_firewall_logs` | alert, flow and TLS logs in one table, `log_type` telling them apart; `firewall_name`, `event_timestamp`, and `event` as a struct as in Athena's `anf_logs` (`event.alert.signature`, `event.netflow.bytes`), plus shortcuts `src_ip`, `dest_ip`, `dest_port`, `proto`, `app_proto`, `action` (`allowed`, `blocked`), `signature_id`, `signature`, `sni`, `packets`, `bytes`, and the whole event as JSON in `event_json` |
| Route 53 Resolver query logs | `resolver_query_logs` | Athena's `r53_rlogs` columns: `query_name`, `query_type`, `rcode`, `answers` (`answers[1].rdata`), `srcaddr`, `srcids` as a struct (`srcids.instance`), the DNS Firewall's `firewall_rule_action`, …, plus shortcuts `domain` (lower case, no trailing dot), `instance` and `answer_count` |
| CloudWatch Logs events | `cloudwatch_logs` | what a [`cloudwatch:`](#straight-from-cloudwatch-logs) source pulls from groups of no other kind (Lambda, ECS, your own apps): a row per event, `time`, `ingestion_time`, `log_group`, `log_stream`, `event_id` and `message`, and from the message `fields` (when it is JSON), `level`, `kind` (`error`, `warning` or `other`), `request_id`, and [who it is about](#users-in-log-lines): `login`, `username`, `client_ip` and `browser`; for Lambda, `function_name`, `platform_event` and the REPORT line's `duration_ms`, `billed_duration_ms`, `memory_size_mb`, `max_memory_used_mb` and `init_duration_ms` (see [below](#cloudwatch-logs-events)) |
| AWS CloudTrail | `cloudtrail_logs` | one row per event in each file's `Records`: `eventtime`, `eventsource`, `eventname`, `useridentity` as a struct (`useridentity.arn`), `requestparameters` and `responseelements` as JSON (`requestparameters->>'groupId'`), `errorcode`, `readonly`, `resources`, plus shortcuts `service` (`ec2`, `iam`, …) and `actor` (the user, role and session, or service); digest files are skipped |
| Amazon GuardDuty findings | `guardduty_findings` | a row each time a finding was written: `id`, `type`, `severity`, `title`, `description`, and `resource` and `service` as JSON, plus what most of them have in columns: `severity_level`, `first_seen`, `last_seen`, `events` (how often), `resource_type`, `resource_id`, `actor` (whose keys), `remote_ip`, `remote_ips` (all of them), `remote_country`, `remote_org`, `local_ip`, `local_port`, `domain`, `api`, `object_key`, `threat_lists`, `archived`, `sample` (see [below](#amazon-guardduty-findings)) |
| AWS Security Hub findings | `securityhub_findings` | a row each time a finding was written, in either of its formats (ASFF and OCSF): `id`, `product` (what found it), `kind` (`threat`, `sensitive data`, `exposure`, `vulnerability`, `posture`), `type`, `title`, `description`, `severity`, `severity_level`, `status`, `archived` (it needs nothing more), `first_seen`, `last_seen`, `resource_type`, `resource_id`, `control`, `compliance`, `object_key`, `data_types`, `data_count`, `public_object`, `cves`, `package`, `fix_available`, `exploit_available`, `actor`, `remote_ip`, `remote_ips`, `guardduty_id`, `remediation`, and the whole of it as `finding` (see [below](#aws-security-hub-findings)) |

Every table also has `time` (a UTC `TIMESTAMP`) and `day` (a `DATE`, so you
can filter on it the way you would on an Athena partition), and
`source_file` (and, through the `log_source(source_file)` function, the
short name of [the source](#several-sources-at-once) it came from). The
tables sidebar in the UI and `.schema` in the terminal describe every
column.

The kind of each file is worked out from its name where AWS's naming is clear
(`…_elasticloadbalancing_…_app.…` for ALB, `conn_log_…` for its connection
logs, `E2ABCDEF.2026-12-01-10.abc123.gz`
for CloudFront, and so on) and otherwise from its first lines. Files that
look like none of them are left out with a note. `--log-format` reads every
file as one kind instead, for logs you renamed or exported yourself:

```bash
local-athena ./exports --log-format cloudfront
```

(It's `--log-format` because `--format` is the terminal's output format.)
With a single kind of log, `--table` renames its table. The names it takes
are `alb`, `alb-conn` (ALB connection logs), `alb-health` (ALB health check logs), `nlb`, `elb`, `cloudfront`, `cloudfront-realtime`, `s3`, `web`,
`apigw`, `lattice` (VPC Lattice), `lattice-resource` (its resource
configurations), `haproxy`, `envoy` (or `istio`), `traefik`,
`cloudflare` (or `logpush`), `vpc`, `tgw` (Transit Gateway), `waf`, `netfw` (Network Firewall), `resolver` (Route 53
Resolver), `cloudtrail`, `guardduty` and `securityhub`.

### CloudFront real-time logs

Real-time logs go to a Kinesis data stream; with Amazon Data Firehose
writing that stream to S3, point local-athena at the bucket like any other
logs. Each line holds only the fields the real-time log configuration takes,
always in AWS's order, and no header says which. Name them with
`--cloudfront-realtime-fields`, copied from what
`aws cloudfront get-realtime-log-config --name …` lists:

```bash
local-athena s3://my-bucket/cf-realtime/ \
  --cloudfront-realtime-fields timestamp,c-ip,time-to-first-byte,sc-status,sc-bytes,cs-method,cs-uri-stem,x-edge-location,time-taken,x-edge-result-type,cs-user-agent
```

Without it, a line must hold all 43 fields AWS first offered. Lines with
another number of fields go to `cloudfront_realtime_logs_unparsed`, and the
load says so. A field AWS added after these that local-athena doesn't know
yet gets a column of its own, named after it (`r-host` is `r_host`). A
configuration without `timestamp` is refused, since no row would have a time.

### ALB connection logs

With connection logging on, an Application Load Balancer writes a line for
each connection a client opens, under a prefix of its own, in files named
like the access logs with `conn_log_` in front. They show what the access
logs can't: the TLS handshakes that failed, so never got as far as a
request, how long each handshake took, and with mutual TLS, the client's
certificate and why it was turned away. `elb` comes from the file's name, as
`alb_logs.elb` has it, and `conn_trace_id` joins a connection to the
requests that came on it:

```sql
SELECT a.request_url, a.elb_status_code, c.tls_protocol, c.tls_handshake_latency
FROM alb_logs a JOIN alb_connection_logs c USING (conn_trace_id)
LIMIT 20;

-- Why clients were turned away, and who
SELECT tls_verify_error, client_ip, leaf_client_cert_subject, count(*) AS connections
FROM alb_connection_logs
WHERE tls_verify_status LIKE 'Failed%'
GROUP BY ALL ORDER BY connections DESC;
```

The samples also chart TLS versions, slow handshakes per listener, clients
still on TLS 1.0 and 1.1, and client certificates by how soon they expire.
Pick `alb_connection_logs` on the dashboard for a
[board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs) of the
same, and watch it with rules such as `alb-conn failed>5%` or
`alb-conn anomaly` ([Alerts](#alerts)).

### ALB health check logs

With health check logging on (AWS added it in November 2025), an Application
Load Balancer writes a line for each check it makes of each target, under a
prefix of its own, in files named like the access logs with
`health_check_log_` in front. The access logs show a target failing only
through the requests it fails; these show when each target went down, what
it answered or that it didn't, and when it came back. Each of the load
balancer's nodes checks every target on its own, so a target with two nodes
has twice the checks. `elb` comes from the file's name, as `alb_logs.elb`
has it:

```sql
-- Which targets failed, why, and when
SELECT target_addr, reason_code, status_code, count(*) AS checks, min(time) AS first, max(time) AS last
FROM alb_health_check_logs
WHERE status = 'FAIL'
GROUP BY ALL ORDER BY checks DESC;
```

Pick `alb_health_check_logs` on the dashboard for a
[board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs) of the
outages and the reasons for them. When the ALB's access logs are here too,
the outages are also [marked on its charts](#the-browser-ui), next to the 5xx
errors they caused, and [explaining a spike](#explain-a-spike) says which
targets were failing then and how many of the errors they had. Watch them with rules such as `alb-health failed>10%`
or `alb-health anomaly` ([Alerts](#alerts)).

### Web server and API Gateway logs

Nginx and Apache logs are found by their lines, under names like
`access.log`, `access.log.2.gz`, `access.log-20261219.gz` or Apache's
`access_log`. Without help, local-athena reads the layouts both servers
ship with: `combined` (nginx's default), `common`, and Debian's
`vhost_combined` (`host:port` first). What people add to the end of the line
for timing is read too, where it can't be mistaken for anything else:

- `key=value` pairs: `rt=` or `request_time=` (seconds), `urt=`
  (`$upstream_response_time`, the tries added up), `us=` (upstream status),
  `ua=` (upstream address), `host=`, `request_id=`;
- a decimal number of seconds after the user agent (`… "curl/8" 0.532`),
  as `$request_time` and then `$upstream_response_time`.

A whole number after the user agent is left in `extra`: it might be
Apache's `%D` microseconds, `%T` seconds or `%O` bytes. For anything else,
give your server's own layout with `--web-log-format`, pasted from its
config file, directive and quotes and all:

```bash
local-athena ./nginx-logs --web-log-format "log_format timed '\$remote_addr - \$remote_user [\$time_local] \"\$request\" \$status \$body_bytes_sent \"\$http_referer\" \"\$http_user_agent\" \$request_time \$upstream_response_time \$upstream_addr \$upstream_status';"
local-athena ./apache-logs --web-log-format 'LogFormat "%v %h %l %u %t \"%r\" %>s %b %D \"%{User-Agent}i\"" timed'
```

A long layout is easier kept in a file than quoted for the shell:
`--web-log-format "$(cat layout.conf)"`. The names `combined`, `common`,
`combinedio`, `vhost_combined` and `main` (nginx's sample) work too.
nginx variables (`$remote_addr`, `$time_local`, `$time_iso8601`, `$msec`,
`$request`, `$request_time`, `$upstream_*`, `$ssl_protocol`, `$host`,
`$request_id`, …) and Apache's `%` directives (`%h`, `%t` and
`%{format}t`, `%r`, `%>s`, `%b`, `%D`, `%{ms}T`, `%v`, `%{Header}i`, …) fill
the columns they mean; any others are kept by name in `fields`
(`fields['gzip_ratio']`, `fields['header_x_trace']`). The layout needs a
time. JSON layouts (nginx's `escape=json`) read the same way.

With `$upstream_addr` logged, the dashboard's back-end panels show upstreams
instead of HTTP methods; with `$upstream_status` it tells nginx's own 5xx
from the upstream's, and with both `$request_time` and
`$upstream_response_time`, "Where the time goes" splits the two. A
`$request_id` (or `X-Request-ID`, `%L`) makes requests findable in the
trace view.

API Gateway writes access logs in whatever JSON layout the stage names, so
each column is read from the names AWS's examples use, in camelCase or
snake_case (`requestId`, `ip` or `sourceIp`, `httpMethod`, `routeKey` or
`resourcePath`, `status`, `responseLatency`, `integrationLatency`,
`integrationStatus`, `errorMessage`, …); anything else is in `record`. The
lines can be the entries as Firehose delivers them (straight from API
Gateway, one after another), a CloudWatch Logs export (a time, then the
entry), or CloudWatch Logs subscription records (`DATA_MESSAGE`) from a
Firehose stream. Log `integrationStatus` to tell API Gateway's own errors
(throttling, timeouts, authorizers) from your back end's on the dashboard,
and `integrationRequestId` to
[follow a request into its Lambda function's logs](#following-a-request-into-the-application-logs).

### HAProxy, Envoy, Traefik and Cloudflare logs

Each gets its own table, with the web table's column names wherever a value
means the same (`time`, `client_ip`, `method`, `url`, `path`, `query`,
`status`, `bytes_sent`, `user_agent`, `request_time` and `upstream_time` in
seconds, `upstream_addr`, `upstream_status`, `host`, `request_id`,
`ssl_protocol`, `ssl_cipher`), so the dashboard, the trace view, the client
page and the queries you write carry across, and then that proxy's own
fields. The lines can be as the proxy wrote them, or as a container runtime
keeps them: behind Kubernetes' `2026-12-01T10:00:00Z stdout F ` or inside
Docker's `{"log": "…", "stream": "stdout"}`. All four are found by their
lines, whatever the files are called.

- **HAProxy** (`haproxy_logs`): `option httplog` lines, from a syslog file
  (`… haproxy[812]: 10.0.1.2:33317 [06/Feb/2009:12:14:14.655] …`) or
  `log stdout format raw`, and `option httpslog`'s, whose SNI, TLS version
  and cipher fill `sni`, `ssl_protocol` and `ssl_cipher`. HAProxy writes
  its own local time without an offset; it's read as UTC. A `~` after the
  frontend's name says the client came over TLS (`tls`). The timers give
  "Where the time goes" five parts (receiving the request, the queue,
  connecting, the server, sending), and `termination_state` (`sH--`,
  `SC--`, …) is the dashboard's detail column. HAProxy's own answers (no
  server, a timeout, a refused connection) have no `upstream_status`, so
  the dashboard tells them from your servers'. Captured headers are kept
  in `request_headers` and `response_headers`; a captured Host, User-Agent
  and Referer are found among them by their look. HAProxy's TCP log lines
  aren't requests and are counted as lines that didn't parse.
- **Envoy and Istio** (`envoy_logs`): Envoy's default line, Istio's (with
  `response_code_details`, the cluster, the addresses, SNI and route), or
  JSON with Istio's field names. `client_ip` is the downstream remote
  address. When that address is another hop in your own network (private,
  `100.64.0.0/10`, loopback or link-local, such as an Istio ingress
  gateway's), or isn't logged, `client_ip` is X-Forwarded-For's last entry
  instead: the one that hop added. The other entries came from the client
  and can be anything. `downstream_remote_address` and `x_forwarded_for`
  keep both as logged. `response_flags`
  (`UH`, `UF`, `UT`, `NR`, …) and `response_code_details` say when Envoy
  answered itself. The text lines don't log TLS; JSON with
  `downstream_tls_version` does.
- **Traefik** (`traefik_logs`): the common format (`… "router@docker"
  "http://172.18.0.3:80" 3ms`) or JSON. The common format doesn't log the
  server's own status, so there a request that reached a server is taken to
  have its status unless it's a 502 or 504, taken to be Traefik's; JSON's
  `OriginStatus` says for sure, and JSON also has the host, the TLS version
  (`TLSv1.3`), the server's time and, if you keep headers, the user agent
  and request ID. Only JSON lines count on the TLS panels.
- **Cloudflare** (`cloudflare_logs`): Logpush's `http_requests` dataset, a
  JSON object a line, with whatever fields the job picked; times can be
  RFC 3339 or Unix seconds, milliseconds or nanoseconds. `request_id` is
  the Ray ID. `request_time` is the edge's start to end (or the time to the
  first byte, where the job's times are to the second). Answers from the
  cache, a security rule or Cloudflare's own errors (`521`, `524`, …) have
  no `upstream_status`. The dashboard's targets are Cloudflare's data
  centers (`colo`), and its detail column the security action or cache
  status.

### Tags and next hops in VPC flow logs

Since June 2026 a VPC flow log in a custom format can also say which tags the
instance, Auto Scaling group and network interface of a flow have, and where
its traffic goes next. local-athena reads those fields, version 11's, from the
files' header line like any others:

| Fields | Columns |
|---|---|
| `instance-tag`, `instance-tag-2`, `asg-tag`, `asg-tag-2`, `interface-tag`, `interface-tag-2` | `instance_tag`, …: a tag's value, decoded (AWS writes `order-worker` as `order%2Dworker`) |
| `next-hop-interface-id`, `next-hop-interface-type`, `next-hop-subnet-id`, `next-hop-az-id`, `next-hop-vpc-id` | `next_hop_interface_id`, …: `next_hop_interface_type` is `nat_gateway`, `transit_gateway`, `vpc_endpoint` and so on |
| `interface-type` | `interface_type`: what the interface itself is of |

With them the [VPC board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs)
gains:

- **Traffic by tag**: flows, how many were rejected and bytes for each value.
  Click one to filter everything by it (`#dashboard&tag=web` in a link). The
  log has only the values, so the panel says which field each came from, not
  the tag's key: those are the keys you set on the flow log.
- **Where traffic went next**: each NAT gateway, transit gateway, endpoint or
  other interface that accepted traffic was sent on to, with what crossed into
  another Availability Zone to get there (when the format has `az-id` too),
  and who sent the most. Click one for its sources and destinations in Top
  talkers, or filter by a kind of them in the address: `next_hop=nat_gateway`.
- A **Sent to NAT gateways** figure. It counts flows whose next hop was a NAT
  gateway, so it is what was sent through one. What came back is only in it
  where the log gives that flow a NAT gateway as its next hop too.
- **What the NAT gateways cost**: their hours, the GB they processed, and what
  crossed Availability Zones to get to them, in the
  [cost estimate](#what-the-traffic-cost-on-aws).
- The tag next to each network interface and each of the latest flows, and
  tags and next hops in [Explain](#explain-a-spike).
- Alert rules for a tag: `vpc tag=web rejected>20%`.

A field local-athena has no column for is in `fields` under its own name:
`fields['a-newer-field']`. A flow log that CloudWatch Logs holds has no header
line, so a custom format is only read from files (from S3, say).

### Kubernetes pods in VPC flow logs

Since November 2026 a VPC flow log can also say which Kubernetes pod in Amazon
EKS a flow is of: the one that sent it if it is egress, or got it if it is
ingress. Those are version 12's fields, and local-athena reads them from the
files' header line too:

| Fields | Columns |
|---|---|
| `eks-pod-name`, `eks-pod-namespace`, `eks-pod-uid` | `eks_pod_name`, …: the pod, its namespace and its unique ID |
| `eks-cluster-arn`, `eks-node-name` | `eks_cluster_arn`, `eks_node_name`: the cluster, and the node the pod is on |
| `eks-label-app`, `eks-label-app-kubernetes-io-name` (and `-instance`, `-component`, `-version`, `-managed-by`) | `eks_label_app`, …: those labels of the pod, as `app=checkout` or `app.kubernetes.io/name=checkout` |
| `eks-label-1` to `eks-label-4` | `eks_label_1`, …: up to four of its other labels, as `key=value` |

With them the [VPC board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs)
gains:

- **Kubernetes namespaces**, **Traffic by pod label** and **Kubernetes pods**:
  flows, how many were rejected, and bytes, with what the pods sent
  (`mb_out`, given `flow-direction`) and what crossed to or from another
  Availability Zone (`mb_other_az`, given `az-id` and `next-hop-az-id`). Click
  a row to filter everything by it, or put it in the address:
  `#dashboard&namespace=shop`, `&pod=…`, `&label=app=checkout`,
  `&cluster=prod`.
- A **Pod traffic** figure: the pods' bytes, and their share of what was
  accepted.
- The pod of each of the latest flows, and namespaces, labels and pods in
  [Explain](#explain-a-spike).
- Alert rules for them: `vpc namespace=shop rejected>20%`,
  `vpc cluster=prod label=app=checkout rejected>100/5m`.

A flow between two pods is logged at both, so it is in the rows of both, and in
a total of the two twice. [AWS's documentation](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)
says which traffic the fields are there for:

- The flow log must be of a VPC or a subnet, not of a network interface, and
  have the fields in its format. Pods that ran before the first such flow log
  show once they are restarted.
- The pods must be on EC2 nodes with the Amazon VPC CNI, not on Fargate or
  hybrid nodes, and in a cluster of the flow log's own account.
- Where a node or a proxy puts its own address on the traffic (SNAT, which is
  what the VPC CNI does by default to traffic that leaves the VPC, a
  `NodePort`), the flow has no pod, or another one. So by default what pods
  send to the internet through a NAT gateway isn't in these panels.
- With any of these fields in a flow log, AWS collects the pods' metadata from
  every EKS cluster the account has in that Region, not only from those in the
  VPC.

A [redacted copy](#redacted-copies) keeps the names of pods, namespaces,
clusters and labels. A node's name that says its address
(`ip-10-0-1-23.ec2.internal`) gets that address's label.

### VPC Lattice and Transit Gateway logs

- **VPC Lattice** (`vpc_lattice_logs`): the access logs of services and service
  networks, a JSON object for each request. They are HTTP logs, so they get
  the HTTP dashboard, the trace view, [`5xx` and the other rules](#alerts) and
  [objectives](#objectives-and-error-budgets), with the services in the picker.
  - "Where the time goes" splits each request into sending it on, the target,
    and sending the answer back. `upstream_time` is what is left of `duration`
    without the other two.
  - `auth_denied_reason` says which auth policy turned a request away
    (`Service`, `Network`, `Identity`), and `resolved_user` whose it was. A
    [redacted copy](#redacted-copies) labels the caller.
  - What the services cost is in the [cost estimate](#what-the-traffic-cost-on-aws).
  - A TLS listener passes connections through unread, so theirs have no method,
    path or status. A Lambda function has no address: its target group stands
    for it in the targets.
- **VPC Lattice resources** (`vpc_lattice_resource_logs`): the access logs of
  resource configurations (`VpcLatticeResourceAccessLogs`), such as a database
  shared with other VPCs, a JSON object for each connection. They say who
  connected (`client_ip`, `source_vpc_id`), to what (`resource_configuration_id`,
  `resource_ip`, `resource_port`) and through where (`destination_ip`,
  `vpc_endpoint_id`, `gateway_ip`, `association_id`). AWS doesn't log how long a
  connection lasted, how much it carried or whether it worked, so there is no
  dashboard for them: they are for SQL, with queries to start from in the sidebar,
  and for a client's page.
- **Transit Gateway** (`tgw_flow_logs`): a row for each flow at each attachment,
  with a [board of its own](#the-transit-gateway-board).
  - AWS names these files exactly as it does a VPC's flow logs, so local-athena
    looks into one file of each flow log to tell which it is. Older versions put them
    in `vpc_flow_logs`; they move at the next start.
  - A flow that got through is logged at both attachments. To count its bytes
    once, keep to one side: `WHERE flow_direction IS DISTINCT FROM 'egress'`.
  - A field local-athena has no column for, such as one AWS adds, is in `fields`
    under its own name (`fields['some-field']`), and any `packets-lost-…` one
    among them counts in `packets_lost` and names its own `loss_reason`.

### CloudWatch Logs events

A [`cloudwatch:`](#straight-from-cloudwatch-logs) group whose events are no
kind of log local-athena knows goes to `cloudwatch_logs`, a row per event.
`message` is the event as it was sent; when it is a JSON object (or one
after the time, request ID and level that Lambda's runtimes put first),
`fields` holds it, so `fields->>'user_id'` reads a field. `level` comes from
the JSON (`level`, `severity`, `levelname`, …) or the text (`ERROR`,
`[WARN]`, `level=info`), as `DEBUG`, `INFO`, `WARN`, `ERROR` or `FATAL`.
`kind` is what the dashboard counts by: `error`, `warning` or `other`. It goes by the
level, and where a text has none, by how it starts (a traceback, `panic:`,
`[error]`); a Lambda timeout or crash is an error too.
For a `/aws/lambda/` group, `function_name` is the function, and Lambda's
own lines are picked out: `platform_event` is `START`, `END`, `REPORT` or
`INIT_START`, and a REPORT line's durations and memory go to their columns,
in the text layout and the JSON one alike.

```sql
-- errors per function
SELECT function_name, count(*) AS errors FROM cloudwatch_logs
WHERE level IN ('ERROR', 'FATAL') GROUP BY 1 ORDER BY 2 DESC;

-- the slowest invocations, and their cold starts
SELECT function_name, request_id, duration_ms, init_duration_ms, max_memory_used_mb
FROM cloudwatch_logs WHERE platform_event = 'REPORT' ORDER BY duration_ms DESC LIMIT 20;

-- everything one request logged
SELECT time, level, message FROM cloudwatch_logs
WHERE request_id = '0b4c7a3e-1111-4a7b-9c1d-2e3f4a5b6c7d' ORDER BY time;
```

The dashboard has a [board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs)
for these logs: the most common errors, and how your Lambda functions do.

<a id="users-in-log-lines"></a>Some functions read [who a line is
about](#who-was-at-the-address), and [what it says of a login](#logins-in-your-applications-log).
`cloudwatch_logs` has what they return as columns already (`login`, `username`, `client_ip` and
`browser`), which are quicker; the functions are for other tables and for trying a line of your own:

| Function | Returns |
| --- | --- |
| `log_user(message)` | the user it names, such as `jane` in `User: jane` or `user=jane`; `NULL` for none |
| `log_ip(message)` | the address it gives for them, such as `203.0.113.7` in `IP Address: 203.0.113.7`; `NULL` for none |
| `log_login(message)` | `failed` when it says that a login failed, `worked` when one worked, `active` when it only names a user at work; `NULL` for anything else |
| `log_browser(message)` | the browser or app in the user agent it has, and what that runs on, such as `Chrome on Windows`; `NULL` for none |
| `log_seen(message)` | `log_login`, `log_ip` and `log_user` in one text, `failed`, address and user with `chr(31)` between them, which is quicker than all three; `NULL` when `log_login` is |

Logs imported by a version before these columns are read in again once, at the first start.


```sql
-- who signed in from more than one address
SELECT username AS who, count(DISTINCT client_ip) AS addresses, count(*) AS lines
FROM cloudwatch_logs WHERE client_ip IS NOT NULL AND username IS NOT NULL
GROUP BY 1 HAVING addresses > 1 ORDER BY addresses DESC;

-- failed logins by user and hour
SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, username AS who, count(*) AS failed
FROM cloudwatch_logs WHERE login = 'failed'
GROUP BY 1, 2 ORDER BY failed DESC;

-- requests that failed, and who was last named at their address in the hour before
WITH logins AS (
  SELECT time, client_ip AS ip, username AS who FROM cloudwatch_logs
  WHERE log_group = 'Prod_App_Logs' AND username IS NOT NULL AND client_ip IS NOT NULL
)
SELECT r.time, r.client_ip, r.request_url, r.elb_status_code, l.who
FROM alb_logs r ASOF JOIN logins l ON r.client_ip = l.ip AND r.time >= l.time
WHERE r.elb_status_code >= 500 AND r.time - l.time < INTERVAL 1 HOUR
ORDER BY r.time DESC;
```

They read each line as the query runs, so over many millions of events give a
time range or a log group.

### Amazon GuardDuty findings

[Amazon GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
watches an AWS account for break-ins: an access key used by someone else, a server
that calls a control server, a file with malware in a bucket. Your logs say what an
address did *here*; a finding says what AWS saw it do. With both in one place, each
answers the other's question.

**Get them.** GuardDuty has to be on already, which AWS charges for; local-athena
turns nothing on and doesn't call GuardDuty. Either:

- **From S3.** In the GuardDuty console, under *Settings*, *Findings export
  options*, choose a bucket and a KMS key
  ([AWS's steps](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_exportfindings.html)).
  A new finding is there within about 5 minutes; updates of one come every 6 hours
  unless you choose 15 minutes or an hour. It is a setting of each region, and an
  administrator account exports its member accounts' findings too. Then give
  local-athena the folder:

  ```bash
  local-athena s3://my-findings/AWSLogs/123456789012/GuardDuty/ s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/ --follow --alert 'guardduty findings'
  ```

  The files are encrypted with that key, so whoever runs local-athena needs
  `kms:Decrypt` on it, besides `s3:GetObject` and `s3:ListBucket`. Without it S3
  answers *access denied* although the bucket's own permissions are right.
  `--since` goes by the date in a file's folders: files without one are all read.
- **From a log group.** An EventBridge rule for the source `aws.guardduty` can send
  each finding to a CloudWatch Logs log group; read it with
  `cloudwatch:/aws/events/guardduty` or whatever you called it.

**What it does with them.**

- `guardduty_findings` has a [board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs),
  [alert rules](#alerts), its part of the [daily digest](#daily-digest), and
  incident reports like the others.
- **The [client page](#everything-about-one-client)** of an address opens with what
  GuardDuty found with it.
- **Suspicious clients** has a client that a finding of the 30 days before names as
  the one at the other end: *in a GuardDuty finding:
  UnauthorizedAccess:EC2/SSHBruteForce (low, Dec 15) and 2 more*. That is a lead:
  the address may have changed hands since, and many people can be behind one. An
  address that a server of *yours* scanned isn't blamed for it, unless it is on one
  of GuardDuty's threat lists; samples and findings marked archived or
  [closed](#closing-a-finding) don't count.
- The `suspects` alert tells of one of medium severity or above.

GuardDuty writes a finding again as it sees more of the same, with the same `id` and
a higher `events`. So count findings, not rows:

```sql
SELECT severity_level, type, title, resource_id, actor, remote_ip, events, last_seen
FROM guardduty_findings
QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1
ORDER BY severity DESC, last_seen DESC;
```

- `time` is when the finding was written; `first_seen` and `last_seen`, when it
  happened.
- **Archiving a finding** in the console doesn't change it here: AWS exports no
  archived findings, so the files keep it as it was before. `archived` is true only
  for one that came through EventBridge after it was archived. [Close it
  here](#closing-a-finding) as well.
- AWS's levels are critical from 9, high from 7, medium from 4 and low from 1.
- What only some kinds of finding have is in `resource` and `service`:
  `service->>'$.additionalInfo.value'`.
- A finding can name a file someone uploaded (`object_key`, and in the title).
  [What you hide](#hidden-paths) is hidden there too, addresses included, and a
  [redacted copy](#redacted-copies) has neither the title nor the details.

### AWS Security Hub findings

[AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub-v2.html)
gathers what AWS's other security tools find, and adds checks of its own: GuardDuty's
threats, the files Amazon Macie found personal data in, Amazon Inspector's known
vulnerabilities, and whether buckets, users and networks are set up as they should
be. Your logs can't say that a bucket has a list of patients in it; Macie can.

There are two of them, each with its own format, and local-athena reads both:
**Security Hub** writes OCSF, and **Security Hub CSPM**, the older one, ASFF. As with
GuardDuty, they have to be on already, which AWS charges for; local-athena turns nothing
on and doesn't call them.

**Get them.** Any of these will do:

- **By hand**, for a first look. With the AWS CLI, from Security Hub CSPM:

  ```bash
  aws securityhub get-findings --filters '{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' > ./logs/securityhub.json
  ```

  Or in the new Security Hub's console, export the findings to S3
  ([AWS's steps](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-v2-findings-export.html)),
  and choose **JSON (OCSF)**: local-athena doesn't read the CSV. The export is encrypted
  with a KMS key, so whoever runs local-athena needs `kms:Decrypt` on it.
- **As they come, to a log group.** An EventBridge rule for the source
  `aws.securityhub` sends each finding to a CloudWatch Logs log group; read it with
  `cloudwatch:/aws/events/securityhub` or whatever you called it. This is the event
  pattern, for whichever of the two you have:

  ```json
  {"source": ["aws.securityhub"], "detail-type": ["Findings Imported V2", "Security Hub Findings - Imported"]}
  ```

- **As they come, to S3.** The same rule with an Amazon Data Firehose stream as its
  target, which writes to a bucket. Give local-athena the folder:

  ```bash
  local-athena s3://my-findings/securityhub/ s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/ --follow --alert 'securityhub findings'
  ```

**Macie has to be told to.** It doesn't send Security Hub what it finds in your files
unless you say so: in the Macie console, under *Settings*, *Publication of findings*, tick
**Publish sensitive data findings to Security Hub CSPM**
([AWS's page](https://docs.aws.amazon.com/macie/latest/user/findings-publish-frequency.html)).
Until then Security Hub has only what Macie says about the buckets themselves, and what
Macie found before isn't sent afterwards. And Macie finds something only where a job of
yours, or its automated discovery, looks.

**What it does with them.**

- `securityhub_findings` has a [board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs),
  [alert rules](#alerts), its part of the [daily digest](#daily-digest), and incident
  reports like the others.
- The [client page](#everything-about-one-client) and **Suspicious clients** use the
  addresses in its threats as they do [GuardDuty's](#amazon-guardduty-findings).
- With GuardDuty's own findings among the logs as well, one that both have counts
  once: alerts, the digest, the client page and suspicious clients take it from
  GuardDuty. `guardduty_id` is its `id` in `guardduty_findings`.

```sql
-- The files with sensitive data in them, those anyone can read first.
SELECT resource_id AS bucket, object_key, data_types, data_count, public_object, last_seen
FROM (SELECT * FROM securityhub_findings QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC) = 1)
WHERE kind = 'sensitive data' AND NOT archived AND NOT finding_closed(id, severity_level, last_seen)
ORDER BY public_object DESC NULLS LAST, data_count DESC;
```

- A finding is written again each time it changes, and a check each time it is done,
  every 12 to 24 hours. So count findings, not rows.
- `archived` is true for one that needs nothing more as AWS has it: archived,
  suppressed, resolved, or a check that passed. `status` says which. Unlike with
  GuardDuty, one you suppress or resolve in Security Hub is written again, so
  local-athena learns of it from an EventBridge rule or the next export.
- `severity` is on GuardDuty's scale, whatever found it: 9 critical, 7 high, 4 medium,
  1 low.
- What only some kinds have is in `finding`: `finding->>'$.Resources[0].Id'`, or in OCSF
  `finding->>'$.resources[0].uid'`.
- **What you should know about the data.** A file's name can be a patient's, and so can
  a title or a note someone wrote. [What you hide](#hidden-paths) is hidden in all of
  them, addresses included; a [redacted copy](#redacted-copies) has neither titles nor
  details. Macie's findings say what kinds of data a file has, never the data itself.
- **How well tested it is.** ASFF was tried with the example findings AWS publishes.
  AWS publishes none for Macie's or GuardDuty's findings in OCSF, so where those have
  the file, the kinds of data or the address is from OCSF's own description. If a
  column stays empty that shouldn't, `finding` has it all; please open an issue.

### Closing a finding

A finding you have looked at, and dealt with or found to be nothing, goes on being
counted: AWS's files keep it as it was, and archiving it in GuardDuty's console
[isn't in them](#amazon-guardduty-findings). **Close…**, on its row on the
[GuardDuty or Security Hub board](#boards-for-waf-network-dns-cloudtrail-and-cloudwatch-logs),
closes it here, with a note of why if you like.

- It is then out of the alerts, the digest and comparisons, the board's figures and
  lists but for the chart, and the suspicious clients with their
  [risk score](#risk-scores-and-repeat-offenders), on earlier days too. An alert that
  is firing for it ends.
- It moves to **Closed findings**, at the end of the board, with when it was closed and
  the note. **Open again** undoes it.
- It **opens again by itself** when it gets more serious than it was. A threat also does
  when it is seen again after you closed it, unless you tick *Keep it closed when it is
  seen again*: for your own scanner, say. A failed check, a vulnerability or a file with
  sensitive data is still there tomorrow, so seeing it again doesn't open it.
- To close **many at once**, the same dialog has *All N of this type* and *All N on this
  resource*, with what they are and how many are high or critical; **Close…** on a row of
  the lists of types, vulnerabilities and resources does it from there. It counts every
  open one in the logs you have loaded, not only those in the range on show. If others
  came in since it counted, it closes nothing and shows you the new number. **Open
  again** on one of them offers to open all that were closed together. A type or
  resource with something [hidden](#hidden-paths) in its name isn't offered: others can
  read the same, so close those one by one.
- A GuardDuty finding that Security Hub has too is closed in both.
- **AWS isn't told**: local-athena only reads. Archive or suppress it there as well, so
  that others see it is dealt with.
- What is closed is kept per source beside the cache, as
  [silences](#silences-and-maintenance-windows) are, so it outlasts a restart and
  `check`, `digest` and `report` honour it. The file has the finding's ID, when you
  closed it and your note, and nothing of what the finding says; with
  [`--encrypt-cache`](#encrypting-the-cache) it is encrypted.
- Closing one is for the owner's link: in [team mode](#team-mode) teammates see what is
  closed but can't close or open any.

#### Closing findings from the terminal

`local-athena findings` lists what is open, the most serious first, and
`findings close` closes all that meet every flag you give it. It shows them and asks
first:

```bash
local-athena findings ./logs
local-athena findings ./logs --kind vulnerability --severity critical,high
local-athena findings close ./logs --type CVE-2026-12345 --note 'patched on Monday'
local-athena findings close ./logs --resource i-0abc123 --note 'our own pen test' --keep-closed
```

```text
Close 14 findings (14 vulnerabilities; 14 high or critical) on 14 resources? [y/N] y
Closed 14 findings (14 vulnerabilities; 14 high or critical) on 14 resources, as batch 3f2a91c0.
To take it back: local-athena findings reopen <the same sources> --batch 3f2a91c0
```

| Flag | Which findings |
| --- | --- |
| `--type` | of this type, as it is listed: a GuardDuty type, a control such as `S3.8`, a CVE number |
| `--resource` | on this instance, bucket or whatever else it is about; for access keys, whose they are |
| `--kind` | `threat`, `sensitive data`, `exposure`, `vulnerability`, `posture` (failed checks) or `other` |
| `--severity` | of these levels, comma-separated: `critical`, `high`, `medium`, `low`, `informational` |
| `--id` | this one; give it again for more. `--format json` lists the IDs whole |
| `--batch` | with `--closed` or `reopen`: those that were closed together |

- `--note` says why, and `--keep-closed` leaves a threat closed when it is seen again.
- `findings --closed` lists what was closed here, and `findings reopen` opens those you
  say again, by the same flags.
- `--yes` closes or opens them without asking, for a script. Without it and without a
  terminal to ask in, nothing changes.
- Give it the **same sources as the web UI**: what is closed is kept for those. The web
  UI can be open meanwhile, and has the change within moments. With an
  [encrypted cache](#encrypting-the-cache), add `--encrypt-cache` here too.
- `--redact` lists them with labels in place of account numbers and people's names, and
  `--format json` prints everything, titles too.
- With Docker Compose: `docker compose run --rm local-athena findings close --type CVE-2026-12345`.
  With `docker run`, use the same logs and volume as for the web UI:

  ```bash
  docker run --rm -it -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
    ghcr.io/pcmerc/local-athena findings close --type CVE-2026-12345
  ```

In SQL, `finding_closed(id, severity_level, last_seen)` says whether one is closed here,
in either table:

```sql
SELECT severity_level, type, resource_id, last_seen
FROM guardduty_findings
QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1
    AND NOT finding_closed(id, severity_level, last_seen)
ORDER BY severity DESC, last_seen DESC;
```

### ALB columns

`alb_logs` has one row per request, with typed columns:
`time` and `request_creation_time` (UTC `TIMESTAMP`), `day` (a `DATE`, so you
can filter on it the way you would on an Athena partition), `client_ip`,
`client_port`, `target_ip`, `target_port`, `elb_status_code`,
`target_status_code`, the three `*_processing_time` columns (seconds, `-1`
when the request failed), `received_bytes`, `sent_bytes`, `request_verb`,
`request_url`, `request_proto`, `user_agent`, `ssl_cipher`, `ssl_protocol`,
`target_group_arn`, `trace_id`, `domain_name`, `chosen_cert_arn`,
`matched_rule_priority`, `actions_executed`, `redirect_url`, `error_reason`,
`target_port_list`, `target_status_code_list`, `classification`,
`classification_reason`, `conn_trace_id`, `transformed_host`,
`transformed_uri`, `request_transform_status`, plus `source_file`.

Logs from every era parse: fields AWS added later are `NULL` in older lines,
and any field newer than this tool ends up in `extra` (in the ALB, NLB,
Classic and S3 tables too; CloudFront and VPC files name their fields in a
header, so new ones are simply read). Lines that don't parse go to a `<table>_unparsed` table
(`alb_logs_unparsed`, `waf_logs_unparsed`, …) with their file name, so nothing
is dropped silently; header and comment lines are not counted. An imported
table's `_unparsed` table keeps the first 1,000,000 such lines (a small file
of junk can hold tens of millions); the note at start says when it is full.
Files that aren't valid UTF-8 are read as Latin-1 instead of
failing the import.

Files are read by what their first bytes say, not by their name: a `.log.gz`
that is really plain text, zstd-compressed or a gzipped `.log` imports fine,
and empty files import as no rows. A file that can't be read at all (a
truncated or corrupt gzip, binary data) is skipped with
a warning that names it and says why (what kind of file it is, or its first
bytes); the rest of the import goes on, and skipped files are tried again on
the next start. In the web UI they show up as "unreadable files" next to the row count.
A name with `*`, `?` or `[` in it is read as that one file, not as a pattern;
outside Windows, a name that also holds a backslash can't be passed to DuckDB
that way and is skipped with a warning (rename the file). Only plain files are
read: a named pipe or device in the folder is skipped (it would block the
read), and so is a link to a file outside the source folder, so a link
planted in a folder others can write to can't pull in a file of yours. A
link to a file inside the folder is read.

ALB access logs can also be Parquet files (CloudWatch's log delivery to S3
can write them that way), whatever their name (`.log.gz` or `.parquet`).
Their columns are matched by name to the table's (`client_ip`, `clientIp`
and `client-ip` all count) and give the same rows the text logs would: times
become UTC timestamps, whether the file stores them as timestamps, text or
epoch numbers, and lists such as `actions_executed` are joined the way the
text log writes them. Columns the table doesn't have go to `extra` as JSON,
and rows without a time go to `alb_logs_unparsed`. Parquet files of other
kinds of log are skipped with a note.

### SQL dialect

The SQL is DuckDB's, which is close to Athena's (Trino). The Athena functions
people reach for most in ALB queries work as-is: `url_extract_path`,
`url_extract_host`, `url_extract_parameter`, `date_format`, `date_parse`,
`from_iso8601_timestamp`, `to_unixtime`, `approx_distinct`,
`approx_percentile`, `regexp_like`, `json_extract_scalar` and others
(`.functions` lists them). DuckDB extras like `GROUP BY ALL`, `FILTER
(WHERE …)`, `quantile_cont`, `QUALIFY` and `SUMMARIZE alb_logs` are there too.

```sql
-- 5xx rate per hour for one path
SELECT date_trunc('hour', time) AS hour,
       count(*) AS requests,
       round(100.0 * count(*) FILTER (WHERE elb_status_code >= 500) / count(*), 2) AS pct_5xx
FROM alb_logs
WHERE day >= DATE '2026-12-01' AND url_extract_path(request_url) LIKE '/api/%'
GROUP BY ALL
ORDER BY hour;
```

You can also create your own tables and views, and they persist in the cache.

### What it would cost on Athena

Next to each query's row count and time, the browser shows about what the
same query would cost on Amazon Athena over the same files in S3: hover it for
how that was worked out. In the terminal, `--athena-cost` (or `.cost on` at
the prompt) prints it after each query:

```console
$ local-athena ./logs --athena-cost -e "SELECT count(*) FROM alb_logs WHERE time >= TIMESTAMP '2026-12-14 06:00'"
...
Athena: about $0.090, reading 18.4 GB in 2880 files of alb_logs; about $0.030 partitioned by day (2026-12-14 to 2026-12-15, 6.1 GB) (at $5 a TB)
```

How it is worked out:

- **Athena bills the bytes a query reads:** $5 a TB in most regions (set
  yours with `--athena-price`), rounded up to the MB, with 10 MB a query at
  least.
- **Every file of each table the query reads counts, whatever columns it
  names.** AWS writes these logs as gzip text, which Athena can't read in
  part. Which tables a query reads comes from DuckDB's plan of it, so views
  and subqueries count the tables under them.
- **The second figure is for a table partitioned by day**, with partition
  projection on the `YYYY/MM/DD` folders: Athena reads only the days the
  query's time filter covers. local-athena reads the filter from the plan.
  With no time filter it gives what a day of logs costs, and it gives
  nothing for a filter it can't read (one with an `OR`, say).
- **Parquet files**, which VPC Flow Logs can be, cost less than this: Athena
  reads only the columns a query names in them, and the estimate says so.

It is a guide, not a bill. The sizes are those of the files local-athena
read, which is what Athena counts: the compressed bytes in S3. There is no
estimate with `--lazy`, or for a query that reads no log table.

## Flags

Flags take one dash or two: `--follow` and `-follow` are the same.
`local-athena --help` lists them all.

| Flag | Default | |
|---|---|---|
| `--since`, `--until` | | only files from these UTC days (`2026-12-01`, or `7d` for the last 7 days), judged by the `YYYY/MM/DD` folders |
| `--port`, `--host` | `8642`, `127.0.0.1` | web UI address (the next free port is used if taken) |
| `--allow-host` | | extra names the UI may be reached by, comma-separated (`*` for any) |
| `--no-browser` | | just print the URL |
| `--keep-token` | off | keep the web UI's link token in `--cache-dir` from run to run, so a page left open, or a refresh, keeps working after a restart; `local-athena token reset` makes a new one (see [Keeping the link across restarts](#keeping-the-link-across-restarts)) |
| `--metrics`, `--metrics-token` | off | serve [Prometheus metrics](#prometheus-metrics) at `/metrics`, behind a bearer token from `env:NAME` or a file (else a new one, printed); the token opens nothing else |
| `--ask` | off | web UI: a box that turns a question in plain English into SQL with Claude, for you to read and run; sends the question and the tables' column names, types and descriptions, never log data (see [Asking Claude for a query](#asking-claude-for-a-query)) |
| `--team` | off | also serve the web UI at this address (`:8643`, `192.168.1.20:8643`), over HTTPS only, to the people on the team list, each with their own link and rights; every request there is logged (see [Team mode](#team-mode)) |
| `--team-url` | this computer's address on the network | with `--team`: the team address as browsers reach it, such as `https://athena.example.com:8643/`: by a DNS name, through a proxy or in a container |
| `--team-cert`, `--team-key` | a self-signed certificate | with `--team`, the certificate and key (PEM) to serve |
| `--team-dir` | `local-athena/team` in your config folder | where the team list and its access log (both encrypted with `--encrypt-cache`) and the self-signed certificate are kept |
| `--sso-issuer`, `--sso-client-id`, `--sso-client-secret` | off | with `--team`: teammates with an email address on the team list sign in with this OpenID Connect provider instead of a link; the secret from `env:NAME` or a file (see [Single sign-on](#single-sign-on)) |
| `--sso-url` | the team address | with `--sso-issuer`: the team address as browsers reach it to sign in, if it isn't `--team-url`; its `sso/callback` is the redirect URI |
| `--sso-verified-claim` | `email_verified` | with `--sso-issuer`: the ID token claim that says the address is verified (Entra ID: `xms_edov`) |
| `--repl`, `-e SQL`, `--format`, `--limit` | | terminal modes (see above); `-e @NAME` runs a saved query |
| `--redact` | off | redact what `-e`, `--repl`, `export`, `report`, `digest`, `findings`, `compare`, `trace` and `opened` write, as the browser's [redacted copies](#redacted-copies) are |
| `--athena-cost` | off | with `-e` or `--repl`, print about what each query would cost on Athena (the browser always shows it; see [What it would cost on Athena](#what-it-would-cost-on-athena)) |
| `--athena-price` | `5` | Athena's price in dollars a TB scanned, for those estimates |
| `--alb-price`, `--nlb-price`, `--elb-price`, `--cloudfront-price`, `--apigw-price`, `--waf-price`, `--logs-price`, `--lambda-price`, `--tgw-price`, `--lattice-price`, `--netfw-price`, `--resolver-price`, `--nat-price` | AWS's list prices by region | your own prices for the [AWS cost estimates](#what-the-traffic-cost-on-aws) and `cost` alerts: `HOUR,LCU` for an ALB, `HOUR,NLCU` for an NLB, `HOUR,GB` for a Classic Load Balancer, `GB,HTTPS,HTTP` (a GB out, and 10,000 requests) for CloudFront, `REST,HTTP,MESSAGES` (a million) for API Gateway, then if you like `,MINUTES,GB` (a million connection minutes, a GB out); `REQUESTS` (a million) for WAF, then if you like `,WEBACL,RESOURCE` (a month, an hour); `GB` for CloudWatch Logs; `REQUESTS,GB-SECOND` (a million, one) for Lambda; `ATTACHMENT,GB` (an hour, one) for Transit Gateway; `SERVICE,GB,REQUESTS` (an hour, one, a million) for VPC Lattice; `ENDPOINT,GB` for Network Firewall, then if you like `,INSPECTION` (an endpoint an hour); `INTERFACE,QUERIES,FIREWALL` (an hour, a million each) for Route 53 Resolver; `HOUR,GB` for a NAT gateway, then if you like `,CROSS` (a GB each way between Availability Zones) |
| `--realtime-sampling` | all logged | the percent of requests CloudFront's real-time logs sample (1 to 100), so the cost estimate counts them up |
| `--queries` | `local-athena/queries` in your config folder | where [saved queries](#saved-queries) are kept, encrypted there with `--encrypt-cache` (a folder of your own isn't); `off` to turn saving off |
| `--db PATH` | one file per source under `--cache-dir/db` | where the parsed logs are cached |
| `--no-cache` | | keep parsed logs in memory only |
| `--lazy` | | don't import; parse the files on every query (like Athena; slower) |
| `--encrypt-cache` | off | encrypt the cache (AES-256-GCM) and read `s3://` logs in place instead of downloading them, so no log line is left on disk in plain text; the notes, silences, closed findings and saved queries you add, the reports kept with alerts, the patterns to hide, the allowlist, the team list and its access log, and what the browser keeps of the page, are encrypted too; alone, the key is made once and kept in this machine's keychain; `=env:NAME` or `=file:PATH` gives a key of your own (32 characters or more), never stored (see [Encrypting the cache](#encrypting-the-cache)) |
| `--rebuild` | | throw the cache away and import everything again |
| `--rollups` | `auto` | per-minute and hourly summaries of HTTP log tables, which the dashboard reads for ranges over 3 hours: `auto` from 5 million rows, `on` for every table, `off` for none (see [Big tables](#big-tables-summaries)) |
| `--log-format` | detected per file | read every file as one kind: `alb`, `alb-conn`, `alb-health`, `nlb`, `elb`, `cloudfront`, `cloudfront-realtime`, `s3`, `web`, `apigw`, `lattice`, `lattice-resource`, `haproxy`, `envoy`, `traefik`, `cloudflare`, `vpc`, `tgw`, `waf`, `netfw`, `resolver`, `cloudtrail`, `guardduty` or `securityhub` |
| `--web-log-format` | `combined` and `common`, as found | your nginx `log_format` or Apache `LogFormat` (see [Web server and API Gateway logs](#web-server-and-api-gateway-logs)), or `combined`, `common`, `combinedio`, `vhost_combined`, `main` |
| `--table` | `alb_logs`, `cloudfront_logs`, … | table name, when there is one kind of log |
| `--cloudfront-realtime-fields` | all 43 | the fields your CloudFront real-time log configuration takes, as `aws cloudfront get-realtime-log-config` lists them (see [CloudFront real-time logs](#cloudfront-real-time-logs)) |
| `--cache-dir` | `~/.cache/local-athena` | S3 downloads, CloudWatch events, cache databases, GeoIP databases, REPL history, the key for [redacted copies](#redacted-copies) |
| `--keep` | | keep only this much of the logs, counted back from the newest: an age (`14d`, `36h`…; at least `1h`), a size (`20GB`…; at least `100MB`: the cache file and the S3 downloads), or both (`14d,20GB`, whichever keeps less). Older rows leave the cache, older S3 downloads are deleted and not fetched again, and your own files are never touched; see [Keeping only recent logs](#keeping-only-recent-logs) |
| `--keep-preview` | off | with `--keep`: say where it would cut the logs already here, and how many rows and S3 downloads it would delete, then stop; nothing is deleted or downloaded (see [Previewing a keep](#previewing-a-keep)) |
| `--cache-max-age` | `30d` | at start, remove the cache database, S3 downloads and CloudWatch events of sources no run has used for this long (`12h`, `90d`…; `off` keeps everything); see [Cleaning up the cache](#cleaning-up-the-cache) |
| `--events` | | CSV files of events to mark on the charts (`time,label` per line), comma-separated |
| `--routes` | | a file of route patterns (`/users/{id}/orders`, one per line) or an OpenAPI description (JSON or YAML) to group the dashboard's paths by (see [Route rules](#route-rules)) |
| `--cloudtrail-marks` | infrastructure changes | CloudTrail calls to mark on the charts, as `service:Call` rules (`*` matches anything); `+` before each adds to the defaults; `off` for none (see [The browser UI](#the-browser-ui)) |
| `--alert-quiet` | `5m` | how long an alert must stay clear to be resolved (`0`: at once; up to `24h`) |
| `--alert-causes` | on | with `--alert`, `--slo` or `--digest`: say [what is behind](#causes-in-alerts) 5xx, 4xx and slow requests, from the application's and the health check logs loaded with them; `--alert-causes=false` leaves it out |
| `--alert-link` | the team address, with `--team` | with `--notify`: the web UI's address as those who get the messages reach it, for the [links to the dashboard](#a-link-to-the-dashboard) and the report in each; `off` for none |
| `--alert-report` | | with `--follow` and `--alert`, `--slo` or `--digest`: an [incident report with each alert](#a-report-with-each-alert) and the digest, `full` or `redacted`, attached to email; `,md` after it for Markdown; `,link` for email to [link to it](#a-link-instead-of-the-report) instead, as it does by itself with `--encrypt-cache` once it can, and `,attach` to have it attached all the same |
| `--alert-report-dir` | | with `--alert-report`: a folder to keep the reports in, which the web UI [lists](#a-report-with-each-alert) and the messages link to, or name; with `--encrypt-cache` they are [encrypted](#encrypted-reports) |
| `--alert-report-keep` | `off` | with `--alert-report-dir`: remove each report from the folder once it is this old (`30d`, `12h`; an hour or more); only files named as reports are go |
| `--maintenance` | | with `--alert` or `--slo`: when alerts are silenced, still shown but not sent: `Sun 02:00-04:00`, `Mon-Fri 22:00-06:00 Europe/Berlin`, `daily 03:00-03:30`, or once, `2026-12-24 18:00-24:00`; UTC unless a zone is named; repeat it or separate with commas (see [Silences and maintenance windows](#silences-and-maintenance-windows)) |
| `--alert` | | with `--follow`, `check` or `backtest`, a rule to watch, e.g. `5xx>2%`, `p95>800ms/10m`, `stale>20m`, `security` ([all the security rules](#all-the-security-alerts-at-once), or `security,-bulk`), `suspects`, `unhidden`, `anomaly` (see [Alerts](#alerts)); repeatable or comma-separated |
| `--digest` | | with `--follow` and `--notify`, send a summary of the last day each day at this time: `09:00`, or `'09:00 Europe/Berlin'` (see [Daily digest](#daily-digest)); `local-athena digest` prints [one for any day](#a-digest-of-any-day) |
| `--slo` | | an objective, e.g. `availability=99.9%`, `latency=p95<500ms/7d` for another kind of log, `nlb availability=99.9%`, or for [a part of one](#objectives-for-a-part-of-the-logs), `cloudwatch function=checkout availability=99%`: error budget on the dashboard, burn-rate alerts with `--follow`, `check` and `backtest` (see [Objectives](#objectives-and-error-budgets)); repeatable or comma-separated |
| `--notify` | | with `--alert` or `--digest`, also send alerts here: a Slack, Teams or Discord webhook, JSON to any other HTTPS URL, `pagerduty:KEY`, `opsgenie:KEY`, or `email:ADDRESS`; `env:NAME` reads the URL or key from a variable (see [Sending alerts](#sending-alerts-slack-teams-discord-pagerduty-opsgenie-email-or-a-webhook)); repeatable |
| `--follow`, `--follow-every` | off, `1m` | keep checking for new logs and import them (web UI only; see [Following new logs](#following-new-logs)); an `s3://` source's `?queue=` has them fetched as they land |
| `--geoip` | `--cache-dir/geoip`, if `geoip download` filled it | `.mmdb` files or folders, comma-separated, for the geo functions, the panels and [the map](#the-map); `off` to disable |
| `--ipranges` | `--cache-dir/ipranges`, if `ipranges download` filled it | a folder of IP range lists, for spotting fake crawlers, labelling cloud addresses and Tor exits and flagging [known-bad clients](#known-bad-addresses-and-tor-exits) and [servers of yours that connect to such addresses](#your-servers-and-known-bad-addresses); `off` to disable |
| `--login-paths` | | more paths logins are sent to, comma-separated, each exact or ending in `*` for the paths under it, for the [login abuse](#attacks-logins-and-secrets-in-urls) panel and the `logins` and `guessed` alert rules |
| `--trap-paths` | | [paths nobody would open](#trap-paths), comma-separated, each exact or ending in `*` for the paths under it: whoever asks for one is a suspicious client, with a panel and the `traps` alert rule |
| `--blocklist` | | a file with a [block list you have](#when-a-blocked-address-gets-in), in AWS or elsewhere, for the `blocklist` alert rule and the digest: what the AWS CLI or Cloudflare's API prints of it, a Terraform file, [nginx's or the like](#nginx-haproxy-envoy-traefik-and-cloudflare), or just the addresses; read again when it changes. Without it, **Watch this list** on the page keeps one |
| `--countries` | | the [countries you serve](#unexpected-countries), as two-letter codes (`US,CA`): requests and logins from others get a panel and the `countries` and `countries:logins` alert rules; needs `geoip download` |
| `--country-rule` | | a [rule for countries you have](#when-a-blocked-country-gets-in), for the `blockedcountries` and `turnedaway` alert rules and the digest: the codes of those it blocks (`BR,VN`), `'only US,CA'` for one that lets in no others, with `except allowlist` after them if it [leaves those alone](#leaving-your-known-good-addresses-alone), or a file with the rule as the AWS CLI, Terraform or Cloudflare has it, read again when it changes. Without it, **Watch this rule** on the page keeps one |
| `--known-good-sets` | | a file with the AWS WAF IP sets of known-good addresses that your country rule [leaves alone](#when-your-allowlist-changes), for the digest, which says when they and the allowlist don't match any more: what `aws wafv2 get-ip-set` prints of each, one after another, or a Terraform file; read again when it changes. Without it, **Watch these IP sets** on the page keeps them |
| `--whois` | `on` | the web UI's [Whois](#who-holds-an-address-whois) buttons, which send the address you click (and nothing else) to its internet registry over HTTPS; `off` takes them away |
| `--abuse-contact` | | who the [abuse reports](#reporting-a-client-to-its-network) you write on a client are from, and who is answered: `'Example Security <security@example.com>'` |
| `--abuseipdb-key` | | where your [AbuseIPDB](#abuseipdb) API key comes from, `env:NAME` or a file: flags clients on its list of the most reported addresses, which is downloaded and compared with here, and adds the **AbuseIPDB** buttons, which send the address you click to it over HTTPS, and [reporting to it](#reporting-an-address-to-abuseipdb), which you confirm first |
| `--allowlist` | `local-athena/allowlist.txt` in your config folder | a file of [known-good clients](#known-good-clients-allowlist), which the security views (suspicious clients, what got through, record walking, bulk downloads, attack attempts, login abuse, the blocklist, their alerts, the digest) leave out; read again when it changes; the default file is encrypted with `--encrypt-cache` ([how to edit it](#editing-encrypted-settings)); `off` to turn it off |
| `--hide-paths` | `local-athena/hide-paths.txt` in your config folder | a file of what to hide, a pattern a line: [request paths](#hidden-paths) such as `/patients/*`, or only their query strings (`/search?*`), and [text, fields and IP addresses](#hidden-text-and-addresses) (`text MRN-\d+`, `field dob`, [`files`](#the-names-of-files), [`names`](#peoples-names), `addresses`). They read as `{hidden}` before anything is stored, and the requests still count; `strict` in it shows only the paths `--routes` names, and [`strict messages`](#only-the-wording-of-messages) only the wording of messages; [`local-athena hide`](#finding-what-to-hide) drafts it; read again when it changes; the default file is encrypted with `--encrypt-cache` ([how to edit it](#editing-encrypted-settings)); `off` to hide nothing |
| `--keep-downloads` | off | keep the logs downloaded from S3 and CloudWatch Logs though something is hidden, which they still have; otherwise they are [deleted once read](#downloads-with-something-hidden) |
| `--sources` | | a file of sources, one a line, read after the command line's (`#` lines skipped); see [Several AWS accounts in one run](#several-aws-accounts-in-one-run) |
| `--profile`, `--region` | `AWS_PROFILE` or default; the profile's region, or the bucket's | AWS access for `s3://` and `cloudwatch:` sources without `?profile=` or `?region=` of their own; `--region` is where the log groups are (a bucket's region is found by itself) |
| `--s3-endpoint`, `--cloudwatch-endpoint` | | S3 or CloudWatch Logs elsewhere (MinIO, LocalStack); `https://`, or `http://` on this machine |
| `--s3-allow-http` | off | allow a plain `http://` `--s3-endpoint` on another host |
| `--threads`, `--memory-limit` | all cores, 80% of RAM | DuckDB tuning |

Every flag can also be set in the environment as `LOCAL_ATHENA_<FLAG>`
(`LOCAL_ATHENA_PORT=9000`, `LOCAL_ATHENA_NO_BROWSER=true`), and the source as
`LOCAL_ATHENA_SOURCE`, which is read when neither the command line nor
`--sources` gives one. Flags on the command line win.

How the cache behaves: files are tracked by path, size and modification time.
New files are imported, changed files are re-imported, and files that
disappeared (or now fall outside `--since`/`--until`) are removed from the
table, so the table always matches what is on disk. The cache is a regular
DuckDB database, so you can open it with the `duckdb` CLI as well (an
encrypted one with `ATTACH 'file' AS logs (ENCRYPTION_KEY '…')`). Only one
process can have it open for writing at a time; what a command does while the
web UI has it is [below](#commands-while-the-web-ui-is-open).

### Commands while the web UI is open

The web UI keeps its cache open for as long as it runs. `report`, `digest`, `compare`,
`trace`, `opened`, `findings`, `check`, `backtest`, `cost`, `export`, `routes`, `replay`, `-e` and `--repl` on
the same logs then read a copy of it, so a scheduled report works next to a
running `--follow`:

```bash
local-athena ./logs --follow --alert '5xx>2%'    # left running
local-athena report ./logs --last 3h             # in another terminal, or from cron
```

```text
Another local-athena has this cache open, so this one reads a copy of it (30.5 MB), removed at the end.
```

- The copy is taken while the other one isn't writing, and holds what it has
  imported; logs that came since are read as on any run. What the command
  imports stays in its copy: the web UI's cache isn't touched. Findings that
  [`findings close`](#closing-findings-from-the-terminal) closes are closed in the
  web UI too.
- It sits in the cache folder for as long as the command runs, so it needs
  room for the cache a second time. One that a killed command left behind
  goes at a later start. A copy of an [encrypted
  cache](#encrypting-the-cache) is encrypted too.
- When the web UI imports without a pause for 30 seconds, and always on
  Windows, where one program can't read another's open database, the command
  reads the logs again instead, and says so. That takes as long as a first
  run.
- A second web UI on the same logs is still refused: give it another `--db`,
  or `--no-cache`.

### Big tables: summaries

Once an HTTP log table reaches 5 million rows, local-athena also keeps
summaries of it in the cache:

- per minute: requests by status, bytes, how long each part of a request
  took, and a histogram of response times;
- per hour, for each path (as the dashboard groups them: by
  [route](#route-rules), or `{n}` and `{uuid}`) and each target: the same
  counts and times, and a histogram. They are built again when the routes
  change.

The first run past that size builds them (about 2 seconds for 6 million rows
on 4 cores); after that each import sums again only the minutes and hours its
new or removed files touch. A table with so many different paths that the
hourly summaries would hold a quarter as many rows as the table goes without
them.

The dashboard reads them for ranges over 3 hours, with no filter or only the
group and source pickers:

- Counts, error rates, bytes and the latency heatmap stay exact.
- The totals, the charts and the lists of paths, slowest paths, where the time
  goes and targets read them. Their p50, p95 and p99 come from the histograms,
  within a few percent, and show a ≈ (the status line, the lists' notes and a
  saved report say so too).
- The normal range on the charts reads them at any range, its p95 with a ≈ in
  the tooltip.
- Shorter ranges, and any other filter, read the table as before.

The lists that count distinct clients (user agents, kinds of client, TLS),
and those of clients, suspicious clients and what changed, still read the
table: a sum per hour can't say how many different clients there were. On 6
million ALB rows over 30 days and 4 cores, the paths list went from 0.5 s to
0.14 s, the slowest paths from 0.6 s to 0.04 s and where the time goes from
0.4 s to 0.01 s.

The dashboard draws its figures and charts as soon as they are in, under a
second there, and fills in each list as it is done; the whole dashboard took
about 8.5 s instead of 10.5 s.

`--rollups on` keeps them for tables of any size, and `--rollups off` for
none (it drops any already kept). They live in internal tables
(`_local_athena_rollup_*`, `_local_athena_hourly_*`) that the schema doesn't
list, and `--lazy` never builds them.

### Cleaning up the cache

Each source gets its own cache database, S3 sources their own downloads and
log groups their own events, so a cache folder used for many sources keeps
growing. local-athena cleans it up as it goes: every run marks the cache of
the source it reads as used (again every 20 minutes while it runs), and at
start it removes the cache database, S3 downloads and pulled events of any
source no run has used for 30 days. Opening such a source again imports (and
downloads, or pulls) it again.

```bash
local-athena cache                          # what is cached, how big, and when it was last used
local-athena cache prune --older-than 7d    # remove what no run used for a week, now
local-athena cache prune --dry-run          # just list what would go
local-athena cache clear ./logs             # remove what is cached of one source, now
local-athena cache clear --all              # or of all of them
local-athena cache rekey                    # change the key of an encrypted cache
local-athena cache decrypt                  # turn encryption off: put what is encrypted in plain text
local-athena ./logs --cache-max-age 90d     # keep things longer (off: never remove anything)
```

```text
in the last hour    14.0 MB  database  logs-71cbca8131.duckdb
35 days ago        11.0 MB  database  old-logs-8ff2756447.duckdb  (goes at the next start)
40 days ago       812.4 MB  s3        s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/  (goes at the next start)
```

- Only cache databases (`db/`), S3 downloads (`s3/`) and log groups'
  events (`cloudwatch/`, and `cloudwatch-enc/` for encrypted ones) are
  removed, a log group's as a whole; and with something
  [hidden](#downloads-with-something-hidden), what is left of both
  (`downloads/`), a folder for each cache database. GeoIP
  databases, dashboard events, saved queries, the REPL history and the
  redaction key stay.
- S3 downloads are judged file by file: a file goes only when no source
  that covers it (an `s3://` prefix it is under) has been used within the
  age, so a longer prefix you still use keeps its files.
- Nothing is removed that was used in the last hour: a running local-athena
  marks its cache every 20 minutes, so another one never pulls it away.
- When a version with cleanup first runs, whatever is cached already counts
  as used that day, so nothing goes for 30 days after an upgrade.
- Links in the cache are never followed. Folders local-athena makes in it
  are private to you (`0700`), and so is the REPL history (`0600`), since
  they hold your logs and the queries you typed.
- The cache folder must be yours alone, as `ssh` wants of `~/.ssh`:
  local-athena refuses to start with one that someone else owns or that
  other users can change (as it does if `db/`, `s3/`, `cloudwatch/`, `downloads/`,
  `geoip/`, `events/` or the history are like that). Someone who could change it could plant
  cache databases you would read, or point `s3/` at your files for the
  cleanup to remove. With no home folder, the default is
  `local-athena-<uid>` in the temp folder, under the same rule.

#### Clearing the cache

`local-athena cache clear` removes what is cached of the sources you name, however
lately it was used: to start afresh, or because it has something in it that
shouldn't stay.

```bash
local-athena cache clear s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/
```

```text
database      14.0 MB  elasticloadbalancing-6757fb5742.duckdb
s3           812.4 MB  s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/
The logs are read, downloaded or pulled again when they are next opened.
Remove 2 entries (826.4 MB)? [y/N]
```

- Give a source as you start local-athena with it; its `?profile=…` options don't
  matter. Its cache database goes, with its S3 downloads or its log groups' events.
  With several sources, so does the database of all of them read together
  (`--sources FILE` takes them from the file you run with).
- A database's name, as `local-athena cache` lists it, works too, and removes that
  one alone, with what was downloaded [just for it](#downloads-with-something-hidden).
- A source that nothing is cached of is an error, and then nothing is removed: a slip
  shouldn't pass for a clean cache. When other databases are left, it says so, as one
  made from a longer or shorter prefix, or together with other sources, has the same
  logs. `--all` leaves none.
- It asks first. `--dry-run` only lists, and `--yes` doesn't ask, for a script.
- What a running local-athena is using stays, and the command says so and exits
  with 1. Stop that one, and run it again.
- `--plain` removes only what isn't encrypted: what is left from before
  [`--encrypt-cache`](#encrypting-the-cache).
- Events that a log group no longer keeps can't be pulled again: their only copy may
  be the one in the cache.
- Your own log files aren't touched, nor is what `prune` leaves: dashboard events,
  saved queries, reports, the REPL history and the rest. Those are yours to look
  through: an event's label or a saved query can have a path in it.

### Keeping only recent logs

`--cache-max-age` removes a source's cache when no run has used it for a
while. A source you do use (a bucket you follow, say) keeps growing
instead: `--keep` caps it by age, by size, or both.

```bash
local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --follow --keep 14d
local-athena ./logs --keep 36h
local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --follow --keep 20GB
local-athena ./logs --keep 14d,20GB
```

```text
Keeping 14 days (--keep): logs from 2026-12-06 14:00 UTC on; 1,234,567 older rows dropped, 340 older S3 downloads deleted (120.5 MB)
Keeping at most 20 GB (--keep): logs from 2026-12-09 03:00 UTC on, about 19.8 GB; 2,345,678 older rows dropped, 96 older S3 downloads deleted (1.9 GB)
```

- The 14 days count back from the newest log, or from now if that is
  earlier, so a folder of last year's logs keeps its last 14 days rather
  than nothing. The cut falls on a whole hour, and moves with the logs:
  while following, each hour that passes drops another.
- Older rows leave the tables, and the per-minute and hourly
  [summaries](#big-tables-summaries) with them, in one go, so the dashboard
  never sees one without the other. The database file does not shrink,
  but the space is used again for new logs.
- S3 downloads from days before the cut (and the day before that, for
  files that run past midnight) are deleted, and those days are not listed
  or downloaded again. A first run downloads only the days near the newest
  log, so a bucket with years of logs isn't downloaded to be thrown away;
  with a prefix that ends at a region (`…/elasticloadbalancing/us-east-1/`)
  it lists only those days too, and further back only if the logs stopped
  before then.
- Events pulled from [CloudWatch Logs](#straight-from-cloudwatch-logs) from
  days before the cut are deleted too, and those days aren't pulled again.
- Files in your own folders are never deleted or changed. Their older rows
  leave the cache, and the cache remembers the files, so they are not
  imported again. After the first run, files from days before the cut are
  not read at all.
- A longer `--keep`, or none, brings the older rows back: the files still
  on disk are imported again (and the S3 days downloaded again) on the
  next run. S3 downloads are shared by every run on the cache folder, so a
  run without `--keep` on the same prefix downloads them again too.
- **By size.** `--keep 20GB` keeps the newest logs that fit in 20 GB:
  the cache database's used space and the S3 downloads, counted back
  from the newest hour, and cut at the earliest hour that fits. The
  database's space is shared out over its rows by hour, so the figure is
  an estimate ("about"); it is measured again when new logs come in, and
  may cut a little more then. The newest hour always stays, even if it
  alone takes more (the line says so). Sizes count in 1024s, as `du -h`
  does (`GB` and `GiB` are the same), from `100MB` up; `KB`, `MB`, `GB`
  and `TB` are understood, with decimals (`1.5TB`).
- **Both.** `--keep 14d,20GB` keeps at most 14 days and at most 20 GB:
  whichever cut is later wins.
- On the S3 side a size limit downloads only the newest days whose files
  fit in it together (the downloads count towards the limit, so more could
  not be kept), and a first run with no age lists the whole prefix to find
  them.
- A larger size, like a longer age, imports again the files still on
  disk and downloads again from S3 what it now covers.
- It needs imported tables, so not with `--lazy`. With `--no-cache` an age
  caps memory the same way; a size then counts the S3 downloads only, as
  there is no database file.

#### Previewing a keep

Before a `--keep` deletes anything, `--keep-preview` says where it would
cut the logs already here and what it would delete, then stops:

```bash
local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --keep 14d,20GB --keep-preview
```

```text
--keep 14 days, at most 20 GB, previewed (nothing was deleted):
  It would keep the logs from 2026-12-06 23:00 UTC on (the age cuts there; 20 GB alone would cut at 2026-12-02 04:00), counted back from the newest log, 2026-12-20 23:58 UTC.
  alb_logs  1,234,567 of 5,000,000 rows would go; oldest now 2026-11-01 00:02
  340 S3 downloads (120.5 MB) from before 2026-12-05 would be deleted, and not downloaded again.
  About 14.2 GB of the 19.6 GB the logs take now would be kept.
  Files in your own folders are never deleted; their old rows only leave the cache.
```

- It reads the cache and the downloads as they are: nothing is
  downloaded, and new files in your own folders are imported as any run
  would. Where an earlier `--keep` cut the logs stays as it was, and the
  preview says so (what it cut isn't counted; a longer keep would bring
  it back).
- Nothing is deleted: no rows, no downloads, and no unused caches
  (`--cache-max-age` waits for the next run). `--format json` prints the
  figures as JSON.
- In the browser, **Keep…** next to the row and file counts does the
  same for the link's owner, on the logs loaded now; type another keep to
  compare.

### Encrypting the cache

The cache holds every log line it imported, in plain text, as do the S3
downloads. `--encrypt-cache` leaves no log line on disk in plain text:

```bash
local-athena s3://my-alb-logs/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --encrypt-cache
local-athena ./logs --encrypt-cache=env:LOG_CACHE_KEY     # a key of your own, from a variable
local-athena ./logs --encrypt-cache=file:/run/secrets/key  # or from a file
```

- **The cache database** is encrypted with DuckDB's own encryption
  (AES-256-GCM), and so are the files DuckDB spills to while it works. It
  is a separate file (`db/<source>.enc.duckdb`), so a plain cache from
  earlier runs is not mixed in: local-athena says where any such copy is.
  [`local-athena cache clear --plain`](#clearing-the-cache) removes it, or
  `--cache-max-age` does once no run uses it.
- **S3 logs are read in place**, not downloaded: each new file is read
  from S3 as it is imported, straight into the encrypted cache. That takes
  `s3:ListBucket` and `s3:GetObject`, as downloading does, and `--rebuild`
  reads every file from S3 again.
- **CloudWatch events** are kept sealed (AES-256-GCM, with a key derived
  from the cache's, each file bound to its name) under `cloudwatch-enc/`,
  and DuckDB reads them through a relay on `127.0.0.1` that opens them for
  it, answering only requests signed with a key made for that run.
- **What you add in the browser** is sealed too (AES-256-GCM, with keys derived
  from the cache's): events, timeline notes, [silences](#silences-and-maintenance-windows),
  [closed findings](#closing-a-finding), the [block list](#when-a-blocked-address-gets-in), the [country rule](#when-a-blocked-country-gets-in) and the [IP sets](#when-your-allowlist-changes) that are watched, the codes of [watched records](#watched-records), and [saved queries](#saved-queries) with their names. A `--queries` folder of your own, such as one
  in git, stays as it is.
- **The reports kept with alerts**, in `--alert-report-dir`, are sealed
  [with their names](#encrypted-reports).
- **The [patterns to hide](#hidden-paths) and the [allowlist](#known-good-clients-allowlist)**,
  which can name patients, hosts and addresses, are sealed where local-athena keeps them:
  the default files, and any in the cache folder. A file of your own, that `--hide-paths` or
  `--allowlist` names, stays as it is, and local-athena says so.
- **The [team](#team-mode) list and its access log**, which holds the SQL teammates ran, are
  sealed, the log line by line.
- **What was in plain text before** of these is taken over by the first run with
  the flag: written encrypted, read back to check, then deleted. It says how much.
  Events, notes, silences, closed findings, the block list, the country rule and the watched records are kept per source, so each source's are taken over
  when that source is next opened; reports, when it is started with their folder, and the
  team list, with `--team`. What can't be read, or is there twice, isn't
  thrown away: a warning says which file stays, and a saved query whose name is
  taken gets a number after it. Deleting a file doesn't wipe it: the disk, a
  snapshot or a backup may still have it.
- **What the browser keeps** of the page is encrypted there, [as below](#what-the-browser-keeps).
- The REPL keeps no history, and answers from whois and AbuseIPDB aren't kept.
- **Your own folders** are read where they are, as always; local-athena
  never copies them.

**The key.** With `--encrypt-cache` alone, local-athena makes a random key
the first time and keeps it in this machine's keychain (the macOS Keychain,
the Windows Credential Manager, or the Secret Service on Linux, as GNOME
Keyring and KWallet provide). A machine with no keychain, such as a server
or a container, takes a key of your own: `--encrypt-cache=env:NAME` or
`--encrypt-cache=file:PATH`, of 32 characters or more (`openssl rand
-base64 32` makes one), which local-athena never stores. With Docker Compose it is
[a line in `.env`](#an-encrypted-cache-with-docker-compose). Write the flag with an
`=`: after a space, `env:NAME` would be read as a log source, and
local-athena refuses that. Lose the key and the cache can't be read: delete
the file and the logs are imported again. Everything else that is sealed is lost with
the key, the kept reports and the patterns to hide among it, so keep a copy of it. A run
with another key is refused, with a note saying so, and never overwrites the
cache; a run without `--encrypt-cache` keeps a plain cache of its own, beside
it, and says how many saved queries it can't read.

**Without the key it doesn't start** once the patterns to hide are encrypted, nor do
`check`, `export` and the other commands that read logs: with no patterns to go by, it
would show, and store, what they hide. So give every one of them the same
`--encrypt-cache`, or set `LOCAL_ATHENA_ENCRYPT_CACHE` (`true`, `env:NAME` or `file:PATH`)
where they run. The allowlist and the team list are the same. `--hide-paths off` and
`--allowlist off` go on without them.

#### Editing encrypted settings

**Hide…** and **Known good…** on the dashboard add to the encrypted files as they do to
plain ones, and [the patterns can be changed there](#hidden-paths) too. To edit them by
hand, print the file, change it, and put it back:

```bash
local-athena settings print hide-paths --encrypt-cache > patterns.txt
```

```bash
local-athena settings replace hide-paths patterns.txt --encrypt-cache
```

- `allowlist` in place of `hide-paths` does the same for the allowlist.
- What it says is checked before anything is written: a mistake in it changes nothing, and
  neither does a file with no patterns in it, when there were some. If it has fewer than
  there were, it says so: one may have been added on the dashboard in between.
- `patterns.txt` is plain text, so delete it when you are done.
- The team list can't be printed like this; the [`team` commands](#team-mode) show and
  change it.
- To go back to plain text for good, [turn encryption off](#turning-encryption-off).

#### What the browser keeps

The page keeps its SQL tabs, the queries you ran, and the filters and view of each tab in
the browser, so they are there after a reload. A query can have a patient's name in it.
With `--encrypt-cache` the page encrypts them (AES-256-GCM) before it hands them to the
browser:

- **The key** is made from the cache's, one for you and one for each person on the team.
  The page asks the running local-athena for it, with your link's token, and has it in
  memory alone. So what a browser has kept can't be read without a running local-athena
  and a link that works.
- **The address bar** has only which view is open, as a browser keeps every address in its
  history. A reload, and Back and Forward, still have your filters. An address copied by
  hand, and a bookmark, don't: use **Copy link**, which has all of it.
- **A link you open** from outside the page, such as one in an alert's email, is in the
  browser's history with what it says: the browser writes it down before the page loads.
  Links hold the range and the filters, such as a path, and no token.
- **What a browser kept before**, in plain text, the page takes over and deletes the first
  time it is opened with the flag. The browser's files can still have it for a while, and
  its history has the old addresses: to be sure, clear both for this site in the browser's
  settings.
- Browsers only encrypt on `https://` and on this computer's own address (`localhost`,
  `127.0.0.1`). At any other `http://` address the page writes none of it down, and it is
  gone when the page is closed.
- The page's own settings, such as the text size, stay as they are, and so does the
  link's token, which the page needs to ask for the key. What you download or copy is
  yours to look after.

#### Changing the encryption key

`local-athena cache rekey` gives all that is encrypted a new key: the cache
databases, the events pulled from CloudWatch, dashboard events, notes, silences,
closed findings, the block list, the country rule and the IP sets that are watched, saved queries, the patterns to hide, the allowlist, the team list and its access log, and
the kept reports. No logs are read again, and nothing is lost.

```bash
local-athena cache rekey                                             # a new key in the keychain
```

```bash
local-athena cache rekey --encrypt-cache=env:OLD_KEY --to env:NEW_KEY  # from a key of your own to another
```

- Put the new key where you keep passwords before you start, when it is one of your own:
  local-athena doesn't store it.
- Stop every local-athena that runs with `--encrypt-cache` first; it refuses while one
  is open. `--dry-run` says what there is with which key, and changes nothing.
- Name what you run with: `--cache-dir`, `--db`, `--queries`, `--team-dir`,
  `--alert-report-dir`, `--hide-paths` and `--allowlist`, or the variables for them. The
  folder of reports has no default, so without it the reports keep the old key.
- Each file is written with the new key, read back, and only then put in the old one's
  place. A database takes as much free disk space as it is large while that is done.
- If it is cut short, run the same command again and it goes on from there. Until then
  local-athena won't start with `--encrypt-cache`, as some of it has the one key and some
  the other.
- What neither key opens is left as it is, with a warning.
- The patterns, the allowlist, the saved queries and the team are shared by every cache
  folder that uses the default ones, and have the new key from then on. Change the key of
  the other folders as well, as below.
- What browsers kept of the page has the old key. A page that is open takes it over once
  local-athena runs again with the new one; otherwise the SQL tabs and the queries you ran
  start afresh.
- The keychain has one key for all cache folders. After a change it still has the one
  before, for another folder: `local-athena cache rekey --cache-dir FOLDER --to keychain`
  gives that folder the new one too.
- **The old key still opens what was copied before**: backups, and snapshots of the
  disk. Deleting a file doesn't wipe it either. If the old key got out, delete those
  copies as well.

#### Turning encryption off

`local-athena cache decrypt` writes what is encrypted to disk in plain text, where
local-athena looks for it without `--encrypt-cache`: the patterns to hide, the allowlist,
the team list and its access log, saved queries, dashboard events, notes, silences, closed findings, the
block list, the country rule and the records that are watched, the events pulled from CloudWatch, and the kept reports. Everybody's team link goes on
working.

```bash
local-athena cache decrypt                                 # with the key in the keychain
```

```bash
local-athena cache decrypt --encrypt-cache=env:LOG_CACHE_KEY  # with a key of your own
```

Then start local-athena without `--encrypt-cache`, and without
`LOCAL_ATHENA_ENCRYPT_CACHE`: with either, it encrypts all of it again.

- Stop local-athena first: it refuses while one has the cache open. It says what there is
  and asks before it writes anything; `--dry-run` only says, and `--yes` doesn't ask.
- Name what you run with: `--cache-dir`, `--queries`, `--team-dir`, `--alert-report-dir`,
  `--hide-paths` and `--allowlist`, or the variables for them. The folder of reports has no
  default, so without it the reports stay encrypted.
- Each file is written, readable by you alone (and by the group, in a folder of reports
  that is shared with one), and read back before the encrypted one is deleted. If it is
  cut short, run it again, and it goes on from there.
- **What is there in plain text already** isn't lost: events, notes, silences, closed findings and watched records are put
  together, of two block lists or country rules the one kept last stays, a saved query whose name is taken gets a number after it, and of two reports of
  one name the newer is kept. Where a run without the key has pulled some of a log group
  too, the encrypted events stay, and it says what to do.
- **The cache databases stay encrypted.** The next run without the key reads the logs again,
  into one of its own: it downloads them from S3 this time. It says how to remove the
  encrypted ones, with [`cache clear`](#clearing-the-cache). A database of your own that
  `--db` names is one of them: name another, or delete it.
- With something [hidden](#hidden-paths), the events from CloudWatch still have it in them,
  as they come from AWS. They are in plain text on disk until the next run has read them,
  and [are deleted then](#downloads-with-something-hidden).
- What browsers kept of the page can't be read any more, so its SQL tabs and the queries
  you ran start afresh.
- What the key doesn't open is left as it is, with a warning. Keep the key for as long as
  you have backups from before, or encrypted databases.

**DuckDB's httpfs extension.** DuckDB writes encrypted databases only with
its httpfs extension loaded, so the first run downloads it from
`extensions.duckdb.org` into `--cache-dir/duckdb-extensions` (some
megabytes, once per DuckDB version). DuckDB checks its signature each time
it loads it. On a machine that can't reach the site, copy
`httpfs.duckdb_extension` from another one, for the same platform and
DuckDB version, into that folder.

**How S3 is read.** DuckDB reads the files through a relay that
local-athena runs on `127.0.0.1`. The relay holds your AWS credentials;
DuckDB never gets them, only a key the relay makes for that run, which
signs its requests. The relay passes on only reads (`GET` and `HEAD`)
of objects under the prefix, and listings within it, signed with your
credentials. So no SQL, in the browser or the terminal, can write to the
bucket, delete from it or read anything outside the prefix with them. The
credentials are refreshed as the AWS SDK refreshes them (SSO, assumed
roles).

**What stays in plain text:**

- what you write out yourself: `export` files, `replay` scripts, what
  `report` and `trace` save, `reports export`, `settings print`, the REPL's `.output`,
  and the downloads and reports you save from the browser;
- the text of alerts and the digest, once sent, and a report that is
  [attached to an email](#a-link-instead-of-the-report);
- files of your own that a flag names: `--hide-paths`, `--allowlist`, `--routes`,
  `--sources`, and a `--queries` folder;
- in the team folder, the address the team uses and the self-signed certificate with its
  key, readable by you alone;
- links you open from outside the page, in [the browser's own history](#what-the-browser-keeps);
- the [redaction key](#redacted-copies) and the `--keep-token` token,
  each readable by you alone;
- public data: GeoIP databases, IP range lists and the httpfs extension.

It doesn't go with `--lazy`, which reads the files on every query and keeps
nothing. Memory the system swaps out is not covered: for that, and for
the files you write yourself, use full-disk encryption (FileVault,
BitLocker, LUKS).

## Development

```bash
make test      # go vet + go test ./...
make build     # ./local-athena
make demo      # build, write sample logs, open the UI
make build-linux  # portable Linux binary in dist/ (needs Docker)
make docker    # Docker image local-athena:dev, built from source
```

A plain `go build` on Linux ties the binary to your machine's glibc and
libstdc++, so it may not start on older distros. `scripts/build-linux.sh`
(what releases use) builds inside the manylinux_2_28 image instead, and fails
if the result needs anything newer than glibc 2.28.

On Windows, build with `scripts/build-windows.sh` from Git Bash, with a
MinGW-w64 GCC on `PATH` that matches DuckDB's prebuilt library (UCRT, emulated
TLS), such as the one preinstalled on GitHub's `windows-2025` runners. MSVC
can't link DuckDB's library, and neither can MSYS2's current GCC (16+). The
script links everything statically and checks that the `.exe` needs no MinGW
DLLs.

Layout: `internal/alb` (log format and parsing SQL), `internal/engine`
(DuckDB, import, queries), `internal/s3sync`, `internal/server` (HTTP API and
the embedded UI in `static/`), `internal/repl`, `internal/sample`,
`internal/geoip` (`.mmdb` lookups and the DB-IP download), `internal/useragent`
(User-Agent parsing with ua-parser's bundled rules), `internal/report` (the
`report` command: the UI's own script, run without a browser on the small
stand-in for one in `dom.js`, so a page change that uses something new of the
browser's may need it there too; its tests say so). `scripts/worldmap` makes the
outlines on [the map](#the-map) from Natural Earth's.

### Releases

Every push to `main` runs the tests, then `scripts/next-version.sh` picks the
next version from the commit messages since the last `v*` tag, following
[Conventional Commits](https://www.conventionalcommits.org):

| Commit | Bump |
|---|---|
| `fix: …`, `chore: …`, anything else | patch |
| `feat: …` | minor |
| `feat!: …` or a `BREAKING CHANGE:` footer | major (minor while the version is 0.x) |

The workflow pushes the tag, builds Linux, macOS and Windows binaries on native runners,
and publishes a GitHub release with them and a `checksums.txt`. It also
pushes a Docker image of the Linux binaries to `ghcr.io/<owner>/local-athena`,
tagged `X.Y.Z`, `X.Y` and `latest` (the Dockerfile's `release` target, so
nothing is compiled under emulation). The first
release is `v0.1.0`. Put `[skip release]` in a commit message to leave that
commit out. When two merges land close together, only the newer one is
released, and its release takes in both: a run whose commit `main` has
already moved past releases nothing. To force a bump, run the **Release**
workflow by hand from `main`; that works on an already released commit
too, to re-cut it as a minor or major version.

Each release also carries a Scoop manifest, `local-athena.json`, and writes
the Homebrew formula to `Formula/local-athena.rb` in the
`<owner>/homebrew-tap` repository, both made by `scripts/packages.sh` from
`checksums.txt`. The formula needs a token, as the workflow's own can't
write to another repository: make a fine-grained personal access token for
the tap repository alone with **Contents: Read and write**, and save it in
this repository's Actions secrets as `HOMEBREW_TAP_TOKEN`. Only the job
that updates the tap sees it. Without it, releases go out as before and the
job summary says the tap was left alone.

Each archive also gets a signed build provenance attestation, which says
the release workflow built it from that commit. To check a download:

```bash
gh attestation verify local-athena_<version>_linux_amd64.tar.gz --repo pcmerc/local-athena
```

The workflows pin every action to a commit and every base image to a
digest, and check out the code without keeping the token (only the job that
pushes the tag keeps it). Dependabot opens a pull request when a pinned
action, image or Go module has an update; the manylinux image in
`scripts/build-linux.sh` is moved by hand.

## License

Copyright (C) 2026 the local-athena authors.

local-athena is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version (SPDX: `GPL-3.0-or-later`). It is distributed in the hope
that it will be useful, but without any warranty; without even the implied
warranty of merchantability or fitness for a particular purpose. The full
text is in [`LICENSE`](LICENSE), which also ships in every release archive,
the Homebrew and Scoop packages, and the Docker image
(`/usr/share/doc/local-athena/`).

What it's built from keeps its own license:

| Part | License |
|---|---|
| ua-parser's rules, bundled in `internal/useragent` | Apache License 2.0 (`LICENSE-uap-core`) |
| DuckDB and the Go modules it links (see `go.mod`) | MIT, BSD, ISC or Apache License 2.0, each its own |
| The US Census Bureau's lists of names of 1990, part of `internal/people` | in the public domain |
| The outlines of the countries on the map, from [Natural Earth](https://www.naturalearthdata.com) | in the public domain |
| DB-IP's geolocation data, which `geoip download` fetches (not bundled) | CC BY 4.0 |

All of these can be combined with GPLv3.
