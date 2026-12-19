# local-athena

Query AWS Application Load Balancer access logs with SQL on your own machine:
point it at a folder (or an `s3://` prefix) and a SQL editor opens in your
browser. It works like Athena, without the Glue table, partitions or per-query
bill.

```bash
local-athena ./logs
```

Under the hood it's a single Go binary with [DuckDB](https://duckdb.org)
built in. The first run parses every `.log.gz` / `.log` file into a local
cache, so queries take milliseconds. Later runs import only the files that
are new.

## Install

Download a binary from the [releases page](../../releases): Linux and macOS
(amd64 and arm64) and Windows (amd64, a single `.exe` in a zip). The Linux
builds run on any distro with glibc 2.28 or newer, such as Ubuntu 20.04+,
Debian 10+, RHEL 8+ and Amazon Linux 2. There is also a [Docker
image](#docker). Or build it yourself with Go 1.26+ and a C compiler (DuckDB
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

Any folder layout works. Hidden files and folders are skipped.

### Straight from S3

```bash
local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --since 7d
```

This uses your normal AWS credentials (environment variables,
`~/.aws/config`, SSO, `--profile`). It needs `s3:ListBucket` and
`s3:GetObject`, and it detects the bucket's region. New files are downloaded
to `--cache-dir` (default `~/.cache/local-athena/s3/…`) and then imported;
files you already have are never downloaded again. With `--since` and a
prefix that ends at the region folder, it lists only the day folders it
needs, not the bucket's whole history. Press **Reload logs** in the UI to
pull new files.

`--s3-endpoint http://localhost:9000` points it at MinIO, LocalStack and
similar services.

### Try it without AWS

```bash
local-athena sample ./demo-logs --days 3 --rows 50000
local-athena ./demo-logs
```

## Docker

Each release is also an image for amd64 and arm64 on the GitHub Container
Registry:

```bash
docker run --rm -p 127.0.0.1:8642:8642 \
  -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache \
  ghcr.io/pcmerc/local-athena
```

Then open <http://localhost:8642>. The container reads logs from `/data` and
keeps the parsed-log cache, S3 downloads and REPL history in `/cache`; with a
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

For S3, hand the container your credentials as environment variables. This
works for SSO and assumed roles too:

```bash
eval "$(aws configure export-credentials --format env)"   # add --profile NAME if needed
docker run --rm -p 127.0.0.1:8642:8642 -v local-athena-cache:/cache \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  ghcr.io/pcmerc/local-athena s3://my-bucket/AWSLogs/123456789012/elasticloadbalancing/us-east-1/ --since 7d
```

Good to know:

- Inside the container the UI listens on `0.0.0.0` so the published port can
  reach it. `-p 127.0.0.1:…` keeps it on your machine; `-p 8642:8642` would
  share it with your network. Either way it answers only to `localhost`, IP
  addresses and the host's own name; reaching it by another DNS name (say,
  behind a proxy) needs `--allow-host that.name`.
- The URL it prints uses the container's port. If you publish another one
  (`-p 127.0.0.1:9000:8642`), open that instead.
- It runs as a non-root user (uid 65532) on a distroless base, with no shell.
  Your logs only need to be world-readable. To write into a bind mount, as
  `sample` does or with a host folder for `/cache`, add
  `--user "$(id -u):$(id -g)"`.
- The image sets its defaults through environment variables
  (`LOCAL_ATHENA_SOURCE=/data`, `LOCAL_ATHENA_HOST=0.0.0.0`,
  `LOCAL_ATHENA_NO_BROWSER=true`, `LOCAL_ATHENA_CACHE_DIR=/cache`). Every
  flag works that way, e.g. `-e LOCAL_ATHENA_MEMORY_LIMIT=4GB`.

### Docker Compose

[`docker-compose.yml`](docker-compose.yml) sets all of that up: the port on
`127.0.0.1`, your logs read-only on `/data`, and a named volume for the cache.

```bash
LOGS=./logs docker compose up        # then open http://localhost:8642
```

`LOGS`, `SOURCE` (an `s3://` prefix instead of a folder), `SINCE`, `PORT` and
`IMAGE` come from your shell or a `.env` file, and AWS credentials pass
through when set. `docker compose up --build` builds the image from your
checkout instead of pulling it; `docker compose down -v` also deletes the
cache.

To build the image yourself: `docker build -t local-athena .`

## The browser UI

It opens on the **Dashboard**, built for "what just happened?":

- Six figures for the time range: requests, 5xx and 4xx rates (5xx split into
  the load balancer's own and the targets'), p95 and p99 target response
  time, and distinct clients, each compared with the same length of time just
  before.
- Charts of requests by status, error rate and p50/p95/p99 response time,
  with the worst bucket called out. Drag across a chart to zoom in, or click a
  bar to look at the few minutes around it at finer resolution. **Back**
  (or `Esc`) undoes it.
- Tables of errors by status and reason, paths with the most errors and the
  slowest paths (numbers and UUIDs grouped, so `/orders/{n}`), targets,
  clients and user agents. Click a row to filter the whole dashboard by it;
  **Open in SQL** takes the panel's query to the editor.
- Ranges from the last 15 minutes to the last 7 days *of the logs* (not of the
  clock, since logs are often a few days old), all of them, or exact UTC
  times. With several load balancers in the logs, a picker narrows to one.

`local-athena sample` stages a 30-minute outage at 14:05 UTC on its last day
(one target failing, the rest slowing down) to try this on.

The **SQL** view:

- SQL editor with highlighting, tabs that survive a page reload, and
  `Ctrl/⌘+Enter` to run (it runs the selection if there is one).
- Tables sidebar: every column with its type and meaning. Click a column to
  insert it, or *preview* to see the first rows.
- Sample queries: requests per day, status codes, top IPs, p50/p95/p99 by
  path, 5xx errors, traffic per minute, and more.
- Results grid: click a header to sort, click a cell to expand it, **Copy**
  as tab-separated text, **Download CSV** for every row (not just the ones
  shown).
- **Chart** any result: a line over time when there's a time column, bars per
  value otherwise. Pick the X column and which number columns to plot; each
  tab remembers its choice.
- Progress bar and **Cancel** for long queries, plus a history of what you ran.

The server listens on `127.0.0.1` only, checks the `Host` header (so other
websites can't reach it through DNS rebinding), and requires a random token
generated on each run. The `Host` check stays on with `--host 0.0.0.0` too:
besides `localhost` it accepts IP addresses and the machine's hostname, plus
any names you give with `--allow-host`.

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
| `.mode table\|csv\|tsv\|json\|jsonl\|line` | output format |
| `.limit N` | most rows shown (0 = all) |
| `.output FILE` | write results to a file (`.output` alone to go back) |
| `.timer on` | show query times |
| `.reload` | import new log files |

## The table

Everything lands in `alb_logs`, one row per request, with typed columns:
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
and any field newer than this tool ends up in `extra`. Lines that don't look
like ALB logs go to `alb_logs_unparsed` with their file name, so nothing is
dropped silently. Files that aren't valid UTF-8 are read as Latin-1 instead of
failing the import.

Files are read by what their first bytes say, not by their name: a `.log.gz`
that is really plain text, or a gzipped `.log`, imports fine, and empty files
import as no rows. A file that can't be read at all (a truncated or corrupt
gzip, binary data) is skipped with a warning that names it and says why; the
rest of the import goes on, and skipped files are tried again on the next
start. In the web UI they show up as "unreadable files" next to the row count.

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

## Flags

| Flag | Default | |
|---|---|---|
| `--since`, `--until` | | only files from these UTC days (`2026-12-01`, or `7d` for the last 7 days), judged by the `YYYY/MM/DD` folders |
| `--port`, `--host` | `8642`, `127.0.0.1` | web UI address (the next free port is used if taken) |
| `--allow-host` | | extra names the UI may be reached by, comma-separated (`*` for any) |
| `--no-browser` | | just print the URL |
| `--repl`, `-e SQL`, `--format`, `--limit` | | terminal modes (see above) |
| `--db PATH` | one file per source under `--cache-dir/db` | where the parsed logs are cached |
| `--no-cache` | | keep parsed logs in memory only |
| `--lazy` | | don't import; parse the files on every query (like Athena; slower) |
| `--rebuild` | | throw the cache away and import everything again |
| `--table` | `alb_logs` | table name |
| `--cache-dir` | `~/.cache/local-athena` | S3 downloads, cache databases, REPL history |
| `--profile`, `--region`, `--s3-endpoint` | | S3 access |
| `--threads`, `--memory-limit` | all cores, 80% of RAM | DuckDB tuning |

Every flag can also be set in the environment as `LOCAL_ATHENA_<FLAG>`
(`LOCAL_ATHENA_PORT=9000`, `LOCAL_ATHENA_NO_BROWSER=true`), and the source as
`LOCAL_ATHENA_SOURCE`. Flags on the command line win.

How the cache behaves: files are tracked by path, size and modification time.
New files are imported, changed files are re-imported, and files that
disappeared (or now fall outside `--since`/`--until`) are removed from the
table, so the table always matches what is on disk. The cache is a regular
DuckDB database, so you can open it with the `duckdb` CLI as well. Only one
process can have it open for writing at a time.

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
the embedded UI in `static/`), `internal/repl`, `internal/sample`.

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
commit out. To force a bump, run the **Release** workflow by hand.
