// Package engine loads ALB access logs into DuckDB and runs SQL over them.
package engine

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/duckdb/duckdb-go/v2/mapping"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/routes"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// ErrCancelled is returned by a query stopped with Cancel.
var ErrCancelled = errors.New("query cancelled")

// ErrNoLogs means the source holds no log files of a known format.
var ErrNoLogs = errors.New("no log files (" + logformat.HTTPLogs + ", NLB, ALB connection, WAF, VPC Flow Logs, Transit Gateway, Network Firewall, Route 53 Resolver, CloudTrail, GuardDuty, Security Hub or CloudWatch) found")

const (
	filesTable = "_local_athena_files"
	metaTable  = "_local_athena_meta"
)

// Options configure an Engine.
type Options struct {
	// Source is a local directory (or single file) of AWS logs.
	Source string
	// SourceLabel replaces Source at the start of each source_file value,
	// e.g. "s3://bucket/prefix" for files synced from S3. Default: Source.
	SourceLabel string
	// Format reads every file as this format (a logformat name) instead of
	// detecting each file's format. "" detects.
	Format string
	// Table names the parsed table when there is one kind of log. Default:
	// the format's, such as alb_logs or cloudfront_logs.
	Table string
	// DBPath is the DuckDB file that caches parsed rows. "" keeps everything
	// in memory, so every start re-reads every file.
	DBPath string
	// CopyDir, if set, is where a run that finds DBPath open in another
	// process puts a copy of it to work on, for as long as it runs; without
	// it, that is an error. See cachecopy.go.
	CopyDir string
	// EncryptionKey, if set, encrypts DBPath (and its write-ahead log)
	// with AES-GCM, DuckDB's own encryption, and the temporary files
	// DuckDB spills to with a key of their own. DuckDB writes encrypted
	// files only with its httpfs extension loaded: from ExtensionDir, or
	// downloaded by FetchExtension. Not with Lazy. See encrypt.go.
	EncryptionKey string
	// ExtensionDir is where DuckDB keeps extensions; "" is its own
	// (~/.duckdb/extensions).
	ExtensionDir string
	// FetchExtension, if set, downloads an extension DuckDB lacks into a
	// new file in dir and returns its path (duckext.Fetcher.Fetch).
	FetchExtension func(ctx context.Context, version, platform, name, dir string) (string, error)
	// TempDir is where DuckDB spills to with EncryptionKey and no DBPath;
	// "" is DuckDB's default (.tmp in the working directory).
	TempDir string
	// EventsKey, if set, encrypts the EventsPath file.
	EventsKey *sealed.Key
	// EventsWere, SilencesWere, ClosedWere and BlockedWere are the plain
	// files that runs without EventsKey kept these in: what they have is
	// taken over into EventsPath, SilencesPath, ClosedPath and BlockedPath,
	// and they are deleted. With LeavePlain it is only read, for a run next
	// to which another may have the sealed files open.
	EventsWere, SilencesWere, ClosedWere, BlockedWere string
	LeavePlain                                        bool
	// Lazy maps the files as views and parses them on every query instead
	// of importing them. Implies an in-memory database.
	Lazy bool
	// Background: what takes long and isn't needed at once, such as
	// reading who was flagged on earlier days (offenders.go), goes on next
	// to what is asked for, for a run that stays. Otherwise it is waited
	// for.
	Background bool
	// Rebuild drops cached rows and imports every file again.
	Rebuild bool
	// Dates limits which files are read, by their YYYY/MM/DD folders.
	Dates DateRange
	// Keep, if set, keeps only that much of the logs: every Load drops
	// rows older than the newest log less Keep (or now less Keep, if that
	// is earlier) from the tables and their summaries, and deletes the old
	// files of Mirror sources. See keep.go. Not with Lazy.
	Keep time.Duration
	// KeepBytes, if set, keeps only as much of the logs as fits in that
	// many bytes: the cache file's used space and the downloaded copies,
	// cut at the earliest hour that fits (the newest hour always stays).
	// With Keep too, the later of the two cuts wins. See keep.go.
	KeepBytes int64
	// KeepHold leaves the keep as an earlier run left it, for a preview of
	// another (KeepPreview, --keep-preview): Load reads the days that run
	// kept, cuts nothing, deletes no copies and brings back nothing cut.
	// Keep and KeepBytes are not used with it.
	KeepHold bool
	// CostPrices, if set, are prices Cost uses in place of the list
	// prices (--alb-price, --cloudfront-price).
	CostPrices *CostPrices
	// RealtimeSampling is the percent of requests CloudFront's real-time
	// logs hold (--realtime-sampling), for Cost to count them up; zero is
	// all of them.
	RealtimeSampling int
	// AthenaPrice is the dollars a TB scanned that AthenaCost uses; zero
	// is DefaultAthenaPrice.
	AthenaPrice float64
	// Threads and MemoryLimit tune DuckDB; zero values keep its defaults.
	Threads     int
	MemoryLimit string
	// NamePrefix keeps only files whose path under Source starts with it
	// (slash-separated), e.g. the "2026/12/1" of s3://b/.../2026/12/1.
	NamePrefix string
	// Sources, if given, are read together in place of Source, SourceLabel
	// and NamePrefix: logs of one kind go into one table whichever source
	// they came from, source_file says which, and log_source(source_file)
	// gives the source's short name.
	Sources []Source
	// Hide, if set, is the file of paths to hide: they are masked as the
	// logs are read, before anything is stored. See hide.go.
	Hide *hidepaths.File
	// Ear, if set, is told which words strict messages hides, as the logs
	// are read. They are in the clear: it is for the one command that lists
	// them where local-athena runs.
	Ear *hidepaths.Ear
	// HideOff shows the paths again that a cache was made to hide; without
	// it, opening that cache with nothing to hide is an error.
	HideOff bool
	// KeepDownloads keeps the files of Fetched sources though something is
	// hidden, which those files still hold.
	KeepDownloads bool
	// SharedDownloads says that other caches read those files too, which
	// keeps them.
	SharedDownloads bool
	// GeoIP, if set, answers the geo_ SQL functions and adds countries and
	// networks to the dashboard. The engine does not close it.
	GeoIP *geoip.DB
	// IPRanges, if set, tells real crawlers from ones that only say so and
	// labels cloud addresses (ip_crawler, ip_cloud, fake_bot).
	IPRanges *ipranges.Set
	// Routes, if set, group paths the way the app names them (--routes).
	Routes *routes.Set
	// Refresh, if set, runs at the start of every Load (an S3 sync, say),
	// given the days of files the load reads: Dates, narrowed by Keep.
	Refresh func(context.Context, DateRange) error
	// Progress, if set, is told how an import is going.
	Progress func(LoadProgress)
	// EventFiles are CSV files of events to mark on the charts (time,
	// label), read again on every Load.
	EventFiles []string
	// EventsPath is the JSON file events added in the UI are saved in; ""
	// means they can't be added.
	EventsPath string
	// EventsRead: they are only read, by a command that leaves none behind.
	EventsRead bool
	// EventsSealed: there are some, encrypted, that this run has no key for.
	EventsSealed bool
	// Alerts are checked at the end of every Load; OnAlert, if set, is told
	// when one starts or stops firing.
	Alerts  []AlertRule
	OnAlert func(AlertChange)
	// AlertQuiet is how long an alert must stay clear to be resolved: one
	// that comes back sooner carries on, reported once.
	AlertQuiet time.Duration
	// NoAlertCauses leaves out of the alerts and the digest what is behind
	// the failed requests: errors the applications logged, and targets
	// failing their health checks.
	NoAlertCauses bool
	// Maintenance windows silence every alert while they last; SilencesPath
	// is the JSON file the silences set on the page are saved in (sealed
	// with EventsKey if set), "" for none. See silence.go.
	Maintenance  []Maintenance
	SilencesPath string
	// ClosedPath is the JSON file the findings closed on the page are saved
	// in (sealed with EventsKey if set), "" for none. See closing.go.
	ClosedPath string
	// BlockedPath is the JSON file the block list kept for the blocklist
	// alert is in (sealed with EventsKey if set), "" for none, and Blocklist
	// a file the list is taken from, whenever that changes. CountryRule is a
	// rule on countries kept next to it: those, or a file with one
	// (countrykept.go). BlockedSealed: there is one, encrypted, that this run
	// has no key for. See blockkept.go.
	BlockedPath string
	Blocklist   string
	CountryRule string
	// KnownSets is a file with the IP sets of known-good addresses that rule
	// leaves alone, which the digest compares the allowlist with.
	KnownSets     string
	BlockedSealed bool
	// SLOs are objectives the dashboard shows the error budget of; for
	// alerts on them, add BurnRules(SLOs) to Alerts.
	SLOs []SLO
	// CallRules pick the CloudTrail calls the dashboard marks on its
	// charts (DefaultCallRules, say); none marks none.
	CallRules []CallRule
	// Redactor, if set, makes redacted copies: ExportRedactedCSV,
	// RedactedCurl, and labels in a filter turned back into the values.
	Redactor *redact.Redactor
	// HideKey reads the key for the labels addresses read as, when Hide
	// says to keep none, and for the codes that different hidden paths are
	// counted by.
	HideKey func() (*redact.Redactor, error)
	// Allowlist, if set, names known-good clients: the suspicious clients,
	// attack attempts and login abuse panels, the blocklist, the suspects
	// alert and the digest leave out the requests it covers. It is read
	// again when it changes.
	Allowlist *allowlist.File
	// LoginPaths (--login-paths) are more paths that logins are sent to,
	// each exact or ending in * for those under it (ParseLoginPaths): the
	// login abuse panel and the logins alert rule add them to the ones
	// found by their look.
	LoginPaths []string
	// TrapPaths (--trap-paths) are paths no person would open, in the same
	// form (ParseTrapPaths): whoever asks for one is a suspicious client.
	TrapPaths []string
	// Countries (--countries) are the two-letter codes of the countries you
	// serve (ParseCountries): with GeoIP, requests and logins from others
	// are listed.
	Countries []string
	// RollupRows is how many rows an HTTP log table needs before it gets
	// per-minute summaries, which long dashboard ranges read: 0 means
	// DefaultRollupRows, -1 never. Lazy tables never have them.
	RollupRows int64
}

// Source is one place logs are read from.
type Source struct {
	// Path is a local directory or single file of AWS logs.
	Path string
	// Label replaces the folder at the start of each source_file value,
	// e.g. "s3://bucket/prefix" for files synced from S3. Default: the
	// folder (the file's, for a single file).
	Label string
	// NamePrefix keeps only files whose path under the folder starts with
	// it (slash-separated).
	NamePrefix string
	// Mirror says the folder holds copies local-athena downloaded (from
	// S3), which Options.Keep may delete once they are old. The files of a
	// folder that is not a Mirror are never touched.
	Mirror bool
	// Fetched, if set, says that local-athena brought the files here: with
	// something to hide, they are deleted once they are read, but for
	// Options.KeepDownloads. See downloads.go.
	Fetched *Fetched
	// Name is the source's short name: what log_source(source_file) gives
	// its rows, and the dashboard's Source filter lists. Sources may share
	// one, to count as one (say, an account's load balancers). Default:
	// worked out from the label or the folder.
	Name string
	// Account is the AWS account the logs are from, for log_account(), when
	// their paths don't say (log groups). Paths with AWSLogs/ACCOUNT/ in
	// them, as AWS writes logs to S3, do.
	Account string
	// Remote, if set, reads the logs in place, from object storage (S3)
	// through DuckDB's httpfs extension, so nothing is downloaded to disk:
	// Path is then the URI files are under (s3://bucket/prefix), and
	// source_file starts with Label if it is set, the URI if not; Mirror is
	// unused. See remote.go.
	Remote Remote
}

// source is a Source as the engine uses it.
type source struct {
	path     string   // absolute
	real     string   // path with links followed
	dir      bool     // path is a directory
	root     string   // absolute, slash-separated directory, no trailing slash
	label    string   // what root becomes in source_file
	prefixes []string // NamePrefixes; none means every file
	name     string   // short name, for log_source and the dashboard filter
	named    bool     // name is Source.Name, not worked out
	account  string   // Source.Account
	mirror   bool     // Source.Mirror
	fetched  *Fetched // Source.Fetched
	remote   Remote   // Source.Remote; root is then its URI
	secret   string   // with remote: the name of its DuckDB secret
}

// LoadProgress reports import progress.
type LoadProgress struct {
	FilesDone, FilesTotal int
	BytesDone, BytesTotal int64
}

// LoadStats describe the data after a load.
type LoadStats struct {
	FilesTotal     int     `json:"files"`
	FilesLoadedNow int     `json:"files_loaded_now"`
	FilesRemoved   int     `json:"files_removed"`
	Rows           int64   `json:"rows"`
	UnparsedRows   int64   `json:"unparsed_rows"`
	Seconds        float64 `json:"load_seconds"`
	MinTime        any     `json:"min_time"`
	MaxTime        any     `json:"max_time"`
	Rebuilt        string  `json:"rebuilt,omitempty"`
	// RollupsBuilt names the tables whose per-minute summaries this load
	// built from scratch, in RollupSeconds.
	RollupsBuilt  []string `json:"rollups_built,omitempty"`
	RollupSeconds float64  `json:"rollup_seconds,omitempty"`
	// Generation goes up by one with every load that changed the data.
	Generation uint64 `json:"generation"`
	// One entry per log table, in order.
	Tables []TableStats `json:"tables"`
	// Files whose format was not recognised, left out (Unknown: the first 5).
	FilesUnknown int      `json:"files_unknown,omitempty"`
	Unknown      []string `json:"unknown,omitempty"`

	minT, maxT time.Time
	// hide is what the reasons files were skipped for are shown through.
	hide func() *hidepaths.Rules
	// HideProblem says what kept a change of the paths to hide from being
	// read, or the old text from being cleared from the cache.
	HideProblem string `json:"hide_problem,omitempty"`
	// Files that could not be read (empty, corrupt or truncated gzip, ...).
	// Skipped lists at most the first 20; FilesSkipped counts them all.
	FilesSkipped int           `json:"files_skipped,omitempty"`
	Skipped      []SkippedFile `json:"skipped,omitempty"`
	// With Options.Keep: where the tables were cut (rows before it were
	// dropped), how many rows this load dropped, and how many downloaded
	// copies it deleted, of how many bytes.
	KeptFrom         string `json:"kept_from,omitempty"`
	RowsDropped      int64  `json:"rows_dropped,omitempty"`
	CopiesDeleted    int    `json:"copies_deleted,omitempty"`
	CopyBytesDeleted int64  `json:"copy_bytes_deleted,omitempty"`
	// The Fetched files this load deleted once they were read, how many it
	// couldn't read and left there, and what kept it from deleting
	// (Options.Hide). MaskedFiles are those deleted earlier whose rows it
	// masked by other rules than they were read with.
	DownloadsDeleted     int    `json:"downloads_deleted,omitempty"`
	DownloadBytesDeleted int64  `json:"download_bytes_deleted,omitempty"`
	DownloadsUnread      int    `json:"downloads_unread,omitempty"`
	DownloadsLeft        string `json:"downloads_left,omitempty"`
	MaskedFiles          int    `json:"masked_files,omitempty"`
	// With Options.KeepBytes: about how much the kept logs take (the
	// cache file's share and the copies), and whether the newest hour
	// alone takes more than the limit (it is kept all the same).
	KeptBytes int64 `json:"kept_bytes,omitempty"`
	KeepOver  bool  `json:"keep_over,omitempty"`
}

// Engine owns the DuckDB database.
type Engine struct {
	opts Options
	db   *sql.DB
	// sources in the order given; byRoot is the same, the longest root
	// first, for finding a file's.
	sources []*source
	byRoot  []*source
	version string
	macros  []string

	loadMu  sync.Mutex
	statsMu sync.RWMutex // guards stats, tables, generation, changedAt and rollups
	stats   LoadStats
	tables  []*tableSet
	// rollups: the tables whose per-minute summaries are up to date;
	// hourlies, those whose hourly summaries of paths and targets are.
	rollups, hourlies map[string]bool
	// generation counts the loads that changed the data; changedAt is the
	// last such load's time.
	generation uint64
	changedAt  time.Time

	// Where Options.Keep last cut the tables, and the newest log it
	// counted from (keep.go); keepRead: read from the meta table;
	// keepSwept: the first day kept when the downloads were last looked
	// through; keepSize and keepSizeCut: the size limit then, and where it
	// alone cut; keepSized: this process measured the sizes since the
	// data last changed, giving keepSizeCut, keptBytes and keepOver.
	// Load's.
	keepRead                       bool
	keepNewest, keepCut, keepSwept time.Time
	keepSize, keptBytes            int64
	keepSizeCut                    time.Time
	keepSized, keepOver            bool

	followMu sync.Mutex
	follow   *FollowStatus
	wake     chan struct{} // Wake: check now

	evMu          sync.RWMutex // guards the five below
	fileEvents    []Event
	uiEvents      []Event
	uiEventsStamp os.FileInfo // of the file they are in, when it was last read or written
	fileEventsErr string
	uiEventsErr   string
	viewMu        sync.Mutex // one events view update at a time

	// seenUsers is who the application's log named at each address
	// (countrykept.go).
	seenMu    sync.Mutex
	seenUsers *usersSeen

	usualMu sync.Mutex
	usualBy map[string]*usualCountries // by table and window (newcountries.go)

	alertMu      sync.Mutex // guards the five below
	alertState   map[string]*alertState
	alertTables  []string
	alertHistory []*AlertEpisode // oldest first, at most maxAlertHistory
	silences     []Silence
	silencesErr  string // why the silences file can't be read

	// closedFindings are the findings closed here (closing.go); closedMu is
	// held while they are changed, and guards closedErr.
	closedFindings atomic.Pointer[closings]
	closedMu       sync.Mutex
	closedErr      string      // why the file of them can't be read
	closedStamp    os.FileInfo // of that file when it was last read, nil for none
	closedWas      []Closing   // those of a plain file left as it is (takePlain)

	// blocked is the block list that is kept (blockkept.go), or nil.
	blockedMu    sync.Mutex // guards those below
	blocked      *keptList
	blockedErr   string      // why the file of it can't be read
	blockedStamp os.FileInfo // of that file when it was last read, nil for none
	blockFrom    blockSource // the file Blocklist names
	ruleFrom     blockSource // and CountryRule's
	knownFrom    blockSource // and KnownSets'
	blockUnread  int         // how much of it looks like an address and isn't one
	watchErr     string      // why the watched records can't be told (watched.go)
	watching     atomic.Pointer[watchList]

	partMu    sync.Mutex                  // guards the two below
	partsIn   map[partKey]map[string]bool // the tables with a part of the logs in them, see partIn
	partsInAt uint64                      // the generation that is for

	runMu   sync.Mutex
	running map[string]*runningQuery
	// Queries run through run, those that failed (not cancelled) and the
	// time they took, for Metrics.
	queriesRun, queriesFailed, queryNanos atomic.Int64
	started                               time.Time

	hideState // the paths to hide (hide.go)
	downloads // the files deleted once they were read (downloads.go)

	record recordState // who was flagged on each day (offenders.go)
	opened recordState // and how many records each user opened (manyrecords.go)

	securityLeft []LeftOut // what --alert security can't watch for

	redactOnceState // the redacting SQL function, for export --redact

	// With Options.EncryptionKey: the first connection attaches the
	// encrypted cache, and every later one fails as it did (encrypt.go).
	encOnce sync.Once
	encErr  error
	// With Options.CopyDir: the copy of the cache this engine opened, and
	// the folder it is in.
	copied  *CacheCopy
	taken   TakenOver
	copyDir string
	// The files of Remote sources this Load listed, by path, and the
	// first bytes read of those whose name doesn't say what they are.
	// Load's.
	remoteFiles map[string]RemoteFile
	// The kind of log each flow log is, by its ID (see nameFormat). Load's.
	alikeNames  map[string]*logformat.Format
	remoteHeads map[string][]byte
}

type runningQuery struct {
	sql     string
	started time.Time
	cancel  context.CancelFunc
	native  mapping.Connection
	hasConn bool
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Open creates an Engine. Call Load before querying.
func Open(opts Options) (*Engine, error) {
	e, err := openHiding(opts)
	if err != nil && opts.CopyDir != "" && errors.As(err, &inUseError{}) {
		return openCopy(opts)
	}
	return e, err
}

func openEngine(opts Options) (*Engine, error) {
	if opts.Table != "" && !identRe.MatchString(opts.Table) {
		return nil, fmt.Errorf("table name must be a plain identifier: %q", opts.Table)
	}
	if opts.Format != "" {
		f := logformat.ByName(opts.Format)
		if f == nil {
			return nil, fmt.Errorf("unknown log format %q: use one of %s", opts.Format, strings.Join(logformat.Names(), ", "))
		}
		opts.Format = f.Name
	}
	var hide *hidepaths.Rules
	if opts.Hide != nil && !opts.HideOff {
		hide = opts.Hide.Rules()
	}
	alerts, left, err := expandSecurity(opts.Alerts, &opts, hide)
	if err != nil {
		return nil, err
	}
	opts.Alerts = alerts
	if err := checkRuleRoutes(opts.Alerts, opts.SLOs, opts.Routes, hide); err != nil {
		return nil, err
	}
	if err := checkTraps(opts.TrapPaths, hide); err != nil {
		return nil, err
	}
	if err := ruleSettings(opts.Alerts, &opts, hide); err != nil {
		return nil, err
	}
	if opts.Redactor != nil && opts.Routes != nil {
		// A redacted path a route matches is the route.
		opts.Redactor = opts.Redactor.WithRoutes(opts.Routes.Match)
	}
	if opts.Lazy {
		if opts.EncryptionKey != "" {
			return nil, errors.New("an encrypted cache can't be used with --lazy, which reads the files on every query: drop one or the other")
		}
		opts.DBPath = ""
	}
	sources, err := openSources(opts)
	if err != nil {
		return nil, err
	}
	// What the rest of the engine reads as the source, when there is one.
	opts.Source, opts.SourceLabel, opts.NamePrefix = sources[0].path, sources[0].label, ""
	e := &Engine{
		wake:    make(chan struct{}, 1),
		opts:    opts,
		sources: sources,
		byRoot:  append([]*source(nil), sources...),
		running: map[string]*runningQuery{},
		started: time.Now(),

		securityLeft: left,
	}
	e.stand = map[string]map[string]bool{}
	e.record.init()
	e.opened.init()
	sort.SliceStable(e.byRoot, func(i, j int) bool { return len(e.byRoot[i].root) > len(e.byRoot[j].root) })
	if err := e.findMissingMacros(); err != nil {
		return nil, err
	}
	if err := e.checkParts(); err != nil {
		return nil, err
	}

	if opts.EncryptionKey != "" || e.hasRemote() {
		// Encrypting, and reading S3 in place, both need httpfs.
		if err := e.prepareHTTPFS(context.Background()); err != nil {
			return nil, err
		}
	}
	dsn := ""
	if opts.DBPath != "" && opts.EncryptionKey == "" {
		// DuckDB reads everything after a "?" as settings, not as the path.
		if strings.Contains(opts.DBPath, "?") {
			return nil, fmt.Errorf("the cache path %s has a ? in it, which DuckDB cannot open; use --db or --cache-dir with another path", opts.DBPath)
		}
		if err := os.MkdirAll(filepath.Dir(opts.DBPath), 0o700); err != nil {
			return nil, err
		}
		dsn = opts.DBPath
	} else if opts.DBPath != "" {
		// Attached by initConn, with the key (encrypt.go).
		if err := os.MkdirAll(filepath.Dir(opts.DBPath), 0o700); err != nil {
			return nil, err
		}
	}
	q := url.Values{}
	// Community extensions are not reviewed by DuckDB, and some run
	// commands (shellfs). This can only be set when the database opens.
	q.Set("allow_community_extensions", "false")
	if opts.Threads > 0 {
		q.Set("threads", fmt.Sprint(opts.Threads))
	}
	if opts.MemoryLimit != "" {
		q.Set("memory_limit", opts.MemoryLimit)
	}
	if len(q) > 0 {
		dsn += "?" + q.Encode()
	}
	conn, err := duckdb.NewConnector(dsn, e.initConn)
	if err != nil {
		return nil, e.openError(err)
	}
	e.db = sql.OpenDB(conn)
	if err := e.db.QueryRow("SELECT version()").Scan(&e.version); err != nil {
		e.db.Close()
		return nil, e.openError(err)
	}
	if err := e.remoteSettings(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerGeo(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerRanges(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerNet(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerLogFuncs(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerAllow(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerClosed(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerUA(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerURLScan(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerRoutes(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	if err := e.registerHide(context.Background()); err != nil {
		e.db.Close()
		return nil, err
	}
	e.loadUIEvents()
	e.loadSilences(time.Now())
	e.loadClosings()
	e.takePlain(time.Now())
	if err := e.loadBlocked(time.Now()); err != nil {
		e.db.Close()
		return nil, err
	}
	return e, nil
}

// findMissingMacros decides which Athena functions need a macro, using a
// throwaway in-memory database of the same DuckDB version.
func (e *Engine) findMissingMacros() error {
	c, err := duckdb.NewConnector("", nil)
	if err != nil {
		return err
	}
	db := sql.OpenDB(c)
	defer db.Close()
	rows, err := db.Query("SELECT DISTINCT function_name FROM duckdb_functions() WHERE internal")
	if err != nil {
		return err
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		have[n] = true
	}
	for name := range AthenaMacros {
		if !have[name] {
			e.macros = append(e.macros, name)
		}
	}
	sort.Strings(e.macros)
	return rows.Err()
}

// initConn runs on every new DuckDB connection.
func (e *Engine) initConn(ex driver.ExecerContext) error {
	ctx := context.Background()
	if err := e.attachEncrypted(ctx, ex); err != nil {
		return err
	}
	// AWS log times are UTC; show TIMESTAMPTZ values in UTC too.
	_, _ = ex.ExecContext(ctx, "SET TimeZone = 'UTC'", nil)
	for _, name := range e.macros {
		// A failure (say, the json extension missing offline) only loses that macro.
		_, _ = ex.ExecContext(ctx, "CREATE OR REPLACE TEMP MACRO "+name+AthenaMacros[name], nil)
	}
	_, _ = ex.ExecContext(ctx, "CREATE OR REPLACE TEMP MACRO "+e.logSourceMacro(), nil)
	_, _ = ex.ExecContext(ctx, "CREATE OR REPLACE TEMP MACRO "+e.logAccountMacro(), nil)
	return nil
}

// Close releases the database.
func (e *Engine) Close() error {
	e.runMu.Lock()
	for _, r := range e.running {
		r.cancel()
	}
	e.runMu.Unlock()
	e.refreshClosings(context.Background(), true)
	e.record.close()
	e.opened.close()
	err := e.db.Close()
	e.leaveDownloads()
	if e.copyDir != "" {
		err = errors.Join(err, os.RemoveAll(e.copyDir))
	}
	return err
}

// DB exposes the database for tests and tools.
func (e *Engine) DB() *sql.DB { return e.db }

// Stats returns the most recent load statistics.
func (e *Engine) Stats() LoadStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.stats
}

// linesRelation reads files as a relation of (line, filename): a line each,
// or for a WholeFile format a JSON document each.
func linesRelation(files []string, encoding, compression string, f *logformat.Format) string {
	q := make([]string, len(files))
	for i, p := range files {
		q[i] = alb.SQLPath(p)
	}
	max := f.MaxLine
	if max <= 0 {
		max = 16 << 20
	}
	if f.WholeFile {
		// read_csv sets aside room for its longest line in every file it
		// has open, which for a document is too much; this reads each as
		// it comes.
		return "(SELECT CAST(json AS VARCHAR) AS line, filename FROM read_json_objects([" + strings.Join(q, ", ") + "]," +
			" format = 'unstructured', maximum_object_size = " + fmt.Sprint(max) + ", filename = true," +
			" compression = " + alb.SQLString(compression) + "))"
	}
	// One VARCHAR column per line: a delimiter and quote that never occur in
	// ALB logs, so DuckDB hands over each raw line for the regex to parse.
	// Each reader sets its buffer aside whole, however small the file, and
	// DuckDB makes that 16 of the longest line, 256 MiB: a dashboard without
	// a cache has a dozen readers open. Two hold any line.
	return "read_csv([" + strings.Join(q, ", ") + "], columns = {'line': 'VARCHAR'}, header = false," +
		" delim = '\x1f', quote = '', escape = '', auto_detect = false," +
		" filename = true, strict_mode = false, null_padding = true," +
		" max_line_size = " + fmt.Sprint(max) + ", buffer_size = " + fmt.Sprint(2*max) + ", compression = " + alb.SQLString(compression) + ", encoding = " + alb.SQLString(encoding) + ")"
}

// parquetRelation reads Parquet files, matching their columns by name, with
// each row's file in logformat.ParquetFileColumn.
func parquetRelation(files []string) string {
	q := make([]string, len(files))
	for i, f := range files {
		q[i] = alb.SQLPath(f)
	}
	return "read_parquet([" + strings.Join(q, ", ") + "], union_by_name = true, filename = " +
		alb.SQLString(logformat.ParquetFileColumn) + ")"
}

// parquetColumns lists the columns of a read_parquet relation.
func parquetColumns(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, rel string) ([]logformat.ParquetColumn, error) {
	rows, err := q.QueryContext(ctx, "SELECT column_name, column_type FROM (DESCRIBE SELECT * FROM "+rel+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []logformat.ParquetColumn
	for rows.Next() {
		var c logformat.ParquetColumn
		if err := rows.Scan(&c.Name, &c.Type); err != nil {
			return nil, err
		}
		cols = append(cols, c)
	}
	return cols, rows.Err()
}

// parquetSQL returns the format's SQL for Parquet files, one parse and one
// unparsed SELECT per group of files with the same columns: read_parquet's
// union_by_name can't read a column that is a list in one file and text in
// another as one.
func (e *Engine) parquetSQL(ctx context.Context, f *logformat.Format, files []string) (parse, unparsed []string, err error) {
	q := make([]string, len(files))
	for i, p := range files {
		q[i] = alb.SQLPath(p)
	}
	rows, err := e.db.QueryContext(ctx, `SELECT file_name, CAST(list_sort(list(concat_ws(':',
		coalesce(name, ''), coalesce(CAST(type AS VARCHAR), ''), coalesce(CAST(converted_type AS VARCHAR), ''),
		coalesce(CAST(logical_type AS VARCHAR), ''), coalesce(CAST(repetition_type AS VARCHAR), ''),
		coalesce(CAST(num_children AS VARCHAR), '')))) AS VARCHAR)
		FROM parquet_schema([`+strings.Join(q, ", ")+`]) GROUP BY file_name`)
	if err != nil {
		return nil, nil, err
	}
	sigOf := map[string]string{}
	for rows.Next() {
		var file, sig string
		if err := rows.Scan(&file, &sig); err != nil {
			rows.Close()
			return nil, nil, err
		}
		sigOf[file] = sig
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var order []string
	groups := map[string][]string{}
	for _, p := range files {
		sig := sigOf[p]
		if groups[sig] == nil {
			order = append(order, sig)
		}
		groups[sig] = append(groups[sig], p)
	}
	src := e.sourceExprFor(logformat.ParquetFileColumn)
	for _, sig := range order {
		rel := parquetRelation(groups[sig])
		cols, err := parquetColumns(ctx, e.db, rel)
		if err != nil {
			return nil, nil, err
		}
		p, u := f.ParquetSQL(rel, cols, src)
		p, u = e.hideSQL(f, p, u, false)
		parse, unparsed = append(parse, p), append(unparsed, u)
	}
	return parse, unparsed, nil
}

type fileInfo struct {
	path   string
	size   int64
	mtime  int64
	format string
}

func (e *Engine) exec(ctx context.Context, stmts ...string) error {
	for _, s := range stmts {
		if _, err := e.db.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func isEncodingError(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "invalid unicode") || strings.Contains(m, "not utf-8")
}

// ---- metadata -----------------------------------------------------------

// ColumnInfo describes one column.
type ColumnInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Doc  string `json:"doc"`
}

// TableInfo describes one table or view.
type TableInfo struct {
	Name    string       `json:"name"`
	Kind    string       `json:"kind"`
	Columns []ColumnInfo `json:"columns"`
}

// Schema lists the user-visible tables and views, the log table first.
func (e *Engine) Schema(ctx context.Context) ([]TableInfo, error) {
	var order []string
	docs := map[string]map[string]string{}
	for _, t := range e.tablesNow() {
		order = append(order, t.name, t.errors)
		docs[t.name] = t.format.Docs()
		if hasRecords(t.format, e.hide.Load()) {
			docs[t.name][recordCol] = recordDoc
			docs[t.name][watchedCol] = watchedDoc
		}
		docs[t.errors] = map[string]string{"source_file": "Log file the line came from", "line": "The line as it is in the file"}
	}
	if docs[eventsViewName] == nil {
		docs[eventsViewName] = map[string]string{"time": "When it happened (UTC)", "label": "What happened",
			"source": "The --events file it came from; NULL if added in the dashboard"}
	}
	rows, err := e.db.QueryContext(ctx, `
		SELECT t.table_name, t.table_type, c.column_name, c.data_type
		FROM information_schema.tables t
		JOIN information_schema.columns c USING (table_catalog, table_schema, table_name)
		WHERE t.table_name NOT LIKE '\_local\_athena%' ESCAPE '\'
		  AND t.table_schema NOT IN ('information_schema', 'pg_catalog')
		ORDER BY coalesce(list_position(?::VARCHAR[], t.table_name), 1000), t.table_name, c.ordinal_position`,
		order)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TableInfo
	for rows.Next() {
		var name, ttype, col, typ string
		if err := rows.Scan(&name, &ttype, &col, &typ); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].Name != name {
			kind := "table"
			if strings.Contains(strings.ToUpper(ttype), "VIEW") {
				kind = "view"
			}
			out = append(out, TableInfo{Name: name, Kind: kind})
		}
		doc := docs[name][col]
		t := &out[len(out)-1]
		t.Columns = append(t.Columns, ColumnInfo{col, typ, doc})
	}
	return out, rows.Err()
}

// Info summarises the engine for the UI.
type Info struct {
	Source        string       `json:"source"`       // every source, comma-separated
	Sources       []SourceInfo `json:"sources"`      // the sources, for the dashboard's source filter
	Table         string       `json:"table"`        // the first log table
	ErrorsTable   string       `json:"errors_table"` // and its unparsed lines
	DBPath        string       `json:"db_path"`
	Lazy          bool         `json:"lazy"`
	DuckDBVersion string       `json:"duckdb_version"`
	Samples       []Sample     `json:"samples"`
	Functions     []string     `json:"functions"`
	Stats         LoadStats    `json:"stats"`
	GeoIP         *GeoInfo     `json:"geoip,omitempty"`     // nil without a database
	IPRanges      *RangesInfo  `json:"ip_ranges,omitempty"` // nil without the lists
	UserAgents    UAInfo       `json:"user_agents"`
	// SecurityFunctions: the SQL functions that look for secrets and
	// attacks in requests, run on this machine.
	SecurityFunctions []SQLFunction `json:"security_functions"`
	// NetFunctions: the SQL functions over the network an address is in.
	NetFunctions []SQLFunction `json:"net_functions"`
	// LogFunctions: those that read a line of an application's log.
	LogFunctions []SQLFunction `json:"log_functions"`
	Routes       RoutesInfo    `json:"routes"`
	Follow       *FollowStatus `json:"follow,omitempty"` // nil unless following
	Events       EventsInfo    `json:"events"`
	Alerts       []Alert       `json:"alerts,omitempty"`
	// AlertQuietSeconds: how long an alert must stay clear to be resolved.
	AlertQuietSeconds float64 `json:"alert_quiet_seconds,omitempty"`
	// Rules: the --alert rules and --slo objectives, as given (tidied),
	// for testing against the logs.
	Rules []string `json:"rules,omitempty"`
	// Keep: this run's --keep; nil without one.
	Keep *KeepInfo `json:"keep,omitempty"`
}

// KeepInfo is a run's --keep: an age, a size, or both.
type KeepInfo struct {
	AgeSeconds int64 `json:"age_seconds,omitempty"`
	Bytes      int64 `json:"bytes,omitempty"`
}

// GeoInfo describes the GeoIP databases in use.
type GeoInfo struct {
	Files       []geoip.File  `json:"files"`
	Attribution string        `json:"attribution,omitempty"`
	Functions   []SQLFunction `json:"functions"`
}

func (e *Engine) Info() Info {
	var geo *GeoInfo
	if db := e.geoDB(); db != nil {
		geo = &GeoInfo{Files: db.Files(), Attribution: db.Attribution(), Functions: GeoFunctions}
	}
	var keep *KeepInfo
	if e.keeping() {
		keep = &KeepInfo{AgeSeconds: int64(e.opts.Keep / time.Second), Bytes: e.opts.KeepBytes}
	}
	return Info{
		GeoIP:             geo,
		IPRanges:          e.rangesInfo(),
		UserAgents:        uaInfo(),
		SecurityFunctions: SecurityFunctions(),
		NetFunctions:      NetFunctions,
		LogFunctions:      LogFunctions,
		Routes:            e.routesInfo(),
		Source:            e.sourcesText(),
		Sources:           e.SourceList(),
		Table:             e.Table(),
		ErrorsTable:       e.ErrorsTable(),
		DBPath:            e.opts.DBPath,
		Lazy:              e.opts.Lazy,
		DuckDBVersion:     e.version,
		Samples:           e.Samples(),
		Functions:         e.macros,
		Stats:             e.Stats(),
		Follow:            e.followStatus(),
		Events:            e.eventsInfo(),
		Alerts:            e.Alerts(),
		AlertQuietSeconds: e.opts.AlertQuiet.Seconds(),
		Rules:             e.ruleTexts(),
		Keep:              keep,
	}
}

// AlertQuiet is how long an alert must stay clear to be resolved.
func (e *Engine) AlertQuiet() time.Duration { return e.opts.AlertQuiet }

// ruleTexts are the --alert rules (not the burn alerts made from
// objectives) and the --slo objectives.
func (e *Engine) ruleTexts() []string {
	var out []string
	for _, r := range e.opts.Alerts {
		if r.slo == nil {
			out = append(out, r.Text)
		}
	}
	for _, s := range e.opts.SLOs {
		out = append(out, s.Text)
	}
	return out
}

// ---- queries ------------------------------------------------------------

// Result is a query's output.
type Result struct {
	QueryID   string   `json:"query_id"`
	Columns   []string `json:"columns"`
	Types     []string `json:"types"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated"`
	Limit     int      `json:"limit"`
	ElapsedMS float64  `json:"elapsed_ms"`
	// Athena is about what the query would cost on Athena, if asked for.
	Athena *AthenaCost `json:"athena,omitempty"`
	// Filled is what the dashboard put in place of the query's placeholders.
	Filled *FilledIn `json:"filled,omitempty"`
}

// NewQueryID returns a random id for Query and Cancel.
func NewQueryID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CleanSQL trims whitespace and trailing semicolons.
func CleanSQL(s string) string {
	s = strings.TrimSpace(s)
	for strings.HasSuffix(s, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	}
	return s
}

// ErrNotSelect is why a query that must only read was not run.
var ErrNotSelect = errors.New("only one SELECT statement runs here (WITH … SELECT, FROM … and VALUES are fine), so it can't change the data or write files")

// run executes sql on its own connection and hands the rows to fn. With
// selectOnly it first checks that sql is read-only SQL (readOnly: one
// SELECT statement, calling only safe functions), and runs nothing
// otherwise.
func (e *Engine) run(ctx context.Context, query, id string, selectOnly bool, fn func(*sql.Rows) error) error {
	query = CleanSQL(query)
	if query == "" {
		return errors.New("query is empty")
	}
	if id == "" {
		id = NewQueryID()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if selectOnly {
		if err := e.readOnly(ctx, conn, query); err != nil {
			return err
		}
	}

	rq := &runningQuery{sql: query, started: time.Now(), cancel: cancel}
	// Borrow the native handle so Progress can ask DuckDB how far along the
	// query is from another goroutine. The connection is ours until conn.Close.
	_ = conn.Raw(func(dc any) error {
		return duckdb.WithNativeConnection(dc.(driver.Conn), func(c mapping.Connection) error {
			rq.native, rq.hasConn = c, true
			return nil
		})
	})
	e.runMu.Lock()
	e.running[id] = rq
	e.runMu.Unlock()
	defer func() {
		e.runMu.Lock()
		delete(e.running, id)
		e.runMu.Unlock()
	}()

	e.queriesRun.Add(1)
	defer func() { e.queryNanos.Add(int64(time.Since(rq.started))) }()
	rows, err := conn.QueryContext(ctx, query)
	if err == nil {
		err = fn(rows)
		if cerr := rows.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil && ctx.Err() != nil {
		return ErrCancelled
	}
	if err != nil {
		e.queriesFailed.Add(1)
		if e.opts.Lazy {
			err = e.hideError(err) // it can quote a line of a file
		}
	}
	return err
}

// onlySelect returns ErrNotSelect unless query is a single SELECT. It asks
// DuckDB, which parses and binds the statement without running it.
func onlySelect(conn *sql.Conn, query string) error {
	if err := oneStatement(conn, query, false); err != nil {
		return err
	}
	return oneStatement(conn, query, true)
}

// oneStatement returns ErrNotSelect unless query parses as one statement;
// with bind, it also binds it, and checks that it is a SELECT.
func oneStatement(conn *sql.Conn, query string, bind bool) error {
	return conn.Raw(func(dc any) error {
		return duckdb.WithNativeConnection(dc.(driver.Conn), func(c mapping.Connection) error {
			var stmts mapping.ExtractedStatements
			n := mapping.ExtractStatements(c, query, &stmts)
			defer mapping.DestroyExtracted(&stmts)
			if n == 0 {
				if msg := mapping.ExtractStatementsError(stmts); msg != "" {
					return errors.New(msg)
				}
				return errors.New("query is empty")
			}
			if n != 1 {
				return ErrNotSelect
			}
			if !bind {
				return nil
			}
			var st mapping.PreparedStatement
			state := mapping.PrepareExtractedStatement(c, stmts, 0, &st)
			defer mapping.DestroyPrepare(&st)
			if state == mapping.StateError {
				return errors.New(mapping.PrepareError(st))
			}
			if mapping.PreparedStatementType(st) != mapping.StatementTypeSelect {
				return ErrNotSelect
			}
			return nil
		})
	})
}

// Query runs sql and returns up to limit rows.
func (e *Engine) Query(ctx context.Context, query string, limit int, id string) (*Result, error) {
	return e.query(ctx, query, limit, id, false)
}

func (e *Engine) query(ctx context.Context, query string, limit int, id string, selectOnly bool) (*Result, error) {
	if id == "" {
		id = NewQueryID()
	}
	if limit <= 0 {
		limit = 1000
	}
	res := &Result{QueryID: id, Limit: limit, Rows: [][]any{}}
	started := time.Now()
	err := e.run(ctx, query, id, selectOnly, res.read)
	res.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		return nil, err
	}
	return res, nil
}

// queryBound runs a query of local-athena's own, with what someone asked for
// in args, and returns up to limit rows. SQL someone wrote goes to Query.
func (e *Engine) queryBound(ctx context.Context, query string, limit int, args []any) (*Result, error) {
	res := &Result{QueryID: NewQueryID(), Limit: limit, Rows: [][]any{}}
	started := time.Now()
	rows, err := e.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if err := res.read(rows); err != nil {
		return nil, err
	}
	res.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return res, nil
}

// read takes up to r.Limit rows.
func (r *Result) read(rows *sql.Rows) error {
	cols, err := rows.ColumnTypes()
	if err != nil {
		return err
	}
	r.Columns = make([]string, len(cols))
	r.Types = make([]string, len(cols))
	for i, c := range cols {
		r.Columns[i] = c.Name()
		r.Types[i] = c.DatabaseTypeName()
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if len(r.Rows) == r.Limit {
			r.Truncated = true
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		row := make([]any, len(cols))
		for i, v := range vals {
			row[i] = JSONValue(v, r.Types[i])
		}
		r.Rows = append(r.Rows, row)
	}
	return rows.Err()
}

// RowFunc receives each row; Header is called first. Row gets the raw
// scanned values (format them with TextValue or JSONValue); the slice is
// reused between calls.
type RowFunc struct {
	Header func(cols, types []string) error
	Row    func(vals []any) error
}

// ErrStop, returned from a RowFunc, ends a Stream early without error.
var ErrStop = errors.New("stop")

// Stream runs sql and passes every row to fn.
func (e *Engine) Stream(ctx context.Context, query, id string, fn RowFunc) error {
	return e.stream(ctx, query, id, false, fn)
}

func (e *Engine) stream(ctx context.Context, query, id string, selectOnly bool, fn RowFunc) error {
	return e.run(ctx, query, id, selectOnly, func(rows *sql.Rows) error {
		cols, err := rows.ColumnTypes()
		if err != nil {
			return err
		}
		names := make([]string, len(cols))
		types := make([]string, len(cols))
		for i, c := range cols {
			names[i], types[i] = c.Name(), c.DatabaseTypeName()
		}
		if fn.Header != nil {
			if err := fn.Header(names, types); err != nil {
				return err
			}
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			if err := fn.Row(vals); err != nil {
				if errors.Is(err, ErrStop) {
					return nil
				}
				return err
			}
		}
		return rows.Err()
	})
}

// FormulaSafe keeps a spreadsheet from running a CSV cell as a formula:
// log fields are anyone's, and =HYPERLINK(...) in a user agent would be
// live in Excel or Sheets. Text that starts with = + - @ tab or CR gets a
// ' in front, the way spreadsheets mark text; numbers, such as -1, and a
// bare - (a log's "no value") stay as they are.
func FormulaSafe(s string) string {
	if s == "" || s == "-" || !strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return s
	}
	if plainNumber.MatchString(s) {
		return s
	}
	return "'" + s
}

var plainNumber = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)

// ExportCSV runs sql and writes every row to w as CSV, header first. Cells
// go through FormulaSafe: the file is for spreadsheets.
func (e *Engine) ExportCSV(ctx context.Context, query, id string, w io.Writer) error {
	return e.exportCSV(ctx, query, id, w, nil, false)
}

// exportCSV is ExportCSV, each value redacted with rd if it is not nil,
// and only for read-only SQL with selectOnly.
func (e *Engine) exportCSV(ctx context.Context, query, id string, w io.Writer, rd *redact.Redactor, selectOnly bool) error {
	cw := csv.NewWriter(w)
	n := 0
	var types []string
	var out []string
	var roles *RowRoles
	err := e.stream(ctx, query, id, selectOnly, RowFunc{
		Header: func(cols, t []string) error {
			types, out, roles = t, make([]string, len(cols)), NewRowRoles(cols, t)
			for i, c := range cols {
				out[i] = FormulaSafe(c)
			}
			return cw.Write(out)
		},
		Row: func(vals []any) error {
			if rd != nil {
				roles.Redact(rd, vals)
			}
			for i, v := range vals {
				out[i] = FormulaSafe(TextValue(v, types[i]))
			}
			if err := cw.Write(out); err != nil {
				return err
			}
			if n++; n%10000 == 0 {
				cw.Flush()
			}
			return cw.Error()
		},
	})
	cw.Flush()
	if err != nil {
		return err
	}
	return cw.Error()
}

// Progress describes a running query.
type Progress struct {
	QueryID   string   `json:"query_id"`
	Done      bool     `json:"done"`
	Percent   *float64 `json:"percent"`
	ElapsedMS int64    `json:"elapsed_ms"`
}

// Progress reports how far along a running query is.
func (e *Engine) Progress(id string) Progress {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	rq, ok := e.running[id]
	if !ok {
		return Progress{QueryID: id, Done: true}
	}
	p := Progress{QueryID: id, ElapsedMS: time.Since(rq.started).Milliseconds()}
	if rq.hasConn {
		qp := mapping.QueryProgress(rq.native)
		pct, _, _ := mapping.QueryProgressTypeMembers(&qp)
		if pct >= 0 {
			p.Percent = &pct
		}
	}
	return p
}

// Cancel stops a running query; it reports whether one was found.
func (e *Engine) Cancel(id string) bool {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	rq, ok := e.running[id]
	if ok {
		rq.cancel()
	}
	return ok
}
