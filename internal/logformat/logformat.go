// Package logformat describes the AWS log formats local-athena reads: how
// to recognise each one, the SQL that parses its lines into a table with
// the column names Athena's documented tables use, sample queries, and how
// the incident dashboard maps onto it.
package logformat

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/plainfile"
)

// Column documents one column of a format's table.
type Column struct {
	Name string
	Doc  string
}

// Sample is a ready-made query. {table} and {errors} stand for the table
// names.
type Sample struct {
	Name string
	SQL  string
}

// Format is one kind of AWS log.
type Format struct {
	Name    string // short name, as --format takes it
	Title   string // for people
	Table   string // default table name
	Columns []Column
	Samples []Sample
	Dash    *Dash  // nil: no incident dashboard
	Trace   *Trace // nil: its rows are not requests to trace
	// MaxLine is the longest line read, in bytes; 0 means 16 MB. With
	// WholeFile, the largest document.
	MaxLine int
	// WholeFile: a file is JSON documents (one, or several, on any number of
	// lines) rather than a line per entry, and each document is what parse
	// gets as a line.
	WholeFile bool

	parse    func(rel, src string) string
	unparsed func(rel, src string) string
	layout   string
	byName   func(base string) bool
	byLines  func(lines []string) bool
	// alike are the other formats whose files are named as this one's are:
	// the name says no more than that it is one of them.
	alike []*Format

	// For formats AWS also delivers as Parquet: the SQL over a read_parquet
	// relation, and whether a file's column names are this format's.
	parquet        func(rel string, cols []ParquetColumn, src string) (parse, unparsed string)
	byParquetNames func(names []string) bool
}

// Matches reports whether line, alone, is like the lines this format is
// told by. False for a format told only by its files' names.
func (f *Format) Matches(line string) bool { return f.byLines != nil && f.byLines([]string{line}) }

// ParquetColumn is a column of Parquet log files as DuckDB reads them.
type ParquetColumn = alb.ParquetColumn

// ParquetFileColumn is the column a read_parquet relation for ParquetSQL
// must add with each row's file (filename = '__la_file').
const ParquetFileColumn = alb.ParquetFileColumn

// ReadsParquet reports whether the format's logs can be read from Parquet.
func (f *Format) ReadsParquet() bool { return f.parquet != nil }

// ParquetSQL is ParseSQL and UnparsedSQL for rel, a read_parquet relation
// with cols; src is the source_file expression over ParquetFileColumn.
func (f *Format) ParquetSQL(rel string, cols []ParquetColumn, src string) (parse, unparsed string) {
	return f.parquet(rel, cols, src)
}

// FromParquetNames returns the format whose Parquet files have columns named
// so, or nil.
func FromParquetNames(names []string) *Format {
	for _, f := range All {
		if f.byParquetNames != nil && f.byParquetNames(names) {
			return f
		}
	}
	return nil
}

// ParseSQL returns a SELECT of the format's columns plus source_file, from
// rel, a relation of (line, filename); src is the source_file expression.
func (f *Format) ParseSQL(rel, src string) string { return f.parse(rel, src) }

// UnparsedSQL returns a SELECT of (source_file, line) for the lines of rel
// that are neither entries nor headers.
func (f *Format) UnparsedSQL(rel, src string) string { return f.unparsed(rel, src) }

// Layout changes whenever the format's table would come out differently,
// so a cache built by another version gets rebuilt.
func (f *Format) Layout() string { return f.layout }

// Docs maps column names to their descriptions.
func (f *Format) Docs() map[string]string {
	m := make(map[string]string, len(f.Columns)+1)
	for _, c := range f.Columns {
		m[c.Name] = c.Doc
	}
	m["source_file"] = "Log file the line came from"
	return m
}

// All lists the formats, in the order their tables are listed.
var All = []*Format{ALB, ALBConnections, ALBHealthChecks, NLB, ELB, CloudFront, CloudFrontRealtime, S3, Web, APIGateway, VPCLattice, VPCLatticeResources, HAProxy, Envoy, Traefik, Cloudflare,
	VPC, TransitGateway, WAF, NetworkFirewall, Resolver, CloudTrail, GuardDuty, SecurityHub, CloudWatch}

// HTTPLogs names the formats with an HTTP dashboard (a Dash), for messages.
// CloudFront is both its standard and its real-time logs.
const HTTPLogs = "ALB, Classic ELB, CloudFront, S3 access, Nginx/Apache, API Gateway, VPC Lattice, HAProxy, Envoy, Traefik, Cloudflare"

// detectFirst are the formats whose lines another's would also match, so
// they are looked for first: Traefik's common format is the combined
// format with more after it, and a transit gateway's flow logs have a VPC's
// fields among their own.
var detectFirst = []*Format{Traefik, TransitGateway}

// ByName finds a format by its short name or an alias.
func ByName(name string) *Format {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "alb-connection", "alb-connections", "alb-conn-logs", "connection", "connections", "conn", "conn-log", "connlog":
		name = "alb-conn"
	case "alb-health-check", "alb-health-checks", "alb-health-logs", "health", "health-check", "health-checks", "healthcheck", "healthchecks":
		name = "alb-health"
	case "classic", "classic-elb", "clb":
		name = "elb"
	case "s3-access", "s3access":
		name = "s3"
	case "vpc-flow", "vpcflow", "flow":
		name = "vpc"
	case "transit-gateway", "transitgateway", "tgw-flow":
		name = "tgw"
	case "vpc-lattice", "vpclattice":
		name = "lattice"
	case "lattice-resources", "vpc-lattice-resource", "vpc-lattice-resources":
		name = "lattice-resource"
	case "trail", "ct":
		name = "cloudtrail"
	case "gd", "guard-duty", "findings", "guardduty-findings":
		name = "guardduty"
	case "security-hub", "sechub", "hub", "asff", "ocsf", "securityhub-findings":
		name = "securityhub"
	case "nginx", "apache", "httpd", "access":
		name = "web"
	case "apigateway", "api-gateway", "api":
		name = "apigw"
	case "realtime", "cf-realtime", "cloudfront-rt", "cloudfront_realtime":
		name = "cloudfront-realtime"
	case "network-firewall", "networkfirewall", "nfw", "anf":
		name = "netfw"
	case "route53", "route53-resolver", "r53", "dns", "resolver-query":
		name = "resolver"
	case "cw", "cloudwatch-logs", "cwlogs", "logs":
		name = "cloudwatch"
	case "hap", "ha-proxy":
		name = "haproxy"
	case "istio", "envoy-proxy":
		name = "envoy"
	case "cloudflare-http", "logpush":
		name = "cloudflare"
	}
	for _, f := range All {
		if f.Name == name {
			return f
		}
	}
	return nil
}

// Names lists the formats' short names.
func Names() []string {
	out := make([]string, len(All))
	for i, f := range All {
		out[i] = f.Name
	}
	return out
}

// SharesName reports whether files named as f's are can be another format's.
func (f *Format) SharesName() bool { return len(f.alike) > 0 }

// among returns f, or the format named alike whose lines these are.
func (f *Format) among(lines []string) *Format {
	if g := FromLines(lines); g != nil && slices.Contains(f.alike, g) {
		return g
	}
	return f
}

// AmongHead returns which of f and the formats named alike a file's first
// bytes are, as DetectHead reads them; ErrUnknown if there is no line in
// them to tell by.
func (f *Format) AmongHead(head []byte) (*Format, error) {
	return f.amongLines(headLinesFrom(bytes.NewReader(head)))
}

// AmongFile is AmongHead for a file on this machine.
func (f *Format) AmongFile(path string) (*Format, error) { return f.amongLines(headLines(path)) }

func (f *Format) amongLines(lines []string, err error) (*Format, error) {
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.TrimSpace(l) != "" }) {
		return nil, ErrUnknown
	}
	return f.among(lines), nil
}

// FromName returns the format a file's name says it is, or nil when the
// name alone does not tell. For a format that SharesName it is the usual
// one of those named so.
func FromName(name string) *Format {
	base := filepath.Base(filepath.ToSlash(name))
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	// The files of CloudWatch events local-athena pulled say what they hold.
	if f := FromChunkName(base); f != nil {
		return f
	}
	for _, f := range All {
		if f.byName != nil && f.byName(base) {
			return f
		}
	}
	return nil
}

// logSuffixes are the endings of files worth looking inside when their
// name does not give their format away.
var logSuffixes = []string{".log.gz", ".log", ".gz", ".json", ".json.gz", ".jsonl", ".parquet"}

// IsCandidate reports whether a file may hold logs: a name only one
// format uses, or a log-like extension. Hidden files never are.
func IsCandidate(name string) bool {
	base := filepath.Base(filepath.ToSlash(name))
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if base == "" || strings.HasPrefix(base, ".") {
		return false
	}
	// CloudTrail's digest files prove the logs are whole; they hold no
	// events.
	if strings.Contains(base, "_CloudTrail-Digest_") {
		return false
	}
	if FromName(base) != nil {
		return true
	}
	lower := strings.ToLower(base)
	for _, s := range logSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	// Web servers' logs, as logrotate leaves them (access.log.1,
	// access.log.2.gz, Apache's access_log and ssl_access_log.20261219),
	// and what Firehose writes to S3, which can hold any kind.
	return rotatedLog.MatchString(lower) || firehoseName.MatchString(lower)
}

var (
	rotatedLog = regexp.MustCompile(`(?:\.log|_log)(?:[.-][0-9]+)?(?:\.gz)?$`)
	// stream-version-YYYY-MM-DD-HH-MM-SS-random
	firehoseName = regexp.MustCompile(`^.+-[0-9]+-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9a-f-]{8,}(?:\.gz)?$`)
)

// ErrUnknown means a file's contents match no format.
var ErrUnknown = errors.New("not a known AWS log format")

// Detect works out a file's format: from its name when that is decisive,
// otherwise from its first lines.
func Detect(path string) (*Format, error) {
	named := FromName(path)
	if named != nil && !named.SharesName() {
		return named, nil
	}
	lines, err := headLines(path)
	switch {
	case named != nil && err != nil:
		return named, nil // its reader says what is wrong with it
	case err != nil:
		return nil, err
	case named != nil:
		return named.among(lines), nil
	}
	if f := FromLines(lines); f != nil {
		return f, nil
	}
	return nil, ErrUnknown
}

// FromLines returns the format whose lines these are, or nil.
func FromLines(lines []string) *Format {
	for _, f := range append(detectFirst[:len(detectFirst):len(detectFirst)], All...) {
		if f.byLines != nil && f.byLines(lines) {
			return f
		}
	}
	return nil
}

// maxZstdWindow is the largest zstd window headLines accepts: zstd at
// level 22 writes 128 MB windows, and a larger one is refused as unreadable.
const maxZstdWindow = 128 << 20

// DetectHead is Detect for a file's first bytes (16 KB or more of them
// once decompressed), for a file that is not on this machine.
func DetectHead(head []byte) (*Format, error) {
	lines, err := headLinesFrom(bytes.NewReader(head))
	if err != nil {
		return nil, err
	}
	if f := FromLines(lines); f != nil {
		return f, nil
	}
	return nil, ErrUnknown
}

// headLines reads the first few lines of a file, gunzipping if need be.
func headLines(path string) ([]string, error) {
	fh, err := plainfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	return headLinesFrom(fh)
}

// headLinesFrom is headLines reading from in.
func headLinesFrom(in io.Reader) ([]string, error) {
	br := bufio.NewReader(in)
	var r io.Reader = br
	magic, _ := br.Peek(4)
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		// A frame names its window, up to 512 MB by default, and the
		// decoder sets that much aside for a file of a few bytes: 16 KB is
		// all that is read here, so a small window will do.
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxWindow(maxZstdWindow), zstd.WithDecoderMaxMemory(maxZstdWindow))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	}
	buf := make([]byte, 16<<10)
	n, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		if n == 0 {
			return nil, err
		}
	}
	var lines []string
	max := 5
	for _, l := range strings.Split(string(buf[:n]), "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			lines = append(lines, l)
			// JSON on many lines has a value on each.
			if s := strings.TrimSpace(l); len(lines) == 1 && (s == "{" || s == "[") {
				max = 60
			}
		}
		if len(lines) == max {
			break
		}
	}
	return lines, nil
}

// anyLine reports whether re matches one of the first lines.
func anyLine(re *regexp.Regexp) func([]string) bool {
	return func(lines []string) bool {
		for _, l := range lines {
			if re.MatchString(l) {
				return true
			}
		}
		return false
	}
}

// SQLString quotes s as a SQL string literal.
func SQLString(s string) string { return alb.SQLString(s) }

// sub fills a sample's {table} and {errors}.
func (s Sample) For(table, errors string) Sample {
	return Sample{s.Name, strings.NewReplacer("{table}", table, "{errors}", errors).Replace(s.SQL)}
}

func unparsedSample() Sample {
	return Sample{"Lines that did not parse", "SELECT source_file, line\nFROM {errors}\nLIMIT 100;"}
}

// StructType is the type json_transform makes a format's STRUCT column, or
// list of them, with.
func StructType(format, column string) string {
	return map[string]string{
		"cloudtrail.useridentity": cloudTrailIdentityType,
		"cloudtrail.tlsdetails":   cloudTrailTLSType,
		"netfw.event":             netFirewallEventType,
		"resolver.answers":        resolverAnswersType,
	}[format+"."+column]
}
