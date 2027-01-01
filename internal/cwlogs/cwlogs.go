// Package cwlogs reads CloudWatch Logs log groups. It pulls their events
// with the CloudWatch Logs API (FilterLogEvents) into files under the cache
// folder, which the engine then reads as it reads any folder of logs.
//
// Each group has a folder, <cache>/cloudwatch/<account>/<region>/<group>,
// with the group's name made safe for a file name (groupDir). Events go
// into gzip files in YYYY/MM/DD folders, one for each kind of log and UTC
// hour, started again every few MB. Their names tell the engine their
// format without it looking inside (logformat.ChunkName).
//
// A group of VPC flow logs, WAF logs, Route 53 Resolver queries, Network
// Firewall logs, API Gateway access logs, web server access logs or
// CloudTrail events gets that format's table and dashboard. Anything else
// goes to cloudwatch_logs, as JSON of the event's time, stream and message.
// So does any event in such a group that is not of the group's kind.
//
// What has been pulled is kept in the folder's state file as spans of time.
// A run pulls only the times that no span covers. It also goes back over the
// last few minutes of the latest span, for events that arrived late, and
// skips the events it already has.
//
// A pull that stops part way (^C, an error) keeps what it pulled. Files are
// written in .staging and moved into place only after the state says what
// they cover.
//
// With a key (--encrypt-cache), the files and the state are sealed (package
// sealed) under <cache>/cloudwatch-enc/. DuckDB then reads the files through
// a relay on 127.0.0.1 that opens them (see remote.go), so nothing from the
// logs is on disk in plain text.
package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/pcmerc/local-athena/internal/awscfg"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// Scheme starts a source that is a log group: cloudwatch:NAME, or
// cloudwatch:PREFIX* for every group whose name starts with PREFIX.
const Scheme = "cloudwatch:"

// IsCloudWatch reports whether a source names log groups.
func IsCloudWatch(src string) bool { return strings.HasPrefix(src, Scheme) }

// A Spec is what a cloudwatch: source names.
type Spec struct {
	Group  string // the group's name, or with Prefix what the names start with
	Prefix bool
}

// groupName is what CloudWatch takes as a log group's name.
var groupName = regexp.MustCompile(`^[A-Za-z0-9._/#-]{1,512}$`)

// groupARN is a log group's ARN, as the console shows it: with :* after the
// name, and perhaps a stream's.
var groupARN = regexp.MustCompile(`^arn:aws[a-z-]*:logs:([a-z0-9-]+):[0-9]*:log-group:([A-Za-z0-9._/#-]{1,512})(?::.*)?$`)

// ParseSpec reads a cloudwatch: source.
func ParseSpec(src string) (Spec, error) {
	rest, ok := strings.CutPrefix(src, Scheme)
	if !ok {
		return Spec{}, fmt.Errorf("%q is not a cloudwatch: source", src)
	}
	example := " (such as cloudwatch:/aws/lambda/checkout, or cloudwatch:/aws/lambda/* for every group under /aws/lambda/)"
	if strings.HasPrefix(rest, "//") {
		return Spec{}, fmt.Errorf("%q: write cloudwatch: and the log group's name%s", src, example)
	}
	if m := groupARN.FindStringSubmatch(rest); m != nil {
		return Spec{}, fmt.Errorf("%q: give the log group's name, not its ARN: %s%s, with --region %s (or ?region=%[4]s after the name, when other sources are in another region)", src, Scheme, m[2], m[1])
	}
	var s Spec
	s.Group, s.Prefix = strings.CutSuffix(rest, "*")
	switch {
	case strings.ContainsAny(s.Group, "*?"):
		return Spec{}, fmt.Errorf("%q: only a * at the end is taken, for every group whose name starts with what comes before it", src)
	case s.Group == "" && !s.Prefix:
		return Spec{}, fmt.Errorf("%q names no log group%s", src, example)
	case s.Group != "" && !groupName.MatchString(s.Group):
		return Spec{}, fmt.Errorf("%q: a log group's name is 1 to 512 letters, digits and . _ - / #", src)
	}
	return s, nil
}

func (s Spec) String() string {
	if s.Prefix {
		return Scheme + s.Group + "*"
	}
	return Scheme + s.Group
}

// windowsNames are file names Windows keeps for devices.
var windowsNames = regexp.MustCompile(`^(?i:con|prn|aux|nul|com[0-9]|lpt[0-9])$`)

// groupDir is the name of a group's folder: its name, with each byte other
// than a letter, digit, - or _ written as ~ and two hex digits. A name that
// would come out long, has capitals (which a case-blind file system would
// mix up), or that Windows keeps, is cut short and ends in = and a hash of
// the full name. Escaping never writes =, so names stay apart either way.
func groupDir(group string) string {
	s, upper := escape(group)
	if upper || len(s) > 120 || windowsNames.MatchString(s) {
		sum := sha256.Sum256([]byte(group))
		s = s[:min(len(s), cutName)] + "=" + hex.EncodeToString(sum[:8])
	}
	return s
}

// cutName is how much of a name that is cut short stays.
const cutName = 100

// InFolder is whether the group in the folder named name is one of the
// spec's. Where a long name was cut and the spec says more than is left of
// it, that is taken for one.
func (s Spec) InFolder(name string) bool {
	if !s.Prefix {
		return name == groupDir(s.Group)
	}
	want, _ := escape(s.Group)
	start, _, _ := strings.Cut(name, "=")
	return strings.HasPrefix(start, want) || len(start) == cutName && strings.HasPrefix(want, start)
}

func escape(group string) (s string, upper bool) {
	var b strings.Builder
	for i := 0; i < len(group); i++ {
		c := group[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_':
			b.WriteByte(c)
		case 'A' <= c && c <= 'Z':
			b.WriteByte(c)
			upper = true
		default:
			fmt.Fprintf(&b, "~%02X", c)
		}
	}
	return b.String(), upper
}

// Options says what to read and where to keep it.
type Options struct {
	Spec     Spec
	Profile  string
	Role     string // an IAM role to assume with the profile's credentials
	Region   string
	Endpoint string // another server of the CloudWatch Logs API (tests): https, or http on this machine
	CacheDir string // local-athena's cache folder
	// Key, when set, seals what is kept (--encrypt-cache's key).
	Key string
	// Since is --since as given (zero: none): a later start that Pull is
	// given is a --keep cut, before which the files are deleted.
	Since time.Time
	// Progress, if set, is told how a pull is going.
	Progress func(Progress)
	// Logf, if set, is told what a person should know.
	Logf func(format string, args ...any)

	now func() time.Time // tests
}

// A Client reads the log groups a Spec names.
type Client struct {
	o       Options
	api     *cloudwatchlogs.Client
	account string
	region  string
	groups  []*Group
	key     *sealed.Key // nil: kept in plain text
	where   bool        // labels name the account and region (Qualify)
	using   string      // the folder whose lock says that the files are in use

	mu     sync.Mutex
	srv    *server // with a key: what DuckDB reads through
	closed bool
	hinted bool
}

// A Group is one log group.
type Group struct {
	Name string
	c    *Client
	sub  string // its folder's name
	dir  string // its folder

	// What DescribeLogGroups said; zero if it was not asked.
	retention int   // days kept; 0: for ever
	created   int64 // Unix ms
	stored    int64 // bytes
}

// regionName is what an AWS region is called.
var regionName = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]{1,2}$`)

// accountID is an AWS account's ID.
var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// maxGroups is the most groups a prefix may name.
const maxGroups = 1000

// Open finds the log groups o.Spec names.
func Open(ctx context.Context, o Options) (*Client, error) {
	if o.now == nil {
		o.now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.CacheDir == "" {
		return nil, errors.New("no cache folder for CloudWatch events")
	}
	if o.Endpoint != "" {
		if err := checkEndpoint(o.Endpoint); err != nil {
			return nil, err
		}
	}
	var lo []func(*config.LoadOptions) error
	// CloudWatch Logs allows a few FilterLogEvents a second: when it says
	// slow down, wait and try again, and send fewer.
	lo = append(lo, config.WithRetryer(func() aws.Retryer {
		return retry.NewAdaptiveMode(func(ao *retry.AdaptiveModeOptions) {
			ao.StandardOptions = append(ao.StandardOptions, func(so *retry.StandardOptions) {
				so.MaxAttempts = 10
				so.MaxBackoff = 20 * time.Second
			})
		})
	}))
	cfg, err := awscfg.Load(ctx, awscfg.Options{Profile: o.Profile, Region: o.Region, Role: o.Role, More: lo})
	if err != nil {
		return nil, err
	}
	if cfg.Region == "" {
		return nil, errors.New("log groups are kept per region, and none is set: pass --region (such as --region us-east-1), or set one for the AWS profile")
	}
	if !regionName.MatchString(cfg.Region) {
		return nil, fmt.Errorf("%q is not an AWS region", cfg.Region)
	}
	c := &Client{o: o, region: cfg.Region}
	c.api = cloudwatchlogs.NewFromConfig(cfg, func(co *cloudwatchlogs.Options) {
		if o.Endpoint != "" {
			co.BaseEndpoint = aws.String(o.Endpoint)
		}
	})
	if o.Key != "" {
		if c.key, err = sealed.NewKey(o.Key, KeyPurpose); err != nil {
			return nil, err
		}
	}
	groups, account, err := c.describe(ctx)
	if err != nil {
		return nil, err
	}
	if account == "" {
		account, err = c.callerAccount(ctx, cfg)
		if err != nil {
			return nil, err
		}
	}
	c.account = account
	for _, g := range groups {
		g.c = c
		g.sub = groupDir(g.Name)
		c.groups = append(c.groups, g)
	}
	c.Place(o.CacheDir, "")
	return c, nil
}

// Place puts the groups' folders under dir (Options.CacheDir, at first),
// before anything is pulled. using is the folder whose lock says that they
// are in use (engine.Fetched): "" for the one all groups' folders are in.
func (c *Client) Place(dir, using string) {
	top := "cloudwatch"
	if c.key != nil {
		top = "cloudwatch-enc"
	}
	if c.using = using; using == "" {
		c.using = filepath.Join(dir, top)
	}
	for _, g := range c.groups {
		g.dir = filepath.Join(dir, top, c.account, c.region, g.sub)
	}
}

// checkEndpoint refuses an endpoint that is not https, or http on this
// machine, or that holds credentials.
func checkEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("the CloudWatch Logs endpoint %q is not an http or https URL", endpoint)
	}
	if u.User != nil {
		return errors.New("the CloudWatch Logs endpoint must not hold a user name or password")
	}
	if u.Scheme == "http" {
		h := u.Hostname()
		ip, err := netip.ParseAddr(h)
		if !strings.EqualFold(h, "localhost") && (err != nil || !ip.IsLoopback()) {
			return fmt.Errorf("the CloudWatch Logs endpoint %s is plain HTTP on another machine: use https", u.Redacted())
		}
	}
	return nil
}

// describe lists the groups the spec names, and the account they are in
// ("" if no group's ARN said). A group named in full is read even if the
// credentials may not list groups.
func (c *Client) describe(ctx context.Context) ([]*Group, string, error) {
	spec := c.o.Spec
	in := &cloudwatchlogs.DescribeLogGroupsInput{}
	if spec.Group != "" {
		in.LogGroupNamePrefix = aws.String(spec.Group)
	}
	var out []*Group
	account := ""
	longer := 0 // for a name: the groups whose names start with it
	p := cloudwatchlogs.NewDescribeLogGroupsPaginator(c.api, in)
	for pages := 0; p.HasMorePages(); pages++ {
		page, err := p.NextPage(ctx)
		if err != nil {
			if !spec.Prefix && isCode(err, "AccessDeniedException", "AccessDenied") {
				c.o.Logf("note: these credentials may not list log groups (logs:DescribeLogGroups), so %s is read without knowing how long it keeps events", spec)
				return []*Group{{Name: spec.Group}}, "", nil
			}
			return nil, "", c.explain(err, "listing the log groups of "+spec.String())
		}
		for _, lg := range page.LogGroups {
			name := aws.ToString(lg.LogGroupName)
			if !spec.Prefix && name != spec.Group && strings.HasPrefix(name, spec.Group) {
				longer++
			}
			if !strings.HasPrefix(name, spec.Group) || (!spec.Prefix && name != spec.Group) || !groupName.MatchString(name) {
				continue
			}
			if a := arnAccount(aws.ToString(lg.Arn)); a != "" {
				if account != "" && a != account {
					return nil, "", fmt.Errorf("the log groups of %s are in more than one account (%s and %s)", spec, account, a)
				}
				account = a
			}
			g := &Group{Name: name, created: aws.ToInt64(lg.CreationTime), stored: aws.ToInt64(lg.StoredBytes)}
			g.retention = int(aws.ToInt32(lg.RetentionInDays))
			out = append(out, g)
			if len(out) > maxGroups {
				return nil, "", fmt.Errorf("%s names more than %d log groups: give a longer prefix", spec, maxGroups)
			}
		}
		if !spec.Prefix && (len(out) > 0 || pages >= 20) {
			break
		}
	}
	if len(out) == 0 {
		if spec.Prefix {
			return nil, "", fmt.Errorf("no log group's name starts with %q in %s (the region comes from --region or the AWS profile)", spec.Group, c.region)
		}
		if longer > 0 {
			return nil, "", fmt.Errorf("there is no log group %q in %s, but the names of %d start with it: %s* reads every one of them", spec.Group, c.region, longer, spec)
		}
		return nil, "", fmt.Errorf("there is no log group %q in %s (the region comes from --region or the AWS profile): check the name, or pass --region", spec.Group, c.region)
	}
	return out, account, nil
}

// arnAccount is the account in a log group's ARN, or "".
func arnAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) == 6 && parts[0] == "arn" && parts[2] == "logs" && accountID.MatchString(parts[4]) {
		return parts[4]
	}
	return ""
}

// callerAccount is the account of the credentials in use, which the events
// are kept under. Asking needs no permission.
func (c *Client) callerAccount(ctx context.Context, cfg aws.Config) (string, error) {
	if c.o.Endpoint != "" {
		return "local", nil
	}
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", c.explain(err, "finding the AWS account")
	}
	a := aws.ToString(out.Account)
	if !accountID.MatchString(a) {
		return "", fmt.Errorf("AWS gave %q as the account, which is not an account ID", a)
	}
	return a, nil
}

// Groups are the log groups, in order.
func (c *Client) Groups() []*Group { return c.groups }

// Account and Region are where the groups are.
func (c *Client) Account() string { return c.account }
func (c *Client) Region() string  { return c.region }

// Identity names the source for cache keys: the account, the region and
// the spec, since the same name in another account or region is another
// group.
func (c *Client) Identity() string {
	return "cloudwatch://" + c.account + "/" + c.region + "/" + strings.TrimPrefix(c.o.Spec.String(), Scheme)
}

// Qualify puts the account and region in the groups' labels, for a run
// that reads log groups from several, where one name may be two groups:
// cloudwatch://ACCOUNT/REGION/NAME, as Identity writes them.
func (c *Client) Qualify() { c.where = true }

// Qualified reports whether Qualify was called.
func (c *Client) Qualified() bool { return c.where }

// Label is what source_file starts with for a group's rows:
// cloudwatch:NAME, or after Qualify cloudwatch://ACCOUNT/REGION/NAME.
func (c *Client) Label(g *Group) string {
	if c.where {
		return "cloudwatch://" + c.account + "/" + c.region + "/" + g.Name
	}
	return Scheme + g.Name
}

// Sources are the groups as the engine reads them, labelled as Label says.
// It makes their folders.
func (c *Client) Sources() ([]engine.Source, error) {
	var out []engine.Source
	for _, g := range c.groups {
		if err := os.MkdirAll(g.dir, 0o700); err != nil {
			return nil, err
		}
		src := engine.Source{Path: g.dir, Label: c.Label(g), Account: c.account}
		if c.key != nil {
			src.Path, src.Remote = g.uri(), &remote{g: g}
		} else {
			src.Fetched = &engine.Fetched{Dir: c.using, Deleting: g.deleting}
		}
		// Not Mirror: Pull itself deletes the files --keep cuts, as it must
		// forget at the same time that they were pulled.
		out = append(out, src)
	}
	return out, nil
}

// Dirs are the groups' folders.
func (c *Client) Dirs() []string {
	var out []string
	for _, g := range c.groups {
		out = append(out, g.dir)
	}
	return out
}

// Close stops the relay DuckDB reads sealed files through.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.srv == nil {
		return nil
	}
	return c.srv.close()
}

// isCode reports whether err is an AWS error with one of these codes.
func isCode(err error, codes ...string) bool {
	var ae smithy.APIError
	if !errors.As(err, &ae) {
		return false
	}
	for _, c := range codes {
		if ae.ErrorCode() == c {
			return true
		}
	}
	return false
}

// explain adds to an error from AWS what to do about it.
func (c *Client) explain(err error, doing string) error {
	var nf *types.ResourceNotFoundException
	m := err.Error()
	switch {
	case errors.As(err, &nf):
		return fmt.Errorf("%s: %w\n\nThe log group is not in %s (the region comes from --region or the AWS profile)", doing, err, c.region)
	case isCode(err, "AccessDeniedException", "AccessDenied", "UnauthorizedOperation"), strings.Contains(m, "StatusCode: 403"):
		return fmt.Errorf("%s: %w\n\nThe credentials in use may not read this: local-athena needs logs:FilterLogEvents on the log group, "+
			"and logs:DescribeLogGroups to list groups. A group encrypted with a KMS key is decrypted by CloudWatch Logs itself, "+
			"as long as the key is enabled and its policy still lets CloudWatch Logs use it", doing, err)
	case isCode(err, "InvalidOperationException"):
		return fmt.Errorf("%s: %w\n\nCloudWatch won't hand out this group's events: a group in the Delivery log class keeps them only to send on to S3 or Firehose", doing, err)
	case isCode(err, "UnrecognizedClientException", "InvalidClientTokenId", "ExpiredToken", "ExpiredTokenException"),
		strings.Contains(m, "no EC2 IMDS role found"), strings.Contains(m, "failed to retrieve credentials"), strings.Contains(m, "get credentials"):
		return fmt.Errorf("%s: %w\n\nNo AWS credentials that work were found. Run `aws configure` or `aws sso login`, set AWS_PROFILE, or pass --profile", doing, err)
	}
	return fmt.Errorf("%s: %w", doing, err)
}
