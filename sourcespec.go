package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/pcmerc/local-athena/internal/awscfg"
	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/s3sync"
)

// A sourceSpec is a source as given: where the logs are, and the options
// after a ? that s3:// and cloudwatch: sources take, so that one run can
// read several AWS accounts, each with its own credentials.
type sourceSpec struct {
	Source  string // the source without its options
	Profile string // its AWS profile ("" for --profile's)
	Role    string // an IAM role's ARN, assumed with the profile's credentials
	Queue   string // s3:// only: an SQS queue the bucket's notifications go to
	Region  string // its AWS region ("" for --region's)
	Label   string // what log_source() and the Source filter call it ("" to work it out)
}

var (
	// AWS profile names are what the config files hold in [profile NAME]:
	// in practice letters, digits and a few marks. Nothing else is taken,
	// so a name can't carry anything a terminal or a config file would
	// read as something more.
	profileName = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,128}$`)
	regionName  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	labelName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,63}$`)
)

// sourceOptions is what sources say about options in messages.
const sourceOptions = "profile, role, region, label and (for s3://) queue, as in s3://my-alb-logs/AWSLogs/111111111111/?profile=prod&label=prod"

// parseSourceSpec splits a source from its options. Only s3:// and
// cloudwatch: sources take them: a ? in a local path is part of its name.
func parseSourceSpec(s string) (sourceSpec, error) {
	if !s3sync.IsS3(s) && !cwlogs.IsCloudWatch(s) {
		return sourceSpec{Source: s}, nil
	}
	src, opts, ok := strings.Cut(s, "?")
	sp := sourceSpec{Source: src}
	if !ok {
		return sp, nil
	}
	if opts == "" {
		return sp, fmt.Errorf("%q ends in ?: after it come options, %s", s, sourceOptions)
	}
	seen := map[string]bool{}
	for _, kv := range strings.Split(opts, "&") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || v == "" {
			return sp, fmt.Errorf("%q: options are key=value, joined by &: %s", s, sourceOptions)
		}
		if seen[k] {
			return sp, fmt.Errorf("%q gives %s twice", s, k)
		}
		seen[k] = true
		switch k {
		case "profile":
			if !profileName.MatchString(v) {
				return sp, fmt.Errorf("%q: a profile's name is 1 to 128 letters, digits and . _ - @ +", s)
			}
			sp.Profile = v
		case "role":
			if err := awscfg.CheckRole(v); err != nil {
				return sp, fmt.Errorf("%q: %w", s, err)
			}
			sp.Role = v
		case "region":
			if !regionName.MatchString(v) {
				return sp, fmt.Errorf("%q: %q is not an AWS region (such as us-east-1)", s, v)
			}
			sp.Region = v
		case "label":
			if !labelName.MatchString(v) {
				return sp, fmt.Errorf("%q: a label is 1 to 64 letters, digits and . _ - : / @ +, starting with a letter or digit", s)
			}
			sp.Label = v
		case "queue":
			if !s3sync.IsS3(src) {
				return sp, fmt.Errorf("%q: queue= is for s3:// sources: a bucket's event notifications go to it", s)
			}
			if _, err := s3sync.CheckQueueURL(v); err != nil {
				return sp, fmt.Errorf("%q: %w", s, err)
			}
			sp.Queue = v
		default:
			return sp, fmt.Errorf("%q: there is no option %q: the options are %s", s, k, sourceOptions)
		}
	}
	return sp, nil
}

// options is the spec's options as they were given, for messages.
func (sp sourceSpec) options() string {
	var o []string
	if sp.Profile != "" {
		o = append(o, "profile="+sp.Profile)
	}
	if sp.Role != "" {
		o = append(o, "role="+sp.Role)
	}
	if sp.Region != "" {
		o = append(o, "region="+sp.Region)
	}
	if sp.Queue != "" {
		o = append(o, "queue="+sp.Queue)
	}
	if sp.Label != "" {
		o = append(o, "label="+sp.Label)
	}
	return strings.Join(o, "&")
}

// String is the spec as it could be given again.
func (sp sourceSpec) String() string {
	if o := sp.options(); o != "" {
		return sp.Source + "?" + o
	}
	return sp.Source
}

// parseSourceSpecs reads every source given, and drops one given twice (as
// ./logs and logs, say). A source given twice with other options is
// refused, as which ones hold would be a guess; but the same log groups
// with other credentials or in another region may well be other groups (the
// same name in another account), so those stay until they are open and
// their accounts are known.
func parseSourceSpecs(pos []string) ([]sourceSpec, error) {
	var out []sourceSpec
	seen := map[string]sourceSpec{}
	for _, p := range pos {
		if strings.TrimSpace(p) == "" {
			return nil, errors.New("a source is empty")
		}
		sp, err := parseSourceSpec(p)
		if err != nil {
			return nil, err
		}
		k := sourceIdentity(sp.Source)
		if cwlogs.IsCloudWatch(sp.Source) {
			k += "\x00" + sp.Profile + "\x00" + sp.Role + "\x00" + sp.Region
		}
		if prev, ok := seen[k]; ok {
			if prev.Profile != sp.Profile || prev.Role != sp.Role || prev.Region != sp.Region || prev.Label != sp.Label || prev.Queue != sp.Queue {
				return nil, fmt.Errorf("%s is given twice, with other options: %s and %s", sp.Source, optionsText(prev), optionsText(sp))
			}
			continue
		}
		seen[k] = sp
		out = append(out, sp)
	}
	return out, nil
}

func optionsText(sp sourceSpec) string {
	if o := sp.options(); o != "" {
		return "?" + o
	}
	return "none"
}

// What a file of sources may hold.
const (
	maxSourcesFile = 1 << 20
	maxSourceLine  = 4096
	maxSources     = 256
)

// readSourcesFile reads --sources: a source a line, as each would be given
// on the command line. Blank lines and lines starting with # are skipped (a
// # later in a line is part of the source: log group names may have one).
// Local paths are taken from the folder local-athena runs in.
func readSourcesFile(name string) ([]string, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("--sources: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("--sources: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("--sources: %s is not a file", name)
	}
	if st.Size() > maxSourcesFile {
		return nil, fmt.Errorf("--sources: %s is over 1 MB", name)
	}
	sc := bufio.NewScanner(io.LimitReader(f, maxSourcesFile+1))
	sc.Buffer(make([]byte, 0, 4096), maxSourceLine)
	var out []string
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			return nil, fmt.Errorf("--sources: %s line %d starts with -: the file holds sources, one a line, and flags go on the command line", name, n)
		}
		if strings.ContainsFunc(line, isControl) {
			return nil, fmt.Errorf("--sources: %s line %d has a control character in it", name, n)
		}
		if len(out) == maxSources {
			return nil, fmt.Errorf("--sources: %s has more than %d sources", name, maxSources)
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("--sources: %s has a line over %d bytes", name, maxSourceLine)
		}
		return nil, fmt.Errorf("--sources: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--sources: %s names no source", name)
	}
	return out, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }
