// Package awscfg loads the AWS configuration a source reads with: a
// profile's or the default credentials, and optionally a role assumed with
// them, so that one set of credentials can read every account.
package awscfg

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Options say where the credentials come from.
type Options struct {
	Profile string // shared-config profile; "" for the default chain
	Region  string // "" for the profile's or the environment's
	// Role, if set, is an IAM role's ARN, assumed with the credentials
	// above; they are renewed as they run out.
	Role string
	// More are passed on to config.LoadDefaultConfig.
	More []func(*config.LoadOptions) error
}

// SessionName is what an assumed role's sessions are called, as CloudTrail
// shows them in the role's account.
const SessionName = "local-athena"

// RoleARN is an IAM role's ARN: arn:PARTITION:iam::ACCOUNT:role/PATH/NAME.
var RoleARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)

// CheckRole refuses what is not a role's ARN.
func CheckRole(role string) error {
	if !RoleARN.MatchString(role) || strings.Contains(role, "//") {
		return fmt.Errorf("%q is not an IAM role's ARN (such as arn:aws:iam::111111111111:role/LogReader)", role)
	}
	return nil
}

// The roles assumed so far, by profile and role: every client of a run
// shares the role's credentials, which are asked for again only as they
// run out, so the role's account sees one session, not one a check.
var (
	rolesMu sync.Mutex
	roles   = map[string]aws.CredentialsProvider{}
)

// Load loads the configuration.
func Load(ctx context.Context, o Options) (aws.Config, error) {
	lo := append([]func(*config.LoadOptions) error(nil), o.More...)
	if o.Profile != "" {
		lo = append(lo, config.WithSharedConfigProfile(o.Profile))
	}
	if o.Region != "" {
		lo = append(lo, config.WithRegion(o.Region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, lo...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("loading AWS config: %w", err)
	}
	if o.Role == "" {
		return cfg, nil
	}
	if err := CheckRole(o.Role); err != nil {
		return aws.Config{}, err
	}
	if cfg.Credentials == nil {
		return aws.Config{}, errors.New("no AWS credentials to assume " + o.Role + " with")
	}
	key := o.Profile + "\x00" + o.Role
	rolesMu.Lock()
	defer rolesMu.Unlock()
	if p, ok := roles[key]; ok {
		cfg.Credentials = p
		return cfg, nil
	}
	sc := cfg.Copy()
	if sc.Region == "" {
		// STS answers in every region; one of the role's partition will do.
		switch strings.Split(o.Role, ":")[1] {
		case "aws-cn":
			sc.Region = "cn-north-1"
		case "aws-us-gov":
			sc.Region = "us-gov-west-1"
		default:
			sc.Region = "us-east-1"
		}
	}
	p := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(sc), o.Role, func(ao *stscreds.AssumeRoleOptions) {
		ao.RoleSessionName = SessionName
	})
	cfg.Credentials = aws.NewCredentialsCache(p)
	roles[key] = cfg.Credentials
	return cfg, nil
}
