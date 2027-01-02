package engine

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// CallRule picks CloudTrail calls to mark on the charts: a service (the
// eventsource without .amazonaws.com) and a call name, either with * for
// any run of characters.
type CallRule struct {
	Service string
	Name    string
}

func (r CallRule) String() string { return r.Service + ":" + r.Name }

// DefaultCallRules are the calls that change networking, load balancers,
// compute and containers, IAM, DNS, certificates and deployments: what
// usually sits behind an incident's start. Only writes that worked are
// marked, whatever the rules say.
var DefaultCallRules = mustCallRules(strings.Join([]string{
	// Networking.
	"ec2:*SecurityGroup*", "ec2:*Route*", "ec2:*NetworkAcl*", "ec2:*Gateway*", "ec2:*VpcEndpoint*",
	"ec2:*VpcPeering*", "ec2:ModifyVpc*", "ec2:ModifySubnet*", "ec2:*Address*", "ec2:*NetworkInterface*",
	"wafv2:*", "globalaccelerator:*", "cloudfront:*Distribution*", "cloudfront:CreateInvalidation",
	// Load balancers and scaling.
	"elasticloadbalancing:*", "autoscaling:*",
	// Compute and containers.
	"ec2:RunInstances", "ec2:TerminateInstances", "ec2:StopInstances", "ec2:StartInstances", "ec2:RebootInstances",
	"ec2:ModifyInstance*", "ec2:*LaunchTemplate*",
	"ecs:*Service*", "ecs:*TaskDefinition", "ecs:UpdateCluster*", "ecs:PutClusterCapacityProviders", "ecs:*CapacityProvider",
	"eks:*", "lambda:UpdateFunction*", "lambda:CreateFunction*", "lambda:DeleteFunction*", "lambda:PublishVersion*",
	"lambda:*Alias*", "lambda:PutFunctionConcurrency*", "lambda:*EventSourceMapping*", "apprunner:*",
	// IAM, DNS and certificates.
	"iam:*", "route53:*", "acm:*",
	// Deployments.
	"codedeploy:CreateDeployment", "codedeploy:StopDeployment", "codedeploy:ContinueDeployment", "codedeploy:UpdateDeploymentGroup",
	"cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DeleteStack", "cloudformation:ExecuteChangeSet",
	"cloudformation:RollbackStack", "cloudformation:CancelUpdateStack", "cloudformation:ContinueUpdateRollback",
	"elasticbeanstalk:CreateEnvironment", "elasticbeanstalk:UpdateEnvironment", "elasticbeanstalk:TerminateEnvironment",
	"elasticbeanstalk:SwapEnvironmentCNAMEs", "elasticbeanstalk:RestartAppServer", "elasticbeanstalk:RebuildEnvironment",
	"apigateway:CreateDeployment", "apigateway:UpdateStage",
}, ","))

func mustCallRules(s string) []CallRule {
	r, err := parseCallRuleList(s)
	if err != nil {
		panic(err)
	}
	return r
}

var (
	callService = regexp.MustCompile(`^[a-z0-9*][a-z0-9.*-]{0,62}$`)
	callName    = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9_*-]{0,127}$`)
)

func parseCallRuleList(s string) ([]CallRule, error) {
	var out []CallRule
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		svc, name, ok := strings.Cut(p, ":")
		if !ok {
			name = "*" // a service alone: all its writes
		}
		svc = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(svc)), ".amazonaws.com")
		name = strings.TrimSpace(name)
		if !callService.MatchString(svc) || !callName.MatchString(name) {
			return nil, fmt.Errorf("%q: write service:CallName, such as ec2:AuthorizeSecurityGroupIngress, ecs:UpdateService or iam:* (* matches anything)", p)
		}
		out = append(out, CallRule{Service: svc, Name: name})
	}
	return out, nil
}

// ParseCallRules reads --cloudtrail-marks: rules that replace the
// defaults, the same with a + before each to add to them, or off.
func ParseCallRules(s string) ([]CallRule, error) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "default":
		return DefaultCallRules, nil
	case "off", "none":
		return nil, nil
	}
	parts := strings.Split(s, ",")
	plus := 0
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "+") {
			plus++
			parts[i] = strings.TrimPrefix(p, "+")
		}
	}
	if plus > 0 && plus != len(parts) {
		return nil, fmt.Errorf("%q: put + before every rule to add them to the defaults, or before none to use only them", s)
	}
	rules, err := parseCallRuleList(strings.Join(parts, ","))
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("%q has no rules; use off to mark no calls", s)
	}
	if plus > 0 {
		rules = append(append([]CallRule(nil), DefaultCallRules...), rules...)
	}
	return rules, nil
}

// likePattern turns a rule's * pattern into a LIKE pattern (with \ as the
// escape character).
func likePattern(p string) string {
	p = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(p)
	return strings.ReplaceAll(p, "*", "%")
}

// callRulesWhere is the condition for calls the rules pick.
func callRulesWhere(rules []CallRule) string {
	if len(rules) == 0 {
		return "false"
	}
	var or []string
	for _, r := range rules {
		var and []string
		if r.Service != "*" {
			and = append(and, "service LIKE "+alb.SQLString(likePattern(r.Service))+` ESCAPE '\'`)
		}
		if r.Name != "*" {
			and = append(and, "eventname LIKE "+alb.SQLString(likePattern(r.Name))+` ESCAPE '\'`)
		}
		if len(and) == 0 {
			return "true"
		}
		or = append(or, "("+strings.Join(and, " AND ")+")")
	}
	return "(" + strings.Join(or, "\n    OR ") + ")"
}

// InfraChange is a CloudTrail call that changed something, as the charts
// mark it.
type InfraChange struct {
	Time    string `json:"time"`
	Label   string `json:"label"`             // the call and the service
	Actor   string `json:"actor"`             // who made it
	Target  string `json:"target"`            // what it changed, when that is plain
	OnUser  bool   `json:"on_user,omitempty"` // Target is a user: a redacted copy labels it as one
	Region  string `json:"region"`            // the region it went to
	Account string `json:"account"`           // the account it was logged for
	Table   string `json:"table"`             // the CloudTrail table it is in
}

// maxDashChanges is the most changes the dashboard marks: the latest.
const maxDashChanges = 200

// changeTarget picks what a call changed out of its parameters, for the
// usual calls, or its first resource.
const changeTarget = `coalesce(
    requestparameters->>'groupId', requestparameters->>'targetGroupArn', requestparameters->>'loadBalancerArn',
    requestparameters->>'listenerArn', requestparameters->>'ruleArn', requestparameters->>'loadBalancerName',
    requestparameters->>'autoScalingGroupName', requestparameters->>'service', requestparameters->>'serviceName',
    requestparameters->>'taskDefinition', requestparameters->>'functionName', requestparameters->>'roleName',
    requestparameters->>'userName', requestparameters->>'policyArn', requestparameters->>'hostedZoneId',
    requestparameters->>'certificateArn', requestparameters->>'routeTableId', requestparameters->>'networkAclId',
    requestparameters->>'stackName', requestparameters->>'deploymentGroupName', requestparameters->>'environmentName',
    requestparameters->>'clusterName', requestparameters->>'cluster', requestparameters->>'restApiId',
    requestparameters->>'name', requestparameters->>'id', resources[1].arn)`

// infraChanges are the calls the rules pick in [from, to), the latest
// maxDashChanges of them, oldest first; nil without CloudTrail logs or rules.
func (e *Engine) infraChanges(ctx context.Context, from, to time.Time) ([]InfraChange, error) {
	if len(e.opts.CallRules) == 0 {
		return nil, nil
	}
	table := ""
	for _, t := range e.tablesNow() {
		if t.format == logformat.CloudTrail {
			table = t.name // there is one table per format
		}
	}
	if table == "" {
		return nil, nil
	}
	clip := func(x string) string { return "left(coalesce(" + x + ", ''), 300)" }
	q := fmt.Sprintf(`SELECT * FROM (
  SELECT time, %s AS service, %s AS eventname, %s AS actor, %s AS target, %s AS on_user, %s AS region, %s AS account
  FROM %s
  WHERE time >= %s AND time < %s
    AND errorcode IS NULL
    -- Writes only: some events don't say, and then the call's name does.
    AND NOT coalesce(readonly, regexp_matches(eventname, %s))
    AND eventtype IS DISTINCT FROM 'AwsConsoleSignIn'
    AND %s
  ORDER BY time DESC, service, eventname, actor, target
  LIMIT %d
) ORDER BY time`, clip("service"), clip("eventname"), clip("actor"), clip(changeTarget), "coalesce("+changeTarget+" = ("+trailOnUser+"), false)", clip("awsregion"), clip("recipientaccountid"),
		table, tsLiteral(from), tsLiteral(to), alb.SQLString(logformat.ReadOnlyName()), callRulesWhere(e.opts.CallRules), maxDashChanges)
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InfraChange{}
	for rows.Next() {
		var at sql.NullTime
		var c InfraChange
		var svc, name string
		if err := rows.Scan(&at, &svc, &name, &c.Actor, &c.Target, &c.OnUser, &c.Region, &c.Account); err != nil {
			return nil, err
		}
		if !at.Valid {
			continue
		}
		c.Time = at.Time.UTC().Format(time.RFC3339)
		c.Label = name + " (" + svc + ")"
		c.Table = table
		out = append(out, c)
	}
	return out, rows.Err()
}
