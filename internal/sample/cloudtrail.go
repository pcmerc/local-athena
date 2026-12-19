package sample

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// The calls the sample CloudTrail logs hold: mostly reads and a few writes
// no chart marks, as a busy account's are, and then the changes that
// matter. On the last day the security group of the third zone's targets
// loses its rule for the load balancer just before the incident, and gets
// it back as it ends.
const (
	sgAZ3     = "sg-0c3e5a7d9b1f2a4c6"
	sgCutAt   = incidentStart - time.Minute
	sgFixedAt = incidentStart + incidentLen
)

type ctCall struct {
	service, name, actorType, role, session string
	readOnly                                bool
	params                                  map[string]any
	err                                     string
}

var ctBackground = []ctCall{
	{service: "ec2", name: "DescribeInstances", actorType: "AssumedRole", role: "monitoring", session: "collector", readOnly: true},
	{service: "elasticloadbalancing", name: "DescribeTargetHealth", actorType: "AssumedRole", role: "monitoring", session: "collector", readOnly: true,
		params: map[string]any{"targetGroupArn": targetGroup}},
	{service: "ecs", name: "DescribeServices", actorType: "AssumedRole", role: "monitoring", session: "collector", readOnly: true},
	{service: "sts", name: "AssumeRole", actorType: "AWSService", session: "ecs-tasks.amazonaws.com", readOnly: true},
	{service: "kms", name: "Decrypt", actorType: "AssumedRole", role: "demo-app-task", session: "task", readOnly: true},
	{service: "logs", name: "CreateLogStream", actorType: "AssumedRole", role: "demo-app-task", session: "task",
		params: map[string]any{"logGroupName": "/ecs/demo-app"}},
	{service: "ssm", name: "GetParameters", actorType: "AssumedRole", role: "demo-app-task", session: "task", readOnly: true},
	{service: "iam", name: "ListUsers", actorType: "IAMUser", session: "audit-bot", readOnly: true, err: "AccessDenied"},
}

// writeCloudTrail writes CloudTrail files for the days, FilesPerDay a day
// with perFile calls each, plus the changes.
func writeCloudTrail(dir string, r *rand.Rand, o Options, perFile int) ([]string, error) {
	var written []string
	for d := 0; d < o.Days; d++ {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		changes := []struct {
			at   time.Time
			call ctCall
		}{{day.Add(deployAt), ctCall{service: "ecs", name: "UpdateService", actorType: "AssumedRole", role: "deployer", session: "github-actions",
			params: map[string]any{"cluster": "demo", "service": "demo-app", "taskDefinition": fmt.Sprintf("demo-app:%d", 100+d), "forceNewDeployment": false}}}}
		if d == o.Days-1 {
			perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": 8080, "toPort": 8080,
				"groups": map[string]any{"items": []any{map[string]any{"groupId": "sg-0alb0000000000000"}}}}}}
			changes = append(changes,
				struct {
					at   time.Time
					call ctCall
				}{day.Add(sgCutAt), ctCall{service: "ec2", name: "RevokeSecurityGroupIngress", actorType: "AssumedRole", role: "ops-admin", session: "console",
					params: map[string]any{"groupId": sgAZ3, "ipPermissions": perm}}},
				struct {
					at   time.Time
					call ctCall
				}{day.Add(sgFixedAt), ctCall{service: "ec2", name: "AuthorizeSecurityGroupIngress", actorType: "AssumedRole", role: "ops-admin", session: "console",
					params: map[string]any{"groupId": sgAZ3, "ipPermissions": perm}}})
		}
		span := 24 * time.Hour / time.Duration(o.FilesPerDay)
		for i := 0; i < o.FilesPerDay; i++ {
			start := day.Add(time.Duration(i) * span)
			type at struct {
				t time.Time
				c ctCall
			}
			var calls []at
			for j := 0; j < perFile; j++ {
				calls = append(calls, at{start.Add(time.Duration(r.Int63n(int64(span)))), pick(r, ctBackground)})
			}
			for _, c := range changes {
				if !c.at.Before(start) && c.at.Before(start.Add(span)) {
					calls = append(calls, at{c.at, c.call})
				}
			}
			sort.Slice(calls, func(a, b int) bool { return calls[a].t.Before(calls[b].t) })
			recs := make([]map[string]any, len(calls))
			for j, c := range calls {
				recs[j] = ctRecord(r, c.t, c.c)
			}
			name := fmt.Sprintf("%s_CloudTrail_%s_%s_%08x.json.gz", account, region, start.Add(span).Format("20060102T1504Z"), r.Uint32())
			path := filepath.Join(dir, dayDirs(filepath.Join("AWSLogs", account, "CloudTrail", region), day), name)
			if err := writeJSONGz(path, map[string]any{"Records": recs}); err != nil {
				return written, err
			}
			written = append(written, path)
		}
	}
	return written, nil
}

func ctRecord(r *rand.Rand, t time.Time, c ctCall) map[string]any {
	var ui map[string]any
	ip := fmt.Sprintf("10.0.%d.%d", 1+r.Intn(3), 10+r.Intn(200))
	agent := "aws-sdk-go-v2/1.30.0"
	switch c.actorType {
	case "AssumedRole":
		ui = map[string]any{"type": "AssumedRole", "principalId": "AROAEXAMPLEID:" + c.session,
			"arn": fmt.Sprintf("arn:aws:sts::%s:assumed-role/%s/%s", account, c.role, c.session), "accountId": account,
			"accessKeyId": "ASIAEXAMPLEKEY", "sessionContext": map[string]any{
				"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAEXAMPLEID",
					"arn": fmt.Sprintf("arn:aws:iam::%s:role/%s", account, c.role), "accountId": account, "userName": c.role},
				"attributes": map[string]any{"creationDate": t.Add(-time.Hour).Format(time.RFC3339), "mfaAuthenticated": fmt.Sprint(c.session == "console")}}}
		if c.session == "console" {
			ip, agent = "198.51.100.77", "AWS Internal"
		}
	case "AWSService":
		ui = map[string]any{"type": "AWSService", "invokedBy": c.session}
		ip, agent = c.session, c.session
	default:
		ui = map[string]any{"type": "IAMUser", "principalId": "AIDAEXAMPLEID", "arn": fmt.Sprintf("arn:aws:iam::%s:user/%s", account, c.session),
			"accountId": account, "accessKeyId": "AKIAEXAMPLEKEY", "userName": c.session}
	}
	rec := map[string]any{
		"eventVersion": "1.09", "userIdentity": ui, "eventTime": t.UTC().Format("2006-01-02T15:04:05Z"),
		"eventSource": c.service + ".amazonaws.com", "eventName": c.name, "awsRegion": region,
		"sourceIPAddress": ip, "userAgent": agent, "requestParameters": c.params, "responseElements": nil,
		"requestID": fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<16), r.Intn(1<<16), r.Int63n(1<<48)),
		"eventID":   fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<16), r.Intn(1<<16), r.Int63n(1<<48)),
		"readOnly":  c.readOnly, "eventType": "AwsApiCall", "managementEvent": true,
		"recipientAccountId": account, "eventCategory": "Management",
	}
	if c.err != "" {
		rec["errorCode"], rec["errorMessage"] = c.err, "User is not authorized to perform this operation"
	}
	if c.params != nil && !c.readOnly && c.err == "" {
		rec["responseElements"] = map[string]any{"_return": true}
	}
	return rec
}

func writeJSONGz(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		f.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
