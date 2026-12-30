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
	ip                                      string // where from, in place of the usual
	signIn, mfa                             string // a console sign-in: Success or Failure, and Yes or No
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

// ctTakeover is what the sample's last night holds: someone guesses alice's
// password, signs in without MFA, stops the trail and makes themselves an
// administrator. In the morning the root user signs in, with MFA.
var ctTakeover = func() []struct {
	at   time.Duration
	call ctCall
} {
	const ip = "203.0.113.50"
	alice := func(service, name string, params map[string]any) ctCall {
		return ctCall{service: service, name: name, actorType: "IAMUser", session: "alice", params: params, ip: ip}
	}
	signIn := func(who, result, mfa, ip string) ctCall {
		return ctCall{service: "signin", name: "ConsoleLogin", actorType: who, session: "alice", ip: ip, signIn: result, mfa: mfa}
	}
	const at = 2*time.Hour + 14*time.Minute
	var out []struct {
		at   time.Duration
		call ctCall
	}
	add := func(t time.Duration, c ctCall) {
		out = append(out, struct {
			at   time.Duration
			call ctCall
		}{t, c})
	}
	for i := range 6 {
		add(at+time.Duration(i)*20*time.Second, signIn("IAMUser", "Failure", "No", ip))
	}
	add(at+3*time.Minute, signIn("IAMUser", "Success", "No", ip))
	add(at+5*time.Minute, alice("cloudtrail", "StopLogging", map[string]any{"name": "main-trail"}))
	add(at+6*time.Minute, alice("iam", "CreateUser", map[string]any{"userName": "backup-admin"}))
	add(at+7*time.Minute, alice("iam", "AttachUserPolicy", map[string]any{"userName": "backup-admin", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
	add(at+8*time.Minute, alice("iam", "CreateAccessKey", map[string]any{"userName": "backup-admin"}))
	add(at+10*time.Minute, alice("ec2", "AuthorizeSecurityGroupIngress", map[string]any{"groupId": sgAZ3, "ipPermissions": map[string]any{"items": []any{
		map[string]any{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": "0.0.0.0/0"}}}}}}}))
	add(9*time.Hour+30*time.Minute, signIn("Root", "Success", "Yes", "198.51.100.77"))
	return out
}()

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
			for _, c := range ctTakeover {
				changes = append(changes, struct {
					at   time.Time
					call ctCall
				}{day.Add(c.at), c.call})
			}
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
		if o.Scanners {
			p, err := writeKeyUse(dir, rand.New(rand.NewSource(o.Seed+200+int64(d))), day, d == o.Days-1)
			if err != nil {
				return written, err
			}
			written = append(written, p)
		}
	}
	return written, nil
}

// The access key of a backup job, used every two hours from an address of
// AWS's in Virginia, and in the last night from one in Frankfurt too
// (cloudtrail newplaces; with GeoIP data).
const (
	keyUser   = "backup-job"
	keyIP     = "3.88.14.201"
	keyAwayIP = "3.120.0.10"
	keyAwayAt = 23*time.Hour + 20*time.Minute
)

// writeKeyUse writes a day's calls with that key, as a file of their own.
// Its own random numbers keep the other calls as they were.
func writeKeyUse(dir string, r *rand.Rand, day time.Time, last bool) (string, error) {
	var recs []map[string]any
	for h := 0; h < 24; h += 2 {
		recs = append(recs, ctRecord(r, day.Add(time.Duration(h)*time.Hour+10*time.Minute), ctCall{service: "s3", name: "ListBuckets", session: keyUser, ip: keyIP, readOnly: true}))
	}
	if last {
		for i, c := range []ctCall{{service: "sts", name: "GetCallerIdentity"}, {service: "s3", name: "ListBuckets"}, {service: "iam", name: "ListUsers", err: "AccessDenied"},
			{service: "secretsmanager", name: "ListSecrets", err: "AccessDenied"}} {
			c.session, c.ip, c.readOnly = keyUser, keyAwayIP, true
			recs = append(recs, ctRecord(r, day.Add(keyAwayAt+time.Duration(i)*40*time.Second), c))
		}
	}
	name := fmt.Sprintf("%s_CloudTrail_%s_%s_%08x.json.gz", account, region, day.Add(24*time.Hour).Format("20060102T1504Z"), r.Uint32())
	path := filepath.Join(dir, dayDirs(filepath.Join("AWSLogs", account, "CloudTrail", region), day), name)
	return path, writeJSONGz(path, map[string]any{"Records": recs})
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
	case "Root":
		ui = map[string]any{"type": "Root", "principalId": account, "arn": fmt.Sprintf("arn:aws:iam::%s:root", account), "accountId": account}
	default:
		ui = map[string]any{"type": "IAMUser", "principalId": "AIDAEXAMPLEID", "arn": fmt.Sprintf("arn:aws:iam::%s:user/%s", account, c.session),
			"accountId": account, "accessKeyId": "AKIAEXAMPLEKEY", "userName": c.session}
	}
	if c.ip != "" {
		ip = c.ip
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
	if c.signIn != "" {
		rec["eventType"], rec["userAgent"] = "AwsConsoleSignIn", "Mozilla/5.0"
		rec["responseElements"] = map[string]any{"ConsoleLogin": c.signIn}
		rec["additionalEventData"] = map[string]any{"MFAUsed": c.mfa, "LoginTo": "https://console.aws.amazon.com/console/home"}
		if c.signIn == "Failure" {
			rec["errorMessage"] = "Failed authentication"
		}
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
