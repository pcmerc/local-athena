package sample

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"time"
)

func init() { Formats = append(Formats, "guardduty") }

// A gdFinding is a sample GuardDuty finding: when what it is about started,
// for how long it goes on, and what it says. GuardDuty writes it when it is
// new and again every hour while it goes on, with how often it was seen.
type gdFinding struct {
	at, lasts          time.Duration
	kind, title, text  string
	severity           float64
	role               string // TARGET or ACTOR
	resource           map[string]any
	action             map[string]any
	evidence, detected map[string]any
	each               int // how often it is seen an hour
}

func gdRemote(ip, country, org string) map[string]any {
	return map[string]any{"ipAddressV4": ip, "country": map[string]any{"countryName": country}, "city": map[string]any{"cityName": ""},
		"organization": map[string]any{"asn": "64496", "asnOrg": org, "isp": org, "org": org}, "geoLocation": map[string]any{"lat": 0, "lon": 0}}
}

func gdInstance(id, ip string) map[string]any {
	return map[string]any{"resourceType": "Instance", "instanceDetails": map[string]any{"instanceId": id, "instanceType": "m6i.large",
		"availabilityZone": region + "a", "tags": []any{map[string]any{"key": "Name", "value": "demo-app"}},
		"networkInterfaces": []any{map[string]any{"privateIpAddress": ip, "vpcId": "vpc-0a1b2c3d4e5f60718", "subnetId": "subnet-0a1b2c3d4e5f60718", "publicIp": "192.0.2.10"}}}}
}

func gdKey(kind, user, principal, key string) map[string]any {
	return map[string]any{"resourceType": "AccessKey", "accessKeyDetails": map[string]any{"accessKeyId": key, "principalId": principal, "userType": kind, "userName": user}}
}

func gdConnection(direction string, remote map[string]any, remotePort, localPort int, local string) map[string]any {
	return map[string]any{"actionType": "NETWORK_CONNECTION", "networkConnectionAction": map[string]any{"connectionDirection": direction, "protocol": "TCP", "blocked": false,
		"remoteIpDetails": remote, "remotePortDetails": map[string]any{"port": remotePort, "portName": "Unknown"},
		"localPortDetails": map[string]any{"port": localPort, "portName": "Unknown"}, "localIpDetails": map[string]any{"ipAddressV4": local}}}
}

func gdCall(service, api, agent string, remote map[string]any) map[string]any {
	return map[string]any{"actionType": "AWS_API_CALL", "awsApiCallAction": map[string]any{"api": api, "serviceName": service + ".amazonaws.com", "callerType": "Remote IP",
		"remoteIpDetails": remote, "userAgent": agent, "affectedResources": map[string]any{}}}
}

func gdListed(list string) map[string]any {
	return map[string]any{"threatIntelligenceDetails": []any{map[string]any{"threatListName": list, "threatNames": []any{"scanner"}}}}
}

// gdDaily are the findings of an ordinary day: what the internet does to
// any server it can reach.
func gdDaily(r *rand.Rand, day int) []gdFinding {
	ip := fmt.Sprintf("203.0.113.%d", 30+r.Intn(10))
	return []gdFinding{
		{at: 3 * time.Hour, lasts: 13 * time.Hour, each: 4, severity: 2, role: "TARGET", kind: "Recon:EC2/PortProbeUnprotectedPort",
			title:    "Unprotected port on EC2 instance i-0demo00000000001 is being probed.",
			text:     "EC2 instance has an unprotected port which is being probed by a known malicious host.",
			resource: gdInstance("i-0demo00000000001", "10.0.1.21"), evidence: gdListed("ProofPoint"),
			action: map[string]any{"actionType": "PORT_PROBE", "portProbeAction": map[string]any{"blocked": false, "portProbeDetails": []any{
				map[string]any{"localPortDetails": map[string]any{"port": 443, "portName": "HTTPS"}, "localIpDetails": map[string]any{"ipAddressV4": "10.0.1.21"}, "remoteIpDetails": gdRemote(ip, "Netherlands", "Example Hosting")},
				map[string]any{"localPortDetails": map[string]any{"port": 22, "portName": "SSH"}, "localIpDetails": map[string]any{"ipAddressV4": "10.0.1.21"}, "remoteIpDetails": gdRemote(scannerIP, "Netherlands", "Example Hosting")}}}}},
		{at: 11*time.Hour + time.Duration(day)*7*time.Minute, lasts: 5 * time.Hour, each: 20, severity: 2, role: "TARGET", kind: "UnauthorizedAccess:EC2/SSHBruteForce",
			title:    ip + " is performing SSH brute force attacks against i-0demo00000000002.",
			text:     ip + " is performing SSH brute force attacks against i-0demo00000000002. Brute force attacks are used to gain unauthorized access to your instance by guessing the SSH password.",
			resource: gdInstance("i-0demo00000000002", "10.0.2.22"), action: gdConnection("INBOUND", gdRemote(ip, "Netherlands", "Example Hosting"), 51234, 22, "10.0.2.22")},
	}
}

// gdLast are the last day's: what GuardDuty makes of what the other sample
// logs hold. Someone takes over alice's account (ctTakeover), a server is
// broken into (intruderIP), and while the shop has its incident a role's
// credentials are used from elsewhere.
func gdLast() []gdFinding {
	const taker = "203.0.113.50"
	alice := func() map[string]any { return gdKey("IAMUser", "alice", "AIDADEMOALICE", "AKIADEMOALICE") }
	intruder := func() map[string]any { return gdInstance(intruderInst, intruderIP) }
	return []gdFinding{
		{at: 2*time.Hour + 17*time.Minute, lasts: time.Hour, each: 6, severity: 5, role: "TARGET", kind: "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
			title: "API ListUsers was invoked from a known malicious IP address.", text: "API ListUsers was invoked from a known malicious IP address " + taker + ".",
			resource: alice(), action: gdCall("iam", "ListUsers", "aws-cli/2.17.0", gdRemote(taker, "Romania", "Example Networks")), evidence: gdListed("ProofPoint")},
		{at: 2*time.Hour + 19*time.Minute, each: 1, severity: 2, role: "TARGET", kind: "Stealth:IAMUser/CloudTrailLoggingDisabled",
			title: "AWS CloudTrail trail main-trail was disabled.", text: "AWS CloudTrail trail main-trail was disabled by alice calling StopLogging under unusual circumstances.",
			resource: alice(), action: gdCall("cloudtrail", "StopLogging", "aws-cli/2.17.0", gdRemote(taker, "Romania", "Example Networks"))},
		{at: 2*time.Hour + 24*time.Minute, lasts: 2 * time.Hour, each: 3, severity: 9, role: "TARGET", kind: "AttackSequence:IAM/CompromisedCredentials",
			title: "Potential credential compromise of alice indicated by a sequence of actions.", text: "A sequence of actions involving 5 signals indicating a potential credential compromise was observed for alice.",
			resource: map[string]any{"resourceType": "AttackSequence"},
			detected: map[string]any{"sequence": map[string]any{"uid": "demo-sequence", "description": "Compromised credentials",
				"actors":    []any{map[string]any{"id": "alice", "user": map[string]any{"name": "alice", "type": "IAMUser", "uid": "AIDADEMOALICE"}}},
				"endpoints": []any{map[string]any{"id": taker, "ip": taker, "location": map[string]any{"country": "Romania", "city": ""}, "autonomousSystem": map[string]any{"name": "Example Networks", "number": 64497}}},
				"signals":   []any{map[string]any{"name": "IAM:CreateUser", "type": "FINDING"}}}}},
		{at: scanAt + 5*time.Minute, lasts: time.Hour, each: 60, severity: 5, role: "ACTOR", kind: "Recon:EC2/Portscan",
			title: "Outbound portscan from EC2 instance " + intruderInst + ".", text: "EC2 instance " + intruderInst + " is performing outbound port scans against remote host 10.0.4.12.",
			resource: intruder(), action: gdConnection("OUTBOUND", gdRemote("10.0.4.12", "", ""), 5432, 40110, intruderIP)},
		{at: tunnelAt + 6*time.Minute, lasts: 12 * time.Hour, each: 12, severity: 8, role: "ACTOR", kind: "Trojan:EC2/DNSDataExfiltration",
			title: "Data exfiltration through DNS queries from EC2 instance " + intruderInst + ".", text: "EC2 instance " + intruderInst + " is attempting to query domain names that resemble exfiltrated data.",
			resource: intruder(), action: map[string]any{"actionType": "DNS_REQUEST", "dnsRequestAction": map[string]any{"domain": "t.example.net", "domainWithSuffix": "example.net", "protocol": "UDP", "blocked": false}}},
		{at: tunnelAt + 30*time.Minute, lasts: 14 * time.Hour, each: 10, severity: 8, role: "ACTOR", kind: "Backdoor:EC2/C&CActivity.B",
			title: "Command and Control server connection from EC2 instance " + intruderInst + ".", text: "EC2 instance " + intruderInst + " is communicating outbound with a known Command & Control server.",
			resource: intruder(), action: gdConnection("OUTBOUND", gdRemote("198.51.100.240", "Moldova", "Example Servers"), 443, 41822, intruderIP), evidence: gdListed("Amazon")},
		{at: 9*time.Hour + 40*time.Minute, each: 1, severity: 8, role: "TARGET", kind: "Object:S3/MaliciousFile",
			title: "A malicious file was detected on S3 object.", text: "A malicious file was detected on S3 object in bucket " + bucket + ".",
			resource: map[string]any{"resourceType": "S3Object", "s3BucketDetails": []any{map[string]any{"name": bucket, "arn": "arn:aws:s3:::" + bucket,
				"s3ObjectDetails": []any{map[string]any{"key": "uploads/2026/12/invoice-4711.pdf.exe", "objectArn": "arn:aws:s3:::" + bucket + "/uploads/2026/12/invoice-4711.pdf.exe"}}}}}},
		{at: 13*time.Hour + 5*time.Minute, lasts: 3 * time.Hour, each: 9, severity: 5, role: "TARGET", kind: "CredentialAccess:RDS/AnomalousBehavior.FailedLogin",
			title: "Unusual failed login attempts on RDS database demo-orders.", text: "One or more unusual failed login attempts were observed on RDS database demo-orders.",
			resource: map[string]any{"resourceType": "RDSDBInstance", "rdsDbInstanceDetails": map[string]any{"dbInstanceIdentifier": "demo-orders", "engine": "Aurora PostgreSQL"}, "rdsDbUserDetails": map[string]any{"user": "report"}},
			action:   map[string]any{"actionType": "RDS_LOGIN_ATTEMPT", "rdsLoginAttemptAction": map[string]any{"remoteIpDetails": gdRemote("198.51.100.66", "Romania", "Example Networks"), "loginAttributes": []any{map[string]any{"user": "report", "failedLoginAttempts": 40}}}}},
		{at: 14*time.Hour + 20*time.Minute, lasts: 5 * time.Hour, each: 15, severity: 8, role: "TARGET", kind: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
			title: "Credentials for instance role demo-app-task used from external IP address.", text: "Credentials created exclusively for an EC2 instance using instance role demo-app-task have been used from external IP address 198.51.100.66.",
			resource: gdKey("AssumedRole", "demo-app-task", "AROADEMOTASK:task", "ASIADEMOTASK"), action: gdCall("s3", "ListBuckets", "aws-cli/2.17.0", gdRemote("198.51.100.66", "Romania", "Example Networks"))},
		{at: 14*time.Hour + 50*time.Minute, lasts: 2 * time.Hour, each: 2, severity: 5, role: "TARGET", kind: "Discovery:Kubernetes/SuccessfulAnonymousAccess",
			title: "Kubernetes API commonly used in Discovery tactics invoked by an anonymous user.", text: "A Kubernetes API commonly used in Discovery tactics was successfully invoked on cluster demo by system:anonymous.",
			resource: map[string]any{"resourceType": "EKSCluster", "eksClusterDetails": map[string]any{"name": "demo"}, "kubernetesDetails": map[string]any{"kubernetesUserDetails": map[string]any{"username": "system:anonymous"}}},
			action: map[string]any{"actionType": "KUBERNETES_API_CALL", "kubernetesApiCallAction": map[string]any{"requestUri": "/api/v1/namespaces/default/pods?limit=500", "verb": "list", "userAgent": "curl/8.5.0", "statusCode": 200,
				"sourceIPs": []any{"203.0.113.50"}, "remoteIpDetails": gdRemote(taker, "Romania", "Example Networks")}}},
	}
}

// gdDetector is the account's GuardDuty detector.
const gdDetector = "12abc34d567e8fa901bc2d34e56789f0"

// gdFindings are the findings made on the dth day. Security Hub's sample has
// them too, under the same IDs.
func gdFindings(o Options, d int) []gdFinding {
	found := gdDaily(rand.New(rand.NewSource(o.Seed+12+int64(d)*7919)), d)
	if d == o.Days-1 {
		found = append(found, gdLast()...)
	}
	return found
}

// gdID is the ID of the dth day's ith finding.
func gdID(o Options, d, i int) string {
	r := rand.New(rand.NewSource(o.Seed + 12 + int64(d)*7919 + int64(i+1)*104729))
	return fmt.Sprintf("%016x%016x", r.Uint64(), r.Uint64())
}

// writeGuardDuty writes GuardDuty's exports: a file for each hour that has
// something new to say. There are as many findings as an account has, few,
// whatever o.Rows is.
func writeGuardDuty(dir string, r *rand.Rand, o Options) ([]string, error) {
	var written []string
	for d := range o.Days {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		var hours [24][]map[string]any
		for i, f := range gdFindings(o, d) {
			id := gdID(o, d, i)
			for h := time.Duration(0); h <= f.lasts; h += time.Hour {
				// Made a few minutes after it was first seen, then an hour on.
				at := f.at + h + 4*time.Minute
				if at >= 24*time.Hour {
					break
				}
				hours[at/time.Hour] = append(hours[at/time.Hour], f.json(id, day, at, 1+int(h/time.Hour)*f.each))
			}
		}
		for h, list := range hours {
			if len(list) == 0 {
				continue
			}
			name := fmt.Sprintf("%08x-%04x-4%03x-8%03x-%012x.jsonl.gz", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), r.Intn(1<<12), r.Int63n(1<<48))
			path := filepath.Join(dir, dayDirs(filepath.Join("AWSLogs", account, "GuardDuty", region), day), fmt.Sprintf("%02d", h), name)
			if err := writeJSONLines(path, list); err != nil {
				return written, err
			}
			written = append(written, path)
		}
	}
	return written, nil
}

func (f gdFinding) json(id string, day time.Time, at time.Duration, count int) map[string]any {
	stamp := func(t time.Duration) string { return day.Add(t).Format("2006-01-02T15:04:05.000Z") }
	service := map[string]any{"serviceName": "guardduty", "detectorId": gdDetector, "resourceRole": f.role, "archived": false, "count": count,
		"eventFirstSeen": stamp(f.at), "eventLastSeen": stamp(at - 4*time.Minute), "additionalInfo": map[string]any{}}
	for k, v := range map[string]map[string]any{"action": f.action, "evidence": f.evidence, "detection": f.detected} {
		if v != nil {
			service[k] = v
		}
	}
	return map[string]any{"schemaVersion": "2.0", "accountId": account, "region": region, "partition": "aws", "id": id,
		"arn": "arn:aws:guardduty:" + region + ":" + account + ":detector/" + gdDetector + "/finding/" + id, "type": f.kind,
		"resource": f.resource, "service": service, "severity": f.severity, "createdAt": stamp(f.at + 4*time.Minute), "updatedAt": stamp(at),
		"title": f.title, "description": f.text}
}

// writeJSONLines writes each of list on a line of its own.
func writeJSONLines(path string, list []map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	for _, v := range list {
		if err := enc.Encode(v); err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
