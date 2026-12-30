package sample

import (
	"fmt"
	"maps"
	"math/rand"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() { Formats = append(Formats, "securityhub") }

// uploads is a bucket of files people send, some with personal data in them
// that no log can tell of.
const uploads = "demo-uploads"

// A hubFinding is a sample Security Hub finding, as it stands at each of the
// times it was written at.
type hubFinding struct {
	product     string // slug, as in its ProductArn
	name        string // ProductName
	id          string
	types       string
	title, text string
	level       string
	more        map[string]any
	// Written at, on which day (counted back from the last), and how it stood.
	at    []time.Duration
	back  int
	stood []string // NEW, NOTIFIED, SUPPRESSED, RESOLVED, or ARCHIVED; the last goes on
	first time.Duration
}

func hubResource(kind, id string, more map[string]any) map[string]any {
	r := map[string]any{"Type": kind, "Id": id, "Partition": "aws", "Region": region}
	maps.Copy(r, more)
	return r
}

// hubObject is Macie's finding of sensitive data in a file.
func hubObject(id, key, level, kind, title, text string, public bool, at time.Duration, categories map[string]map[string]int) hubFinding {
	var data []any
	for _, c := range slices.Sorted(maps.Keys(categories)) {
		var found []any
		total := 0
		for _, t := range slices.Sorted(maps.Keys(categories[c])) {
			found = append(found, map[string]any{"Type": t, "Count": categories[c][t]})
			total += categories[c][t]
		}
		data = append(data, map[string]any{"Category": c, "Detections": found, "TotalCount": total})
	}
	perm := "NOT_PUBLIC"
	if public {
		perm = "PUBLIC"
	}
	return hubFinding{product: "macie", name: "Macie", id: id, types: "Sensitive Data Identifications/" + kind, level: level, title: title, text: text, at: []time.Duration{at},
		more: map[string]any{
			"ProductFields": map[string]any{"S3Object.Path": uploads + "/" + key, "S3Object.PublicAccess": strconv.FormatBool(public), "S3Bucket.effectivePermission": perm, "OriginType": "SENSITIVE_DATA_DISCOVERY_JOB"},
			"Resources": []any{hubResource("AwsS3Bucket", "arn:aws:s3:::"+uploads, nil), hubResource("AwsS3Object", "arn:aws:s3:::"+uploads+"/"+key, map[string]any{
				"DataClassification": map[string]any{"Result": map[string]any{"MimeType": "text/csv", "Status": map[string]any{"Code": "COMPLETE"}, "SensitiveData": data,
					"CustomDataIdentifiers": map[string]any{"Detections": []any{}, "TotalCount": 0}}}})}}}
}

func hubCVE(cve, pkg, title, level string, exploit bool, resource map[string]any, back int, stood ...string) hubFinding {
	yes := "NO"
	if exploit {
		yes = "YES"
	}
	at := []time.Duration{6*time.Hour + 10*time.Minute}
	for range len(stood) - 1 {
		at = append(at, at[len(at)-1]+24*time.Hour)
	}
	return hubFinding{product: "inspector", name: "Inspector", id: "arn:aws:inspector2:" + region + ":" + account + ":finding/" + strings.ToLower(cve) + "-" + pkg,
		types: "Software and Configuration Checks/Vulnerabilities/CVE", title: cve + " - " + pkg, text: title, level: level, back: back, at: at, stood: stood,
		more: map[string]any{"Resources": []any{resource}, "Vulnerabilities": []any{map[string]any{"Id": cve, "FixAvailable": "YES", "ExploitAvailable": yes,
			"VulnerablePackages": []any{map[string]any{"Name": pkg, "Version": "1.0.0", "FixedInVersion": "1.0.1"}}}}}}
}

// hubControl is one of Security Hub's own checks, done twice a day.
func hubControl(control, title, level string, resource map[string]any, status string) hubFinding {
	id := resource["Id"].(string)
	stood := "NEW"
	if status == "PASSED" {
		stood = "RESOLVED"
	}
	return hubFinding{product: "securityhub", name: "Security Hub", id: "arn:aws:securityhub:" + region + ":" + account + ":security-control/" + control + "/finding/" + id[strings.LastIndexByte(id, ':')+1:],
		types: "Software and Configuration Checks/Industry and Regulatory Standards", title: title, text: "This control checks how the resource is set up.", level: level, stood: []string{stood},
		more: map[string]any{"Resources": []any{resource}, "Compliance": map[string]any{"Status": status, "SecurityControlId": control},
			"Remediation": map[string]any{"Recommendation": map[string]any{"Text": "For information on how to correct this issue, consult the Security Hub controls documentation.", "Url": "https://docs.aws.amazon.com/console/securityhub/" + control + "/remediation"}}}}
}

// hubDaily is what is checked day after day.
func hubDaily() []hubFinding {
	acct := func() map[string]any { return hubResource("AwsAccount", "AWS::::Account:"+account, nil) }
	s3 := func(name string) map[string]any { return hubResource("AwsS3Bucket", "arn:aws:s3:::"+name, nil) }
	out := []hubFinding{
		hubControl("S3.8", "S3 general purpose buckets should block public access", "HIGH", s3(uploads), "FAILED"),
		hubControl("S3.8", "S3 general purpose buckets should block public access", "INFORMATIONAL", s3(bucket), "PASSED"),
		hubControl("S3.5", "S3 general purpose buckets should require requests to use SSL", "MEDIUM", s3(uploads), "FAILED"),
		hubControl("S3.5", "S3 general purpose buckets should require requests to use SSL", "MEDIUM", s3(bucket), "FAILED"),
		hubControl("EC2.19", "Security groups should not allow unrestricted access to ports with high risk", "CRITICAL", hubResource("AwsEc2SecurityGroup", "arn:aws:ec2:"+region+":"+account+":security-group/sg-0demo0000000001", nil), "FAILED"),
		hubControl("IAM.6", "Hardware MFA should be enabled for the root user", "CRITICAL", acct(), "FAILED"),
		hubControl("CloudTrail.1", "CloudTrail should be enabled and configured with at least one multi-Region trail that includes read and write management events", "INFORMATIONAL", acct(), "PASSED"),
		hubControl("RDS.13", "RDS automatic minor version upgrades should be enabled", "HIGH", hubResource("AwsRdsDbInstance", "arn:aws:rds:"+region+":"+account+":db:demo-orders", nil), "FAILED"),
	}
	for i := range out {
		out[i].at = []time.Duration{5*time.Hour + time.Duration(i)*time.Minute, 17*time.Hour + time.Duration(i)*time.Minute}
	}
	return out
}

// hubLast is what the last days have besides.
func hubLast() []hubFinding {
	inst := func(id string) map[string]any {
		return hubResource("AwsEc2Instance", "arn:aws:ec2:"+region+":"+account+":instance/"+id, nil)
	}
	pii, health := "PII/SensitiveData:S3Object-Personal", "PII/SensitiveData:S3Object-Multiple"
	return []hubFinding{
		hubObject("4f6d1c0de0000000000000000000a001", "exports/2026/12/customers-full.csv", "HIGH", health, "The S3 object contains multiple categories of sensitive information.",
			"The object contains more than one category of sensitive information.", true, 8*time.Hour+12*time.Minute, map[string]map[string]int{
				"PERSONAL_INFORMATION": {"NAME": 412, "ADDRESS": 398, "DATE_OF_BIRTH": 405}, "FINANCIAL_INFORMATION": {"CREDIT_CARD_NUMBER": 187}}),
		hubObject("4f6d1c0de0000000000000000000a002", "reports/2026/12/monitoring-log-0417.csv", "HIGH", pii, "The S3 object contains personal information.",
			"The object contains personal information such as first or last names, addresses, or identification numbers.", false, 8*time.Hour+14*time.Minute, map[string]map[string]int{
				"PERSONAL_INFORMATION": {"NAME": 36, "DATE_OF_BIRTH": 12, "USA_HEALTH_INSURANCE_CLAIM_NUMBER": 12}}),
		hubObject("4f6d1c0de0000000000000000000a003", "config/backup/settings.old", "HIGH", "Passwords/SensitiveData:S3Object-Credentials", "The S3 object contains credentials data.",
			"The object contains credentials data such as AWS secret access keys or private keys.", false, 8*time.Hour+15*time.Minute, map[string]map[string]int{"CREDENTIALS": {"AWS_CREDENTIALS": 1}}),
		{product: "macie", name: "Macie", id: "4f6d1c0de0000000000000000000a004", types: "Software and Configuration Checks/AWS Security Best Practices/Policy:IAMUser-S3BucketPublic", level: "HIGH",
			title: "The S3 bucket is publicly accessible.", text: "Permissions for the bucket allow anyone on the internet to read it.", at: []time.Duration{7*time.Hour + 40*time.Minute},
			more: map[string]any{"ProductFields": map[string]any{"S3Bucket.effectivePermission": "PUBLIC"}, "Resources": []any{hubResource("AwsS3Bucket", "arn:aws:s3:::"+uploads, nil)}}},
		hubCVE("CVE-2021-44228", "log4j-core", "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints.", "CRITICAL", true, inst("i-0demo00000000001"), 0, "NEW"),
		hubCVE("CVE-2023-44487", "nghttp2", "The HTTP/2 protocol allows a denial of service because request cancellation can reset many streams quickly.", "HIGH", true, inst("i-0demo00000000002"), 0, "NOTIFIED"),
		hubCVE("CVE-2022-42889", "commons-text", "Apache Commons Text performs variable interpolation, which can execute code.", "CRITICAL", true,
			hubResource("AwsEcrContainerImage", "arn:aws:ecr:"+region+":"+account+":repository/demo-app/sha256:0a1b2c3d", nil), 1, "NEW", "RESOLVED"),
		hubCVE("CVE-2023-4863", "libwebp", "Heap buffer overflow in libwebp allows an out of bounds memory write.", "MEDIUM", false,
			hubResource("AwsLambdaFunction", "arn:aws:lambda:"+region+":"+account+":function:demo-thumbnails", nil), 0, "NEW"),
	}
}

// asff is the finding as it was written the nth time.
func (f hubFinding) asff(day time.Time, n int) map[string]any {
	stamp := func(t time.Duration) string { return day.Add(t).Format("2006-01-02T15:04:05.000Z") }
	stood := "NEW"
	if len(f.stood) > 0 {
		stood = f.stood[min(n, len(f.stood)-1)]
	}
	record := "ACTIVE"
	if stood == "ARCHIVED" {
		stood, record = "NEW", "ARCHIVED"
	}
	first := f.at[0]
	if f.first > 0 {
		first = f.first
	}
	arn := "arn:aws:securityhub:" + region + "::product/aws/" + f.product
	r := map[string]any{"SchemaVersion": "2018-10-08", "Id": f.id, "ProductArn": arn, "ProductName": f.name, "CompanyName": "Amazon", "Region": region,
		"GeneratorId": "aws/" + f.product, "AwsAccountId": account, "Types": []any{f.types}, "FirstObservedAt": stamp(first), "LastObservedAt": stamp(f.at[n]), "CreatedAt": stamp(first),
		"UpdatedAt": stamp(f.at[n]), "Severity": map[string]any{"Label": f.level}, "Title": f.title, "Description": f.text, "WorkflowState": "NEW", "Workflow": map[string]any{"Status": stood}, "RecordState": record}
	maps.Copy(r, f.more)
	pf := map[string]any{"aws/securityhub/FindingId": arn + "/" + f.id, "aws/securityhub/ProductName": f.name, "aws/securityhub/CompanyName": "Amazon"}
	if has, ok := f.more["ProductFields"].(map[string]any); ok {
		maps.Copy(pf, has)
	}
	r["ProductFields"] = pf
	return r
}

// hubGuardDuty is one of GuardDuty's sample findings as it sends it to
// Security Hub: what ASFF has no place for is in ProductFields.
func hubGuardDuty(f gdFinding, id string) hubFinding {
	fields := map[string]any{"aws/guardduty/service/resourceRole": f.role, "aws/guardduty/service/serviceName": "guardduty", "aws/guardduty/service/archived": "false"}
	var flat func(path string, v any)
	flat = func(path string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				flat(path+"/"+k, x)
			}
		case []any:
			for i, x := range v {
				flat(fmt.Sprintf("%s.%d_", path, i), x)
			}
		default:
			fields[path] = fmt.Sprint(v)
		}
	}
	for k, v := range map[string]map[string]any{"action": f.action, "evidence": f.evidence} {
		if v != nil {
			flat("aws/guardduty/service/"+k, v)
		}
	}
	if k := f.resource["accessKeyDetails"]; k != nil {
		flat("aws/guardduty/resource/accessKeyDetails", k)
	}
	what := hubResource("AwsAccount", "AWS::::Account:"+account, nil)
	switch {
	case f.resource["instanceDetails"] != nil:
		what = hubResource("AwsEc2Instance", "arn:aws:ec2:"+region+":"+account+":instance/"+f.resource["instanceDetails"].(map[string]any)["instanceId"].(string), nil)
	case f.resource["accessKeyDetails"] != nil:
		k := f.resource["accessKeyDetails"].(map[string]any)
		what = hubResource("AwsIamAccessKey", "AWS::IAM::AccessKey:"+k["accessKeyId"].(string), map[string]any{"Details": map[string]any{"AwsIamAccessKey": map[string]any{"PrincipalName": k["userName"], "PrincipalType": k["userType"]}}})
	case f.resource["rdsDbInstanceDetails"] != nil:
		what = hubResource("AwsRdsDbInstance", "arn:aws:rds:"+region+":"+account+":db:"+f.resource["rdsDbInstanceDetails"].(map[string]any)["dbInstanceIdentifier"].(string), nil)
	case f.resource["s3BucketDetails"] != nil:
		what = hubResource("AwsS3Bucket", f.resource["s3BucketDetails"].([]any)[0].(map[string]any)["arn"].(string), nil)
	}
	level := "LOW"
	switch {
	case f.severity >= 9:
		level = "CRITICAL"
	case f.severity >= 7:
		level = "HIGH"
	case f.severity >= 4:
		level = "MEDIUM"
	}
	h := hubFinding{product: "guardduty", name: "GuardDuty", id: "arn:aws:guardduty:" + region + ":" + account + ":detector/" + gdDetector + "/finding/" + id,
		types: "TTPs/" + strings.Replace(f.kind, "/", "-", 1), title: f.title, text: f.text, level: level, first: f.at,
		more: map[string]any{"ProductFields": fields, "Resources": []any{what}}}
	// Security Hub hears of it a little after GuardDuty wrote it, and of its
	// updates every six hours, as GuardDuty sends them.
	for t := time.Duration(0); t <= f.lasts; t += 6 * time.Hour {
		if at := f.at + t + 6*time.Minute; at < 24*time.Hour {
			h.at = append(h.at, at)
		}
	}
	return h
}

// hubExposure is what Security Hub makes of the other findings, in OCSF, as
// the newer Security Hub writes it.
func hubExposure(day time.Time, at time.Duration) map[string]any {
	when := day.Add(at)
	stamp := when.Format("2006-01-02T15:04:05.000Z")
	return map[string]any{"activity_id": 1, "activity_name": "Create", "category_name": "Findings", "category_uid": 2, "class_name": "Detection Finding", "class_uid": 2004,
		"cloud": map[string]any{"account": map[string]any{"uid": account, "name": "demo"}, "cloud_partition": "aws", "provider": "AWS", "region": region},
		"finding_info": map[string]any{"analytic": map[string]any{"name": "Exposure", "type": "Rule", "type_id": 1}, "created_time_dt": stamp, "modified_time_dt": stamp, "first_seen_time_dt": stamp, "last_seen_time_dt": stamp,
			"title": "Publicly readable S3 bucket has files with sensitive data in them", "desc": "Anyone on the internet can read the bucket, and Macie found sensitive data in it.",
			"types": []any{"Exposure/Potential Impact/Data Exposure"}, "uid": "arn:aws:securityhub:" + region + ":" + account + ":risk:0c0ffee0000000000000000000000000000000000000000000000000000000001"},
		"metadata":  map[string]any{"product": map[string]any{"name": "Security Hub Exposure Analysis", "uid": "arn:aws:securityhub:" + region + "::productv2/aws/securityhub-risk", "vendor_name": "Amazon"}, "processed_time_dt": stamp, "version": "1.6.0"},
		"resources": []any{map[string]any{"cloud_partition": "aws", "region": region, "type": "AwsS3Bucket", "uid": "arn:aws:s3:::" + uploads}},
		"severity":  "Critical", "severity_id": 5, "status": "New", "status_id": 1, "time": when.UnixMilli(), "time_dt": stamp, "type_name": "Detection Finding: Create", "type_uid": 200401,
		"vendor_attributes": map[string]any{"severity": "Critical", "severity_id": 5}}
}

// writeSecurityHub writes Security Hub's findings as EventBridge has
// Firehose write them: an event for each, a file for each hour that has any.
func writeSecurityHub(dir string, r *rand.Rand, o Options) ([]string, error) {
	type written struct {
		at   time.Time
		kind string
		what map[string]any
	}
	var all []written
	add := func(f hubFinding, day time.Time) {
		for n := range f.at {
			all = append(all, written{day.Add(f.at[n]), "Security Hub Findings - Imported", f.asff(day, n)})
		}
	}
	last := o.End.Truncate(24 * time.Hour)
	for d := range o.Days {
		day := o.End.AddDate(0, 0, d-o.Days+1)
		if d == o.Days-1 {
			last = day
		}
		for i, f := range gdFindings(o, d) {
			add(hubGuardDuty(f, gdID(o, d, i)), day)
		}
	}
	// A check has one finding, made on the first day.
	for _, f := range hubDaily() {
		var at []time.Duration
		for d := range o.Days {
			for _, t := range f.at {
				at = append(at, t+time.Duration(d)*24*time.Hour)
			}
		}
		f.at = at
		add(f, last.AddDate(0, 0, 1-o.Days))
	}
	for _, f := range hubLast() {
		if f.back >= o.Days { // as it was before the first day
			f.at, f.stood, f.back = f.at[:1], f.stood[len(f.stood)-1:], 0
		}
		add(f, last.AddDate(0, 0, -f.back))
	}
	all = append(all, written{last.Add(9*time.Hour + 30*time.Minute), "Findings Imported V2", hubExposure(last, 9*time.Hour+30*time.Minute)})
	slices.SortStableFunc(all, func(a, b written) int { return a.at.Compare(b.at) })

	var paths []string
	for len(all) > 0 {
		hour := all[0].at.Truncate(time.Hour)
		var list []map[string]any
		for len(all) > 0 && all[0].at.Before(hour.Add(time.Hour)) {
			w := all[0]
			list = append(list, map[string]any{"version": "0", "id": fmt.Sprintf("%08x-%04x-4%03x-8%03x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), r.Intn(1<<12), r.Int63n(1<<48)),
				"detail-type": w.kind, "source": "aws.securityhub", "account": account, "time": w.at.Add(20 * time.Second).Format(time.RFC3339), "region": region,
				"resources": []any{}, "detail": map[string]any{"findings": []any{w.what}}})
			all = all[1:]
		}
		name := fmt.Sprintf("securityhub-findings-1-%s-%08x-%04x.gz", hour.Format("2006-01-02-15-04-05"), r.Uint32(), r.Intn(1<<16))
		path := filepath.Join(dir, dayDirs("securityhub", hour), hour.Format("15"), name)
		if err := writeJSONLines(path, list); err != nil {
			return paths, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}
