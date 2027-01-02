package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/sample"
)

// Example lines from the AWS documentation for each format, plus the odd
// corners real files have.
var (
	elbLines = []string{
		`2015-05-13T23:39:43.945958Z my-loadbalancer 192.168.131.39:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 0 29 "GET http://www.example.com:80/ HTTP/1.1" "curl/7.38.0" - -`,
		`2015-05-13T23:39:43.945958Z my-loadbalancer 192.168.131.39:2817 10.0.0.1:80 0.001069 0.000028 0.000041 - - 82 305 "- - - " "-" - -`,
		`2015-05-13T23:39:43.945958Z my-loadbalancer 192.168.131.39:2817 - -1 -1 -1 503 - 0 0 "GET https://www.example.com:443/x?y=1 HTTP/1.1" "Mozilla \"q\"" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2`,
		`2014-02-15T23:39:43.945958Z old-lb 10.1.1.1:1 10.0.0.1:80 0.1 0.2 0.3 404 404 1 2 "GET http://x/ HTTP/1.1"`,
	}
	connLines = []string{
		`2026-12-01T00:00:21.123456Z 203.0.113.1 39196 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 0.004 - - - Success TID_1234567890abcdef`,
		`2026-12-01T00:00:22.000000Z 2001:db8::2 39197 8443 TLSv1.3 TLS_AES_128_GCM_SHA256 - "CN=partner gateway,O=Example \"Partner\",C=US" NotBefore=2025-12-01T00:00:00Z;NotAfter=2026-11-30T12:00:00Z 0123ABCD Failed:ClientCertExpired TID_2`,
		`2026-12-01T00:00:23Z 198.51.100.7 50000 80 - - - - - - -`,
		`2026-12-01T00:00:24Z not a connection`,
	}
	// Checks as the first logs had them, of a target on IPv6, of a Lambda
	// function, and with the load balancer, its node and a field to come.
	healthLines = []string{
		`http 2026-03-01T01:40:45.498155Z 0.001397553 172.31.1.138:80 test-alb-tg PASS 200 -`,
		`http 2026-03-01T01:45:15.739468Z 0.001020884 172.31.1.138:80 test-alb-tg FAIL 502 TargetError`,
		`https 2026-03-01T01:45:16Z 5.000912 [2001:db8::7]:8443 test-alb-tg FAIL - TimedOut app/other/aa11 10.0.0.9 new`,
		`lambda 2026-03-01T01:45:17.5Z - arn:aws:lambda:us-east-1:123456789012:function:status fn FAIL 404 ResponseCodeMismatch`,
		`http 2026-03-01T01:45:18Z not a check`,
	}
	nlbLines = []string{
		`tls 2.0 2018-12-20T02:59:40 net/my-network-loadbalancer/c6e77e28c25b2234 g3d4b5e8bb8464cd 72.21.218.154:51341 172.100.100.185:443 5 2 98 246 - arn:aws:acm:us-east-2:671290407336:certificate/2a108f19-aded-46b0-8493-c63eb1ef4a99 - ECDHE-RSA-AES128-SHA tlsv12 - my-network-loadbalancer-c6e77e28c25b2234.elb.us-east-2.amazonaws.com h2 h2 "h2","http/1.1" 2020-04-01T08:51:42`,
		`tls 1.0 2018-12-20T02:59:40 net/my-network-loadbalancer/c6e77e28c25b2234 g3d4b5e8bb8464cd 72.21.218.154:51341 172.100.100.185:443 5 2 98 246 - arn:aws:acm:us-east-2:671290407336:certificate/2a108f19-aded-46b0-8493-c63eb1ef4a99 - ECDHE-RSA-AES128-SHA tlsv12 - my-network-loadbalancer-c6e77e28c25b2234.elb.us-east-2.amazonaws.com`,
	}
	s3Lines = []string{
		`79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be awsexamplebucket1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3 79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be 3E57427F3EXAMPLE REST.GET.VERSIONING - "GET /awsexamplebucket1?versioning HTTP/1.1" 200 - 113 - 7 - "-" "S3Console/0.4" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader awsexamplebucket1.s3.us-west-1.amazonaws.com TLSV1.2 arn:aws:s3:us-west-1:123456789012:accesspoint/example-AP Yes`,
		`79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be awsexamplebucket1 [06/Feb/2019:00:01:57 +0000] 192.0.2.3 arn:aws:iam::123456789012:user/alice DD6CC733AEXAMPLE REST.GET.OBJECT photos/2019/a%20b.jpg "GET /awsexamplebucket1/photos/2019/a%20b.jpg HTTP/1.1" 404 NoSuchKey 342 - 21 - "https://example.com/" "aws-cli/1.16.0 Python/3.7" -`,
		`79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be awsexamplebucket1 [06/Feb/2019:00:02:00 +0000] 192.0.2.3 - A1206F460EXAMPLE REST.GET.OBJECT big.bin "GET /awsexamplebucket1/big.bin HTTP/1.1" 200 - 1048576 1048576 1234 30 "-" "curl/8" - id SigV4 TLS_AES_128_GCM_SHA256 QueryString s3.amazonaws.com TLSv1.3 - - us-west-2`,
	}
	cloudFrontLines = []string{
		`#Version: 1.0`,
		`#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len sc-range-start sc-range-end`,
		"2019-12-04\t21:02:31\tLAX1\t392\t192.0.2.100\tGET\td111111abcdef8.cloudfront.net\t/index.html\t200\t-\tMozilla/5.0%20(Windows%20NT%2010.0;%20Win64;%20x64)%20Chrome/78.0\t-\t-\tHit\tSOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ==\td111111abcdef8.cloudfront.net\thttps\t23\t0.001\t-\tTLSv1.2\tECDHE-RSA-AES128-GCM-SHA256\tHit\tHTTP/2.0\t-\t-\t11040\t0.001\tHit\ttext/html\t78\t-\t-",
		"2019-12-04\t21:02:31\tLAX1\t392\t192.0.2.222\tGET\td111111abcdef8.cloudfront.net\t/api/1\t502\t-\tcurl/7\ta=1\t-\tError\tid2\twww.example.com\thttps\t23\t1.234\t-\tTLSv1.3\tTLS_AES_128_GCM_SHA256\tError\tHTTP/1.1\t-\t-\t11041\t1.200\tOriginCommError\t-\t-\t-\t-",
		"not\ta\tcloudfront\tline",
	}
	// A standard logging v2 file with its own field selection and order.
	cloudFrontV2Lines = []string{
		`#Version: 1.0`,
		`#Fields: timestamp c-ip sc-status cs-uri-stem time-taken c-country`,
		"1733000000\t198.51.100.1\t304\t/logo.png\t0.002\tDE",
	}
	vpcLines = []string{
		`version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`,
		`2 123456789010 eni-1235b8ca123456789 172.31.16.139 172.31.16.21 20641 22 6 20 4249 1418530010 1418530070 ACCEPT OK`,
		`2 123456789010 eni-1235b8ca123456789 172.31.9.69 172.31.9.12 49761 3389 6 20 4249 1418530010 1418530070 REJECT OK`,
		`2 123456789010 eni-1235b8ca123456789 - - - - - - - 1431280876 1431280934 - NODATA`,
		`2 123456789010 short line`,
	}
	// A custom field selection, in its own order.
	vpcCustomLines = []string{
		`version vpc-id subnet-id instance-id interface-id account-id type srcaddr dstaddr srcport dstport pkt-srcaddr pkt-dstaddr protocol bytes packets start end action tcp-flags log-status`,
		`3 vpc-abcdefab012345678 subnet-aaaaaaaa012345678 i-01234567890123456 eni-1235b8ca123456789 123456789012 IPv4 52.213.180.42 10.0.0.62 43416 5001 52.213.180.42 10.0.0.62 6 568 8 1566848875 1566848933 ACCEPT 2 OK`,
	}
	wafLines = []string{
		`{"timestamp":1576280412771,"formatVersion":1,"webaclId":"arn:aws:wafv2:ap-southeast-2:111122223333:regional/webacl/STMTest/1EXAMPLE","terminatingRuleId":"STMTest_SQLi_XSS","terminatingRuleType":"REGULAR","action":"BLOCK","terminatingRuleMatchDetails":[{"conditionType":"SQL_INJECTION","location":"HEADER","matchedData":["10","AND","1"]}],"httpSourceName":"-","httpSourceId":"-","ruleGroupList":[],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[{"ruleId":"count-rule","action":"COUNT"}],"httpRequest":{"clientIp":"1.1.1.1","country":"AU","headers":[{"name":"Host","value":"localhost:1989"},{"name":"User-Agent","value":"curl/7.61.1"},{"name":"Accept","value":"*/*"}],"uri":"/myUri","args":"a=1","httpVersion":"HTTP/1.1","httpMethod":"GET","requestId":"rid"},"labels":[{"name":"awswaf:managed:aws:sql-database:SQLi_Header"}]}`,
		`{"timestamp":1576280412999,"formatVersion":1,"webaclId":"arn:aws:wafv2:ap-southeast-2:111122223333:regional/webacl/STMTest/1EXAMPLE","terminatingRuleId":"Default_Action","terminatingRuleType":"REGULAR","action":"ALLOW","httpRequest":{"clientIp":"2.2.2.2","country":"US","headers":[],"uri":"/","args":"","httpVersion":"HTTP/2.0","httpMethod":"POST","requestId":"r2"}}`,
		`{"not": "a waf entry"}`,
		`{broken json`,
	}
	// CloudTrail: each file one line of JSON, its Records the events.
	cloudTrailLines = []string{`{"Records":[{"eventVersion":"1.09","userIdentity":{"type":"AssumedRole","principalId":"AROAEXAMPLE:alice","arn":"arn:aws:sts::111122223333:assumed-role/Admin/alice","accountId":"111122223333","accessKeyId":"ASIAEXAMPLE","sessionContext":{"sessionIssuer":{"type":"Role","principalId":"AROAEXAMPLE","arn":"arn:aws:iam::111122223333:role/Admin","accountId":"111122223333","userName":"Admin"},"attributes":{"creationDate":"2026-12-01T09:00:00Z","mfaAuthenticated":"true"}}},"eventTime":"2026-12-01T10:30:00Z","eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","requestParameters":{"groupId":"sg-0123456789abcdef0","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":443,"toPort":443}]}},"responseElements":{"_return":true},"requestID":"req-AuthorizeSecurityGroupIngress","eventID":"ev-AuthorizeSecurityGroupIngress2026-12-01T10:30:00Z","readOnly":false,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management","tlsDetails":{"tlsVersion":"TLSv1.3","cipherSuite":"TLS_AES_128_GCM_SHA256","clientProvidedHostHeader":"ec2.us-east-1.amazonaws.com"}},{"eventVersion":"1.09","userIdentity":{"type":"IAMUser","principalId":"AIDAEXAMPLE","arn":"arn:aws:iam::111122223333:user/bob","accountId":"111122223333","accessKeyId":"AKIAEXAMPLE","userName":"bob"},"eventTime":"2026-12-01T10:31:00Z","eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","requestParameters":null,"responseElements":null,"requestID":"req-DescribeInstances","eventID":"ev-DescribeInstances2026-12-01T10:31:00Z","readOnly":true,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management"},{"eventVersion":"1.09","userIdentity":{"type":"Root","principalId":"111122223333","arn":"arn:aws:iam::111122223333:root","accountId":"111122223333"},"eventTime":"2026-12-01T10:32:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","requestParameters":null,"responseElements":{"ConsoleLogin":"Success"},"requestID":"req-ConsoleLogin","eventID":"ev-ConsoleLogin2026-12-01T10:32:00Z","readOnly":false,"eventType":"AwsConsoleSignIn","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management","additionalEventData":{"MFAUsed":"No","LoginTo":"https://console.aws.amazon.com/"}},{"eventVersion":"1.09","userIdentity":{"type":"IAMUser","principalId":"AIDAEXAMPLE","arn":"arn:aws:iam::111122223333:user/bob","accountId":"111122223333","accessKeyId":"AKIAEXAMPLE","userName":"bob"},"eventTime":"2026-12-01T10:33:00Z","eventSource":"elasticloadbalancing.amazonaws.com","eventName":"ModifyTargetGroup","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","requestParameters":null,"responseElements":null,"requestID":"req-ModifyTargetGroup","eventID":"ev-ModifyTargetGroup2026-12-01T10:33:00Z","readOnly":false,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management","errorCode":"AccessDenied","errorMessage":"User: bob is not authorized"},{"eventVersion":"1.09","userIdentity":{"accountId":"111122223333","invokedBy":"acm.amazonaws.com"},"eventTime":"2026-12-01T10:34:00Z","eventSource":"acm.amazonaws.com","eventName":"RenewCertificate","awsRegion":"us-east-1","sourceIPAddress":"acm.amazonaws.com","userAgent":"aws-cli/2.15.0","requestParameters":null,"responseElements":null,"requestID":"req-RenewCertificate","eventID":"ev-RenewCertificate2026-12-01T10:34:00Z","readOnly":false,"eventType":"AwsServiceEvent","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management","serviceEventDetails":{"renewalStatus":"SUCCESS"}},{"eventVersion":"1.09","userIdentity":{"type":"AssumedRole","principalId":"AROAEXAMPLE:gha-1234","arn":"arn:aws:sts::111122223333:assumed-role/deployer/gha-1234","accountId":"111122223333","accessKeyId":"ASIAEXAMPLE","sessionContext":{"sessionIssuer":{"type":"Role","principalId":"AROAEXAMPLE","arn":"arn:aws:iam::111122223333:role/deployer","accountId":"111122223333","userName":"deployer"},"attributes":{"creationDate":"2026-12-01T09:00:00Z","mfaAuthenticated":"true"}}},"eventTime":"2026-12-01T10:35:00Z","eventSource":"elasticloadbalancing.amazonaws.com","eventName":"ModifyTargetGroup","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","requestParameters":{"targetGroupArn":"arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc","healthCheckPath":"/health"},"responseElements":null,"requestID":"req-ModifyTargetGroup","eventID":"ev-ModifyTargetGroup2026-12-01T10:35:00Z","readOnly":false,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management","resources":[{"ARN":"arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc","accountId":"111122223333","type":"AWS::ElasticLoadBalancingV2::TargetGroup"}]}]}`}
	cloudTrailOther = []string{`{"Records":[{"eventVersion":"1.09","userIdentity":{"type":"IAMUser","principalId":"AIDAEXAMPLE","arn":"arn:aws:iam::111122223333:user/carol","accountId":"111122223333","accessKeyId":"AKIAEXAMPLE","userName":"carol"},"eventTime":"2026-12-01T11:00:00Z","eventSource":"iam.amazonaws.com","eventName":"AttachRolePolicy","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.5","userAgent":"aws-cli/2.15.0","requestParameters":{"roleName":"web","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"},"responseElements":null,"requestID":"req-AttachRolePolicy","eventID":"ev-AttachRolePolicy2026-12-01T11:00:00Z","readOnly":false,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management"}]}`}
	// Nginx and Apache: combined, timings added at the end two ways,
	// common, Debian's vhost_combined, and a TLS handshake sent to the
	// HTTP port.
	webLines = []string{
		`203.0.113.5 - - [01/Dec/2026:10:00:01 +0000] "GET /api/orders/123?x=1 HTTP/1.1" 200 512 "https://ex.com/" "Mozilla/5.0 (X11; Linux x86_64) \"q\" Firefox/120.0"`,
		`203.0.113.6 - bob [01/Dec/2026:11:00:02 +0100] "POST /login HTTP/2.0" 502 0 "-" "curl/8.4.0" 0.532 0.530`,
		`198.51.100.7 - - [01/Dec/2026:10:00:03 +0000] "GET /health HTTP/1.1" 200 2 "-" "ELB-HealthChecker/2.0" rt=0.004 uct="0.000" uht="0.003" urt="0.003, 0.001" us="502, 200" ua="10.0.0.1:8080, 10.0.0.2:8080" request_id=abc123`,
		`192.0.2.9 - - [01/Dec/2026:10:00:04 +0000] "GET /a HTTP/1.1" 304 -`,
		`www.ex.com:443 192.0.2.10 - - [01/Dec/2026:10:00:05 +0000] "GET /vhost HTTP/1.1" 404 199 "-" "Wget/1.21"`,
		`192.0.2.11 - - [01/Dec/2026:10:00:06 +0000] "\x16\x03\x01\x00\xF4\x01" 400 157 "-" "-"`,
		`this is not a log line`,
	}
	// API Gateway: entries as Firehose writes them (one run into the next
	// too), a CloudWatch Logs export, and subscription records.
	apigwLines = []string{
		`{"requestId":"r-1","ip":"203.0.113.5","requestTime":"01/Dec/2026:10:00:01 +0000","httpMethod":"GET","resourcePath":"/pets/{petId}","path":"/prod/pets/7","status":"200","protocol":"HTTP/1.1","responseLength":"120","responseLatency":"45","integrationLatency":"40","integrationStatus":"200","domainName":"api.ex.com","userAgent":"curl/8"}`,
		`{"requestId":"r-2","ip":"203.0.113.6","requestTimeEpoch":"1796119202000","routeKey":"POST /orders","status":"502","responseLength":"0","responseLatency":"29010","integrationLatency":"29000","integrationStatus":"-","errorMessage":"Internal server error","apiId":"abc123","stage":"prod"}`,
		`{"requestId":"r-6","ip":"192.0.2.6","requestTimeEpoch":"1796119206000","routeKey":"GET /a","status":"200"}{"requestId":"r-7","ip":"192.0.2.7","requestTimeEpoch":"1796119207000","routeKey":"GET /b","status":"404"}`,
		`{"hello":"world"}`,
	}
	apigwExport = []string{
		`2026-12-01T10:00:03.000Z {"requestId":"r-3","ip":"198.51.100.1","httpMethod":"GET","routeKey":"GET /health","status":"429","responseLength":"30","errorMessage":"Too Many Requests","responseLatency":"2"}`,
	}
	apigwRecords = []string{
		`{"messageType": "DATA_MESSAGE", "owner": "123456789012", "logGroup": "API-Gateway-Access", "logStream": "s", "subscriptionFilters": ["f"], "logEvents": [{"id": "0", "timestamp": 1796119204000, "message": "{\"requestId\": \"r-4\", \"ip\": \"192.0.2.1\", \"httpMethod\": \"DELETE\", \"routeKey\": \"DELETE /pets/{id}\", \"status\": \"204\", \"responseLatency\": \"12\", \"integrationLatency\": \"10\", \"integrationStatus\": \"204\"}"}]}{"messageType": "DATA_MESSAGE", "owner": "123456789012", "logGroup": "API-Gateway-Access", "logStream": "s", "subscriptionFilters": ["f"], "logEvents": [{"id": "0", "timestamp": 1796119205000, "message": "{\"requestId\": \"r-5\", \"ip\": \"192.0.2.2\", \"httpMethod\": \"GET\", \"routeKey\": \"GET /pets\", \"status\": \"200\", \"responseLatency\": \"8\"}"}]}`,
		`{"messageType": "CONTROL_MESSAGE", "owner": "CloudwatchLogs", "logGroup": "", "logStream": "", "subscriptionFilters": [], "logEvents": [{"id": "", "timestamp": 1796119205000, "message": "CWL CONTROL MESSAGE: Checking health of destination Firehose."}]}`,
	}
	cloudTrailDigest = []string{`{"awsAccountId": "111122223333", "digestStartTime": "2026-12-01T10:00:00Z", "digestEndTime": "2026-12-01T11:00:00Z", "logFiles": []}`}
)

func writePlain(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// rowString runs q, which must return one row, and joins its values.
func rowString(t *testing.T, e *Engine, q string) string {
	t.Helper()
	row := one(t, e, q)
	s := make([]string, len(row))
	for i, v := range row {
		if v == nil {
			s[i] = "NULL"
		} else {
			s[i] = fmt.Sprint(v)
		}
	}
	return strings.Join(s, "|")
}

// writeEveryFormat fills dir with one folder per format, laid out as AWS
// writes them, plus files whose names say nothing, found by their contents.
func writeEveryFormat(t *testing.T, dir string) {
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_app.web.50dc_20261201T0000Z_10.0.0.1_a.log.gz"), lineFull, lineOld)
	writePlain(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_my-loadbalancer_20261201T0000Z_10.0.0.1_b.log"), elbLines...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_net.my-nlb.c6e7_20261201T0000Z_c.log.gz"), nlbLines...)
	writeGz(t, filepath.Join(dir, "connection-logs/AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/conn_log_1_elasticloadbalancing_us-east-1_app.web.50dc_20261201T0000Z_10.0.0.1_d.log.gz"), connLines...)
	writePlain(t, filepath.Join(dir, "s3-logs/2026-12-01-00-00-38-E568B2907131C0C0"), s3Lines...)
	writeGz(t, filepath.Join(dir, "cf/E2EXAMPLE123.2026-12-01-21.a1b2c3d4.gz"), cloudFrontLines...)
	writeGz(t, filepath.Join(dir, "cf/E2EXAMPLE123.2026-12-01-22.b1b2c3d4.gz"), cloudFrontV2Lines...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcflowlogs/us-east-1/2026/12/01/1_vpcflowlogs_us-east-1_fl-1_20261201T0000Z_h.log.gz"), vpcLines...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcflowlogs/us-east-1/2026/12/01/1_vpcflowlogs_us-east-1_fl-2_20261201T0000Z_i.log.gz"), vpcCustomLines...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/01/00/00/1_waflogs_us-east-1_acl_20261201T0000Z_j.log.gz"), wafLines...)
	ct := "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/01/"
	writeGz(t, filepath.Join(dir, ct+"111122223333_CloudTrail_us-east-1_20261201T1035Z_k.json.gz"), cloudTrailLines...)
	writeGz(t, filepath.Join(dir, ct+"111122223333_CloudTrail_us-east-1_20261201T1040Z_l.json.gz"), `{"Records": "not a list"}`)
	writeGz(t, filepath.Join(dir, "AWSLogs/111122223333/CloudTrail-Digest/us-east-1/2026/12/01/111122223333_CloudTrail-Digest_us-east-1_trail_us-east-1_20261201T110000Z.json.gz"), cloudTrailDigest...)
	writePlain(t, filepath.Join(dir, "nginx/access.log.1"), webLines...)
	writeGz(t, filepath.Join(dir, "apigw/2026/12/01/10/amazon-apigateway-x-1-2026-12-01-10-00-00-1a2b3c4d-5e6f.gz"), apigwLines...)
	writePlain(t, filepath.Join(dir, "apigw/2026/12/01/10/amazon-apigateway-x-1-2026-12-01-10-05-00-2a2b3c4d-5e6f"), apigwRecords...)
	writePlain(t, filepath.Join(dir, "apigw/export/000000.log"), apigwExport...)
	// Names that say nothing: found by what is inside.
	writeGz(t, filepath.Join(dir, "exports/cloudfront.gz"), cloudFrontLines...)
	writePlain(t, filepath.Join(dir, "exports/flows.log"), vpcLines...)
	writePlain(t, filepath.Join(dir, "exports/trail.json"), cloudTrailOther...)
	writePlain(t, filepath.Join(dir, "exports/notes.log"), "just some notes")
	writePlain(t, filepath.Join(dir, "README.md"), "not a log")
}

func TestEveryFormat(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			dir := t.TempDir()
			writeEveryFormat(t, dir)
			o := Options{Source: dir, Lazy: lazy}
			if !lazy {
				o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
			}
			e := open(t, o)
			st, err := e.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			counts := map[string]string{}
			for _, ts := range st.Tables {
				counts[ts.Table] = fmt.Sprintf("%d/%d", ts.Rows, ts.UnparsedRows)
			}
			want := map[string]string{
				"alb_logs": "2/0", "alb_connection_logs": "3/1", "nlb_logs": "2/0", "elb_logs": "4/0", "cloudfront_logs": "5/2",
				"s3_access_logs": "3/0", "vpc_flow_logs": "7/2", "waf_logs": "2/2", "cloudtrail_logs": "7/1",
				"web_logs": "6/1", "apigw_logs": "7/1",
			}
			if fmt.Sprint(counts) != fmt.Sprint(want) {
				t.Errorf("rows/unparsed per table:\n got %v\nwant %v", counts, want)
			}
			if st.FilesUnknown != 1 || !strings.HasSuffix(st.Unknown[0], "notes.log") {
				t.Errorf("unknown files: %d %v", st.FilesUnknown, st.Unknown)
			}
			if e.Table() != "alb_logs" || len(e.Samples()) < 40 || !strings.HasPrefix(e.Samples()[0].Name, "Application Load Balancer: ") {
				t.Errorf("table %s, %d samples", e.Table(), len(e.Samples()))
			}

			checks := []struct{ q, want string }{
				// Classic ELB: HTTP, TCP, no back end with an escaped quote, 2014 without user agent.
				{`SELECT time, elb_name, request_ip, request_port, backend_ip, elb_response_code, request_verb, url, protocol, user_agent, ssl_cipher, day
				  FROM elb_logs WHERE elb_response_code = 200`,
					"2015-05-13 23:39:43.945958|my-loadbalancer|192.168.131.39|2817|10.0.0.1|200|GET|http://www.example.com:80/|HTTP/1.1|curl/7.38.0|NULL|2015-05-13"},
				{`SELECT elb_response_code, backend_response_code, request_verb, url, user_agent, received_bytes FROM elb_logs WHERE received_bytes = 82`,
					"NULL|NULL|NULL|NULL|NULL|82"},
				{`SELECT backend_ip, backend_port, backend_processing_time, user_agent, ssl_protocol FROM elb_logs WHERE elb_response_code = 503`,
					`NULL|NULL|-1|Mozilla "q"|TLSv1.2`},
				{`SELECT elb_name, user_agent FROM elb_logs WHERE elb_response_code = 404`, "old-lb|NULL"},
				// ALB connection logs: TLS, a failed mutual TLS, plain TCP.
				{`SELECT time, elb, client_ip, client_port, listener_port, tls_protocol, tls_handshake_latency, tls_verify_status, tls_verify_error, conn_trace_id, extra
				  FROM alb_connection_logs WHERE listener_port = 443`,
					"2026-12-01 00:00:21.123456|app/web/50dc|203.0.113.1|39196|443|TLSv1.2|0.004|Success|NULL|TID_1234567890abcdef|NULL"},
				{`SELECT client_ip, tls_handshake_latency, leaf_client_cert_subject, leaf_client_cert_not_before, leaf_client_cert_not_after, leaf_client_cert_serial_number, tls_verify_error, conn_trace_id
				  FROM alb_connection_logs WHERE listener_port = 8443`,
					`2001:db8::2|NULL|CN=partner gateway,O=Example "Partner",C=US|2025-12-01 00:00:00|2026-11-30 12:00:00|0123ABCD|ClientCertExpired|TID_2`},
				{`SELECT tls_protocol, tls_cipher, tls_verify_status, leaf_client_cert_subject, leaf_client_cert_not_after, conn_trace_id FROM alb_connection_logs WHERE listener_port = 80`,
					"NULL|NULL|NULL|NULL|NULL|NULL"},
				{`SELECT line FROM alb_connection_logs_unparsed`, "2026-12-01T00:00:24Z not a connection"},
				// NLB, current and older lines.
				{`SELECT time, client_ip, client_port, target_ip, target_port, tcp_connection_time_ms, tls_protocol_version, domain_name, alpn_client_preference_list, tls_connection_creation_time FROM nlb_logs WHERE version = '2.0'`,
					`2018-12-20 02:59:40|72.21.218.154|51341|172.100.100.185|443|5|tlsv12|my-network-loadbalancer-c6e77e28c25b2234.elb.us-east-2.amazonaws.com|"h2","http/1.1"|2020-04-01 08:51:42`},
				{`SELECT alpn_fe_protocol, certificate_serial, incoming_tls_alert FROM nlb_logs WHERE version = '1.0'`, "NULL|NULL|NULL"},
				// S3 server access logs: every field, an older line, a newer one.
				{`SELECT time, bucket_name, operation, key, request_uri, httpstatus, errorcode, bytessent, objectsize, totaltime, referrer, useragent, sigv, tlsversion, accesspointarn, aclrequired, extra FROM s3_access_logs WHERE operation = 'REST.GET.VERSIONING'`,
					"2019-02-06 00:00:38|awsexamplebucket1|REST.GET.VERSIONING|NULL|GET /awsexamplebucket1?versioning HTTP/1.1|200|NULL|113|NULL|7|NULL|S3Console/0.4|SigV4|TLSV1.2|arn:aws:s3:us-west-1:123456789012:accesspoint/example-AP|Yes|NULL"},
				{`SELECT requester, url_decode(key), httpstatus, errorcode, referrer, versionid, hostid FROM s3_access_logs WHERE httpstatus = 404`,
					"arn:aws:iam::123456789012:user/alice|photos/2019/a b.jpg|404|NoSuchKey|https://example.com/|NULL|NULL"},
				{`SELECT requester, objectsize, turnaroundtime, authtype, extra FROM s3_access_logs WHERE key = 'big.bin'`,
					"NULL|1048576|30|QueryString|us-west-2"},
				// CloudFront: legacy fields, an origin error, and a v2 file with its own fields.
				{`SELECT date, time, location, bytes, request_ip, host, uri, status, user_agent, result_type, time_taken, c_port, sc_content_len, sc_range_start FROM cloudfront_logs WHERE uri = '/index.html' LIMIT 1`,
					"2019-12-04|2019-12-04 21:02:31|LAX1|392|192.0.2.100|d111111abcdef8.cloudfront.net|/index.html|200|Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/78.0|Hit|0.001|11040|78|NULL"},
				{`SELECT status, query_string, x_edge_detailed_result_type, host_header FROM cloudfront_logs WHERE status = 502 LIMIT 1`,
					"502|a=1|OriginCommError|www.example.com"},
				{`SELECT time, request_ip, status, uri, time_taken, c_country, location FROM cloudfront_logs WHERE status = 304`,
					"2024-11-30 20:53:20|198.51.100.1|304|/logo.png|0.002|DE|NULL"},
				// VPC: default fields, NODATA, and a custom selection.
				{`SELECT time, end_time, srcaddr, dstport, protocol, protocol_name, bytes, action, log_status, "end" FROM vpc_flow_logs WHERE dstport = 22 LIMIT 1`,
					"2014-12-14 04:06:50|2014-12-14 04:07:50|172.31.16.139|22|6|TCP|4249|ACCEPT|OK|1418530070"},
				{`SELECT srcaddr, action, log_status, packets FROM vpc_flow_logs WHERE log_status = 'NODATA' LIMIT 1`, "NULL|NULL|NODATA|NULL"},
				{`SELECT version, vpc_id, instance_id, type, pkt_srcaddr, tcp_flags, bytes, packets, interface_id FROM vpc_flow_logs WHERE version = 3`,
					"3|vpc-abcdefab012345678|i-01234567890123456|IPv4|52.213.180.42|2|568|8|eni-1235b8ca123456789"},
				// WAF: Athena-style struct access, shortcuts and JSON columns.
				{`SELECT time, action, terminatingruleid, httprequest.clientip, httprequest.country, client_ip, host, uri, args, httpmethod, user_agent, labels[1].name, nonterminatingmatchingrules->0->>'ruleId' FROM waf_logs WHERE action = 'BLOCK'`,
					"2019-12-13 23:40:12.771|BLOCK|STMTest_SQLi_XSS|1.1.1.1|AU|1.1.1.1|localhost:1989|/myUri|a=1|GET|curl/7.61.1|awswaf:managed:aws:sql-database:SQLi_Header|count-rule"},
				{`SELECT client_ip, args, user_agent, labels FROM waf_logs WHERE action = 'ALLOW'`, "2.2.2.2|NULL|NULL|NULL"},
				// CloudTrail: Athena's columns, useridentity as a struct, the JSON ones, and the shortcuts.
				{`SELECT time, eventtime, service, eventname, actor, useridentity.type, useridentity.sessioncontext.sessionissuer.username,
				         useridentity.sessioncontext.attributes.mfaauthenticated, requestparameters->>'groupId', readonly, tlsdetails.tlsversion,
				         recipientaccountid, day, errorcode
				  FROM cloudtrail_logs WHERE eventname = 'AuthorizeSecurityGroupIngress'`,
					"2026-12-01 10:30:00|2026-12-01T10:30:00Z|ec2|AuthorizeSecurityGroupIngress|Admin/alice|AssumedRole|Admin|true|sg-0123456789abcdef0|false|TLSv1.3|111122223333|2026-12-01|NULL"},
				{`SELECT actor, readonly FROM cloudtrail_logs WHERE eventname = 'DescribeInstances'`, "bob|true"},
				{`SELECT actor, eventtype, responseelements->>'ConsoleLogin', additionaleventdata->>'MFAUsed' FROM cloudtrail_logs WHERE eventname = 'ConsoleLogin'`, "root|AwsConsoleSignIn|Success|No"},
				{`SELECT actor, eventtype, serviceeventdetails->>'renewalStatus', requestparameters FROM cloudtrail_logs WHERE service = 'acm'`, "acm.amazonaws.com|AwsServiceEvent|SUCCESS|NULL"},
				{`SELECT actor, errorcode, resources[1].arn, resources[1].type FROM cloudtrail_logs WHERE eventname = 'ModifyTargetGroup' AND errorcode IS NULL`,
					"deployer/gha-1234|NULL|arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc|AWS::ElasticLoadBalancingV2::TargetGroup"},
				{`SELECT actor, requestparameters->>'policyArn' FROM cloudtrail_logs WHERE service = 'iam'`, "carol|arn:aws:iam::aws:policy/AdministratorAccess"},
				{`SELECT count(*) FROM cloudtrail_logs_unparsed WHERE line LIKE '%not a list%'`, "1"},
				// Nginx and Apache.
				{`SELECT time, client_ip, remote_user, method, url, path, query, protocol, status, bytes_sent, referrer, user_agent, request_time, upstream_time, host, extra, day
				  FROM web_logs WHERE path = '/api/orders/123'`, `2026-12-01 10:00:01|203.0.113.5|NULL|GET|/api/orders/123?x=1|/api/orders/123|x=1|HTTP/1.1|200|512|https://ex.com/|Mozilla/5.0 (X11; Linux x86_64) "q" Firefox/120.0|NULL|NULL|NULL|NULL|2026-12-01`},
				{`SELECT time, remote_user, status, request_time, upstream_time, upstream_addr, upstream_status, extra FROM web_logs WHERE path = '/login'`, "2026-12-01 10:00:02|bob|502|0.532|0.53|NULL|NULL|0.532 0.530"},
				{`SELECT request_time, upstream_time, upstream_addr, upstream_status, request_id FROM web_logs WHERE path = '/health'`, "0.004|0.004|10.0.0.2:8080|200|abc123"},
				{`SELECT status, bytes_sent, referrer, user_agent, host, extra FROM web_logs WHERE path = '/a'`, "304|NULL|NULL|NULL|NULL|NULL"},
				{`SELECT host, status, bytes_sent, user_agent FROM web_logs WHERE path = '/vhost'`, "www.ex.com|404|199|Wget/1.21"},
				{`SELECT method, url, path, protocol, status, user_agent FROM web_logs WHERE status = 400`, `\x16\x03\x01\x00\xF4\x01|NULL|NULL|NULL|400|NULL`},
				{`SELECT line FROM web_logs_unparsed`, "this is not a log line"},
				// API Gateway.
				{`SELECT time, request_id, client_ip, method, path, route, protocol, status, response_length, response_latency_ms, integration_latency_ms, integration_status, domain_name, user_agent, day
				  FROM apigw_logs WHERE request_id = 'r-1'`, "2026-12-01 10:00:01|r-1|203.0.113.5|GET|/prod/pets/7|/pets/{petId}|HTTP/1.1|200|120|45|40|200|api.ex.com|curl/8|2026-12-01"},
				{`SELECT time, method, path, route, status, integration_status, error_message, api_id, stage FROM apigw_logs WHERE request_id = 'r-2'`, "2026-12-01 10:00:02|POST|/orders|/orders|502|NULL|Internal server error|abc123|prod"},
				{`SELECT time, method, path, status, error_message FROM apigw_logs WHERE request_id = 'r-3'`, "2026-12-01 10:00:03|GET|/health|429|Too Many Requests"},
				{`SELECT string_agg(request_id || ' ' || strftime(time, '%H:%M:%S') || ' ' || method || ' ' || path || ' ' || status, ', ' ORDER BY request_id) FROM apigw_logs WHERE request_id > 'r-3'`, "r-4 10:00:04 DELETE /pets/{id} 204, r-5 10:00:05 GET /pets 200, r-6 10:00:06 GET /a 200, r-7 10:00:07 GET /b 404"},
				{`SELECT record->>'hello' FROM apigw_logs_unparsed, LATERAL (SELECT json(line) AS record)`, "world"},
			}
			for _, c := range checks {
				if got := rowString(t, e, c.q); got != c.want {
					t.Errorf("%s\n got %s\nwant %s", strings.Join(strings.Fields(c.q), " "), got, c.want)
				}
			}
			// The sample queries run against every table.
			for _, s := range e.Samples() {
				if _, err := e.Query(context.Background(), s.SQL, 5, ""); err != nil {
					t.Errorf("sample %q: %v", s.Name, err)
				}
			}
		})
	}
}

func TestFormatOverrideAndTable(t *testing.T) {
	dir := t.TempDir()
	writePlain(t, filepath.Join(dir, "a.txt.log"), elbLines...)
	writePlain(t, filepath.Join(dir, "1_elasticloadbalancing_us-east-1_app.web.1_20261201T0000Z_x.log"), lineOld)
	e := open(t, Options{Source: dir, Format: "classic", Table: "my_elb"})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The ALB file is plainly not Classic ELB, so --format leaves it out.
	if len(st.Tables) != 1 || st.Tables[0].Table != "my_elb" || st.Rows != 4 || st.FilesUnknown != 1 {
		t.Fatalf("%+v", st)
	}
	if e.Table() != "my_elb" || e.ErrorsTable() != "my_elb_unparsed" {
		t.Errorf("tables %s %s", e.Table(), e.ErrorsTable())
	}

	// Two formats and --table: ambiguous.
	e2 := open(t, Options{Source: dir, Table: "x"})
	if _, err := e2.Load(context.Background()); err == nil || !strings.Contains(err.Error(), "--log-format") {
		t.Errorf("want an error asking for --format, got %v", err)
	}
	if _, err := Open(Options{Source: dir, Format: "nope"}); err == nil {
		t.Error("unknown format accepted")
	}
}

// Caches built before formats existed hold ALB files with no format: they
// must keep working without a rebuild.
func TestCacheUpgradeKeepsALB(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	db := filepath.Join(t.TempDir(), "c.duckdb")
	e := open(t, Options{Source: dir, DBPath: db})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Make it look like an old cache: no format column.
	if _, err := e.DB().Exec("ALTER TABLE " + filesTable + " DROP COLUMN format"); err != nil {
		t.Fatal(err)
	}
	e.Close()

	writeGz(t, filepath.Join(dir, "cf/E2EXAMPLE123.2026-12-01-21.a1b2c3d4.gz"), cloudFrontLines...)
	e2 := open(t, Options{Source: dir, DBPath: db})
	st, err := e2.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Rebuilt != "" || st.FilesLoadedNow != 1 || len(st.Tables) != 2 || st.Tables[0].Rows != 1 || st.Tables[1].Rows != 2 {
		t.Errorf("rebuilt %q, new %d, tables %+v", st.Rebuilt, st.FilesLoadedNow, st.Tables)
	}
	// A file that goes away leaves its own format's table.
	os.RemoveAll(filepath.Join(dir, "cf"))
	e2.Close()
	e3 := open(t, Options{Source: dir, DBPath: db})
	st, err = e3.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesRemoved != 1 || st.Rows != 1 {
		t.Errorf("after removing the CloudFront file: %+v", st)
	}
}

// TestCacheMovesMisreadFiles: versions before connection logs had a table
// of their own read conn_log.* files as ALB access logs, every line of them
// unparsed, and versions up to 0.23.11 did the same with conn_log_*, the
// name AWS gives them. A cache like that moves them to the table their
// name says.
func TestCacheMovesMisreadFiles(t *testing.T) {
	for _, prefix := range []string{"conn_log_", "conn_log."} {
		for _, rebuild := range []bool{false, true} {
			t.Run(fmt.Sprint(prefix, " rebuild=", rebuild), func(t *testing.T) { testCacheMovesMisreadFiles(t, prefix, rebuild) })
		}
	}
}

func testCacheMovesMisreadFiles(t *testing.T, prefix string, rebuild bool) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_app.web.50dc_20261201T0000Z_10.0.0.1_a.log.gz"), lineFull)
	writeGz(t, filepath.Join(dir, "conn/AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/"+prefix+"1_elasticloadbalancing_us-east-1_app.web.50dc_20261201T0000Z_10.0.0.1_d.log.gz"), connLines...)
	db := filepath.Join(t.TempDir(), "c.duckdb")
	ctx := context.Background()
	e := open(t, Options{Source: dir, DBPath: db})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// What such a version left: the connection log noted as ALB, its
	// lines in alb_logs_unparsed and none in alb_connection_logs.
	for _, q := range []string{
		"INSERT INTO alb_logs_unparsed (source_file, line) SELECT source_file, 'unparsed' FROM alb_connection_logs",
		"DELETE FROM alb_connection_logs",
		"DROP TABLE alb_connection_logs_unparsed",
		"UPDATE " + filesTable + " SET format = 'alb' WHERE starts_with(parse_filename(path), 'conn_log')",
	} {
		if _, err := e.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	e.Close()

	e2 := open(t, Options{Source: dir, DBPath: db, Rebuild: rebuild})
	st, err := e2.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again := map[bool]int{false: 1, true: 2}[rebuild]; st.FilesLoadedNow != again {
		t.Errorf("imported %d again, want %d", st.FilesLoadedNow, again)
	}
	for q, want := range map[string]string{
		"SELECT count(*) FROM alb_connection_logs":                                                  "3", // and one line that is no connection:
		"SELECT count(*) FROM alb_connection_logs_unparsed":                                         "1",
		"SELECT DISTINCT elb FROM alb_connection_logs":                                              "app/web/50dc",
		"SELECT count(*) FROM alb_logs_unparsed":                                                    "0",
		"SELECT count(*) FROM alb_logs":                                                             "1",
		"SELECT format FROM " + filesTable + " WHERE starts_with(parse_filename(path), 'conn_log')": "alb-conn",
		"SELECT count(*) FROM " + filesTable + " WHERE format = 'alb'":                              "1",
	} {
		if got := fmt.Sprint(one(t, e2, q)...); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
}

// TestHealthLogs: a health check log is told by its name or its lines, and
// a cache made before there was a table for them, which has every line as an
// ALB access log's it can't read, moves them to theirs.
func TestHealthLogs(t *testing.T) {
	dir := t.TempDir()
	const name = "health_check_log_1_elasticloadbalancing_us-east-1_app.web.50dc_20260301T0145Z_10.0.0.1_d.log.gz"
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/03/01", name), healthLines...)
	writeGz(t, filepath.Join(dir, "misc/checks.log.gz"), healthLines[1]) // a name that says nothing
	writeGz(t, filepath.Join(dir, "1_elasticloadbalancing_us-east-1_app.web.50dc_20260301T0145Z_10.0.0.1_a.log.gz"), lineFull)
	db := filepath.Join(t.TempDir(), "c.duckdb")
	ctx := context.Background()
	e := open(t, Options{Source: dir, DBPath: db})
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tables) != 2 || st.Tables[1].Table != "alb_health_check_logs" || st.Tables[1].Rows != 5 || st.UnparsedRows != 1 {
		t.Fatalf("loaded %+v", st)
	}
	res, err := e.Query(ctx, `SELECT "type", time, latency, target_addr, target_ip, target_port, target_group_id, status, status_code, reason_code, elb, ip_address, extra, day
FROM alb_health_check_logs ORDER BY time, elb NULLS LAST`, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"http 2026-03-01 01:40:45.498155 0.001397553 172.31.1.138:80 172.31.1.138 80 test-alb-tg PASS 200 <nil> app/web/50dc 10.0.0.1 <nil> 2026-03-01",
		"http 2026-03-01 01:45:15.739468 0.001020884 172.31.1.138:80 172.31.1.138 80 test-alb-tg FAIL 502 TargetError app/web/50dc 10.0.0.1 <nil> 2026-03-01",
		"http 2026-03-01 01:45:15.739468 0.001020884 172.31.1.138:80 172.31.1.138 80 test-alb-tg FAIL 502 TargetError <nil> <nil> <nil> 2026-03-01",
		"https 2026-03-01 01:45:16 5.000912 [2001:db8::7]:8443 2001:db8::7 8443 test-alb-tg FAIL <nil> TimedOut app/other/aa11 10.0.0.9 new 2026-03-01",
		"lambda 2026-03-01 01:45:17.5 <nil> arn:aws:lambda:us-east-1:123456789012:function:status <nil> <nil> fn FAIL 404 ResponseCodeMismatch app/web/50dc 10.0.0.1 <nil> 2026-03-01",
	}
	for i, w := range want {
		if i >= len(res.Rows) {
			t.Fatalf("%d rows", len(res.Rows))
		}
		if got := strings.TrimSpace(strings.TrimSuffix(fmt.Sprintln(res.Rows[i]...), "\n")); got != w {
			t.Errorf("row %d:\n%s\nwant\n%s", i, got, w)
		}
	}
	for _, q := range []string{
		"INSERT INTO alb_logs_unparsed (source_file, line) SELECT source_file, 'unparsed' FROM alb_health_check_logs",
		"DROP TABLE alb_health_check_logs", "DROP TABLE alb_health_check_logs_unparsed",
		"UPDATE " + filesTable + " SET format = 'alb'",
	} {
		if _, err := e.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	e.Close()
	e2 := open(t, Options{Source: dir, DBPath: db})
	if _, err := e2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{
		"SELECT count(*) FROM alb_health_check_logs WHERE elb = 'app/web/50dc'":                    "3",
		"SELECT count(*) FROM alb_logs":                                                            "1",
		"SELECT format FROM " + filesTable + " WHERE starts_with(parse_filename(path), 'health_')": "alb-health",
	} {
		if got := fmt.Sprint(one(t, e2, q)...); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
}

// TestRebuildTellsFormatsAgain: --rebuild reads every file again, and
// tells its format again too, whatever the cache had it as.
func TestRebuildTellsFormatsAgain(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "misc/connections.log.gz"), connLines...) // a name that says nothing
	db := filepath.Join(t.TempDir(), "c.duckdb")
	ctx := context.Background()
	e := open(t, Options{Source: dir, DBPath: db})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.DB().Exec("UPDATE " + filesTable + " SET format = 'alb'"); err != nil {
		t.Fatal(err)
	}
	e.Close()
	e2 := open(t, Options{Source: dir, DBPath: db, Rebuild: true})
	if _, err := e2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(one(t, e2, "SELECT format FROM "+filesTable)...); got != "alb-conn" {
		t.Errorf("after --rebuild the file is %s", got)
	}
}

func TestDetect(t *testing.T) {
	for name, want := range map[string]string{
		"123_elasticloadbalancing_us-east-1_app.my-alb.50dc6c495c0c9188_20261201T2045Z_10.0.0.1_17tq62m3.log.gz":              "alb",
		"conn_log.123_elasticloadbalancing_us-east-1_app.my-alb.50dc6c495c0c9188_20261201T2045Z_10.0.0.1_17tq.log.gz":         "alb-conn",
		"conn_log_123_elasticloadbalancing_us-east-1_app.my-alb.50dc6c495c0c9188_20261201T2045Z_10.0.0.1_17tq.log.gz":         "alb-conn",
		"health_check_log_123_elasticloadbalancing_us-east-1_app.my-alb.50dc6c495c0c9188_20261201T2045Z_10.0.0.1_17tq.log.gz": "alb-health",
		"health_check_log.123_elasticloadbalancing_us-east-1_app.my-alb.50dc6c495c0c9188_20261201T2045Z_10.0.0.1_17tq.log.gz": "alb-health",
		"123_elasticloadbalancing_us-east-1_net.my-nlb.c6e77e28c25b2234_20261201T2045Z_1a2b.log.gz":                           "nlb",
		"123_elasticloadbalancing_us-west-2_my-loadbalancer_20140215T2340Z_172.160.001.192_20sg8hgm.log":                      "elb",
		"E2EXAMPLE123.2019-11-14-20.f0d49c9b.gz":                                           "cloudfront",
		"2019-02-06-00-00-38-E568B2907131C0C0":                                             "s3",
		"123_vpcflowlogs_us-east-1_fl-1234abcd_20180620T1620Z_fe123456.log.gz":             "vpc",
		"123_VpcLatticeAccessLogs_us-east-1_sn-0123_20261201T1620Z_fe12.json.gz":           "lattice",
		"123_VpcLatticeResourceAccessLogs_us-east-1_rcfg-0123_20261201T1620Z_fe12.json.gz": "lattice-resource",
		"123_waflogs_us-east-1_my-acl_20200624T1950Z_1a2b3c4d.log.gz":                      "waf",
		"111122223333_CloudTrail_us-east-1_20261201T1035Z_aBcD.json.gz":                    "cloudtrail",
		"111122223333_CloudTrail-Insight_us-east-1_20261201T1035Z_aBcD.json.gz":            "cloudtrail",
		"111122223333_CloudTrail-Digest_us-east-1_t_us-east-1_20261201T110000Z.json.gz":    "",
		"random.log.gz": "",
	} {
		got := ""
		if f := logformat.FromName("some/dir/" + name); f != nil {
			got = f.Name
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{[]string{lineFull}, "alb"}, {connLines, "alb-conn"}, {connLines[2:], "alb-conn"}, {healthLines, "alb-health"}, {healthLines[2:3], "alb-health"}, {healthLines[3:4], "alb-health"}, {healthLines[4:], ""}, {elbLines, "elb"}, {nlbLines, "nlb"}, {s3Lines, "s3"},
		{cloudFrontLines, "cloudfront"}, {vpcLines, "vpc"}, {vpcCustomLines, "vpc"}, {wafLines, "waf"},
		{tgwLines, "tgw"}, {tgwLines[1:], "tgw"}, {tgwCustomLines, "tgw"}, {latticeLines, "lattice"}, {latticeLines[2:], "lattice"},
		{latticeResourceLines, "lattice-resource"}, {latticeResourceLines[1:], "lattice-resource"},
		{[]string{"version account-id srcaddr dstaddr flow-direction traffic-path"}, "vpc"},
		{[]string{"version srcaddr dstaddr instance-tag instance-tag-2 next-hop-az-id"}, "vpc"},
		{cloudTrailLines, "cloudtrail"}, {cloudTrailOther, "cloudtrail"}, {cloudTrailDigest, ""},
		{webLines, "web"}, {webLines[3:], "web"}, {apigwLines, "apigw"}, {apigwExport, "apigw"}, {apigwRecords, "apigw"},
		{[]string{`{"requestId":"x","note":"no method or route"}`}, ""},
		{[]string{`{"Records":[{"eventVersion":"1.09","eventSource":"wafv2.amazonaws.com","requestParameters":{"webaclId":"x"}}]}`}, "cloudtrail"},
		{[]string{"hello world"}, ""},
	} {
		got := ""
		if f := logformat.FromLines(c.lines); f != nil {
			got = f.Name
		}
		if got != c.want {
			t.Errorf("%.40s: got %q, want %q", c.lines[0], got, c.want)
		}
	}
	for _, p := range []string{"2026/12/01/x.log.gz", "E2EXAMPLE.2026-12-01-21.f0d49c9b.gz", "logs/2026-12-01-00-00-38-E568B2907131C0C0"} {
		if d, ok := PathDate(p); !ok || d.Format("2006-01-02") != "2026-12-01" {
			t.Errorf("PathDate(%s) = %v %v", p, d, ok)
		}
	}
}

func TestDashboardEveryHTTPFormat(t *testing.T) {
	dir := t.TempDir()
	writeEveryFormat(t, dir)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, c := range []struct {
		table, totals, groups, target string
		filter                        DashboardFilter
		filtered                      string
	}{
		// requests|s5xx|s4xx|own_5xx
		{"cloudfront_logs", "5|2|0|0", "d111111abcdef8.cloudfront.net", "edge_location",
			DashboardFilter{Path: "/api/{n}"}, "2|2|0|0"},
		{"elb_logs", "4|1|1|1", "my-loadbalancer old-lb", "back_end",
			DashboardFilter{Group: "old-lb"}, "1|0|1|0"},
		{"s3_access_logs", "3|0|1|0", "awsexamplebucket1", "operation",
			DashboardFilter{Target: "REST.GET.OBJECT", Status: "4xx"}, "1|0|1|0"},
		{"web_logs", "6|1|2|0", "www.ex.com", "method",
			DashboardFilter{Status: "4xx"}, "2|0|2|0"},
		{"apigw_logs", "7|1|2|1", "abc123/prod api.ex.com", "route",
			DashboardFilter{Target: "/orders"}, "1|1|0|1"},
		{"", "2|0|0|0", "app/my-loadbalancer/50dc6c495c0c9188", "target", DashboardFilter{}, "2|0|0|0"},
	} {
		for i, f := range []DashboardFilter{{}, c.filter} {
			d, err := e.Dashboard(ctx, DashboardRequest{Table: c.table, Last: -1, Filter: f})
			if err != nil {
				t.Fatalf("%s: %v", c.table, err)
			}
			tot := d.Panels["totals"].Result
			got := fmt.Sprintf("%v|%v|%v|%v", col(t, tot, 0, "requests"), col(t, tot, 0, "s5xx"), col(t, tot, 0, "s4xx"), col(t, tot, 0, "own_5xx"))
			want := c.totals
			if i == 1 {
				want = c.filtered
			}
			if got != want {
				t.Errorf("%s filter %+v: totals %s, want %s", d.Table, f, got, want)
			}
			if i == 0 && strings.Join(d.Groups, " ") != c.groups {
				t.Errorf("%s: groups %v", d.Table, d.Groups)
			}
			if tg := d.Panels["targets"].Result; tg.Columns[0] != c.target {
				t.Errorf("%s: targets panel columns %v", d.Table, tg.Columns)
			}
			// Those with boards of their own (alb_connection_logs, nlb_logs,
			// cloudtrail_logs…) are in the picker too.
			if len(d.Tables) != 11 || d.Labels.Group == "" || d.Kind != "http" {
				t.Errorf("%s: tables %v labels %+v", d.Table, d.Tables, d.Labels)
			}
		}
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{Table: "no_logs"}); err == nil || !strings.Contains(err.Error(), "cloudfront_logs") {
		t.Errorf("dashboard of a table there isn't: %v", err)
	}

	// With summaries, a long range reads them, in every format, to the
	// same counts.
	bigHourly(t)
	es := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "s.duckdb"), RollupRows: 1})
	if _, err := es.Load(ctx); err != nil {
		t.Fatal(err)
	}
	long := DashboardRequest{From: "2026-11-01T00:00:00Z", To: "2027-01-01T00:00:00Z"}
	for _, table := range []string{"alb_logs", "cloudfront_logs", "elb_logs", "s3_access_logs", "web_logs", "apigw_logs"} {
		req := long
		req.Table = table
		s, err := es.Dashboard(ctx, req)
		if err != nil {
			t.Fatalf("%s from summaries: %v", table, err)
		}
		p, err := e.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if !s.Approx || !s.Panels["paths"].Approx || !strings.Contains(s.Panels["targets"].SQL, "_local_athena_hourly_") {
			t.Errorf("%s: not read from summaries", table)
		}
		for _, name := range []string{"paths", "targets", "slow_paths", "time_paths"} {
			if p.Panels[name] == nil {
				continue
			}
			sameResult(t, table+" "+name, s.Panels[name].Result, p.Panels[name].Result, map[string]float64{
				"p50_s": 0.12, "p95_s": 0.12, "p99_s": 0.12, "seconds": 1e-3, "share %": 1e-3}, 200)
		}
	}

	vpcOnly := t.TempDir()
	writePlain(t, filepath.Join(vpcOnly, "flows.log"), vpcLines...)
	e2 := open(t, Options{Source: vpcOnly})
	if _, err := e2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// VPC Flow Logs alone: their board.
	if d, err := e2.Dashboard(ctx, DashboardRequest{}); err != nil || d.Kind != "vpc" {
		t.Errorf("VPC-only dashboard: %v", err)
	}
	trailOnly := t.TempDir()
	writePlain(t, filepath.Join(trailOnly, "trail.json"), cloudTrailOther...)
	e3 := open(t, Options{Source: trailOnly})
	if _, err := e3.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if d, err := e3.Dashboard(ctx, DashboardRequest{}); err != nil || d.Kind != "cloudtrail" {
		t.Errorf("CloudTrail-only dashboard: %v", err)
	}
	// And ALB connection logs on their own.
	connOnly := t.TempDir()
	if _, err := sample.Write(connOnly, sample.Options{Days: 1, Rows: 20, FilesPerDay: 1, Format: "alb-conn"}); err != nil {
		t.Fatal(err)
	}
	e4 := open(t, Options{Source: connOnly})
	if _, err := e4.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if d, err := e4.Dashboard(ctx, DashboardRequest{}); err != nil || d.Kind != "alb-conn" {
		t.Errorf("dashboard of ALB connection logs: %v", err)
	}
}

// The demo data of every format parses whole, and the HTTP formats'
// dashboards find the incident staged on the last day.
const firefoxStuffing = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"

// What the sample's scanners get and take, as the panels list it.
const (
	sampleGotIn = "login after many failed | 1 | 192.0.2.44 | /api/login | 120 failed first\n" +
		"login after many failed | 1 | 203.0.113.117 | /api/login | 119 others failed\n" +
		"secret file or admin page | 1 | 203.0.113.13 | /.git/HEAD | 23 bytes\n" +
		"attack | 3 | 198.51.100.66 | /api/search | SQL injection, cross-site scripting, template injection"
	sampleWalks = "198.51.100.77 | /api/orders/{n} | 90 | 84 | 100"
	sampleBulk  = "198.51.100.88 | data | 48 | /exports/customers-2026-12.csv"
	// Those that go slowly, and those that share the work.
	sampleSteady   = "198.51.100.111 | 95 | 120 | 3.1 | /products"
	sampleTogether = "client_ip | 203.0.113.0/24 | failed logins | 40 | 119 | /api/login\n" +
		"client_ip | 198.51.100.0/24 | different records | 16 | 160 | /api/invoices/{n}"
	sampleTraps = "203.0.113.210 | /old-admin/login | 1 | 0"
)

func TestSampleEveryFormat(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "all", Days: 2, Rows: 4000, Seed: 3, Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, TrapPaths: []string{"/old-admin/*"}})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tables) != len(sample.Formats) || st.UnparsedRows != 0 || st.FilesUnknown != 0 {
		t.Fatalf("tables %d, unparsed %d, unknown %d", len(st.Tables), st.UnparsedRows, st.FilesUnknown)
	}
	for _, ts := range st.Tables {
		// GuardDuty and Security Hub find a few things a day, however busy
		// the logs are.
		if few := ts.Table == "guardduty_findings" || ts.Table == "securityhub_findings"; ts.Rows < 3900 && (!few || ts.Rows < 50) {
			t.Errorf("%s: %d rows", ts.Table, ts.Rows)
		}
		if !ts.Dashboard {
			continue
		}
		d, err := e.Dashboard(context.Background(), DashboardRequest{Table: ts.Table, From: "2026-12-15T14:05:00Z", To: "2026-12-15T14:35:00Z"})
		if err != nil {
			t.Fatalf("%s: %v", ts.Table, err)
		}
		tot := d.Panels["totals"].Result
		// The boards' incidents: a botnet the WAF blocks, a port scan, a
		// transit gateway's route that leads nowhere, an
		// instance's calls home the firewall blocks, the same instance
		// sending data out in DNS lookups, an NLB's expired certificate, a
		// client's on the ALB, a target that fails its health checks, calls
		// an account may not make, what GuardDuty says of a server that was
		// broken into, Security Hub too, and a function that can't reach its
		// database.
		bad, all := "s5xx", "requests"
		switch d.Kind {
		case "waf":
			bad = "blocked"
		case "vpc":
			bad, all = "rejected", "flows"
		case "tgw":
			bad, all = "blackhole", "flows"
		case "netfw":
			bad, all = "blocked", "events"
		case "resolver":
			bad, all = "nxdomain", "queries"
		case "nlb", "alb-conn":
			bad, all = "failed", "connections"
		case "alb-health":
			bad, all = "failed", "checks"
		case "cloudtrail":
			bad, all = "denied", "calls"
		case "guardduty", "securityhub":
			bad, all = "high", "findings"
		case "cloudwatch":
			bad, all = "timeouts", "events"
		}
		if n, of := col(t, tot, 0, bad), col(t, tot, 0, all); n == "0" || of == "0" {
			t.Errorf("%s: no incident in the dashboard: %s %s of %s", ts.Table, n, bad, of)
		}

	}
	// Bot Control is in COUNT in the sample's web ACL.
	wd, err := e.Dashboard(context.Background(), DashboardRequest{Table: "waf_logs", From: "2026-12-15T00:00:00Z", To: "2026-12-16T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if cr := wd.Panels["count_rules"].Result; len(cr.Rows) != 1 || col(t, cr, 0, "rule") != "CategoryHttpLibrary" ||
		col(t, cr, 0, "rule_group") != "AWS#AWSManagedRulesBotControlRuleSet" || col(t, cr, 0, "let_through") == "0" {
		t.Errorf("sample COUNT rules: %v", cr.Rows)
	}
	// The sample's suspicious clients, each for what it did; the scanner is
	// also among the clients the WAF blocked.
	d, err := e.Dashboard(context.Background(), DashboardRequest{Table: "alb_logs", From: "2026-12-15T00:00:00Z", To: "2026-12-16T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	sus := d.Panels["suspects"].Result
	var got []string
	for i := range sus.Rows {
		got = append(got, col(t, sus, i, "client_ip")+": "+col(t, sus, i, "why"))
	}
	if s := strings.Join(got, "\n"); !strings.HasPrefix(s, "203.0.113.13: in a GuardDuty finding: Recon:EC2/PortProbeUnprotectedPort (low, Dec 15) and 1 more · nuclei user agent · 49 probes, such as /.DS_Store, /.aws/credentials, /.env, 1 answered 2xx · ") ||
		!strings.Contains(s, " blocked by the WAF · 98% answered 4xx\n"+
			"198.51.100.66: in a GuardDuty finding: UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS (high, Dec 15) and 1 more · 7 attack attempts (Log4Shell (JNDI), SQL injection, SSRF, cross-site scripting, path traversal, template injection), 3 answered 2xx\n192.0.2.44: logged in after 120 failed logins · 99% answered 4xx\n"+
			"198.51.100.77: asked for 90 different records, such as in /api/orders/{n}, and opened 84 · 90 requests in a minute\n198.51.100.88: took 241 MB, a busy client under 1 MB\n"+
			"203.0.113.222: 18 requests that could smuggle another\n203.0.113.210: asked for a trap path, /old-admin/login\n198.51.100.150: 200 requests in a minute\n198.51.100.111: opened a new page every 120 s for 3.1 hours\n198.19.254.121: 6 blocked by the WAF") ||
		len(got) != 10 {
		t.Errorf("suspects:\n%s", s)
	}
	// What got through, the one that walked through the orders and the one
	// that took the exports.
	for id, want := range map[string]string{"got_in": sampleGotIn, "walks": sampleWalks, "bulk": sampleBulk, "steady": sampleSteady, "together": sampleTogether, "traps": sampleTraps} {
		cols := map[string][]string{"got_in": {"what", "answered", "client_ip", "path", "note"},
			"walks": {"client_ip", "path", "records", "opened", "in order %"}, "bulk": {"client_ip", "more", "files", "path"},
			"steady": {"client_ip", "pages", "every s", "hours", "path"}, "together": {"filter_key", "value", "what", "clients", "times", "path"}, "traps": {"client_ip", "path", "requests", "answered"}}[id]
		if got := rowsText(t, d.Panels[id].Result, cols...); got != want {
			t.Errorf("sample %s:\n%s", id, got)
		}
	}
	// Its attacker, its password guesser and credential stuffing, and the
	// secrets its URLs leak.
	if a := d.Panels["attacks"].Result; col(t, a, 0, "what") != "SQL injection" || col(t, a, 0, "2xx") != "1" || col(t, a, 0, "5xx") != "1" || len(a.Rows) != 6 {
		t.Errorf("sample attacks: %v", a.Rows)
	}
	if got := rowsText(t, d.Panels["logins"].Result, "value", "clients", "attempts", "failed", "2xx"); got != "192.0.2.44 | 1 | 121 | 120 | 1\n"+firefoxStuffing+" | 40 | 120 | 119 | 1" {
		t.Errorf("sample logins:\n%s", got)
	}
	if got := rowsText(t, d.Panels["url_secrets"].Result, "what", "in", "requests"); got != "JWT | access_token | 30\nAWS access key | api_key | 2\npassword | password | 1\nemail address | email | 4" {
		t.Errorf("sample url_secrets:\n%s", got)
	}
	// The last day's deploy brings a target that fails from 14:05.
	var dep *Deploy
	for i := range d.Deploys {
		if strings.HasPrefix(d.Deploys[i].Time, "2026-12-15T13:5") {
			dep = &d.Deploys[i]
		}
	}
	if dep == nil {
		t.Fatalf("no 13:55 deploy: %+v", d.Deploys)
	}
	dc, err := e.DeployCompare(context.Background(), DeployCompareRequest{Table: "alb_logs", At: dep.Time, Window: 120})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s\n%s", dc.Headline, strings.Join(dc.Findings, "\n"))
	if !dc.ByTarget || dc.Verdict != "worse" || !strings.Contains(strings.Join(dc.Findings, " "), "One new target answered") {
		t.Errorf("sample deploy: %+v", dc)
	}
	// The sample WAF logs each request it let through to the ALB under the
	// request's trace ID, so a trace finds both.
	id := one(t, e, "SELECT trace_id FROM alb_logs ORDER BY time LIMIT 1 OFFSET 100")[0].(string)
	tr, err := e.Trace(context.Background(), TraceRequest{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for _, p := range tr.Related {
		tables = append(tables, fmt.Sprintf("%s:%d", p.Table, len(p.Result.Rows)))
	}
	if tr.Table != "alb_logs" || fmt.Sprint(tables) != "[alb_logs:1 waf_logs:1]" {
		t.Errorf("sample trace %s: found in %s, related %v", id, tr.Table, tables)
	}
}

// Web server lines are traced by when and who; API Gateway's by request ID.
// Both give a curl command for the request.
func TestTraceWebAndAPIGateway(t *testing.T) {
	dir := t.TempDir()
	writePlain(t, filepath.Join(dir, "nginx/access.log"), webLines...)
	writePlain(t, filepath.Join(dir, "api/plain.json"), apigwLines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	tr, err := e.Trace(ctx, TraceRequest{Table: "web_logs", Time: "2026-12-01 10:00:05", Client: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Table != "web_logs" || tr.Curl == nil || tr.Curl.Command != "curl -sS -i -g -A 'Wget/1.21' 'https://www.ex.com/vhost'" || len(tr.Nearby.Result.Rows) == 0 {
		t.Errorf("web trace: table %s, curl %+v", tr.Table, tr.Curl)
	}
	tr, err = e.Trace(ctx, TraceRequest{ID: "r-1"})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Table != "apigw_logs" || tr.IDName != "request_id" || tr.Curl == nil || tr.Curl.Command != "curl -sS -i -g -A 'curl/8' 'https://api.ex.com/prod/pets/7'" {
		t.Errorf("API Gateway trace: table %s, id %s, curl %+v", tr.Table, tr.IDName, tr.Curl)
	}
	// No host logged: the curl command says where to put it.
	c, err := e.Curl(ctx, TraceRequest{Table: "web_logs", Time: "2026-12-01 10:00:04", Client: "192.0.2.9"})
	if err != nil || !strings.Contains(c.Command, "'https://HOST/a'") {
		t.Errorf("curl without a host: %+v %v", c, err)
	}
}
