package logformat

import (
	"slices"
	"strings"
	"testing"
)

// TestHTTPLogs keeps the list that messages show in step with the formats
// that have an HTTP dashboard: a new one fails here until it is named.
func TestHTTPLogs(t *testing.T) {
	names := map[string]string{
		"alb": "ALB", "elb": "Classic ELB", "cloudfront": "CloudFront", CloudFrontRealtime.Name: "CloudFront",
		"s3": "S3 access", "web": "Nginx/Apache", "apigw": "API Gateway", "haproxy": "HAProxy",
		"envoy": "Envoy", "traefik": "Traefik", "cloudflare": "Cloudflare", "lattice": "VPC Lattice",
	}
	var want []string
	for _, f := range All {
		if f.Dash == nil {
			// The trace messages add WAF, the only other format with requests.
			if f.Trace != nil && f != WAF {
				t.Errorf("%s has a trace view but no dashboard: name it in the trace messages", f.Name)
			}
			continue
		}
		n := names[f.Name]
		if n == "" {
			t.Errorf("%s has a dashboard: name it in HTTPLogs and here", f.Name)
		} else if !slices.Contains(want, n) {
			want = append(want, n)
		}
	}
	got := strings.Split(HTTPLogs, ", ")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("HTTPLogs names %q, but the formats with a dashboard are %q", got, want)
	}
}
