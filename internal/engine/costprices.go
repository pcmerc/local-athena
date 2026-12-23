package engine

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// The list prices cost estimates use, in US dollars, from the AWS Price
// List (pricing.us-east-1.amazonaws.com): Elastic Load Balancing's and
// API Gateway's of 2026-12-10, CloudFront's of 2026-12-18, WAF's of
// 2026-12-03, Lambda's of 2026-12-10 and CloudWatch Logs' of 2026-12-17.
// WAF's from 1 February 2027 are those AWS announced on 2026-11-23, and
// costnet.go gives its own offers' dates. They are built in, so that an
// estimate needs no network; --alb-price and the other price flags give
// others.
const CostPricesAsOf = "December 2026"

// ALBPrice is what an Application Load Balancer costs in a region: each
// hour it runs, and each LCU-hour it uses; for a Network Load Balancer,
// each NLCU-hour.
type ALBPrice struct {
	Hour float64 `json:"hour"`
	LCU  float64 `json:"lcu"`
}

// albPrices are the regions' ALB prices.
var albPrices = map[string]ALBPrice{
	"af-south-1": {0.03, 0.0095}, "ap-east-1": {0.0277, 0.0088}, "ap-east-2": {0.0219, 0.008},
	"ap-northeast-1": {0.0243, 0.008}, "ap-northeast-2": {0.0225, 0.008}, "ap-northeast-3": {0.0243, 0.008},
	"ap-south-1": {0.0239, 0.008}, "ap-south-2": {0.0239, 0.008},
	"ap-southeast-1": {0.0252, 0.008}, "ap-southeast-2": {0.0252, 0.008}, "ap-southeast-3": {0.0252, 0.008},
	"ap-southeast-4": {0.0252, 0.008}, "ap-southeast-5": {0.0227, 0.008}, "ap-southeast-6": {0.02646, 0.0084},
	"ap-southeast-7": {0.0227, 0.008},
	"ca-central-1":   {0.02475, 0.0088}, "ca-west-1": {0.02475, 0.0088},
	"eu-central-1": {0.027, 0.008}, "eu-central-2": {0.0297, 0.0088}, "eu-north-1": {0.02394, 0.0076},
	"eu-south-1": {0.0265, 0.0084}, "eu-south-2": {0.0252, 0.008},
	"eu-west-1": {0.0252, 0.008}, "eu-west-2": {0.02646, 0.0084}, "eu-west-3": {0.02646, 0.0084},
	"il-central-1": {0.02646, 0.0084}, "me-central-1": {0.028224, 0.00896}, "me-south-1": {0.02772, 0.0088},
	"mx-central-1": {0.023625, 0.0084}, "sa-east-1": {0.034, 0.011}, "sa-west-1": {0.02475, 0.0088},
	"us-east-1": {0.0225, 0.008}, "us-east-2": {0.0225, 0.008},
	"us-gov-east-1": {0.032, 0.01}, "us-gov-west-1": {0.032, 0.01},
	"us-west-1": {0.0252, 0.008}, "us-west-2": {0.0225, 0.008},
}

// albDefaultRegion prices load balancers whose region the logs don't say.
const albDefaultRegion = "us-east-1"

// nlbPrices are the regions' Network Load Balancer prices: each hour it
// runs, and each NLCU-hour it uses.
var nlbPrices = map[string]ALBPrice{
	"af-south-1": {0.03, 0.0071}, "ap-east-1": {0.0277, 0.0066}, "ap-east-2": {0.0219, 0.006},
	"ap-northeast-1": {0.0243, 0.006}, "ap-northeast-2": {0.0225, 0.006}, "ap-northeast-3": {0.0243, 0.006},
	"ap-south-1": {0.0239, 0.006}, "ap-south-2": {0.0239, 0.006}, "ap-southeast-1": {0.0252, 0.006},
	"ap-southeast-2": {0.0252, 0.006}, "ap-southeast-3": {0.0252, 0.006}, "ap-southeast-4": {0.0252, 0.006},
	"ap-southeast-5": {0.0227, 0.006}, "ap-southeast-6": {0.02646, 0.0063}, "ap-southeast-7": {0.0227, 0.006},
	"ca-central-1": {0.02475, 0.0066}, "ca-west-1": {0.02475, 0.0066}, "eu-central-1": {0.027, 0.006},
	"eu-central-2": {0.0297, 0.0066}, "eu-north-1": {0.02394, 0.0057}, "eu-south-1": {0.0265, 0.0063},
	"eu-south-2": {0.0252, 0.006}, "eu-west-1": {0.0252, 0.006}, "eu-west-2": {0.02646, 0.006},
	"eu-west-3": {0.02646, 0.0063}, "il-central-1": {0.02646, 0.0063}, "me-central-1": {0.028224, 0.00672},
	"me-south-1": {0.02772, 0.0066}, "mx-central-1": {0.023625, 0.0063}, "sa-east-1": {0.034, 0.00825},
	"sa-west-1": {0.02475, 0.0066}, "us-east-1": {0.0225, 0.006}, "us-east-2": {0.0225, 0.006},
	"us-gov-east-1": {0.032, 0.0075}, "us-gov-west-1": {0.032, 0.0075}, "us-west-1": {0.0252, 0.006},
	"us-west-2": {0.0225, 0.006},
}

// ELBPrice is what a Classic Load Balancer costs in a region: each hour it
// runs, and each GB it processes.
type ELBPrice struct {
	Hour float64 `json:"hour"`
	GB   float64 `json:"gb"`
}

// elbPrices are the regions' Classic Load Balancer prices.
var elbPrices = map[string]ELBPrice{
	"af-south-1": {0.0333, 0.0095}, "ap-east-1": {0.0308, 0.0088}, "ap-east-2": {0.0243, 0.008},
	"ap-northeast-1": {0.027, 0.008}, "ap-northeast-2": {0.025, 0.008}, "ap-northeast-3": {0.027, 0.008},
	"ap-south-1": {0.0266, 0.008}, "ap-south-2": {0.0266, 0.008}, "ap-southeast-1": {0.028, 0.008},
	"ap-southeast-2": {0.028, 0.008}, "ap-southeast-3": {0.028, 0.008}, "ap-southeast-4": {0.028, 0.008},
	"ap-southeast-5": {0.0252, 0.008}, "ap-southeast-6": {0.0294, 0.0084}, "ap-southeast-7": {0.0252, 0.008},
	"ca-central-1": {0.0275, 0.0088}, "ca-west-1": {0.0275, 0.0088}, "eu-central-1": {0.03, 0.008},
	"eu-central-2": {0.033, 0.0088}, "eu-north-1": {0.0266, 0.0076}, "eu-south-1": {0.0294, 0.0084},
	"eu-south-2": {0.028, 0.008}, "eu-west-1": {0.028, 0.008}, "eu-west-2": {0.0294, 0.0084},
	"eu-west-3": {0.0294, 0.0084}, "il-central-1": {0.0294, 0.0084}, "me-central-1": {0.03136, 0.00896},
	"me-south-1": {0.0308, 0.0088}, "mx-central-1": {0.02625, 0.0084}, "sa-east-1": {0.034, 0.011},
	"sa-west-1": {0.0275, 0.0088}, "us-east-1": {0.025, 0.008}, "us-east-2": {0.025, 0.008},
	"us-gov-east-1": {0.032, 0.01}, "us-gov-west-1": {0.032, 0.01}, "us-west-1": {0.028, 0.008},
	"us-west-2": {0.025, 0.008},
}

// CloudFrontPrice is what CloudFront costs in one of its pricing regions:
// data out to viewers by the GB, in tiers by the month's volume, and
// requests by the 10,000.
type CloudFrontPrice struct {
	Name  string   `json:"name"`
	HTTP  float64  `json:"http_10k"`
	HTTPS float64  `json:"https_10k"`
	Tiers []CFTier `json:"tiers"`
}

// CFTier is a price a GB for a month's data out up to UpTo GB (0: no end).
type CFTier struct {
	UpTo  float64 `json:"up_to_gb,omitempty"`
	PerGB float64 `json:"per_gb"`
}

func cfTiers(p ...float64) []CFTier {
	ends := []float64{10240, 51200, 153600, 512000, 1048576, 5242880, 0}
	t := make([]CFTier, len(p))
	for i := range p {
		t[i] = CFTier{ends[i], p[i]}
	}
	return t
}

// cfPrices are CloudFront's pricing regions, by the code its price list
// gives them.
var cfPrices = map[string]*CloudFrontPrice{
	"US": {"United States and Mexico", 0.0075, 0.01, cfTiers(0.085, 0.08, 0.06, 0.04, 0.03, 0.025, 0.02)},
	"CA": {"Canada", 0.0075, 0.01, cfTiers(0.085, 0.08, 0.06, 0.04, 0.03, 0.025, 0.02)},
	"EU": {"Europe and Israel", 0.009, 0.012, cfTiers(0.085, 0.08, 0.06, 0.04, 0.03, 0.025, 0.02)},
	"JP": {"Japan", 0.009, 0.012, cfTiers(0.114, 0.089, 0.086, 0.084, 0.08, 0.07, 0.06)},
	"AU": {"Australia and New Zealand", 0.009, 0.0125, cfTiers(0.114, 0.098, 0.094, 0.092, 0.09, 0.085, 0.08)},
	"AP": {"Asia Pacific", 0.009, 0.012, cfTiers(0.12, 0.1, 0.095, 0.09, 0.08, 0.07, 0.06)},
	"IN": {"India", 0.009, 0.012, cfTiers(0.109, 0.085, 0.082, 0.08, 0.078, 0.075, 0.072)},
	"SA": {"South America", 0.016, 0.022, cfTiers(0.11, 0.105, 0.09, 0.08, 0.06, 0.05, 0.04)},
	"ZA": {"South Africa, Kenya and Nigeria", 0.009, 0.012, cfTiers(0.11, 0.105, 0.09, 0.08, 0.06, 0.05, 0.04)},
	"ME": {"Middle East", 0.009, 0.012, cfTiers(0.11, 0.105, 0.09, 0.08, 0.06, 0.05, 0.04)},
}

// cfDefaultRegion prices edge locations not in cfEdges.
const cfDefaultRegion = "US"

// cfEdges is the pricing region of CloudFront's edge locations, by the
// airport code their names start with (IAD89-C1 is in Washington, DC).
var cfEdges = func() map[string]string {
	m := map[string]string{}
	for region, codes := range map[string]string{
		"US": "ANC ATL AUS BNA BOS BUF CLT CMH CVG DEN DFW DTW EWR HIO HNL IAD IAH IND JAX JFK LAS LAX MCI MCO MIA MKE MSP OMA ORD PDX PHL PHX PIT RDU SAN SAT SEA SFO SJC SLC STL TPA GDL MEX MTY QRO",
		"CA": "YUL YTO YYZ YVR YYC",
		"EU": "AMS ARN ATH BCN BER BEG BIO BLL BOD BRU BTS BUD CDG CPH DUB DUS EDI FCO FRA GOT GVA HAM HEL IST KRK LHR LIS LJU LYS MAD MAN MRS MUC MXP NCE OPO OSL OTP PMO PRG RIX SKG SOF SVQ TLL TLV TXL VIE VLC VNO WAW ZAG ZRH",
		"JP": "FUK HND ITM KIX NRT OKA",
		"AU": "ADL AKL BNE CBR MEL PER SYD",
		"AP": "BKK CGK CMB DAC HAN HKG ICN KHH KUL MNL PNH SGN SIN TPE",
		"IN": "BLR BOM CCU DEL HYD MAA PNQ",
		"SA": "BOG CWB EZE FOR GIG GRU LIM MDE POA SCL UIO",
		"ZA": "CPT JNB LOS NBO",
		"ME": "AMM BAH CAI DOH DXB FJR JED KWI MCT RUH",
	} {
		for _, c := range strings.Fields(codes) {
			m[c] = region
		}
	}
	return m
}()

// CostPrices are prices to use instead of the list prices: every region's
// the same. Nil fields keep the list's.
type CostPrices struct {
	ALB        *ALBPrice        `json:"alb,omitempty"`
	NLB        *ALBPrice        `json:"nlb,omitempty"`
	ELB        *ELBPrice        `json:"elb,omitempty"`
	CloudFront *CloudFrontPrice `json:"cloudfront,omitempty"`
	APIGW      *APIGWPrice      `json:"apigw,omitempty"`
	WAF        *WAFPrice        `json:"waf,omitempty"`
	Logs       *float64         `json:"logs,omitempty"` // CloudWatch Logs, a GB ingested
	Lambda     *LambdaPrice     `json:"lambda,omitempty"`
	TGW        *TGWPrice        `json:"tgw,omitempty"`
	Lattice    *LatticePrice    `json:"lattice,omitempty"`
	Netfw      *NetfwPrice      `json:"netfw,omitempty"`
	Resolver   *ResolverPrice   `json:"resolver,omitempty"`
	NAT        *NATPrice        `json:"nat,omitempty"`
}

// ParseALBPrice reads --alb-price: dollars an hour and an LCU-hour,
// "0.0225,0.008".
func ParseALBPrice(s string) (*ALBPrice, error) {
	v, err := prices(s, 2)
	if err != nil {
		return nil, fmt.Errorf("--alb-price: %w: give dollars an hour and an LCU-hour, such as 0.0225,0.008", err)
	}
	return &ALBPrice{Hour: v[0], LCU: v[1]}, nil
}

// ParseNLBPrice reads --nlb-price: dollars an hour and an NLCU-hour,
// "0.0225,0.006".
func ParseNLBPrice(s string) (*ALBPrice, error) {
	v, err := prices(s, 2)
	if err != nil {
		return nil, fmt.Errorf("--nlb-price: %w: give dollars an hour and an NLCU-hour, such as 0.0225,0.006", err)
	}
	return &ALBPrice{Hour: v[0], LCU: v[1]}, nil
}

// ParseELBPrice reads --elb-price: dollars an hour and a GB processed,
// "0.025,0.008".
func ParseELBPrice(s string) (*ELBPrice, error) {
	v, err := prices(s, 2)
	if err != nil {
		return nil, fmt.Errorf("--elb-price: %w: give dollars an hour and a GB processed, such as 0.025,0.008", err)
	}
	return &ELBPrice{Hour: v[0], GB: v[1]}, nil
}

// ParseCloudFrontPrice reads --cloudfront-price: dollars a GB out, and
// 10,000 HTTPS and HTTP requests, "0.085,0.01,0.0075".
func ParseCloudFrontPrice(s string) (*CloudFrontPrice, error) {
	v, err := prices(s, 3)
	if err != nil {
		return nil, fmt.Errorf("--cloudfront-price: %w: give dollars a GB out, and 10,000 HTTPS and HTTP requests, such as 0.085,0.01,0.0075", err)
	}
	return &CloudFrontPrice{Name: "--cloudfront-price", HTTPS: v[1], HTTP: v[2], Tiers: []CFTier{{PerGB: v[0]}}}, nil
}

// ParseAPIGWPrice reads --apigw-price: dollars a million REST API
// requests, HTTP API requests and WebSocket messages, "3.5,1,1"; then, if
// given, a million WebSocket connection minutes and a GB of data out,
// "3.5,1,1,0.25,0.09". What isn't given is the region's list price.
func ParseAPIGWPrice(s string) (*APIGWPrice, error) {
	v, err := pricesBetween(s, 3, 5)
	if err != nil {
		return nil, fmt.Errorf("--apigw-price: %w: give dollars a million REST API requests, HTTP API requests and WebSocket messages, such as 3.5,1,1; "+
			"then, if you like, a million connection minutes and a GB of data out, such as 3.5,1,1,0.25,0.09", err)
	}
	p := &APIGWPrice{REST: []APIGWTier{{PerMillion: v[0]}}, HTTP: []APIGWTier{{PerMillion: v[1]}}, Messages: []APIGWTier{{PerMillion: v[2]}}}
	if len(v) > 3 {
		p.Minutes, p.minutesGiven = v[3], true
	}
	if len(v) > 4 {
		p.DataOut = []CFTier{{PerGB: v[4]}}
	}
	return p, nil
}

// ParseWAFPrice reads --waf-price: dollars a million requests; then, if
// given, a web ACL a month (until 31 January 2027) and a protected
// resource an hour (from 1 February 2027), "0.6,5,0.01". What isn't given
// is the list price.
func ParseWAFPrice(s string) (*WAFPrice, error) {
	v, err := pricesBetween(s, 1, 3)
	if err != nil {
		return nil, fmt.Errorf("--waf-price: %w: give dollars a million requests, such as 0.6; then, if you like, a web ACL a month and, from 1 February 2027, a protected resource an hour, such as 0.6,5,0.01", err)
	}
	p := &WAFPrice{Requests: v[0], WebACL: wafWebACL, Resource: wafResource}
	if len(v) > 1 {
		p.WebACL = v[1]
	}
	if len(v) > 2 {
		p.Resource = v[2]
	}
	return p, nil
}

// ParseLogsPrice reads --logs-price: dollars a GB CloudWatch Logs takes
// in, "0.5".
func ParseLogsPrice(s string) (*float64, error) {
	v, err := prices(s, 1)
	if err != nil {
		return nil, fmt.Errorf("--logs-price: %w: give dollars a GB of logs taken in, such as 0.5", err)
	}
	return &v[0], nil
}

// ParseLambdaPrice reads --lambda-price: dollars a million requests and a
// GB-second, "0.2,0.0000166667".
func ParseLambdaPrice(s string) (*LambdaPrice, error) {
	v, err := prices(s, 2)
	if err != nil {
		return nil, fmt.Errorf("--lambda-price: %w: give dollars a million requests and a GB-second, such as 0.2,0.0000133334 for functions on Arm", err)
	}
	return &LambdaPrice{Requests: v[0], GBSecond: []LambdaTier{{Price: v[1]}}}, nil
}

// ParseTGWPrice reads --tgw-price: dollars an attachment an hour and a GB
// sent into the gateway, "0.05,0.02".
func ParseTGWPrice(s string) (*TGWPrice, error) {
	v, err := prices(s, 2)
	if err != nil {
		return nil, fmt.Errorf("--tgw-price: %w: give dollars an attachment an hour and a GB, such as 0.05,0.02", err)
	}
	return &TGWPrice{Attachment: v[0], GB: v[1]}, nil
}

// ParseLatticePrice reads --lattice-price: dollars a service an hour, a GB
// and a million requests, "0.025,0.025,0.1".
func ParseLatticePrice(s string) (*LatticePrice, error) {
	v, err := prices(s, 3)
	if err != nil {
		return nil, fmt.Errorf("--lattice-price: %w: give dollars a service an hour, a GB and a million requests, such as 0.025,0.025,0.1", err)
	}
	return &LatticePrice{Service: v[0], GB: v[1], Requests: v[2]}, nil
}

// ParseNetfwPrice reads --netfw-price: dollars an endpoint an hour and a
// GB processed, "0.395,0.065"; then, if given, an endpoint an hour for TLS
// inspection, "0.395,0.065,0.38", which is us-east-1's list price if not.
func ParseNetfwPrice(s string) (*NetfwPrice, error) {
	v, err := pricesBetween(s, 2, 3)
	if err != nil {
		return nil, fmt.Errorf("--netfw-price: %w: give dollars an endpoint an hour and a GB, such as 0.395,0.065; then, if you like, an endpoint an hour for TLS inspection, such as 0.395,0.065,0.38", err)
	}
	p := &NetfwPrice{Endpoint: v[0], GB: v[1], Advanced: netfwPrices[albDefaultRegion].Advanced}
	if len(v) > 2 {
		p.Advanced = v[2]
	}
	return p, nil
}

// ParseResolverPrice reads --resolver-price: dollars an endpoint's network
// interface an hour, a million queries through an endpoint, and a million
// that DNS Firewall inspects, "0.125,0.4,0.6", whatever the month's count.
func ParseResolverPrice(s string) (*ResolverPrice, error) {
	v, err := prices(s, 3)
	if err != nil {
		return nil, fmt.Errorf("--resolver-price: %w: give dollars an endpoint's network interface an hour, a million queries through an endpoint and a million that DNS Firewall inspects, such as 0.125,0.4,0.6", err)
	}
	return &ResolverPrice{Interface: v[0], Queries: v[1], QueriesOver: v[1], Firewall: v[2], FirewallOver: v[2]}, nil
}

// ParseNATPrice reads --nat-price: dollars an hour and a GB processed,
// "0.045,0.045"; then, if given, a GB each way between Availability Zones,
// "0.045,0.045,0.01", which is the list price if not.
func ParseNATPrice(s string) (*NATPrice, error) {
	v, err := pricesBetween(s, 2, 3)
	if err != nil {
		return nil, fmt.Errorf("--nat-price: %w: give dollars an hour and a GB, such as 0.045,0.045; then, if you like, a GB each way between Availability Zones, such as 0.045,0.045,0.01", err)
	}
	p := &NATPrice{Hour: v[0], GB: v[1], Cross: natCross}
	if len(v) > 2 {
		p.Cross = v[2]
	}
	return p, nil
}

func prices(s string, n int) ([]float64, error) { return pricesBetween(s, n, n) }

// pricesBetween reads lo to hi prices, comma-separated.
func pricesBetween(s string, lo, hi int) ([]float64, error) {
	parts := strings.Split(s, ",")
	if len(parts) < lo || len(parts) > hi {
		if hi == 1 {
			return nil, fmt.Errorf("%q is not one price", s)
		}
		if lo == hi {
			return nil, fmt.Errorf("%q is not %d prices", s, lo)
		}
		return nil, fmt.Errorf("%q is not %d to %d prices", s, lo, hi)
	}
	n := len(parts)
	out := make([]float64, n)
	for i, p := range parts {
		f, err := strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(p), "$"), 64)
		if err != nil || math.IsNaN(f) || f < 0 || f > 1000 {
			return nil, errors.New("each price is a number of dollars from 0 to 1000")
		}
		out[i] = f
	}
	return out, nil
}

// perGB is what a GB costs, on average, in a month that sends monthGB.
func (p *CloudFrontPrice) perGB(monthGB float64) float64 { return tieredPerGB(p.Tiers, monthGB) }

// tieredPerGB is what a GB costs, on average, at tiers, in a month that
// sends monthGB.
func tieredPerGB(tiers []CFTier, monthGB float64) float64 {
	if len(tiers) == 0 {
		return 0
	}
	if monthGB <= 0 {
		return tiers[0].PerGB
	}
	cost, done := 0.0, 0.0
	for _, t := range tiers {
		end := t.UpTo
		if end == 0 || end > monthGB {
			end = monthGB
		}
		if end > done {
			cost += (end - done) * t.PerGB
			done = end
		}
		if done >= monthGB {
			break
		}
	}
	return cost / monthGB
}

// APIGWPrice is what API Gateway costs in a region: REST API requests,
// HTTP API requests and WebSocket messages, each a million, in tiers by
// the month's count; and WebSocket connection minutes a million. A region
// without HTTP or WebSocket APIs has none of their prices. DataOut is
// only --apigw-price's: the list price of data out is dataOutPrices'.
type APIGWPrice struct {
	REST     []APIGWTier `json:"rest"`
	HTTP     []APIGWTier `json:"http,omitempty"`
	Messages []APIGWTier `json:"messages,omitempty"`
	Minutes  float64     `json:"minutes,omitempty"`
	DataOut  []CFTier    `json:"data_out,omitempty"`
	// minutesGiven: --apigw-price gave Minutes (which may be 0).
	minutesGiven bool
}

// APIGWTier is a price a million for a month's count up to UpTo million
// (0: no end).
type APIGWTier struct {
	UpTo       float64 `json:"up_to_millions,omitempty"`
	PerMillion float64 `json:"per_million"`
}

// tiers are the price of an API kind: rest, http or websocket.
func (p *APIGWPrice) tiers(kind string) []APIGWTier {
	switch kind {
	case "http":
		return p.HTTP
	case "websocket":
		return p.Messages
	}
	return p.REST
}

// perMillion is what a million cost, on average, in a month of month
// million at tiers.
func perMillion(tiers []APIGWTier, month float64) float64 {
	if len(tiers) == 0 {
		return 0
	}
	if month <= 0 {
		return tiers[0].PerMillion
	}
	cost, done := 0.0, 0.0
	for _, t := range tiers {
		end := t.UpTo
		if end == 0 || end > month {
			end = month
		}
		if end > done {
			cost += (end - done) * t.PerMillion
			done = end
		}
		if done >= month {
			break
		}
	}
	return cost / month
}

// apigwPrices are API Gateway's list prices by region, generated from the
// AWS Price List's AmazonApiGateway offer: the usage types
// ApiGatewayRequest (REST), ApiGatewayHttpRequest (HTTP),
// ApiGatewayMessage and ApiGatewayMinute (WebSocket).
var apigwPrices = map[string]APIGWPrice{
	"af-south-1":     {REST: []APIGWTier{{333, 4.17}, {1000, 3.8}, {20000, 3.22}, {0, 2.05}}, HTTP: []APIGWTier{{300, 1.32}, {0, 1.19}}, Messages: []APIGWTier{{1000, 1.36}, {0, 1.12}}, Minutes: 0.34},
	"ap-east-1":      {REST: []APIGWTier{{333, 4.675}, {1000, 3.883}, {20000, 3.3}, {0, 2.101}}, HTTP: []APIGWTier{{300, 1.38}, {0, 1.24}}, Messages: []APIGWTier{{1000, 1.265}, {0, 1.045}}, Minutes: 0.3168},
	"ap-east-2":      {REST: []APIGWTier{{333, 3.825}, {1000, 3.177}, {20000, 2.7}, {0, 1.719}}, HTTP: []APIGWTier{{300, 1.161}, {0, 1.062}}, Messages: []APIGWTier{{1000, 1.134}, {0, 0.954}}, Minutes: 0.2835},
	"ap-northeast-1": {REST: []APIGWTier{{333, 4.25}, {1000, 3.53}, {20000, 3}, {0, 1.91}}, HTTP: []APIGWTier{{300, 1.29}, {0, 1.18}}, Messages: []APIGWTier{{1000, 1.26}, {0, 1.06}}, Minutes: 0.315},
	"ap-northeast-2": {REST: []APIGWTier{{333, 3.5}, {1000, 3.19}, {20000, 2.71}, {0, 1.72}}, HTTP: []APIGWTier{{300, 1.23}, {0, 1.11}}, Messages: []APIGWTier{{1000, 1.14}, {0, 0.94}}, Minutes: 0.285},
	"ap-northeast-3": {REST: []APIGWTier{{333, 4.25}, {1000, 3.53}, {20000, 3}, {0, 1.91}}, HTTP: []APIGWTier{{300, 1.29}, {0, 1.18}}, Messages: []APIGWTier{{1000, 1.26}, {0, 1.06}}, Minutes: 0.315},
	"ap-south-1":     {REST: []APIGWTier{{333, 3.5}, {1000, 2.8}, {20000, 2.38}, {0, 1.51}}, HTTP: []APIGWTier{{300, 1.05}, {0, 0.95}}, Messages: []APIGWTier{{1000, 1}, {0, 0.8}}, Minutes: 0.25},
	"ap-south-2":     {REST: []APIGWTier{{333, 3.5}, {1000, 2.8}, {20000, 2.38}, {0, 1.51}}, HTTP: []APIGWTier{{300, 1.05}, {0, 0.95}}, Messages: []APIGWTier{{1000, 1}, {0, 0.8}}, Minutes: 0.25},
	"ap-southeast-1": {REST: []APIGWTier{{333, 4.25}, {1000, 3.53}, {20000, 3}, {0, 1.91}}, HTTP: []APIGWTier{{300, 1.25}, {0, 1.13}}, Messages: []APIGWTier{{1000, 1.15}, {0, 0.95}}, Minutes: 0.288},
	"ap-southeast-2": {REST: []APIGWTier{{1000, 3.5}, {20000, 2.98}, {0, 1.89}}, HTTP: []APIGWTier{{300, 1.29}, {0, 1.18}}, Messages: []APIGWTier{{1000, 1.3}, {0, 1.1}}, Minutes: 0.325},
	"ap-southeast-3": {REST: []APIGWTier{{333, 4.25}, {1000, 3.53}, {20000, 3}, {0, 1.91}}, HTTP: []APIGWTier{{300, 1.29}, {0, 1.18}}, Messages: []APIGWTier{{1000, 1.26}, {0, 1.06}}, Minutes: 0.315},
	"ap-southeast-4": {REST: []APIGWTier{{1000, 3.5}, {20000, 2.98}, {0, 1.89}}, HTTP: []APIGWTier{{300, 1.29}, {0, 1.18}}, Messages: []APIGWTier{{1000, 1.3}, {0, 1.1}}, Minutes: 0.325},
	"ap-southeast-5": {REST: []APIGWTier{{333, 3.825}, {1000, 3.177}, {20000, 2.7}, {0, 1.719}}, HTTP: []APIGWTier{{300, 1.125}, {0, 1.017}}, Messages: []APIGWTier{{1000, 1.035}, {0, 0.855}}, Minutes: 0.2592},
	"ap-southeast-6": {REST: []APIGWTier{{1000, 3.675}, {20000, 3.129}, {0, 1.9845}}, HTTP: []APIGWTier{{300, 1.3545}, {0, 1.239}}, Messages: []APIGWTier{{1000, 1.365}, {0, 1.155}}, Minutes: 0.3413},
	"ap-southeast-7": {REST: []APIGWTier{{333, 3.825}, {1000, 3.177}, {20000, 2.7}, {0, 1.719}}, HTTP: []APIGWTier{{300, 1.125}, {0, 1.017}}, Messages: []APIGWTier{{1000, 1.035}, {0, 0.855}}, Minutes: 0.2592},
	"ca-central-1":   {REST: []APIGWTier{{333, 3.5}, {1000, 3.08}, {20000, 2.62}, {0, 1.66}}, HTTP: []APIGWTier{{300, 1.11}, {0, 1}}, Messages: []APIGWTier{{1000, 1.1}, {0, 0.9}}, Minutes: 0.275},
	"ca-west-1":      {REST: []APIGWTier{{333, 3.5}, {1000, 3.08}, {20000, 2.62}, {0, 1.66}}, HTTP: []APIGWTier{{300, 1.11}, {0, 1}}, Messages: []APIGWTier{{1000, 1.1}, {0, 0.9}}, Minutes: 0.275},
	"eu-central-1":   {REST: []APIGWTier{{333, 3.7}, {1000, 3.19}, {20000, 2.71}, {0, 1.72}}, HTTP: []APIGWTier{{300, 1.2}, {0, 1.08}}, Messages: []APIGWTier{{1000, 1.14}, {0, 0.94}}, Minutes: 0.285},
	"eu-central-2":   {REST: []APIGWTier{{333, 4.07}, {1000, 3.509}, {20000, 2.981}, {0, 1.892}}, HTTP: []APIGWTier{{300, 1.32}, {0, 1.188}}, Messages: []APIGWTier{{1000, 1.254}, {0, 1.034}}, Minutes: 0.3135},
	"eu-north-1":     {REST: []APIGWTier{{333, 3.5}, {1000, 3.03}, {20000, 2.58}, {0, 1.64}}, HTTP: []APIGWTier{{300, 1.06}, {0, 0.96}}, Messages: []APIGWTier{{1000, 1.083}, {0, 0.893}}, Minutes: 0.271},
	"eu-south-1":     {REST: []APIGWTier{{333, 3.68}, {1000, 3.35}, {20000, 2.85}, {0, 1.81}}, HTTP: []APIGWTier{{300, 1.17}, {0, 1.05}}, Messages: []APIGWTier{{1000, 1.2}, {0, 0.99}}, Minutes: 0.3},
	"eu-south-2":     {REST: []APIGWTier{{333, 3.5}, {1000, 3.19}, {20000, 2.71}, {0, 1.72}}, HTTP: []APIGWTier{{300, 1.11}, {0, 1}}, Messages: []APIGWTier{{1000, 1.14}, {0, 0.94}}, Minutes: 0.285},
	"eu-west-1":      {REST: []APIGWTier{{333, 3.5}, {1000, 3.19}, {20000, 2.71}, {0, 1.72}}, HTTP: []APIGWTier{{300, 1.11}, {0, 1}}, Messages: []APIGWTier{{1000, 1.14}, {0, 0.94}}, Minutes: 0.285},
	"eu-west-2":      {REST: []APIGWTier{{333, 3.5}, {1000, 3.33}, {20000, 2.83}, {0, 1.8}}, HTTP: []APIGWTier{{300, 1.16}, {0, 1.04}}, Messages: []APIGWTier{{1000, 1.19}, {0, 0.99}}, Minutes: 0.297},
	"eu-west-3":      {REST: []APIGWTier{{333, 3.5}, {1000, 3.33}, {20000, 2.83}, {0, 1.8}}, HTTP: []APIGWTier{{300, 1.17}, {0, 1.05}}, Messages: []APIGWTier{{1000, 1.19}, {0, 0.99}}, Minutes: 0.297},
	"il-central-1":   {REST: []APIGWTier{{333, 3.85}, {1000, 3.509}, {20000, 2.981}, {0, 1.892}}, HTTP: []APIGWTier{{300, 1.22}, {0, 1.1}}, Messages: []APIGWTier{{1000, 1.254}, {0, 1.034}}, Minutes: 0.3135},
	"me-central-1":   {REST: []APIGWTier{{333, 3.85}, {1000, 3.51}, {20000, 2.98}, {0, 1.89}}, HTTP: []APIGWTier{{300, 1.22}, {0, 1.1}}, Messages: []APIGWTier{{1000, 1.25}, {0, 1.03}}, Minutes: 0.314},
	"me-south-1":     {REST: []APIGWTier{{333, 3.85}, {1000, 3.509}, {20000, 2.981}, {0, 1.892}}, HTTP: []APIGWTier{{300, 1.23}, {0, 1.11}}, Messages: []APIGWTier{{1000, 1.254}, {0, 1.034}}, Minutes: 0.3135},
	"mx-central-1":   {REST: []APIGWTier{{333, 3.675}, {1000, 2.94}, {20000, 2.499}, {0, 1.5855}}, HTTP: []APIGWTier{{300, 1.05}, {0, 0.945}}, Messages: []APIGWTier{{1000, 1.05}, {0, 0.84}}, Minutes: 0.2625},
	"sa-east-1":      {REST: []APIGWTier{{1000, 4.25}, {20000, 3.61}, {0, 2.29}}, HTTP: []APIGWTier{{300, 1.59}, {0, 1.43}}, Messages: []APIGWTier{{1000, 1.55}, {0, 1.35}}, Minutes: 0.388},
	"sa-west-1":      {REST: []APIGWTier{{333, 3.85}, {1000, 3.08}, {20000, 2.618}, {0, 1.661}}, HTTP: nil, Messages: nil, Minutes: 0},
	"us-east-1":      {REST: []APIGWTier{{333, 3.5}, {1000, 2.8}, {20000, 2.38}, {0, 1.51}}, HTTP: []APIGWTier{{300, 1}, {0, 0.9}}, Messages: []APIGWTier{{1000, 1}, {0, 0.8}}, Minutes: 0.25},
	"us-east-2":      {REST: []APIGWTier{{333, 3.5}, {1000, 2.8}, {20000, 2.38}, {0, 1.51}}, HTTP: []APIGWTier{{300, 1}, {0, 0.9}}, Messages: []APIGWTier{{1000, 1}, {0, 0.8}}, Minutes: 0.25},
	"us-gov-east-1":  {REST: []APIGWTier{{333, 3.5}, {1000, 3.36}, {20000, 2.86}, {0, 1.81}}, HTTP: []APIGWTier{{300, 1}, {0, 0.9}}, Messages: []APIGWTier{{1000, 1.2}, {0, 1}}, Minutes: 0.3},
	"us-gov-west-1":  {REST: []APIGWTier{{333, 3.5}, {1000, 3.36}, {20000, 2.86}, {0, 1.81}}, HTTP: []APIGWTier{{300, 1.26}, {0, 1.13}}, Messages: []APIGWTier{{1000, 1.2}, {0, 1}}, Minutes: 0.3},
	"us-west-1":      {REST: []APIGWTier{{333, 3.5}, {1000, 3.47}, {20000, 2.95}, {0, 1.87}}, HTTP: []APIGWTier{{300, 1.17}, {0, 1.05}}, Messages: []APIGWTier{{1000, 1.24}, {0, 1.04}}, Minutes: 0.31},
	"us-west-2":      {REST: []APIGWTier{{333, 3.5}, {1000, 2.8}, {20000, 2.38}, {0, 1.51}}, HTTP: []APIGWTier{{300, 1}, {0, 0.9}}, Messages: []APIGWTier{{1000, 1}, {0, 0.8}}, Minutes: 0.25},
}

// dataOutPrices are the prices a GB of data out to the internet from each
// region, in tiers by the month's GB, which API Gateway's data out is
// billed at: generated from the AWS Price List's AWSDataTransfer offer
// (published 2026-12-16), the usage type DataTransfer-Out-Bytes. The first
// 100 GB a month across an account are free, which an estimate leaves out.
var dataOutPrices = map[string][]CFTier{
	"af-south-1":     {{10240, 0.154}, {51200, 0.147}, {153600, 0.126}, {0, 0.112}},
	"ap-east-1":      {{10240, 0.12}, {51200, 0.085}, {153600, 0.082}, {0, 0.08}},
	"ap-east-2":      {{10240, 0.1083}, {51200, 0.08455}, {153600, 0.0817}, {0, 0.0798}},
	"ap-northeast-1": {{10240, 0.114}, {51200, 0.089}, {153600, 0.086}, {0, 0.084}},
	"ap-northeast-2": {{10240, 0.126}, {51200, 0.122}, {153600, 0.117}, {0, 0.108}},
	"ap-northeast-3": {{10240, 0.114}, {51200, 0.089}, {153600, 0.086}, {0, 0.084}},
	"ap-south-1":     {{10240, 0.1093}, {51200, 0.085}, {153600, 0.082}, {0, 0.08}},
	"ap-south-2":     {{10240, 0.1093}, {51200, 0.085}, {153600, 0.082}, {0, 0.08}},
	"ap-southeast-1": {{10240, 0.12}, {51200, 0.085}, {153600, 0.082}, {0, 0.08}},
	"ap-southeast-2": {{10240, 0.114}, {51200, 0.098}, {153600, 0.094}, {0, 0.092}},
	"ap-southeast-3": {{10240, 0.132}, {51200, 0.1}, {153600, 0.095}, {0, 0.09}},
	"ap-southeast-4": {{10240, 0.114}, {51200, 0.098}, {153600, 0.094}, {0, 0.092}},
	"ap-southeast-5": {{10240, 0.108}, {51200, 0.0765}, {153600, 0.0738}, {0, 0.072}},
	"ap-southeast-6": {{10240, 0.114}, {51200, 0.098}, {153600, 0.094}, {0, 0.092}},
	"ap-southeast-7": {{10240, 0.108}, {51200, 0.0765}, {153600, 0.0738}, {0, 0.072}},
	"ca-central-1":   {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"ca-west-1":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-central-1":   {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-central-2":   {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-north-1":     {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-south-1":     {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-south-2":     {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-west-1":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-west-2":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"eu-west-3":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"il-central-1":   {{10240, 0.11}, {51200, 0.085}, {153600, 0.077}, {0, 0.055}},
	"me-central-1":   {{10240, 0.11}, {51200, 0.085}, {153600, 0.077}, {0, 0.055}},
	"me-south-1":     {{10240, 0.117}, {51200, 0.1105}, {153600, 0.091}, {0, 0.065}},
	"mx-central-1":   {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"sa-east-1":      {{10240, 0.15}, {51200, 0.138}, {153600, 0.126}, {0, 0.114}},
	"sa-west-1":      {{10240, 0.15}, {51200, 0.138}, {153600, 0.126}, {0, 0.114}},
	"us-east-1":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"us-east-2":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"us-gov-east-1":  {{10240, 0.155}, {51200, 0.115}, {153600, 0.09}, {0, 0.065}},
	"us-gov-west-1":  {{10240, 0.155}, {51200, 0.115}, {153600, 0.09}, {0, 0.065}},
	"us-west-1":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
	"us-west-2":      {{10240, 0.09}, {51200, 0.085}, {153600, 0.07}, {0, 0.05}},
}
