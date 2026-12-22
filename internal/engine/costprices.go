package engine

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// The list prices cost estimates use, in US dollars, from the AWS Price
// List (pricing.us-east-1.amazonaws.com): Elastic Load Balancing's of
// 2026-12-10 and CloudFront's of 2026-12-18. They are built in, so that an
// estimate needs no network; --alb-price, --nlb-price, --elb-price and
// --cloudfront-price give others.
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

func prices(s string, n int) ([]float64, error) {
	parts := strings.Split(s, ",")
	if len(parts) != n {
		return nil, fmt.Errorf("%q is not %d prices", s, n)
	}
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
func (p *CloudFrontPrice) perGB(monthGB float64) float64 {
	if len(p.Tiers) == 0 {
		return 0
	}
	if monthGB <= 0 {
		return p.Tiers[0].PerGB
	}
	cost, done := 0.0, 0.0
	for _, t := range p.Tiers {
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
