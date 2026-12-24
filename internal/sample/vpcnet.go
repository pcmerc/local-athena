package sample

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"time"
)

// Transit Gateway flow logs and VPC Lattice access logs of the same shop's
// network. On the incident, the transit gateway's route to the data VPC
// turns into a blackhole, and Lattice shows what the load balancer's logs
// do: one target down and the others slow. Its log of connections to the
// databases it shares shows one worker connecting over and over.

func init() {
	Formats = append(Formats, "tgw", "lattice", "lattice-resource")
	layouts["tgw"] = layout{gzip: true, header: []string{tgwHeader},
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			// AWS names a transit gateway's files as it does a VPC's.
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "vpcflowlogs", region), day),
				fmt.Sprintf("%s_vpcflowlogs_%s_fl-0fedcba9876543210_%s_%08x.log.gz", account, region, start.Format("20060102T1504Z"), r.Uint32()))
		},
		line: tgwLine,
	}
	layouts["lattice"] = layout{gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "VpcLattice", "AccessLogs", region), day), latticeNet,
				fmt.Sprintf("%s_VpcLatticeAccessLogs_%s_%s_%s_%08x.json.gz", account, region, latticeNet, start.Format("20060102T1504Z"), r.Uint32()))
		},
		line: latticeLine,
	}
	layouts["lattice-resource"] = layout{gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			id := latticeResources[i%len(latticeResources)].id
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "VpcLattice", "ResourceAccessLogs", region), day), id,
				fmt.Sprintf("%s_VpcLatticeResourceAccessLogs_%s_%s_%s_%08x.json.gz", account, region, id, start.Format("20060102T1504Z"), r.Uint32()))
		},
		line: latticeResourceLine,
	}
}

// latticeResources are the databases Lattice shares with other VPCs.
var latticeResources = []struct {
	id, assoc, gateway, addr string
}{
	{"rcfg-0a1b2c3d4e5f60718", "snra-0a1b2c3d4e5f60718", "10.20.4.200", "10.20.4.10:5432"},
	{"rcfg-0b2c3d4e5f6071829", "snra-0b2c3d4e5f6071829", "10.20.4.201", "10.20.4.11:6379"},
}

func latticeResourceLine(r *rand.Rand, ts time.Time, incident bool) string {
	res := pick(r, latticeResources)
	vpc, net, host, endpoint, dest := vpcID, "10.0.1.", 10+r.Intn(6), "vpce-0a11111111111111a", "10.0.9.21"
	if r.Intn(4) == 0 { // the reports, in a VPC of their own
		vpc, net, host, endpoint, dest = "vpc-0c33333333333333c", "10.30.7.", 10+r.Intn(3), "vpce-0c33333333333333c", "10.30.9.21"
	}
	if incident && r.Intn(3) > 0 { // its pool is broken: a connection for every query
		res, vpc, net, host, endpoint, dest = latticeResources[0], vpcID, "10.0.3.", 100, "vpce-0a11111111111111a", "10.0.9.21"
	}
	port := res.addr[strings.LastIndex(res.addr, ":"):]
	return fmt.Sprintf(`{"eventTimestamp":"%s","serviceNetworkArn":"arn:aws:vpc-lattice:%s:%s:servicenetwork/%s","serviceNetworkResourceAssociationId":"%s","vpcEndpointId":"%s","sourceVpcArn":"arn:aws:ec2:%s:%s:vpc/%s","resourceConfigurationArn":"arn:aws:vpc-lattice:%s:%s:resourceconfiguration/%s","protocol":"tcp","sourceIpPort":"%s%d:%d","destinationIpPort":"%s%s","gatewayIpPort":"%s:%d","resourceIpPort":"%s"}`,
		ts.UTC().Format("2006-01-02T15:04:05.000Z"), region, account, latticeNet, res.assoc, endpoint, region, account, vpc,
		region, account, res.id, net, host, 1024+r.Intn(64512), dest, port, res.gateway, 1024+r.Intn(64512), res.addr)
}

// The VPC's flow log has the fields of versions 11 and 12: the Name and
// Environment tags of each instance, where its traffic goes next, and the
// Kubernetes pod it is of.
const vpcHeader = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status " +
	"vpc-id az-id instance-id flow-direction interface-type next-hop-interface-id next-hop-interface-type next-hop-az-id next-hop-vpc-id " +
	"instance-tag instance-tag-2 eks-cluster-arn eks-pod-name eks-pod-namespace eks-node-name eks-label-app-kubernetes-io-name eks-label-app-kubernetes-io-version"

// vpcHop is where an instance's own calls go: through the one NAT gateway,
// to the data VPC through the transit gateway, or to an AWS service through
// a VPC endpoint. All of them are in the first zone, so what the workers in
// the second send crosses over.
type vpcHop struct {
	eni, kind, net string
	port           int
}

var vpcHops = []vpcHop{
	{"eni-0e11111111111111e", "nat_gateway", "192.0.2.", 443},
	{"eni-0e11111111111111e", "nat_gateway", "192.0.2.", 443},
	{"eni-0a11111111111111a", "transit_gateway", "10.20.4.", 5432},
	{"eni-0f22222222222222f", "vpc_endpoint", "10.0.9.", 443},
}

// vpcPods are what the workers run, as nodes of an Amazon EKS cluster.
var vpcPods = []struct{ name, namespace, app, version string }{
	{"order-worker-6c9d7f5b8-k2x4z", "orders", "order-worker", "2.14.0"},
	{"order-worker-6c9d7f5b8-t7q9m", "orders", "order-worker", "2.14.0"},
	{"stock-sync-7f8c5d9b6-h4w2p", "stock", "stock-sync", "1.8.3"},
}

// vpcLine is a flow at a web server's interface, or at a worker's, whose
// pods only call out and are answered. On the incident one address scans
// the web servers' ports. It draws what it did in version 2's lines, and
// settles the rest by x, so the logs written after it stay as they were.
func vpcLine(r *rand.Rand, ts time.Time, incident bool) string {
	src := fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254))
	targets := targetsAt(ts)
	t := r.Intn(len(targets))
	host, name, az := targets[t], "web", "use1-az1"
	dst, h := host, uint32(0x5a1e0000+t)
	port, action, proto, direction := pick(r, []int{443, 443, 443, 8080, 5432}), "ACCEPT", 6, "ingress"
	next := vpcHop{"-", "-", "", 0}
	nextAZ, nextVPC, times := "-", "-", 1
	pod, answer := "- - - - - -", false
	x := r.Float64()
	switch n := int(x * 1e6); {
	case incident && x < 0.5: // a scan from one address
		src, port, action = "198.51.100.66", 1+r.Intn(1024), "REJECT"
	case x < 0.05:
		port, action = pick(r, []int{22, 3389, 23}), "REJECT"
	case x < 0.1:
		proto, port = 17, 53
	case x < 0.4: // a call out
		next = vpcHops[n/2%len(vpcHops)]
		if x >= 0.25 { // a worker's, which sends more
			w, p := n%2, vpcPods[n/8%len(vpcPods)]
			host, name, az, h = fmt.Sprintf("10.0.3.%d", 100+n/8%len(vpcPods)), "order%2Dworker", "use1-az2", uint32(0x30c40000+w)
			times = 4
			pod = fmt.Sprintf("arn:aws:eks:%s:%s:cluster/shop %s %s ip-10-0-3-%d.ec2.internal app.kubernetes.io/name=%s app.kubernetes.io/version=%s",
				region, account, p.name, p.namespace, 20+w, p.app, p.version)
			if p.app == "stock-sync" && next.kind == "transit_gateway" && n%5 == 0 { // the data VPC lets it into one database alone
				action = "REJECT"
			}
		}
		nextAZ, nextVPC, direction = "use1-az1", vpcID, "egress"
		src, dst, port = host, next.net+fmt.Sprint(10+n/24%6), next.port
		answer = action == "ACCEPT" && n/144%2 == 1
	}
	pkts, srcPort, size := times*(1+r.Intn(200)), 1024+r.Intn(64512), 60+r.Intn(1400)
	if answer {
		src, dst, srcPort, port, direction = dst, src, port, srcPort, "ingress"
	}
	if action == "REJECT" {
		pkts = 1 + pkts%4
		size = 40 + size%20
	}
	start := ts.Unix() / 60 * 60
	return fmt.Sprintf("12 %s eni-0%08x4d5e6f70 %s %s %d %d %d %d %d %d %d %s OK %s %s i-0%08x9c8b7a60 %s - %s %s %s %s %s production %s",
		account, h, src, dst, srcPort, port, proto, pkts, pkts*size, start, start+60, action,
		vpcID, az, h, direction, next.eni, next.kind, nextAZ, nextVPC, name, pod)
}

const tgwHeader = "version resource-type account-id tgw-id tgw-attachment-id tgw-src-vpc-account-id tgw-dst-vpc-account-id tgw-src-vpc-id tgw-dst-vpc-id " +
	"tgw-src-subnet-id tgw-dst-subnet-id tgw-src-eni tgw-dst-eni tgw-src-az-id tgw-dst-az-id tgw-pair-attachment-id srcaddr dstaddr srcport dstport " +
	"protocol packets bytes start end log-status type packets-lost-no-route packets-lost-blackhole packets-lost-mtu-exceeded packets-lost-ttl-expired " +
	"tcp-flags region flow-direction pkt-src-aws-service pkt-dst-aws-service"

// tgwEnd is what is attached to the transit gateway: a VPC, or a VPN to the
// office, which has no VPC, subnet or network interface.
type tgwEnd struct {
	attachment, account, vpc, subnet, eni, az, net string
	ports                                          []int // what listens there
}

var tgwEnds = []tgwEnd{
	{"tgw-attach-0a11111111111111a", account, vpcID, "subnet-0a11111111111111a", "eni-0a11111111111111a", "use1-az1", "10.0.1.", []int{443, 8080}},
	{"tgw-attach-0b22222222222222b", account, "vpc-0b22222222222222b", "subnet-0b22222222222222b", "eni-0b22222222222222b", "use1-az2", "10.20.4.", []int{5432, 6379}},
	{"tgw-attach-0c33333333333333c", "210987654321", "vpc-0c33333333333333c", "subnet-0c33333333333333c", "eni-0c33333333333333c", "use1-az1", "10.30.7.", []int{443, 53}},
	{"tgw-attach-0d44444444444444d", "-", "-", "-", "-", "-", "192.168.8.", []int{22, 445}},
}

func tgwLine(r *rand.Rand, ts time.Time, incident bool) string {
	src := r.Intn(len(tgwEnds))
	dst := (src + 1 + r.Intn(len(tgwEnds)-1)) % len(tgwEnds)
	from, to := tgwEnds[src], tgwEnds[dst]
	srcAddr, dstAddr := from.net+fmt.Sprint(10+r.Intn(30)), to.net+fmt.Sprint(10+r.Intn(12))
	port, proto, flags := pick(r, to.ports), 6, 3
	if port == 53 {
		proto, flags = 17, 0
	}
	pkts, size := 2+r.Intn(400), 60+r.Intn(1300)
	var lost [4]int // no route, blackhole, MTU, TTL
	away := false   // it left the gateway
	switch x := r.Float64(); {
	case incident && dst == 1:
		lost[1] = pkts
	case x < 0.004: // a network that is gone, still asked for by one job
		srcAddr, dstAddr, port = from.net+"12", "10.99.0.15", 9200
		pkts = 3 + r.Intn(6)
		lost[0] = pkts
	case x < 0.006 && dst == 3: // larger than the VPN takes
		size = 1500
		lost[2] = 1 + r.Intn(3)
	default:
		away = r.Intn(2) == 1 // each record is one end's: in at one, out at the other
	}
	at, pair, direction := from.attachment, to.attachment, "ingress"
	if away {
		at, pair, direction = to.attachment, from.attachment, "egress"
	}
	if lost[0]+lost[1] > 0 { // it got no further
		pair, to = "-", tgwEnd{"-", "-", "-", "-", "-", "-", "", nil}
		flags = 2
	}
	start := ts.Unix() / 60 * 60
	return strings.Join([]string{"6", "TransitGateway", account, "tgw-0123456789abcdef0", at, from.account, to.account, from.vpc, to.vpc,
		from.subnet, to.subnet, from.eni, to.eni, from.az, to.az, pair, srcAddr, dstAddr, fmt.Sprint(1024 + r.Intn(64512)), fmt.Sprint(port),
		fmt.Sprint(proto), fmt.Sprint(pkts), fmt.Sprint(pkts * size), fmt.Sprint(start), fmt.Sprint(start + 60), "OK", "IPv4",
		fmt.Sprint(lost[0]), fmt.Sprint(lost[1]), fmt.Sprint(lost[2]), fmt.Sprint(lost[3]), fmt.Sprint(flags), region, direction, "-", "-"}, " ")
}

const latticeNet = "sn-0123456789abcdef0"

var latticeServices = []struct {
	name, id, group string
	lambda          bool // it has no address
}{
	{"orders", "0a1b2c3d4e5f60718", "tg-0a1b2c3d4e5f60718", false},
	{"stock", "0b2c3d4e5f6071829", "tg-0b2c3d4e5f6071829", false},
	{"prices", "0c3d4e5f607182930", "tg-0c3d4e5f607182930", true},
}

func latticeLine(r *rand.Rand, ts time.Time, incident bool) string {
	q := newRequest(r, ts, incident)
	s := pick(r, latticeServices)
	arn := func(kind, id string) string {
		return fmt.Sprintf("arn:aws:vpc-lattice:%s:%s:%s/%s", region, account, kind, id)
	}
	role := pick(r, []string{"web", "worker", "reports"})
	user, denied := fmt.Sprintf("arn:aws:sts::%s:assumed-role/%s/i-0a1b2c3d4e5f6a7b%d", account, role, 1+r.Intn(3)), "null"
	target, toMS, fromMS, total := q.target+":8080", 1+r.Intn(3), r.Intn(4), 0
	switch {
	case role == "reports" && q.verb != "GET": // its policy lets it read
		q.status, q.backend, denied = 403, 0, "Service"
		target, toMS, fromMS, total = "-", 0, 0, 1
	case q.backend != 0:
		total = toMS + int(q.latency*1000) + fromMS
	case q.status == 504:
		toMS, fromMS, total = 0, 0, 60000
	case q.status == 502:
		fromMS, total = 0, toMS+2
	default: // no healthy target
		target, toMS, fromMS, total = "-", 0, 0, 1
	}
	if s.lambda {
		target = "-"
	}
	version, cipher := "TLSv1.3", "TLS_AES_128_GCM_SHA256"
	host := fmt.Sprintf("%s-%s.7d67968.vpc-lattice-svcs.%s.on.aws", s.name, s.id, region)
	return fmt.Sprintf(`{"serviceNetworkArn":"%s","resolvedUser":"%s","authDeniedReason":"%s","requestMethod":"%s","targetGroupArn":"%s","tlsVersion":"%s","sslCipher":"%s","userAgent":%s,"serverNameIndication":"%s","hostHeader":"%s","destinationVpcId":"%s","sourceVpcId":"%s","sourceIpPort":"%s:%d","targetIpPort":"%s","serviceArn":"%s","requestPath":%s,"startTime":"%s","protocol":"HTTP/1.1","responseCode":%d,"bytesReceived":%d,"bytesSent":%d,"duration":%d,"requestToTargetDuration":%d,"responseFromTargetDuration":%d,"grpcResponseCode":"-"}`,
		arn("servicenetwork", latticeNet), user, denied, q.verb, arn("targetgroup", s.group), version, cipher,
		jsonString(pick(r, []string{"Go-http-client/1.1", "python-requests/2.32.3", "okhttp/4.12.0"})), host, host, vpcID, "vpc-0b22222222222222b",
		"10.20.4."+fmt.Sprint(10+r.Intn(12)), 1024+r.Intn(64512), target, arn("service", "svc-"+s.id), jsonString(q.path),
		q.ts.UTC().Format("2006-01-02T15:04:05Z"), q.status, 200+r.Intn(2000), q.bytes, total, toMS, fromMS)
}
