package useragent

import (
	"regexp"
	"sync"
)

var (
	// HTTP libraries and command-line tools, by how their headers start.
	scriptStart = regexp.MustCompile(`(?i)^(?:curl|wget|python|aiohttp|httpx|go-http-client|go-resty|java|apache-httpclient|okhttp|axios|node-fetch|node|undici|got|deno|bun|aws-cli|aws-sdk|boto3|botocore|aws-internal|ruby|faraday|rest-client|php|guzzlehttp|libwww-perl|lwp|perl|postmanruntime|insomnia|httpie|powershell|windowspowershell|winhttp|microsoft-cryptoapi|dart|reqwest|hyper|restsharp|grpc|libcurl|http_request2|jakarta|feign|vert\.x|dotnet|\.net|wordpress)\b`)
	// Scanning tools, wherever they name themselves: Nuclei's header
	// starts with Mozilla.
	scanTools = regexp.MustCompile(`(?i)\b(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb|wpscan|acunetix|nessus|openvas|ffuf|feroxbuster|whatweb|jaeles|arachni|w3af|zmeu)\b`)
	// Bots that ua-parser doesn't mark as such (it marks most: Spider),
	// internet-wide scanning services among them.
	botWords = regexp.MustCompile(`(?i)\b(?:bot|crawler|spider|healthcheck(?:er)?|health-check|kube-probe|uptime|monitor(?:ing)?|scanner|censysinspect|internet-measurement|expanse|l9explore|l9tcpid)\b|healthchecker|bot/`)
	mobileOS = map[string]bool{
		"iOS": true, "iPadOS": true, "Android": true, "Windows Phone": true, "Windows Mobile": true,
		"BlackBerry OS": true, "BlackBerry Tablet OS": true, "KaiOS": true, "Firefox OS": true, "Tizen": true,
		"Sailfish": true, "HarmonyOS": true, "Symbian OS": true, "Symbian^3": true, "webOS": true, "Bada": true,
		"MeeGo": true, "Maemo": true, "Ubuntu Touch": true,
	}
	mobileDevice = map[string]bool{"iPhone": true, "iPad": true, "iPod": true, "iPod touch": true, "Generic Smartphone": true, "Generic Tablet": true, "Generic Feature Phone": true}
)

// kind sorts a parsed user agent into one of Kinds. A script comes first:
// ua-parser marks some tools as bots, but curl is someone at a terminal.
func kind(u UA, header string) string {
	switch {
	case scriptStart.MatchString(header) || scanTools.MatchString(header):
		return "script"
	case u.Device == "Spider" || botWords.MatchString(header):
		return "bot"
	case mobileOS[u.OS] || mobileDevice[u.Device]:
		return "mobile"
	case u.Family != "Other":
		return "browser"
	}
	return "other"
}

// maxCache bounds the user agents kept. A log of scanners can hold a new
// one per request; past the bound the cache starts over.
const maxCache = 100_000

type uaCache struct {
	mu sync.RWMutex
	m  map[string]UA
}

var cache = &uaCache{m: map[string]UA{}}

func (c *uaCache) get(k string) (UA, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	u, ok := c.m[k]
	return u, ok
}

func (c *uaCache) put(k string, u UA) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= maxCache {
		c.m = map[string]UA{}
	}
	c.m[k] = u
}
