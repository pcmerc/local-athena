package abusemail

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/pcmerc/local-athena/internal/unescape"
	"github.com/pcmerc/local-athena/internal/vocab"
)

// Masked stands for a part of a path that isn't shown.
const Masked = "{masked}"

// probed matches the parts of a path that scanners try and that say nothing
// of the site they try them on: they come from the scanner's own list.
var probed = regexp.MustCompile(`^(?:` +
	`\.env(?:\.(?:local|dev|development|prod|production|staging|test|example|sample|backup|bak|old|save|php|js))?|` +
	`\.(?:git|gitignore|gitconfig|git-credentials|svn|hg|aws|ssh|docker|kube|vscode|idea|npmrc|htpasswd|htaccess|ds_store|bash_history|well-known)|` +
	`wp-(?:admin|login\.php|content|includes|json|cron\.php|config\.php(?:\.(?:bak|old|save|swp))?|links-opml\.php)|` +
	`xmlrpc\.php|wlwmanifest\.xml|phpmyadmin|pma|adminer(?:\.php)?|(?:php)?info\.php|phpinfo|cgi-bin|boaform|hnap1|actuator|heapdump|` +
	`gateway|server-status|server-info|solr|vendor|phpunit|eval-stdin\.php|passwd|shadow|etc|proc|self|environ|win\.ini|boot\.ini|windows|system32|` +
	`web\.config|web-inf|web\.xml|id_rsa(?:\.pub)?|id_ed25519|authorized_keys|credentials|` +
	`(?:backup|dump|db|database|site|www|data)\.(?:zip|tar|tgz|tar\.gz|gz|sql|sql\.gz|bak|7z|rar)|` +
	`(?:shell|cmd|c99|r57|wso|alfa|upload|setup-config|install|config|configuration|settings|database|admin|login|index|test)\.(?:php|asp|aspx|jsp|cgi)(?:\.(?:bak|old|save|swp))?|` +
	`(?:config|settings|secrets|credentials|composer|package|docker-compose|application|appsettings)\.(?:json|ya?ml|ini|env|properties|lock)|` +
	`manager|jenkins|owa|autodiscover|ecp|druid|console|graphql|swagger|swagger-ui|telescope|_ignition|execute-solution|invokefunction|think|` +
	`\.\.;?|\.` +
	`)$`)

// number is a part that is a version or a small number of the site's.
var number = regexp.MustCompile(`^v?[0-9]{1,2}$`)

// Path is what a report shows of a path: what a scanner looks for as it is
// and the everyday words that sites are made of, and Masked for all else, as
// a path can have somebody's name or number in it. No query, no fragment.
//
// It goes to someone outside, so a part is shown for a reason and never for
// want of one to hide it.
func Path(p string) string {
	if i := strings.Index(p, "://"); i > 0 && !strings.ContainsAny(p[:i], "/?#") {
		p = p[i+3:]
		if j := strings.IndexAny(p, "/?#"); j >= 0 {
			p = p[j:]
		} else {
			p = "/"
		}
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p, whole := unescape.All(p)
	if !whole {
		return "/" + Masked
	}
	const most = 12 // parts; the rest says no more
	segs := strings.Split(p, "/")
	cut := false
	if len(segs) > most {
		segs, cut = segs[:most], true
	}
	for i, s := range segs {
		segs[i] = part(s)
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	if cut {
		out += "/…"
	}
	return out
}

// Host is what a report names a site as: its domain, and what is in front of
// that as a part of a path is shown, since a host can be one person's too
// (mrn-0312991.shop.example.com). An address stays as it is.
func Host(h string) string {
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return h
	}
	front, domain := splitHost(h)
	if len(domain) == 0 {
		return Masked
	}
	var out []string
	for _, l := range front {
		if l = part(l); l != Masked || len(out) == 0 || out[len(out)-1] != Masked {
			out = append(out, l)
		}
	}
	return strings.Join(append(out, domain...), ".")
}

// splitHost splits a host's labels into those of the domain somebody
// registered, as far as can be told without a list of suffixes, and those in
// front of it. There is no domain in a name of one label.
func splitHost(h string) (front, domain []string) {
	l := strings.Split(strings.Trim(h, "."), ".")
	n := 2
	if len(l) > 2 && len(l[len(l)-1]) == 2 && len(l[len(l)-2]) <= 3 { // example.co.uk
		n = 3
	}
	if len(l) < n || slices.Contains(l, "") {
		return nil, nil
	}
	return l[:len(l)-n], l[len(l)-n:]
}

func part(s string) string {
	if s == "" {
		return s
	}
	switch low := strings.ToLower(s); {
	case len(s) > 60:
		return Masked
	case probed.MatchString(low), number.MatchString(low):
		return s
	case strings.ContainsFunc(s, func(r rune) bool {
		return !(r == '-' || r == '_' || r < unicode.MaxASCII && unicode.IsLetter(r))
	}):
		return Masked
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' }) {
		if !shown(w) {
			return Masked
		}
	}
	return s
}

// ours are words of sites' paths that programs seldom log, none of them
// anybody's name.
var ours = map[string]bool{"patient": true, "clinic": true, "document": true, "file": true, "scan": true, "order": true, "item": true,
	"product": true, "cart": true, "checkout": true, "account": true, "profile": true, "search": true, "static": true, "asset": true, "health": true,
	"appointment": true, "visit": true, "signin": true, "signup": true, "logout": true, "oauth": true, "wp": true, "php": true}

func shown(w string) bool {
	f := vocab.Know(w, ours)
	return f&vocab.Wordy != 0 && f&(vocab.Name|vocab.First) == 0
}
