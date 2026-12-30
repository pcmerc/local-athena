// Package vocab knows the words that programs' logs are full of, and which
// of them are people's names too.
package vocab

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
	"sync"
)

//go:embed words.txt
var words string

//go:embed names.txt
var names string

// Flags is what is known of a word.
type Flags byte

const (
	Wordy Flags = 1 << iota // logs use it
	Name                    // it is a surname or a first name too
	First                   // it is a first name too
	Weak                    // as a name it is rare: only where it reads as one
	Never                   // it is a name, and only looks like a word
)

var flags = sync.OnceValue(func() map[string]Flags {
	m := map[string]Flags{}
	marks := map[byte]Flags{'!': Name | First, '~': Name | Weak, '-': Never}
	add := func(text string, plain Flags) {
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") {
				continue
			}
			f := plain
			if line != "" && marks[line[0]] != 0 {
				f, line = marks[line[0]], line[1:]
			}
			for _, w := range strings.Fields(line) {
				m[w] |= f
			}
		}
	}
	add(words, Wordy)
	add(names, Name)
	return m
})

// Sum tells one version of the lists from another, together with version:
// that of what is made of them.
func Sum(version string) string {
	h := sha256.Sum256([]byte(version + "\n" + words + "\n" + names))
	return hex.EncodeToString(h[:6])
}

// MaxWord is the longest word looked up.
const MaxWord = 32

// Listed is what the lists have of a word as it is, in small letters.
func Listed(w string) Flags { return flags()[w] }

// Know is what is known of a word, whichever way it is written, and with
// an ending: failed, retries, stopping. own are more words, in small
// letters, that aren't anyone's name.
func Know(w string, own map[string]bool) Flags {
	if len(w) > MaxWord {
		return 0
	}
	w = strings.ToLower(w)
	if own[w] {
		return Wordy
	}
	flags := flags()
	f := flags[w]
	switch {
	case f&Never != 0:
		return 0
	case f&Wordy != 0 || len(w) < 4:
		return f
	}
	try := func(base string) bool {
		if len(base) < 3 && base != "go" && base != "do" {
			return false
		}
		if own[base] {
			f = Wordy
			return true
		}
		b := flags[base]
		if b&Wordy != 0 {
			if f&Name == 0 {
				f |= b &^ First // Graces isn't one
			}
			f |= Wordy
		}
		return b&Wordy != 0
	}
	for _, end := range [...]string{"ing", "ed", "ly", "es", "s"} {
		base, ok := strings.CutSuffix(w, end)
		if !ok {
			continue
		}
		n := len(base)
		switch {
		case try(base):
			return f
		case end == "s" || n < 2:
		case (end == "es" || end == "ed") && base[n-1] == 'i' && try(base[:n-1]+"y"): // retries
			return f
		case end == "ly" && base[n-1] == 'i' && try(base[:n-1]+"y"): // temporarily
			return f
		case end == "ing" || end == "ed":
			if try(base+"e") || base[n-1] == base[n-2] && try(base[:n-1]) { // storing, stopped
				return f
			}
		}
	}
	return f
}

var brands = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`amazon android apple chrome chromium edge firefox gecko khtml mozilla opera safari ubuntu debian fedora centos alpine intel nvidia oracle ibm cisco vmware
		openjdk hotspot temurin corretto graalvm jetty catalina coyote hikari hibernate jackson netty spring tomcat django flask celery gunicorn uvicorn werkzeug sidekiq puma
		stripe twilio sendgrid datadog splunk grafana prometheus okta auth cognito salesforce zendesk shopify paypal visa mastercard
		monday tuesday wednesday thursday friday saturday sunday january february march april june july august september october november december
		microsoft google facebook linkedin yahoo baidu yandex adobe samsung huawei lenovo motorola docker kubernetes kafka elasticsearch lucene solr jenkins gitlab github bitbucket atlassian jira
		jakarta joda jersey jaxb jdbc junit mockito kotlin groovy scala clojure haskell darwin mach linux windows macos solaris posix win unix
		huffman fourier euler cha rsa aes sha des ed addr conn chan reg req resp param params acl vpc iam sns sqs ecs eks rds emr kms arn aws gcp gcs gce
		max blue red hat north south east west lake snow slate diamond coral cadence law formation amplify snowball enclave enclaves nitro dolby hyperledger mainland malware contributor
		insights wan dkim canvas studio chime mechanical visual hellman hellmann diffie appium anthropic maker evasion eradication containment blueprint blueprints runbook zonal defense cris cram ena ses sap hana
		canada china india japan korea france germany italy spain brazil mexico australia russia israel egypt kenya greece romania english british american european asian african hong kong
		united states kingdom america europe africa asia pacific york angeles francisco virginia oregon ohio california ireland frankfurt singapore tokyo sydney mumbai inc llc ltd gmbh corp corporation`) {
		m[w] = true
	}
	return m
}()

// Brand is whether logs have w, in any case, next to other words with
// capitals without it being anyone's name, mostly: Jackson is a library.
func Brand(w string) bool { return brands[strings.ToLower(w)] }
