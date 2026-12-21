// Package relaykey is the key DuckDB signs its requests to a local-athena
// relay with: a plain-HTTP S3 endpoint on 127.0.0.1 that DuckDB reads logs
// through (s3sync's, for a bucket read in place; cwlogs', for CloudWatch
// events kept encrypted on disk).
//
// A Key is made for one run and kept nowhere: DuckDB gets it in a
// TEMPORARY SECRET, and the relay checks each request's AWS Signature
// Version 4 against it. Anything else on the machine that reaches the
// port, without the key, is refused.
package relaykey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Region is the region DuckDB signs for. Any would do: the relay checks
// it.
const Region = "us-east-1"

// EmptySHA256 is the SHA-256 of an empty body, which GET and HEAD send.
const EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// A Key is an access key ID and secret made for one run.
type Key struct {
	ID     string
	Secret string
}

// New makes a key.
func New() *Key {
	return &Key{ID: "LOCALATHENA" + randomHex(8), Secret: randomHex(32)}
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

// secretName is what a DuckDB secret may be called here.
var secretName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// SecretSQL is the statement that has DuckDB read the files under scope
// (an s3:// URI) from the relay at endpoint (host:port), signed with k.
func (k *Key) SecretSQL(name, endpoint, scope string) (string, error) {
	if !secretName.MatchString(name) {
		return "", fmt.Errorf("unexpected secret name %q", name)
	}
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	return "CREATE OR REPLACE TEMPORARY SECRET " + name + " (TYPE s3, KEY_ID " + q(k.ID) + ", SECRET " + q(k.Secret) +
		", REGION " + q(Region) + ", ENDPOINT " + q(endpoint) + ", URL_STYLE 'path', USE_SSL false, SCOPE " + q(scope) + ")", nil
}

// Redact takes the secret out of a message, such as an error DuckDB
// returned for SecretSQL's statement.
func (k *Key) Redact(s string) string { return strings.ReplaceAll(s, k.Secret, "[redacted]") }

// Verify checks a request's signature (AWS Signature Version 4, as S3
// takes it) against the key. rawPath and rawQuery are the request's
// target as sent, split at the "?".
func (k *Key) Verify(req *http.Request, rawPath, rawQuery string) error {
	auth, ok := strings.CutPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")
	if !ok {
		return errors.New("the request is not signed")
	}
	var cred, signed, sig string
	for _, part := range strings.Split(auth, ",") {
		n, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch n {
		case "Credential":
			cred = v
		case "SignedHeaders":
			signed = v
		case "Signature":
			sig = v
		}
	}
	scope := strings.Split(cred, "/")
	if len(scope) != 5 || !hmac.Equal([]byte(scope[0]), []byte(k.ID)) || scope[2] != Region || scope[3] != "s3" || scope[4] != "aws4_request" {
		return errors.New("the request is not signed with this run's key")
	}
	date := req.Header.Get("X-Amz-Date")
	t, err := time.Parse("20060102T150405Z", date)
	if err != nil || !strings.HasPrefix(date, scope[1]) {
		return errors.New("the request has no good X-Amz-Date")
	}
	if d := time.Since(t); d > 15*time.Minute || d < -15*time.Minute {
		return errors.New("the request was signed more than 15 minutes from now")
	}
	payload := req.Header.Get("X-Amz-Content-Sha256")
	if payload != EmptySHA256 && payload != "UNSIGNED-PAYLOAD" {
		return errors.New("the request has a body")
	}
	names := strings.Split(signed, ";")
	need := map[string]bool{"host": false, "x-amz-date": false, "x-amz-content-sha256": false}
	var headers strings.Builder
	for _, n := range names {
		if n != strings.ToLower(n) || n == "" {
			return errors.New("the request's signed headers can't be read")
		}
		if _, ok := need[n]; ok {
			need[n] = true
		}
		v := strings.Join(req.Header.Values(n), ",")
		if n == "host" {
			v = req.Host
		}
		headers.WriteString(n + ":" + strings.Join(strings.Fields(v), " ") + "\n")
	}
	for n, ok := range need {
		if !ok {
			return fmt.Errorf("the request's signature leaves out %s", n)
		}
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return errors.New("a query string that can't be read")
	}
	canonical := strings.Join([]string{req.Method, rawPath, CanonicalQuery(q), headers.String(), signed, payload}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + strings.Join(scope[1:], "/") + "\n" + hex.EncodeToString(sum[:])
	key := []byte("AWS4" + k.Secret)
	for _, s := range append(scope[1:], toSign) {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		key = m.Sum(nil)
	}
	if !hmac.Equal([]byte(hex.EncodeToString(key)), []byte(sig)) {
		return errors.New("the request's signature is wrong")
	}
	return nil
}

// CanonicalQuery is q as Signature Version 4 has it: sorted, and escaped
// as RFC 3986 says.
func CanonicalQuery(q url.Values) string {
	var parts []string
	for n, vs := range q {
		for _, v := range vs {
			parts = append(parts, Escape(n, true)+"="+Escape(v, true))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

// Escape escapes s as S3 signs it: all but letters, digits, -._~ and,
// unless slash is set, the slashes.
func Escape(s string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && !slash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
