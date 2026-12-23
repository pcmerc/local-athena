package team

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/private"
)

const (
	certFile = "cert.pem"
	keyFile  = "key.pem"
	// certLife is how long a self-signed certificate lasts; one with less
	// than certRenew left is replaced.
	certLife  = 397 * 24 * time.Hour
	certRenew = 30 * 24 * time.Hour
	maxNames  = 64
)

// Cert is the certificate the team address serves.
type Cert struct {
	TLS tls.Certificate
	// Fingerprint is the SHA-256 of the certificate, as browsers show it
	// (AB:CD:…), for teammates to check theirs against.
	Fingerprint string
	SelfSigned  bool
	// Made: the self-signed certificate was made (or remade) this time, so
	// its fingerprint is new.
	Made     bool
	NotAfter time.Time
	// Names are the host names and addresses it is good for.
	Names []string
	// Warning, if set, is something to tell the person about it (a key
	// file others can read, say).
	Warning string
}

// Fingerprint is the SHA-256 of a certificate's DER, in colon-separated
// upper-case hex.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// LoadCert loads a certificate and its key from PEM files, as from a CA or
// mkcert. It warns of a key others can read: its group too, unless
// groupReads says that is how it is shared with this process (a container,
// which runs as another user).
func LoadCert(certPath, keyPath string, groupReads bool) (*Cert, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if errors.Is(err, fs.ErrPermission) && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("cannot load the team certificate: %w (local-athena runs as user %d)", err, os.Getuid())
	}
	if err != nil {
		return nil, fmt.Errorf("cannot load the team certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("cannot read the team certificate: %w", err)
	}
	c := &Cert{TLS: pair, Fingerprint: Fingerprint(leaf.Raw), NotAfter: leaf.NotAfter, Names: certNames(leaf)}
	others, fix := fs.FileMode(0o077), "chmod 600"
	if groupReads {
		others, fix = 0o007, "chmod 640"
	}
	if fi, err := os.Stat(keyPath); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&others != 0 {
		c.Warning = fmt.Sprintf("others on this computer can read the key %s (%v); run %s on it", keyPath, fi.Mode().Perm(), fix)
	}
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("the team certificate %s ran out on %s", certPath, leaf.NotAfter.Format("2006-01-02"))
	}
	return c, nil
}

func certNames(c *x509.Certificate) []string {
	names := append([]string(nil), c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// SelfSigned returns the team folder's self-signed certificate, made the
// first time, and made again when it is close to running out or does not
// cover a name or address in names (host names or IP addresses). Keeping
// it keeps its fingerprint, so teammates check it once.
func SelfSigned(dir string, names []string, now time.Time) (*Cert, error) {
	want := tidyNames(names)
	cp, kp := filepath.Join(dir, certFile), filepath.Join(dir, keyFile)
	old, err := loadOwn(cp, kp)
	if err != nil {
		return nil, err
	}
	if old != nil && old.NotAfter.Sub(now) > certRenew && covers(old.Names, want) {
		return old, nil
	}
	if old != nil {
		// Keep what the old one was good for: a laptop that moves between
		// networks goes back to its old addresses.
		want = tidyNames(append(want, old.Names...))
	}
	if len(want) > maxNames {
		want = want[:maxNames]
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "local-athena team " + host, Organization: []string{"local-athena"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range want {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	// The key first: a certificate without its key is no use.
	if err := writeFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})); err != nil {
		return nil, err
	}
	if err := writeFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, err
	}
	c, err := loadOwn(cp, kp)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("the team certificate was saved but could not be read back")
	}
	c.Made = true
	return c, nil
}

// loadOwn loads the team folder's own certificate, or nil if there is none
// (or what is there is not one).
func loadOwn(cp, kp string) (*Cert, error) {
	for _, p := range []string{cp, kp} {
		err := private.CheckFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the team certificate is not safe to use: %w", err)
		}
	}
	if fi, err := os.Stat(kp); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("others on this computer can read the team key %s (%v); run chmod 600 on it", kp, fi.Mode().Perm())
	}
	pair, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		return nil, nil // made again
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil
	}
	return &Cert{TLS: pair, Fingerprint: Fingerprint(leaf.Raw), SelfSigned: true, NotAfter: leaf.NotAfter, Names: certNames(leaf)}, nil
}

func tidyNames(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if ip := net.ParseIP(strings.Trim(n, "[]")); ip != nil {
			if ip.IsUnspecified() {
				continue
			}
			n = ip.String()
		} else if n == "" || n == "*" || strings.ContainsAny(n, " /\\:*") {
			continue
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func covers(have, want []string) bool {
	set := map[string]bool{}
	for _, n := range have {
		set[n] = true
	}
	for _, n := range want {
		if !set[n] {
			return false
		}
	}
	return true
}

// LocalNames are the names and addresses this computer can be reached by,
// for its certificate: its host name (and host.local), localhost, and the
// addresses of its network interfaces.
func LocalNames() []string {
	names := []string{"localhost", "127.0.0.1", "::1"}
	if h, err := os.Hostname(); err == nil && h != "" {
		h = strings.ToLower(h)
		names = append(names, h)
		if !strings.Contains(h, ".") {
			names = append(names, h+".local")
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() && !ipn.IP.IsLinkLocalMulticast() {
				names = append(names, ipn.IP.String())
			}
		}
	}
	return names
}

// LANAddress is this computer's first private network address (IPv4 if it
// has one), for links when listening on every address, or "".
func LANAddress() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var v6 string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() || !ipn.IP.IsPrivate() {
			continue
		}
		if ipn.IP.To4() != nil {
			return ipn.IP.String()
		}
		if v6 == "" {
			v6 = ipn.IP.String()
		}
	}
	return v6
}
