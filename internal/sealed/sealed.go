// Package sealed encrypts the small files local-athena keeps next to an
// encrypted cache (the dashboard's timeline notes, silences and closed
// findings, saved queries, the team's access log), so that with --encrypt-cache nothing taken
// from the logs is left on disk in plain text.
//
// A sealed file is a header, a random nonce and AES-256-GCM ciphertext. The
// key is derived from the cache key with HKDF-SHA256, a different one for
// each purpose, so the same cache key never encrypts two kinds of file
// under one AES key; the purpose is also bound to the ciphertext, so a
// sealed file of one kind cannot be passed off as another.
package sealed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// header starts every sealed file.
var header = []byte("local-athena sealed v1\n")

// ErrNotSealed: the data is not a sealed file (a plain one, say).
var ErrNotSealed = errors.New("not an encrypted file")

// ErrKey: the data is sealed, but not with this key, or was changed.
var ErrKey = errors.New("encrypted with another key, or damaged")

// ErrTooLarge: there is more to seal than one sealed file holds.
var ErrTooLarge = errors.New("too large to encrypt in one file")

// MaxPlain is the most one sealed file holds: far more than local-athena
// writes to one (a CloudWatch chunk is a few MiB), and small enough that a
// sealed file's size can't overflow an int, even a 32-bit one, nor pass
// what AES-GCM can encrypt under one nonce.
const MaxPlain = 1 << 30

// A Key seals and opens files of one purpose.
type Key struct {
	aead    cipher.AEAD
	names   []byte // what Name keys names with
	purpose string
}

// NewKey derives the key for purpose from the cache key.
func NewKey(cacheKey, purpose string) (*Key, error) {
	if cacheKey == "" {
		return nil, errors.New("no key")
	}
	k, err := hkdf.Key(sha256.New, []byte(cacheKey), []byte("local-athena"), "sealed file: "+purpose, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	names, err := hkdf.Key(sha256.New, []byte(cacheKey), []byte("local-athena"), "sealed name: "+purpose, 32)
	if err != nil {
		return nil, err
	}
	return &Key{aead: aead, names: names, purpose: purpose}, nil
}

// Derive makes 32 bytes of the cache key, for a purpose whose encryption is
// done elsewhere (in the web page, say): no key here is made the same way,
// and the cache key can't be told from them.
func Derive(cacheKey, purpose string) ([]byte, error) {
	if cacheKey == "" {
		return nil, errors.New("no key")
	}
	return hkdf.Key(sha256.New, []byte(cacheKey), []byte("local-athena"), "key for elsewhere: "+purpose, 32)
}

// Name is a file name for what is called name: always the same with this
// key, and telling nothing of name without it.
func (k *Key) Name(name string) string {
	h := hmac.New(sha256.New, k.names)
	h.Write([]byte(name))
	return hex.EncodeToString(h.Sum(nil)[:NameLen/2])
}

// NameLen is how long what Name returns is.
const NameLen = 32

// Seal encrypts plain.
func (k *Key) Seal(plain []byte) ([]byte, error) { return k.seal(plain, k.purpose) }

// Open decrypts what Seal made.
func (k *Key) Open(data []byte) ([]byte, error) { return k.open(data, k.purpose) }

// SealFor is Seal for the file called name: what it makes opens only
// with OpenFor and the same name, so that one sealed file of a kind can't
// be passed off as another (moved over it, say).
func (k *Key) SealFor(plain []byte, name string) ([]byte, error) {
	return k.seal(plain, k.purpose+"\x00"+name)
}

// OpenFor decrypts what SealFor made for name.
func (k *Key) OpenFor(data []byte, name string) ([]byte, error) {
	return k.open(data, k.purpose+"\x00"+name)
}

// Overhead is how many bytes longer a sealed file is than what it holds.
func (k *Key) Overhead() int { return len(header) + k.aead.NonceSize() + k.aead.Overhead() }

func (k *Key) seal(plain []byte, aad string) ([]byte, error) {
	if len(plain) > MaxPlain {
		return nil, ErrTooLarge
	}
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(plain)+k.Overhead())
	out = append(append(out, header...), nonce...)
	return k.aead.Seal(out, nonce, plain, []byte(aad)), nil
}

func (k *Key) open(data []byte, aad string) ([]byte, error) {
	if !IsSealed(data) {
		return nil, ErrNotSealed
	}
	data = data[len(header):]
	n := k.aead.NonceSize()
	if len(data) < n+k.aead.Overhead() {
		return nil, ErrKey
	}
	plain, err := k.aead.Open(nil, data[:n], data[n:], []byte(aad))
	if err != nil {
		return nil, ErrKey
	}
	return plain, nil
}

// IsSealed reports whether data starts as a sealed file does.
func IsSealed(data []byte) bool { return bytes.HasPrefix(data, header) }
