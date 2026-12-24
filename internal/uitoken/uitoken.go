// Package uitoken keeps the web UI's link token in the cache folder, for
// --keep-token: the link, and a reload of a page opened with it, keep
// working when local-athena restarts, until "local-athena token reset"
// makes a new one.
//
// The file is this user's alone, as the redaction key is: someone who could
// read it could query the logs through the web UI, and someone who could
// change it could pick the token.
package uitoken

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/private"
)

// File is the token's file name in the cache folder.
const File = "ui.token"

// valid is a token as New makes them, or longer: what a page takes from
// the #token= of its link.
var valid = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

// New makes a token: 24 random bytes, as 32 characters of base64url.
func New() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand doesn't fail on supported systems
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Open reads the token kept in dir, making one the first time.
func Open(dir string) (string, error) {
	p := filepath.Join(dir, File)
	tok, err := read(p)
	if errors.Is(err, fs.ErrNotExist) {
		if err = write(dir, p, New(), false); err == nil || errors.Is(err, fs.ErrExist) {
			tok, err = read(p) // another local-athena starting now may have made it first
		}
	}
	return tok, err
}

// Reset puts a new token in dir in place of the one there, if any. A
// local-athena that keeps its token (see Watch) takes the new one within a
// few seconds, and stops taking the old.
func Reset(dir string) error {
	return write(dir, filepath.Join(dir, File), New(), true)
}

// busyFor is how long whenFree waits for the token's file.
const busyFor = time.Second

// whenFree does f, again for a moment while another local-athena has the
// token's file open: one reads it every WatchEvery, for "token reset" to
// replace it at any time.
func whenFree(f func() error) error {
	for end := time.Now().Add(busyFor); ; time.Sleep(5 * time.Millisecond) {
		if err := f(); err == nil || !busy(err) || time.Now().After(end) {
			return err
		}
	}
}

// read reads the token in p, refusing a file that isn't this user's alone.
func read(p string) (tok string, err error) {
	err = whenFree(func() error {
		tok, err = readNow(p)
		return err
	})
	return tok, err
}

func readNow(p string) (string, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if err := private.CheckFileInfo(p, fi); err != nil {
		return "", err
	}
	// Windows has no such modes: its AppData is the user's own.
	if perm := fi.Mode().Perm(); runtime.GOOS != "windows" && perm&0o077 != 0 {
		return "", fmt.Errorf("others can read %s (%v), and could open the web UI with it: run local-athena token reset to make a new one", p, perm)
	}
	if fi.Size() > 1024 {
		return "", fmt.Errorf("%s is not a token local-athena made: run local-athena token reset to make a new one", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if !valid.MatchString(tok) {
		return "", fmt.Errorf("%s is not a token local-athena made: run local-athena token reset to make a new one", p)
	}
	return tok, nil
}

// write writes tok to p, in full to a file of its own first so that a
// local-athena reading it sees either the old token or the whole new one.
// Without replace it never writes over a token already there.
func write(dir, p, tok string, replace bool) error {
	f, err := os.CreateTemp(dir, ".ui-token-*.tmp") // 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.WriteString(tok + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if replace {
		// A link where the token was is replaced, not followed.
		return whenFree(func() error { return os.Rename(tmp, p) })
	}
	if err := os.Link(tmp, p); err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	// No hard links here: write it in place, refusing one already there.
	w, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = w.WriteString(tok + "\n")
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	return err
}

// WatchEvery is how often Watch reads the token again.
var WatchEvery = 2 * time.Second

// Watch reads the token in dir again every WatchEvery until ctx is done,
// starting from tok, and calls changed with the new one when it changes:
// after local-athena token reset, or when the file is removed (a new one is
// made). If it can no longer be read safely (someone else can read or
// change it now), changed gets a token of this run's own, kept nowhere, so
// that the one in the file stops working, and err says why; that token
// never works again in this run, even once the file is put right, as it
// may have got out. A new one (local-athena token reset) is taken.
func Watch(ctx context.Context, dir, tok string, changed func(tok string, err error)) {
	t := time.NewTicker(WatchEvery)
	defer t.Stop()
	var off string // the token given up, if any
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		next, err := Open(dir)
		switch {
		case err != nil && off != "":
			continue // off the file already: said once
		case err != nil:
			off, tok = tok, New()
			changed(tok, err)
		case next == off || next == tok:
			continue
		default:
			off, tok = "", next
			changed(tok, nil)
		}
	}
}
