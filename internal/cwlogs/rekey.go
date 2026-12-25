package cwlogs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// KeyPurpose is what the key of sealed events is for.
const KeyPurpose = "cloudwatch"

// sealedState is the name of a group's sealed state.
const sealedState = ".state.sealed"

// Rekey gives the sealed events in a log group's folder dir, and its state,
// the new key, and counts the files by which key they had. The state is the
// last, so it has the old key until the events have the new one. Files that
// none of the keys opens stay as they are. With look nothing is written, and
// only the state is looked at, or an event's file where there is none.
func Rekey(ctx context.Context, dir string, c *sealed.Change, look bool) (n map[sealed.State]int, err error) {
	n = map[sealed.State]int{}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return n, err
	}
	defer root.Close()
	sub := filepath.Base(dir)
	if look {
		st, err := c.File(root, sealedState, sub+"/"+sealedState, true)
		if errors.Is(err, sealed.ErrNotSealed) {
			err = nil // damaged
		}
		if err == nil {
			n[st]++
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return n, err
		}
	} else {
		lock, err := lockGroup(root, dir)
		if err != nil {
			return n, err
		}
		defer lock.Close()
		if err := finishCommit(root, dir, c); err != nil {
			return n, err
		}
	}
	for _, rel := range (&run{root: root}).chunkFiles(time.Time{}, time.Time{}) {
		plain, ok := strings.CutSuffix(rel, ".sealed")
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return n, err
		}
		st, err := c.File(root, rel, sub+"/"+plain, look)
		if err != nil && !errors.Is(err, sealed.ErrNotSealed) {
			return n, err
		}
		n[st]++
		if look {
			return n, nil
		}
	}
	if look {
		return n, nil
	}
	st, err := c.File(root, sealedState, sub+"/"+sealedState, false)
	if errors.Is(err, fs.ErrNotExist) {
		return n, nil
	}
	if errors.Is(err, sealed.ErrNotSealed) {
		err = nil
	}
	if err == nil {
		n[st]++
	}
	return n, err
}

// lockGroup keeps others from pulling into dir until the file it returns is
// closed.
func lockGroup(root *os.Root, dir string) (*os.File, error) {
	lock, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	ok, err := tryLock(lock)
	if err == nil && !ok {
		err = fmt.Errorf("another local-athena is pulling the events in %s", dir)
	}
	if err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// finishCommit does what a commit that was cut short left undone, with the
// key the state has.
func finishCommit(root *os.Root, dir string, c *sealed.Change) error {
	g, err := sealedGroup(root, dir, append(sealed.Keys{c.To()}, c.Old()...))
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, sealed.ErrKey), errors.Is(err, sealed.ErrNotSealed):
		return nil
	case err != nil:
		return err
	}
	_, err = g.loadState(root)
	return err
}

// sealedGroup is the log group whose sealed events are in dir, as its state
// says, with the one of keys that opens that.
func sealedGroup(root *os.Root, dir string, keys sealed.Keys) (*Group, error) {
	data, err := root.ReadFile(sealedState)
	if err != nil {
		return nil, err
	}
	sub := filepath.Base(dir)
	for _, k := range keys {
		plain, err := k.OpenFor(data, sub+"/"+sealedState)
		if errors.Is(err, sealed.ErrKey) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var st state
		if err := json.Unmarshal(plain, &st); err != nil {
			return nil, fmt.Errorf("%s: %s can't be read: %w", dir, sealedState, err)
		}
		return &Group{Name: st.Group, dir: dir, sub: sub, c: &Client{key: k}}, nil
	}
	return nil, sealed.ErrKey
}

// SealedGroups lists the folders of the log groups with sealed events in the
// cache folder.
func SealedGroups(cacheDir string) ([]string, error) {
	top := filepath.Join(cacheDir, "cloudwatch-enc")
	root, err := os.OpenRoot(top)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	at := []string{"."}
	for range 3 { // account, region, group
		var next []string
		for _, dir := range at {
			ents, err := fs.ReadDir(root.FS(), dir)
			if err != nil {
				return nil, err
			}
			for _, e := range ents {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
					next = append(next, path.Join(dir, e.Name()))
				}
			}
		}
		at = next
	}
	for i := range at {
		at[i] = filepath.Join(top, filepath.FromSlash(at[i]))
	}
	return at, nil
}
