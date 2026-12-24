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
		lock, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return n, err
		}
		defer lock.Close()
		if ok, err := tryLock(lock); err != nil {
			return n, err
		} else if !ok {
			return n, fmt.Errorf("another local-athena is pulling the events in %s", dir)
		}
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

// finishCommit does what a commit that was cut short left undone, with the
// key the state has.
func finishCommit(root *os.Root, dir string, c *sealed.Change) error {
	sub := filepath.Base(dir)
	data, err := root.ReadFile(sealedState)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	plain, key, _, err := c.Open(data, sub+"/"+sealedState)
	if errors.Is(err, sealed.ErrNotSealed) {
		return nil
	}
	if err != nil || key == nil {
		return err
	}
	var st state
	if err := json.Unmarshal(plain, &st); err != nil {
		return fmt.Errorf("%s: %s can't be read: %w", dir, sealedState, err)
	}
	g := &Group{Name: st.Group, dir: dir, sub: sub, c: &Client{key: key}}
	_, err = g.loadState(root)
	return err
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
