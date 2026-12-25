package cwlogs

import (
	"bytes"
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

	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// unsealing starts the name of a folder of plain events that isn't whole yet.
const unsealing = cache.Unfinished

// Unseal puts the sealed events in a log group's folder dir (see
// SealedGroups), with what has been pulled of the group, in plain text for
// good, if one of keys opens them: they are written to a folder of their own
// and read back, that takes the place it has in a run without a key, and the
// sealed ones are deleted. Files that none of the keys opens stay, and their
// hours are pulled again. Where such a run has pulled the group too, its own
// stay as they are, and the sealed ones only go if they have nothing that
// those don't. With look nothing is written. Unsealed counts files.
func Unseal(ctx context.Context, cacheDir, dir string, keys sealed.Keys, look bool) (u sealed.Unsealed, err error) {
	rel, err := filepath.Rel(filepath.Join(cacheDir, "cloudwatch-enc"), dir)
	if err != nil || !filepath.IsLocal(rel) {
		return u, fmt.Errorf("%s is not a log group's folder", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return u, err
	}
	defer root.Close()
	chunks := (&run{root: root}).chunkFiles(time.Time{}, time.Time{})
	g, err := sealedGroup(root, dir, keys)
	switch {
	case errors.Is(err, fs.ErrNotExist) && len(chunks) == 0:
		return u, nil // nothing was pulled yet
	case errors.Is(err, fs.ErrNotExist):
		u.Left = []string{fmt.Sprintf("the events in %s: the file that says what they are is missing", dir)}
		return u, nil
	case errors.Is(err, sealed.ErrKey), errors.Is(err, sealed.ErrNotSealed):
		u.Locked = max(len(chunks), 1)
		return u, nil
	case err != nil:
		return u, err
	}
	if look {
		u.Done = max(len(chunks), 1)
		return u, nil
	}
	lock, err := lockGroup(root, dir)
	if err != nil {
		return u, err
	}
	defer lock.Close()
	name := Scheme + g.Name
	st, err := g.loadState(root) // which finishes a commit that was cut short
	if err != nil {
		return u, err
	}

	all, err := os.OpenRoot(cacheDir)
	if err != nil {
		return u, err
	}
	defer all.Close()
	to := path.Join("cloudwatch", filepath.ToSlash(rel))
	plain := &Group{Name: g.Name, dir: filepath.Join(cacheDir, filepath.FromSlash(to)), sub: g.sub, c: &Client{}}
	there, err := plainThere(all, to, plain)
	if err != nil {
		u.Left = []string{fmt.Sprintf("the events of %s in %s: what a run without --encrypt-cache pulled of the group is in the way: %v", name, dir, err)}
		return u, nil
	}
	switch {
	case there == nil:
		if u, err = g.copyPlain(ctx, all, root, to, plain, st, keys); err != nil {
			return u, err
		}
	case !there.covers(st):
		u.Left = []string{fmt.Sprintf("the events of %s in %s: a run without --encrypt-cache pulled some of the group too, and the encrypted ones have some that those don't. To have these instead: local-athena cache clear --plain %s, then this again", name, dir, name)}
		return u, nil
	default:
		if u, err = g.openChunks(ctx, root, keys, nil); err != nil {
			return u, err
		}
	}
	if u.Locked > 0 {
		return u, nil
	}
	lock.Close()
	root.Close()
	from := path.Join("cloudwatch-enc", filepath.ToSlash(rel))
	if err := all.RemoveAll(from); err != nil {
		return u, err
	}
	for up := path.Dir(from); up != "." && up != "cloudwatch-enc" && all.Remove(up) == nil; up = path.Dir(up) {
	}
	return u, nil
}

// plainThere is what a run without a key has pulled of the group already, in
// the folder rel of the cache folder: nil for nothing, and then the folder is
// gone.
func plainThere(all *os.Root, rel string, g *Group) (*state, error) {
	root, err := all.OpenRoot(filepath.FromSlash(rel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	_, err = root.Lstat(g.stateName())
	if err == nil {
		lock, err := lockGroup(root, g.dir)
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		return g.loadState(root)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len((&run{root: root}).chunkFiles(time.Time{}, time.Time{})) > 0 {
		return &state{}, nil
	}
	root.Close()
	return nil, all.RemoveAll(rel)
}

// covers reports whether all the times that o says were pulled, st does too.
func (st *state) covers(o *state) bool {
	for _, s := range o.Spans {
		if _, missing := st.nextGap(s.Lo, s.Hi); missing {
			return false
		}
	}
	return true
}

// copyPlain writes the sealed events of g, whose folder is root and whose
// state is st, to the folder to of the cache folder, as plain's.
func (g *Group) copyPlain(ctx context.Context, all, root *os.Root, to string, plain *Group, st *state, keys sealed.Keys) (u sealed.Unsealed, err error) {
	tmp := path.Join(path.Dir(to), unsealing+path.Base(to))
	if err := all.RemoveAll(tmp); err != nil { // what one that was cut short left
		return u, err
	}
	if err := all.MkdirAll(tmp, 0o700); err != nil {
		return u, err
	}
	out, err := all.OpenRoot(tmp)
	if err != nil {
		return u, err
	}
	defer func() {
		out.Close()
		if err != nil {
			all.RemoveAll(tmp)
		}
	}()
	now := *st
	now.Files = nil
	for _, f := range st.Files {
		now.Files = append(now.Files, strings.TrimSuffix(f, ".sealed"))
	}
	u, err = g.openChunks(ctx, root, keys, func(file string, data []byte) error { return writeNew(out, file, data) })
	if err != nil {
		return u, err
	}
	if err := plain.saveState(out, &now); err != nil {
		return u, err
	}
	got, err := plain.readState(out)
	if err != nil {
		return u, err
	}
	a, err1 := json.Marshal(got)
	b, err2 := json.Marshal(now)
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		return u, errors.New("the plain copy of what was pulled doesn't read the same")
	}
	out.Close() // Windows moves no folder that is open
	return u, all.Rename(tmp, to)
}

// openChunks opens the sealed files of g's events under root, calls do, if
// there is one, with each one's name in plain text and what is in it, and
// counts them.
func (g *Group) openChunks(ctx context.Context, root *os.Root, keys sealed.Keys, do func(file string, data []byte) error) (u sealed.Unsealed, err error) {
	for _, rel := range (&run{root: root}).chunkFiles(time.Time{}, time.Time{}) {
		if err := ctx.Err(); err != nil {
			return u, err
		}
		file, ok := strings.CutSuffix(rel, ".sealed")
		if !ok {
			continue
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return u, err
		}
		data, err = keys.Open(data, g.sub+"/"+file)
		if errors.Is(err, sealed.ErrKey) || errors.Is(err, sealed.ErrNotSealed) {
			u.Locked++ // the state lists it, so a run without a key pulls its hour again
			continue
		}
		if err != nil {
			return u, err
		}
		if do != nil {
			if err := do(file, data); err != nil {
				return u, err
			}
		}
		u.Done++
	}
	u.Done = max(u.Done, 1)
	return u, nil
}

// writeNew writes data to a new file rel under root, and reads it back.
func writeNew(root *os.Root, rel string, data []byte) error {
	if err := root.MkdirAll(path.Dir(rel), 0o700); err != nil {
		return err
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	got, err := root.ReadFile(rel)
	if err == nil && !bytes.Equal(got, data) {
		err = fmt.Errorf("the plain copy of %s doesn't read the same", rel)
	}
	return err
}
