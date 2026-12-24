package sealed

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
)

// A State is which of the keys of a change something is encrypted with.
type State int

const (
	// Unknown: none of them, or it is damaged.
	Unknown State = iota
	// Old is one of the old ones.
	Old
	// New is the new one already.
	New
)

// A Change is a change of the cache key, for what is sealed for one purpose.
type Change struct {
	old []*Key
	to  *Key
}

// NewChange is the change from any of the cache keys old to the key to.
func NewChange(old []string, to, purpose string) (*Change, error) {
	c := &Change{}
	for _, k := range old {
		key, err := NewKey(k, purpose)
		if err != nil {
			return nil, err
		}
		c.old = append(c.old, key)
	}
	var err error
	c.to, err = NewKey(to, purpose)
	return c, err
}

// To is the new key.
func (c *Change) To() *Key { return c.to }

// Old are the old ones.
func (c *Change) Old() []*Key { return slices.Clone(c.old) }

// Open decrypts data, sealed with SealFor for name, or with Seal when that is
// "", with whichever of the keys opens it: key, nil when none does. The error
// is ErrNotSealed for what isn't sealed at all.
func (c *Change) Open(data []byte, name string) (plain []byte, key *Key, state State, err error) {
	for i, k := range append([]*Key{c.to}, c.old...) {
		if name == "" {
			plain, err = k.Open(data)
		} else {
			plain, err = k.OpenFor(data, name)
		}
		switch {
		case err == nil && i == 0:
			return plain, k, New, nil
		case err == nil:
			return plain, k, Old, nil
		case !errors.Is(err, ErrKey):
			return nil, nil, Unknown, err
		}
	}
	return nil, nil, Unknown, nil
}

// Seal encrypts plain with the new key, as Open takes it.
func (c *Change) Seal(plain []byte, name string) ([]byte, error) {
	if name == "" {
		return c.to.Seal(plain)
	}
	return c.to.SealFor(plain, name)
}

// maxFile is the most of a sealed file that is read.
const maxFile = MaxPlain + 1<<10

// File gives the file rel in root, sealed for name (see Open), the new key,
// and says which it had. The file is written whole under another name, read
// back, and then takes the old one's place, with its time. With look nothing
// is written.
func (c *Change) File(root *os.Root, rel, name string, look bool) (State, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		return Unknown, err
	}
	if !fi.Mode().IsRegular() {
		return Unknown, fmt.Errorf("%s is not a plain file", rel)
	}
	if fi.Size() > maxFile {
		return Unknown, ErrTooLarge
	}
	data, err := readAll(root, rel)
	if err != nil {
		return Unknown, err
	}
	plain, _, state, err := c.Open(data, name)
	if err != nil {
		return state, fmt.Errorf("%s: %w", rel, err)
	}
	if state != Old || look {
		return state, nil
	}
	if data, err = c.Seal(plain, name); err != nil {
		return state, err
	}
	tmp := path.Join(path.Dir(rel), ".rekey-"+path.Base(rel))
	if err = c.write(root, tmp, name, data, plain); err == nil {
		err = root.Chtimes(tmp, fi.ModTime(), fi.ModTime())
	}
	if err == nil {
		err = root.Rename(tmp, rel)
	}
	if err != nil {
		root.Remove(tmp)
		return state, fmt.Errorf("%s: %w", rel, err)
	}
	return state, nil
}

// write writes data, which is plain sealed, to the file rel, and sees that it
// reads the same.
func (c *Change) write(root *os.Root, rel, name string, data, plain []byte) error {
	if err := root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if data, err = readAll(root, rel); err != nil {
		return err
	}
	got, _, state, err := c.Open(data, name)
	if err == nil && (state != New || !bytes.Equal(got, plain)) {
		err = errors.New("the copy with the new key doesn't read the same")
	}
	return err
}

func readAll(root *os.Root, rel string) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = ErrTooLarge
	}
	return b, err
}
