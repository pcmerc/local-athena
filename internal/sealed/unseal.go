package sealed

import "errors"

// Keys are the keys that what is sealed for one purpose may have.
type Keys []*Key

// NewKeys derives them from cache keys.
func NewKeys(cacheKeys []string, purpose string) (Keys, error) {
	var ks Keys
	for _, k := range cacheKeys {
		key, err := NewKey(k, purpose)
		if err != nil {
			return nil, err
		}
		ks = append(ks, key)
	}
	return ks, nil
}

// Open decrypts data, sealed with SealFor for name, or with Seal when that is
// "", with whichever of the keys opens it. The error is ErrKey when none does,
// and ErrNotSealed for what isn't sealed at all.
func (ks Keys) Open(data []byte, name string) (plain []byte, err error) {
	err = ErrKey
	for _, k := range ks {
		if name == "" {
			plain, err = k.Open(data)
		} else {
			plain, err = k.OpenFor(data, name)
		}
		if !errors.Is(err, ErrKey) {
			return plain, err
		}
	}
	return nil, err
}

// Unsealed is what became of what was to be decrypted for good.
type Unsealed struct {
	// Done is how much was, or, when it was only looked at, can be.
	Done int
	// Locked is how much none of the keys opens. It stays as it is.
	Locked int
	// Left are others that stay as they are, and why.
	Left []string
}
