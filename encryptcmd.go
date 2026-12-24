package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// encryption is what --encrypt-cache gives a run: the key.
type encryption struct{ key string }

// checkEncrypt refuses what --encrypt-cache can't go with.
func checkEncrypt(c *cli, pos []string) error {
	if !c.encrypt.On {
		return nil
	}
	for _, p := range pos {
		if strings.HasPrefix(p, "env:") || strings.HasPrefix(p, "file:") {
			return fmt.Errorf("%s reads as a log source here: write --encrypt-cache=%s, with an = (after a space the flag stands alone, and takes its key from the keychain)", p, p)
		}
	}
	if c.lazy {
		return errors.New("--encrypt-cache encrypts the imported logs, and --lazy imports nothing: drop one of them")
	}
	return nil
}

// cacheKey finds the key, for --encrypt-cache; nil without it.
func (c *cli) cacheKey() (*encryption, error) {
	if !c.encrypt.On {
		return nil, nil
	}
	key, created, err := c.encrypt.Key()
	if err != nil {
		return nil, err
	}
	if created {
		eprintf("Made a key for --encrypt-cache and put it in this machine's keychain (%s / %s). The encrypted cache can't be read without it, and it is kept nowhere else.\n",
			cachekey.Service, cachekey.Account)
	}
	eprintf("The cache is encrypted, with the key in %s\n", c.encrypt.Where())
	return &encryption{key: key}, nil
}

// apply sets the engine up to encrypt. The cleanup removes the folder an
// in-memory run spills to.
func (enc *encryption) apply(o *engine.Options, cacheDir string) (func(), error) {
	o.EncryptionKey = enc.key
	o.ExtensionDir = filepath.Join(cacheDir, "duckdb-extensions")
	o.FetchExtension = func(ctx context.Context, version, platform, name, dir string) (string, error) {
		eprintf("Downloading DuckDB's %s extension (signed by DuckDB), which writing an encrypted cache needs…\n", name)
		return (&duckext.Fetcher{}).Fetch(ctx, version, platform, name, dir)
	}
	k, err := sealed.NewKey(enc.key, "events")
	if err != nil {
		return nil, err
	}
	o.EventsKey = k
	if o.DBPath != "" {
		return func() {}, nil // it spills next to the cache file
	}
	// --no-cache: a folder of this run's own, as another run may spill too.
	dir, err := os.MkdirTemp(cacheDir, ".tmp-")
	if err != nil {
		return nil, err
	}
	o.TempDir = dir
	return func() { os.RemoveAll(dir) }, nil
}

// warnPlain says that what an earlier run without --encrypt-cache left
// at path is still there, in plain text: it is not this run's to delete.
// source is what "cache clear" is given to do it.
func warnPlain(path, what, source string) {
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	if st.IsDir() {
		if ents, err := os.ReadDir(path); err != nil || len(ents) == 0 {
			return
		}
	}
	if strings.Contains(source, "*") {
		source = "'" + source + "'"
	}
	eprintf("%s, in plain text, are still at %s. To remove them: local-athena cache clear --plain %s (--cache-max-age does once no run has used them for that long)\n", what, path, source)
}
