package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
)

func newFlags() (*cli, *flag.FlagSet) {
	var c cli
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.flags(fs)
	return &c, fs
}

func TestFlagsFromEnv(t *testing.T) {
	env := map[string]string{
		"LOCAL_ATHENA_HOST":       "0.0.0.0",
		"LOCAL_ATHENA_NO_BROWSER": "true",
		"LOCAL_ATHENA_CACHE_DIR":  "/cache",
		"LOCAL_ATHENA_PORT":       "9000",
		"LOCAL_ATHENA_VERSION":    "0.2.1", // not --version
		"LOCAL_ATHENA_E":          "SELECT 1",
	}
	c, fs := newFlags()
	if err := flagsFromEnv(fs, func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	// The command line still wins over the environment.
	pos, err := parseArgs(fs, []string{"/data", "--port", "8000"})
	if err != nil {
		t.Fatal(err)
	}
	if c.host != "0.0.0.0" || !c.noBrowser || c.cacheDir != "/cache" || c.port != 8000 {
		t.Fatalf("got host=%q noBrowser=%v cacheDir=%q port=%d", c.host, c.noBrowser, c.cacheDir, c.port)
	}
	if c.showVersion || c.execute != "" {
		t.Fatalf("version/-e taken from the environment: %v %q", c.showVersion, c.execute)
	}
	if len(pos) != 1 || pos[0] != "/data" {
		t.Fatalf("pos = %v", pos)
	}

	_, fs = newFlags()
	err = flagsFromEnv(fs, func(k string) string {
		if k == "LOCAL_ATHENA_PORT" {
			return "lots"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "LOCAL_ATHENA_PORT") {
		t.Fatalf("bad value: %v", err)
	}
}

func TestParseArgsAnyOrder(t *testing.T) {
	c, fs := newFlags()
	pos, err := parseArgs(fs, []string{"--repl", "./logs", "--limit", "5", "--", "-odd"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.repl || c.limit != 5 || strings.Join(pos, "|") != "./logs|-odd" {
		t.Fatalf("repl=%v limit=%d pos=%v", c.repl, c.limit, pos)
	}
}

func TestOpenGeoIP(t *testing.T) {
	cache := t.TempDir()
	if db, err := openGeoIP("", cache); db != nil || err != nil {
		t.Errorf("empty cache: %v %v", db, err)
	}
	if _, err := openGeoIP(filepath.Join(cache, "missing.mmdb"), cache); err == nil {
		t.Error("missing file: no error")
	}
	bad := filepath.Join(cache, "bad.mmdb")
	if err := os.WriteFile(bad, []byte("not a database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openGeoIP(bad, cache); err == nil {
		t.Error("bad file: no error")
	}
	if err := os.Mkdir(filepath.Join(cache, "geoip"), 0o755); err != nil {
		t.Fatal(err)
	}
	geoiptest.Write(t, filepath.Join(cache, "geoip", geoip.DBIPFile("country")), "DBIP-Country-Lite",
		map[string]mmdbtype.Map{"203.0.113.0/24": geoiptest.Country("US", "United States")})
	db, err := openGeoIP("", cache)
	if err != nil || db == nil {
		t.Fatalf("downloaded: %v %v", db, err)
	}
	defer db.Close()
	if db.Lookup("203.0.113.9").Country != "US" || db.Attribution() == "" {
		t.Errorf("downloaded: %+v", db.Lookup("203.0.113.9"))
	}
	for _, off := range []string{"off", "OFF", " none "} {
		if db, err := openGeoIP(off, cache); db != nil || err != nil {
			t.Errorf("%q: %v %v", off, db, err)
		}
	}
	db2, err := openGeoIP(" "+filepath.Join(cache, "geoip")+" , ", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db2.Close()
}
