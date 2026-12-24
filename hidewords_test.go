package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

var testPeople = strings.Fields("quimby zelda frobish wexlar jorund thaddea ombrose kestwin vandrel pellworth ruskov ilmarie")

// wordsLog is a file of CloudWatch events, gzipped, and the name it has:
// orbitdb and shardz are in every one, and somebody else each time.
func wordsLog(t *testing.T, rows int) (name string, gz []byte) {
	t.Helper()
	at := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Hour)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	enc := json.NewEncoder(z)
	for i := range rows {
		who := testPeople[i/2%len(testPeople)]
		msg := fmt.Sprintf("saved to orbitdb for %s in %d ms", who, i)
		if i%2 == 1 {
			msg = fmt.Sprintf(`{"level":"info","msg":"saved chart of %s","shardzCount":%d}`, who, i)
		}
		if err := enc.Encode(map[string]any{"timestamp": at.UnixMilli() + int64(i), "ingestionTime": at.UnixMilli() + int64(i) + 900,
			"logGroup": "/ecs/shop", "logStream": "a", "id": fmt.Sprint("id", i), "message": msg}); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return at.Format("2006/01/02/20060102T15") + "_x_000001.cw-cloudwatch.gz", b.Bytes()
}

// holds are the files under dir that have one of these words, gzipped or
// not, by their path in it.
func holds(t *testing.T, dir string, words ...string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		has := slices.ContainsFunc(words, func(w string) bool { return bytes.Contains(b, []byte(w)) })
		if rel, _ := filepath.Rel(dir, p); has || strings.HasSuffix(p, ".gz") {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hideWords(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return stdout(t, func() error { return runMain(append([]string{"words"}, args...), "hide") })
}

func hideFileOf(t *testing.T, lines string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The list has the app's words and nobody's name, every line of it is
// commented out, and nothing of the run stays.
func TestHideWords(t *testing.T) {
	ownConfig(t)
	logs, cache := filepath.Join(t.TempDir(), "words"), t.TempDir()
	name, gz := wordsLog(t, 240)
	file := filepath.Join(logs, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, gz, 0o600); err != nil {
		t.Fatal(err)
	}
	rules := hideFileOf(t, "strict messages\n")
	out, err := hideWords(t, logs, "--hide-paths", rules, "--cache-dir", cache)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"\n# 120 messages: saved to {hidden} for {hidden} in {hidden} ms\n#words orbitdb\n",
		"\n# 120 messages: {\"level\":\"info\",\"msg\":\"saved chart of {hidden}\",\"{hidden}\":\"{hidden}\"}\n#words shardz\n"} {
		if !strings.Contains(out, s) {
			t.Errorf("no %q in\n%s", s, out)
		}
	}
	for _, who := range testPeople {
		if strings.Contains(out, who) {
			t.Errorf("%s is listed:\n%s", who, out)
		}
	}
	if r, err := hidepaths.Parse([]byte(out), nil); err != nil || r.Active() || len(r.List()) != 0 {
		t.Errorf("the draft does something by itself: %v", err)
	}
	if left := holds(t, cache, append(slices.Clone(testPeople), "orbitdb", "shardz", "saved")...); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	if ents, _ := os.ReadDir(filepath.Join(cache, "db")); len(ents) > 0 {
		t.Errorf("left in db: %v", ents)
	}

	// With the # off they aren't hidden any more.
	rules = hideFileOf(t, "strict messages\n"+strings.ReplaceAll(out, "\n#words ", "\nwords "))
	out, err = hideWords(t, logs, "--hide-paths", rules, "--cache-dir", cache, "--format", "json")
	var h hidepaths.Heard
	if err != nil || json.Unmarshal([]byte(out), &h) != nil || len(h.Words) != 0 || h.Others != len(testPeople) || h.Messages != 240 {
		t.Errorf("with the words allowed: %v\n%s", err, out)
	}

	for _, r := range []string{hideFileOf(t, "/patients/*\n"), hideFileOf(t, ""), "off"} {
		if out, err := hideWords(t, logs, "--hide-paths", r, "--cache-dir", cache); err != errNotStrict || out != "" {
			t.Errorf("without strict messages: %v %q", err, out)
		}
	}
	// A folder called words is named with its path.
	t.Chdir(filepath.Dir(logs))
	if out, err = hideWords(t, "words", "--hide-paths", rules, "--cache-dir", cache); err != nil || out != "" {
		t.Errorf("words words: %v %q", err, out)
	}
	if out, err = stdout(t, func() error {
		return runMain([]string{"./words", "--hide-paths", rules, "--cache-dir", cache}, "hide")
	}); err != nil || strings.Contains(out, "#words") {
		t.Errorf("./words: %v %q", err, out)
	}
}

// bucket serves one object of the bucket logs, and counts how often.
type bucket struct {
	key  string
	body []byte
	gets atomic.Int32
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/logs/"+b.key:
		b.gets.Add(1)
		http.ServeContent(w, r, "", time.Now(), bytes.NewReader(b.body))
	case r.URL.Query().Get("list-type") == "2":
		type object struct {
			Key          string
			LastModified time.Time
			ETag         string
			Size         int
		}
		var list struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Name     string
			KeyCount int
			Contents []object
		}
		list.Name = "logs"
		if strings.HasPrefix(b.key, r.URL.Query().Get("prefix")) {
			list.KeyCount, list.Contents = 1, []object{{b.key, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), `"x"`, len(b.body)}}
		}
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(list)
	default:
		http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", 404)
	}
}

// Logs that are downloaded for the list don't stay, and what other runs
// downloaded isn't touched.
func TestHideWordsS3(t *testing.T) {
	ownConfig(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "x")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	name, gz := wordsLog(t, 240)
	b := &bucket{key: "app/" + name, body: gz}
	srv := httptest.NewServer(b)
	defer srv.Close()
	cache, rules := t.TempDir(), hideFileOf(t, "strict messages\n")
	flags := []string{"s3://logs/app/", "--cache-dir", cache, "--s3-endpoint", srv.URL}
	query := func(more ...string) {
		t.Helper()
		if out, err := stdout(t, func() error {
			return runMain(append(slices.Concat(flags, more), "--format", "csv", "-e", "SELECT count(*) FROM cloudwatch_logs"), "")
		}); err != nil || !strings.Contains(out, "240") {
			t.Fatalf("%v %q", err, out)
		}
	}
	words := func(gets int32, more ...string) {
		t.Helper()
		before := b.gets.Load()
		out, err := hideWords(t, append(slices.Concat(flags, more), "--hide-paths", rules)...)
		if err != nil || !strings.Contains(out, "\n#words orbitdb\n") {
			t.Errorf("%v\n%s", err, out)
		}
		if n := b.gets.Load() - before; n != gets {
			t.Errorf("it downloaded %d files, want %d", n, gets)
		}
		if ents, _ := filepath.Glob(filepath.Join(cache, "db", ".copy-*")); len(ents) > 0 {
			t.Errorf("left behind: %v", ents)
		}
	}
	words(1) // the first run there is
	if left := holds(t, cache, testPeople...); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	query("--hide-paths", rules) // downloads, and deletes, its own
	words(1)
	if left := holds(t, cache, testPeople...); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	// Those that are kept are read where they are.
	query("--hide-paths", rules, "--keep-downloads", "--rebuild")
	kept := holds(t, cache, testPeople...)
	words(0, "--keep-downloads")
	words(1)
	if now := holds(t, cache, testPeople...); len(kept) != 1 || !slices.Equal(now, kept) {
		t.Errorf("kept %v, now %v", kept, now)
	}
}

func TestWordsDraft(t *testing.T) {
	h := hidepaths.Heard{Messages: 9000}
	for i := range maxWordsListed + 5 {
		h.Words = append(h.Words, hidepaths.HeardWord{Word: fmt.Sprintf("orbit%c%c", 'a'+i/26, 'a'+i%26), Messages: 5000 - i, Fixed: i%2 == 0, Example: "up\nwords quimby\x1b[2J"})
	}
	var b bytes.Buffer
	if err := runHideWords(&b, hidepaths.NewEar(), engine.LoadStats{}, cli{}); err != nil || b.Len() != 0 {
		t.Errorf("nothing heard: %v %q", err, b.String())
	}
	out := wordsDraft(h)
	if n := strings.Count(out, "\n#words orbit"); n != maxWordsListed {
		t.Errorf("%d words listed", n)
	}
	if !strings.Contains(out, "\n# 5,000 messages: ") || strings.Index(out, "# Likely your code's") > strings.Index(out, "# May be yours") {
		t.Errorf("the draft:\n%.600s", out)
	}
}
