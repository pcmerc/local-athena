package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/termsafe"
)

// hide words lists the words that strict messages hides and that may be the
// app's own. The cache doesn't have them, so the logs are read again, with
// everything masked as ever, into a folder that goes when the run ends. The
// words are only ever in memory and in what is printed.

// maxWordsListed is how many the draft has. --format json has them all.
const maxWordsListed = 200

var errNotStrict = errors.New(`hide words lists the words that the line "strict messages" in a --hide-paths file hides, and there is no such line in the one in use: add it first`)

// scratchDir makes the folder for a run that keeps nothing. One that is
// killed leaves it, and a later run removes it as it does a copy of a cache.
func scratchDir(cacheDir string) (string, error) {
	dir := filepath.Join(cacheDir, "db")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(dir, cache.CopyPrefix+"*") // 0700
}

// wordsDownloads is where hide words downloads to: its own folder, and with
// --keep-downloads where the ones that were kept are. ids are the sources,
// which name the cache.
func (c *cli) wordsDownloads(scratch string, ids []string) downloads {
	if !c.keepDownloads {
		return downloads{scratch, true}
	}
	db := c.dbPath
	if db == "" {
		db = defaultDBPath(c.cacheDir, ids...)
	}
	return downloadsFor(c.cacheDir, db, false)
}

// runHideWords writes the words the ear heard to w, and what they are to
// stderr.
func runHideWords(w io.Writer, ear *hidepaths.Ear, st engine.LoadStats, c cli) error {
	if st.HideProblem != "" {
		eprintf("warning: hiding: %s\n", st.HideProblem)
	}
	if st.FilesSkipped > 0 {
		eprintf("note: %s couldn't be read\n", plural(st.FilesSkipped, "file"))
	}
	h := ear.Words()
	for i := range h.Words {
		h.Words[i].Example = termsafe.Line(h.Words[i].Example)
	}
	eprintf("Read %s in %.1fs.\n", plural(h.Messages, "message"), st.Seconds)
	if h.Full {
		eprintln("note: there were more words than are kept count of, so some aren't in the list: look through fewer logs, with --since and --until.")
	}
	if c.format == "json" {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(h)
	}
	others := ""
	if h.Others > 0 {
		others = fmt.Sprintf(" %s hidden and not listed: too rare to tell, another one from message to message, or where people's names stand.", wordsWere(h.Others))
	}
	if len(h.Words) == 0 {
		eprintln("Found no words that may be your own." + others)
		return nil
	}
	if _, err := io.WriteString(w, wordsDraft(h)); err != nil {
		return err
	}
	msg := plural(len(h.Words), "word") + " that may be your own."
	if n := len(h.Words) - maxWordsListed; n > 0 {
		msg += fmt.Sprintf(" The %d hidden most often are listed; --format json has them all.", maxWordsListed)
	}
	eprintln(msg + others)
	eprintln("A person's name can be among them. Copy the lines you want into the --hide-paths file, without the #, and don't keep the rest.")
	return nil
}

func wordsWere(n int) string {
	if n == 1 {
		return "1 other word was"
	}
	return humanInt(int64(n)) + " other words were"
}

// wordsDraft is the lines for the file, every one commented out: showing a
// word is for a person to decide.
func wordsDraft(h hidepaths.Heard) string {
	var b strings.Builder
	b.WriteString(`# Words that strict messages hides in these logs, from local-athena hide words.
# A words line shows its word wherever it is in a message, so take the # off
# your own services, products and code only. A person's name can be among them.
`)
	listed := h.Words[:min(len(h.Words), maxWordsListed)]
	part := func(title string, fixed bool) {
		first := true
		for _, w := range listed {
			if w.Fixed != fixed {
				continue
			}
			if first {
				b.WriteString("\n" + title)
				first = false
			}
			fmt.Fprintf(&b, "\n# %s: %s\n#words %s\n", messagesText(w.Messages), w.Example, w.Word)
		}
	}
	part("# Likely your code's: the same word in the same place each time.\n", true)
	part("# May be yours, or somebody's name: with a capital, after a word such as by or\n# user, or one of a few in the same place.\n", false)
	return b.String()
}

func messagesText(n int) string {
	if n == 1 {
		return "1 message"
	}
	return humanInt(int64(n)) + " messages"
}
