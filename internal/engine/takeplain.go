package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/filelock"
)

// A run with EventsKey takes over what runs without one kept in plain text
// (Options.EventsWere, SilencesWere, ClosedWere, BlockedWere): it is written
// to the sealed file, that is read back, and only then does the plain one go. What can't be taken
// over whole stays where it is, and the run says so.

// TakenOver is what a run took over from the plain files of earlier ones.
type TakenOver struct {
	Events, Silences, Closed int
	Blocked                  int // addresses on the block list that is kept
	Watched                  int // and the watched records kept with it
	// Problem is why some of it stays in plain text, or "".
	Problem string
}

// TakenOver is what this run took over from runs without EventsKey.
func (e *Engine) TakenOver() TakenOver { return e.taken }

func (e *Engine) takePlain(now time.Time) {
	if e.opts.EventsKey == nil {
		return
	}
	var problems []string
	for _, f := range []struct {
		was, path string
		take      func(string) (int, error)
		n         *int
	}{
		{e.opts.EventsWere, e.opts.EventsPath, e.takeEvents, &e.taken.Events},
		{e.opts.SilencesWere, e.opts.SilencesPath, func(p string) (int, error) { return e.takeSilences(p, now) }, &e.taken.Silences},
		{e.opts.ClosedWere, e.opts.ClosedPath, e.takeClosings, &e.taken.Closed},
		{e.opts.BlockedWere, e.opts.BlockedPath, e.takeBlocked, &e.taken.Blocked},
	} {
		if f.was == "" || f.path == "" {
			continue
		}
		fi, err := os.Lstat(f.was)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		n := 0
		if err == nil && !fi.Mode().IsRegular() {
			err = errors.New("not a plain file")
		}
		if err == nil {
			n, err = f.take(f.was)
		}
		if err == nil && !e.opts.LeavePlain {
			err = os.Remove(f.was)
			*f.n = n
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s stays in plain text: %v", f.was, err))
		}
	}
	e.taken.Problem = strings.Join(problems, "; ")
}

// errBad is for a plain file with entries that can't be read, which would be
// lost with it.
func errBad(n int) error {
	what := "an entry in it that"
	if n > 1 {
		what = fmt.Sprintf("%d entries in it that", n)
	}
	return fmt.Errorf("there is %s can't be read; correct or remove that, and start again", what)
}

// takeEvents adds the events in the plain file at path to the ones there
// are, and saves them unless LeavePlain. It returns how many it added.
func (e *Engine) takeEvents(path string) (int, error) {
	was, bad, err := readEvents(path, nil)
	switch {
	case err != nil:
		return 0, err
	case bad > 0:
		return 0, errBad(bad)
	}
	e.evMu.Lock()
	defer e.evMu.Unlock()
	if e.uiEventsErr != "" {
		return 0, errors.New("the encrypted events can't be read")
	}
	all, err := addEvents(e.uiEvents, was)
	if err != nil {
		return 0, err
	}
	n := len(all) - len(e.uiEvents)
	if n > 0 && !e.opts.LeavePlain {
		if err := e.saveUIEvents(all); err != nil {
			return 0, err
		}
		got, _, err := readEvents(e.opts.EventsPath, e.opts.EventsKey)
		if err != nil {
			return 0, err
		}
		if !slices.EqualFunc(got, all, sameEvent) {
			return 0, errors.New("the encrypted copy doesn't read the same")
		}
	}
	e.uiEvents = all
	return n, nil
}

// addEvents is the events there are and those in was. One there already was
// taken over before, by a run that then ended. One that was changed since, on
// one side, is kept as well.
func addEvents(there, was []Event) ([]Event, error) {
	all := slices.Clone(there)
	for _, ev := range was {
		if slices.ContainsFunc(there, func(x Event) bool { x.ID = ev.ID; return sameEvent(x, ev) }) {
			continue
		}
		if slices.ContainsFunc(there, func(x Event) bool { return x.ID == ev.ID }) {
			ev.ID = newEventID()
		}
		all = append(all, ev)
	}
	if len(all) > MaxEvents {
		return nil, fmt.Errorf("with it there would be more than %d events; delete some, and start again", MaxEvents)
	}
	return all, nil
}

// addSilences is addEvents for silences, whose IDs tell them apart.
func addSilences(there, was []Silence) ([]Silence, error) {
	all := slices.Clone(there)
	for _, s := range was {
		if !slices.ContainsFunc(there, func(x Silence) bool { return x.ID == s.ID }) {
			all = append(all, s)
		}
	}
	if len(all) > maxSilences {
		return nil, fmt.Errorf("with it there would be more than %d silences; end some, and start again", maxSilences)
	}
	return all, nil
}

// addClosings is addEvents for closed findings. One that is closed on both
// sides is as it was closed last.
func addClosings(there, was []Closing) ([]Closing, error) {
	all := slices.Clone(there)
	for _, c := range was {
		if i := slices.IndexFunc(all, func(x Closing) bool { return x.ID == c.ID }); i < 0 {
			all = append(all, c)
		} else if c.at.After(all[i].at) {
			all[i] = c
		}
	}
	if len(all) > maxClosings {
		return nil, fmt.Errorf("with it there would be more than %d closed findings; open some again, and start again", maxClosings)
	}
	sortClosings(all)
	return all, nil
}

func sameSilence(a, b Silence) bool {
	a.start, a.until, b.start, b.until = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	return a == b
}

// sameEvent compares what is saved of two events: the text of their time, to
// the second.
func sameEvent(a, b Event) bool {
	a.t, b.t = time.Time{}, time.Time{}
	return a == b
}

// takeSilences is takeEvents for the silences that aren't over.
func (e *Engine) takeSilences(path string, now time.Time) (int, error) {
	was, bad, err := readSilences(path, nil, now)
	switch {
	case err != nil:
		return 0, err
	case bad > 0:
		return 0, errBad(bad)
	}
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	if e.silencesErr != "" {
		return 0, errors.New("the encrypted silences can't be read")
	}
	all, err := addSilences(e.silences, was)
	if err != nil {
		return 0, err
	}
	n := len(all) - len(e.silences)
	if n > 0 && !e.opts.LeavePlain {
		if err := saveSilences(e.opts.SilencesPath, all, e.opts.EventsKey); err != nil {
			return 0, err
		}
		got, _, err := readSilences(e.opts.SilencesPath, e.opts.EventsKey, now)
		if err != nil {
			return 0, err
		}
		if !slices.EqualFunc(got, all, sameSilence) {
			return 0, errors.New("the encrypted copy doesn't read the same")
		}
	}
	e.silences = all
	return n, nil
}

// takeClosings is takeEvents for the findings that were closed.
func (e *Engine) takeClosings(path string) (int, error) {
	was, bad, err := readClosings(path, nil)
	switch {
	case err != nil:
		return 0, err
	case bad > 0:
		return 0, errBad(bad)
	}
	e.closedMu.Lock()
	defer e.closedMu.Unlock()
	if e.closedErr != "" {
		return 0, errors.New("the encrypted closed findings can't be read")
	}
	if e.opts.LeavePlain {
		return e.takeClosed(was)
	}
	// A findings command may be closing some right now.
	n := 0
	err = filelock.Hold(filepath.Join(filepath.Dir(e.opts.ClosedPath), closedLock), closedPatience, func() error {
		n, err = e.takeClosed(was)
		return err
	})
	return n, err
}

// takeClosed adds the closed findings of a plain file to the encrypted ones.
// closedMu must be held, and the lock but with LeavePlain.
func (e *Engine) takeClosed(was []Closing) (int, error) {
	there, _, err := readClosings(e.opts.ClosedPath, e.opts.EventsKey)
	if err != nil {
		return 0, err
	}
	all, err := addClosings(there, was)
	if err != nil {
		return 0, err
	}
	if !slices.EqualFunc(all, there, sameClosing) && !e.opts.LeavePlain {
		if err := saveClosings(e.opts.ClosedPath, all, e.opts.EventsKey); err != nil {
			return 0, err
		}
		got, _, err := readClosings(e.opts.ClosedPath, e.opts.EventsKey)
		if err != nil {
			return 0, err
		}
		if !slices.EqualFunc(got, all, sameClosing) {
			return 0, errors.New("the encrypted copy doesn't read the same")
		}
	}
	if e.opts.LeavePlain {
		e.closedWas = was
	}
	e.closedStamp = stampOf(e.opts.ClosedPath)
	e.setClosings(all)
	return len(all) - len(there), nil
}
