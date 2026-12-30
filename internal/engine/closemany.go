package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// Closing many findings at once: all of a type, or all there are on one
// resource. Whoever does is first told how many that is (PickFindings), and
// what is closed is what they were told of: if the logs have others by then,
// nothing is closed, and they are told again.

// A FindingPick says which findings are meant: those that meet all of what is
// set in it, in all the logs there are, whatever a dashboard shows of them.
type FindingPick struct {
	// Table is the table they are in, "" for each table of findings.
	Table string   `json:"table,omitempty"`
	IDs   []string `json:"ids,omitempty"`
	Type  string   `json:"type,omitempty"`
	// Resource is what they are about: for an access key, whose.
	Resource string `json:"resource,omitempty"`
	// Kind is one of Security Hub's kinds; GuardDuty's are all threats.
	Kind   string   `json:"kind,omitempty"`
	Levels []string `json:"levels,omitempty"`
	// Batch are those that were closed together: what Closing.Batch is, or the
	// ID of one of them.
	Batch string `json:"batch,omitempty"`
}

// maxPickIDs is how many findings can be named one by one.
const maxPickIDs = 1000

func (p FindingPick) empty() bool {
	return len(p.IDs) == 0 && p.Type == "" && p.Resource == "" && p.Kind == "" && len(p.Levels) == 0 && p.Batch == ""
}

// A PickedFinding is one of them, as its newest row has it.
type PickedFinding struct {
	ID       string    `json:"id"`
	Table    string    `json:"table"`
	Level    string    `json:"level"`
	Kind     string    `json:"kind"`
	Type     string    `json:"type"`
	Title    string    `json:"title,omitempty"`
	Resource string    `json:"resource,omitempty"`
	Product  string    `json:"product,omitempty"`
	Account  string    `json:"account,omitempty"`
	LastSeen time.Time `json:"last_seen"`
	// Closed is when it was closed here, with the note, for one that is.
	Closed string `json:"closed,omitempty"`
	Note   string `json:"note,omitempty"`
	Batch  string `json:"batch,omitempty"`

	whose bool // Resource is whose access key it is about
}

// Is reports whether id is this finding's, as either service has it.
func (f PickedFinding) Is(id string) bool { return findingKey(id) == f.ID }

// A KindCount is how many findings are of a kind.
type KindCount struct {
	Kind     string `json:"kind"`
	Findings int    `json:"findings"`
}

// PickedFindings are the findings a FindingPick is about.
type PickedFindings struct {
	Findings  int         `json:"findings"`
	Serious   int         `json:"serious"` // high or critical
	Threats   int         `json:"threats"` // which open again when they are seen again
	Types     int         `json:"types"`
	Resources int         `json:"resources"`
	Accounts  int         `json:"accounts"`
	Kinds     []KindCount `json:"kinds"`
	// Check stands for just these findings, as serious as they are: closing
	// them takes it.
	Check string `json:"check"`
	// Batch is what those closed now have in common.
	Batch string          `json:"batch,omitempty"`
	List  []PickedFinding `json:"list"`
}

var (
	// ErrPick is a pick that says nothing, or can't be told.
	ErrPick = errors.New("say which findings: a type, a resource, a kind, a severity or their IDs")
	// ErrPickHidden is a pick by something that is hidden in the logs.
	ErrPickHidden = errors.New("part of that is hidden in these logs, so others can read the same: close those one by one, by their IDs")
	// ErrPickChanged is a pick that is of other findings than it was.
	ErrPickChanged = errors.New("they aren't the same ones by now: look again at how many there are")
)

func (p FindingPick) check() error {
	if len(p.IDs) > maxPickIDs {
		return fmt.Errorf("that is %d findings: name up to %d by their IDs, or take a type or a resource", len(p.IDs), maxPickIDs)
	}
	for _, id := range p.IDs {
		if !goodFindingID(id) {
			return ErrNoFinding
		}
	}
	if len(p.Type)+len(p.Resource)+len(p.Kind)+len(p.Batch) > 16<<10 {
		return ErrPick
	}
	for _, s := range []string{p.Type, p.Resource} {
		if strings.Contains(s, hidepaths.Hidden) {
			return ErrPickHidden
		}
	}
	if p.Kind != "" && !slices.Contains(logformat.HubKinds, p.Kind) {
		return fmt.Errorf("a kind of finding is one of: %s", strings.Join(logformat.HubKinds, ", "))
	}
	for _, l := range p.Levels {
		if !slices.Contains(findingLevels, l) {
			return fmt.Errorf("a severity is one of: %s", strings.Join(findingLevels, ", "))
		}
	}
	return nil
}

// PickFindings are the findings that p means, the most serious first: the
// open ones, or with closed those that were closed here.
func (e *Engine) PickFindings(ctx context.Context, p FindingPick, closed bool) (*PickedFindings, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	e.refreshClosings(ctx, true)
	tables := e.findingTables()
	if p.Table != "" {
		tables = slices.DeleteFunc(tables, func(t *tableSet) bool { return t.name != p.Table })
	}
	c := e.closings()
	ids := map[string]bool{}
	for _, id := range p.IDs {
		ids[findingKey(id)] = true
	}
	batch := p.Batch
	if x, ok := c[findingKey(batch)]; ok && batch != "" {
		if batch = x.Batch; batch == "" { // it was closed by itself
			batch, ids = "", map[string]bool{x.ID: true}
		}
	}
	out := &PickedFindings{List: []PickedFinding{}, Kinds: []KindCount{}}
	have := map[string]bool{}
	for _, t := range tables {
		if err := e.pickFrom(ctx, t, p, closed, func(f PickedFinding) {
			switch x := c[f.ID]; {
			case have[f.ID], len(ids) > 0 && !ids[f.ID], batch != "" && x.Batch != batch:
				return
			case closed:
				f.Closed, f.Note, f.Batch = x.Time, x.Note, x.Batch
			}
			have[f.ID] = true
			out.List = append(out.List, f)
		}); err != nil {
			return nil, err
		}
	}
	out.sum()
	return out, nil
}

// pickFrom gives the findings of a table that p means, but for its IDs and
// Batch.
func (e *Engine) pickFrom(ctx context.Context, t *tableSet, p FindingPick, closed bool, add func(PickedFinding)) error {
	kind, product, title := logformat.SQLString(logformat.HubThreat), "'GuardDuty'", "title"
	if t.format.Name == "securityhub" {
		kind, product = "kind", "product"
	}
	state := findingOpen
	if closed {
		state = "NOT coalesce(archived, false) AND NOT " + findingOpen
	}
	where, args := []string{state}, []any{}
	is := func(expr, v string) {
		if v != "" {
			where, args = append(where, expr+" = ?"), append(args, v)
		}
	}
	is("type", p.Type)
	is(guardResource, p.Resource)
	is(kind, p.Kind)
	if len(p.Levels) > 0 {
		where = append(where, "coalesce(severity_level, 'informational') IN ("+strings.TrimSuffix(strings.Repeat("?, ", len(p.Levels)), ", ")+")")
		for _, l := range p.Levels {
			args = append(args, l)
		}
	}
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf(`SELECT id, coalesce(severity_level, 'informational'), coalesce(%s, ''), coalesce(type, ''), coalesce(%s, ''),
       coalesce(%s, ''), resource_id IS NULL, coalesce(%s, ''), coalesce(accountid, ''), coalesce(last_seen, time)
FROM (
  SELECT * FROM %s
  WHERE id IS NOT NULL
  %s
)
WHERE %s
ORDER BY severity DESC, last_seen DESC, type, id`, kind, title, guardResource, product, t.name, findingOnce, strings.Join(where, " AND ")), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		f := PickedFinding{Table: t.name}
		if err := rows.Scan(&f.ID, &f.Level, &f.Kind, &f.Type, &f.Title, &f.Resource, &f.whose, &f.Product, &f.Account, &f.LastSeen); err != nil {
			return err
		}
		f.ID, f.LastSeen = findingKey(f.ID), f.LastSeen.UTC()
		add(f)
	}
	return rows.Err()
}

// sum counts what is in the list, in order of how serious it is.
func (o *PickedFindings) sum() {
	slices.SortStableFunc(o.List, func(a, b PickedFinding) int {
		return slices.Index(findingLevels, b.Level) - slices.Index(findingLevels, a.Level)
	})
	types, resources, accounts, kinds := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]int{}
	var keys []string
	for _, f := range o.List {
		types[f.Type], accounts[f.Account] = true, true
		if f.Resource != "" {
			resources[f.Resource] = true
		}
		kinds[f.Kind]++
		if f.Level == "high" || f.Level == "critical" {
			o.Serious++
		}
		if f.Kind == logformat.HubThreat {
			o.Threats++
		}
		keys = append(keys, f.ID+"\x00"+f.Level)
	}
	o.Findings, o.Types, o.Resources, o.Accounts = len(o.List), len(types), len(resources), len(accounts)
	for _, k := range logformat.HubKinds {
		if kinds[k] > 0 {
			o.Kinds = append(o.Kinds, KindCount{k, kinds[k]})
		}
	}
	slices.Sort(keys)
	h := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	o.Check = hex.EncodeToString(h[:16])
}

// RedactFindings puts labels in place of what p names, as other redacted
// copies have them, and leaves out what was written about the findings. It is
// then no longer fit to close them by.
func (e *Engine) RedactFindings(p *PickedFindings) error {
	rd := e.opts.Redactor
	if rd == nil {
		return ErrNoRedact
	}
	for i := range p.List {
		f := &p.List[i]
		f.ID, f.Account = rd.Value(redact.ColumnRole("id"), f.ID), rd.Value(redact.ColumnRole("accountid"), f.Account)
		f.Type = rd.Value(redact.ColumnRole("type"), f.Type)
		role := redact.ColumnRole("resource_id")
		if f.whose {
			role = redact.ColumnRole("actor")
		}
		f.Resource = rd.Value(role, f.Resource)
		f.Title, f.Note = "", ""
	}
	p.Check = ""
	return nil
}

// CloseFindings closes the open findings p means, if they are the ones check
// is of, with one note.
func (e *Engine) CloseFindings(ctx context.Context, p FindingPick, check, note string, keep bool) (*PickedFindings, error) {
	note, err := cleanSilenceNote(note)
	if err != nil {
		return nil, ErrClosingNote
	}
	picked, keys, err := e.picked(ctx, p, check, false)
	if err != nil {
		return nil, err
	}
	found, err := e.findFindings(ctx, keys)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	picked.Batch = hex.EncodeToString(b)
	now := time.Now()
	add := make([]Closing, 0, len(keys))
	for _, k := range keys {
		c := closingOf(k, found[k], note, keep, now)
		c.Batch = picked.Batch
		add = append(add, c)
	}
	err = e.editClosings(func(list []Closing) ([]Closing, error) {
		list = slices.DeleteFunc(list, func(x Closing) bool {
			_, again := found[x.ID]
			return again
		})
		if len(list)+len(add) > maxClosings {
			return nil, fmt.Errorf("with these %d there would be more than %d closed findings, the most there can be: close fewer, or open some again first", len(add), maxClosings)
		}
		return append(list, add...), nil
	})
	if err != nil {
		return nil, err
	}
	return picked, e.closedChanged(ctx, allOf(found), true)
}

// ReopenFindings opens the findings again that p means and that were closed
// here, if they are the ones check is of.
func (e *Engine) ReopenFindings(ctx context.Context, p FindingPick, check string) (*PickedFindings, error) {
	picked, keys, err := e.picked(ctx, p, check, true)
	if err != nil {
		return nil, err
	}
	open := make(map[string]bool, len(keys))
	for _, k := range keys {
		open[k] = true
	}
	err = e.editClosings(func(list []Closing) ([]Closing, error) {
		return slices.DeleteFunc(list, func(x Closing) bool { return open[x.ID] }), nil
	})
	if err != nil {
		return nil, err
	}
	found, err := e.findFindings(ctx, keys)
	if err != nil {
		return nil, err
	}
	return picked, e.closedChanged(ctx, allOf(found), false)
}

// picked is PickFindings for changing them: it is what whoever does was told
// of.
func (e *Engine) picked(ctx context.Context, p FindingPick, check string, closed bool) (*PickedFindings, []string, error) {
	if p.empty() {
		return nil, nil, ErrPick
	}
	picked, err := e.PickFindings(ctx, p, closed)
	if err != nil {
		return nil, nil, err
	}
	if picked.Findings == 0 {
		return nil, nil, ErrNoFinding
	}
	if check != picked.Check {
		return nil, nil, ErrPickChanged
	}
	keys := make([]string, len(picked.List))
	for i, f := range picked.List {
		keys[i] = f.ID
	}
	return picked, keys, nil
}
