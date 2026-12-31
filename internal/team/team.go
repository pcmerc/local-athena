// Package team keeps the people a local-athena web UI is shared with in
// team mode (--team): each has a link of their own, with a token in it, or
// signs in with single sign-on as the email address on the list, and has
// the rights the person running local-athena gave them.
//
// Only a SHA-256 hash of each token is kept, so the folder never holds a
// working link: a link is shown once, when it is made, and a lost one is
// replaced, not looked up. Revoking someone deletes their hash, and a
// running local-athena sees the change at their next request. The folder
// is this user's alone (0700, files 0600), as private.CheckDir checks.
package team

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

// The rights a person can be given, on top of seeing the dashboards,
// boards, traces and saved queries, which everyone on the team can.
const (
	// SQL: run their own read-only SQL in the SQL view, and download it.
	SQL = "sql"
	// Notes: add timeline notes, and change or delete their own.
	Notes = "notes"
	// Queries: save queries everyone sees, and change or delete their own.
	Queries = "queries"
	// Whois: look up who holds a client's address, which sends the
	// address to its internet registry, and with an AbuseIPDB key what is
	// reported of it, which sends it there. Write an abuse report on it, too,
	// which the owner alone can send.
	Whois = "whois"
)

// Rights are the rights there are, in the order they are shown.
var Rights = []string{SQL, Notes, Queries, Whois}

const (
	// MaxName is the longest name, in characters.
	MaxName = 40
	// MaxPeople is the most people a team has, revoked ones included.
	MaxPeople = 200

	peopleFile = "people.json"
	lockFile   = "people.lock"
	addrFile   = "address"
)

var (
	// ErrNotFound is for a name no one on the team has.
	ErrNotFound = errors.New("no one on the team has that name")
	// ErrExists is for adding a name someone already has.
	ErrExists = errors.New("someone on the team already has that name")
	// ErrEmailTaken is for an email address someone else on the team has.
	ErrEmailTaken = errors.New("someone else on the team has that email address")
)

// MaxEmail is the longest email address, in bytes.
const MaxEmail = 254

// Person is someone the UI is shared with.
type Person struct {
	Name string   `json:"name"`
	Can  []string `json:"can"`
	// Hash is the hex SHA-256 of their link's token; "" once revoked, and
	// for someone who signs in.
	Hash string `json:"hash,omitempty"`
	// Email: they sign in with single sign-on as this address (lower
	// case), and have no link. Subject is the identity provider's own
	// name for the account that first signed in as it (issuer, a space,
	// subject), so that another account given the address later can't.
	Email   string    `json:"email,omitempty"`
	Subject string    `json:"sso_subject,omitempty"`
	Added   time.Time `json:"added"`
	Linked  time.Time `json:"linked"` // when their current link or email was set
	Revoked time.Time `json:"revoked,omitzero"`
}

// Has reports whether p was given right.
func (p Person) Has(right string) bool {
	for _, c := range p.Can {
		if c == right {
			return true
		}
	}
	return false
}

// Active reports whether p's link works, or they may sign in.
func (p Person) Active() bool { return p.Revoked.IsZero() && (p.Hash != "" || p.Email != "") }

// SignsIn reports whether p signs in with single sign-on, rather than
// with a link.
func (p Person) SignsIn() bool { return p.Email != "" }

// CleanEmail is email as the team list keeps it, lower case, or why it
// can't be one: a plain address (no name, no <>), at most MaxEmail bytes,
// with a domain that has a dot in it.
func CleanEmail(email string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(email))
	bad := fmt.Errorf("%q is not an email address such as alice@example.com", email)
	if e == "" || len(e) > MaxEmail || !utf8.ValidString(e) {
		return "", bad
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Name != "" || a.Address != e {
		return "", bad
	}
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || len(local) > 64 || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", bad
	}
	for _, r := range e {
		if r <= ' ' || r == 0x7f || unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return "", bad
		}
	}
	return e, nil
}

// ParseRights reads rights as written on the command line: some of sql,
// notes, queries and whois, comma-separated; "all" for all of them; or "view"
// for none (seeing only).
func ParseRights(s string) ([]string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "all":
		return append([]string(nil), Rights...), nil
	case "view", "none", "":
		return []string{}, nil
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "view" {
			continue
		}
		if !valid(p) {
			return nil, fmt.Errorf("%q is not a right: give some of %s (comma-separated), all, or view for none", p, strings.Join(Rights, ", "))
		}
		seen[p] = true
	}
	return ordered(seen), nil
}

// CleanRights is rights in order, with each once; it fails on one that is
// not a right.
func CleanRights(rights []string) ([]string, error) {
	seen := map[string]bool{}
	for _, r := range rights {
		if !valid(r) {
			return nil, fmt.Errorf("%q is not a right (%s)", r, strings.Join(Rights, ", "))
		}
		seen[r] = true
	}
	return ordered(seen), nil
}

func valid(r string) bool {
	for _, x := range Rights {
		if r == x {
			return true
		}
	}
	return false
}

func ordered(seen map[string]bool) []string {
	out := []string{}
	for _, r := range Rights {
		if seen[r] {
			out = append(out, r)
		}
	}
	return out
}

// CheckName reports why name cannot be a person's name, or nil: at most
// MaxName letters, digits, spaces and . _ - @ ', starting with a letter or
// digit. It is shown to others, on notes and saved queries.
func CheckName(name string) error {
	if strings.TrimSpace(name) != name || name == "" {
		return errors.New("a name can't be empty or start or end with a space")
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxName {
		return fmt.Errorf("a name is at most %d characters", MaxName)
	}
	for i, r := range name {
		ok := unicode.IsLetter(r) || unicode.IsDigit(r)
		if i > 0 && strings.ContainsRune(" ._-@'", r) {
			ok = true
		}
		if !ok {
			return errors.New("a name holds only letters, digits, spaces and . _ - @ ', and starts with a letter or digit")
		}
	}
	if strings.Contains(name, "  ") {
		return errors.New("a name has no double spaces")
	}
	return nil
}

// data is what the folder's people.json holds.
type data struct {
	People []Person `json:"people"`
	// Shared: for each saved queries folder, the queries teammates saved
	// there, by name, and who saved each. The rest are the owner's.
	Shared map[string]map[string]string `json:"shared,omitempty"`
}

// Store is a team's folder.
type Store struct {
	dir  string
	seal settings.Seal

	mu sync.Mutex
	// sealed: people.json is encrypted, or would be if it were there.
	sealed bool
	d      data
	mtime  time.Time
	size   int64
	// readAt: when people.json was last read. A file read within a couple
	// of seconds of its last change is read again next time, as a change
	// in the same tick of a coarse clock leaves the time as it was.
	readAt time.Time
	// hashes: the active people's token hashes, as bytes.
	hashes [][]byte
}

// DefaultDir is the per-user team folder, local-athena/team under the
// user's config folder, or "" if there is none.
func DefaultDir() string {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return ""
	}
	return filepath.Join(d, "local-athena", "team")
}

// Open opens the team folder dir, making it if it isn't there, and checks
// that it is this user's alone.
func Open(dir string) (*Store, error) { return OpenSealed(dir, nil) }

// OpenSealed is Open for a team list that is encrypted with key, or is to be
// where there is none yet. A plain one stays so until Encrypt.
func OpenSealed(dir string, key *sealed.Key) (*Store, error) {
	if dir == "" {
		return nil, errors.New("there is no folder to keep the team in: pass --team-dir")
	}
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cannot make the team folder: %w", err)
	}
	if err := private.CheckDir(dir); err != nil {
		return nil, fmt.Errorf("the team folder is not safe to use: %w", err)
	}
	s := &Store{dir: dir, seal: settings.Seal{Key: key, Own: true}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Exists reports whether there is a team list in dir.
func Exists(dir string) bool {
	fi, err := os.Lstat(filepath.Join(dir, peopleFile))
	return err == nil && fi.Mode().IsRegular()
}

// Dir is the team folder.
func (s *Store) Dir() string { return s.dir }

// Encrypt encrypts a team list that is in plain text, for a store with a key:
// done says that it was.
func (s *Store) Encrypt() (done bool, err error) {
	unlock, err := s.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if done, err = s.seal.TakeOver(filepath.Join(s.dir, peopleFile)); err != nil || !done {
		return false, err
	}
	s.mtime, s.size = time.Time{}, -1 // read it back
	return true, s.reload()
}

// reload reads people.json again if it changed. s.mu is held.
func (s *Store) reload() error {
	name := filepath.Join(s.dir, peopleFile)
	fi, err := os.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		s.d, s.mtime, s.size, s.hashes, s.sealed = data{}, time.Time{}, 0, nil, s.seal.New()
		return nil
	}
	if err != nil {
		return err
	}
	if fi.ModTime().Equal(s.mtime) && fi.Size() == s.size && s.readAt.Sub(s.mtime) > 2*time.Second {
		return nil
	}
	readAt := time.Now()
	d, was, err := read(name, fi, s.seal)
	if err != nil {
		return err
	}
	s.d, s.mtime, s.size, s.readAt, s.sealed = d, fi.ModTime(), fi.Size(), readAt, was
	s.hashes = s.hashes[:0]
	for _, p := range d.People {
		if h, err := hex.DecodeString(p.Hash); err == nil && p.Active() && !p.SignsIn() && len(h) == sha256.Size {
			s.hashes = append(s.hashes, h)
		}
	}
	return nil
}

func read(name string, fi fs.FileInfo, seal settings.Seal) (d data, was bool, err error) {
	if err := private.CheckFileInfo(name, fi); err != nil {
		return d, false, fmt.Errorf("the team list is not safe to use: %w", err)
	}
	if fi.Size() > 4<<20 {
		return d, false, fmt.Errorf("%s is too large to be a team list", name)
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return d, false, err
	}
	if b, was, err = seal.Open(b); err != nil {
		return d, was, fmt.Errorf("the team list in %s: %w", name, err)
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return d, was, fmt.Errorf("cannot read %s: %w", name, err)
	}
	return d, was, nil
}

// People lists everyone on the team, revoked people included, by name.
func (s *Store) People() ([]Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	out := append([]Person(nil), s.d.People...)
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// Lookup returns the person whose link has token, if their link works.
// Every active hash is compared, in constant time, so how long it takes
// says nothing about which, if any, matched.
func (s *Store) Lookup(token string) (Person, bool) {
	if token == "" {
		return Person{}, false
	}
	sum := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return Person{}, false
	}
	found := -1
	for i, h := range s.hashes {
		if subtle.ConstantTimeCompare(sum[:], h) == 1 {
			found = i
		}
	}
	if found < 0 {
		return Person{}, false
	}
	want := hex.EncodeToString(s.hashes[found])
	for _, p := range s.d.People {
		if p.Hash == want && p.Active() && !p.SignsIn() {
			return p, true
		}
	}
	return Person{}, false
}

// ByEmail returns the person who signs in as email (in any case), if they
// are on the team and not revoked.
func (s *Store) ByEmail(email string) (Person, bool) {
	e, err := CleanEmail(email)
	if err != nil {
		return Person{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return Person{}, false
	}
	for _, p := range s.d.People {
		if p.Active() && p.Email == e {
			return p, true
		}
	}
	return Person{}, false
}

// emailTaken reports whether someone on the team other than name, not
// revoked, has email.
// emailTaken is an ErrEmailTaken naming who else on the team signs in
// as email, or nil.
func emailTaken(people []Person, email, name string) error {
	for _, p := range people {
		if p.Active() && p.Email == email && !strings.EqualFold(p.Name, name) {
			return fmt.Errorf("%w: %s signs in as %s", ErrEmailTaken, p.Name, email)
		}
	}
	return nil
}

// Get returns the person called name (in any case).
func (s *Store) Get(name string) (Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return Person{}, err
	}
	if i := find(s.d.People, name); i >= 0 {
		return s.d.People[i], nil
	}
	return Person{}, ErrNotFound
}

func find(people []Person, name string) int {
	for i, p := range people {
		if strings.EqualFold(p.Name, name) {
			return i
		}
	}
	return -1
}

// newToken makes a link's token and its hash.
func newToken() (token, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:])
}

// Add puts name on the team with rights, and returns their link's token;
// with an email, they sign in as it instead, and there is no link ("").
// Someone revoked can be added again.
func (s *Store) Add(name string, rights []string, email string) (Person, string, error) {
	if err := CheckName(name); err != nil {
		return Person{}, "", err
	}
	rights, err := CleanRights(rights)
	if err != nil {
		return Person{}, "", err
	}
	if email != "" {
		if email, err = CleanEmail(email); err != nil {
			return Person{}, "", err
		}
	}
	token, hash := newToken()
	if email != "" {
		token, hash = "", ""
	}
	var out Person
	err = s.edit(func(d *data) error {
		now := time.Now().UTC().Truncate(time.Second)
		p := Person{Name: name, Can: rights, Hash: hash, Email: email, Added: now, Linked: now}
		if email != "" {
			if err := emailTaken(d.People, email, name); err != nil {
				return err
			}
		}
		if i := find(d.People, name); i >= 0 {
			if d.People[i].Active() {
				return ErrExists
			}
			d.People[i] = p
		} else {
			if len(d.People) >= MaxPeople {
				return fmt.Errorf("the team has %d people already, the most it can; remove someone revoked from %s first", MaxPeople, peopleFile)
			}
			d.People = append(d.People, p)
		}
		out = p
		return nil
	})
	if err != nil {
		return Person{}, "", err
	}
	return out, token, nil
}

// NewLink gives name a new link; their old one stops working.
func (s *Store) NewLink(name string) (Person, string, error) {
	token, hash := newToken()
	var out Person
	err := s.edit(func(d *data) error {
		i := find(d.People, name)
		if i < 0 {
			return ErrNotFound
		}
		if !d.People[i].Active() {
			return fmt.Errorf("%s was revoked; add them again to give them a link", d.People[i].Name)
		}
		if d.People[i].SignsIn() {
			return fmt.Errorf("%s signs in as %s, so has no link; to give them one instead, take the email address off (local-athena team email %q none)",
				d.People[i].Name, d.People[i].Email, d.People[i].Name)
		}
		d.People[i].Hash = hash
		d.People[i].Linked = time.Now().UTC().Truncate(time.Second)
		out = d.People[i]
		return nil
	})
	if err != nil {
		return Person{}, "", err
	}
	return out, token, nil
}

// SetEmail makes name sign in as email from now on: their link, if they
// had one, stops working, and so does a sign-in as their old address. With
// email "", they get a link instead, whose token it returns.
func (s *Store) SetEmail(name, email string) (Person, string, error) {
	var err error
	if email != "" {
		if email, err = CleanEmail(email); err != nil {
			return Person{}, "", err
		}
	}
	token, hash := "", ""
	if email == "" {
		token, hash = newToken()
	}
	var out Person
	err = s.edit(func(d *data) error {
		i := find(d.People, name)
		if i < 0 {
			return ErrNotFound
		}
		p := &d.People[i]
		if !p.Revoked.IsZero() {
			return fmt.Errorf("%s was revoked; add them again", p.Name)
		}
		if email != "" {
			if err := emailTaken(d.People, email, p.Name); err != nil {
				return err
			}
		}
		p.Email, p.Hash, p.Subject = email, hash, ""
		p.Linked = time.Now().UTC().Truncate(time.Second)
		out = *p
		return nil
	})
	if err != nil {
		return Person{}, "", err
	}
	return out, token, nil
}

// ErrOtherAccount is for a sign-in as someone's email address from an
// account other than the one that first signed in as it.
var ErrOtherAccount = errors.New("another account signed in as this email address before")

// SignedIn records that subject (the identity provider's issuer, a space,
// and its name for the account) signed in as name's email address: the
// first account to do so is the only one that may from then on, until the
// address is set again.
func (s *Store) SignedIn(name, email, subject string) (Person, error) {
	if subject == "" {
		return Person{}, errors.New("the sign-in has no subject")
	}
	var out Person
	err := s.edit(func(d *data) error {
		i := find(d.People, name)
		if i < 0 || !d.People[i].Active() || d.People[i].Email == "" || d.People[i].Email != email {
			return ErrNotFound
		}
		p := &d.People[i]
		switch p.Subject {
		case "":
			p.Subject = subject
		case subject:
		default:
			return ErrOtherAccount
		}
		out = *p
		return nil
	})
	return out, err
}

// SetRights changes what name can do.
func (s *Store) SetRights(name string, rights []string) (Person, error) {
	rights, err := CleanRights(rights)
	if err != nil {
		return Person{}, err
	}
	var out Person
	err = s.edit(func(d *data) error {
		i := find(d.People, name)
		if i < 0 {
			return ErrNotFound
		}
		d.People[i].Can = rights
		out = d.People[i]
		return nil
	})
	return out, err
}

// Revoke stops name's link, or their signing in, from working. They stay
// on the list, so the access log still says who they were.
func (s *Store) Revoke(name string) (Person, error) {
	var out Person
	err := s.edit(func(d *data) error {
		i := find(d.People, name)
		if i < 0 {
			return ErrNotFound
		}
		if d.People[i].Revoked.IsZero() {
			d.People[i].Revoked = time.Now().UTC().Truncate(time.Second)
		}
		d.People[i].Hash = ""
		out = d.People[i]
		return nil
	})
	return out, err
}

// QueryAuthor is who on the team saved the query name in the saved
// queries folder dir, or "" for the owner. Names here are as the folder's
// store refers to them (queries.Store's Ref).
func (s *Store) QueryAuthor(dir, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return ""
	}
	return s.d.Shared[folderKey(dir)][name]
}

// QueryAuthors are the queries teammates saved in dir, and who saved each.
func (s *Store) QueryAuthors(dir string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	if err := s.reload(); err != nil {
		return out
	}
	for k, v := range s.d.Shared[folderKey(dir)] {
		out[k] = v
	}
	return out
}

// SetQueryAuthor records that author saved the query name in dir; "" makes
// it the owner's.
func (s *Store) SetQueryAuthor(dir, name, author string) error {
	key := folderKey(dir)
	return s.edit(func(d *data) error {
		if author == "" {
			if m := d.Shared[key]; m != nil {
				delete(m, name)
				if len(m) == 0 {
					delete(d.Shared, key)
				}
			}
			return nil
		}
		if d.Shared == nil {
			d.Shared = map[string]map[string]string{}
		}
		if d.Shared[key] == nil {
			d.Shared[key] = map[string]string{}
		}
		d.Shared[key][name] = author
		return nil
	})
}

// RenameQueries records who saved each query in dir under what name makes of
// its name now. With "" that is forgotten: the query is the owner's alone.
// One recorded under the new name already stays.
func (s *Store) RenameQueries(dir string, name func(string) string) error {
	key := folderKey(dir)
	change := false
	for old := range s.QueryAuthors(dir) {
		change = change || name(old) != old
	}
	if !change {
		return nil
	}
	return s.edit(func(d *data) error {
		m := map[string]string{}
		for old, author := range d.Shared[key] {
			if name(old) == old {
				m[old] = author
			}
		}
		for old, author := range d.Shared[key] {
			if now := name(old); now != "" && m[now] == "" {
				m[now] = author
			}
		}
		d.Shared[key] = m
		return nil
	})
}

func folderKey(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return filepath.Clean(dir)
}

// SaveAddress records the address the team UI is served at, for links
// made on the command line.
func (s *Store) SaveAddress(url string) error {
	return writeFile(filepath.Join(s.dir, addrFile), []byte(url+"\n"))
}

// Address is the address the team UI was last served at, or "".
func (s *Store) Address() string {
	name := filepath.Join(s.dir, addrFile)
	if err := private.CheckFile(name); err != nil {
		return ""
	}
	b, err := os.ReadFile(name)
	if err != nil || len(b) > 1024 {
		return ""
	}
	a := strings.TrimSpace(string(b))
	if !strings.HasPrefix(a, "https://") || strings.ContainsAny(a, " \t\r\n#") {
		return ""
	}
	return a
}

// edit changes people.json under the folder's lock, from what is on disk
// now, and writes it back whole.
func (s *Store) edit(fn func(*data) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return err
	}
	d := data{People: append([]Person(nil), s.d.People...), Shared: map[string]map[string]string{}}
	for k, v := range s.d.Shared {
		m := map[string]string{}
		for n, a := range v {
			m[n] = a
		}
		d.Shared[k] = m
	}
	if err := fn(&d); err != nil {
		return err
	}
	if len(d.Shared) == 0 {
		d.Shared = nil
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	write := writeFile
	if s.sealed {
		write = func(name string, b []byte) error {
			was, err := os.ReadFile(name)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return s.seal.Write(name, was, b)
		}
	}
	if err := write(filepath.Join(s.dir, peopleFile), append(b, '\n')); err != nil {
		return err
	}
	s.mtime, s.size = time.Time{}, -1 // read it back
	return s.reload()
}

// lock takes the folder's lock file, so that the command line and a
// running local-athena don't write at once.
func (s *Store) lock() (func(), error) {
	unlock, err := settings.Lock(filepath.Join(s.dir, lockFile))
	if errors.Is(err, settings.ErrBusy) {
		return nil, fmt.Errorf("the team list: %w", err)
	}
	return unlock, err
}

// writeFile writes b to name, 0600, by way of a new file renamed over it,
// so it is never half written.
func writeFile(name string, b []byte) error {
	rb := make([]byte, 8)
	_, _ = rand.Read(rb)
	tmp := filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+"-"+hex.EncodeToString(rb)+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("cannot save %s: %w", name, err)
	}
	return nil
}
