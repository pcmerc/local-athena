package cwlogs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/gzip"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/relaykey"
)

// With a key, a group's files are sealed, and DuckDB reads them as if
// they were in S3. The bucket is made up, and the relay on 127.0.0.1 is its
// endpoint. The relay takes only requests signed with a key made for this
// run (relaykey), only GET and HEAD, and only of a group's own files. It
// opens each file and passes back what it holds.

// bucket is the made-up bucket the sealed files are read from.
const bucket = "local-athena-cloudwatch"

// uri is where DuckDB reads the group's files from.
func (g *Group) uri() string {
	return "s3://" + bucket + "/" + g.c.account + "/" + g.c.region + "/" + g.sub
}

// remote is a group read through the relay: an engine.Remote.
type remote struct{ g *Group }

// chunkRel is what a file of events is called under a group's folder.
var chunkRel = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2}/[^/]+$`)

// List lists the group's files from the days in dates, as the engine reads
// them: their sealed size less what sealing adds.
func (r *remote) List(ctx context.Context, dates engine.DateRange) ([]engine.RemoteFile, error) {
	g := r.g
	root, err := os.OpenRoot(g.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var out []engine.RemoteFile
	over := int64(g.c.key.Overhead())
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return nil
		case d.IsDir():
			if p != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			return nil
		}
		rel, ok := strings.CutSuffix(p, ".sealed")
		if !ok || !chunkRel.MatchString(rel) || logformat.FromChunkName(path.Base(rel)) == nil || !dates.KeepPath("/"+rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() < over {
			return nil
		}
		out = append(out, engine.RemoteFile{Path: g.uri() + "/" + rel, Size: info.Size() - over, Modified: info.ModTime()})
		return nil
	})
	return out, err
}

// rel is a file's path under the group's folder, or an error if it is not
// one of the group's.
func (r *remote) rel(p string) (string, error) {
	rel, ok := strings.CutPrefix(p, r.g.uri()+"/")
	if !ok || !chunkRel.MatchString(rel) {
		return "", fmt.Errorf("%s is not a file of %s%s", p, Scheme, r.g.Name)
	}
	return rel, nil
}

// Head is the start of a file, opened.
func (r *remote) Head(ctx context.Context, p string, n int) ([]byte, error) {
	rel, err := r.rel(p)
	if err != nil {
		return nil, err
	}
	data, _, err := r.g.c.opened(r.g, rel)
	if err != nil {
		return nil, err
	}
	return data[:min(n, len(data))], nil
}

// Prepare points DuckDB at the relay, starting it the first time.
func (r *remote) Prepare(ctx context.Context, secret string, exec func(context.Context, string) error) error {
	srv, err := r.g.c.startServer()
	if err != nil {
		return err
	}
	stmt, err := srv.key.SecretSQL(secret, srv.addr(), r.g.uri())
	if err != nil {
		return err
	}
	if err := exec(ctx, stmt); err != nil {
		return fmt.Errorf("pointing DuckDB at the relay for CloudWatch events: %s", srv.key.Redact(err.Error()))
	}
	return nil
}

// server is the relay.
type server struct {
	c   *Client
	key *relaykey.Key
	ln  net.Listener
	srv *http.Server

	mu    sync.Mutex
	cache []*openFile // the last files opened, newest last
}

// openFile is a sealed file's contents, as of its size and time.
type openFile struct {
	path    string // the file's own path
	size    int64
	mod     time.Time
	data    []byte
	etag    string
	release func()
}

// cacheFiles is how many opened files the relay keeps: DuckDB reads a file
// in a few parts, one after another.
const cacheFiles = 8

func (c *Client) startServer() (*server, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("the CloudWatch source is closed")
	}
	if c.srv != nil {
		return c.srv, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("starting the relay DuckDB reads CloudWatch events through: %w", err)
	}
	s := &server{c: c, key: relaykey.New(), ln: ln}
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	go s.srv.Serve(ln)
	c.srv = s
	return s, nil
}

func (s *server) addr() string { return s.ln.Addr().String() }

func (s *server) close() error { return s.srv.Close() }

// opened is a group's file (rel, under its folder, without .sealed),
// opened, and its tag.
func (c *Client) opened(g *Group, rel string) ([]byte, *openFile, error) {
	file := g.dir + "/" + rel + ".sealed"
	root, err := os.OpenRoot(g.dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	f, err := root.Open(rel + ".sealed")
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a plain file", file)
	}
	var s *server
	c.mu.Lock()
	s = c.srv
	c.mu.Unlock()
	if s != nil {
		if of := s.cached(file, st); of != nil {
			return of.data, of, nil
		}
	}
	sealedData, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, nil, err
	}
	data, err := c.key.OpenFor(sealedData, g.sub+"/"+rel)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	sum := sha256.Sum256(sealedData)
	of := &openFile{path: file, size: st.Size(), mod: st.ModTime(), data: data, etag: `"` + hex.EncodeToString(sum[:12]) + `"`}
	if s != nil {
		s.keep(of)
	}
	return data, of, nil
}

func (s *server) cached(file string, st fs.FileInfo) *openFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, of := range s.cache {
		if of.path == file {
			if of.size != st.Size() || !of.mod.Equal(st.ModTime()) {
				s.cache = append(s.cache[:i], s.cache[i+1:]...)
				return nil
			}
			s.cache = append(append(s.cache[:i], s.cache[i+1:]...), of)
			return of
		}
	}
	return nil
}

func (s *server) keep(of *openFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, o := range s.cache {
		if o.path == of.path {
			s.cache = append(s.cache[:i], s.cache[i+1:]...)
			break
		}
	}
	s.cache = append(s.cache, of)
	if len(s.cache) > cacheFiles {
		s.cache = append([]*openFile(nil), s.cache[len(s.cache)-cacheFiles:]...)
	}
}

// refuse answers as S3 does when it won't.
func refuse(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	var b strings.Builder
	for _, c := range msg {
		switch c {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		default:
			b.WriteRune(c)
		}
	}
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>local-athena: %s</Message></Error>", code, b.String())
}

func (s *server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		refuse(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "only reads are answered")
		return
	}
	rawPath, rawQuery, _ := strings.Cut(req.RequestURI, "?")
	if err := s.key.Verify(req, rawPath, rawQuery); err != nil {
		refuse(w, http.StatusForbidden, "AccessDenied", err.Error())
		return
	}
	if rawQuery != "" {
		refuse(w, http.StatusForbidden, "AccessDenied", "only plain reads of files are answered")
		return
	}
	p, err := url.PathUnescape(rawPath)
	if err != nil {
		refuse(w, http.StatusBadRequest, "InvalidURI", "a path that can't be read")
		return
	}
	var g *Group
	var rel string
	for _, x := range s.c.groups {
		if r, ok := strings.CutPrefix("s3:/"+p, x.uri()+"/"); ok && chunkRel.MatchString(r) {
			g, rel = x, r
			break
		}
	}
	if g == nil || logformat.FromChunkName(path.Base(rel)) == nil {
		refuse(w, http.StatusNotFound, "NoSuchKey", "not a file of the log groups being read")
		return
	}
	data, of, err := s.c.opened(g, rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		refuse(w, http.StatusNotFound, "NoSuchKey", "no such file")
		return
	case err != nil:
		refuse(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.Header().Set("ETag", of.etag)
	w.Header().Set("Content-Type", "application/octet-stream")
	// Range, If-None-Match, If-Modified-Since and HEAD, as S3 has them.
	http.ServeContent(w, req, path.Base(rel), of.mod, bytes.NewReader(data))
}

// readSealed unpacks a sealed file of events (tests).
func readSealed(g *Group, rel string) ([]byte, error) {
	data, _, err := g.c.opened(g, rel)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}
