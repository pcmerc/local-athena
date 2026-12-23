// Package report writes the web UI's reports, on a dashboard or a trace,
// without a browser: it loads the page's own script
// (internal/server/static/app.js) in a JavaScript interpreter, with as much
// of a browser as the script needs (dom.js), has it open the view, and takes
// what its Report menu downloads. So the report is the page's, whatever the page comes to show.
//
// The script is the one this program serves, never one from outside; it
// has no files and no network, only the web UI's server, called here in
// this process. What the logs hold reaches it as data, as in a browser.
package report

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/dop251/goja"

	"github.com/pcmerc/local-athena/internal/engine"
)

//go:embed dom.js
var domJS string

const (
	// chartWidth is how wide the charts are drawn, in CSS pixels: a report's
	// page is at most 1200 wide. A narrower window scales them.
	chartWidth = 1126
	// maxSteps bounds the page's requests and timers: a dashboard takes some
	// dozens.
	maxSteps = 20000
)

// A Page is the web UI the report is taken from.
type Page struct {
	// Handler is the web UI's server, and Token what its API asks for.
	Handler http.Handler
	Token   string
	// Origin is where the report's link to the dashboard points, such as
	// http://127.0.0.1:8642.
	Origin string
}

// A Request says what the report is on, as the dashboard's own controls do.
type Request struct {
	Table string // "" for the one the dashboard opens with
	// Last is the seconds up to the newest log line (-1: all of it); or the
	// range is From to To, in RFC 3339. With neither, the newest 24 hours.
	Last     int
	From, To string
	Filter   map[string]string
	// Compare is the period to compare with: "" for the one before, day,
	// week, or its start.
	Compare string
	// ExplainFrom and ExplainTo are a stretch to explain, in RFC 3339.
	ExplainFrom, ExplainTo string
	// Around is a moment, in RFC 3339, to compare before and after; and
	// Window the minutes either side of it, 0 for the usual half hour.
	Around   string
	Window   int
	Redact   bool
	Markdown bool
}

// A TraceRequest says which request to report on: by its ID, or by its time
// (2026-12-10T14:03:12.482113, in UTC) and client.
type TraceRequest struct {
	Table            string // "" to look in every one
	ID, Time, Client string
	Redact           bool
	Markdown         bool
}

// A Report is the file the page saved.
type Report struct {
	Name string // as the page names it, such as incident-alb_logs-….html
	Text string
	// Missing says what couldn't be worked out, and so isn't in it.
	Missing []string
}

// Make writes the report r asks for.
func Make(ctx context.Context, p Page, r Request) (*Report, error) {
	return browse(ctx, p, func(b *browser) (*Report, error) { return b.run(r) })
}

// MakeTrace writes the report on one request. The error is
// engine.ErrNotFound when the logs have no such request.
func MakeTrace(ctx context.Context, p Page, r TraceRequest) (*Report, error) {
	return browse(ctx, p, func(b *browser) (*Report, error) { return b.runTrace(r) })
}

func browse(ctx context.Context, p Page, run func(*browser) (*Report, error)) (*Report, error) {
	b := &browser{ctx: ctx, page: p, vm: goja.New()}
	defer context.AfterFunc(ctx, func() { b.vm.Interrupt(ctx.Err()) })()
	rep, err := run(b)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return rep, err
}

// browser is one page, from its start to its report.
type browser struct {
	ctx  context.Context
	page Page
	vm   *goja.Runtime

	handle   *goja.Object // dom.js's
	saved    *Report
	missing  bool            // the server had no such request to trace
	rejected []*goja.Promise // promises that failed with no one to tell
}

func (b *browser) run(r Request) (*Report, error) {
	filter := maps.Clone(r.Filter)
	if filter == nil {
		filter = map[string]string{}
	}
	err := b.show("dashboard", "#dash-error", r.Redact, "dash", map[string]any{"table": r.Table, "last": r.Last, "from": r.From, "to": r.To,
		"filter": filter, "compare": r.Compare, "xfrom": r.ExplainFrom, "xto": r.ExplainTo, "deploy": r.Around, "dwin": r.Window})
	if err != nil {
		return nil, err
	}
	if r.ExplainFrom != "" {
		t, err := b.text("#explain .panel-error")
		if err != nil || t != "" {
			return nil, errors.Join(err, says(t))
		}
		// The page closes an explanation that has nothing to compare with.
		if t, err = b.text("#explain"); err != nil || t == "" {
			return nil, errors.Join(err, errors.New("the stretch to explain must be inside the report's range, and not all of it"))
		}
	}
	if r.Around != "" {
		if t, err := b.text("#deploy-cmp .panel-error"); err != nil || t != "" {
			return nil, errors.Join(err, says(t))
		}
	}
	var missing []string
	for _, sel := range []string{"#dash-cost .panel-error", "#dash-custom .panel-error"} {
		t, err := b.text(sel)
		if err != nil {
			return nil, err
		}
		if t != "" {
			missing = append(missing, t)
		}
	}
	if err := b.save("#report-menu", "#dash-report", r.Markdown); err != nil {
		return nil, err
	}
	b.saved.Missing = missing
	return b.saved, nil
}

func (b *browser) runTrace(r TraceRequest) (*Report, error) {
	err := b.show("trace", "#trace-error", r.Redact, "trace", map[string]any{"table": r.Table, "id": r.ID, "time": r.Time, "client": r.Client})
	if b.missing {
		return nil, engine.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := b.save("#trace-report-menu", "#trace-report", r.Markdown); err != nil {
		return nil, err
	}
	return b.saved, nil
}

// show opens the page on view, with what it keeps of it under key, and says
// what the page says went wrong: in #error at its start, in failed for the
// view.
func (b *browser) show(view, failed string, redacted bool, key string, kept any) error {
	keep := func(v any) string { j, _ := json.Marshal(v); return string(j) }
	if err := b.open(keep(map[string]string{
		"local-athena.token":  b.page.Token,
		"local-athena.view":   keep(view),
		"local-athena.redact": keep(redacted),
		"local-athena." + key: keep(kept),
	})); err != nil {
		return err
	}
	if err := b.settle(); err != nil {
		return err
	}
	for _, sel := range []string{"#error", "#token-banner", failed} {
		if t, err := b.text(sel); err != nil || t != "" {
			return errors.Join(err, says(t))
		}
	}
	return nil
}

// save takes the report that menu, button's, saves.
func (b *browser) save(menu, button string, markdown bool) error {
	as := "html"
	if markdown {
		as = "md"
	}
	if _, err := b.call("click", menu+` [data-act="`+as+`"]`); err != nil {
		return err
	}
	if err := b.settle(); err != nil {
		return err
	}
	if b.saved == nil {
		// The button says why, for two seconds: "Not redacted: not saved".
		t, _ := b.text(button)
		return fmt.Errorf("the page saved no report: %s", strings.TrimSpace(t))
	}
	return nil
}

func says(t string) error {
	if t = strings.TrimSpace(t); t == "" {
		return nil
	}
	return errors.New(t)
}

// open loads the page, with what it has kept (localStorage, as JSON).
func (b *browser) open(store string) error {
	index, err := b.get("/")
	if err != nil {
		return err
	}
	tree, err := parsePage(index)
	if err != nil {
		return fmt.Errorf("index.html: %w", err)
	}
	css, err := b.get("/style.css")
	if err != nil {
		return err
	}
	b.vm.SetPromiseRejectionTracker(func(p *goja.Promise, op goja.PromiseRejectionOperation) {
		if op == goja.PromiseRejectionReject {
			b.rejected = append(b.rejected, p)
		} else { // handled after all
			b.rejected = slices.DeleteFunc(b.rejected, func(x *goja.Promise) bool { return x == p })
		}
	})
	host := b.vm.NewObject()
	for k, v := range map[string]any{
		"width": chartWidth, "page": tree, "css": css, "store": store, "origin": b.page.Origin,
		"fetch": b.fetch, "random": random,
		"download": func(name, typ, text string) { b.saved = &Report{Name: name, Text: text} },
	} {
		if err := host.Set(k, v); err != nil {
			return err
		}
	}
	dom, app, err := b.programs()
	if err != nil {
		return err
	}
	v, err := b.vm.RunProgram(dom)
	if err != nil {
		return err
	}
	start, ok := goja.AssertFunction(v)
	if !ok {
		return errors.New("dom.js is not a function")
	}
	if v, err = start(goja.Undefined(), host); err != nil {
		return b.why(err)
	}
	b.handle = v.ToObject(b.vm)
	if _, err = b.vm.RunProgram(app); err != nil {
		return b.why(err)
	}
	return nil
}

var (
	domProgram = sync.OnceValues(func() (*goja.Program, error) { return goja.Compile("dom.js", domJS, true) })
	appMu      sync.Mutex
	appSource  string
	appProgram *goja.Program
)

// programs are dom.js and the page's script, compiled: the same ones for
// each report of a run.
func (b *browser) programs() (dom, app *goja.Program, err error) {
	if dom, err = domProgram(); err != nil {
		return nil, nil, err
	}
	src, err := b.get("/app.js")
	if err != nil {
		return nil, nil, err
	}
	appMu.Lock()
	defer appMu.Unlock()
	if appProgram == nil || appSource != src {
		if app, err = goja.Compile("app.js", src, true); err != nil {
			return nil, nil, err
		}
		appProgram, appSource = app, src
	}
	return dom, appProgram, nil
}

// settle runs the page until it waits for nothing.
func (b *browser) settle() error {
	for range maxSteps {
		more, err := b.call("step")
		if err != nil {
			return err
		}
		if len(b.rejected) > 0 {
			return fmt.Errorf("the page's script failed: %s", stack(b.rejected[0].Result()))
		}
		if !more.ToBoolean() {
			return nil
		}
	}
	return errors.New("the page never finished loading")
}

func (b *browser) call(fn string, args ...any) (goja.Value, error) {
	f, ok := goja.AssertFunction(b.handle.Get(fn))
	if !ok {
		return nil, fmt.Errorf("dom.js has no %s", fn)
	}
	vals := make([]goja.Value, len(args))
	for i, a := range args {
		vals[i] = b.vm.ToValue(a)
	}
	v, err := f(goja.Undefined(), vals...)
	return v, b.why(err)
}

func (b *browser) text(sel string) (string, error) {
	v, err := b.call("text", sel)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(v.String()), nil
}

// why is an error of the script's, with where it was.
func (b *browser) why(err error) error {
	var ex *goja.Exception
	if errors.As(err, &ex) {
		return fmt.Errorf("the page's script failed: %s", ex.String())
	}
	return err
}

// stack is what a promise failed with, and where, if it is an error.
func stack(v goja.Value) string {
	if o, ok := v.(*goja.Object); ok {
		if s := o.Get("stack"); s != nil && !goja.IsUndefined(s) {
			return s.String()
		}
	}
	return v.String()
}

func random(n int) []int {
	b := make([]byte, min(max(n, 0), 1<<10))
	_, _ = rand.Read(b)
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

// get is a file of the page's.
func (b *browser) get(path string) (string, error) {
	r := b.fetch(http.MethodGet, path, "{}", "")
	if r["status"] != http.StatusOK {
		return "", fmt.Errorf("the page's %s: %v", path, r["statusText"])
	}
	return r["body"].(string), nil
}

// fetch is the page's request to its server, answered in this process.
func (b *browser) fetch(method, path, headers, body string) map[string]any {
	fail := func(status int, err error) map[string]any {
		msg, _ := json.Marshal(map[string]string{"error": err.Error()})
		return map[string]any{"status": status, "statusText": http.StatusText(status), "body": string(msg)}
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return fail(http.StatusBadRequest, errors.New("a page asks its own server only"))
	}
	req, err := http.NewRequestWithContext(b.ctx, method, "http://127.0.0.1"+path, strings.NewReader(body))
	if err != nil {
		return fail(http.StatusBadRequest, err)
	}
	h := map[string]string{}
	if err := json.Unmarshal([]byte(headers), &h); err != nil {
		return fail(http.StatusBadRequest, err)
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	req.RemoteAddr, req.RequestURI = "127.0.0.1:0", path
	w := &answer{header: http.Header{}}
	b.page.Handler.ServeHTTP(w, req)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if path == "/api/trace" && w.status == http.StatusNotFound {
		b.missing = true
	}
	return map[string]any{"status": w.status, "statusText": http.StatusText(w.status), "body": w.body.String()}
}

// answer keeps what a handler writes.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header { return a.header }

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}

func (a *answer) Flush() {}

// parsePage is the page's index.html as dom.js builds it: JSON of [tag,
// attributes, children], children that are text as strings. The file is
// this program's own, and simple.
func parsePage(index string) (string, error) {
	type node struct {
		tag  string
		attr [][2]string
		kids []any
	}
	top := &node{}
	open := []*node{top}
	d := xml.NewDecoder(strings.NewReader(index))
	d.Strict, d.AutoClose, d.Entity = false, xml.HTMLAutoClose, xml.HTMLEntity
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		in := open[len(open)-1]
		switch t := tok.(type) {
		case xml.StartElement:
			n := &node{tag: strings.ToLower(t.Name.Local), attr: [][2]string{}, kids: []any{}}
			for _, a := range t.Attr {
				n.attr = append(n.attr, [2]string{a.Name.Local, a.Value}) // hidden's, with none, is hidden
			}
			open = append(open, n)
		case xml.EndElement:
			if len(open) < 2 {
				return "", fmt.Errorf("a stray </%s>", t.Name.Local)
			}
			open = open[:len(open)-1]
			up := open[len(open)-1]
			up.kids = append(up.kids, []any{in.tag, in.attr, in.kids})
		case xml.CharData:
			in.kids = append(in.kids, string(t))
		}
	}
	if len(open) != 1 {
		return "", fmt.Errorf("<%s> isn't closed", open[len(open)-1].tag)
	}
	for _, k := range top.kids {
		if _, ok := k.([]any); ok {
			b, err := json.Marshal(k)
			return string(b), err
		}
	}
	return "", errors.New("no page")
}
