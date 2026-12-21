package s3sync

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

// fakeSQS serves ReceiveMessage and DeleteMessageBatch, in the AWS JSON
// 1.0 protocol the SDK speaks, for any queue: what is received is hidden
// for its visibility timeout, and comes again unless deleted in time.
type fakeSQS struct {
	mu       sync.Mutex
	msgs     []*fakeMsg
	n        int
	received int // ReceiveMessage calls
	signers  map[string]bool
	deny     bool
}

type fakeMsg struct {
	id, body, handle string
	hidden           time.Time
	deleted          bool
}

func (f *fakeSQS) send(bodies ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bodies {
		f.n++
		f.msgs = append(f.msgs, &fakeMsg{id: fmt.Sprint("m", f.n), body: b})
	}
}

// left gives the bodies of the messages not deleted.
func (f *fakeSQS) left() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.msgs {
		if !m.deleted {
			out = append(out, m.body)
		}
	}
	return out
}

// shown reports whether every message was received at least once.
func (f *fakeSQS) shown() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.msgs {
		if m.handle == "" {
			return false
		}
	}
	return true
}

func (f *fakeSQS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	signer, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="), "/")
	var in struct {
		QueueUrl          string
		VisibilityTimeout int
		Entries           []struct{ Id, ReceiptHandle string }
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !strings.HasSuffix(in.QueueUrl, "/111111111111/alb-logs") {
		w.WriteHeader(400)
		fmt.Fprint(w, `{"__type":"com.amazonaws.sqs#QueueDoesNotExist","message":"no such queue"}`)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.0")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signers == nil {
		f.signers = map[string]bool{}
	}
	f.signers[signer] = true
	if f.deny {
		w.WriteHeader(400)
		fmt.Fprint(w, `{"__type":"com.amazon.coral.service#AccessDeniedException","message":"not yours"}`)
		return
	}
	switch r.Header.Get("X-Amz-Target") {
	case "AmazonSQS.ReceiveMessage":
		f.received++
		type msg struct{ MessageId, ReceiptHandle, MD5OfBody, Body string }
		var out struct{ Messages []msg }
		now := time.Now()
		for _, m := range f.msgs {
			if m.deleted || now.Before(m.hidden) || len(out.Messages) == 10 {
				continue
			}
			f.n++
			m.handle = fmt.Sprint("h", f.n)
			m.hidden = now.Add(time.Duration(in.VisibilityTimeout) * time.Second)
			sum := md5.Sum([]byte(m.body))
			out.Messages = append(out.Messages, msg{m.id, m.handle, hex.EncodeToString(sum[:]), m.body})
		}
		if len(out.Messages) == 0 {
			// A short long poll.
			f.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			f.mu.Lock()
		}
		json.NewEncoder(w).Encode(out)
	case "AmazonSQS.DeleteMessageBatch":
		type entry struct{ Id string }
		var out struct{ Successful, Failed []entry }
		for _, e := range in.Entries {
			ok := false
			for _, m := range f.msgs {
				if m.handle == e.ReceiptHandle && !m.deleted {
					m.deleted, ok = true, true
				}
			}
			if ok {
				out.Successful = append(out.Successful, entry{e.Id})
			} else {
				out.Failed = append(out.Failed, entry{e.Id})
			}
		}
		json.NewEncoder(w).Encode(out)
	default:
		w.WriteHeader(400)
		fmt.Fprint(w, `{"__type":"com.amazonaws.sqs#InvalidAction","message":"no"}`)
	}
}

func s3Event(bucket, key string, size int) string {
	return fmt.Sprintf(`{"Records":[{"eventVersion":"2.1","eventSource":"aws:s3","awsRegion":"us-east-1","eventTime":"2026-12-02T10:00:00.000Z","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":%q},"object":{"key":%q,"size":%d}}}]}`,
		bucket, url.QueryEscape(key), size)
}

func TestParseNotification(t *testing.T) {
	key := "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/02/a b+c.log.gz"
	direct := s3Event("logs", key, 5)
	sns, _ := json.Marshal(map[string]string{"Type": "Notification", "TopicArn": "arn:aws:sns:us-east-1:1:t", "Message": direct})
	bridge := fmt.Sprintf(`{"version":"0","detail-type":"Object Created","source":"aws.s3","time":"2026-12-02T10:00:00Z","detail":{"bucket":{"name":"logs"},"object":{"key":%q,"size":5}}}`, url.QueryEscape(key))
	for name, body := range map[string]string{"direct": direct, "sns": string(sns), "eventbridge": bridge} {
		evs, why := parseNotification(body)
		if len(evs) != 1 || why != "" || evs[0].bucket != "logs" || evs[0].key != key || evs[0].size != 5 || evs[0].time.IsZero() {
			t.Errorf("%s: %+v %q", name, evs, why)
		}
	}
	for body, want := range map[string]string{
		`{"Service":"Amazon S3","Event":"s3:TestEvent","Bucket":"logs"}`:                                                                 "",
		`{"Records":[{"eventSource":"aws:s3","eventName":"ObjectRemoved:Delete","s3":{"bucket":{"name":"logs"},"object":{"key":"x"}}}]}`: "",
		`{"source":"aws.s3","detail-type":"Object Deleted","detail":{"bucket":{"name":"logs"},"object":{"key":"x"}}}`:                    "",
		`not json`:          "it is not JSON",
		`{"hello":"world"}`: "it is not an S3 event notification",
		`{"Type":"Notification","Message":"nope"}`: "its SNS Message is not JSON",
		`{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"logs"},"object":{"key":"%zz"}}}]}`: `the key "%zz" of s3://logs does not read`,
	} {
		evs, why := parseNotification(body)
		if len(evs) != 0 || why != want {
			t.Errorf("%s: %+v %q, want %q", body, evs, why, want)
		}
	}
	many := `{"Records":[` + strings.Repeat(`{"eventSource":"aws:s3"},`, maxRecords) + `{}]}`
	if evs, why := parseNotification(many); len(evs) != 0 || !strings.Contains(why, "more than") {
		t.Errorf("many: %d %q", len(evs), why)
	}
}

func TestCheckQueueURL(t *testing.T) {
	for in, region := range map[string]string{
		"https://sqs.us-east-1.amazonaws.com/111111111111/alb-logs":                         "us-east-1",
		"https://sqs.cn-north-1.amazonaws.com.cn/111111111111/q.fifo":                       "cn-north-1",
		"https://eu-west-2.queue.amazonaws.com/111111111111/q":                              "eu-west-2",
		"https://vpce-0abc123-xyz.sqs.us-gov-west-1.vpce.amazonaws.com/111111111111/logs_q": "us-gov-west-1",
		"http://127.0.0.1:4566/000000000000/local":                                          "",
		"http://localhost:4566/000000000000/local":                                          "",
	} {
		got, err := CheckQueueURL(in)
		if err != nil || got != region {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{
		"http://sqs.us-east-1.amazonaws.com/111111111111/q",
		"https://sqs.us-east-1.amazonaws.com:8443/111111111111/q",
		"https://sqs.us-east-1.amazonaws.com.evil.example/111111111111/q",
		"https://evil.example/111111111111/q",
		"https://sqs.us-east-1.amazonaws.com/111111111111/q?x=1",
		"https://sqs.us-east-1.amazonaws.com/111111111111/q#x",
		"https://user@sqs.us-east-1.amazonaws.com/111111111111/q",
		"https://sqs.us-east-1.amazonaws.com/1111/q",
		"https://sqs.us-east-1.amazonaws.com/111111111111/q/extra",
		"https://sqs.us-east-1.amazonaws.com/111111111111/../q",
		"https://sqs.us-east-1.amazonaws.com/111111111111/a%20b",
		"https://sqs.us-east-1.amazonaws.com/111111111111/",
		"sqs.us-east-1.amazonaws.com/111111111111/q",
		"ftp://127.0.0.1/111111111111/q",
		"http://10.0.0.1:4566/000000000000/local",
	} {
		if _, err := CheckQueueURL(in); err == nil {
			t.Errorf("%s taken", in)
		}
	}
}

func TestQueueFeed(t *testing.T) {
	testCredentials(t)
	base := "AWSLogs/111111111111/elasticloadbalancing/us-east-1/"
	fake := &fakeS3{bucket: "logs", objects: map[string]string{base + "2026/12/01/a.log.gz": "aaaa"}}
	s3srv := httptest.NewServer(fake)
	defer s3srv.Close()
	sq := &fakeSQS{}
	sqsrv := httptest.NewServer(sq)
	defer sqsrv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	q, err := NewQueue(ctx, QueueOptions{URL: sqsrv.URL + "/111111111111/alb-logs"})
	if err != nil {
		t.Fatal(err)
	}
	woke := make(chan struct{}, 100)
	q.Wake = func() { woke <- struct{}{} }
	var logs []string
	var logMu sync.Mutex
	q.Logf = func(f string, a ...any) {
		logMu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		logMu.Unlock()
	}
	u, _ := ParseURI("s3://logs/" + base)
	o := Options{URI: u, CacheDir: t.TempDir(), Endpoint: s3srv.URL, Feed: q.Feed(u)}

	// The first sync lists, as ever.
	res, err := Sync(ctx, o)
	if err != nil || res.Unlisted || res.Downloaded != 1 || len(fake.lists) != 1 {
		t.Fatalf("first: %+v %v lists=%v", res, err, fake.lists)
	}

	b, d, e := base+"2026/12/02/b.log.gz", base+"2026/12/02/d.log.gz", base+"2026/12/02/e.log.gz"
	missing := base + "2026/12/02/missing.log.gz"
	fake.objects[b], fake.objects[d], fake.objects[e] = "bb", "dddd", "eeeee"
	sns, _ := json.Marshal(map[string]string{"Type": "Notification", "Message": s3Event("logs", d, 4)})
	sq.send(
		s3Event("logs", b, 2),
		`{"Service":"Amazon S3","Event":"s3:TestEvent","Bucket":"logs"}`,
		s3Event("other-bucket", b, 2),
		s3Event("logs", "elsewhere/x.log.gz", 2),
		s3Event("logs", base+"../../escape.log.gz", 2),
		s3Event("logs", missing, 9),
		string(sns),
		fmt.Sprintf(`{"source":"aws.s3","detail-type":"Object Created","detail":{"bucket":{"name":"logs"},"object":{"key":%q,"size":5}}}`, e),
	)
	go q.Run(ctx)
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Fatal("no wake")
	}
	for i := 0; !sq.shown() && i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	// What tells of nothing read here goes at once; the rest waits.
	for i := 0; len(sq.left()) != 4 && i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if left := sq.left(); len(left) != 4 {
		t.Fatalf("left before the sync: %d %v", len(left), left)
	}

	res, err = Sync(ctx, o)
	if err != nil || !res.Unlisted || res.Told != 4 || res.Downloaded != 3 || res.Failed != 1 || len(fake.lists) != 1 {
		t.Fatalf("fed: %+v %v lists=%v", res, err, fake.lists)
	}
	// Only the message of the object that could not be fetched is left, to
	// come again.
	if left := sq.left(); len(left) != 1 || !strings.Contains(left[0], "missing.log.gz") {
		t.Errorf("left after the sync: %v", left)
	}
	logMu.Lock()
	if got := strings.Join(logs, "\n"); !strings.Contains(got, "other-bucket") || !strings.Contains(got, "elsewhere/x.log.gz") {
		t.Errorf("logs: %s", got)
	}
	logMu.Unlock()

	// Every ListEvery, it lists all the same, and says what the queue missed.
	fake.objects[base+"2026/12/02/f.log.gz"] = "f"
	q.mu.Lock()
	q.ListEvery = 0
	q.mu.Unlock()
	res, err = Sync(ctx, o)
	if err != nil || res.Unlisted || res.Missed != 1 || res.Downloaded != 1 {
		t.Fatalf("listed: %+v %v", res, err)
	}
	sq.mu.Lock()
	if len(sq.signers) != 1 || !sq.signers["AKIDTEST"] {
		t.Errorf("signed by %v", sq.signers)
	}
	sq.mu.Unlock()
}

func TestQueueRemote(t *testing.T) {
	testCredentials(t)
	base := "AWSLogs/111111111111/elasticloadbalancing/us-east-1/"
	fake := &fakeS3{bucket: "logs", objects: map[string]string{base + "2026/12/01/a.log.gz": "aaaa"}}
	s3srv := httptest.NewServer(fake)
	defer s3srv.Close()
	sq := &fakeSQS{}
	sqsrv := httptest.NewServer(sq)
	defer sqsrv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	q, err := NewQueue(ctx, QueueOptions{URL: sqsrv.URL + "/111111111111/alb-logs"})
	if err != nil {
		t.Fatal(err)
	}
	woke := make(chan struct{}, 100)
	q.Wake = func() { woke <- struct{}{} }
	u, _ := ParseURI("s3://logs/" + base)
	r, err := NewRemote(ctx, Options{URI: u, Endpoint: s3srv.URL, Feed: q.Feed(u)})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if files, err := r.List(ctx, engine.DateRange{}); err != nil || len(files) != 1 || len(fake.lists) != 1 {
		t.Fatalf("first: %v %v", files, err)
	}
	b := base + "2026/12/02/b.log.gz"
	fake.objects[b] = "bb"
	sq.send(s3Event("logs", b, 2))
	go q.Run(ctx)
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Fatal("no wake")
	}
	files, err := r.List(ctx, engine.DateRange{})
	if err != nil || len(files) != 2 || len(fake.lists) != 1 {
		t.Fatalf("fed: %v %v lists=%v", paths(files), err, fake.lists)
	}
	if left := sq.left(); len(left) != 0 {
		t.Errorf("left: %v", left)
	}

	// Without a feed, a check for another source's queue lists nothing.
	r2, err := NewRemote(ctx, Options{URI: u, Endpoint: s3srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if _, err := r2.List(ctx, engine.DateRange{}); err != nil {
		t.Fatal(err)
	}
	n := len(fake.lists)
	if files, err := r2.List(engine.WokenContext(ctx), engine.DateRange{}); err != nil || len(files) != 2 || len(fake.lists) != n {
		t.Errorf("woken: %v %v lists %d -> %d", paths(files), err, n, len(fake.lists))
	}
}

func TestQueueErrors(t *testing.T) {
	testCredentials(t)
	sq := &fakeSQS{deny: true}
	sqsrv := httptest.NewServer(sq)
	defer sqsrv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q, err := NewQueue(ctx, QueueOptions{URL: sqsrv.URL + "/111111111111/alb-logs"})
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 10)
	q.Logf = func(f string, a ...any) { got <- fmt.Sprintf(f, a...) }
	go q.Run(ctx)
	select {
	case msg := <-got:
		if !strings.Contains(msg, "sqs:ReceiveMessage") {
			t.Errorf("message: %s", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message")
	}
	if _, err := NewQueue(ctx, QueueOptions{URL: "https://evil.example/111111111111/q"}); err == nil {
		t.Error("a queue on another host was taken")
	}
}
