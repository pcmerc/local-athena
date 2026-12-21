package s3sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/pcmerc/local-athena/internal/awscfg"
	"github.com/pcmerc/local-athena/internal/engine"
)

// A bucket can tell an SQS queue of every object written to it (an S3 event
// notification, straight or through SNS or EventBridge). With such a queue,
// --follow downloads each new log file as it is told of it, rather than
// listing the bucket every minute, and lists only now and then, in case a
// notification went astray.
//
// The queue is local-athena's own: what it reads is deleted, the messages
// about objects no source here reads included.

// Queue reads one SQS queue and hands what it tells of to the Feeds of the
// sources whose prefix the objects are under.
type Queue struct {
	url    string
	client *sqs.Client
	// Wake, if set, is called when a Feed has new objects: the engine's
	// Wake, so that they are imported now.
	Wake func()
	Logf func(format string, args ...any)
	// ListEvery is how often a Feed still lets its prefix be listed.
	ListEvery time.Duration

	mu      sync.Mutex
	feeds   []*Feed
	held    int // messages handed to feeds and not yet done with
	ignored int // messages about nothing a source reads
	free    chan struct{}
}

// QueueOptions say which queue to read, and with whose credentials: those
// of the sources it tells of.
type QueueOptions struct {
	URL     string
	Profile string
	Role    string
	Region  string // for a queue on this machine; others say theirs
}

// The SQS endpoints a queue's URL may be on: the region's, the old
// REGION.queue form and VPC endpoints'. Any other host is refused but for
// one on this machine (LocalStack, tests).
var (
	queueHost = []*regexp.Regexp{
		regexp.MustCompile(`^sqs\.([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2})\.amazonaws\.com(?:\.cn)?$`),
		regexp.MustCompile(`^([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2})\.queue\.amazonaws\.com(?:\.cn)?$`),
		regexp.MustCompile(`^vpce-[a-z0-9-]{1,64}\.sqs\.([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2})\.vpce\.amazonaws\.com(?:\.cn)?$`),
	}
	queuePath = regexp.MustCompile(`^/[0-9]{12}/[A-Za-z0-9_-]{1,75}(?:\.fifo)?$`)
)

// CheckQueueURL checks that s is an SQS queue's URL, and gives the region
// it is in ("" for one on this machine).
func CheckQueueURL(s string) (region string, err error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("%q is not an SQS queue's URL (such as https://sqs.us-east-1.amazonaws.com/111111111111/alb-logs): %s", s, why)
	}
	u, err := url.Parse(s)
	if err != nil {
		return bad("it does not parse")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return bad("it has more than a host and a path")
	}
	if !queuePath.MatchString(u.EscapedPath()) {
		return bad("its path is not /ACCOUNT/NAME")
	}
	host := u.Hostname()
	if loopback(host) && (u.Scheme == "http" || u.Scheme == "https") {
		return "", nil
	}
	if u.Scheme != "https" {
		return bad("it is not https")
	}
	if u.Port() != "" {
		return bad("it names a port")
	}
	for _, re := range queueHost {
		if m := re.FindStringSubmatch(strings.ToLower(host)); m != nil {
			return m[1], nil
		}
	}
	return bad("its host is not an SQS endpoint")
}

// NewQueue sets up reading a queue.
func NewQueue(ctx context.Context, o QueueOptions) (*Queue, error) {
	region, err := CheckQueueURL(o.URL)
	if err != nil {
		return nil, err
	}
	if region == "" {
		region = o.Region
	}
	cfg, err := awscfg.Load(ctx, awscfg.Options{Profile: o.Profile, Region: region, Role: o.Role})
	if err != nil {
		return nil, err
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	u, _ := url.Parse(o.URL)
	endpoint := u.Scheme + "://" + u.Host
	q := &Queue{url: o.URL, ListEvery: 15 * time.Minute, free: make(chan struct{}, 1)}
	q.client = sqs.NewFromConfig(cfg, func(so *sqs.Options) {
		// The queue's own host, as checked: not AWS_ENDPOINT_URL_SQS.
		so.BaseEndpoint = aws.String(endpoint)
	})
	return q, nil
}

// URL is the queue's URL.
func (q *Queue) URL() string { return q.url }

func (q *Queue) logf(format string, args ...any) {
	if q.Logf != nil {
		q.Logf(format, args...)
	}
}

// Feed is one source's share of a queue: the new objects under its prefix
// that the queue told of and a sync has not yet fetched. Give it as the
// source's Options.Feed.
type Feed struct {
	q        *Queue
	uri      URI
	pending  map[string]*notice // by key; q.mu
	lastList time.Time          // q.mu
}

// notice is an object the queue told of, and the messages that told of it.
type notice struct {
	obj  object
	msgs []*message
}

// message is one SQS message, kept until all it told of is fetched.
type message struct {
	handle string
	left   int  // notices not yet done with
	failed bool // one could not be fetched: leave it, to come again
}

// Feed adds a source to the queue.
func (q *Queue) Feed(u URI) *Feed {
	q.mu.Lock()
	defer q.mu.Unlock()
	f := &Feed{q: q, uri: u, pending: map[string]*notice{}}
	q.feeds = append(q.feeds, f)
	return f
}

// take hands a sync the objects told of since the last, and says whether
// the prefix is to be listed too: on the first sync, and every ListEvery.
func (f *Feed) take(now time.Time) (notes []*notice, list bool) {
	f.q.mu.Lock()
	defer f.q.mu.Unlock()
	for _, n := range f.pending {
		notes = append(notes, n)
	}
	clear(f.pending)
	return notes, f.lastList.IsZero() || now.Sub(f.lastList) >= f.q.ListEvery
}

// listed notes a listing of the whole prefix.
func (f *Feed) listed(now time.Time) {
	f.q.mu.Lock()
	f.lastList = now
	f.q.mu.Unlock()
}

// done says that a sync is through with notes: those in ok were fetched
// (or are not to be); the rest come again when their messages do. The
// messages all of whose notices were fetched are deleted.
func (f *Feed) done(ctx context.Context, notes []*notice, ok func(key string) bool) {
	if len(notes) == 0 {
		return
	}
	q := f.q
	var del []string
	q.mu.Lock()
	for _, n := range notes {
		good := ok(n.obj.key)
		for _, m := range n.msgs {
			m.failed = m.failed || !good
			if m.left--; m.left == 0 {
				q.held--
				if !m.failed {
					del = append(del, m.handle)
				}
			}
		}
	}
	q.mu.Unlock()
	select {
	case q.free <- struct{}{}:
	default:
	}
	q.delete(ctx, del)
}

// maxHeld is how many messages may wait for a sync before the queue stops
// asking for more.
const maxHeld = 2000

// Run reads the queue until ctx ends.
func (q *Queue) Run(ctx context.Context) {
	wait := time.Duration(0)
	var lastErr string
	for ctx.Err() == nil {
		q.mu.Lock()
		full := q.held >= maxHeld
		q.mu.Unlock()
		if full {
			select {
			case <-ctx.Done():
				return
			case <-q.free:
			case <-time.After(5 * time.Second):
			}
			continue
		}
		out, err := q.client.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
			QueueUrl:            aws.String(q.url),
			MaxNumberOfMessages: 10,
			WaitTimeSeconds:     20,
			// Long enough for the sync it waits for; a message not deleted
			// by then comes again, which does no harm.
			VisibilityTimeout: 600,
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			wait = min(max(2*wait, 5*time.Second), 5*time.Minute)
			if msg := err.Error(); msg != lastErr {
				lastErr = msg
				q.logf("Reading the queue %s: %v (trying again in %s; the prefix is still listed every %s)", q.url, explainQueue(err), wait, q.ListEvery)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		if lastErr != "" {
			q.logf("Reading the queue %s again", q.url)
			lastErr = ""
		}
		wait = 0
		q.handle(ctx, out.Messages)
	}
}

// handle hands each message's objects to their feeds, and deletes those
// that tell of nothing a source here reads.
func (q *Queue) handle(ctx context.Context, msgs []types.Message) {
	var del []string
	woke := false
	for _, m := range msgs {
		evs, why := parseNotification(aws.ToString(m.Body))
		type route struct {
			f   *Feed
			obj object
		}
		var routes []route
		for _, ev := range evs {
			if f, obj, ok := q.route(ev); ok {
				routes = append(routes, route{f, obj})
			} else if why == "" {
				why = "s3://" + ev.bucket + "/" + ev.key + " is under no source read here"
			}
		}
		if len(routes) == 0 {
			q.mu.Lock()
			q.ignored++
			n := q.ignored
			q.mu.Unlock()
			if n <= maxReported && why != "" {
				q.logf("Deleting a message on %s that tells of nothing to read: %s", q.url, why)
			} else if n == maxReported+1 {
				q.logf("Deleting more such messages on %s, without a word", q.url)
			}
			del = append(del, aws.ToString(m.ReceiptHandle))
			continue
		}
		// All of a message's objects at once, so that no sync is through
		// with it before the last is handed over.
		msg := &message{handle: aws.ToString(m.ReceiptHandle), left: len(routes)}
		q.mu.Lock()
		q.held++
		for _, r := range routes {
			if n := r.f.pending[r.obj.key]; n != nil {
				n.msgs = append(n.msgs, msg)
			} else {
				r.f.pending[r.obj.key] = &notice{obj: r.obj, msgs: []*message{msg}}
			}
		}
		q.mu.Unlock()
		woke = true
	}
	q.delete(ctx, del)
	if woke && q.Wake != nil {
		q.Wake()
	}
}

// route finds the feed an object is for, and checks it as a listing would.
func (q *Queue) route(ev event) (*Feed, object, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, f := range q.feeds {
		if ev.bucket != f.uri.Bucket || !strings.HasPrefix(ev.key, f.uri.Prefix) || !engine.IsLogFile(ev.key) {
			continue
		}
		rel, err := keyPath(ev.key)
		if err != nil || !strings.HasPrefix(ev.key, f.uri.DirPrefix()) || ev.size < 0 || ev.size > MaxObjectSize {
			continue
		}
		return f, object{key: ev.key, rel: rel, size: ev.size, modified: ev.time}, true
	}
	return nil, object{}, false
}

// delete deletes messages, ten at a time; what fails comes again.
func (q *Queue) delete(ctx context.Context, handles []string) {
	for len(handles) > 0 {
		n := min(len(handles), 10)
		var entries []types.DeleteMessageBatchRequestEntry
		for i, h := range handles[:n] {
			entries = append(entries, types.DeleteMessageBatchRequestEntry{Id: aws.String(strconv.Itoa(i)), ReceiptHandle: aws.String(h)})
		}
		handles = handles[n:]
		out, err := q.client.DeleteMessageBatch(ctx, &sqs.DeleteMessageBatchInput{QueueUrl: aws.String(q.url), Entries: entries})
		if err != nil {
			if ctx.Err() == nil {
				q.logf("Deleting %d messages on %s: %v (they come again, which does no harm)", len(entries), q.url, explainQueue(err))
			}
			return
		}
		_ = out // a message that was not deleted comes again
	}
}

// explainQueue adds a hint to the errors people hit most.
func explainQueue(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "AccessDenied"):
		return fmt.Errorf("%w (reading the queue takes sqs:ReceiveMessage and sqs:DeleteMessage on it)", err)
	case strings.Contains(msg, "NonExistentQueue"), strings.Contains(msg, "QueueDoesNotExist"):
		return fmt.Errorf("%w (no such queue: check the URL and its region)", err)
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return err
	}
	return explain(err)
}

// event is one object a notification tells of.
type event struct {
	bucket, key string
	size        int64
	time        time.Time
}

// maxRecords is the most objects one message may tell of; S3 sends one.
const maxRecords = 100

// notification is what parseNotification reads of a message.
type notification struct {
	// S3, straight or inside SNS's Message.
	Records []struct {
		EventSource string `json:"eventSource"`
		EventName   string `json:"eventName"`
		EventTime   string `json:"eventTime"`
		S3          struct {
			Bucket struct {
				Name string `json:"name"`
			} `json:"bucket"`
			Object struct {
				Key  string `json:"key"`
				Size int64  `json:"size"`
			} `json:"object"`
		} `json:"s3"`
	} `json:"Records"`
	Event string `json:"Event"` // s3:TestEvent
	// SNS
	Type    string `json:"Type"`
	Message string `json:"Message"`
	// EventBridge
	Source     string `json:"source"`
	DetailType string `json:"detail-type"`
	Time       string `json:"time"`
	Detail     struct {
		Bucket struct {
			Name string `json:"name"`
		} `json:"bucket"`
		Object struct {
			Key  string `json:"key"`
			Size int64  `json:"size"`
		} `json:"object"`
	} `json:"detail"`
}

// parseNotification reads the objects created that a message tells of: an
// S3 event notification, the same inside an SNS notification, or an
// EventBridge "Object Created" event. why says why there are none, when
// there are none.
func parseNotification(body string) (evs []event, why string) {
	var m notification
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil, "it is not JSON"
	}
	if m.Type == "Notification" && m.Message != "" {
		// SNS, without raw message delivery: the S3 event is its Message.
		m = notification{}
		if err := json.Unmarshal([]byte(body), &struct {
			Message *string `json:"Message"`
		}{&body}); err != nil || json.Unmarshal([]byte(body), &m) != nil {
			return nil, "its SNS Message is not JSON"
		}
	}
	switch {
	case m.Event == "s3:TestEvent":
		return nil, "" // S3 checking the queue, when the notification was set up
	case m.Source == "aws.s3":
		if m.DetailType != "Object Created" {
			return nil, ""
		}
		ev, err := newEvent(m.Detail.Bucket.Name, m.Detail.Object.Key, m.Detail.Object.Size, m.Time)
		if err != nil {
			return nil, err.Error()
		}
		return []event{ev}, ""
	case len(m.Records) > 0:
		if len(m.Records) > maxRecords {
			return nil, fmt.Sprintf("it tells of %d objects, more than the %d one may", len(m.Records), maxRecords)
		}
		for _, r := range m.Records {
			if r.EventSource != "aws:s3" || !strings.HasPrefix(r.EventName, "ObjectCreated:") {
				continue
			}
			ev, err := newEvent(r.S3.Bucket.Name, r.S3.Object.Key, r.S3.Object.Size, r.EventTime)
			if err != nil {
				why = err.Error()
				continue
			}
			evs = append(evs, ev)
		}
		return evs, why
	}
	return nil, "it is not an S3 event notification"
}

// newEvent reads an object's key, URL-encoded as S3 sends it ("+" for a
// space), and the time it was written.
func newEvent(bucket, key string, size int64, at string) (event, error) {
	k, err := url.QueryUnescape(key)
	if err != nil || k == "" || bucket == "" {
		return event{}, fmt.Errorf("the key %q of s3://%s does not read", key, bucket)
	}
	t, _ := time.Parse(time.RFC3339Nano, at)
	return event{bucket: bucket, key: k, size: size, time: t}, nil
}
