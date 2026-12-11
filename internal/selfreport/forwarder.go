// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfreport

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// QueueSize bounds what waits to be sent (I14).
	QueueSize = 100
	// SendTimeout bounds one POST (I14).
	SendTimeout = 5 * time.Second
	// PerSiteInterval is the per-call-site rate limit: a self-DSN pointing at
	// its own failing ingest cannot turn one error into a storm (I14).
	PerSiteInterval = time.Minute

	envelopeContentType = "application/x-sentry-envelope"
)

// Forwarder sends Error-level records to a KissOPS project (I12). It is a
// selflog.Reporter: Report never blocks and never logs. Failures are counted
// and printed to stderr; nothing is retried or written to disk.
type Forwarder struct {
	endpoint, key string
	opts          Options
	client        *http.Client
	queue         chan []byte
	now           func() time.Time

	mu sync.Mutex
	// lastSent holds one entry per distinct call site ever reported. For a
	// logged error that's the slog.Error call site (about 100 of those in
	// the binary); for a recovered panic it's the crash PC, which can be any
	// line that panics, not just an explicit call site. Either way it is
	// bounded by the total number of lines in the binary, so it still needs
	// no eviction — it just may grow past 100 if panics are diverse.
	lastSent map[string]time.Time

	sent, dropped atomic.Int64
	// closed is set by Run when ctx ends, before it drains the queue:
	// enqueue checks it first so a Report racing shutdown is dropped and
	// counted instead of landing in a queue nothing will ever read again.
	closed atomic.Bool
}

// New validates the DSN. The error never contains it.
func New(dsn string, opts Options) (*Forwarder, error) {
	ep, key, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return &Forwarder{
		endpoint: ep, key: key, opts: opts,
		client:   &http.Client{Timeout: SendTimeout, Transport: opts.Transport},
		queue:    make(chan []byte, QueueSize),
		now:      time.Now,
		lastSent: map[string]time.Time{},
	}, nil
}

// Report implements selflog.Reporter.
func (f *Forwarder) Report(r slog.Record) {
	site, body := BuildEnvelope(r, f.opts, f.now())
	f.enqueue(site, body)
}

// reportAtSite is a test seam that skips PC-derived sites.
func (f *Forwarder) reportAtSite(r slog.Record, site string) {
	_, body := BuildEnvelope(r, f.opts, f.now())
	f.enqueue(site, body)
}

func (f *Forwarder) enqueue(site string, body []byte) {
	now := f.now()
	f.mu.Lock()
	if last, ok := f.lastSent[site]; ok && now.Sub(last) < PerSiteInterval {
		f.mu.Unlock()
		return // rate-limited: not a drop, the site already reported this minute
	}
	f.lastSent[site] = now
	f.mu.Unlock()
	if f.closed.Load() {
		f.dropped.Add(1) // Run has already shut down; nothing will ever read the queue
		return
	}
	select {
	case f.queue <- body:
	default:
		f.dropped.Add(1)
	}
}

// Run sends queued envelopes one at a time until ctx ends. closed is set
// before draining, not after: a Report arriving concurrently with shutdown
// must see the forwarder as closed and be counted as a drop by enqueue,
// rather than be queued into a channel this drain has already finished
// reading from (or already decided not to read from again).
func (f *Forwarder) Run(ctx context.Context) {
	for {
		select {
		case body := <-f.queue:
			f.send(body)
		case <-ctx.Done():
			f.closed.Store(true)
			f.drainDropped()
			return
		}
	}
}

// drainDropped empties whatever is left in the queue at shutdown, counting
// each as dropped. A non-blocking receive loop, not a len() snapshot, so it
// also catches anything enqueued in the brief window between closed being
// set and this running.
func (f *Forwarder) drainDropped() {
	for {
		select {
		case <-f.queue:
			f.dropped.Add(1)
		default:
			return
		}
	}
}

func (f *Forwarder) send(body []byte) {
	req, err := http.NewRequest(http.MethodPost, f.endpoint, bytes.NewReader(body))
	if err != nil {
		f.fail("build request")
		return
	}
	req.Header.Set("Content-Type", envelopeContentType)
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_client=kissops-self/1, sentry_key="+f.key)
	resp, err := f.client.Do(req)
	if err != nil {
		f.fail(fmt.Sprintf("%T", err)) // the type, not the text: the text can carry the endpoint
		return
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		f.fail(fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}
	f.sent.Add(1)
}

func (f *Forwarder) fail(why string) {
	f.dropped.Add(1)
	fmt.Fprintf(os.Stderr, "selfreport: could not send an error to KISSOPS_SELF_DSN (%s); dropped\n", why)
}

// Stats is what the Instance page shows.
func (f *Forwarder) Stats() (sent, dropped int64) { return f.sent.Load(), f.dropped.Load() }
