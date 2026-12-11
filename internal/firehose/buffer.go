// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package firehose

import (
	"sync"
	"time"
)

// Event is the smallest payload the live stream needs. `Outcome` is one of
// "routed" | "dropped". `Reason` is shown in the firehose "Why?" tooltip
// for dropped rows (e.g. "static asset").
type Event struct {
	// Seq is the per-project arrival number, assigned by Push, counting from
	// 1. It orders events by when they reached this buffer rather than by
	// when they claim to have happened, which is what a live tail needs:
	// logs arrive from many containers whose clocks disagree, so a cursor
	// on Timestamp silently drops anything that turns up late. Zero means
	// "never pushed" — the unused slots of a ring that has not wrapped yet.
	Seq       uint64
	Timestamp time.Time
	Category  string
	Outcome   string
	Level     string
	Source    string
	Raw       []byte
	Reason    string
}

// Buffers holds one bounded ring per project ID.
type Buffers struct {
	cap   int
	mu    sync.Mutex
	rings map[string]*ring
}

func NewBuffers(perProjectCap int) *Buffers {
	if perProjectCap <= 0 {
		perProjectCap = 200
	}
	return &Buffers{cap: perProjectCap, rings: map[string]*ring{}}
}

func (b *Buffers) Push(project string, e Event) {
	b.mu.Lock()
	r, ok := b.rings[project]
	if !ok {
		r = &ring{items: make([]Event, b.cap)}
		b.rings[project] = r
	}
	b.mu.Unlock()
	r.push(e)
}

func (b *Buffers) get(project string) *ring {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rings[project]
}

// Since returns events whose Timestamp > t, oldest first, together with the
// arrival cursor as of that same read. Seed a tail from this cursor rather
// than from the last event's Seq: both come from one locked read, so an
// event that arrives between the snapshot and the first poll cannot slip
// through the gap.
func (b *Buffers) Since(project string, t time.Time) ([]Event, uint64) {
	r := b.get(project)
	if r == nil {
		return nil, 0
	}
	return r.since(t)
}

// SinceSeq returns the events that arrived after cursor, oldest first, and
// the cursor to use next. An unknown project leaves the cursor untouched
// rather than resetting it to zero, which would replay the whole ring.
func (b *Buffers) SinceSeq(project string, cursor uint64) ([]Event, uint64) {
	r := b.get(project)
	if r == nil {
		return nil, cursor
	}
	return r.sinceSeq(cursor)
}

type ring struct {
	mu    sync.Mutex
	items []Event
	head  int    // index of the most recent
	full  bool   // true once we've wrapped at least once
	next  uint64 // arrival counter; the Seq of the most recent push
}

func (r *ring) push(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	e.Seq = r.next
	r.head = (r.head + 1) % len(r.items)
	if r.head == 0 {
		r.full = true
	}
	r.items[r.head] = e
}

// each yields every slot in arrival order, oldest first. Slots that have
// never been written are yielded too; both callers filter them out, since a
// zero Event has Seq 0 and a zero Timestamp.
func (r *ring) each(fn func(Event)) {
	n := len(r.items)
	start, count := 0, n
	if r.full {
		start = (r.head + 1) % n
	} else {
		count = r.head + 1
	}
	for i := 0; i < count; i++ {
		fn(r.items[(start+i)%n])
	}
}

func (r *ring) since(t time.Time) ([]Event, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, 0, len(r.items))
	r.each(func(e Event) {
		if e.Seq > 0 && e.Timestamp.After(t) {
			out = append(out, e)
		}
	})
	return out, r.next
}

func (r *ring) sinceSeq(cursor uint64) ([]Event, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, 0, len(r.items))
	r.each(func(e Event) {
		if e.Seq > cursor {
			out = append(out, e)
		}
	})
	return out, r.next
}
