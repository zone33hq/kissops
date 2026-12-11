// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"strconv"
	"sync"
)

// DefaultRingSize bounds retained captures. Process-local and lost on restart
// by design (spec D3): no migration, no retention, no storage cost.
const DefaultRingSize = 200

// Ring is a fixed-size newest-wins buffer of finished captures.
type Ring struct {
	mu   sync.Mutex
	buf  []*Capture
	next int    // write cursor
	n    int    // live entries, <= len(buf)
	seq  uint64 // id source
}

// NewRing returns a ring holding at most size captures.
// size <= 0 means DefaultRingSize.
func NewRing(size int) *Ring {
	if size <= 0 {
		size = DefaultRingSize
	}
	return &Ring{buf: make([]*Capture, size)}
}

// Push stores c, assigning its ID, and evicts the oldest entry when full.
//
// The id is a base36 counter rather than a random token: ids are ring-scoped
// and short-lived, and a monotonic value makes "this capture was evicted"
// obvious when reading a URL.
func (r *Ring) Push(c *Capture) {
	if c == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	c.ID = strconv.FormatUint(r.seq, 36)
	r.buf[r.next] = c
	r.next = (r.next + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
}

// List returns live captures, newest first.
func (r *Ring) List() []*Capture {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]*Capture, 0, r.n)
	for i := 1; i <= r.n; i++ {
		// Walk backwards from the write cursor. Adding len(r.buf) keeps the
		// intermediate non-negative before the modulo, since Go's % takes the
		// sign of the dividend.
		idx := (r.next - i + len(r.buf)) % len(r.buf)
		out = append(out, r.buf[idx])
	}
	return out
}

// Get returns the capture with the given id, or nil if it was evicted.
func (r *Ring) Get(id string) *Capture {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, c := range r.buf {
		if c != nil && c.ID == id {
			return c
		}
	}
	return nil
}

// Latest returns the most recent capture, or nil when the ring is empty.
func (r *Ring) Latest() *Capture {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.n == 0 {
		return nil
	}
	return r.buf[(r.next-1+len(r.buf))%len(r.buf)]
}
