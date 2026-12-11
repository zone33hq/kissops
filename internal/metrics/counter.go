// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"sync"
	"time"
)

const (
	bucketSeconds = 5
	bucketCount   = 60 // 5 minutes of history
)

// Counter is a ring buffer of bucketCount × bucketSeconds counters.
// SnapshotAt(t) returns the bucket values ordered oldest → newest.
type Counter struct {
	mu      sync.Mutex
	buckets [bucketCount]uint32
	head    int   // index of the current (newest) bucket
	headSec int64 // unix seconds / bucketSeconds for buckets[head]
}

func newCounterAt(now time.Time) *Counter {
	return &Counter{headSec: now.Unix() / bucketSeconds}
}

// NewCounter constructs a fresh Counter aligned to wall-clock now.
func NewCounter() *Counter { return newCounterAt(time.Now()) }

// IncAt bumps the bucket containing `now` by one.
func (c *Counter) IncAt(now time.Time) {
	sec := now.Unix() / bucketSeconds
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advanceLocked(sec)
	c.buckets[c.head]++
}

// Inc is the wall-clock convenience form.
func (c *Counter) Inc() { c.IncAt(time.Now()) }

// SnapshotAt returns a copy of the buckets oldest-first, decayed to `now`.
func (c *Counter) SnapshotAt(now time.Time) [bucketCount]uint32 {
	sec := now.Unix() / bucketSeconds
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advanceLocked(sec)
	var out [bucketCount]uint32
	for i := 0; i < bucketCount; i++ {
		idx := (c.head + 1 + i) % bucketCount // oldest first
		out[i] = c.buckets[idx]
	}
	return out
}

func (c *Counter) Snapshot() [bucketCount]uint32 { return c.SnapshotAt(time.Now()) }

func (c *Counter) advanceLocked(sec int64) {
	advance := int(sec - c.headSec)
	if advance <= 0 {
		return
	}
	if advance >= bucketCount {
		for i := range c.buckets {
			c.buckets[i] = 0
		}
		c.head = 0
		c.headSec = sec
		return
	}
	for i := 0; i < advance; i++ {
		c.head = (c.head + 1) % bucketCount
		c.buckets[c.head] = 0
	}
	c.headSec = sec
}
