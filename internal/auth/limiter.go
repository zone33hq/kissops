// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Limiter is a fixed-window counter per key, in memory. It is the magic-link
// limiter generalised: one process, no persistence, pruned on use. Good
// enough for one binary; a multi-node SaaS would move it to the database.
//
// hits never shrinks on its own from pruning a single key — a key with zero
// remaining hits still holds an (empty-capacity) map entry — so distinct
// attacker-supplied keys (emails, IPs) would otherwise grow the map for the
// life of the process on a public endpoint. lastSweep bounds that: once per
// window, Allow walks the whole map and deletes every key left with no
// hits in the window.
type Limiter struct {
	limit  int
	window time.Duration
	mu     sync.Mutex
	hits   map[string][]time.Time

	lastSweep time.Time
}

func NewLimiter(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window, hits: map[string][]time.Time{}}
}

// prune drops key's hits older than the window and returns what is left. It
// must be called with l.mu held.
func (l *Limiter) prune(key string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	l.hits[key] = kept
	return kept
}

// Peek prunes key and reports whether another attempt at now would be
// allowed, without recording one. Callers that only want to charge the
// budget on failure (a login) call Peek before doing the expensive
// comparison, then Record only if it fails.
func (l *Limiter) Peek(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.prune(key, now)
	allowed := len(kept) < l.limit
	l.sweep(now)
	return allowed
}

// Record prunes key and unconditionally appends one hit at now — it does
// not consult or enforce the limit itself, so pair it with a Peek (or accept
// that it can push a key over the limit, which is fine for a fixed penalty).
func (l *Limiter) Record(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.prune(key, now)
	l.hits[key] = append(kept, now)
	l.sweep(now)
}

// Allow records one attempt for key at now and reports whether it is within
// the limit for the window ending at now. Equivalent to Peek followed by a
// Record when allowed — for callers with no success/failure distinction
// (the magic-link request has no notion of "correct").
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.prune(key, now)
	allowed := len(kept) < l.limit
	if allowed {
		l.hits[key] = append(kept, now)
	}
	l.sweep(now)
	return allowed
}

// sweep deletes every key with no hits left in the window, at most once per
// window so the cost of the full-map walk stays proportional to how often
// the limiter is actually used, not to how many keys it has ever seen.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.window {
		return
	}
	cutoff := now.Add(-l.window)
	for k, ts := range l.hits {
		fresh := ts[:0]
		for _, t := range ts {
			if t.After(cutoff) {
				fresh = append(fresh, t)
			}
		}
		if len(fresh) == 0 {
			delete(l.hits, k)
		} else {
			l.hits[k] = fresh
		}
	}
	l.lastSweep = now
}

// Throttle is the login throttle shared by the password form, the JSON login
// and the magic-link request: 10 per email and 100 per client IP per 15
// minutes (hardening D4).
type Throttle struct {
	PerEmail *Limiter
	PerIP    *Limiter
	Trusted  []*net.IPNet
}

func NewThrottle(trusted []*net.IPNet) *Throttle {
	return &Throttle{
		PerEmail: NewLimiter(10, 15*time.Minute),
		PerIP:    NewLimiter(100, 15*time.Minute),
		Trusted:  trusted,
	}
}

// Allow charges one attempt against both keys, regardless of outcome — for
// callers with no success/failure notion, such as the magic-link request. A
// nil Throttle allows everything, so handlers built without one (tests)
// keep working.
func (t *Throttle) Allow(r *http.Request, email string, now time.Time) bool {
	if t == nil {
		return true
	}
	ipOK := t.PerIP.Allow(ClientIP(r, t.Trusted), now)
	emailOK := t.PerEmail.Allow(email, now)
	return ipOK && emailOK
}

// Check peeks both limits without recording an attempt. Call it before doing
// the password-compare work: a request that is about to be refused never
// pays for the bcrypt cost, and — paired with RecordFailure below — a
// correct login is never charged against the budget. A nil Throttle allows
// everything.
func (t *Throttle) Check(r *http.Request, email string, now time.Time) bool {
	if t == nil {
		return true
	}
	return t.PerIP.Peek(ClientIP(r, t.Trusted), now) && t.PerEmail.Peek(email, now)
}

// RecordFailure charges one attempt against both keys. Call it after a
// failed password compare (including an unknown user or a user with no
// password set) — never after a success, so correct logins do not consume
// the budget. A nil Throttle is a no-op.
func (t *Throttle) RecordFailure(r *http.Request, email string, now time.Time) {
	if t == nil {
		return
	}
	t.PerIP.Record(ClientIP(r, t.Trusted), now)
	t.PerEmail.Record(email, now)
}
