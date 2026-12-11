// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"errors"

	"github.com/zone33hq/kissops/internal/netguard"
)

// The three statuses a probe can record. They are plain strings because that is
// what ping_events.status has always held and what every reader switches on.
const (
	StatusOK   = "ok"
	StatusFail = "fail"
	// StatusUnknown means we did not measure: the request never left this host,
	// or it was abandoned for a reason that has nothing to do with the target.
	// Excluded from the availability figure entirely — it is in neither the
	// numerator nor the denominator, exactly like a probe that never ran.
	//
	// It must never page a customer. UptimeDown requires three consecutive
	// 'fail' samples, so an unmeasurable monitor cannot reach that bar; the
	// operator-side signal is the uptime worker's own heartbeat.
	StatusUnknown = "unknown"
)

// FailureStatus answers one question about a failed probe: did the request
// leave this host and get an answer from the target?
//
//   - No  → StatusUnknown. Our deploy cancelled it, our egress policy refused
//     it, our own code could not build the request. Charging a customer's
//     availability for that is simply wrong, and it is what this instance did
//     until 2026-10-07.
//   - Yes → StatusFail. A timeout, a refused connection, a reset, a rejected
//     certificate, a name that does not resolve: the target is accountable for
//     all of them.
//
// Deliberately a closed set of error classes, not a judgement. "This smells
// like our fault" scoring is how a measurement turns into an argument; a
// reviewer can check every line of this function against the spec's table.
func FailureStatus(err error) string {
	if err == nil {
		return StatusFail
	}
	switch {
	// Cancellation is checked before the deadline: a chain can carry both when
	// a slow probe is interrupted by a shutdown, and "ours" has to win, or a
	// deploy in the middle of a slow request is billed to the service.
	case errors.Is(err, context.Canceled):
		return StatusUnknown
	case errors.Is(err, netguard.ErrBlocked):
		return StatusUnknown
	}
	// The outbound proxy hop: its
	// own failures are ours — unreachable, credentials, a refusal — except a
	// 502/504, which is the proxy reporting that the target did not answer.
	// A CONNECT left unanswered past the deadline is not a ProxyError at all:
	// it reaches the deadline case below, like any slow target.
	var pe *netguard.ProxyError
	if errors.As(err, &pe) {
		if pe.Kind == netguard.ProxyUpstream {
			return StatusFail
		}
		return StatusUnknown
	}
	// Everything else, including context.DeadlineExceeded — the per-probe
	// timeout firing means the target did not answer in time, which is the
	// oldest definition of down there is.
	//
	// net.DNSError stays here too. A name that does not resolve IS down for the
	// target's users, and from a single vantage point we cannot tell that from
	// our own resolver failing. We take the pessimistic side of our own
	// ambiguity rather than quietly excusing a failure we might have caused.
	return StatusFail
}
