// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/zone33hq/kissops/internal/netguard"
)

func init() { Register(tcpKind{}) }

// tcpKind is up when a TCP connection opens within the timeout. No banner
// read, no protocol handshake — just "can we connect."
type tcpKind struct{}

func (tcpKind) Name() string  { return "tcp" }
func (tcpKind) Label() string { return "TCP port" }
func (tcpKind) Fields() []Field {
	return []Field{{Key: "host", Label: "Host and port", Type: "hostport", Required: true, Placeholder: "db.internal:5432",
		Help: "Up when a TCP connection opens within the timeout."}}
}
func (k tcpKind) Validate(cfg map[string]string) error { return ValidateFields(k.Fields(), cfg) }
func (tcpKind) Target(cfg map[string]string) string    { return cfg["host"] }

func (tcpKind) Probe(ctx context.Context, env Env, cfg map[string]string) Result {
	timeout := env.Timeout
	if timeout <= 0 {
		// A test that builds Env by struct literal and forgets Timeout would
		// otherwise hand context.WithTimeout a zero or negative duration,
		// which expires the context immediately — httpKind guards the same
		// way.
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	c, err := env.Dial(ctx, "tcp", cfg["host"])
	ms := time.Since(start).Milliseconds()
	if err != nil {
		return Result{Status: FailureStatus(err), DurationMS: ms, Detail: shortErr(err)}
	}
	c.Close()
	return Result{Status: "ok", DurationMS: ms}
}

// shortErr keeps the operational part of a net error: "connection refused",
// "i/o timeout", or the guard's own reason — one line, no addresses repeated.
// Shared by the TCP and DNS kinds.
func shortErr(err error) string {
	s := err.Error()
	var blocked *netguard.BlockedError
	if errors.As(err, &blocked) {
		// The guard's own message already names the host/IP/reason in one
		// line; don't dig further into it.
		s = blocked.Error()
	} else {
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			s = opErr.Err.Error()
		}
	}
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}
