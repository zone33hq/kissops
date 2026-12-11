// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/netguard"
)

func TestTCP_ConnectAndRefuse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	k, ok := Lookup("tcp")
	if !ok {
		t.Fatal("tcp kind not registered")
	}
	addr := ln.Addr().String()
	res := k.Probe(context.Background(), TestEnv(), map[string]string{"host": addr})
	if res.Status != "ok" {
		t.Fatalf("open port: %+v", res)
	}
	ln.Close()
	res = k.Probe(context.Background(), TestEnv(), map[string]string{"host": addr})
	if res.Status != "fail" || !strings.Contains(res.Detail, "refused") {
		t.Fatalf("closed port: %+v", res)
	}
	if err := k.Validate(map[string]string{"host": "nope"}); err == nil {
		t.Fatal("host without port must not validate")
	}
}

// TestTCP_ZeroTimeoutUsesDefault covers the contributor's trap item 8 of the
// final review flags: an Env built by struct literal without setting Timeout
// (easy to do in a hand-rolled test or a future caller) must still succeed
// against a fast local listener, not have its context expire before Dial
// even runs. httpKind already guards this; tcpKind and dnsKind did not.
func TestTCP_ZeroTimeoutUsesDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	k, _ := Lookup("tcp")
	env := TestEnv()
	env.Timeout = 0
	res := k.Probe(context.Background(), env, map[string]string{"host": ln.Addr().String()})
	if res.Status != "ok" {
		t.Fatalf("zero Timeout: %+v, want ok against a local listener", res)
	}
}

// TestTCP_PrivateTargetRefusedByGuard proves the TCP kind dials through
// env.Dial rather than net.Dial directly: a policy with AllowPrivate false
// must refuse a loopback target the same way the HTTP kind does.
func TestTCP_PrivateTargetRefusedByGuard(t *testing.T) {
	p := netguard.Policy{}
	env := Env{Dial: p.DialContext, Timeout: time.Second}
	k, _ := Lookup("tcp")
	res := k.Probe(context.Background(), env, map[string]string{"host": "127.0.0.1:9"})
	// Status is "unknown", not "fail": the guard refusing our own dial says
	// nothing about the target. Detail is what proves the guard ran.
	if res.Status != StatusUnknown || !strings.Contains(res.Detail, "blocked") {
		t.Fatalf("guard not applied: %+v", res)
	}
}
