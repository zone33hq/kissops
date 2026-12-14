// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
)

// A socket the agent may not open (non-root agent, not in the socket's
// group) is reported once, then container metrics stay off quietly.
func TestDockerPermissionDeniedReportedOnce(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root opens any socket")
	}
	dir, err := os.MkdirTemp("/tmp", "kdock") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := dir + "/d.sock"
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_HOST", "unix://"+path)
	dockerClientOnce, dockerAvailable = sync.Once{}, false
	dockerDenied.Store(false)
	t.Cleanup(func() { dockerClientOnce, dockerAvailable = sync.Once{}, false; dockerDenied.Store(false) })

	if _, err := Docker(context.Background()); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("first call: err = %v, want a permission-denied report", err)
	}
	if got, err := Docker(context.Background()); err != nil || got != nil {
		t.Fatalf("second call: (%v, %v), want (nil, nil)", got, err)
	}
}
