// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package shipper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

// ResolveID returns override when it is set, without touching path, and
// otherwise the persisted id from LoadOrCreateID. The override exists for
// fleets whose hostnames change per deploy; everyone else keeps the file.
func ResolveID(override, path string) (string, error) {
	if override = strings.TrimSpace(override); override != "" {
		return override, nil
	}
	return LoadOrCreateID(path)
}

// LoadOrCreateID returns the stable agent UUID for this host. On first run
// it generates a new UUID and persists it to path with 0600 perms. On
// subsequent runs it reads and returns the existing value.
//
// If reading fails (file exists but is unreadable) the error is returned so
// the caller can decide whether to bail or fall back to an ephemeral ID.
func LoadOrCreateID(path string) (string, error) {
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		id := strings.TrimSpace(string(b))
		if id == "" {
			return "", fmt.Errorf("agent id file %q is empty", path)
		}
		return id, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	id := uuid.NewString()
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	return id, nil
}
