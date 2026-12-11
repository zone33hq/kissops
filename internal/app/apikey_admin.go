// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// CreateAPIKey mints a machine-to-machine API key for orgID directly against
// the store and returns the plaintext token (shown once). Used by the server
// binary's create-apikey subcommand to bootstrap the first key on a
// self-hosted instance, where no session exists yet.
func CreateAPIKey(ctx context.Context, meta domain.MetaStore, orgID, name string) (string, error) {
	if name == "" {
		name = "cli"
	}
	plaintext := "kops_" + randToken(24)
	prefix := plaintext
	if len(prefix) > 13 {
		prefix = prefix[:13]
	}
	k := &domain.APIKey{
		ID:        domain.APIKeyID("ak_" + randToken(12)),
		OrgID:     domain.OrgID(orgID),
		Name:      name,
		Prefix:    prefix,
		Hash:      domain.HashAPIKey(plaintext),
		CreatedAt: time.Now().UTC(),
	}
	if err := meta.CreateAPIKey(ctx, k); err != nil {
		return "", err
	}
	return plaintext, nil
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
