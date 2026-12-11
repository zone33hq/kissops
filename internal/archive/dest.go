// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/zone33hq/kissops/internal/domain"
)

// Sealer encrypts destination credentials at rest. The stored blob is
// nonce || AES-256-GCM ciphertext || tag.
type Sealer struct{ aead cipher.AEAD }

// NewSealer derives an AES-256 key from secret, which must be at least 32
// bytes. Callers pass ARCHIVE_SECRET_KEY; there is deliberately no plaintext
// fallback, so a missing key means credentials cannot be stored at all.
func NewSealer(secret string) (*Sealer, error) {
	if len(secret) < 32 {
		return nil, errors.New("ARCHIVE_SECRET_KEY must be at least 32 bytes")
	}
	sum := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

func (s *Sealer) Seal(plaintext string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, []byte(plaintext), nil), nil
}

func (s *Sealer) Unseal(blob []byte) (string, error) {
	n := s.aead.NonceSize()
	if len(blob) < n {
		return "", errors.New("sealed blob too short")
	}
	out, err := s.aead.Open(nil, blob[:n], blob[n:], nil)
	if err != nil {
		return "", fmt.Errorf("unseal: %w", err)
	}
	return string(out), nil
}

// optionalCategories are the ones a destination may add. Audit is implicit.
var optionalCategories = []string{"access", "app"}

// ParseCategories parses a comma list into the known optional categories,
// in canonical order, ignoring unknowns and "audit" (always on).
func ParseCategories(raw string) []string {
	want := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		want[strings.ToLower(strings.TrimSpace(part))] = true
	}
	var out []string
	for _, c := range optionalCategories {
		if want[c] {
			out = append(out, c)
		}
	}
	return out
}

// DestFromEnv builds the instance-wide destination, or nil when archiving is
// not enabled by environment. env is injected so this is testable without
// touching the real environment.
func DestFromEnv(env map[string]string) *domain.ArchiveDest {
	get := func(k, def string) string {
		if v := env[k]; v != "" {
			return v
		}
		return def
	}
	if !strings.EqualFold(get("KISSOPS_ARCHIVE_ENABLED", ""), "true") {
		return nil
	}
	return &domain.ArchiveDest{
		Provider:   get("KISSOPS_ARCHIVE_PROVIDER", "other"),
		Endpoint:   get("KISSOPS_ARCHIVE_ENDPOINT", ""),
		Region:     get("KISSOPS_ARCHIVE_REGION", "us-east-1"),
		Bucket:     get("KISSOPS_ARCHIVE_BUCKET", ""),
		Prefix:     get("KISSOPS_ARCHIVE_PREFIX", ""),
		Categories: ParseCategories(get("KISSOPS_ARCHIVE_CATEGORIES", "access")),
		AccessKey:  get("KISSOPS_ARCHIVE_ACCESS_KEY", ""),
		SecretKey:  get("KISSOPS_ARCHIVE_SECRET_KEY", ""),
		PathStyle:  strings.EqualFold(get("KISSOPS_ARCHIVE_PATH_STYLE", "false"), "true"),
		SSE:        get("KISSOPS_ARCHIVE_SSE", ""),
		Enabled:    true,
		Source:     "env",
	}
}

// Resolver picks the destination for (org, project): the project row, then
// the org row, then the environment. Nil means archiving is off for that
// project. Rows carry sealed secrets; Resolve unseals them, so the returned
// value holds plaintext and must not be persisted.
type Resolver struct {
	store  domain.ArchiveDestStore
	env    *domain.ArchiveDest
	sealer *Sealer
}

func NewResolver(store domain.ArchiveDestStore, env *domain.ArchiveDest, sealer *Sealer) *Resolver {
	return &Resolver{store: store, env: env, sealer: sealer}
}

// Env returns the instance-wide destination, or nil.
func (r *Resolver) Env() *domain.ArchiveDest { return r.env }

// CanStoreCredentials is false when no ARCHIVE_SECRET_KEY was configured;
// the settings page refuses to save a secret in that state.
func (r *Resolver) CanStoreCredentials() bool { return r.sealer != nil }

func (r *Resolver) Resolve(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (*domain.ArchiveDest, error) {
	if r.store != nil {
		for _, pid := range []domain.ProjectID{projectID, ""} {
			d, err := r.store.GetArchiveDest(ctx, orgID, pid)
			if err != nil {
				return nil, err
			}
			if d == nil || !d.Enabled {
				continue
			}
			if r.sealer == nil {
				return nil, errors.New("archive destination row exists but ARCHIVE_SECRET_KEY is unset")
			}
			secret, err := r.sealer.Unseal(d.SecretKeyEnc)
			if err != nil {
				return nil, err
			}
			d.SecretKey = secret
			d.OrgID = orgID
			d.ProjectID = projectID
			if pid == "" {
				d.Source = "org"
			} else {
				d.Source = "project"
			}
			return d, nil
		}
	}
	if r.env != nil && r.env.Enabled {
		clone := *r.env
		clone.OrgID = orgID
		clone.ProjectID = projectID
		clone.Source = "env"
		return &clone, nil
	}
	return nil, nil
}
