// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type memDestStore struct {
	rows map[string]*domain.ArchiveDest // key org|project
}

func (m *memDestStore) key(o domain.OrgID, p domain.ProjectID) string {
	return string(o) + "|" + string(p)
}
func (m *memDestStore) GetArchiveDest(_ context.Context, o domain.OrgID, p domain.ProjectID) (*domain.ArchiveDest, error) {
	if d, ok := m.rows[m.key(o, p)]; ok {
		c := *d
		return &c, nil
	}
	return nil, nil
}
func (m *memDestStore) ListArchiveDests(context.Context) ([]domain.ArchiveDest, error) {
	var out []domain.ArchiveDest
	for _, d := range m.rows {
		out = append(out, *d)
	}
	return out, nil
}
func (m *memDestStore) UpsertArchiveDest(_ context.Context, d *domain.ArchiveDest) error {
	if m.rows == nil {
		m.rows = map[string]*domain.ArchiveDest{}
	}
	c := *d
	m.rows[m.key(d.OrgID, d.ProjectID)] = &c
	return nil
}
func (m *memDestStore) RecordArchiveTest(context.Context, domain.OrgID, domain.ProjectID, time.Time, error) error {
	return nil
}
func (m *memDestStore) RecordArchiveVerify(context.Context, domain.OrgID, domain.ProjectID, time.Time, string) error {
	return nil
}
func (m *memDestStore) RecordArchiveHealth(context.Context, domain.OrgID, domain.ProjectID, time.Time, error) error {
	return nil
}

func TestSealer_RoundTripAndRejectsShortKey(t *testing.T) {
	if _, err := NewSealer("short"); err == nil {
		t.Fatal("short secret must be refused")
	}
	s, err := NewSealer("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := s.Seal("sk-secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Unseal(blob)
	if err != nil || got != "sk-secret" {
		t.Fatalf("unseal: %q %v", got, err)
	}
	blob[len(blob)-1] ^= 1
	if _, err := s.Unseal(blob); err == nil {
		t.Fatal("tampered blob must fail")
	}
}

func TestDestFromEnv(t *testing.T) {
	if DestFromEnv(map[string]string{}) != nil {
		t.Fatal("disabled by default")
	}
	d := DestFromEnv(map[string]string{
		"KISSOPS_ARCHIVE_ENABLED":    "true",
		"KISSOPS_ARCHIVE_ENDPOINT":   "https://s3.fr-par.scw.cloud",
		"KISSOPS_ARCHIVE_REGION":     "fr-par",
		"KISSOPS_ARCHIVE_BUCKET":     "kissops-logs",
		"KISSOPS_ARCHIVE_CATEGORIES": "access, App, bogus",
		"KISSOPS_ARCHIVE_ACCESS_KEY": "AK",
		"KISSOPS_ARCHIVE_SECRET_KEY": "SK",
	})
	if d == nil || d.Source != "env" || !d.Enabled || d.Bucket != "kissops-logs" {
		t.Fatalf("dest: %+v", d)
	}
	if len(d.Categories) != 2 || d.Categories[0] != "access" || d.Categories[1] != "app" {
		t.Fatalf("categories: %v", d.Categories)
	}
	if !d.ArchivesCategory("audit") {
		t.Fatal("audit implicit")
	}
}

func TestResolver_ProjectThenOrgThenEnv(t *testing.T) {
	ctx := context.Background()
	sealer, _ := NewSealer("0123456789abcdef0123456789abcdef")
	store := &memDestStore{}
	env := DestFromEnv(map[string]string{
		"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://managed", "KISSOPS_ARCHIVE_REGION": "fr-par",
		"KISSOPS_ARCHIVE_BUCKET": "managed", "KISSOPS_ARCHIVE_ACCESS_KEY": "AK", "KISSOPS_ARCHIVE_SECRET_KEY": "SK",
	})
	r := NewResolver(store, env, sealer)

	d, err := r.Resolve(ctx, "o1", "p1")
	if err != nil || d == nil || d.Source != "env" || d.Bucket != "managed" || d.OrgID != "o1" || d.ProjectID != "p1" {
		t.Fatalf("env fallback: %+v %v", d, err)
	}

	enc, _ := sealer.Seal("org-secret")
	_ = store.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "", Endpoint: "https://byob", Region: "fr-par", Bucket: "acme", AccessKey: "AK2", SecretKeyEnc: enc, Enabled: true})
	d, _ = r.Resolve(ctx, "o1", "p1")
	if d.Source != "org" || d.Bucket != "acme" || d.SecretKey != "org-secret" || d.ProjectID != "p1" {
		t.Fatalf("org row: %+v", d)
	}

	enc2, _ := sealer.Seal("proj-secret")
	_ = store.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "p1", Endpoint: "https://client", Region: "fr-par", Bucket: "client", AccessKey: "AK3", SecretKeyEnc: enc2, Enabled: true})
	d, _ = r.Resolve(ctx, "o1", "p1")
	if d.Source != "project" || d.Bucket != "client" || d.SecretKey != "proj-secret" {
		t.Fatalf("project row: %+v", d)
	}
	d, _ = r.Resolve(ctx, "o1", "p2")
	if d.Source != "org" {
		t.Fatalf("other project falls to org row: %+v", d)
	}

	// A disabled row is skipped, not treated as "off": the env default still
	// applies below it.
	_ = store.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o2", Endpoint: "https://x", Bucket: "x", AccessKey: "a", SecretKeyEnc: enc, Enabled: false})
	d, _ = r.Resolve(ctx, "o2", "p1")
	if d == nil || d.Source != "env" {
		t.Fatalf("disabled row falls through to env: %+v", d)
	}

	none := NewResolver(store, nil, sealer)
	d, _ = none.Resolve(ctx, "o9", "p1")
	if d != nil {
		t.Fatalf("no row, no env: %+v", d)
	}
	if !none.CanStoreCredentials() || NewResolver(store, nil, nil).CanStoreCredentials() {
		t.Fatal("CanStoreCredentials follows the sealer")
	}
}
