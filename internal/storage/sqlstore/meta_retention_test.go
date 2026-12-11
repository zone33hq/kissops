// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestRetentionPolicyRoundTrip(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)

	p := domain.DefaultSelfHosted("org_1", time.Now().UTC())
	if err := s.UpsertRetentionPolicy(ctx, &p); err != nil {
		t.Fatalf("UpsertRetentionPolicy: %v", err)
	}
	got, err := s.GetRetentionPolicy(ctx, "org_1")
	if err != nil {
		t.Fatalf("GetRetentionPolicy: %v", err)
	}
	if got.ErrorsDays != 14 || got.HotLogDays != 14 {
		t.Fatalf("unexpected policy: %+v", got)
	}

	p2 := p
	p2.ErrorsDays = 30
	if err := s.UpsertRetentionPolicy(ctx, &p2); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	got2, err := s.GetRetentionPolicy(ctx, "org_1")
	if err != nil {
		t.Fatalf("re-get: %v", err)
	}
	if got2.ErrorsDays != 30 {
		t.Fatalf("upsert did not overwrite, got %+v", got2)
	}
}

// TestRetentionPolicy_RoundTripsTransactionDays pins the bug that let
// transaction_events grow to 1.25M rows on the test VM: the policy struct had
// the fields, the schema had no columns, so the loader always returned 0 and
// prune.go skipped both deletes on every run.
func TestRetentionPolicy_RoundTripsTransactionDays(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)

	want := domain.DefaultSelfHosted("org_1", time.Now().UTC())
	if err := s.UpsertRetentionPolicy(ctx, &want); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, err := s.GetRetentionPolicy(ctx, "org_1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.TransactionsRawDays != want.TransactionsRawDays {
		t.Errorf("TransactionsRawDays = %d, want %d", got.TransactionsRawDays, want.TransactionsRawDays)
	}
	if got.TransactionsRollupDays != want.TransactionsRollupDays {
		t.Errorf("TransactionsRollupDays = %d, want %d", got.TransactionsRollupDays, want.TransactionsRollupDays)
	}

	// And an explicit override must survive the round trip, not silently reset.
	custom := want
	custom.TransactionsRawDays = 5
	custom.TransactionsRollupDays = 90
	if err := s.UpsertRetentionPolicy(ctx, &custom); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	got2, err := s.GetRetentionPolicy(ctx, "org_1")
	if err != nil {
		t.Fatalf("re-get: %v", err)
	}
	if got2.TransactionsRawDays != 5 || got2.TransactionsRollupDays != 90 {
		t.Fatalf("override lost: %+v", got2)
	}
}

// Regression guard for the 0028 class of bug: a RetentionPolicy field with no
// column, or a column the queries forget, silently means "never prune".
func TestRetentionPolicyPersistsPingRollupDays(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)

	p := domain.DefaultSelfHosted("org_1", time.Now().UTC())
	if p.PingRollupDays != 400 {
		t.Fatalf("default PingRollupDays = %d, want 400", p.PingRollupDays)
	}
	if err := s.UpsertRetentionPolicy(ctx, &p); err != nil {
		t.Fatalf("UpsertRetentionPolicy: %v", err)
	}
	got, err := s.GetRetentionPolicy(ctx, "org_1")
	if err != nil {
		t.Fatalf("GetRetentionPolicy: %v", err)
	}
	if got.PingRollupDays != 400 {
		t.Fatalf("PingRollupDays did not round-trip: got %d, want 400", got.PingRollupDays)
	}

	p.PingRollupDays = 120
	if err := s.UpsertRetentionPolicy(ctx, &p); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	got, _ = s.GetRetentionPolicy(ctx, "org_1")
	if got.PingRollupDays != 120 {
		t.Fatalf("update ignored: got %d, want 120", got.PingRollupDays)
	}
}
