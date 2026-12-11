// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

func TestDeleteExpiredLinks(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	seedOrgWithUser(t, ctx, m, "o1", "u1", "owner@example.com")
	octx := tenant.With(ctx, "o1")
	now := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)

	for _, ml := range []domain.MagicLink{
		{Token: "old", Email: "a@x", CreatedAt: now.Add(-49 * time.Hour), ExpiresAt: now.Add(-48 * time.Hour)},
		{Token: "recent", Email: "a@x", CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-30 * time.Minute)},
	} {
		if err := m.CreateMagicLink(ctx, &ml); err != nil {
			t.Fatal(err)
		}
	}
	for _, inv := range []domain.Invitation{
		{ID: "i_stale", OrgID: "o1", Email: "b@x", Role: "responder", Token: "t1", InvitedBy: "u1", CreatedAt: now.AddDate(0, 0, -45), ExpiresAt: now.AddDate(0, 0, -38)},
		{ID: "i_recent", OrgID: "o1", Email: "c@x", Role: "responder", Token: "t2", InvitedBy: "u1", CreatedAt: now.AddDate(0, 0, -10), ExpiresAt: now.AddDate(0, 0, -3)},
		{ID: "i_accepted", OrgID: "o1", Email: "owner@example.com", Role: "responder", Token: "t3", InvitedBy: "u1", CreatedAt: now.AddDate(0, 0, -45), ExpiresAt: now.AddDate(0, 0, -38)},
	} {
		if err := m.CreateInvitation(octx, &inv); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Raw().ExecContext(ctx, `UPDATE invitations SET accepted_at = ? WHERE id = 'i_accepted'`, now.AddDate(0, 0, -44).Format(timeFmt)); err != nil {
		t.Fatal(err)
	}

	n, err := m.DeleteExpiredLinks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted %d, want 2 (the old magic link and the stale invitation)", n)
	}
	var links, invs int
	if err := db.Raw().QueryRowContext(ctx, `SELECT count(*) FROM magic_links`).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if err := db.Raw().QueryRowContext(ctx, `SELECT count(*) FROM invitations`).Scan(&invs); err != nil {
		t.Fatal(err)
	}
	if links != 1 || invs != 2 {
		t.Fatalf("left %d links and %d invitations, want 1 and 2 (recent ones and the accepted one kept)", links, invs)
	}
}
