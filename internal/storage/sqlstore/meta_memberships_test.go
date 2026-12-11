// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestMemberships(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)
	if err := s.CreateUser(ctx, &domain.User{ID: "u_1", Email: "a@b.co", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	m := &domain.Membership{OrgID: "org_1", UserID: "u_1", Role: "owner", JoinedAt: time.Now().UTC(), Source: "self_hosted_bootstrap"}
	if err := s.AddMembership(ctx, m); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}

	ms, err := s.ListMembershipsForUser(ctx, "u_1")
	if err != nil {
		t.Fatalf("ListMembershipsForUser: %v", err)
	}
	if len(ms) != 1 || ms[0].OrgID != "org_1" || ms[0].Role != "owner" {
		t.Fatalf("unexpected memberships: %+v", ms)
	}
}
