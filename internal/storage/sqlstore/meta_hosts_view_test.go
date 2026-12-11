// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// hostViewFixture: one host owned by project A and linked into project B.
// That shape is the whole point of host_project_links — an agency runs one box
// and shows its vitals on two client warrooms — and it is the shape three
// different views disagreed about.
func hostViewFixture(t *testing.T) (*MetaStore, context.Context) {
	t.Helper()
	meta, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := meta.CreateOrg(ctx, &domain.Org{ID: "o1", Name: "Acme", Plan: "self_hosted", CreatedAt: now}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	for _, p := range []string{"p_owner", "p_linker"} {
		if err := meta.CreateProject(ctx, &domain.Project{
			ID: domain.ProjectID(p), OrgID: "o1", Slug: p, Name: p, CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject %s: %v", p, err)
		}
	}
	if _, err := meta.UpsertHostSeen(ctx, "o1", "p_owner", "agent-1", "box-1", now); err != nil {
		t.Fatalf("UpsertHostSeen: %v", err)
	}
	if err := meta.LinkHostToProject(ctx, "o1", "agent-1", "p_linker"); err != nil {
		t.Fatalf("LinkHostToProject: %v", err)
	}
	return meta, ctx
}

func TestListProjectHosts_IncludesLinkedHosts(t *testing.T) {
	meta, ctx := hostViewFixture(t)

	// The owning project: one host, not marked linked.
	owner, err := meta.ListProjectHosts(ctx, "o1", "p_owner")
	if err != nil {
		t.Fatalf("ListProjectHosts owner: %v", err)
	}
	if len(owner.Hosts) != 1 || owner.Hosts[0].AgentID != "agent-1" {
		t.Fatalf("owner sees %+v, want the host it owns", owner.Hosts)
	}
	if owner.LinkedIDs["agent-1"] {
		t.Error("the owning project must not see its own host as linked")
	}

	// The linking project: the same host, marked linked. ListHosts alone
	// returns nothing here — which is why the digest reported "No hosts
	// reporting." while the hosts page and warroom showed the host live.
	linker, err := meta.ListProjectHosts(ctx, "o1", "p_linker")
	if err != nil {
		t.Fatalf("ListProjectHosts linker: %v", err)
	}
	if len(linker.Hosts) != 1 || linker.Hosts[0].AgentID != "agent-1" {
		t.Fatalf("linking project sees %+v, want the linked host", linker.Hosts)
	}
	if !linker.LinkedIDs["agent-1"] {
		t.Error("the linked host must be flagged so callers badge it and fetch its vitals by agent id")
	}

	owned, _ := meta.ListHosts(ctx, "o1", "p_linker")
	if len(owned) != 0 {
		t.Fatalf("precondition failed: ListHosts should return nothing for the linking project, got %+v", owned)
	}
}

// A host both owned and linked must appear once, as owned.
func TestListProjectHosts_NoDuplicateWhenOwnedAndLinked(t *testing.T) {
	meta, ctx := hostViewFixture(t)
	if err := meta.LinkHostToProject(ctx, "o1", "agent-1", "p_owner"); err != nil {
		t.Fatalf("LinkHostToProject: %v", err)
	}
	view, err := meta.ListProjectHosts(ctx, "o1", "p_owner")
	if err != nil {
		t.Fatalf("ListProjectHosts: %v", err)
	}
	if len(view.Hosts) != 1 {
		t.Fatalf("host listed %d times, want 1", len(view.Hosts))
	}
	if view.LinkedIDs["agent-1"] {
		t.Error("ownership must win over the link, or the row is badged linked on its own project")
	}
}

func TestListProjectHosts_EmptyProject(t *testing.T) {
	meta, ctx := hostViewFixture(t)
	if err := meta.CreateProject(ctx, &domain.Project{
		ID: "p_empty", OrgID: "o1", Slug: "empty", Name: "empty", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	view, err := meta.ListProjectHosts(ctx, "o1", "p_empty")
	if err != nil {
		t.Fatalf("ListProjectHosts: %v", err)
	}
	if len(view.Hosts) != 0 {
		t.Fatalf("empty project sees %+v", view.Hosts)
	}
}
