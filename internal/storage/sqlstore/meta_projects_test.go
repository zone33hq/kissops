// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestProjectsAndIngestTokens(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)

	p := &domain.Project{ID: "p_1", OrgID: "org_1", Slug: "web", Name: "Web", CreatedAt: time.Now().UTC()}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	got, err := s.GetProject(ctx, "org_1", "p_1")
	if err != nil || got.Slug != "web" {
		t.Fatalf("GetProject: %v / %+v", err, got)
	}

	ps, err := s.ListProjects(ctx, "org_1")
	if err != nil || len(ps) != 1 {
		t.Fatalf("ListProjects: %v / %+v", err, ps)
	}

	tok := &domain.IngestToken{
		ID:        "tok_1",
		OrgID:     "org_1",
		ProjectID: "p_1",
		Token:     "secret_value",
		CreatedAt: time.Now().UTC(),
	}
	if err := s.CreateIngestToken(ctx, tok); err != nil {
		t.Fatalf("CreateIngestToken: %v", err)
	}

	got2, err := s.LookupIngestToken(ctx, "secret_value")
	if err != nil || got2.ProjectID != "p_1" {
		t.Fatalf("LookupIngestToken: %v / %+v", err, got2)
	}

	if _, err := s.LookupIngestToken(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
