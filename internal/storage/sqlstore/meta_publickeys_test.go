// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

func TestIngestTokenKindRoundTrip(t *testing.T) {
	meta, _ := newTestStore(t)
	ctx := tenant.With(t.Context(), "self")
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := meta.CreateOrg(tenant.AsSystem(ctx), &domain.Org{ID: "self", Name: "Self", Plan: "self_hosted", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := meta.CreateProject(ctx, &domain.Project{ID: "p1", OrgID: "self", Slug: "p1", Name: "P1", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	pub := &domain.IngestToken{ID: "tok_pub", OrgID: "self", ProjectID: "p1", Token: "pub_abc", Kind: domain.TokenKindPublic,
		Name: "web", AllowedOrigins: "https://app.example.com", CreatedAt: now}
	srv := &domain.IngestToken{ID: "tok_srv", OrgID: "self", ProjectID: "p1", Token: "srvabc", CreatedAt: now}
	for _, tok := range []*domain.IngestToken{pub, srv} {
		if err := meta.CreateIngestToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}

	got, err := meta.LookupIngestToken(tenant.AsSystem(ctx), "pub_abc")
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsPublic() || got.Name != "web" || got.AllowedOrigins != "https://app.example.com" {
		t.Fatalf("public token did not round-trip: %+v", got)
	}
	got, err = meta.LookupIngestToken(tenant.AsSystem(ctx), "srvabc")
	if err != nil || got.Kind != domain.TokenKindServer || got.IsPublic() {
		t.Fatalf("server token: kind defaulted wrong: %+v err=%v", got, err)
	}

	if err := meta.UpdateIngestTokenOrigins(ctx, "self", "tok_pub", "*.example.com"); err != nil {
		t.Fatal(err)
	}
	list, err := meta.ListIngestTokens(ctx, "self", "p1")
	if err != nil {
		t.Fatal(err)
	}
	var sawOrigins bool
	for _, tok := range list {
		if tok.ID == "tok_pub" && tok.AllowedOrigins == "*.example.com" {
			sawOrigins = true
		}
	}
	if !sawOrigins {
		t.Fatalf("UpdateIngestTokenOrigins not visible in ListIngestTokens: %+v", list)
	}

	if m, _ := meta.ListMisusedIngestTokens(ctx, "self"); len(m) != 0 {
		t.Fatalf("no misuse recorded yet, got %+v", m)
	}
	if err := meta.RecordBrowserMisuse(ctx, "self", "tok_srv", "https://shop.example", now); err != nil {
		t.Fatal(err)
	}
	m, err := meta.ListMisusedIngestTokens(ctx, "self")
	if err != nil || len(m) != 1 || m[0].ID != "tok_srv" || m[0].BrowserMisuseOrigin != "https://shop.example" || m[0].BrowserMisuseAt == nil {
		t.Fatalf("misuse not listed: %+v err=%v", m, err)
	}
	// Revoking the token clears it from the list: that is what resolves the alert.
	if err := meta.RevokeIngestToken(ctx, "self", "tok_srv"); err != nil {
		t.Fatal(err)
	}
	if m, _ := meta.ListMisusedIngestTokens(ctx, "self"); len(m) != 0 {
		t.Fatalf("revoked token still listed as misused: %+v", m)
	}
}
