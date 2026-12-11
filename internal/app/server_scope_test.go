// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestAPIGateEnforcesProjectScope drives the real handler NewHTTPServer builds.
//
// It exists because a handler-level test cannot catch what this is guarding.
// The /api/v1 routes are mounted on the root mux with their own gate, so they
// bypassed ChromeMiddleware entirely: the HTML surface correctly 404'd a scoped
// member on another client's project while GET /api/v1/projects handed them the
// id, slug and name of every project in the org. The unit tests all passed —
// they drive ChromeMiddleware directly — and only running the server exposed
// it. So this test asserts the *wiring*, through srv.Handler, and would fail
// again if chromeMW were dropped from apiGate.
func TestAPIGateEnforcesProjectScope(t *testing.T) {
	ctx := context.Background()
	c, err := Build(ctx, Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer c.Close()

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	now := time.Now().UTC()
	const orgID = domain.OrgID("self")
	for _, p := range []struct{ id, name string }{{"p_a", "Client A"}, {"p_b", "Client B"}} {
		if err := c.Meta.CreateProject(ctx, &domain.Project{
			ID: domain.ProjectID(p.id), OrgID: orgID, Slug: p.id, Name: p.name, CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject %s: %v", p.id, err)
		}
	}
	if err := c.Meta.CreateUser(ctx, &domain.User{
		ID: "u_contractor", Email: "contractor@example.com", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := c.Meta.AddMembership(ctx, &domain.Membership{
		OrgID: orgID, UserID: "u_contractor", Role: domain.RoleViewer, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	pwHash, err := bcrypt.GenerateFromPassword([]byte("test-pass-12345"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := c.Meta.UpdateUserPasswordHash(ctx, "u_contractor", pwHash); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if err := c.Meta.SetMemberProjectScope(ctx, orgID, "u_contractor", []domain.ProjectID{"p_a"}); err != nil {
		t.Fatalf("SetMemberProjectScope: %v", err)
	}

	sess := loginFor(t, srv, "contractor@example.com", "test-pass-12345")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/projects: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "Client B") || strings.Contains(body, "p_b") {
		t.Fatalf("the JSON API leaked a project the member cannot open: %s", body)
	}
	if !strings.Contains(body, "Client A") {
		t.Fatalf("the member's own project is missing: %s", body)
	}

	// And the named-project refusal has to hold on this chain too.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/p_b", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/projects/p_b: status = %d, want 404", rec.Code)
	}
}

func loginFor(t *testing.T, srv *http.Server, email, password string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"email":"`+email+`","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: status = %d, body = %s", email, rec.Code, rec.Body.String())
	}
	var resp struct {
		SignedCookie string `json:"signed_cookie"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	return resp.SignedCookie
}
