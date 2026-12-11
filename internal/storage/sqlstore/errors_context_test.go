// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestIngestError_PersistsRequestUserBreadcrumbs(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	e := &domain.ErrorEvent{
		ID:        "evt_ctx",
		OrgID:     "org_1",
		ProjectID: "p_1",
		GroupKey:  "g_ctx",
		Timestamp: now,
		Level:     "error",
		ExcType:   "KeyError",
		ExcValue:  "boom",
		Request: &domain.RequestContext{
			URL:    "https://example.com/checkout",
			Method: "POST",
			Headers: map[string]string{
				"User-Agent": "test/1",
			},
		},
		User: &domain.UserContext{
			ID:    "u_42",
			Email: "alice@example.com",
		},
		Breadcrumbs: []domain.Breadcrumb{
			{Timestamp: now.Add(-time.Second), Type: "http", Category: "request", Level: "info", Message: "GET /api/orders"},
			{Timestamp: now, Type: "default", Category: "log", Level: "warning", Message: "cache miss"},
		},
	}
	if err := es.IngestError(ctx, e); err != nil {
		t.Fatalf("IngestError: %v", err)
	}

	events, err := es.ListErrorEvents(ctx, domain.ErrorEventQuery{
		OrgID: "org_1", ProjectID: "p_1", GroupKey: "g_ctx", Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListErrorEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 event, got %d", len(events))
	}
	got := events[0]
	if got.Request == nil || got.Request.URL != "https://example.com/checkout" || got.Request.Method != "POST" {
		t.Fatalf("Request: %+v", got.Request)
	}
	if got.User == nil || got.User.Email != "alice@example.com" {
		t.Fatalf("User: %+v", got.User)
	}
	if len(got.Breadcrumbs) != 2 || got.Breadcrumbs[0].Message != "GET /api/orders" || got.Breadcrumbs[1].Level != "warning" {
		t.Fatalf("Breadcrumbs: %+v", got.Breadcrumbs)
	}
}
